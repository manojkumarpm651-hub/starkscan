import { Finding, Severity, makeFinding, redact, truncate } from '../finding.js';
import { ScanFile } from '../scan.js';
import { anyContainsFold, looksLikePlaceholder, shannon } from './utils.js';

interface SecretRule {
  id: string;
  title: string;
  sev: Severity;
  re: RegExp;
  group: number;
  minEntropy?: number;
  publicMarker?: boolean;
  prefilter?: string[];
}

interface Span {
  start: number;
  end: number;
}

const SECRET_RULES: SecretRule[] = [
  {
    id: 'SEC001',
    title: 'AWS access key ID',
    sev: Severity.Critical,
    re: /\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|APKA)[0-9A-Z]{16})\b/gd,
    group: 1,
    prefilter: ['akia', 'asia', 'agpa', 'aida', 'aroa', 'anpa', 'anva', 'apka'],
  },
  {
    id: 'SEC002',
    title: 'AWS secret access key',
    sev: Severity.Critical,
    re: /aws_?secret_?access_?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/igd,
    group: 1,
    minEntropy: 4.0,
    prefilter: ['aws'],
  },
  {
    id: 'SEC003',
    title: 'GitHub token',
    sev: Severity.Critical,
    re: /\b(gh[pousr]_[A-Za-z0-9]{36,251})\b/gd,
    group: 1,
    prefilter: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'],
  },
  {
    id: 'SEC004',
    title: 'Slack token',
    sev: Severity.High,
    re: /\b(xox[baprse]-[A-Za-z0-9-]{10,})/gd,
    group: 1,
    prefilter: ['xox'],
  },
  {
    id: 'SEC005',
    title: 'Slack incoming webhook',
    sev: Severity.High,
    re: /(https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,})/gd,
    group: 1,
    prefilter: ['hooks.slack.com'],
  },
  {
    id: 'SEC006',
    title: 'Stripe live secret key',
    sev: Severity.Critical,
    re: /\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b/gd,
    group: 1,
    prefilter: ['sk_live_', 'rk_live_'],
  },
  {
    id: 'SEC007',
    title: 'Google API key',
    sev: Severity.High,
    re: /\b(AIza[0-9A-Za-z_-]{35})\b/gd,
    group: 1,
    prefilter: ['aiza'],
  },
  {
    id: 'SEC008',
    title: 'Private key block',
    sev: Severity.Critical,
    re: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/gd,
    group: 0,
    publicMarker: true,
  },
  {
    id: 'SEC009',
    title: 'SendGrid API key',
    sev: Severity.Critical,
    re: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/gd,
    group: 1,
    prefilter: ['sg.'],
  },
  {
    id: 'SEC010',
    title: 'Anthropic API key',
    sev: Severity.Critical,
    re: /\b(sk-ant-[A-Za-z0-9_-]{24,})\b/gd,
    group: 1,
    prefilter: ['sk-ant-'],
  },
  {
    id: 'SEC011',
    title: 'OpenAI-style API key',
    sev: Severity.Critical,
    re: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b/gd,
    group: 1,
    prefilter: ['sk-'],
  },
  {
    id: 'SEC012',
    title: 'npm access token',
    sev: Severity.High,
    re: /\b(npm_[A-Za-z0-9]{36})\b/gd,
    group: 1,
    prefilter: ['npm_'],
  },
  {
    id: 'SEC013',
    title: 'Twilio account SID paired with auth token',
    sev: Severity.High,
    re: /twilio[_a-z]*(?:auth|token|secret)[_a-z]*\s*[:=]\s*["']?([A-Za-z0-9]{32})["']?/igd,
    group: 1,
    minEntropy: 3.5,
    prefilter: ['twilio'],
  },
  {
    id: 'SEC014',
    title: 'Credentials embedded in a connection string',
    sev: Severity.Critical,
    re: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|ftp|https?):\/\/[^:/\s]+:([^@/\s]{4,})@/gd,
    group: 1,
    prefilter: ['://'],
  },
  {
    id: 'SEC015',
    title: 'JSON Web Token',
    sev: Severity.Medium,
    re: /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/gd,
    group: 1,
    prefilter: ['eyj'],
  },
  {
    id: 'SEC016',
    title: 'Registry auth token',
    sev: Severity.High,
    re: /_auth(?:Token)?\s*=\s*["']?([A-Za-z0-9+/=_-]{16,})["']?/igd,
    group: 1,
    minEntropy: 3.5,
    prefilter: ['_auth'],
  },
  {
    id: 'SEC017',
    title: 'Generic hardcoded secret',
    sev: Severity.Medium,
    re: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)\s*[:=]\s*["']([^"'\s]{12,120})["']/igd,
    group: 1,
    minEntropy: 3.6,
    prefilter: [
      'apikey',
      'api_key',
      'api-key',
      'secretkey',
      'secret_key',
      'secret-key',
      'accesstoken',
      'access_token',
      'access-token',
      'authtoken',
      'auth_token',
      'auth-token',
      'clientsecret',
      'client_secret',
      'client-secret',
      'password',
      'passwd',
    ],
  },
  {
    id: 'SEC018',
    title: 'Private key file contents (PuTTY)',
    sev: Severity.Critical,
    re: /PuTTY-User-Key-File-\d/gd,
    group: 0,
    publicMarker: true,
  },
];

const MAX_PER_RULE = 15;

function overlaps(claimed: Span[], start: number, end: number): boolean {
  for (const c of claimed) {
    if (start < c.end && c.start < end) {
      return true;
    }
  }
  return false;
}

function secretAdvice(ruleId: string): string {
  switch (ruleId) {
    case 'SEC008':
    case 'SEC018':
      return 'Private key material should never sit in a scanned working folder. Move it to a key store and rotate it if this copy was ever shared.';
    case 'SEC015':
      return 'Tokens are often pasted into code during debugging. Confirm whether this one is still valid before dismissing it.';
    default:
      return 'Treat this credential as compromised: rotate it at the provider, then move the value into an environment variable or secret manager.';
  }
}

export class SecretsCheck {
  readonly id = 'secrets';
  readonly name = 'Hardcoded credentials, API keys, private keys, and connection strings';

  inspect(f: ScanFile, emit: (fd: Finding) => void, signal?: AbortSignal): void {
    if (f.isBinary()) return;
    const content = f.text();
    if (content.length === 0) return;
    const str = f.textString();

    const claimed: Span[] = [];

    for (const rule of SECRET_RULES) {
      if (signal?.aborted) return;
      if (!anyContainsFold(content, rule.prefilter ?? [])) {
        continue;
      }

      rule.re.lastIndex = 0;
      const seenLines = new Set<number>();
      let count = 0;

      for (const m of str.matchAll(rule.re)) {
        if (count >= MAX_PER_RULE) break;
        const indices = m.indices;
        if (!indices || indices.length === 0) continue;

        let span = indices[0];
        if (rule.group > 0 && indices.length > rule.group && indices[rule.group]) {
          span = indices[rule.group];
        }
        if (!span) continue;
        const [start, end] = span;
        const value = str.slice(start, end);

        if (looksLikePlaceholder(value)) continue;
        if (rule.minEntropy && shannon(Buffer.from(value, 'utf8')) < rule.minEntropy) {
          continue;
        }
        if (overlaps(claimed, start, end)) continue;

        const line = f.lineAtChar(start);
        if (seenLines.has(line)) continue;
        seenLines.add(line);
        count++;
        claimed.push({ start, end });

        const evidence = rule.publicMarker ? truncate(value, 60) : redact(value);

        emit(
          makeFinding({
            rule_id: rule.id,
            check: this.id,
            severity: rule.sev,
            title: rule.title,
            detail: secretAdvice(rule.id),
            path: f.disp,
            line,
            evidence,
          }),
        );
      }
    }
  }
}
