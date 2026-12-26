import { analyzeAndroidManifestBytes } from './apk-analyzer';
import { getActiveFirewallLimits, recordClientFirewallEvent } from './firewall';
import {
  isManifestFilename,
  parseDependencyManifest,
  queryOsvBatch,
  renderCycloneDxSbom,
  type SbomComponent,
} from './sbom-engine';
import {
  findHighEntropySecretMatches,
  inspectArchiveBytesSafely,
  renderSarifReport,
} from './scanner-addons';
import {
  BUILTIN_YARA_RULES_TEXT,
  type YaraRule,
  evaluateYaraRules,
  parseYaraRulesText,
} from './yara-engine';
import type {
  CheckId,
  FileSystemDirectoryHandleLike,
  Finding,
  MinSeverity,
  ScanReport,
  ScannedFileMeta,
  ScanStats,
  ScanTarget,
  Severity,
} from './types';

export { renderCycloneDxSbom, renderSarifReport };

const SEVERITY_RANK: Record<Severity, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};
const SEVERITY_NAMES: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const SNIFF_LIMIT = 8192;
const MAX_PER_RULE = 15;

export function parseSeverity(raw: string): number {
  const s = String(raw || 'low').trim().toUpperCase() as Severity;
  return s in SEVERITY_RANK ? SEVERITY_RANK[s] : SEVERITY_RANK.LOW;
}

export function redact(s: string): string {
  let trimmed = String(s || '').trim();
  const keepHead = 4;
  const keepTail = 2;
  if (trimmed.length <= keepHead + keepTail) {
    return '*'.repeat(trimmed.length);
  }
  if (trimmed.length > 64) {
    trimmed = trimmed.slice(0, 64);
  }
  return (
    trimmed.slice(0, keepHead) +
    '*'.repeat(trimmed.length - keepHead - keepTail) +
    trimmed.slice(trimmed.length - keepTail)
  );
}

export function truncate(s: string, max: number): string {
  const cleaned = String(s || '').trim().replaceAll('\n', ' ').replaceAll('\r', '');
  return cleaned.length <= max ? cleaned : cleaned.slice(0, max) + '…';
}

function bomEncoding(b: Uint8Array): 'bytes' | 'UTF-16LE' | 'UTF-16BE' {
  if (b.length < 2) return 'bytes';
  if (b[0] === 0xff && b[1] === 0xfe) {
    if (b.length >= 4 && b[2] === 0x00 && b[3] === 0x00) return 'bytes';
    return 'UTF-16LE';
  }
  if (b[0] === 0xfe && b[1] === 0xff) return 'UTF-16BE';
  return 'bytes';
}

function nulPatternEncoding(b: Uint8Array): 'bytes' | 'UTF-16LE' | 'UTF-16BE' {
  const sampleLen = Math.min(b.length, SNIFF_LIMIT) & ~1;
  if (sampleLen < 16) return 'bytes';
  let evenNul = 0;
  let oddNul = 0;
  for (let i = 0; i < sampleLen; i += 2) {
    if (b[i] === 0) evenNul++;
    if (b[i + 1] === 0) oddNul++;
  }
  const pairs = sampleLen / 2;
  if (oddNul / pairs >= 0.6 && evenNul / pairs <= 0.1) return 'UTF-16LE';
  if (evenNul / pairs >= 0.6 && oddNul / pairs <= 0.1) return 'UTF-16BE';
  return 'bytes';
}

function decodesToText(b: Uint8Array, enc: 'UTF-16LE' | 'UTF-16BE'): boolean {
  const sampleLen = Math.min(b.length, SNIFF_LIMIT) & ~1;
  if (sampleLen < 2) return false;
  let ascii = 0;
  let total = 0;
  for (let i = 0; i + 1 < sampleLen; i += 2) {
    const u = enc === 'UTF-16LE' ? b[i] | (b[i + 1] << 8) : (b[i] << 8) | b[i + 1];
    total++;
    if (u === 0x0a || u === 0x0d || u === 0x09 || (u >= 0x20 && u <= 0x7e)) {
      ascii++;
    }
  }
  return total > 0 && ascii / total >= 0.7;
}

export function detectEncoding(b: Uint8Array): 'bytes' | 'UTF-16LE' | 'UTF-16BE' {
  let candidate = bomEncoding(b);
  if (candidate === 'bytes') candidate = nulPatternEncoding(b);
  if (candidate === 'bytes') return 'bytes';
  return decodesToText(b, candidate) ? candidate : 'bytes';
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
const utf16leDecoder = new TextDecoder('utf-16le', { fatal: false });
const utf16beDecoder = new TextDecoder('utf-16be', { fatal: false });

export function decodeText(b: Uint8Array): {
  textBytes: Uint8Array;
  textStr: string | null;
  encoding: string;
} {
  const enc = detectEncoding(b);
  if (enc === 'bytes') {
    return { textBytes: b, textStr: null, encoding: enc };
  }
  let body = b;
  if (body.length >= 2) {
    if (
      (enc === 'UTF-16LE' && body[0] === 0xff && body[1] === 0xfe) ||
      (enc === 'UTF-16BE' && body[0] === 0xfe && body[1] === 0xff)
    ) {
      body = body.subarray(2);
    }
  }
  body = body.subarray(0, body.length & ~1);
  const str = enc === 'UTF-16LE' ? utf16leDecoder.decode(body) : utf16beDecoder.decode(body);
  return {
    textBytes: utf8Encoder.encode(str),
    textStr: str,
    encoding: enc,
  };
}

export function looksBinary(textBytes: Uint8Array): boolean {
  const n = Math.min(textBytes.length, SNIFF_LIMIT);
  for (let i = 0; i < n; i++) {
    if (textBytes[i] === 0) return true;
  }
  return false;
}

function containsFold(b: Uint8Array, lit: string): boolean {
  const n = lit.length;
  if (n === 0) return true;
  if (b.length < n) return false;

  const lower = lit.charCodeAt(0);
  const upper = lower >= 0x61 && lower <= 0x7a ? lower - 32 : lower;
  const limit = b.length - n + 1;

  for (let i = 0; i < limit; i++) {
    const c = b[i];
    if (c !== lower && c !== upper) continue;
    let match = true;
    for (let j = 1; j < n; j++) {
      let bc = b[i + j];
      if (bc >= 0x41 && bc <= 0x5a) bc += 32;
      if (bc !== lit.charCodeAt(j)) {
        match = false;
        break;
      }
    }
    if (match) return true;
  }
  return false;
}

function anyContainsFold(b: Uint8Array, literals?: string[]): boolean {
  if (!literals || literals.length === 0) return true;
  for (const lit of literals) {
    if (containsFold(b, lit)) return true;
  }
  return false;
}

function shannon(b: Uint8Array): number {
  if (b.length === 0) return 0;
  const counts = new Float64Array(256);
  for (let i = 0; i < b.length; i++) counts[b[i]]++;
  const n = b.length;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c === 0) continue;
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER_HINTS = [
  'example', 'changeme', 'placeholder', 'your_', 'yourkey', 'dummy',
  'sample', 'redacted', 'xxxxx', '<insert', 'notreal', 'fake',
  'todo', 'replace_me', 'replaceme', 'abcdef', '123456', 'test_key',
];

function looksLikePlaceholder(v: string): boolean {
  const lv = v.toLowerCase();
  for (const h of PLACEHOLDER_HINTS) {
    if (lv.includes(h)) return true;
  }
  if (lv.length > 0) {
    const uniq = new Set<string>();
    for (const ch of lv) {
      uniq.add(ch);
      if (uniq.size > 2) break;
    }
    if (uniq.size <= 2) return true;
  }
  return false;
}

function executableKind(b: Uint8Array): string {
  if (b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a) return 'PE/Windows executable';
  if (b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) {
    return 'ELF executable';
  }
  if (b.length >= 4) {
    const [m0, m1, m2, m3] = b;
    if (
      (m0 === 0xfe && m1 === 0xed && m2 === 0xfa && (m3 === 0xce || m3 === 0xcf)) ||
      ((m0 === 0xcf || m0 === 0xce) && m1 === 0xfa && m2 === 0xed && m3 === 0xfe)
    ) {
      return 'Mach-O executable';
    }
  }
  return '';
}

interface ZipEntry {
  name: string;
  readBytes(): Promise<Uint8Array | null>;
}

async function readZipEntries(bytes: Uint8Array): Promise<ZipEntry[] | null> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const minEocd = Math.max(0, bytes.length - 65557);
  let eocdOffset = -1;
  for (let i = bytes.length - 22; i >= minEocd; i--) {
    if (
      bytes[i] === 0x50 &&
      bytes[i + 1] === 0x4b &&
      bytes[i + 2] === 0x05 &&
      bytes[i + 3] === 0x06
    ) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) return null;

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  if (cdOffset >= bytes.length) return null;

  const entries: ZipEntry[] = [];
  let pos = cdOffset;
  for (let idx = 0; idx < totalEntries && pos + 46 <= eocdOffset; idx++) {
    if (
      bytes[pos] !== 0x50 ||
      bytes[pos + 1] !== 0x4b ||
      bytes[pos + 2] !== 0x01 ||
      bytes[pos + 3] !== 0x02
    ) {
      break;
    }
    const method = view.getUint16(pos + 10, true);
    const compSize = view.getUint32(pos + 20, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const localHeaderOffset = view.getUint32(pos + 42, true);
    const nameBytes = bytes.subarray(pos + 46, pos + 46 + nameLen);
    const name = utf8Decoder.decode(nameBytes);
    pos += 46 + nameLen + extraLen + commentLen;

    entries.push({
      name,
      async readBytes() {
        if (localHeaderOffset + 30 > bytes.length) return null;
        if (
          bytes[localHeaderOffset] !== 0x50 ||
          bytes[localHeaderOffset + 1] !== 0x4b ||
          bytes[localHeaderOffset + 2] !== 0x03 ||
          bytes[localHeaderOffset + 3] !== 0x04
        ) {
          return null;
        }
        const lNameLen = view.getUint16(localHeaderOffset + 26, true);
        const lExtraLen = view.getUint16(localHeaderOffset + 28, true);
        const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
        const compData = bytes.subarray(dataStart, dataStart + compSize);
        if (method === 0) return compData;
        if (method === 8 && typeof DecompressionStream !== 'undefined') {
          const ds = new DecompressionStream('deflate-raw');
          const writer = ds.writable.getWriter();
          const ownedCopy = new Uint8Array(compData.byteLength);
          ownedCopy.set(compData);
          writer.write(ownedCopy);
          writer.close();
          const res = await new Response(ds.readable).arrayBuffer();
          return new Uint8Array(res);
        }
        return null;
      },
    });
  }
  return entries;
}

class BrowserScanFile {
  disp: string;
  rawBytes: Uint8Array;
  private _decoded: { textBytes: Uint8Array; textStr: string | null; encoding: string } | null = null;
  private _textStr: string | null = null;
  private _lineIdx: number[] | null = null;

  constructor(disp: string, bytes: Uint8Array) {
    this.disp = disp;
    this.rawBytes = bytes;
  }

  ext(): string {
    const base = this.name();
    const dot = base.lastIndexOf('.');
    return dot > 0 ? base.slice(dot) : '';
  }

  name(): string {
    const slash = this.disp.lastIndexOf('/');
    return (slash >= 0 ? this.disp.slice(slash + 1) : this.disp).toLowerCase();
  }

  baseNameRaw(): string {
    const slash = this.disp.lastIndexOf('/');
    return slash >= 0 ? this.disp.slice(slash + 1) : this.disp;
  }

  header(n: number): Uint8Array {
    return this.rawBytes.length > n ? this.rawBytes.subarray(0, n) : this.rawBytes;
  }

  textBytes(): Uint8Array {
    if (!this._decoded) {
      this._decoded = decodeText(this.rawBytes);
    }
    return this._decoded.textBytes;
  }

  textString(): string {
    if (this._textStr === null) {
      if (!this._decoded) this._decoded = decodeText(this.rawBytes);
      this._textStr =
        this._decoded.textStr !== null
          ? this._decoded.textStr
          : utf8Decoder.decode(this._decoded.textBytes);
    }
    return this._textStr;
  }

  isBinary(): boolean {
    return looksBinary(this.textBytes());
  }

  lineAtChar(charOffset: number): number {
    if (!this._lineIdx) {
      this._lineIdx = [];
      const s = this.textString();
      for (let i = 0; i < s.length; i++) {
        if (s.charCodeAt(i) === 10) this._lineIdx.push(i);
      }
    }
    let lo = 0;
    let hi = this._lineIdx.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this._lineIdx[mid] < charOffset) lo = mid + 1;
      else hi = mid;
    }
    return lo + 1;
  }
}

interface SecretRule {
  id: string;
  title: string;
  sev: Severity;
  re: RegExp;
  group: number;
  minEntropy?: number;
  prefilter?: string[];
  publicMarker?: boolean;
}

const SECRET_RULES: SecretRule[] = [
  {
    id: 'SEC001', title: 'AWS access key ID', sev: 'CRITICAL',
    re: /\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|APKA)[0-9A-Z]{16})\b/gd, group: 1,
    prefilter: ['akia', 'asia', 'agpa', 'aida', 'aroa', 'anpa', 'anva', 'apka'],
  },
  {
    id: 'SEC002', title: 'AWS secret access key', sev: 'CRITICAL',
    re: /aws_?secret_?access_?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/igd, group: 1,
    minEntropy: 4.0, prefilter: ['aws'],
  },
  {
    id: 'SEC003', title: 'GitHub token', sev: 'CRITICAL',
    re: /\b(gh[pousr]_[A-Za-z0-9]{36,251})\b/gd, group: 1,
    prefilter: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'],
  },
  {
    id: 'SEC004', title: 'Slack token', sev: 'HIGH',
    re: /\b(xox[baprse]-[A-Za-z0-9-]{10,})/gd, group: 1, prefilter: ['xox'],
  },
  {
    id: 'SEC005', title: 'Slack incoming webhook', sev: 'HIGH',
    re: /(https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,})/gd, group: 1,
    prefilter: ['hooks.slack.com'],
  },
  {
    id: 'SEC006', title: 'Stripe live secret key', sev: 'CRITICAL',
    re: /\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b/gd, group: 1,
    prefilter: ['sk_live_', 'rk_live_'],
  },
  {
    id: 'SEC007', title: 'Google API key', sev: 'HIGH',
    re: /\b(AIza[0-9A-Za-z_-]{35})\b/gd, group: 1, prefilter: ['aiza'],
  },
  {
    id: 'SEC008', title: 'Private key block', sev: 'CRITICAL',
    re: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/gd,
    group: 0, publicMarker: true,
  },
  {
    id: 'SEC009', title: 'SendGrid API key', sev: 'CRITICAL',
    re: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/gd, group: 1, prefilter: ['sg.'],
  },
  {
    id: 'SEC010', title: 'Anthropic API key', sev: 'CRITICAL',
    re: /\b(sk-ant-[A-Za-z0-9_-]{24,})\b/gd, group: 1, prefilter: ['sk-ant-'],
  },
  {
    id: 'SEC011', title: 'OpenAI-style API key', sev: 'CRITICAL',
    re: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b/gd, group: 1, prefilter: ['sk-'],
  },
  {
    id: 'SEC012', title: 'npm access token', sev: 'HIGH',
    re: /\b(npm_[A-Za-z0-9]{36})\b/gd, group: 1, prefilter: ['npm_'],
  },
  {
    id: 'SEC013', title: 'Twilio account SID paired with auth token', sev: 'HIGH',
    re: /twilio[_a-z]*(?:auth|token|secret)[_a-z]*\s*[:=]\s*["']?([A-Za-z0-9]{32})["']?/igd,
    group: 1, minEntropy: 3.5, prefilter: ['twilio'],
  },
  {
    id: 'SEC014', title: 'Credentials embedded in a connection string', sev: 'CRITICAL',
    re: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp|ftp|https?):\/\/[^:/\s]+:([^@/\s]{4,})@/gd,
    group: 1, prefilter: ['://'],
  },
  {
    id: 'SEC015', title: 'JSON Web Token', sev: 'MEDIUM',
    re: /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/gd,
    group: 1, prefilter: ['eyj'],
  },
  {
    id: 'SEC016', title: 'Registry auth token', sev: 'HIGH',
    re: /_auth(?:Token)?\s*=\s*["']?([A-Za-z0-9+/=_-]{16,})["']?/igd,
    group: 1, minEntropy: 3.5, prefilter: ['_auth'],
  },
  {
    id: 'SEC017', title: 'Generic hardcoded secret', sev: 'MEDIUM',
    re: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd)\s*[:=]\s*["']([^"'\s]{12,120})["']/igd,
    group: 1, minEntropy: 3.6,
    prefilter: [
      'apikey', 'api_key', 'api-key', 'secretkey', 'secret_key', 'secret-key',
      'accesstoken', 'access_token', 'access-token', 'authtoken', 'auth_token',
      'auth-token', 'clientsecret', 'client_secret', 'client-secret', 'password', 'passwd',
    ],
  },
  {
    id: 'SEC018', title: 'Private key file contents (PuTTY)', sev: 'CRITICAL',
    re: /PuTTY-User-Key-File-\d/gd, group: 0, publicMarker: true,
  },
];

type EmitFn = (f: Omit<Finding, 'id'>) => void;

function secretAdvice(ruleId: string): string {
  if (ruleId === 'SEC008' || ruleId === 'SEC018') {
    return 'Private key material should never sit in a scanned working folder. Move it to a key store and rotate it if this copy was ever shared.';
  }
  if (ruleId === 'SEC015') {
    return 'Tokens are often pasted into code during debugging. Confirm whether this one is still valid before dismissing it.';
  }
  return 'Treat this credential as compromised: rotate it at the provider, then move the value into an environment variable or secret manager.';
}

function runSecretsCheck(
  f: BrowserScanFile,
  emit: EmitFn,
  signal?: AbortSignal,
  entropyEnabled = true,
): void {
  if (f.isBinary()) return;
  const content = f.textBytes();
  if (content.length === 0) return;
  const str = f.textString();
  const claimed: Array<{ start: number; end: number }> = [];
  const globalSeenLines = new Set<number>();

  for (const rule of SECRET_RULES) {
    if (signal?.aborted) return;
    if (!anyContainsFold(content, rule.prefilter)) continue;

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
      if (rule.minEntropy && shannon(utf8Encoder.encode(value)) < rule.minEntropy) continue;
      if (claimed.some((c) => start < c.end && c.start < end)) continue;

      const line = f.lineAtChar(start);
      if (seenLines.has(line)) continue;
      seenLines.add(line);
      globalSeenLines.add(line);
      count++;
      claimed.push({ start, end });

      emit({
        rule_id: rule.id,
        check: 'secrets',
        severity: rule.sev,
        title: rule.title,
        detail: secretAdvice(rule.id),
        path: f.disp,
        line,
        evidence: rule.publicMarker ? truncate(value, 60) : redact(value),
      });
    }
  }

  if (entropyEnabled && !signal?.aborted) {
    const entropyMatches = findHighEntropySecretMatches(str, 4.2);
    for (const em of entropyMatches) {
      if (claimed.some((c) => em.start < c.end && c.start < em.end)) continue;
      const line = f.lineAtChar(em.start);
      if (globalSeenLines.has(line)) continue;
      globalSeenLines.add(line);
      claimed.push({ start: em.start, end: em.end });

      emit({
        rule_id: 'SEC019',
        check: 'secrets',
        severity: 'MEDIUM',
        title: 'High-entropy generic credential or token',
        detail: `High Shannon entropy (${em.entropy.toFixed(2)} bits/char) inside a credential assignment. Rotate if real or add to Ignored Rules if it is a benign hash.`,
        path: f.disp,
        line,
        evidence: redact(em.value),
      });
    }
  }
}

const EICAR_SIGNATURE =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR' + '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

interface ScriptRule {
  id: string;
  title: string;
  sev: Severity;
  re: RegExp;
  requires?: RegExp;
  detail: string;
  prefilter: string[];
}

const SCRIPT_RULES: ScriptRule[] = [
  {
    id: 'MAL010', title: 'Base64-encoded PowerShell command', sev: 'HIGH',
    re: /(?:powershell|pwsh)[^\n]{0,200}?\s-(?:e|en|enc|encod|encodedcommand)\b/id,
    detail: "Encoding a command's text is a standard way to hide intent from log review.",
    prefilter: ['powershell', 'pwsh'],
  },
  {
    id: 'MAL011', title: 'In-memory download and execute', sev: 'CRITICAL',
    re: /(?:Invoke-Expression|\bIEX\b|Invoke-Command)/id,
    requires: /(?:Net\.WebClient|DownloadString|DownloadData|Invoke-WebRequest|\bcurl\b|\bwget\b)/i,
    detail: 'Fetching code and executing it without touching disk is the classic dropper pattern.',
    prefilter: ['invoke-expression', 'iex', 'invoke-command'],
  },
  {
    id: 'MAL012', title: 'Living-off-the-land download utility', sev: 'HIGH',
    re: /(?:certutil[^\n]{0,80}-urlcache|bitsadmin[^\n]{0,80}\/transfer|mshta\s+https?:\/\/|regsvr32[^\n]{0,80}https?:\/\/)/id,
    detail: 'Signed Windows binaries are abused to retrieve payloads because they are trusted by default.',
    prefilter: ['certutil', 'bitsadmin', 'mshta', 'regsvr32'],
  },
  {
    id: 'MAL013', title: 'Piped remote script execution', sev: 'HIGH',
    re: /(?:curl|wget)\s[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b/id,
    detail: 'Executing a fetched script directly means its contents are never reviewed.',
    prefilter: ['curl', 'wget'],
  },
  {
    id: 'MAL014', title: 'Obfuscated JavaScript execution', sev: 'HIGH',
    re: /(?:eval|document\.write|setTimeout)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/id,
    detail: 'Decoding a string straight into an execution sink hides the payload from readers and scanners.',
    prefilter: ['eval', 'document.write', 'settimeout'],
  },
  {
    id: 'MAL015', title: 'Windows persistence via Run key or scheduled task', sev: 'MEDIUM',
    re: /(?:CurrentVersion\\Run(?:Once)?\b|schtasks[^\n]{0,80}\/create|New-ScheduledTask|sc(?:\.exe)?\s+create\b)/id,
    detail: 'Persistence is expected in installers; in a loose script or document it usually is not.',
    prefilter: ['currentversion', 'schtasks', 'scheduledtask', 'create'],
  },
  {
    id: 'MAL016', title: 'Defence evasion command', sev: 'HIGH',
    re: /(?:Set-MpPreference[^\n]{0,80}Disable|Add-MpPreference[^\n]{0,80}ExclusionPath|vssadmin[^\n]{0,60}delete\s+shadows|wevtutil\s+cl\b|bcdedit[^\n]{0,60}recoveryenabled\s+no)/id,
    detail: 'Disabling defences or clearing evidence has essentially no legitimate use inside a working folder.',
    prefilter: ['mppreference', 'vssadmin', 'wevtutil', 'bcdedit'],
  },
];

const BASE64_BLOB = /[A-Za-z0-9+/]{512,}={0,2}/d;
const SCRIPT_EXTS = new Set([
  '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse',
  '.wsf', '.hta', '.sh', '.bash', '.py', '.pl', '.php',
]);

async function runMalwareCheck(
  f: BrowserScanFile,
  hashList: Map<string, string>,
  yaraRules: YaraRule[],
  emit: EmitFn,
  signal?: AbortSignal,
): Promise<void> {
  const raw = f.rawBytes;
  if (raw.length === 0) return;

  if (yaraRules.length > 0) {
    const decodedForYara = f.isBinary() ? '' : f.textString();
    const yaraHits = evaluateYaraRules(yaraRules, raw, decodedForYara);
    for (const hit of yaraHits) {
      if (signal?.aborted) break;
      emit({
        rule_id: 'MAL019',
        check: 'malware',
        severity: hit.severity,
        title: `YARA rule match: ${hit.ruleName}`,
        detail: `${hit.description} Matched signature(s): ${hit.matchedIdentifiers.join(', ')}.`,
        path: f.disp,
        evidence: hit.matchedIdentifiers.join(', '),
      });
    }
  }

  if (hashList.size > 0 && crypto?.subtle) {
    const ownedCopy = new Uint8Array(raw.byteLength);
    ownedCopy.set(raw);
    const digestBuf = await crypto.subtle.digest('SHA-256', ownedCopy.buffer);
    const hexSum = [...new Uint8Array(digestBuf)]
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    if (hashList.has(hexSum)) {
      const label = hashList.get(hexSum) || 'listed as known-bad';
      emit({
        rule_id: 'MAL001',
        check: 'malware',
        severity: 'CRITICAL',
        title: 'File matches a known-bad hash',
        detail: `Identified as: ${label}. Isolate this file and do not execute it.`,
        path: f.disp,
        evidence: hexSum,
      });
    }
  }

  const textStr = f.isBinary() ? '' : f.textString();
  const rawLatin1 = textStr || utf8Decoder.decode(f.textBytes());
  if (rawLatin1.includes(EICAR_SIGNATURE)) {
    emit({
      rule_id: 'MAL003',
      check: 'malware',
      severity: 'HIGH',
      title: 'EICAR antivirus test file',
      detail:
        'This is the harmless standard AV test string, not real malware. Seeing it confirms content scanning works; if you did not place it here, find out who did.',
      path: f.disp,
    });
  }

  if (
    raw.length >= 8 &&
    raw[0] === 0xd0 && raw[1] === 0xcf && raw[2] === 0x11 && raw[3] === 0xe0 &&
    raw[4] === 0xa1 && raw[5] === 0xb1 && raw[6] === 0x1a && raw[7] === 0xe1
  ) {
    const ascii = utf8Decoder.decode(raw);
    if (ascii.includes('VBA') || ascii.includes('Macros')) {
      emit({
        rule_id: 'MAL004',
        check: 'malware',
        severity: 'HIGH',
        title: 'Legacy Office document containing macros',
        detail: 'Open in Protected View only. Legacy binary Office formats are a long-standing delivery vector.',
        path: f.disp,
      });
    }
  } else if (raw.length >= 4 && raw[0] === 0x50 && raw[1] === 0x4b && raw[2] === 0x03 && raw[3] === 0x04) {
    try {
      const entries = await readZipEntries(raw);
      if (
        entries &&
        entries.some(
          (e) => e.name.startsWith('word/') || e.name.startsWith('xl/') || e.name.startsWith('ppt/'),
        )
      ) {
        for (const e of entries) {
          if (signal?.aborted) return;
          if (e.name.toLowerCase().endsWith('vbaproject.bin')) {
            emit({
              rule_id: 'MAL005',
              check: 'malware',
              severity: 'HIGH',
              title: 'Macro-enabled Office document',
              detail: 'The document carries an embedded VBA project. Do not enable content unless you know who authored it.',
              path: f.disp,
              evidence: e.name,
            });
          }
          if (e.name.endsWith('.rels')) {
            const relBytes = await e.readBytes();
            if (relBytes) {
              const low = utf8Decoder.decode(relBytes.subarray(0, 256 << 10)).toLowerCase();
              if (
                low.includes('targetmode="external"') &&
                (low.includes('attachedtemplate') || low.includes('oleobject')) &&
                (low.includes('http://') || low.includes('https://'))
              ) {
                emit({
                  rule_id: 'MAL006',
                  check: 'malware',
                  severity: 'CRITICAL',
                  title: 'Office document references a remote template or object',
                  detail: 'Opening the file would fetch content from a remote server. This is remote-template injection and is rarely legitimate.',
                  path: f.disp,
                  evidence: e.name,
                });
              }
            }
          }
        }
      }
    } catch {
      // ignore malformed zip
    }
  }

  const kind = executableKind(raw);
  if (kind && shannon(raw) > 7.2) {
    emit({
      rule_id: 'MAL007',
      check: 'malware',
      severity: 'MEDIUM',
      title: 'High-entropy executable (possibly packed)',
      detail: "Entropy this high usually means compressed or encrypted content. Installers and self-extracting archives look identical, so confirm the file's origin before acting.",
      path: f.disp,
      evidence: kind,
    });
  }

  if (f.isBinary()) return;
  const textBytes = f.textBytes();
  const str = f.textString();
  for (const rule of SCRIPT_RULES) {
    if (signal?.aborted) return;
    if (!anyContainsFold(textBytes, rule.prefilter)) continue;
    const m = rule.re.exec(str);
    if (!m || m.index === undefined) continue;
    if (rule.requires && !rule.requires.test(str)) continue;
    emit({
      rule_id: rule.id,
      check: 'malware',
      severity: rule.sev,
      title: rule.title,
      detail: rule.detail,
      path: f.disp,
      line: f.lineAtChar(m.index),
      evidence: truncate(m[0], 100),
    });
  }

  if (SCRIPT_EXTS.has(f.ext())) {
    const m = BASE64_BLOB.exec(str);
    if (m && m.index !== undefined) {
      emit({
        rule_id: 'MAL017',
        check: 'malware',
        severity: 'MEDIUM',
        title: 'Large base64 blob embedded in a script',
        detail: 'A block this long is usually an embedded binary or second-stage payload rather than data written by hand.',
        path: f.disp,
        line: f.lineAtChar(m.index),
        evidence: truncate(m[0].slice(0, 40), 44),
      });
    }
  }
}

const DANGEROUS_EXTS = new Set([
  '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.vbe', '.js', '.jse',
  '.wsf', '.wsh', '.hta', '.ps1', '.jar', '.msi', '.lnk', '.reg', '.dll', '.cpl',
]);
const HARMLESS_LOOKING_EXTS = new Set([
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.csv',
  '.rtf', '.jpg', '.jpeg', '.png', '.gif', '.bmp', '.mp3', '.mp4', '.avi',
  '.log', '.md', '.json', '.xml', '.html',
]);
const DOUBLE_EXT =
  /\.(pdf|docx?|xlsx?|pptx?|txt|csv|rtf|jpe?g|png|gif|bmp|mp[34]|avi|log|zip|rar)\.(exe|scr|bat|cmd|com|pif|vbs|vbe|jse?|wsf|wsh|hta|ps1|jar|msi|lnk|reg)$/i;
const BIDI_CONTROLS = [
  '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
  '\u2066', '\u2067', '\u2068', '\u2069', '\u200F', '\u200E',
];

function runTraitsCheck(f: BrowserScanFile, emit: EmitFn): void {
  const name = f.baseNameRaw();
  const ext = f.ext();

  if (DOUBLE_EXT.test(name)) {
    emit({
      rule_id: 'TRT001',
      check: 'traits',
      severity: 'HIGH',
      title: 'Executable disguised with a double extension',
      detail: 'Windows hides known extensions by default, so this displays as a document while remaining executable. Treat it as hostile unless you can account for it.',
      path: f.disp,
      evidence: name,
    });
  }

  for (const r of BIDI_CONTROLS) {
    if (name.includes(r)) {
      emit({
        rule_id: 'TRT002',
        check: 'traits',
        severity: 'HIGH',
        title: 'Filename contains a bidirectional override character',
        detail: 'An invisible control character reverses how the rest of the name is displayed, which is used to make executables look like documents. There is no legitimate reason for one here.',
        path: f.disp,
        evidence: name,
      });
      break;
    }
  }

  if (DANGEROUS_EXTS.has(ext)) {
    const stem = name.slice(0, name.length - ext.length);
    if (stem.endsWith('  ')) {
      emit({
        rule_id: 'TRT003',
        check: 'traits',
        severity: 'MEDIUM',
        title: 'Executable filename padded with spaces',
        detail: 'Padding pushes the real extension out of view in narrow file listings and dialogs.',
        path: f.disp,
        evidence: name.replaceAll(' ', '·'),
      });
    }
  }

  const hdr = f.header(512);
  if (hdr.length >= 4) {
    const kind = executableKind(hdr);
    if (kind && HARMLESS_LOOKING_EXTS.has(ext)) {
      emit({
        rule_id: 'TRT004',
        check: 'traits',
        severity: 'HIGH',
        title: 'File contents are executable but the extension says otherwise',
        detail: `The name claims ${ext} but the file begins with ${kind} headers. Renaming an executable is a common way to slip it past filters.`,
        path: f.disp,
        evidence: kind,
      });
    } else if (
      ext === '.pdf' &&
      !(hdr[0] === 0x25 && hdr[1] === 0x50 && hdr[2] === 0x44 && hdr[3] === 0x46)
    ) {
      emit({
        rule_id: 'TRT005',
        check: 'traits',
        severity: 'MEDIUM',
        title: 'File named .pdf does not begin with a PDF header',
        detail: 'This may simply be a truncated or corrupted download, but confirm what it actually is before opening it.',
        path: f.disp,
      });
    }
  }

  if (name.startsWith('.') && name !== '.' && name !== '..') {
    const kind = executableKind(hdr);
    if (kind || DANGEROUS_EXTS.has(ext)) {
      emit({
        rule_id: 'TRT006',
        check: 'traits',
        severity: 'MEDIUM',
        title: 'Hidden executable file',
        detail: 'The file is marked hidden and is executable. Hiding is how dropped payloads stay out of casual view.',
        path: f.disp,
        evidence: name,
      });
    }
  }

  if (ext === '.lnk') {
    const needles = ['powershell', 'cmd.exe', 'mshta', 'wscript', 'cscript', 'rundll32', 'certutil'];
    let low = '';
    for (let i = 0; i < f.rawBytes.length; i++) {
      const ch = f.rawBytes[i];
      if (ch !== 0) low += String.fromCharCode(ch).toLowerCase();
    }
    for (const n of needles) {
      if (low.includes(n)) {
        emit({
          rule_id: 'TRT007',
          check: 'traits',
          severity: 'HIGH',
          title: 'Shortcut launches a command interpreter',
          detail: 'A .lnk that invokes an interpreter is a launcher, not a shortcut to a document. Inspect its target before double-clicking.',
          path: f.disp,
          evidence: n,
        });
        break;
      }
    }
  }
}

const KEY_FILE_EXTS: Record<string, string> = {
  '.pem': 'PEM key or certificate bundle',
  '.key': 'private key',
  '.pfx': 'PKCS#12 key store',
  '.p12': 'PKCS#12 key store',
  '.jks': 'Java key store',
  '.ppk': 'PuTTY private key',
  '.keystore': 'Java key store',
};

const CREDENTIAL_FILES: Record<string, string> = {
  credentials: 'cloud provider credential file',
  '.npmrc': 'npm registry configuration (may hold an auth token)',
  '.pypirc': 'PyPI upload configuration (may hold a password)',
  '.netrc': 'netrc login file',
  _netrc: 'netrc login file',
  '.git-credentials': 'stored git credentials',
  '.dockercfg': 'Docker registry credentials',
  '.bash_history': 'shell history (often contains pasted secrets)',
  '.zsh_history': 'shell history (often contains pasted secrets)',
  'consolehost_history.txt': 'PowerShell history (often contains pasted secrets)',
  id_rsa: 'SSH private key',
  id_dsa: 'SSH private key',
  id_ecdsa: 'SSH private key',
  id_ed25519: 'SSH private key',
};

const BACKUP_SUFFIXES = ['.bak', '.old', '.orig', '.save', '.swp', '.tmp', '~'];
const GIT_CREDENTIAL_URL = /:\/\/[^:/\s]+:[^@/\s]+@/i;

function runExposureCheck(f: BrowserScanFile, emit: EmitFn): void {
  const name = f.name();
  const ext = f.ext();

  if (ext in KEY_FILE_EXTS) {
    const desc = KEY_FILE_EXTS[ext];
    const hasPrivate = f.textString().includes('PRIVATE KEY');
    let sev: Severity = 'MEDIUM';
    let detail = 'Confirm whether this holds private key material and whether it belongs in a working folder.';
    if (hasPrivate || ext === '.pfx' || ext === '.p12' || ext === '.ppk') {
      sev = 'HIGH';
      detail = 'Private key material in a working folder is easy to copy, sync, or commit by accident. Move it to a key store.';
    }
    emit({
      rule_id: 'EXP001', check: 'exposure', severity: sev,
      title: 'Key or certificate file present', detail, path: f.disp, evidence: desc,
    });
  }

  let credDesc = CREDENTIAL_FILES[name];
  if (!credDesc && name.startsWith('id_') && ext === '') {
    credDesc = 'SSH private key';
  }
  if (credDesc) {
    emit({
      rule_id: 'EXP002', check: 'exposure', severity: 'HIGH',
      title: 'Credential store in scanned folder',
      detail: `Identified as a ${credDesc}. Anything that reads this folder — a backup client, a sync agent, a build step — reads this too.`,
      path: f.disp, evidence: name,
    });
  }

  if (
    (name === '.env' || name.startsWith('.env.')) &&
    !name.includes('example') && !name.includes('sample') && !name.includes('template')
  ) {
    emit({
      rule_id: 'EXP003', check: 'exposure', severity: 'MEDIUM',
      title: 'Environment file present',
      detail: 'Environment files hold live configuration secrets. Confirm this one is covered by .gitignore and excluded from backups. The secrets check reports the individual values.',
      path: f.disp,
    });
  }

  const slashed = f.disp.replaceAll('\\', '/').toLowerCase();
  if (
    (slashed.includes('/.git/') || slashed.startsWith('.git/')) &&
    (name === 'config' || name === 'fetch_head' || name === 'packed-refs')
  ) {
    const str = f.textString();
    const m = GIT_CREDENTIAL_URL.exec(str);
    if (m && m.index !== undefined) {
      emit({
        rule_id: 'EXP004', check: 'exposure', severity: 'CRITICAL',
        title: 'Git metadata contains a remote URL with an embedded password',
        detail: "The credential is stored in plaintext inside the repository's own files and travels with any copy of it. Rotate it and switch the remote to SSH or a credential helper.",
        path: f.disp, line: f.lineAtChar(m.index),
      });
    }
  }

  const matchedSfx = BACKUP_SUFFIXES.find((sfx) => name.endsWith(sfx));
  if (matchedSfx) {
    const stem = name.slice(0, name.length - matchedSfx.length);
    if (
      stem.includes('env') || stem.includes('config') ||
      stem.includes('secret') || stem.includes('credential') || stem.includes('settings')
    ) {
      emit({
        rule_id: 'EXP005', check: 'exposure', severity: 'MEDIUM',
        title: 'Backup copy of a configuration file',
        detail: "Editor and tooling backups keep the original's secrets but rarely match the ignore rules that protected it. Delete it or bring it under the same rules.",
        path: f.disp, evidence: name,
      });
    }
  }
}

function globToRegex(pat: string): RegExp {
  let out = '^';
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i];
    if (ch === '*') out += '[^/]*';
    else if (ch === '?') out += '[^/]';
    else if ('\\^$.|+()[]{}'.includes(ch)) out += '\\' + ch;
    else out += ch;
  }
  return new RegExp(out + '$');
}

function isExcluded(patterns: string[], name: string, display: string): boolean {
  if (!patterns || patterns.length === 0) return false;
  const slashed = display.replaceAll('\\', '/');
  const segments = slashed.split('/');
  for (const pat of patterns) {
    if (!pat) continue;
    const re = globToRegex(pat);
    if (re.test(name) || re.test(slashed)) return true;
    if (!/[*?[\]]/.test(pat) && segments.includes(pat)) return true;
  }
  return false;
}

async function collectFilesFromTargets(
  targets: ScanTarget[],
  exclude: string[],
  stats: ScanStats,
  signal: AbortSignal | undefined,
  onFile: (disp: string, file: File) => Promise<void>,
): Promise<string[]> {
  const roots: string[] = [];

  async function walkDirHandle(
    dirHandle: FileSystemDirectoryHandleLike,
    prefix: string,
  ): Promise<void> {
    if (signal?.aborted) return;
    stats.dirs++;
    const entries: Array<{ name: string; kind: string }> = [];
    for await (const entry of dirHandle.values()) {
      entries.push(entry);
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (signal?.aborted) return;
      const disp = `${prefix}/${entry.name}`;
      if (isExcluded(exclude, entry.name, disp)) continue;
      if (entry.kind === 'directory') {
        await walkDirHandle(entry as unknown as FileSystemDirectoryHandleLike, disp);
      } else if (entry.kind === 'file') {
        try {
          const file = await (entry as unknown as { getFile(): Promise<File> }).getFile();
          await onFile(disp, file);
        } catch {
          stats.errors++;
        }
      }
    }
  }

  for (const t of targets) {
    if (signal?.aborted) break;
    if (t.type === 'fs-dir') {
      roots.push(t.handle.name);
      await walkDirHandle(t.handle, t.handle.name);
    } else if (t.type === 'fs-file') {
      roots.push(t.handle.name);
      try {
        const file = await t.handle.getFile();
        if (!isExcluded(exclude, file.name, file.name)) {
          await onFile(file.name, file);
        }
      } catch {
        stats.errors++;
      }
    } else if (t.type === 'browser-files') {
      const seenRoots = new Set<string>();
      for (const file of t.files) {
        if (signal?.aborted) break;
        const disp = (file.webkitRelativePath || file.name).replaceAll('\\', '/');
        const topSeg = disp.split('/')[0] || disp;
        seenRoots.add(topSeg);
        const base = disp.slice(disp.lastIndexOf('/') + 1);
        if (isExcluded(exclude, base, disp)) continue;
        await onFile(disp, file);
      }
      for (const r of seenRoots) roots.push(r);
    }
  }

  return roots;
}

export interface RunLocalScanInput {
  targets: ScanTarget[];
  checks: CheckId[];
  minSeverity?: MinSeverity;
  maxFileMB?: number;
  exclude?: string;
  hashesText?: string;
  yaraRulesText?: string;
  scanArchives?: boolean;
  entropyEnabled?: boolean;
  firewallEnabled?: boolean;
  signal?: AbortSignal;
  onProgress?: (count: number) => void;
}

const INSPECTABLE_ARCHIVE_EXTS = new Set(['.zip', '.jar', '.apk']);

export async function runLocalScan({
  targets,
  checks,
  minSeverity = 'low',
  maxFileMB = 32,
  exclude = '',
  hashesText = '',
  yaraRulesText = BUILTIN_YARA_RULES_TEXT,
  scanArchives = true,
  entropyEnabled = true,
  firewallEnabled = true,
  signal,
  onProgress,
}: RunLocalScanInput): Promise<ScanReport> {
  const minRank = parseSeverity(minSeverity);
  const maxFileBytes = Math.max(1, Number(maxFileMB) || 32) * 1024 * 1024;
  const excludeList = String(exclude || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const enabledChecks = new Set(checks);
  const firewallLimits = getActiveFirewallLimits(firewallEnabled);
  const compiledYara = parseYaraRulesText(yaraRulesText || BUILTIN_YARA_RULES_TEXT);

  const hashList = new Map<string, string>();
  if (hashesText && hashesText.trim()) {
    for (const rawLine of hashesText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const [digest, ...rest] = line.split(/\s+/);
      if (/^[0-9a-fA-F]{64}$/.test(digest)) {
        hashList.set(digest.toLowerCase(), rest.join(' '));
      }
    }
  }

  const startedAt = new Date();
  const startedMs = performance.now();
  const stats: ScanStats = {
    dirs: 0,
    files_scanned: 0,
    bytes_read: 0,
    files_skipped_too_large: 0,
    paths_blocked_out_of_scope: 0,
    errors: 0,
  };
  const findings: Finding[] = [];
  const scannedFiles: ScannedFileMeta[] = [];
  const sbomComponents: SbomComponent[] = [];
  let seq = 0;

  const emit: EmitFn = (f) => {
    if ((SEVERITY_RANK[f.severity] ?? 0) < minRank) return;
    seq += 1;
    findings.push({
      ...f,
      id: `finding-${seq}-${f.rule_id}`,
    });
  };

  async function inspectScannedFile(sf: BrowserScanFile): Promise<void> {
    if (enabledChecks.has('secrets')) runSecretsCheck(sf, emit, signal, entropyEnabled);
    if (enabledChecks.has('malware')) await runMalwareCheck(sf, hashList, compiledYara, emit, signal);
    if (enabledChecks.has('traits')) runTraitsCheck(sf, emit);
    if (enabledChecks.has('exposure')) runExposureCheck(sf, emit);

    if (enabledChecks.has('dependencies') && !sf.isBinary() && isManifestFilename(sf.disp)) {
      const parsed = parseDependencyManifest(sf.disp, sf.textString());
      sbomComponents.push(...parsed.components);
      for (const risk of parsed.risks) {
        emit({
          rule_id: 'DEP002',
          check: 'dependencies',
          severity: risk.severity,
          title: risk.title,
          detail: risk.detail,
          path: sf.disp,
          evidence: risk.evidence,
        });
      }
    }

    if (sf.name() === 'androidmanifest.xml') {
      const apkRes = analyzeAndroidManifestBytes(sf.rawBytes);
      for (const combo of apkRes.highRiskCombinations) {
        emit({
          rule_id: 'APK001',
          check: 'traits',
          severity: combo.severity,
          title: combo.title,
          detail: combo.detail,
          path: sf.disp,
          evidence: combo.evidence,
        });
      }
      if (apkRes.debuggable || apkRes.cleartextTraffic) {
        emit({
          rule_id: 'APK002',
          check: 'traits',
          severity: 'MEDIUM',
          title: 'Insecure Android APK manifest flag',
          detail: 'App allows debuggable inspection or unencrypted HTTP traffic in AndroidManifest.xml.',
          path: sf.disp,
          evidence: [
            apkRes.debuggable ? 'android:debuggable="true"' : '',
            apkRes.cleartextTraffic ? 'usesCleartextTraffic="true"' : '',
          ]
            .filter(Boolean)
            .join(', '),
        });
      }
    }
  }

  const scannedRoots = await collectFilesFromTargets(
    targets,
    excludeList,
    stats,
    signal,
    async (disp, fileObj) => {
      if (fileObj.size > maxFileBytes) {
        stats.files_skipped_too_large++;
        scannedFiles.push({ path: disp, bytes: fileObj.size, skipped: true });
        emit({
          rule_id: 'SCAN01',
          check: 'scan',
          severity: 'LOW',
          title: 'File skipped: larger than the size limit',
          detail: 'This file was never opened, so no check examined it and it was not hashed. Raise Max file MB to include it.',
          path: disp,
          evidence: `${fileObj.size} bytes`,
        });
        return;
      }

      const buf = new Uint8Array(await fileObj.arrayBuffer());
      stats.files_scanned++;
      stats.bytes_read += buf.length;
      scannedFiles.push({ path: disp, bytes: buf.length });
      if (onProgress && stats.files_scanned % 25 === 0) {
        onProgress(stats.files_scanned);
      }

      const sf = new BrowserScanFile(disp, buf);
      await inspectScannedFile(sf);

      if (scanArchives && INSPECTABLE_ARCHIVE_EXTS.has(sf.ext())) {
        const archiveRes = inspectArchiveBytesSafely(buf, firewallLimits);
        if (archiveRes.blockedReason) {
          recordClientFirewallEvent('CLIENT-ARCHIVE-01', `${disp}: ${archiveRes.blockedReason}`);
          emit({
            rule_id: 'MAL018',
            check: 'malware',
            severity: 'HIGH',
            title: 'Suspicious archive structure or zip-bomb risk',
            detail: `${archiveRes.blockedReason} Inner extraction was aborted safely in memory.`,
            path: disp,
            evidence: archiveRes.blockedReason,
          });
          return;
        }
        for (const inner of archiveRes.entries) {
          if (signal?.aborted) break;
          const innerDisp = `${disp}!/${inner.name}`;
          const innerBase = inner.name.slice(inner.name.lastIndexOf('/') + 1);
          if (isExcluded(excludeList, innerBase, innerDisp)) continue;
          if (inner.bytes.length > maxFileBytes) continue;
          stats.files_scanned++;
          stats.bytes_read += inner.bytes.length;
          scannedFiles.push({ path: innerDisp, bytes: inner.bytes.length });
          await inspectScannedFile(new BrowserScanFile(innerDisp, inner.bytes));
        }
      }
    },
  );

  if (enabledChecks.has('dependencies') && sbomComponents.length > 0 && !signal?.aborted) {
    try {
      const vulns = await queryOsvBatch(sbomComponents, firewallEnabled, signal);
      for (const hit of vulns) {
        emit({
          rule_id: 'DEP001',
          check: 'dependencies',
          severity: hit.severity,
          title: `Vulnerable dependency: ${hit.component.name}@${hit.component.version}`,
          detail: `${hit.vulnId}: ${hit.summary} Upgrade this package in ${hit.component.sourcePath}.`,
          path: hit.component.sourcePath,
          evidence: `${hit.vulnId} (${hit.component.purl})`,
        });
      }
    } catch {
      // Firewall or network failure handled silently without interrupting local scan
    }
  }

  findings.sort((a, b) => {
    const sa = SEVERITY_RANK[a.severity] ?? 0;
    const sb = SEVERITY_RANK[b.severity] ?? 0;
    if (sa !== sb) return sb - sa;
    if (a.path !== b.path) return a.path < b.path ? -1 : 1;
    const la = a.line || 0;
    const lb = b.line || 0;
    if (la !== lb) return la - lb;
    return a.rule_id < b.rule_id ? -1 : a.rule_id > b.rule_id ? 1 : 0;
  });

  const counts: Partial<Record<Severity, number>> = {};
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }

  const notes = [
    'Scanned locally in browser; no files or raw secrets were sent over the network.',
    'OS file permissions and NTFS alternate data streams are not accessible from a browser sandbox.',
  ];
  if (sbomComponents.length > 0) {
    notes.push(
      `Generated CycloneDX v1.5 SBOM covering ${sbomComponents.length} dependency component(s).`,
    );
  }
  if (signal?.aborted) {
    notes.unshift('Scan interrupted before completion; results below are partial.');
  }
  if (stats.files_skipped_too_large > 0) {
    notes.push(`${stats.files_skipped_too_large} file(s) exceeded Max file MB and were not read at all.`);
  }
  if (minRank > SEVERITY_RANK.INFO) {
    notes.push(`Findings below ${SEVERITY_NAMES[minRank]} were suppressed by Min severity.`);
  }

  return {
    tool: 'starkscan',
    version: '1.0.0',
    started_at: startedAt.toISOString(),
    duration_ms: Math.round(performance.now() - startedMs),
    scanned_roots: scannedRoots,
    checks_run: checks,
    stats,
    findings,
    scanned_files: scannedFiles,
    notes,
    counts_by_severity: counts,
    sbom_components: sbomComponents,
  };
}

function humanBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  let div = 1024;
  let exp = 0;
  for (let v = Math.floor(n / 1024); v >= 1024; v = Math.floor(v / 1024)) {
    div *= 1024;
    exp++;
  }
  return `${(n / div).toFixed(1)} ${'KMGTPE'[exp] ?? 'P'}B`;
}

function wrap(s: string, width: number, indent: string): string {
  const words = String(s || '').trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return '';
  let out = '';
  let lineLen = 0;
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (i > 0) {
      if (lineLen + 1 + w.length > width) {
        out += '\n' + indent;
        lineLen = 0;
      } else {
        out += ' ';
        lineLen++;
      }
    }
    out += w;
    lineLen += w.length;
  }
  return out;
}

export function renderTextReport(r: ScanReport): string {
  const lines: string[] = [];
  lines.push(`${r.tool} ${r.version} — scan report`);
  lines.push('='.repeat(60));
  lines.push('');
  lines.push('Scope (nothing outside these paths was read):');
  for (const root of r.scanned_roots || []) lines.push(`  - ${root}`);
  lines.push('');
  lines.push(`Checks:   ${(r.checks_run || []).join(', ')}`);
  lines.push(
    `Scanned:  ${r.stats.files_scanned} files in ${r.stats.dirs} directories (${humanBytes(r.stats.bytes_read)}) in ${r.duration_ms}ms`,
  );
  if (r.stats.files_skipped_too_large > 0 || r.stats.errors > 0) {
    const parts: string[] = [];
    if (r.stats.files_skipped_too_large > 0) parts.push(`${r.stats.files_skipped_too_large} over size limit`);
    if (r.stats.errors > 0) parts.push(`${r.stats.errors} unreadable`);
    lines.push(`Skipped:  ${parts.join(', ')}`);
  }
  lines.push('');

  if (!r.findings || r.findings.length === 0) {
    lines.push('No findings.');
    lines.push('');
    lines.push('A clean result means these checks found nothing, not that the');
    lines.push('files are safe. Coverage is limited to the rules listed above.');
  } else {
    const sums: string[] = [];
    for (const sev of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as Severity[]) {
      const n = r.counts_by_severity?.[sev] ?? 0;
      if (n > 0) sums.push(`${n} ${sev}`);
    }
    lines.push(`Summary: ${sums.join(', ')}`);
    lines.push('');
    lines.push('-'.repeat(60));
    lines.push('');

    let lastSev = '';
    for (const f of r.findings) {
      if (f.severity !== lastSev) {
        lines.push(`[ ${f.severity} ]\n`);
        lastSev = f.severity;
      }
      const loc = f.line ? `${f.path}:${f.line}` : f.path;
      lines.push(`  ${f.rule_id}  ${f.title}`);
      lines.push(`    ${loc}`);
      if (f.evidence) lines.push(`    evidence: ${f.evidence}`);
      if (f.detail) lines.push(`    ${wrap(f.detail, 72, '    ')}`);
      lines.push('');
    }
  }

  if (r.notes && r.notes.length > 0) {
    lines.push('-'.repeat(60));
    lines.push('Notes:');
    for (const n of r.notes) lines.push(`  - ${wrap(n, 70, '    ')}`);
  }
  return lines.join('\n') + '\n';
}
