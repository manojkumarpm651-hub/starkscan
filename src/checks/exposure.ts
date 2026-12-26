import path from 'node:path';
import { Finding, Severity, makeFinding } from '../finding.js';
import { ScanFile } from '../scan.js';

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

export class ExposureCheck {
  readonly id = 'exposure';
  readonly name = 'Key files, credential stores, git secrets, and overly permissive file modes';

  inspect(f: ScanFile, emit: (fd: Finding) => void): void {
    const name = f.name();
    const ext = f.ext();

    this.checkKeyFile(f, ext, emit);
    this.checkCredentialFile(f, name, emit);
    this.checkEnvFile(f, name, emit);
    this.checkGitExposure(f, emit);
    this.checkBackupOfConfig(f, name, emit);
    this.checkPermissions(f, emit);
  }

  private checkKeyFile(f: ScanFile, ext: string, emit: (fd: Finding) => void): void {
    const desc = KEY_FILE_EXTS[ext];
    if (!desc) return;
    const hasPrivate = f.text().includes('PRIVATE KEY');
    let sev = Severity.Medium;
    let detail =
      'Confirm whether this holds private key material and whether it belongs in a working folder.';
    if (hasPrivate || ext === '.pfx' || ext === '.p12' || ext === '.ppk') {
      sev = Severity.High;
      detail =
        'Private key material in a working folder is easy to copy, sync, or commit by accident. Move it to a key store.';
    }
    emit(
      makeFinding({
        rule_id: 'EXP001',
        check: this.id,
        severity: sev,
        title: 'Key or certificate file present',
        detail,
        path: f.disp,
        evidence: desc,
      }),
    );
  }

  private checkCredentialFile(f: ScanFile, name: string, emit: (fd: Finding) => void): void {
    let desc = CREDENTIAL_FILES[name];
    if (!desc && name.startsWith('id_') && f.ext() === '') {
      desc = 'SSH private key';
    }
    if (!desc) return;
    emit(
      makeFinding({
        rule_id: 'EXP002',
        check: this.id,
        severity: Severity.High,
        title: 'Credential store in scanned folder',
        detail: `Identified as a ${desc}. Anything that reads this folder — a backup client, a sync agent, a build step — reads this too.`,
        path: f.disp,
        evidence: name,
      }),
    );
  }

  private checkEnvFile(f: ScanFile, name: string, emit: (fd: Finding) => void): void {
    if (name !== '.env' && !name.startsWith('.env.')) return;
    if (name.includes('example') || name.includes('sample') || name.includes('template')) {
      return;
    }
    emit(
      makeFinding({
        rule_id: 'EXP003',
        check: this.id,
        severity: Severity.Medium,
        title: 'Environment file present',
        detail:
          'Environment files hold live configuration secrets. Confirm this one is covered by .gitignore and excluded from backups. The secrets check reports the individual values.',
        path: f.disp,
      }),
    );
  }

  private checkGitExposure(f: ScanFile, emit: (fd: Finding) => void): void {
    const slashed = f.real.split(path.sep).join('/').toLowerCase();
    if (!slashed.includes('/.git/')) return;
    const base = f.name();
    if (base !== 'config' && base !== 'fetch_head' && base !== 'packed-refs') return;
    const str = f.textString();
    const m = GIT_CREDENTIAL_URL.exec(str);
    if (!m || m.index === undefined) return;
    emit(
      makeFinding({
        rule_id: 'EXP004',
        check: this.id,
        severity: Severity.Critical,
        title: 'Git metadata contains a remote URL with an embedded password',
        detail:
          "The credential is stored in plaintext inside the repository's own files and travels with any copy of it. Rotate it and switch the remote to SSH or a credential helper.",
        path: f.disp,
        line: f.lineAtChar(m.index),
      }),
    );
  }

  private checkBackupOfConfig(f: ScanFile, name: string, emit: (fd: Finding) => void): void {
    const matched = BACKUP_SUFFIXES.find((sfx) => name.endsWith(sfx));
    if (!matched) return;
    const stem = name.slice(0, name.length - matched.length);
    const interesting =
      stem.includes('env') ||
      stem.includes('config') ||
      stem.includes('secret') ||
      stem.includes('credential') ||
      stem.includes('settings');
    if (!interesting) return;
    emit(
      makeFinding({
        rule_id: 'EXP005',
        check: this.id,
        severity: Severity.Medium,
        title: 'Backup copy of a configuration file',
        detail:
          "Editor and tooling backups keep the original's secrets but rarely match the ignore rules that protected it. Delete it or bring it under the same rules.",
        path: f.disp,
        evidence: name,
      }),
    );
  }

  private checkPermissions(f: ScanFile, emit: (fd: Finding) => void): void {
    const p = f.perm();
    if (!p.permsSupported) return;
    const grantee = p.grantee || 'a broad group';
    if (p.worldWritable) {
      emit(
        makeFinding({
          rule_id: 'EXP006',
          check: this.id,
          severity: Severity.High,
          title: 'File is writable beyond its owner',
          detail:
            'Any account in this group can replace the file\'s contents. If anything executes or trusts the file, that is a privilege escalation path.',
          path: f.disp,
          evidence: `${grantee} has write access`,
        }),
      );
    }
    if (p.worldReadable && this.isSensitive(f)) {
      emit(
        makeFinding({
          rule_id: 'EXP007',
          check: this.id,
          severity: Severity.High,
          title: 'Sensitive file is readable beyond its owner',
          detail:
            'Restrict this file to its owner: chmod 600 on Unix, or remove the broad grant from its Security tab on Windows.',
          path: f.disp,
          evidence: `${grantee} has read access`,
        }),
      );
    }
  }

  private isSensitive(f: ScanFile): boolean {
    if (KEY_FILE_EXTS[f.ext()]) return true;
    if (CREDENTIAL_FILES[f.name()]) return true;
    return f.name().startsWith('.env');
  }
}
