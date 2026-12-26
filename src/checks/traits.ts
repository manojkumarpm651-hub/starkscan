import path from 'node:path';
import { Finding, Severity, makeFinding } from '../finding.js';
import { ScanFile } from '../scan.js';
import { executableKind } from './utils.js';

const DANGEROUS_EXTS = new Set([
  '.exe',
  '.scr',
  '.bat',
  '.cmd',
  '.com',
  '.pif',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.wsf',
  '.wsh',
  '.hta',
  '.ps1',
  '.jar',
  '.msi',
  '.lnk',
  '.reg',
  '.dll',
  '.cpl',
]);

const HARMLESS_LOOKING_EXTS = new Set([
  '.pdf',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.txt',
  '.csv',
  '.rtf',
  '.jpg',
  '.jpeg',
  '.png',
  '.gif',
  '.bmp',
  '.mp3',
  '.mp4',
  '.avi',
  '.log',
  '.md',
  '.json',
  '.xml',
  '.html',
]);

const DOUBLE_EXT =
  /\.(pdf|docx?|xlsx?|pptx?|txt|csv|rtf|jpe?g|png|gif|bmp|mp[34]|avi|log|zip|rar)\.(exe|scr|bat|cmd|com|pif|vbs|vbe|jse?|wsf|wsh|hta|ps1|jar|msi|lnk|reg)$/i;

const BIDI_CONTROLS = [
  '\u202A',
  '\u202B',
  '\u202C',
  '\u202D',
  '\u202E',
  '\u2066',
  '\u2067',
  '\u2068',
  '\u2069',
  '\u200F',
  '\u200E',
];

export class TraitsCheck {
  readonly id = 'traits';
  readonly name = 'Disguised filenames, extension/content mismatches, and misleading file shapes';

  inspect(f: ScanFile, emit: (fd: Finding) => void): void {
    const name = path.basename(f.real);
    const ext = f.ext();

    this.checkDoubleExtension(f, name, emit);
    this.checkBidiOverride(f, name, emit);
    this.checkTrailingSpace(f, name, ext, emit);
    this.checkContentMismatch(f, ext, emit);
    this.checkHidden(f, name, emit);
    this.checkShortcut(f, ext, emit);
    this.checkStreams(f, emit);
  }

  private checkDoubleExtension(f: ScanFile, name: string, emit: (fd: Finding) => void): void {
    if (!DOUBLE_EXT.test(name)) return;
    emit(
      makeFinding({
        rule_id: 'TRT001',
        check: this.id,
        severity: Severity.High,
        title: 'Executable disguised with a double extension',
        detail:
          'Windows hides known extensions by default, so this displays as a document while remaining executable. Treat it as hostile unless you can account for it.',
        path: f.disp,
        evidence: name,
      }),
    );
  }

  private checkBidiOverride(f: ScanFile, name: string, emit: (fd: Finding) => void): void {
    for (const r of BIDI_CONTROLS) {
      if (!name.includes(r)) continue;
      emit(
        makeFinding({
          rule_id: 'TRT002',
          check: this.id,
          severity: Severity.High,
          title: 'Filename contains a bidirectional override character',
          detail:
            'An invisible control character reverses how the rest of the name is displayed, which is used to make executables look like documents. There is no legitimate reason for one here.',
          path: f.disp,
          evidence: name,
        }),
      );
      return;
    }
  }

  private checkTrailingSpace(
    f: ScanFile,
    name: string,
    ext: string,
    emit: (fd: Finding) => void,
  ): void {
    if (!DANGEROUS_EXTS.has(ext)) return;
    const stem = name.slice(0, name.length - ext.length);
    if (!stem.endsWith('  ')) return;
    emit(
      makeFinding({
        rule_id: 'TRT003',
        check: this.id,
        severity: Severity.Medium,
        title: 'Executable filename padded with spaces',
        detail:
          'Padding pushes the real extension out of view in narrow file listings and dialogs.',
        path: f.disp,
        evidence: name.replaceAll(' ', '·'),
      }),
    );
  }

  private checkContentMismatch(f: ScanFile, ext: string, emit: (fd: Finding) => void): void {
    const header = f.header(512);
    if (!header || header.length < 4) return;

    const kind = executableKind(header);
    if (kind && HARMLESS_LOOKING_EXTS.has(ext)) {
      emit(
        makeFinding({
          rule_id: 'TRT004',
          check: this.id,
          severity: Severity.High,
          title: 'File contents are executable but the extension says otherwise',
          detail: `The name claims ${ext} but the file begins with ${kind} headers. Renaming an executable is a common way to slip it past filters.`,
          path: f.disp,
          evidence: kind,
        }),
      );
      return;
    }

    if (ext === '.pdf' && !header.subarray(0, 4).equals(Buffer.from('%PDF'))) {
      emit(
        makeFinding({
          rule_id: 'TRT005',
          check: this.id,
          severity: Severity.Medium,
          title: 'File named .pdf does not begin with a PDF header',
          detail:
            'This may simply be a truncated or corrupted download, but confirm what it actually is before opening it.',
          path: f.disp,
        }),
      );
    }
  }

  private checkStreams(f: ScanFile, emit: (fd: Finding) => void): void {
    for (const s of f.streams()) {
      if (s.name.toLowerCase() === 'zone.identifier') continue;
      const sev = s.size > 4096 ? Severity.High : Severity.Medium;
      emit(
        makeFinding({
          rule_id: 'TRT008',
          check: this.id,
          severity: sev,
          title: 'File carries a hidden alternate data stream',
          detail: `Alternate streams are invisible to directory listings and do not change the reported file size, which makes them a long-standing place to stash payloads. Inspect it with: more < "${f.disp}:${s.name}"`,
          path: f.disp,
          evidence: `${s.name} (${s.size} bytes)`,
        }),
      );
    }
  }

  private checkHidden(f: ScanFile, name: string, emit: (fd: Finding) => void): void {
    const dotfile = name.startsWith('.') && name !== '.' && name !== '..';
    if (!f.hidden() && !dotfile) return;
    const hdr = f.header(512);
    const kind = hdr ? executableKind(hdr) : '';
    if (!kind && !DANGEROUS_EXTS.has(f.ext())) return;
    emit(
      makeFinding({
        rule_id: 'TRT006',
        check: this.id,
        severity: Severity.Medium,
        title: 'Hidden executable file',
        detail:
          'The file is marked hidden and is executable. Hiding is how dropped payloads stay out of casual view.',
        path: f.disp,
        evidence: name,
      }),
    );
  }

  private checkShortcut(f: ScanFile, ext: string, emit: (fd: Finding) => void): void {
    if (ext !== '.lnk') return;
    const content = f.content();
    if (!content) return;
    const needles = [
      'powershell',
      'cmd.exe',
      'mshta',
      'wscript',
      'cscript',
      'rundll32',
      'certutil',
    ];
    const lowStr = content.toString('latin1').toLowerCase();
    const stripped = lowStr.replaceAll('\0', '');
    for (const n of needles) {
      if (!lowStr.includes(n) && !stripped.includes(n)) continue;
      emit(
        makeFinding({
          rule_id: 'TRT007',
          check: this.id,
          severity: Severity.High,
          title: 'Shortcut launches a command interpreter',
          detail:
            'A .lnk that invokes an interpreter is a launcher, not a shortcut to a document. Inspect its target before double-clicking.',
          path: f.disp,
          evidence: n,
        }),
      );
      return;
    }
  }
}
