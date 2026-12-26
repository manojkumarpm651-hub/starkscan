import { Finding, Severity, SeverityName, parseSeverity } from './finding.js';
import { ScanStats } from './scan.js';

export interface Report {
  tool: string;
  version: string;
  started_at: string;
  duration_ms: number;
  scanned_roots: string[];
  checks_run: string[];
  stats: ScanStats;
  findings: Finding[];
  notes?: string[];
  counts_by_severity: Record<string, number>;
}

const SEV_RANK: Record<SeverityName, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export function finalizeReport(r: Report): Report {
  r.findings.sort((a, b) => {
    const sa = SEV_RANK[a.severity] ?? 0;
    const sb = SEV_RANK[b.severity] ?? 0;
    if (sa !== sb) return sb - sa;
    if (a.path !== b.path) return a.path < b.path ? -1 : 1;
    const la = a.line ?? 0;
    const lb = b.line ?? 0;
    if (la !== lb) return la - lb;
    if (a.rule_id !== b.rule_id) return a.rule_id < b.rule_id ? -1 : 1;
    return 0;
  });

  const counts: Record<string, number> = {};
  for (const f of r.findings) {
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  }
  r.counts_by_severity = counts;
  return r;
}

export function countAtOrAbove(r: Report, min: Severity): number {
  let n = 0;
  for (const f of r.findings) {
    if (parseSeverity(f.severity) >= min) {
      n++;
    }
  }
  return n;
}

function humanBytes(n: number): string {
  const unit = 1024;
  if (n < unit) return `${n} B`;
  let div = unit;
  let exp = 0;
  for (let v = Math.floor(n / unit); v >= unit; v = Math.floor(v / unit)) {
    div *= unit;
    exp++;
  }
  const suffix = 'KMGTPE'[exp] ?? 'P';
  return `${(n / div).toFixed(1)} ${suffix}B`;
}

function wrap(s: string, width: number, indent: string): string {
  const words = s.trim().split(/\s+/).filter(Boolean);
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

export function renderTextReport(r: Report): string {
  const lines: string[] = [];
  lines.push(`${r.tool} ${r.version} — scan report`);
  lines.push('='.repeat(60));
  lines.push('');
  lines.push('Scope (nothing outside these paths was read):');
  for (const root of r.scanned_roots) {
    lines.push(`  - ${root}`);
  }
  lines.push('');
  lines.push(`Checks:   ${r.checks_run.join(', ')}`);
  lines.push(
    `Scanned:  ${r.stats.files_scanned} files in ${r.stats.dirs} directories (${humanBytes(r.stats.bytes_read)}) in ${r.duration_ms}ms`,
  );

  if (
    r.stats.files_skipped_too_large > 0 ||
    r.stats.paths_blocked_out_of_scope > 0 ||
    r.stats.errors > 0
  ) {
    const parts: string[] = [];
    if (r.stats.files_skipped_too_large > 0) {
      parts.push(`${r.stats.files_skipped_too_large} over size limit`);
    }
    if (r.stats.paths_blocked_out_of_scope > 0) {
      parts.push(`${r.stats.paths_blocked_out_of_scope} links pointing outside the scope`);
    }
    if (r.stats.errors > 0) {
      parts.push(`${r.stats.errors} unreadable`);
    }
    lines.push(`Skipped:  ${parts.join(', ')}`);
  }
  lines.push('');

  const writeNotes = () => {
    if (!r.notes || r.notes.length === 0) return;
    lines.push('-'.repeat(60));
    lines.push('Notes:');
    for (const n of r.notes) {
      lines.push(`  - ${wrap(n, 70, '    ')}`);
    }
  };

  if (r.findings.length === 0) {
    lines.push('No findings.');
    lines.push('');
    lines.push('A clean result means these checks found nothing, not that the');
    lines.push('files are safe. Coverage is limited to the rules listed above.');
    writeNotes();
    return lines.join('\n') + '\n';
  }

  const order: SeverityName[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const sums: string[] = [];
  for (const sev of order) {
    const n = r.counts_by_severity[sev] ?? 0;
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
    const loc = f.line && f.line > 0 ? `${f.path}:${f.line}` : f.path;
    lines.push(`  ${f.rule_id}  ${f.title}`);
    lines.push(`    ${loc}`);
    if (f.evidence) {
      lines.push(`    evidence: ${f.evidence}`);
    }
    if (f.detail) {
      lines.push(`    ${wrap(f.detail, 72, '    ')}`);
    }
    lines.push('');
  }

  writeNotes();
  return lines.join('\n') + '\n';
}
