import type { FileGroupSummary, Finding, ScanReport, Severity } from './types';

export const SEVERITY_ORDER: Record<Severity | 'CLEAN', number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
  CLEAN: 0,
};

export function formatBytes(n: number): string {
  if (!n || n < 1024) return `${n || 0} B`;
  let div = 1024;
  let exp = 0;
  for (let v = Math.floor(n / 1024); v >= 1024; v = Math.floor(v / 1024)) {
    div *= 1024;
    exp++;
  }
  const suffix = 'KMGTPE'[exp] ?? 'P';
  return `${(n / div).toFixed(1)} ${suffix}B`;
}

export function shortenMiddle(str: string, start = 18, end = 14): string {
  if (!str || str.length <= start + end + 1) return str;
  return `${str.slice(0, start)}…${str.slice(-end)}`;
}

export function filterFindings(
  findings: Finding[],
  severityFilter: string,
  query: string,
): Finding[] {
  const q = query.trim().toLowerCase();
  return findings.filter((f) => {
    if (severityFilter !== 'ALL' && f.severity !== severityFilter) {
      return false;
    }
    if (q) {
      const hay = `${f.rule_id} ${f.title} ${f.path} ${f.check} ${f.evidence ?? ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function summarizeFiles(report: ScanReport | null): FileGroupSummary[] {
  if (!report) return [];
  const map = new Map<string, FileGroupSummary>();

  for (const sf of report.scanned_files || []) {
    map.set(sf.path, {
      path: sf.path,
      bytes: sf.bytes,
      skipped: Boolean(sf.skipped),
      findingsCount: 0,
      highestSeverity: 'CLEAN',
      rules: [],
    });
  }

  for (const f of report.findings) {
    let entry = map.get(f.path);
    if (!entry) {
      entry = {
        path: f.path,
        bytes: 0,
        skipped: false,
        findingsCount: 0,
        highestSeverity: 'CLEAN',
        rules: [],
      };
      map.set(f.path, entry);
    }
    entry.findingsCount += 1;
    if (!entry.rules.includes(f.rule_id)) {
      entry.rules.push(f.rule_id);
    }
    if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[entry.highestSeverity]) {
      entry.highestSeverity = f.severity;
    }
  }

  return [...map.values()].sort((a, b) => {
    const diff = SEVERITY_ORDER[b.highestSeverity] - SEVERITY_ORDER[a.highestSeverity];
    if (diff !== 0) return diff;
    if (b.findingsCount !== a.findingsCount) return b.findingsCount - a.findingsCount;
    return a.path.localeCompare(b.path);
  });
}

export function filterFiles(files: FileGroupSummary[], query: string): FileGroupSummary[] {
  const q = query.trim().toLowerCase();
  if (!q) return files;
  return files.filter(
    (f) => f.path.toLowerCase().includes(q) || f.rules.some((r) => r.toLowerCase().includes(q)),
  );
}

export async function computeSha256HexFromBytes(bytes: Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API is unavailable in this environment');
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const buf = await subtle.digest('SHA-256', copy.buffer);
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function formatHashListEntry(sha256: string, label: string): string {
  const cleanHash = sha256.trim().toLowerCase();
  const cleanLabel = label.trim().replace(/\s+/g, ' ') || 'custom-entry';
  return `${cleanHash}  ${cleanLabel}`;
}

export function severityBadgeClass(sev: Severity | 'CLEAN'): string {
  switch (sev) {
    case 'CRITICAL':
      return 'bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/25';
    case 'HIGH':
      return 'bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/25';
    case 'MEDIUM':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/25';
    case 'LOW':
      return 'bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/25';
    case 'INFO':
      return 'bg-slate-500/15 text-slate-600 dark:text-slate-400 border-slate-500/25';
    case 'CLEAN':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/25';
  }
}
