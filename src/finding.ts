export enum Severity {
  Info = 0,
  Low = 1,
  Medium = 2,
  High = 3,
  Critical = 4,
}

export type SeverityName = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

const SEVERITY_NAMES: Record<Severity, SeverityName> = {
  [Severity.Info]: 'INFO',
  [Severity.Low]: 'LOW',
  [Severity.Medium]: 'MEDIUM',
  [Severity.High]: 'HIGH',
  [Severity.Critical]: 'CRITICAL',
};

export function severityString(s: Severity): SeverityName {
  return SEVERITY_NAMES[s] ?? 'INFO';
}

export function parseSeverity(raw: string): Severity {
  switch (raw.trim().toUpperCase()) {
    case 'INFO':
      return Severity.Info;
    case 'LOW':
      return Severity.Low;
    case 'MEDIUM':
      return Severity.Medium;
    case 'HIGH':
      return Severity.High;
    case 'CRITICAL':
      return Severity.Critical;
    default:
      throw new Error(
        `unknown severity ${JSON.stringify(raw)} (want info, low, medium, high, or critical)`,
      );
  }
}

export interface Finding {
  rule_id: string;
  check: string;
  severity: SeverityName;
  severityRank?: number;
  title: string;
  detail?: string;
  path: string;
  line?: number;
  evidence?: string;
}

export function makeFinding(opts: {
  rule_id: string;
  check: string;
  severity: Severity;
  title: string;
  detail?: string;
  path: string;
  line?: number;
  evidence?: string;
}): Finding {
  const f: Finding = {
    rule_id: opts.rule_id,
    check: opts.check,
    severity: severityString(opts.severity),
    title: opts.title,
    path: opts.path,
  };
  if (opts.detail) f.detail = opts.detail;
  if (opts.line && opts.line > 0) f.line = opts.line;
  if (opts.evidence) f.evidence = opts.evidence;
  return f;
}

/**
 * Redact masks the middle of a secret so reports can show enough to locate the
 * value without reprinting a live credential into logs, terminals, or CI output.
 */
export function redact(s: string): string {
  let trimmed = s.trim();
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

/**
 * Truncate shortens free-form evidence (never secret material) for display.
 */
export function truncate(s: string, max: number): string {
  const cleaned = s.trim().replaceAll('\n', ' ').replaceAll('\r', '');
  if (cleaned.length <= max) {
    return cleaned;
  }
  return cleaned.slice(0, max) + '…';
}
