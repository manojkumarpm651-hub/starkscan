import { unzipSync } from 'fflate';
import type { ClientFirewallLimits } from './firewall';
import type { Finding, IgnoreRule, ScanReport, Severity } from './types';

export interface EntropyMatch {
  start: number;
  end: number;
  value: string;
  entropy: number;
}

const ENTROPY_ASSIGN_RE =
  /(?:secret|token|key|password|passwd|auth|bearer|credential|signature|salt|hash)[a-zA-Z0-9_.\-]{0,30}\s*[:=]\s*["'`]([^\s"'`]{20,160})["'`]/gi;

const ENTROPY_PLACEHOLDERS = [
  'example', 'changeme', 'placeholder', 'your_', 'yourkey', 'dummy',
  'sample', 'redacted', 'xxxxx', 'notreal', 'abcdef', '123456',
];

export function computeShannonEntropy(input: string): number {
  if (!input) return 0;
  const bytes = new TextEncoder().encode(input);
  const counts = new Float64Array(256);
  for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c === 0) continue;
    const p = c / bytes.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function findHighEntropySecretMatches(text: string, minEntropy = 4.2): EntropyMatch[] {
  const matches: EntropyMatch[] = [];
  if (!text) return matches;

  ENTROPY_ASSIGN_RE.lastIndex = 0;
  for (const m of text.matchAll(ENTROPY_ASSIGN_RE)) {
    const value = m[1];
    if (!value || value.length < 20) continue;
    const low = value.toLowerCase();
    if (ENTROPY_PLACEHOLDERS.some((p) => low.includes(p))) continue;
    const uniqChars = new Set(low).size;
    if (uniqChars < 8) continue;

    const entropy = computeShannonEntropy(value);
    if (entropy < minEntropy) continue;

    const fullIdx = m.index ?? 0;
    const relValIdx = m[0].indexOf(value);
    const start = fullIdx + (relValIdx >= 0 ? relValIdx : 0);
    const end = start + value.length;
    matches.push({ start, end, value, entropy });
    if (matches.length >= 15) break;
  }

  return matches;
}

export interface SafeArchiveResult {
  entries: Array<{ name: string; bytes: Uint8Array }>;
  blockedReason: string | null;
}

export function inspectArchiveBytesSafely(
  archiveBytes: Uint8Array,
  limits: ClientFirewallLimits,
): SafeArchiveResult {
  if (archiveBytes.length < 4) {
    return { entries: [], blockedReason: null };
  }

  // Enforce ZIP magic PK\x03\x04 or PK\x05\x06
  if (archiveBytes[0] !== 0x50 || archiveBytes[1] !== 0x4b) {
    return { entries: [], blockedReason: null };
  }

  let totalEntries = 0;
  let totalUncompressed = 0;
  let limitBreach: string | null = null;

  try {
    const decoded = unzipSync(archiveBytes, {
      filter(file) {
        totalEntries += 1;
        if (totalEntries > limits.maxArchiveEntries) {
          limitBreach = `Archive exceeds firewall limit of ${limits.maxArchiveEntries} entries.`;
          return false;
        }
        const rawUncompressed = Number(file.originalSize || 0);
        totalUncompressed += rawUncompressed;
        if (totalUncompressed > limits.maxArchiveUncompressedBytes) {
          limitBreach = `Archive uncompressed size exceeds ${(limits.maxArchiveUncompressedBytes / (1024 * 1024)).toFixed(0)} MB limit.`;
          return false;
        }
        // Check individual entry compression ratio when size is substantial
        if (file.size > 0 && rawUncompressed > 1024 * 1024) {
          const ratio = rawUncompressed / file.size;
          if (ratio > limits.maxCompressionRatio) {
            limitBreach = `Archive entry "${file.name}" compression ratio (${Math.round(ratio)}:1) exceeds ${limits.maxCompressionRatio}:1 limit.`;
            return false;
          }
        }
        return !file.name.endsWith('/');
      },
    });

    if (limitBreach) {
      return { entries: [], blockedReason: limitBreach };
    }

    const entries: Array<{ name: string; bytes: Uint8Array }> = [];
    let actualTotal = 0;
    for (const [rawName, bytes] of Object.entries(decoded)) {
      if (rawName.includes('..') || rawName.includes('\0')) {
        return {
          entries: [],
          blockedReason: `Archive contains unsafe traversal filename "${rawName}".`,
        };
      }
      actualTotal += bytes.length;
      if (actualTotal > limits.maxArchiveUncompressedBytes) {
        return {
          entries: [],
          blockedReason: `Archive expanded payload exceeds ${(limits.maxArchiveUncompressedBytes / (1024 * 1024)).toFixed(0)} MB firewall limit.`,
        };
      }
      if (archiveBytes.length > 0 && actualTotal > 1024 * 1024) {
        const ratio = actualTotal / archiveBytes.length;
        if (ratio > limits.maxCompressionRatio) {
          return {
            entries: [],
            blockedReason: `Archive overall compression ratio (${Math.round(ratio)}:1) exceeds ${limits.maxCompressionRatio}:1 zip-bomb limit.`,
          };
        }
      }
      entries.push({ name: rawName, bytes });
    }

    return { entries, blockedReason: null };
  } catch {
    return { entries: [], blockedReason: limitBreach };
  }
}

export function buildFindingFingerprint(f: Pick<Finding, 'rule_id' | 'path' | 'line'>): string {
  return `${f.rule_id}::${f.path}::${f.line ?? 0}`;
}

export function filterIgnoredFindings(
  findings: Finding[],
  ignores: IgnoreRule[],
  pathTokenMap?: Map<string, string>,
): { kept: Finding[]; suppressedCount: number } {
  if (!ignores || ignores.length === 0) {
    return { kept: findings, suppressedCount: 0 };
  }
  const ignoreSet = new Set(
    ignores.map((i) => `${i.ruleId.trim().toUpperCase()}::${i.path.trim()}`),
  );
  const kept: Finding[] = [];
  let suppressedCount = 0;

  for (const f of findings) {
    const ruleUpper = f.rule_id.trim().toUpperCase();
    const rawKey = `${ruleUpper}::${f.path.trim()}`;
    const mappedToken = pathTokenMap?.get(f.path.trim());
    const tokenKey = mappedToken ? `${ruleUpper}::${mappedToken}` : null;
    if (ignoreSet.has(rawKey) || (tokenKey !== null && ignoreSet.has(tokenKey))) {
      suppressedCount++;
    } else {
      kept.push(f);
    }
  }
  return { kept, suppressedCount };
}

export interface ScanDiffSummary {
  newCount: number;
  resolvedCount: number;
  unchangedCount: number;
  newIds: Set<string>;
}

export function diffFindingsAgainstPrevious(
  currentFindings: Finding[],
  previousFingerprints: string[],
): ScanDiffSummary {
  const prevSet = new Set(previousFingerprints);
  const currSet = new Set<string>();
  const newIds = new Set<string>();
  let unchangedCount = 0;

  for (const f of currentFindings) {
    const fp = buildFindingFingerprint(f);
    currSet.add(fp);
    if (prevSet.has(fp)) {
      unchangedCount++;
    } else {
      newIds.add(f.id);
    }
  }

  let resolvedCount = 0;
  for (const prevFp of prevSet) {
    if (!currSet.has(prevFp)) resolvedCount++;
  }

  return {
    newCount: newIds.size,
    resolvedCount,
    unchangedCount,
    newIds,
  };
}

function sarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
  if (sev === 'MEDIUM') return 'warning';
  return 'note';
}

export function renderSarifReport(report: ScanReport): string {
  const ruleMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      defaultConfiguration: { level: 'error' | 'warning' | 'note' };
    }
  >();

  for (const f of report.findings) {
    if (!ruleMap.has(f.rule_id)) {
      ruleMap.set(f.rule_id, {
        id: f.rule_id,
        name: f.title,
        shortDescription: { text: f.title },
        defaultConfiguration: { level: sarifLevel(f.severity) },
      });
    }
  }

  const sarif = {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: report.tool || 'starkscan',
            version: report.version || '1.0.0',
            informationUri: 'https://github.com/oasis-tcs/sarif-spec',
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.rule_id,
          level: sarifLevel(f.severity),
          message: {
            text: `${f.title}: ${f.detail}${f.evidence ? ` (Evidence: ${f.evidence})` : ''}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.path.replaceAll('\\', '/'),
                },
                region: {
                  startLine: Math.max(1, f.line || 1),
                },
              },
            },
          ],
          properties: {
            severity: f.severity,
            check: f.check,
            ...(f.evidence ? { redactedEvidence: f.evidence } : {}),
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
