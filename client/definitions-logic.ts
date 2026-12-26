export const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;
export const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;

export interface DefinitionsMeta {
  updatedAt: string | null;
  lastAttemptAt: string | null;
  snoozedUntil: string | null;
  count: number;
  provider: string;
  version: string;
  mode: 'online-feed' | 'offline-file' | 'none';
}

export type FreshnessStatus = 'never-updated' | 'due-monthly' | 'fresh';

export interface FreshnessEvaluation {
  status: FreshnessStatus;
  daysAgo: number | null;
  daysRemaining: number;
  shouldPrompt: boolean;
}

export const EMPTY_DEFINITIONS_META: DefinitionsMeta = {
  updatedAt: null,
  lastAttemptAt: null,
  snoozedUntil: null,
  count: 0,
  provider: 'Not loaded',
  version: '',
  mode: 'none',
};

export function parseAndValidateHashesText(
  rawText: string,
  maxEntries = 50_000,
): { count: number; normalizedText: string } {
  const validLines: string[] = [];
  const seen = new Set<string>();

  for (const rawLine of rawText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([0-9a-fA-F]{64})(?:\s+(.*))?$/.exec(line);
    if (!match) continue;
    const hex = match[1].toLowerCase();
    if (seen.has(hex)) continue;
    seen.add(hex);
    const label = match[2]?.trim();
    validLines.push(label ? `${hex} ${label}` : `${hex} threat-feed`);
    if (validLines.length >= maxEntries) break;
  }

  return {
    count: validLines.length,
    normalizedText: validLines.join('\n'),
  };
}

export function evaluateDefinitionFreshness(
  meta: DefinitionsMeta,
  nowMs = Date.now(),
): FreshnessEvaluation {
  const snoozedMs = meta.snoozedUntil ? Date.parse(meta.snoozedUntil) : NaN;
  const isSnoozed = Number.isFinite(snoozedMs) && snoozedMs > nowMs;

  if (!meta.updatedAt) {
    return {
      status: 'never-updated',
      daysAgo: null,
      daysRemaining: 0,
      shouldPrompt: !isSnoozed,
    };
  }

  const updatedMs = Date.parse(meta.updatedAt);
  if (!Number.isFinite(updatedMs)) {
    return {
      status: 'never-updated',
      daysAgo: null,
      daysRemaining: 0,
      shouldPrompt: !isSnoozed,
    };
  }

  const ageMs = Math.max(0, nowMs - updatedMs);
  const daysAgo = Math.floor(ageMs / (24 * 60 * 60 * 1000));
  const remainingMs = Math.max(0, THIRTY_DAYS_MS - ageMs);
  const daysRemaining = Math.ceil(remainingMs / (24 * 60 * 60 * 1000));

  if (ageMs >= THIRTY_DAYS_MS) {
    return {
      status: 'due-monthly',
      daysAgo,
      daysRemaining: 0,
      shouldPrompt: !isSnoozed,
    };
  }

  return {
    status: 'fresh',
    daysAgo,
    daysRemaining,
    shouldPrompt: false,
  };
}
