const FEED_URL =
  'https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt';
const PROVIDER_NAME = 'Open Threat Feed (romainmarcoux/malicious-hash)';
const MAX_HASH_ENTRIES = 50_000;
const CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour

export interface ThreatDefinitionsPayload {
  ok: true;
  provider: string;
  version: string;
  updatedAt: string;
  count: number;
  hashesText: string;
}

let cachedPayload: { fetchedAt: number; data: ThreatDefinitionsPayload } | null = null;

export function parseRawSha256Feed(
  rawText: string,
  provider: string,
  maxEntries = MAX_HASH_ENTRIES,
): ThreatDefinitionsPayload {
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

  if (validLines.length === 0) {
    throw new Error('Downloaded threat feed contained zero valid SHA-256 hashes.');
  }

  const now = new Date();
  const version = now.toISOString().slice(0, 10);
  const header = [
    `# starkscan Threat Definitions`,
    `# Provider: ${provider}`,
    `# Updated: ${now.toISOString()} | Signatures: ${validLines.length}`,
  ];

  return {
    ok: true,
    provider,
    version,
    updatedAt: now.toISOString(),
    count: validLines.length,
    hashesText: `${header.join('\n')}\n${validLines.join('\n')}\n`,
  };
}

export async function fetchLatestThreatDefinitions(): Promise<ThreatDefinitionsPayload> {
  if (cachedPayload && Date.now() - cachedPayload.fetchedAt < CACHE_TTL_MS) {
    return cachedPayload.data;
  }

  const res = await fetch(FEED_URL, {
    headers: {
      'User-Agent': 'starkscan-definitions-updater/1.0',
      Accept: 'text/plain',
    },
    signal: AbortSignal.timeout(15_000),
  });

  if (!res.ok) {
    throw new Error(`Threat feed returned HTTP ${res.status}`);
  }

  const rawText = await res.text();
  const parsed = parseRawSha256Feed(rawText, PROVIDER_NAME, MAX_HASH_ENTRIES);
  cachedPayload = { fetchedAt: Date.now(), data: parsed };
  return parsed;
}
