const TOKEN_PREFIX = 'sha256p:';

export function isCloudPathToken(value: string): boolean {
  return /^sha256p:[0-9a-f]{24}$/.test(String(value || '').trim());
}

function normalizePathForToken(rawPath: string): string {
  return String(rawPath || '').trim().replaceAll('\\', '/');
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Generates a deterministic per-user salted SHA-256 token for a local file or root path
 * so Firestore stores zero readable folder names, project titles, or filenames.
 */
export async function pseudonymizePathForCloud(uid: string, rawPath: string): Promise<string> {
  const trimmed = String(rawPath || '').trim();
  if (!trimmed) return `${TOKEN_PREFIX}${'0'.repeat(24)}`;
  if (isCloudPathToken(trimmed)) return trimmed;
  const normalized = normalizePathForToken(trimmed);
  const hex = await sha256Hex(`starkscan:v1:${uid}:${normalized}`);
  return `${TOKEN_PREFIX}${hex.slice(0, 24)}`;
}

export async function pseudonymizePathsForCloud(
  uid: string,
  paths: string[],
  limitCount = 50,
): Promise<string[]> {
  const unique = new Set<string>();
  for (const raw of paths) {
    if (!raw || !raw.trim()) continue;
    unique.add(await pseudonymizePathForCloud(uid, raw));
    if (unique.size >= limitCount) break;
  }
  return [...unique];
}

export async function buildPathTokenMap(
  uid: string,
  paths: Iterable<string>,
): Promise<Map<string, string>> {
  const map = new Map<string, string>();
  for (const raw of paths) {
    if (!raw || map.has(raw)) continue;
    map.set(raw, await pseudonymizePathForCloud(uid, raw));
  }
  return map;
}

export function sanitizeReasonForCloud(ruleId: string): string {
  const safeRule = String(ruleId || 'SEC000')
    .toUpperCase()
    .replace(/[^A-Z0-9_-]/g, '')
    .slice(0, 32);
  return `Suppressed ${safeRule || 'SEC000'} (local path redacted)`;
}

export function formatDisplayPath(rawOrToken: string): string {
  if (isCloudPathToken(rawOrToken)) {
    return `Protected target (${rawOrToken.slice(0, 16)}…)`;
  }
  return rawOrToken;
}
