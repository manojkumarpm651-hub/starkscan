import {
  type DefinitionsMeta,
  EMPTY_DEFINITIONS_META,
  SEVEN_DAYS_MS,
  parseAndValidateHashesText,
} from './definitions-logic';
import { assertSafeEgress, loadFirewallEnabled } from './firewall';

const META_STORAGE_KEY = 'starkscan_defs_meta';
const IDB_NAME = 'starkscan_defs_db';
const IDB_STORE = 'definitions';
const IDB_KEY = 'active';
const DIRECT_FEED_URL =
  'https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt';

export function loadDefinitionsMeta(): DefinitionsMeta {
  try {
    const raw = localStorage.getItem(META_STORAGE_KEY);
    if (!raw) return EMPTY_DEFINITIONS_META;
    return { ...EMPTY_DEFINITIONS_META, ...(JSON.parse(raw) as Partial<DefinitionsMeta>) };
  } catch {
    return EMPTY_DEFINITIONS_META;
  }
}

export function saveDefinitionsMeta(meta: DefinitionsMeta): void {
  try {
    localStorage.setItem(META_STORAGE_KEY, JSON.stringify(meta));
  } catch {
    // ignore storage quota errors
  }
}

function openDefsDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });
}

export async function readStoredDefinitionsText(): Promise<string> {
  try {
    const db = await openDefsDb();
    return await new Promise<string>((resolve) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const store = tx.objectStore(IDB_STORE);
      const req = store.get(IDB_KEY);
      req.onsuccess = () => resolve(typeof req.result === 'string' ? req.result : '');
      req.onerror = () => resolve('');
      tx.oncomplete = () => db.close();
    });
  } catch {
    return '';
  }
}

export async function writeStoredDefinitionsText(text: string): Promise<void> {
  try {
    const db = await openDefsDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(text, IDB_KEY);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error ?? new Error('IndexedDB write failed'));
      };
    });
  } catch {
    // ignore IndexedDB failure
  }
}

export async function clearStoredDefinitions(): Promise<DefinitionsMeta> {
  await writeStoredDefinitionsText('');
  saveDefinitionsMeta(EMPTY_DEFINITIONS_META);
  return EMPTY_DEFINITIONS_META;
}

export function snoozeDefinitionsPrompt(): DefinitionsMeta {
  const current = loadDefinitionsMeta();
  const next: DefinitionsMeta = {
    ...current,
    snoozedUntil: new Date(Date.now() + SEVEN_DAYS_MS).toISOString(),
  };
  saveDefinitionsMeta(next);
  return next;
}

export async function syncOnlineDefinitions(): Promise<{
  meta: DefinitionsMeta;
  hashesText: string;
}> {
  let provider = 'Open Threat Feed (romainmarcoux/malicious-hash)';
  let hashesText = '';
  let count = 0;
  let updatedAt = new Date().toISOString();
  let version = updatedAt.slice(0, 10);

  let serverHandled = false;
  try {
    const apiRes = await fetch('/api/definitions/latest', {
      signal: AbortSignal.timeout(18_000),
    });
    if (apiRes.ok) {
      const data = (await apiRes.json()) as {
        ok?: boolean;
        provider?: string;
        version?: string;
        updatedAt?: string;
        count?: number;
        hashesText?: string;
      };
      if (data.ok && typeof data.hashesText === 'string' && (data.count ?? 0) > 0) {
        provider = data.provider || provider;
        hashesText = data.hashesText;
        count = data.count || 0;
        updatedAt = data.updatedAt || updatedAt;
        version = data.version || version;
        serverHandled = true;
      }
    }
  } catch {
    // Fall back to direct HTTPS fetch (used inside standalone Capacitor Android APK)
  }

  if (!serverHandled) {
    assertSafeEgress(DIRECT_FEED_URL, loadFirewallEnabled());
    const directRes = await fetch(DIRECT_FEED_URL, {
      signal: AbortSignal.timeout(18_000),
    });
    if (!directRes.ok) {
      throw new Error(`Unable to fetch threat definitions (HTTP ${directRes.status})`);
    }
    const rawText = await directRes.text();
    const parsed = parseAndValidateHashesText(rawText, 50_000);
    if (parsed.count === 0) {
      throw new Error('Downloaded threat feed contained no valid SHA-256 digests.');
    }
    count = parsed.count;
    hashesText = `# starkscan Threat Definitions\n# Provider: ${provider}\n# Updated: ${updatedAt} | Signatures: ${count}\n${parsed.normalizedText}\n`;
  }

  await writeStoredDefinitionsText(hashesText);
  const meta: DefinitionsMeta = {
    updatedAt,
    lastAttemptAt: updatedAt,
    snoozedUntil: null,
    count,
    provider,
    version,
    mode: 'online-feed',
  };
  saveDefinitionsMeta(meta);
  return { meta, hashesText };
}

export async function applyOfflineDefinitionsFile(
  filename: string,
  rawText: string,
): Promise<{ meta: DefinitionsMeta; hashesText: string }> {
  const parsed = parseAndValidateHashesText(rawText, 200_000);
  if (parsed.count === 0) {
    throw new Error('Selected file has no valid 64-character SHA-256 digests.');
  }

  const now = new Date().toISOString();
  const formatted = `# starkscan Offline Threat Definitions (${filename})\n# Updated: ${now} | Signatures: ${parsed.count}\n${parsed.normalizedText}\n`;
  await writeStoredDefinitionsText(formatted);

  const meta: DefinitionsMeta = {
    updatedAt: now,
    lastAttemptAt: now,
    snoozedUntil: null,
    count: parsed.count,
    provider: `Offline file: ${filename}`,
    version: now.slice(0, 10),
    mode: 'offline-file',
  };
  saveDefinitionsMeta(meta);
  return { meta, hashesText: formatted };
}
