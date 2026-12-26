import { BUILTIN_YARA_RULES_TEXT, parseYaraRulesText } from './yara-engine';

const IDB_NAME = 'starkscan_yara_db';
const IDB_STORE = 'yara';
const IDB_KEY = 'custom_rules';
const META_KEY = 'starkscan_yara_meta';

export interface YaraBundleMeta {
  count: number;
  sourceName: string;
  updatedAt: string | null;
}

export function loadYaraMeta(): YaraBundleMeta {
  try {
    const raw = localStorage.getItem(META_KEY);
    if (!raw) {
      const builtin = parseYaraRulesText(BUILTIN_YARA_RULES_TEXT);
      return { count: builtin.length, sourceName: 'Built-in Starter YARA Pack', updatedAt: null };
    }
    return JSON.parse(raw) as YaraBundleMeta;
  } catch {
    return { count: 3, sourceName: 'Built-in Starter YARA Pack', updatedAt: null };
  }
}

export function saveYaraMeta(meta: YaraBundleMeta): void {
  try {
    localStorage.setItem(META_KEY, JSON.stringify(meta));
  } catch {
    // ignore storage errors
  }
}

function openYaraDb(): Promise<IDBDatabase> {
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

export async function readActiveYaraText(): Promise<string> {
  try {
    const db = await openYaraDb();
    const custom = await new Promise<string>((resolve) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(IDB_KEY);
      req.onsuccess = () => resolve(typeof req.result === 'string' ? req.result : '');
      req.onerror = () => resolve('');
      tx.oncomplete = () => db.close();
    });
    return custom ? `${BUILTIN_YARA_RULES_TEXT}\n\n${custom}` : BUILTIN_YARA_RULES_TEXT;
  } catch {
    return BUILTIN_YARA_RULES_TEXT;
  }
}

export async function saveCustomYaraText(
  filename: string,
  rawText: string,
): Promise<{ meta: YaraBundleMeta; combinedText: string }> {
  const customRules = parseYaraRulesText(rawText);
  if (customRules.length === 0) {
    throw new Error('No valid YARA rules found in the selected .yar file.');
  }

  try {
    const db = await openYaraDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(rawText, IDB_KEY);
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
    // ignore IndexedDB error in restricted environment
  }

  const combinedText = `${BUILTIN_YARA_RULES_TEXT}\n\n${rawText}`;
  const totalCount = parseYaraRulesText(combinedText).length;
  const meta: YaraBundleMeta = {
    count: totalCount,
    sourceName: `Starter Pack + ${filename}`,
    updatedAt: new Date().toISOString(),
  };
  saveYaraMeta(meta);
  return { meta, combinedText };
}

export async function clearCustomYaraText(): Promise<{ meta: YaraBundleMeta; combinedText: string }> {
  try {
    const db = await openYaraDb();
    await new Promise<void>((resolve) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put('', IDB_KEY);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    });
  } catch {
    // ignore
  }
  const count = parseYaraRulesText(BUILTIN_YARA_RULES_TEXT).length;
  const meta: YaraBundleMeta = {
    count,
    sourceName: 'Built-in Starter YARA Pack',
    updatedAt: null,
  };
  saveYaraMeta(meta);
  return { meta, combinedText: BUILTIN_YARA_RULES_TEXT };
}
