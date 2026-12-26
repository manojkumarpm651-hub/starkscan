import { initializeApp } from 'firebase/app';
import {
  GoogleAuthProvider,
  type User,
  getAuth,
  onAuthStateChanged,
  signInWithPopup,
  signOut,
} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  getFirestore,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';
import {
  pseudonymizePathForCloud,
  pseudonymizePathsForCloud,
  sanitizeReasonForCloud,
} from './cloud-privacy';
import type { CheckId, CloudUserProfile, IgnoreRule, ScanHistoryEntry } from './types';

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);

const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null,
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email,
        })) || [],
    },
    operationType,
    path,
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection(): Promise<void> {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

void testConnection();

export function subscribeAuth(cb: (user: User | null) => void): () => void {
  return onAuthStateChanged(auth, cb);
}

export async function signInWithGoogle(): Promise<User> {
  const cred = await signInWithPopup(auth, googleProvider);
  return cred.user;
}

export async function signOutGoogle(): Promise<void> {
  await signOut(auth);
}

const VALID_CHECKS = new Set<CheckId>(['secrets', 'malware', 'traits', 'exposure', 'dependencies']);

function sanitizeChecks(checks: CheckId[]): CheckId[] {
  const filtered = checks.filter((c) => VALID_CHECKS.has(c)).slice(0, 5);
  return filtered.length > 0 ? filtered : ['secrets'];
}

function sanitizeWatchlist(list: string[]): string[] {
  return list
    .map((item) => String(item || '').slice(0, 400))
    .filter(Boolean)
    .slice(0, 50);
}

export async function loadOrInitCloudProfile(
  user: User,
  localDefaults: Omit<CloudUserProfile, 'uid' | 'email' | 'displayName'>,
): Promise<CloudUserProfile> {
  const path = `users/${user.uid}`;
  const ref = doc(db, 'users', user.uid);

  let snap;
  try {
    snap = await getDoc(ref);
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }

  if (snap.exists()) {
    const data = snap.data() as Partial<CloudUserProfile>;
    return {
      uid: user.uid,
      email: data.email || user.email || '',
      displayName: data.displayName || user.displayName || undefined,
      preset: data.preset || localDefaults.preset,
      minSeverity: data.minSeverity || localDefaults.minSeverity,
      maxFileMB:
        typeof data.maxFileMB === 'number'
          ? Math.min(4096, Math.max(1, data.maxFileMB))
          : localDefaults.maxFileMB,
      excludePatterns:
        typeof data.excludePatterns === 'string'
          ? data.excludePatterns.slice(0, 500)
          : localDefaults.excludePatterns,
      enabledChecks: Array.isArray(data.enabledChecks)
        ? sanitizeChecks(data.enabledChecks)
        : localDefaults.enabledChecks,
      firewallEnabled:
        typeof data.firewallEnabled === 'boolean'
          ? data.firewallEnabled
          : localDefaults.firewallEnabled,
      scanArchives:
        typeof data.scanArchives === 'boolean'
          ? data.scanArchives
          : localDefaults.scanArchives,
      entropyEnabled:
        typeof data.entropyEnabled === 'boolean'
          ? data.entropyEnabled
          : localDefaults.entropyEnabled,
      proMode:
        typeof data.proMode === 'boolean'
          ? data.proMode
          : Boolean(localDefaults.proMode),
      watchlist: Array.isArray(data.watchlist)
        ? sanitizeWatchlist(data.watchlist)
        : localDefaults.watchlist,
    };
  }

  const email = (user.email || '').slice(0, 254);
  if (!email) {
    throw new Error('Google account has no verified email address available.');
  }

  const hashedWatchlist = await pseudonymizePathsForCloud(
    user.uid,
    sanitizeWatchlist(localDefaults.watchlist),
    50,
  );

  const initialDoc: Record<string, unknown> = {
    uid: user.uid,
    email,
    preset: localDefaults.preset,
    minSeverity: localDefaults.minSeverity,
    maxFileMB: Math.min(4096, Math.max(1, Number(localDefaults.maxFileMB) || 32)),
    excludePatterns: String(localDefaults.excludePatterns || '').slice(0, 500),
    enabledChecks: sanitizeChecks(localDefaults.enabledChecks),
    firewallEnabled: Boolean(localDefaults.firewallEnabled),
    scanArchives: Boolean(localDefaults.scanArchives),
    entropyEnabled: Boolean(localDefaults.entropyEnabled),
    proMode: Boolean(localDefaults.proMode),
    watchlist: hashedWatchlist,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };
  if (user.displayName && user.displayName.trim()) {
    initialDoc.displayName = user.displayName.trim().slice(0, 120);
  }

  try {
    await setDoc(ref, initialDoc);
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }

  return {
    uid: user.uid,
    email,
    displayName: user.displayName || undefined,
    preset: localDefaults.preset,
    minSeverity: localDefaults.minSeverity,
    maxFileMB: Number(initialDoc.maxFileMB),
    excludePatterns: String(initialDoc.excludePatterns),
    enabledChecks: initialDoc.enabledChecks as CheckId[],
    firewallEnabled: Boolean(initialDoc.firewallEnabled),
    scanArchives: Boolean(initialDoc.scanArchives),
    entropyEnabled: Boolean(initialDoc.entropyEnabled),
    proMode: Boolean(initialDoc.proMode),
    watchlist: hashedWatchlist,
  };
}

export async function saveCloudProfile(
  user: User,
  prefs: Omit<CloudUserProfile, 'uid' | 'email' | 'displayName'>,
): Promise<void> {
  const path = `users/${user.uid}`;
  const ref = doc(db, 'users', user.uid);
  const hashedWatchlist = await pseudonymizePathsForCloud(
    user.uid,
    sanitizeWatchlist(prefs.watchlist),
    50,
  );
  const updatePayload: Record<string, unknown> = {
    email: (user.email || '').slice(0, 254),
    preset: prefs.preset,
    minSeverity: prefs.minSeverity,
    maxFileMB: Math.min(4096, Math.max(1, Number(prefs.maxFileMB) || 32)),
    excludePatterns: String(prefs.excludePatterns || '').slice(0, 500),
    enabledChecks: sanitizeChecks(prefs.enabledChecks),
    firewallEnabled: Boolean(prefs.firewallEnabled),
    scanArchives: Boolean(prefs.scanArchives),
    entropyEnabled: Boolean(prefs.entropyEnabled),
    proMode: Boolean(prefs.proMode),
    watchlist: hashedWatchlist,
    updatedAt: serverTimestamp(),
  };
  if (user.displayName && user.displayName.trim()) {
    updatePayload.displayName = user.displayName.trim().slice(0, 120);
  }

  try {
    await updateDoc(ref, updatePayload);
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function loadCloudIgnoreRules(uid: string): Promise<IgnoreRule[]> {
  const colPath = `users/${uid}/ignores`;
  try {
    const q = query(
      collection(db, 'users', uid, 'ignores'),
      where('ownerId', '==', uid),
      limit(50),
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        ownerId: String(data.ownerId || uid),
        ruleId: String(data.ruleId || ''),
        path: String(data.path || ''),
        reason: typeof data.reason === 'string' ? data.reason : undefined,
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, colPath);
  }
}

export async function addCloudIgnoreRule(
  uid: string,
  rule: Omit<IgnoreRule, 'ownerId' | 'createdAt'>,
): Promise<void> {
  const safeId = rule.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 120) || `ig_${Date.now()}`;
  const docPath = `users/${uid}/ignores/${safeId}`;
  const safeRuleId = rule.ruleId.toUpperCase().replace(/[^A-Z0-9_-]/g, '').slice(0, 32) || 'SEC000';
  const hashedPath = await pseudonymizePathForCloud(uid, rule.path);
  const payload: Record<string, unknown> = {
    ownerId: uid,
    ruleId: safeRuleId,
    path: hashedPath,
    reason: sanitizeReasonForCloud(safeRuleId),
    createdAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'users', uid, 'ignores', safeId), payload);
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, docPath);
  }
}

export async function deleteCloudIgnoreRule(uid: string, ignoreId: string): Promise<void> {
  const docPath = `users/${uid}/ignores/${ignoreId}`;
  try {
    await deleteDoc(doc(db, 'users', uid, 'ignores', ignoreId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, docPath);
  }
}

export async function loadCloudScanHistory(uid: string): Promise<ScanHistoryEntry[]> {
  const colPath = `users/${uid}/scanHistory`;
  try {
    const q = query(
      collection(db, 'users', uid, 'scanHistory'),
      where('ownerId', '==', uid),
      limit(30),
    );
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: d.id,
          ownerId: String(data.ownerId || uid),
          startedAt: String(data.startedAt || ''),
          durationMs: Number(data.durationMs || 0),
          filesScanned: Number(data.filesScanned || 0),
          findingsCount: Number(data.findingsCount || 0),
          criticalCount: Number(data.criticalCount || 0),
          highCount: Number(data.highCount || 0),
          mediumCount: Number(data.mediumCount || 0),
          lowCount: Number(data.lowCount || 0),
          scannedRoots: Array.isArray(data.scannedRoots)
            ? data.scannedRoots.map(String)
            : [],
        } satisfies ScanHistoryEntry;
      })
      .sort((a, b) => (a.startedAt < b.startedAt ? 1 : -1));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, colPath);
  }
}

export async function saveCloudScanHistory(
  uid: string,
  entry: ScanHistoryEntry,
): Promise<void> {
  const safeId = entry.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 120) || `scan_${Date.now()}`;
  const docPath = `users/${uid}/scanHistory/${safeId}`;
  const hashedRoots = await pseudonymizePathsForCloud(uid, entry.scannedRoots || [], 20);
  const payload = {
    ownerId: uid,
    startedAt: String(entry.startedAt).slice(0, 64),
    durationMs: Math.min(86_400_000, Math.max(0, Math.round(entry.durationMs))),
    filesScanned: Math.min(1_000_000, Math.max(0, Math.round(entry.filesScanned))),
    findingsCount: Math.min(100_000, Math.max(0, Math.round(entry.findingsCount))),
    criticalCount: Math.min(100_000, Math.max(0, Math.round(entry.criticalCount))),
    highCount: Math.min(100_000, Math.max(0, Math.round(entry.highCount))),
    mediumCount: Math.min(100_000, Math.max(0, Math.round(entry.mediumCount))),
    lowCount: Math.min(100_000, Math.max(0, Math.round(entry.lowCount))),
    scannedRoots: hashedRoots,
    createdAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'users', uid, 'scanHistory', safeId), payload);
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, docPath);
  }
}
