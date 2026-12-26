import type { User } from 'firebase/auth';
import {
  Database,
  FileText,
  HelpCircle,
  MonitorDown,
  PanelLeftClose,
  PanelLeftOpen,
  Pause,
  Play,
  ScanSearch,
  Search,
  Settings,
  Shield,
  Star,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { buildPathTokenMap, formatDisplayPath } from './cloud-privacy';
import { CommandPalette } from './components/CommandPalette';
import { DefinitionsPage } from './components/DefinitionsPage';
import { DownloadsPage } from './components/DownloadsPage';
import { FileDetailView } from './components/FileDetailView';
import { FindingDetailView } from './components/FindingDetailView';
import { HelpPage } from './components/HelpPage';
import { ResultsPage } from './components/ResultsPage';
import { ScannerPage } from './components/ScannerPage';
import { SettingsPage } from './components/SettingsPage';
import { type DesktopStatusInfo, WindowsSetupView } from './components/WindowsSetupView';
import { type DefinitionsMeta, evaluateDefinitionFreshness } from './definitions-logic';
import {
  applyOfflineDefinitionsFile,
  clearStoredDefinitions,
  loadDefinitionsMeta,
  readStoredDefinitionsText,
  snoozeDefinitionsPrompt,
  syncOnlineDefinitions,
  writeStoredDefinitionsText,
} from './definitions-store';
import {
  addCloudIgnoreRule,
  deleteCloudIgnoreRule,
  loadCloudIgnoreRules,
  loadCloudScanHistory,
  loadOrInitCloudProfile,
  saveCloudProfile,
  saveCloudScanHistory,
  signInWithGoogle,
  signOutGoogle,
  subscribeAuth,
} from './firebase';
import {
  type ClientFirewallEvent,
  clearClientFirewallEvents,
  loadClientFirewallEvents,
  loadFirewallEnabled,
  saveFirewallEnabled,
} from './firewall';
import { renderCycloneDxSbom, renderSarifReport, renderTextReport, runLocalScan } from './scanner';
import {
  buildFindingFingerprint,
  diffFindingsAgainstPrevious,
  filterIgnoredFindings,
} from './scanner-addons';
import {
  clearCustomYaraText,
  loadYaraMeta,
  readActiveYaraText,
  saveCustomYaraText,
  type YaraBundleMeta,
} from './yara-store';
import type {
  ActiveRoute,
  CheckId,
  FileSystemDirectoryHandleLike,
  FileSystemFileHandleLike,
  Finding,
  IgnoreRule,
  MinSeverity,
  ResultViewTab,
  ScanHistoryEntry,
  ScanPreset,
  ScanReport,
  ScanTarget,
  Severity,
  ViewMode,
} from './types';
import {
  filterFiles,
  filterFindings,
  shortenMiddle,
  summarizeFiles,
} from './utils';

interface BeforeInstallPromptEvent extends Event {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

declare global {
  interface Window {
    showDirectoryPicker?: (opts?: { mode?: 'read' }) => Promise<FileSystemDirectoryHandleLike>;
    showOpenFilePicker?: (opts?: { multiple?: boolean }) => Promise<FileSystemFileHandleLike[]>;
  }
}

type TopPage = 'scanner' | 'results' | 'definitions' | 'downloads' | 'settings' | 'help';

function readRouteFromHash(): ActiveRoute {
  const hash = window.location.hash.replace(/^#\/?/, '').toLowerCase();
  if (hash === 'results') return { page: 'results' };
  if (hash === 'definitions') return { page: 'definitions' };
  if (hash === 'downloads') return { page: 'downloads' };
  if (hash === 'settings') return { page: 'settings' };
  if (hash === 'help') return { page: 'help' };
  if (hash === 'setup') return { page: 'setup' };
  return { page: 'scanner' };
}

function loadJsonStorage<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function saveJsonStorage(key: string, val: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(val));
  } catch {
    // ignore storage quota errors
  }
}

export default function App() {
  // Theme (synced to <html>.classList for Tailwind v4 @custom-variant dark)
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      const saved = localStorage.getItem('starkscan-theme');
      if (saved) return saved === 'dark';
    } catch {
      // ignore storage failure
    }
    return true;
  });

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', darkMode ? '#0B0F17' : '#F8FAFC');
    }
    try {
      localStorage.setItem('starkscan-theme', darkMode ? 'dark' : 'light');
    } catch {
      // ignore storage failure
    }
  }, [darkMode]);

  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('starkscan-sidebar-collapsed') === 'true';
    } catch {
      return false;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('starkscan-sidebar-collapsed', String(sidebarCollapsed));
    } catch {
      // ignore storage failure
    }
  }, [sidebarCollapsed]);

  // Multi-page Routing (synced with URL hash for Back/Forward navigation)
  const [route, setRoute] = useState<ActiveRoute>(() => readRouteFromHash());
  const [viewMode, setViewMode] = useState<ViewMode>('human');
  const [resultTab, setResultTab] = useState<ResultViewTab>('findings');

  const navigate = useCallback((next: ActiveRoute) => {
    setRoute(next);
    if (
      next.page === 'scanner' ||
      next.page === 'results' ||
      next.page === 'definitions' ||
      next.page === 'downloads' ||
      next.page === 'settings' ||
      next.page === 'help' ||
      next.page === 'setup'
    ) {
      const targetHash = `#/${next.page}`;
      if (window.location.hash !== targetHash) {
        window.history.pushState(null, '', targetHash);
      }
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  useEffect(() => {
    const onHashChange = () => setRoute(readRouteFromHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Scanner & Security Preferences (managed in Settings, persisted locally + cloud sync when signed in)
  const [targets, setTargets] = useState<ScanTarget[]>([]);
  const [preset, setPreset] = useState<ScanPreset>(() =>
    loadJsonStorage<ScanPreset>('starkscan_preset', 'balanced'),
  );
  const [enabledChecks, setEnabledChecks] = useState<CheckId[]>(() =>
    loadJsonStorage<CheckId[]>('starkscan_checks', [
      'secrets',
      'malware',
      'traits',
      'exposure',
      'dependencies',
    ]),
  );
  const [scanArchives, setScanArchives] = useState<boolean>(() =>
    loadJsonStorage<boolean>('starkscan_scan_archives', true),
  );
  const [entropyEnabled, setEntropyEnabled] = useState<boolean>(() =>
    loadJsonStorage<boolean>('starkscan_entropy_enabled', true),
  );
  const [minSeverity, setMinSeverity] = useState<MinSeverity>(() =>
    loadJsonStorage<MinSeverity>('starkscan_min_severity', 'low'),
  );
  const [maxFileMB, setMaxFileMB] = useState<number>(() =>
    loadJsonStorage<number>('starkscan_max_mb', 32),
  );
  const [excludePatterns, setExcludePatterns] = useState<string>(() =>
    loadJsonStorage<string>('starkscan_exclude', ''),
  );
  const [firewallEnabled, setFirewallEnabled] = useState<boolean>(() => loadFirewallEnabled());
  const [proMode, setProMode] = useState<boolean>(() =>
    loadJsonStorage<boolean>('starkscan_pro_mode', false),
  );
  const [clientFirewallEvents, setClientFirewallEvents] = useState<ClientFirewallEvent[]>(() =>
    loadClientFirewallEvents(),
  );

  // Persist non-daily settings locally
  useEffect(() => {
    saveJsonStorage('starkscan_preset', preset);
    saveJsonStorage('starkscan_checks', enabledChecks);
    saveJsonStorage('starkscan_scan_archives', scanArchives);
    saveJsonStorage('starkscan_entropy_enabled', entropyEnabled);
    saveJsonStorage('starkscan_min_severity', minSeverity);
    saveJsonStorage('starkscan_max_mb', maxFileMB);
    saveJsonStorage('starkscan_exclude', excludePatterns);
    saveJsonStorage('starkscan_pro_mode', proMode);
  }, [
    preset,
    enabledChecks,
    scanArchives,
    entropyEnabled,
    minSeverity,
    maxFileMB,
    excludePatterns,
    proMode,
  ]);

  useEffect(() => {
    if (!proMode) {
      setViewMode('human');
      setResultTab((tab) => (tab === 'findings' || tab === 'files' ? tab : 'findings'));
    }
  }, [proMode]);

  // Definitions state
  const [hashesText, setHashesText] = useState<string>('');
  const [hashesFileName, setHashesFileName] = useState<string>('');
  const [defsMeta, setDefsMeta] = useState<DefinitionsMeta>(() => loadDefinitionsMeta());
  const [defsSyncing, setDefsSyncing] = useState(false);
  const [defsError, setDefsError] = useState<string | null>(null);
  const [yaraRulesText, setYaraRulesText] = useState<string>('');
  const [yaraMeta, setYaraMeta] = useState<YaraBundleMeta>(() => loadYaraMeta());

  // Scan Execution & Results
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [statusLabel, setStatusLabel] = useState('Ready to scan locally');
  const [rawReport, setRawReport] = useState<ScanReport | null>(null);
  const [previousScanFingerprints, setPreviousScanFingerprints] = useState<string[] | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  // Filters & Overlays
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [cmdOpen, setCmdOpen] = useState(false);
  const [desktopStatus, setDesktopStatus] = useState<DesktopStatusInfo | null>(null);
  const [notice, setNotice] = useState<{ title: string; message: string } | null>(null);

  // Watchlist, Ignore Rules & Scan History (local + Firestore sync when authenticated)
  const [watchlist, setWatchlist] = useState<string[]>(() =>
    loadJsonStorage<string[]>('starkscan_watchlist', []),
  );
  const [ignoreRules, setIgnoreRules] = useState<IgnoreRule[]>(() =>
    loadJsonStorage<IgnoreRule[]>('starkscan_ignores', []),
  );
  const [scanHistory, setScanHistory] = useState<ScanHistoryEntry[]>(() =>
    loadJsonStorage<ScanHistoryEntry[]>('starkscan_history', []),
  );

  useEffect(() => {
    saveJsonStorage('starkscan_watchlist', watchlist);
  }, [watchlist]);

  useEffect(() => {
    saveJsonStorage('starkscan_ignores', ignoreRules);
  }, [ignoreRules]);

  useEffect(() => {
    saveJsonStorage('starkscan_history', scanHistory);
  }, [scanHistory]);

  // Google Auth & Cloud Sync State
  const [authUser, setAuthUser] = useState<User | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [syncStatus, setSyncStatus] = useState<string | null>(null);
  const cloudHydratedRef = useRef(false);

  useEffect(() => {
    const unsub = subscribeAuth(async (user) => {
      setAuthUser(user);
      if (!user) {
        cloudHydratedRef.current = false;
        setSyncStatus(null);
        return;
      }

      setAuthBusy(true);
      setSyncStatus('Syncing cloud preferences…');
      try {
        const profile = await loadOrInitCloudProfile(user, {
          preset,
          minSeverity,
          maxFileMB,
          excludePatterns,
          enabledChecks,
          firewallEnabled,
          scanArchives,
          entropyEnabled,
          proMode,
          watchlist,
        });

        setPreset(profile.preset);
        setMinSeverity(profile.minSeverity);
        setMaxFileMB(profile.maxFileMB);
        setExcludePatterns(profile.excludePatterns);
        setEnabledChecks(profile.enabledChecks);
        setScanArchives(profile.scanArchives);
        setEntropyEnabled(profile.entropyEnabled);
        if (typeof profile.proMode === 'boolean') {
          setProMode(profile.proMode);
        }
        setWatchlist(profile.watchlist);

        if (profile.firewallEnabled !== firewallEnabled) {
          setFirewallEnabled(profile.firewallEnabled);
          saveFirewallEnabled(profile.firewallEnabled);
          fetch('/api/firewall/policy', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: profile.firewallEnabled }),
          }).catch(() => {});
        }

        const [cloudIgnores, cloudHistory] = await Promise.all([
          loadCloudIgnoreRules(user.uid),
          loadCloudScanHistory(user.uid),
        ]);

        if (cloudIgnores.length > 0) {
          setIgnoreRules(cloudIgnores);
        }
        if (cloudHistory.length > 0) {
          setScanHistory((localPrev) => {
            const mergedMap = new Map<string, ScanHistoryEntry>();
            for (const item of localPrev) mergedMap.set(item.id, item);
            for (const item of cloudHistory) {
              const existing = mergedMap.get(item.id);
              mergedMap.set(item.id, { ...item, fingerprints: existing?.fingerprints });
            }
            return [...mergedMap.values()]
              .sort((a, b) => (a.startedAt < b.startedAt ? 1 : -1))
              .slice(0, 30);
          });
        }

        cloudHydratedRef.current = true;
        setSyncStatus('Synced just now');
      } catch (err) {
        setSyncStatus(err instanceof Error ? err.message : 'Cloud sync paused');
      } finally {
        setAuthBusy(false);
      }
    });
    return unsub;
    // Run auth subscription once on mount
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Debounced preference sync to Firestore when authenticated user adjusts settings
  useEffect(() => {
    if (!authUser || !cloudHydratedRef.current) return;
    const timer = setTimeout(() => {
      saveCloudProfile(authUser, {
        preset,
        minSeverity,
        maxFileMB,
        excludePatterns,
        enabledChecks,
        firewallEnabled,
        scanArchives,
        entropyEnabled,
        proMode,
        watchlist,
      })
        .then(() => setSyncStatus(`Synced at ${new Date().toLocaleTimeString()}`))
        .catch(() => setSyncStatus('Sync retry queued'));
    }, 600);
    return () => clearTimeout(timer);
  }, [
    authUser,
    preset,
    minSeverity,
    maxFileMB,
    excludePatterns,
    enabledChecks,
    firewallEnabled,
    scanArchives,
    entropyEnabled,
    proMode,
    watchlist,
  ]);

  // Hidden file inputs
  const folderInputRef = useRef<HTMLInputElement>(null);
  const filesInputRef = useRef<HTMLInputElement>(null);
  const defsFileInputRef = useRef<HTMLInputElement>(null);

  // PWA Install, Offline & Update Lifecycle
  const [isOnline, setIsOnline] = useState(() => navigator.onLine);
  const [installPrompt, setInstallPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [waitingWorker, setWaitingWorker] = useState<ServiceWorker | null>(null);

  const isStandalone =
    window.matchMedia('(display-mode: standalone)').matches ||
    (window.navigator as Navigator & { standalone?: boolean }).standalone === true;
  const isIOS = /iphone|ipad|ipod/i.test(window.navigator.userAgent);

  useEffect(() => {
    const onBeforeInstall = (e: Event) => {
      e.preventDefault();
      setInstallPrompt(e as BeforeInstallPromptEvent);
    };
    const onInstalled = () => setInstallPrompt(null);
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);

    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    window.addEventListener('appinstalled', onInstalled);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);

    if ('serviceWorker' in navigator) {
      navigator.serviceWorker
        .register('/sw.js')
        .then((reg) => {
          if (reg.waiting) setWaitingWorker(reg.waiting);
          reg.addEventListener('updatefound', () => {
            const next = reg.installing;
            if (!next) return;
            next.addEventListener('statechange', () => {
              if (next.state === 'installed' && navigator.serviceWorker.controller) {
                setWaitingWorker(next);
              }
            });
          });
        })
        .catch(() => {});

      navigator.serviceWorker.addEventListener('controllerchange', () => {
        window.location.reload();
      });
    }

    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onInstalled);
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  // Detect Windows desktop wrapper & push initial firewall state to server
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('setup') === '1') {
      setRoute({ page: 'setup' });
    }
    fetch('/api/desktop/status')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: DesktopStatusInfo | null) => {
        if (!data) return;
        setDesktopStatus(data);
        if (data.isDesktopExe && data.mode === 'setup' && params.get('setup') !== '0') {
          setRoute({ page: 'setup' });
        }
      })
      .catch(() => {});

    fetch('/api/firewall/policy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: loadFirewallEnabled() }),
    }).catch(() => {});
  }, []);

  const handleSyncDefinitionsOnline = useCallback(async (silentOnFailure = false) => {
    setDefsSyncing(true);
    setDefsError(null);
    try {
      const { meta, hashesText: nextText } = await syncOnlineDefinitions();
      setDefsMeta(meta);
      setHashesText(nextText);
      setHashesFileName(`${meta.provider} (${meta.version})`);
      setStatusLabel(`Definitions updated (${meta.count.toLocaleString()} signatures)`);
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : 'Could not reach the online threat feed. Connect to the internet or load an offline .txt file.';
      setDefsError(msg);
      setClientFirewallEvents(loadClientFirewallEvents());
      if (!silentOnFailure) {
        setNotice({
          title: 'Offline or Feed Unreachable',
          message: `${msg}\n\nYou can load a downloaded .txt definitions file offline anytime.`,
        });
      }
    } finally {
      setDefsSyncing(false);
    }
  }, []);

  // Load cached definitions from IndexedDB & run automatic 30-day update check when online
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const [cachedText, activeYara] = await Promise.all([
        readStoredDefinitionsText(),
        readActiveYaraText(),
      ]);
      if (cancelled) return;
      setYaraRulesText(activeYara);
      setYaraMeta(loadYaraMeta());
      const meta = loadDefinitionsMeta();
      setDefsMeta(meta);
      if (cachedText) {
        setHashesText(cachedText);
        setHashesFileName(
          meta.provider ? `${meta.provider} (${meta.version || 'cached'})` : 'cached-definitions.txt',
        );
      }

      const freshness = evaluateDefinitionFreshness(meta, Date.now());
      if (
        (freshness.status === 'never-updated' || freshness.status === 'due-monthly') &&
        navigator.onLine
      ) {
        await handleSyncDefinitionsOnline(true);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [handleSyncDefinitionsOnline]);

  // Keyboard shortcuts (Cmd/Ctrl+K and Escape)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
        setNotice(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const [activePathTokenMap, setActivePathTokenMap] = useState<Map<string, string>>(() => new Map());

  useEffect(() => {
    let cancelled = false;
    if (!authUser?.uid || !rawReport) {
      setActivePathTokenMap(new Map());
      return;
    }
    const uniquePaths = new Set<string>();
    for (const f of rawReport.findings) uniquePaths.add(f.path);
    for (const sf of rawReport.scanned_files) uniquePaths.add(sf.path);
    buildPathTokenMap(authUser.uid, uniquePaths)
      .then((map) => {
        if (!cancelled) setActivePathTokenMap(map);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [authUser?.uid, rawReport]);

  // Effective report after applying Ignore / False-Positive rules (local or privacy-hashed cloud tokens)
  const { effectiveReport, suppressedCount } = useMemo(() => {
    if (!rawReport) return { effectiveReport: null as ScanReport | null, suppressedCount: 0 };
    const { kept, suppressedCount: ignored } = filterIgnoredFindings(
      rawReport.findings,
      ignoreRules,
      activePathTokenMap,
    );
    const counts: Partial<Record<Severity, number>> = {};
    for (const f of kept) {
      counts[f.severity] = (counts[f.severity] ?? 0) + 1;
    }
    return {
      suppressedCount: ignored,
      effectiveReport: {
        ...rawReport,
        findings: kept,
        counts_by_severity: counts,
      },
    };
  }, [rawReport, ignoreRules, activePathTokenMap]);

  const allFindings = useMemo(() => effectiveReport?.findings ?? [], [effectiveReport]);
  const visibleFindings = useMemo(
    () => filterFindings(allFindings, severityFilter, searchQuery),
    [allFindings, severityFilter, searchQuery],
  );
  const allFiles = useMemo(() => summarizeFiles(effectiveReport), [effectiveReport]);
  const visibleFiles = useMemo(
    () => filterFiles(allFiles, searchQuery),
    [allFiles, searchQuery],
  );

  const scanDiff = useMemo(() => {
    if (!effectiveReport || !previousScanFingerprints) return null;
    return diffFindingsAgainstPrevious(effectiveReport.findings, previousScanFingerprints);
  }, [effectiveReport, previousScanFingerprints]);

  const reportJsonText = useMemo(
    () =>
      effectiveReport
        ? JSON.stringify(effectiveReport, null, 2)
        : '// Run a scan to inspect the full JSON report.',
    [effectiveReport],
  );
  const reportPlainText = useMemo(
    () =>
      effectiveReport
        ? renderTextReport(effectiveReport)
        : '# Run a scan to generate the plain-text security audit report.',
    [effectiveReport],
  );
  const reportSarifText = useMemo(
    () =>
      effectiveReport
        ? renderSarifReport(effectiveReport)
        : '// Run a scan to generate an OASIS SARIF v2.1.0 report.',
    [effectiveReport],
  );
  const reportSbomText = useMemo(
    () =>
      effectiveReport
        ? renderCycloneDxSbom(effectiveReport.sbom_components || [], {
            toolName: effectiveReport.tool,
            toolVersion: effectiveReport.version,
            timestamp: effectiveReport.started_at,
          })
        : '// Run a scan on a project with manifests (package.json, requirements.txt, go.mod, Cargo.toml) to export a CycloneDX v1.5 SBOM.',
    [effectiveReport],
  );

  // Handlers
  const handleApplyPreset = (nextPreset: ScanPreset) => {
    setPreset(nextPreset);
    if (nextPreset === 'balanced') {
      setEnabledChecks(['secrets', 'malware', 'traits', 'exposure', 'dependencies']);
      setScanArchives(true);
      setEntropyEnabled(true);
      setMinSeverity('low');
      setMaxFileMB(32);
    } else if (nextPreset === 'developer') {
      setEnabledChecks(['secrets', 'exposure', 'dependencies']);
      setScanArchives(false);
      setEntropyEnabled(true);
      setMinSeverity('low');
      setExcludePatterns((prev) => prev.trim() || 'node_modules, dist, .git, coverage');
      setMaxFileMB(16);
    } else if (nextPreset === 'triage') {
      setEnabledChecks(['secrets', 'malware', 'traits', 'exposure', 'dependencies']);
      setScanArchives(true);
      setEntropyEnabled(true);
      setMinSeverity('medium');
      setMaxFileMB(64);
    }
  };

  const handleChangeFirewallEnabled = async (enabled: boolean) => {
    setFirewallEnabled(enabled);
    saveFirewallEnabled(enabled);
    try {
      await fetch('/api/firewall/policy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled }),
      });
    } catch {
      // ignore offline
    }
  };

  const handleIgnoreFinding = async (finding: Finding) => {
    const id = `ig_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const newRule: IgnoreRule = {
      id,
      ownerId: authUser?.uid,
      ruleId: finding.rule_id,
      path: finding.path,
      reason: `Suppressed ${finding.rule_id} on ${shortenMiddle(finding.path, 16, 16)}`,
    };
    setIgnoreRules((prev) => {
      if (prev.some((r) => r.ruleId === finding.rule_id && r.path === finding.path)) return prev;
      return [newRule, ...prev].slice(0, 50);
    });
    if (authUser) {
      try {
        await addCloudIgnoreRule(authUser.uid, newRule);
      } catch {
        // already stored locally
      }
    }
    navigate({ page: 'results' });
  };

  const handleDeleteIgnoreRule = async (id: string) => {
    setIgnoreRules((prev) => prev.filter((r) => r.id !== id));
    if (authUser) {
      try {
        await deleteCloudIgnoreRule(authUser.uid, id);
      } catch {
        // ignore offline
      }
    }
  };

  const handleSignInGoogle = async () => {
    setAuthBusy(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      setNotice({
        title: 'Google Sign-In Failed',
        message: err instanceof Error ? err.message : 'Sign-in was cancelled or blocked.',
      });
      setAuthBusy(false);
    }
  };

  const handleSignOutGoogle = async () => {
    setAuthBusy(true);
    try {
      await signOutGoogle();
      setSyncStatus(null);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSyncNow = async () => {
    if (!authUser) return;
    setAuthBusy(true);
    try {
      await saveCloudProfile(authUser, {
        preset,
        minSeverity,
        maxFileMB,
        excludePatterns,
        enabledChecks,
        firewallEnabled,
        scanArchives,
        entropyEnabled,
        proMode,
        watchlist,
      });
      setSyncStatus(`Synced at ${new Date().toLocaleTimeString()}`);
    } catch (err) {
      setSyncStatus(err instanceof Error ? err.message : 'Sync failed');
    } finally {
      setAuthBusy(false);
    }
  };

  const handlePickFolder = async () => {
    if (typeof window.showDirectoryPicker === 'function') {
      try {
        const handle = await window.showDirectoryPicker({ mode: 'read' });
        setTargets((prev) => {
          if (prev.some((t) => t.type === 'fs-dir' && t.label === handle.name)) return prev;
          return [
            ...prev,
            { id: `dir-${Date.now()}-${handle.name}`, type: 'fs-dir', label: handle.name, handle },
          ];
        });
        navigate({ page: 'scanner' });
        return;
      } catch (err) {
        if ((err as Error)?.name === 'AbortError') return;
      }
    }
    if (folderInputRef.current) {
      folderInputRef.current.value = '';
      folderInputRef.current.click();
    }
  };

  const handlePickFiles = async () => {
    if (typeof window.showOpenFilePicker === 'function') {
      try {
        const handles = await window.showOpenFilePicker({ multiple: true });
        setTargets((prev) => {
          const next = [...prev];
          for (const handle of handles) {
            if (!next.some((t) => t.type === 'fs-file' && t.label === handle.name)) {
              next.push({
                id: `file-${Date.now()}-${handle.name}`,
                type: 'fs-file',
                label: handle.name,
                handle,
              });
            }
          }
          return next;
        });
        navigate({ page: 'scanner' });
        return;
      } catch (err) {
        if ((err as Error)?.name === 'AbortError') return;
      }
    }
    if (filesInputRef.current) {
      filesInputRef.current.value = '';
      filesInputRef.current.click();
    }
  };

  const addBrowserFiles = (fileList: FileList | null, isFolder: boolean) => {
    if (!fileList || fileList.length === 0) return;
    const files = [...fileList];
    const firstRel = files[0].webkitRelativePath || files[0].name;
    const label = isFolder
      ? `${firstRel.split('/')[0]} (${files.length} files)`
      : `${files.length} file(s): ${files
          .map((f) => f.name)
          .slice(0, 2)
          .join(', ')}${files.length > 2 ? '…' : ''}`;
    setTargets((prev) => [
      ...prev,
      { id: `browser-${Date.now()}-${Math.random()}`, type: 'browser-files', label, files },
    ]);
  };

  const toggleCheck = (id: CheckId) => {
    setEnabledChecks((prev) => {
      if (prev.includes(id)) {
        return prev.length > 1 ? prev.filter((c) => c !== id) : prev;
      }
      return [...prev, id];
    });
  };

  const toggleWatchlist = (targetPath: string) => {
    setWatchlist((prev) =>
      prev.includes(targetPath)
        ? prev.filter((p) => p !== targetPath)
        : [targetPath, ...prev].slice(0, 50),
    );
  };

  const downloadFile = (filename: string, content: string, mimeType: string) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleRunScan = async () => {
    if (targets.length === 0) {
      navigate({ page: 'scanner' });
      setNotice({
        title: 'No scan targets selected',
        message: 'Add at least one local folder or file to inspect before running a scan.',
      });
      return;
    }
    if (enabledChecks.length === 0) {
      setNotice({
        title: 'No detection engines enabled',
        message: 'Enable at least one check engine inside Settings -> Scanner & UI.',
      });
      return;
    }

    const controller = new AbortController();
    abortRef.current = controller;
    setScanning(true);
    setScanProgress(0);
    setStatusLabel('Scanning local targets…');

    try {
      const nextReport = await runLocalScan({
        targets,
        checks: enabledChecks,
        minSeverity,
        maxFileMB: Math.max(1, maxFileMB),
        exclude: excludePatterns,
        hashesText,
        yaraRulesText: yaraRulesText || undefined,
        scanArchives,
        entropyEnabled,
        firewallEnabled,
        signal: controller.signal,
        onProgress: (count) => {
          setScanProgress(count);
        },
      });

      const prevFps =
        scanHistory.find((h) => Array.isArray(h.fingerprints))?.fingerprints ?? null;
      setPreviousScanFingerprints(prevFps);

      const scanTokenMap = authUser?.uid
        ? await buildPathTokenMap(
            authUser.uid,
            nextReport.findings.map((f) => f.path),
          )
        : undefined;
      const filtered = filterIgnoredFindings(nextReport.findings, ignoreRules, scanTokenMap).kept;
      const historyEntry: ScanHistoryEntry = {
        id: `scan_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
        ownerId: authUser?.uid,
        startedAt: nextReport.started_at,
        durationMs: nextReport.duration_ms,
        filesScanned: nextReport.stats.files_scanned,
        findingsCount: filtered.length,
        criticalCount: filtered.filter((f) => f.severity === 'CRITICAL').length,
        highCount: filtered.filter((f) => f.severity === 'HIGH').length,
        mediumCount: filtered.filter((f) => f.severity === 'MEDIUM').length,
        lowCount: filtered.filter((f) => f.severity === 'LOW').length,
        scannedRoots: nextReport.scanned_roots.slice(0, 20),
        fingerprints: filtered.map((f) => buildFindingFingerprint(f)).slice(0, 500),
      };

      setScanHistory((prev) => [historyEntry, ...prev].slice(0, 30));
      if (authUser) {
        saveCloudScanHistory(authUser.uid, historyEntry).catch(() => {});
      }

      setClientFirewallEvents(loadClientFirewallEvents());
      setRawReport(nextReport);
      setStatusLabel(`Completed in ${nextReport.duration_ms}ms`);
      setResultTab('findings');
      navigate({ page: 'results' });
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') {
        setStatusLabel('Scan cancelled');
      } else {
        setStatusLabel('Scan error');
        setNotice({
          title: 'Scan error',
          message: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      setScanning(false);
      abortRef.current = null;
    }
  };

  const handleCancelScan = () => {
    abortRef.current?.abort();
  };

  const handleInstallClick = async () => {
    if (installPrompt) {
      try {
        await installPrompt.prompt();
        await installPrompt.userChoice;
      } catch {
        // ignore dismissal
      }
      setInstallPrompt(null);
    } else if (isIOS) {
      setNotice({
        title: 'Install on iOS / iPadOS',
        message:
          'In Safari, tap the Share button at the bottom of the screen, then tap "Add to Home Screen" for full offline access.',
      });
    }
  };

  // Semantic colors (60-30-10 neutral slate palette)
  const bg = darkMode ? 'bg-[#0B0F17] text-slate-100' : 'bg-[#F8FAFC] text-slate-900';
  const sidebarCls = darkMode
    ? 'bg-[#0E131D] border-slate-800/90 text-slate-100'
    : 'bg-white border-slate-200 text-slate-900';
  const headerCls = darkMode
    ? 'bg-[#0B0F17]/90 border-slate-800/90'
    : 'bg-[#F8FAFC]/90 border-slate-200';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-600';
  const hoverNav = darkMode
    ? 'hover:bg-slate-800/60 hover:text-slate-100'
    : 'hover:bg-slate-100 hover:text-slate-900';
  const card = darkMode
    ? 'bg-[#111827] border-slate-800 text-slate-100'
    : 'bg-white border-slate-200 text-slate-900';
  const divider = darkMode ? 'border-slate-800' : 'border-slate-200';

  const activeFinding =
    route.page === 'finding' ? allFindings.find((f) => f.id === route.id) : undefined;
  const activeFileSummary =
    route.page === 'file' ? allFiles.find((f) => f.path === route.path) : undefined;
  const activeFileFindings =
    route.page === 'file' ? allFindings.filter((f) => f.path === route.path) : [];

  const freshness = evaluateDefinitionFreshness(defsMeta);

  const navItems: Array<{
    id: TopPage;
    label: string;
    icon: typeof ScanSearch;
    meta?: string;
  }> = [
    {
      id: 'scanner',
      label: 'Scanner',
      icon: ScanSearch,
      meta: targets.length > 0 ? String(targets.length) : undefined,
    },
    {
      id: 'results',
      label: 'Results',
      icon: FileText,
      meta: effectiveReport ? String(effectiveReport.findings.length) : undefined,
    },
    {
      id: 'definitions',
      label: 'Definitions',
      icon: Database,
      meta: freshness.shouldPrompt ? 'Due' : undefined,
    },
    {
      id: 'downloads',
      label: 'Downloads',
      icon: MonitorDown,
    },
    {
      id: 'settings',
      label: 'Settings',
      icon: Settings,
      meta: !firewallEnabled ? 'FW Off' : undefined,
    },
    {
      id: 'help',
      label: 'Help',
      icon: HelpCircle,
    },
  ];

  const activeNavId: TopPage | null =
    route.page === 'finding' || route.page === 'file'
      ? 'results'
      : route.page === 'setup'
        ? 'downloads'
        : route.page;

  const pageTitle =
    route.page === 'scanner'
      ? 'Scanner'
      : route.page === 'results'
        ? 'Results'
        : route.page === 'definitions'
          ? 'Definitions & Hash Tool'
          : route.page === 'downloads'
            ? 'Offline Downloads'
            : route.page === 'settings'
              ? 'Settings, Firewall & Compliance'
              : route.page === 'help'
                ? 'Help & Rule Documentation'
                : route.page === 'setup'
                  ? 'Downloads / Windows Setup'
                  : route.page === 'finding'
                    ? `Results / ${activeFinding?.rule_id || 'Finding'}`
                    : `Results / ${shortenMiddle(route.path, 14, 14)}`;

  return (
    <div className={`min-h-screen flex ${bg}`}>
      {/* Desktop Left Sidebar */}
      <aside
        aria-label="Primary navigation"
        className={`hidden md:flex print:hidden shrink-0 flex-col border-r sticky top-0 h-screen transition-[width] duration-150 ${
          sidebarCollapsed ? 'w-16' : 'w-60'
        } ${sidebarCls}`}
      >
        <div
          className={`h-14 flex items-center border-b ${divider} ${
            sidebarCollapsed ? 'justify-center px-2' : 'justify-between px-5'
          }`}
        >
          <button
            type="button"
            onClick={() => navigate({ page: 'scanner' })}
            title="starkscan"
            aria-label="starkscan"
            className="flex items-center gap-2.5 font-semibold tracking-tight text-base whitespace-nowrap shrink-0"
          >
            <span className="w-7 h-7 rounded-lg bg-indigo-600 flex items-center justify-center text-white shrink-0">
              <Shield className="w-4 h-4" />
            </span>
            {!sidebarCollapsed && <span>starkscan</span>}
          </button>
        </div>

        <nav className="flex-1 p-2.5 space-y-1 overflow-y-auto overflow-x-hidden">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeNavId === item.id;
            const tooltip = item.meta ? `${item.label} (${item.meta})` : item.label;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate({ page: item.id })}
                aria-current={active ? 'page' : undefined}
                aria-label={tooltip}
                title={sidebarCollapsed ? tooltip : undefined}
                className={`w-full flex items-center rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                  sidebarCollapsed ? 'justify-center px-0 py-2.5' : 'justify-between gap-2 px-3 py-2.5'
                } ${
                  active
                    ? darkMode
                      ? 'bg-indigo-600/15 text-indigo-400'
                      : 'bg-indigo-50 text-indigo-600'
                    : `${subtle} ${hoverNav}`
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className="w-4 h-4 shrink-0" />
                  {!sidebarCollapsed && <span>{item.label}</span>}
                </span>
                {!sidebarCollapsed && item.meta && (
                  <span
                    className={`text-xs font-mono tabular-nums ${
                      item.meta === 'Due' || item.meta === 'FW Off'
                        ? 'text-amber-500 font-semibold'
                        : subtle
                    }`}
                  >
                    {item.meta}
                  </span>
                )}
              </button>
            );
          })}

          {watchlist.length > 0 && (
            <div className={`pt-3 mt-3 border-t space-y-1 ${divider}`}>
              {!sidebarCollapsed && (
                <div className={`px-3 py-1 text-xs font-medium ${subtle}`}>Watchlist</div>
              )}
              {watchlist.slice(0, 4).map((path) => {
                const display = formatDisplayPath(path);
                return (
                  <button
                    key={path}
                    type="button"
                    onClick={() => {
                      setViewMode('human');
                      navigate({ page: 'file', path });
                    }}
                    aria-label={display}
                    title={sidebarCollapsed ? display : undefined}
                    className={`w-full flex items-center rounded-lg text-xs font-mono ${
                      sidebarCollapsed ? 'justify-center px-0 py-2.5' : 'gap-2 px-3 py-2'
                    } ${subtle} ${hoverNav}`}
                  >
                    <Star className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                    {!sidebarCollapsed && (
                      <span className="truncate">{shortenMiddle(display, 8, 10)}</span>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </nav>

        <div className={`p-2.5 border-t space-y-1 ${divider}`}>
          <button
            type="button"
            onClick={() => setCmdOpen(true)}
            aria-label="Quick Jump"
            title={sidebarCollapsed ? 'Quick Jump (⌘K)' : undefined}
            className={`w-full flex items-center rounded-lg text-xs font-medium whitespace-nowrap ${
              sidebarCollapsed ? 'justify-center px-0 py-2.5' : 'justify-between px-3 py-2'
            } ${subtle} ${hoverNav}`}
          >
            <span className="flex items-center gap-2">
              <Search className="w-3.5 h-3.5 shrink-0" />
              {!sidebarCollapsed && <span>Quick Jump</span>}
            </span>
            {!sidebarCollapsed && <kbd className="font-mono text-[11px]">⌘K</kbd>}
          </button>

          <button
            type="button"
            onClick={() => setSidebarCollapsed((c) => !c)}
            aria-expanded={!sidebarCollapsed}
            aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className={`w-full flex items-center rounded-lg text-xs font-medium whitespace-nowrap ${
              sidebarCollapsed ? 'justify-center px-0 py-2.5' : 'justify-between px-3 py-2'
            } ${subtle} ${hoverNav}`}
          >
            <span className="flex items-center gap-2">
              {sidebarCollapsed ? (
                <PanelLeftOpen className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <PanelLeftClose className="w-3.5 h-3.5 shrink-0" />
              )}
              {!sidebarCollapsed && <span>Collapse sidebar</span>}
            </span>
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean Minimal Top Bar */}
        <header className={`sticky top-0 z-30 h-14 border-b backdrop-blur-md print:hidden ${headerCls}`}>
          <div className="max-w-5xl mx-auto h-full px-4 sm:px-6 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => navigate({ page: 'scanner' })}
                className="md:hidden flex items-center gap-2 font-semibold text-sm whitespace-nowrap shrink-0"
              >
                <span className="w-6 h-6 rounded-md bg-indigo-600 flex items-center justify-center text-white">
                  <Shield className="w-3.5 h-3.5" />
                </span>
                <span>starkscan</span>
              </button>
              <span className="hidden md:inline text-sm font-medium truncate">{pageTitle}</span>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {waitingWorker && (
                <button
                  type="button"
                  onClick={() => waitingWorker.postMessage({ type: 'SKIP_WAITING' })}
                  className="px-3 py-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-emerald-500 text-xs font-medium whitespace-nowrap shrink-0"
                >
                  Update App
                </button>
              )}

              <button
                type="button"
                onClick={() => setCmdOpen(true)}
                aria-label="Quick Jump"
                className={`md:hidden p-2 rounded-lg border ${card}`}
              >
                <Search className="w-4 h-4" />
              </button>

              {scanning ? (
                <button
                  type="button"
                  onClick={handleCancelScan}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold whitespace-nowrap shrink-0"
                >
                  <Pause className="w-3.5 h-3.5" />
                  <span className="tabular-nums">Cancel ({scanProgress})</span>
                </button>
              ) : (
                <button
                  type="button"
                  id="btn-run-scan"
                  onClick={handleRunScan}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>Run Scan</span>
                </button>
              )}
            </div>
          </div>
        </header>

        {/* Mobile Page Navigation Strip (inline, non-sticky) */}
        <nav
          aria-label="Mobile page navigation"
          className={`md:hidden print:hidden border-b px-2 py-1.5 flex items-center gap-1 overflow-x-auto ${divider}`}
        >
          {navItems.map((item) => {
            const active = activeNavId === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate({ page: item.id })}
                className={`px-3 py-2 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 ${
                  active ? 'bg-indigo-600 text-white' : subtle
                }`}
              >
                {item.label}
                {item.meta ? ` (${item.meta})` : ''}
              </button>
            );
          })}
        </nav>

        {/* Hidden Native Pickers */}
        <input
          ref={folderInputRef}
          id="input-local-folder"
          type="file"
          multiple
          webkitdirectory=""
          className="hidden"
          onChange={(e) => addBrowserFiles(e.target.files, true)}
        />
        <input
          ref={filesInputRef}
          id="input-local-files"
          type="file"
          multiple
          className="hidden"
          onChange={(e) => addBrowserFiles(e.target.files, false)}
        />
        <input
          ref={defsFileInputRef}
          id="input-offline-defs"
          type="file"
          accept=".txt,.sha256,.list"
          className="hidden"
          onChange={async (e) => {
            const file = e.target.files?.[0];
            e.target.value = '';
            if (!file) return;
            try {
              const raw = await file.text();
              const { meta, hashesText: nextText } = await applyOfflineDefinitionsFile(file.name, raw);
              setDefsMeta(meta);
              setDefsError(null);
              setHashesText(nextText);
              setHashesFileName(file.name);
              setStatusLabel(`Loaded ${meta.count.toLocaleString()} offline threat signatures`);
            } catch (err) {
              setNotice({
                title: 'Invalid Definitions File',
                message: err instanceof Error ? err.message : String(err),
              });
            }
          }}
        />

        {/* Active Page Viewport */}
        <main className="flex-1 px-4 sm:px-6 py-8">
          {route.page === 'scanner' && (
            <ScannerPage
              darkMode={darkMode}
              targets={targets}
              preset={preset}
              enabledChecks={enabledChecks}
              scanArchives={scanArchives}
              firewallEnabled={firewallEnabled}
              proMode={proMode}
              scanning={scanning}
              scanProgress={scanProgress}
              statusLabel={statusLabel}
              report={effectiveReport}
              defsMeta={defsMeta}
              defsSyncing={defsSyncing}
              onPickFolder={handlePickFolder}
              onPickFiles={handlePickFiles}
              onDropFiles={(list) => addBrowserFiles(list, false)}
              onRemoveTarget={(id) =>
                setTargets((prev) => prev.filter((item) => item.id !== id))
              }
              onClearTargets={() => setTargets([])}
              onRunScan={handleRunScan}
              onCancelScan={handleCancelScan}
              onSyncDefinitionsOnline={() => handleSyncDefinitionsOnline(false)}
              onPickOfflineDefinitions={() => defsFileInputRef.current?.click()}
              onSnoozeDefinitions={() => setDefsMeta(snoozeDefinitionsPrompt())}
              onOpenSettings={() => navigate({ page: 'settings' })}
              onOpenResults={() => navigate({ page: 'results' })}
            />
          )}

          {route.page === 'results' && (
            <ResultsPage
              darkMode={darkMode}
              proMode={proMode}
              onEnableProMode={() => setProMode(true)}
              report={effectiveReport}
              visibleFindings={visibleFindings}
              visibleFiles={visibleFiles}
              suppressedCount={suppressedCount}
              scanDiff={scanDiff}
              scanHistory={scanHistory}
              severityFilter={severityFilter}
              searchQuery={searchQuery}
              activeTab={resultTab}
              reportJsonText={reportJsonText}
              reportPlainText={reportPlainText}
              reportSarifText={reportSarifText}
              reportSbomText={reportSbomText}
              onChangeTab={setResultTab}
              onChangeSeverityFilter={setSeverityFilter}
              onChangeSearchQuery={setSearchQuery}
              onSelectFinding={(id) => {
                setViewMode('human');
                navigate({ page: 'finding', id });
              }}
              onSelectFile={(path) => {
                setViewMode('human');
                navigate({ page: 'file', path });
              }}
              onGoToScanner={() => navigate({ page: 'scanner' })}
              onOpenSettings={() => navigate({ page: 'settings' })}
              onRescan={handleRunScan}
              onDownloadReport={downloadFile}
            />
          )}

          {route.page === 'definitions' && (
            <DefinitionsPage
              darkMode={darkMode}
              proMode={proMode}
              onEnableProMode={() => setProMode(true)}
              hashesText={hashesText}
              hashesFileName={hashesFileName}
              defsMeta={defsMeta}
              defsSyncing={defsSyncing}
              defsError={defsError}
              yaraMeta={yaraMeta}
              onSyncOnline={() => handleSyncDefinitionsOnline(false)}
              onExportOfflineBundle={() => {
                if (!hashesText.trim()) return;
                const stamp = new Date().toISOString().slice(0, 10);
                downloadFile(
                  `starkscan-definitions-${stamp}.txt`,
                  hashesText,
                  'text/plain;charset=utf-8',
                );
              }}
              onLoadHashesFile={async (name, text) => {
                try {
                  const { meta, hashesText: nextText } = await applyOfflineDefinitionsFile(
                    name,
                    text,
                  );
                  setDefsMeta(meta);
                  setDefsError(null);
                  setHashesFileName(name);
                  setHashesText(nextText);
                } catch (err) {
                  setNotice({
                    title: 'Invalid Definitions File',
                    message: err instanceof Error ? err.message : String(err),
                  });
                }
              }}
              onAppendHashEntry={async (entryLine) => {
                const next = hashesText.trim()
                  ? `${hashesText.trim()}\n${entryLine}`
                  : entryLine;
                setHashesText(next);
                if (!hashesFileName) setHashesFileName('custom-hashes.txt');
                await writeStoredDefinitionsText(next);
              }}
              onClearHashes={async () => {
                const cleared = await clearStoredDefinitions();
                setDefsMeta(cleared);
                setDefsError(null);
                setHashesText('');
                setHashesFileName('');
              }}
              onLoadYaraFile={async (name, text) => {
                try {
                  const { meta, combinedText } = await saveCustomYaraText(name, text);
                  setYaraMeta(meta);
                  setYaraRulesText(combinedText);
                  setStatusLabel(`Loaded ${meta.count} YARA rule(s)`);
                } catch (err) {
                  setNotice({
                    title: 'Invalid YARA Ruleset',
                    message: err instanceof Error ? err.message : String(err),
                  });
                }
              }}
              onClearYaraRules={async () => {
                const { meta, combinedText } = await clearCustomYaraText();
                setYaraMeta(meta);
                setYaraRulesText(combinedText);
                setStatusLabel(`Reset to ${meta.count} built-in YARA rules`);
              }}
            />
          )}

          {route.page === 'downloads' && (
            <DownloadsPage
              darkMode={darkMode}
              desktopStatus={desktopStatus}
              canInstallPwa={Boolean(installPrompt) || isIOS}
              isStandalone={isStandalone}
              isIOS={isIOS}
              onInstallPwa={handleInstallClick}
              onOpenSetupWizard={() => navigate({ page: 'setup' })}
            />
          )}

          {route.page === 'settings' && (
            <SettingsPage
              darkMode={darkMode}
              onToggleTheme={() => setDarkMode((d) => !d)}
              proMode={proMode}
              onToggleProMode={() => setProMode((p) => !p)}
              sidebarCollapsed={sidebarCollapsed}
              onToggleSidebarCollapsed={() => setSidebarCollapsed((c) => !c)}
              preset={preset}
              onApplyPreset={handleApplyPreset}
              enabledChecks={enabledChecks}
              onToggleCheck={toggleCheck}
              scanArchives={scanArchives}
              onToggleScanArchives={setScanArchives}
              entropyEnabled={entropyEnabled}
              onToggleEntropyEnabled={setEntropyEnabled}
              minSeverity={minSeverity}
              onChangeMinSeverity={setMinSeverity}
              maxFileMB={maxFileMB}
              onChangeMaxFileMB={setMaxFileMB}
              excludePatterns={excludePatterns}
              onChangeExcludePatterns={setExcludePatterns}
              ignoreRules={ignoreRules}
              onDeleteIgnoreRule={handleDeleteIgnoreRule}
              firewallEnabled={firewallEnabled}
              onChangeFirewallEnabled={handleChangeFirewallEnabled}
              clientFirewallEvents={clientFirewallEvents}
              onClearClientFirewallEvents={() => {
                clearClientFirewallEvents();
                setClientFirewallEvents([]);
              }}
              authUser={authUser}
              authBusy={authBusy}
              syncStatus={syncStatus}
              onSignInGoogle={handleSignInGoogle}
              onSignOutGoogle={handleSignOutGoogle}
              onSyncNow={handleSyncNow}
            />
          )}

          {route.page === 'help' && (
            <HelpPage
              darkMode={darkMode}
              proMode={proMode}
              onEnableProMode={() => setProMode(true)}
              onOpenSettings={() => navigate({ page: 'settings' })}
              onOpenScanner={() => navigate({ page: 'scanner' })}
            />
          )}

          {route.page === 'finding' && activeFinding && (
            <div className="max-w-5xl mx-auto">
              <FindingDetailView
                finding={activeFinding}
                darkMode={darkMode}
                proMode={proMode}
                viewMode={viewMode}
                isIgnored={ignoreRules.some(
                  (r) =>
                    r.ruleId === activeFinding.rule_id &&
                    (r.path === activeFinding.path ||
                      r.path === activePathTokenMap.get(activeFinding.path)),
                )}
                onChangeViewMode={setViewMode}
                onBack={() => navigate({ page: 'results' })}
                onOpenFile={(path) => {
                  setViewMode('human');
                  navigate({ page: 'file', path });
                }}
                onIgnoreFinding={handleIgnoreFinding}
              />
            </div>
          )}

          {route.page === 'file' && (
            <div className="max-w-5xl mx-auto">
              <FileDetailView
                filePath={route.path}
                fileSummary={activeFileSummary}
                findings={activeFileFindings}
                darkMode={darkMode}
                proMode={proMode}
                viewMode={viewMode}
                isStarred={
                  watchlist.includes(route.path) ||
                  watchlist.includes(activePathTokenMap.get(route.path) || '')
                }
                onChangeViewMode={setViewMode}
                onToggleWatchlist={toggleWatchlist}
                onSelectFinding={(id) => {
                  setViewMode('human');
                  navigate({ page: 'finding', id });
                }}
                onBack={() => navigate({ page: 'results' })}
              />
            </div>
          )}

          {route.page === 'setup' && (
            <WindowsSetupView
              darkMode={darkMode}
              status={desktopStatus}
              onContinueToScanner={() => navigate({ page: 'scanner' })}
            />
          )}
        </main>
      </div>

      {/* Command Palette Modal */}
      <CommandPalette
        open={cmdOpen}
        darkMode={darkMode}
        findings={allFindings}
        files={allFiles}
        onClose={() => setCmdOpen(false)}
        onSelectFinding={(id) => {
          setViewMode('human');
          navigate({ page: 'finding', id });
        }}
        onSelectFile={(path) => {
          setViewMode('human');
          navigate({ page: 'file', path });
        }}
        onPickFolder={handlePickFolder}
        onRunScan={handleRunScan}
        onOpenResults={() => navigate({ page: 'results' })}
        onOpenDefinitions={() => navigate({ page: 'definitions' })}
        onOpenDownloads={() => navigate({ page: 'downloads' })}
        onOpenSettings={() => navigate({ page: 'settings' })}
        onOpenHelp={() => navigate({ page: 'help' })}
      />

      {/* Offline Toast */}
      {!isOnline && (
        <div
          className={`fixed bottom-4 right-4 z-40 px-3.5 py-2 rounded-lg border text-xs font-medium shadow-lg ${card}`}
        >
          Offline Mode — Running locally from cache
        </div>
      )}

      {/* In-app Notice Modal */}
      {notice && (
        <div
          className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4"
          onClick={() => setNotice(null)}
          role="dialog"
          aria-modal="true"
          aria-labelledby="notice-title"
        >
          <div
            className={`w-full max-w-md rounded-xl border overflow-hidden shadow-2xl ${card}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className={`px-4 py-3 border-b flex items-center justify-between ${divider}`}>
              <span id="notice-title" className="text-sm font-semibold">
                {notice.title}
              </span>
              <button
                type="button"
                onClick={() => setNotice(null)}
                className={subtle}
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4">
              <p className={`text-sm whitespace-pre-line leading-relaxed ${subtle}`}>
                {notice.message}
              </p>
            </div>
            <div className={`px-4 py-3 border-t flex justify-end ${divider}`}>
              <button
                type="button"
                onClick={() => setNotice(null)}
                className="px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium"
              >
                OK
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
