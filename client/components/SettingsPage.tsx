import type { User } from 'firebase/auth';
import {
  AlertTriangle,
  Archive,
  Check,
  Cloud,
  FileCheck2,
  KeyRound,
  LogIn,
  LogOut,
  Moon,
  RefreshCw,
  Scale,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Sun,
  Trash2,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { formatDisplayPath } from '../cloud-privacy';
import type { ClientFirewallEvent } from '../firewall';
import type { CheckId, IgnoreRule, MinSeverity, ScanPreset } from '../types';
import { CHECK_ENGINES } from './ScannerPage';

export type SettingsSection = 'scanner' | 'firewall' | 'account' | 'compliance';

interface ServerFirewallLog {
  timestamp: string;
  rule: string;
  ip: string;
  method: string;
  path: string;
  detail: string;
}

interface SettingsPageProps {
  darkMode: boolean;
  onToggleTheme: () => void;
  proMode: boolean;
  onToggleProMode: () => void;
  sidebarCollapsed: boolean;
  onToggleSidebarCollapsed: () => void;
  preset: ScanPreset;
  onApplyPreset: (preset: ScanPreset) => void;
  enabledChecks: CheckId[];
  onToggleCheck: (id: CheckId) => void;
  scanArchives: boolean;
  onToggleScanArchives: (val: boolean) => void;
  entropyEnabled: boolean;
  onToggleEntropyEnabled: (val: boolean) => void;
  minSeverity: MinSeverity;
  onChangeMinSeverity: (sev: MinSeverity) => void;
  maxFileMB: number;
  onChangeMaxFileMB: (val: number) => void;
  excludePatterns: string;
  onChangeExcludePatterns: (val: string) => void;
  ignoreRules: IgnoreRule[];
  onDeleteIgnoreRule: (id: string) => void;
  firewallEnabled: boolean;
  onChangeFirewallEnabled: (enabled: boolean) => Promise<void> | void;
  clientFirewallEvents: ClientFirewallEvent[];
  onClearClientFirewallEvents: () => void;
  authUser: User | null;
  authBusy: boolean;
  syncStatus: string | null;
  onSignInGoogle: () => void;
  onSignOutGoogle: () => void;
  onSyncNow: () => void;
}

const PRESET_DESCRIPTIONS: Array<{ id: ScanPreset; title: string; summary: string }> = [
  {
    id: 'balanced',
    title: 'Balanced (Default)',
    summary: 'All 5 engines · Archives & APK ON · Entropy ON · Low+ severity',
  },
  {
    id: 'developer',
    title: 'Developer Repo',
    summary: 'Secrets + Exposure + Dependencies · Excludes node_modules, dist, .git',
  },
  {
    id: 'triage',
    title: 'High-Signal Triage',
    summary: 'All 5 engines · Medium+ severity only · 64 MB file cap',
  },
];

export function SettingsPage({
  darkMode,
  onToggleTheme,
  proMode,
  onToggleProMode,
  sidebarCollapsed,
  onToggleSidebarCollapsed,
  preset,
  onApplyPreset,
  enabledChecks,
  onToggleCheck,
  scanArchives,
  onToggleScanArchives,
  entropyEnabled,
  onToggleEntropyEnabled,
  minSeverity,
  onChangeMinSeverity,
  maxFileMB,
  onChangeMaxFileMB,
  excludePatterns,
  onChangeExcludePatterns,
  ignoreRules,
  onDeleteIgnoreRule,
  firewallEnabled,
  onChangeFirewallEnabled,
  clientFirewallEvents,
  onClearClientFirewallEvents,
  authUser,
  authBusy,
  syncStatus,
  onSignInGoogle,
  onSignOutGoogle,
  onSyncNow,
}: SettingsPageProps) {
  const [activeSection, setActiveSection] = useState<SettingsSection>('scanner');
  const [disableModalOpen, setDisableModalOpen] = useState(false);
  const [firewallBusy, setFirewallBusy] = useState(false);
  const [serverBlockedCount, setServerBlockedCount] = useState<number>(0);
  const [serverEvents, setServerEvents] = useState<ServerFirewallLog[]>([]);
  const [watchBusy, setWatchBusy] = useState(false);
  const [watchStatus, setWatchStatus] = useState<{
    supported: boolean;
    enabled: boolean;
    downloadsDir: string;
    recentEvents: Array<{
      timestamp: string;
      fileName: string;
      findingsCount: number;
      highestSeverity: string;
      topRuleId?: string;
    }>;
  } | null>(null);

  const handleToggleWatchDownloads = async () => {
    if (!watchStatus?.supported) return;
    setWatchBusy(true);
    try {
      const res = await fetch('/api/desktop/watch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !watchStatus.enabled }),
      });
      if (res.ok) {
        setWatchStatus(await res.json());
      }
    } catch {
      // ignore offline
    } finally {
      setWatchBusy(false);
    }
  };

  const fetchFirewallStatus = async () => {
    try {
      const [fwRes, watchRes] = await Promise.all([
        fetch('/api/firewall/status'),
        fetch('/api/desktop/watch'),
      ]);
      if (fwRes.ok) {
        const data = (await fwRes.json()) as {
          blockedCount?: number;
          recentEvents?: ServerFirewallLog[];
        };
        setServerBlockedCount(data.blockedCount ?? 0);
        setServerEvents(Array.isArray(data.recentEvents) ? data.recentEvents : []);
      }
      if (watchRes.ok) {
        setWatchStatus(await watchRes.json());
      }
    } catch {
      // ignore offline mode when running in standalone APK
    }
  };

  useEffect(() => {
    if (activeSection === 'firewall') {
      void fetchFirewallStatus();
    }
  }, [activeSection]);

  const panel = darkMode
    ? 'bg-[#0F1624] border-slate-800/90 text-slate-100'
    : 'bg-white border-slate-200/90 text-slate-900 shadow-xs';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-600';
  const divider = darkMode ? 'border-slate-800/85 divide-slate-800/85' : 'border-slate-200/90 divide-slate-200/90';
  const inputCls = darkMode
    ? 'bg-[#080D18] border-slate-800 text-slate-100 placeholder:text-slate-500'
    : 'bg-slate-50 border-slate-300 text-slate-900 placeholder:text-slate-400';
  const secondaryBtn = darkMode
    ? 'border-slate-700 bg-[#0A0F1C] hover:bg-slate-800 text-slate-200'
    : 'border-slate-300 bg-white hover:bg-slate-50 text-slate-800';

  const handleFirewallSwitchClick = async () => {
    if (firewallEnabled) {
      setDisableModalOpen(true);
    } else {
      setFirewallBusy(true);
      try {
        await onChangeFirewallEnabled(true);
        await fetchFirewallStatus();
      } finally {
        setFirewallBusy(false);
      }
    }
  };

  const confirmDisableFirewall = async () => {
    setFirewallBusy(true);
    try {
      await onChangeFirewallEnabled(false);
      setDisableModalOpen(false);
      await fetchFirewallStatus();
    } finally {
      setFirewallBusy(false);
    }
  };

  const renderToggle = (checked: boolean, onToggle: () => void, label: string, disabled = false) => (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={onToggle}
      className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors focus:outline-none focus:ring-2 focus:ring-indigo-500 disabled:opacity-50 ${
        checked
          ? 'bg-indigo-600 border-indigo-500'
          : darkMode
            ? 'bg-slate-800 border-slate-700'
            : 'bg-slate-200 border-slate-300'
      }`}
    >
      <span
        className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
          checked ? 'translate-x-6' : 'translate-x-1'
        }`}
      />
    </button>
  );

  const tabs: Array<{
    id: SettingsSection;
    label: string;
    icon: typeof Sliders;
    activeCls: string;
    iconCls: string;
  }> = [
    {
      id: 'scanner',
      label: 'Scanner & UI',
      icon: Sliders,
      activeCls: 'bg-indigo-600 text-white shadow-xs',
      iconCls: 'text-indigo-500',
    },
    {
      id: 'firewall',
      label: 'App Firewall',
      icon: Shield,
      activeCls: 'bg-emerald-600 text-white shadow-xs',
      iconCls: 'text-emerald-500',
    },
    {
      id: 'account',
      label: 'Account & Sync',
      icon: Cloud,
      activeCls: 'bg-sky-600 text-white shadow-xs',
      iconCls: 'text-sky-500',
    },
    {
      id: 'compliance',
      label: 'Disclaimer & Compliance',
      icon: Scale,
      activeCls: 'bg-amber-500 text-slate-950 font-semibold shadow-xs',
      iconCls: 'text-amber-500',
    },
  ];

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="space-y-1.5">
        <div className="flex items-center gap-2.5">
          <span className="w-8 h-8 rounded-lg bg-amber-500/15 border border-amber-500/25 text-amber-500 flex items-center justify-center shrink-0">
            <Sliders className="w-4 h-4" />
          </span>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight">Settings</h1>
        </div>
        <p className={`text-sm ${subtle}`}>
          Configure scanner engines, application firewall rules, Google account sync, and statutory compliance disclosures.
        </p>
      </div>

      {/* Section Switcher */}
      <div
        role="tablist"
        aria-label="Settings sections"
        className={`inline-flex flex-wrap items-center gap-1 p-1 rounded-xl border ${
          darkMode ? 'bg-[#080D18] border-slate-800' : 'bg-slate-100 border-slate-200'
        }`}
      >
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeSection === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveSection(tab.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                active
                  ? tab.activeCls
                  : darkMode
                    ? 'text-slate-400 hover:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              <Icon className={`w-3.5 h-3.5 ${active ? '' : tab.iconCls}`} />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Section 1: Scanner & UI */}
      {activeSection === 'scanner' && (
        <div className="space-y-6">
          {/* Experience Mode (Standard vs Security Pro) */}
          <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
            <div className="px-5 py-4 flex items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                <Sparkles className="w-4 h-4 text-indigo-500 mt-0.5 shrink-0" />
                <div>
                  <div className="text-sm font-medium">Security Pro &amp; Developer Mode</div>
                  <p className={`text-xs ${subtle}`}>
                    {proMode
                      ? 'Enabled: showing SARIF & CycloneDX SBOM exports, YARA & SHA-256 tools, rule IDs, engine toggles, and firewall logs.'
                      : 'Standard view active (cleaner everyday workspace). Turn on for SARIF/SBOM/JSON exports, YARA/SHA-256 tools, and granular engine controls.'}
                  </p>
                </div>
              </div>
              {renderToggle(proMode, onToggleProMode, 'Toggle Security Pro mode')}
            </div>

            <div className="px-5 py-4 flex items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                {darkMode ? (
                  <Moon className="w-4 h-4 text-indigo-400 mt-0.5 shrink-0" />
                ) : (
                  <Sun className="w-4 h-4 text-amber-500 mt-0.5 shrink-0" />
                )}
                <div>
                  <div className="text-sm font-medium">Dark Appearance</div>
                  <p className={`text-xs ${subtle}`}>
                    Switch between dark slate mode and high-contrast light mode.
                  </p>
                </div>
              </div>
              {renderToggle(darkMode, onToggleTheme, 'Toggle dark appearance')}
            </div>

            <div className="px-5 py-4 flex items-center justify-between gap-4">
              <div className="flex items-start gap-3">
                <Sliders className="w-4 h-4 text-indigo-500 mt-0.5 shrink-0" />
                <div>
                  <div className="text-sm font-medium">Compact Symbol-Only Sidebar</div>
                  <p className={`text-xs ${subtle}`}>
                    Collapse the desktop navigation rail to icons only for maximum workspace area.
                  </p>
                </div>
              </div>
              {renderToggle(
                sidebarCollapsed,
                onToggleSidebarCollapsed,
                'Toggle symbol-only sidebar',
              )}
            </div>
          </section>

          {/* Workflow Presets */}
          <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
            <div className="p-5 space-y-1">
              <h2 className="text-sm font-semibold">Workflow Presets</h2>
              <p className={`text-xs ${subtle}`}>
                Apply a tuned configuration profile for everyday protection or repository auditing.
              </p>
            </div>
            <div className="p-5 grid sm:grid-cols-3 gap-3">
              {PRESET_DESCRIPTIONS.map((p) => {
                const active = preset === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => onApplyPreset(p.id)}
                    aria-pressed={active}
                    className={`text-left p-4 rounded-lg border transition-colors ${
                      active
                        ? darkMode
                          ? 'border-indigo-500/60 bg-indigo-500/10'
                          : 'border-indigo-500 bg-indigo-50'
                        : darkMode
                          ? 'border-slate-800 bg-[#0B0F17]/60 hover:border-slate-700'
                          : 'border-slate-200 bg-slate-50 hover:border-slate-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold">{p.title}</span>
                      {active && <Check className="w-4 h-4 text-indigo-500 shrink-0" />}
                    </div>
                    <p className={`text-xs mt-1.5 leading-relaxed ${subtle}`}>{p.summary}</p>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Detection Engines & Advanced Toggles (Pro Mode only) */}
          {proMode && (
          <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
            <div className="p-5 space-y-1">
              <h2 className="text-sm font-semibold">Detection Engines &amp; Deep Inspection</h2>
              <p className={`text-xs ${subtle}`}>
                Toggle engines, archive extraction, entropy heuristics, and scope limits.
              </p>
            </div>

            <div className="p-5 grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {CHECK_ENGINES.map((eng) => {
                const active = enabledChecks.includes(eng.id);
                const engineStyle =
                  eng.id === 'secrets'
                    ? { activeBorder: 'border-amber-500/50 bg-amber-500/10', badgeBg: 'bg-amber-500 border-amber-400 text-slate-950' }
                    : eng.id === 'malware'
                      ? { activeBorder: 'border-rose-500/50 bg-rose-500/10', badgeBg: 'bg-rose-600 border-rose-500 text-white' }
                      : eng.id === 'traits'
                        ? { activeBorder: 'border-violet-500/50 bg-violet-500/10', badgeBg: 'bg-violet-600 border-violet-500 text-white' }
                        : eng.id === 'exposure'
                          ? { activeBorder: 'border-sky-500/50 bg-sky-500/10', badgeBg: 'bg-sky-600 border-sky-500 text-white' }
                          : { activeBorder: 'border-emerald-500/50 bg-emerald-500/10', badgeBg: 'bg-emerald-600 border-emerald-500 text-white' };
                return (
                  <button
                    key={eng.id}
                    type="button"
                    onClick={() => onToggleCheck(eng.id)}
                    aria-pressed={active}
                    className={`text-left p-3.5 rounded-lg border transition-colors ${
                      active
                        ? `${engineStyle.activeBorder} ${darkMode ? 'text-slate-100' : 'text-slate-900'}`
                        : darkMode
                          ? 'border-slate-800 bg-[#080D18]/70 text-slate-400'
                          : 'border-slate-200 bg-slate-50 text-slate-600'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold">{eng.name}</span>
                      <span
                        className={`w-4 h-4 rounded flex items-center justify-center border shrink-0 ${
                          active
                            ? engineStyle.badgeBg
                            : darkMode
                              ? 'border-slate-700'
                              : 'border-slate-300'
                        }`}
                      >
                        {active && <Check className="w-3 h-3" />}
                      </span>
                    </div>
                    <p className={`text-xs mt-1 leading-relaxed ${subtle}`}>{eng.desc}</p>
                  </button>
                );
              })}
            </div>

            <div className={`divide-y ${divider}`}>
              <div className="px-5 py-4 flex items-center justify-between gap-4">
                <div className="flex items-start gap-3">
                  <Archive className="w-4 h-4 text-indigo-500 mt-0.5 shrink-0" />
                  <div>
                    <div className="text-sm font-medium">Inspect Inside Archives (.zip, .jar, .apk)</div>
                    <p className={`text-xs ${subtle}`}>
                      Safely decompress archive contents in memory with firewall zip-bomb limits enforced.
                    </p>
                  </div>
                </div>
                {renderToggle(
                  scanArchives,
                  () => onToggleScanArchives(!scanArchives),
                  'Toggle archive inspection',
                )}
              </div>

              <div className="px-5 py-4 flex items-center justify-between gap-4">
                <div className="flex items-start gap-3">
                  <Sparkles className="w-4 h-4 text-indigo-500 mt-0.5 shrink-0" />
                  <div>
                    <div className="text-sm font-medium">Shannon Entropy Secret Detection (SEC019)</div>
                    <p className={`text-xs ${subtle}`}>
                      Flag high-randomness generic keys assigned to secret/token variables even without known provider prefixes.
                    </p>
                  </div>
                </div>
                {renderToggle(
                  entropyEnabled,
                  () => onToggleEntropyEnabled(!entropyEnabled),
                  'Toggle Shannon entropy check',
                )}
              </div>
            </div>

            {/* Scope Filters */}
            <div className="p-5 grid sm:grid-cols-3 gap-4">
              <div className="space-y-1.5">
                <label htmlFor="settings-exclude" className={`block text-xs font-medium ${subtle}`}>
                  Exclude patterns
                </label>
                <input
                  id="settings-exclude"
                  type="text"
                  value={excludePatterns}
                  onChange={(e) => onChangeExcludePatterns(e.target.value)}
                  placeholder="node_modules, *.iso, dist"
                  className={`w-full px-3 py-2 rounded-lg border text-xs font-mono outline-none focus:border-indigo-500 ${inputCls}`}
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="settings-max-mb" className={`block text-xs font-medium ${subtle}`}>
                  Max file size (MB)
                </label>
                <input
                  id="settings-max-mb"
                  type="number"
                  min={1}
                  max={4096}
                  value={maxFileMB}
                  onChange={(e) => onChangeMaxFileMB(Math.max(1, Number(e.target.value) || 32))}
                  className={`w-full px-3 py-2 rounded-lg border text-xs font-mono tabular-nums outline-none focus:border-indigo-500 ${inputCls}`}
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="settings-min-sev" className={`block text-xs font-medium ${subtle}`}>
                  Minimum severity
                </label>
                <select
                  id="settings-min-sev"
                  value={minSeverity}
                  onChange={(e) => onChangeMinSeverity(e.target.value as MinSeverity)}
                  className={`w-full px-3 py-2 rounded-lg border text-xs font-medium outline-none focus:border-indigo-500 ${inputCls}`}
                >
                  <option value="info">Info (all findings)</option>
                  <option value="low">Low and above</option>
                  <option value="medium">Medium and above</option>
                  <option value="high">High and above</option>
                  <option value="critical">Critical only</option>
                </select>
              </div>
            </div>
          </section>
          )}

          {/* Ignored False Positives */}
          <section className={`rounded-xl border overflow-hidden ${panel}`}>
            <div className={`p-5 border-b flex items-center justify-between gap-3 ${divider}`}>
              <div>
                <h2 className="text-sm font-semibold">Ignored False Positives ({ignoreRules.length})</h2>
                <p className={`text-xs mt-0.5 ${subtle}`}>
                  Suppressed rule + file combinations are hidden from active scan results.
                </p>
              </div>
            </div>
            {ignoreRules.length === 0 ? (
              <div className={`p-6 text-xs ${subtle}`}>
                No findings are currently ignored. Open any finding detail page to suppress a false positive.
              </div>
            ) : (
              <ul className={`divide-y ${divider}`}>
                {ignoreRules.map((ig) => (
                  <li key={ig.id} className="px-5 py-3 flex items-center justify-between gap-3 text-xs">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2 font-mono">
                        <span className="font-semibold text-indigo-500">{ig.ruleId}</span>
                        <span className="truncate">{formatDisplayPath(ig.path)}</span>
                      </div>
                      {ig.reason && <div className={subtle}>{ig.reason}</div>}
                    </div>
                    <button
                      type="button"
                      onClick={() => onDeleteIgnoreRule(ig.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-rose-500/30 text-rose-500 hover:bg-rose-500/10 shrink-0"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Restore</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}

      {/* Section 2: Application Firewall */}
      {activeSection === 'firewall' && (
        <div className="space-y-6">
          <section
            className={`rounded-xl border p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
              firewallEnabled
                ? darkMode
                  ? 'bg-gradient-to-r from-emerald-500/12 via-teal-500/6 to-[#0F1624] border-emerald-500/35 text-slate-100'
                  : 'bg-gradient-to-r from-emerald-50 via-teal-50/50 to-white border-emerald-300 text-slate-900 shadow-xs'
                : darkMode
                  ? 'bg-rose-500/10 border-rose-500/40 text-slate-100'
                  : 'bg-rose-50 border-rose-300 text-slate-900'
            }`}
          >
            <div className="flex items-start gap-3.5">
              <span
                className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${
                  firewallEnabled
                    ? 'bg-emerald-500/15 text-emerald-500'
                    : 'bg-rose-500/15 text-rose-500'
                }`}
              >
                {firewallEnabled ? (
                  <ShieldCheck className="w-5 h-5" />
                ) : (
                  <ShieldAlert className="w-5 h-5" />
                )}
              </span>
              <div className="space-y-1">
                <h2 className="text-base font-semibold">
                  {firewallEnabled
                    ? 'Application Firewall: Active & Protecting'
                    : 'Application Firewall: Disabled (Exposed)'}
                </h2>
                <p className={`text-xs leading-relaxed ${subtle}`}>
                  {firewallEnabled
                    ? 'Real-time self-protection is blocking cross-site injections, path traversal, prototype pollution, zip-bombs, API flooding, and unapproved outbound requests.'
                    : 'Self-protection shields are turned off. Keep enabled unless performing authorized local debugging.'}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              <span className="text-xs font-medium">{firewallEnabled ? 'Enabled' : 'Off'}</span>
              {renderToggle(
                firewallEnabled,
                handleFirewallSwitchClick,
                'Toggle application firewall',
                firewallBusy,
              )}
            </div>
          </section>

          {!proMode ? (
            <section className={`rounded-xl border p-5 flex flex-wrap items-center justify-between gap-3 ${panel}`}>
              <p className={`text-xs ${subtle}`}>
                All self-protection layers (anti-injection, zip-bomb cap, egress allowlist) are running silently in Standard Mode.
              </p>
              <button
                type="button"
                onClick={onToggleProMode}
                className="text-xs font-medium text-indigo-500 hover:underline whitespace-nowrap"
              >
                Inspect Protection Layers &amp; Block Logs
              </button>
            </section>
          ) : (
          <>
          <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
            <div className="p-5 flex items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold">Active Protection Layers</h3>
                <p className={`text-xs mt-0.5 ${subtle}`}>
                  Server blocked events: {serverBlockedCount} · Browser blocked events: {clientFirewallEvents.length}
                </p>
              </div>
              <button
                type="button"
                onClick={fetchFirewallStatus}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium ${secondaryBtn}`}
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Refresh</span>
              </button>
            </div>

            <div className={`grid sm:grid-cols-2 divide-y sm:divide-y-0 sm:divide-x ${divider}`}>
              {[
                {
                  name: 'Traversal & Injection Shield (WAF)',
                  desc: 'Blocks URL path traversal (../), null bytes, XSS <script> strings, and __proto__ JSON pollution.',
                },
                {
                  name: 'API Rate Limiter & Origin Guard',
                  desc: 'Caps burst API requests per minute and verifies same-host origin headers on state changes.',
                },
                {
                  name: 'ZIP-Bomb Decompression Cap',
                  desc: 'Enforces strict max entries (500), 64 MB expanded ceiling, and 50:1 compression ratio guards.',
                },
                {
                  name: 'Outbound Egress Allowlist & CSP',
                  desc: 'Restricts network connections strictly to approved feed/auth hosts and enforces script-src self CSP.',
                },
              ].map((layer) => (
                <div key={layer.name} className="p-4 space-y-1">
                  <div className="text-xs font-semibold flex items-center justify-between gap-2">
                    <span>{layer.name}</span>
                    <span className={firewallEnabled ? 'text-emerald-500' : 'text-amber-500'}>
                      {firewallEnabled ? 'Enforced' : 'Relaxed'}
                    </span>
                  </div>
                  <p className={`text-xs ${subtle}`}>{layer.desc}</p>
                </div>
              ))}
            </div>
          </section>

          <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
            <div className="p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="space-y-1">
                <h3 className="text-sm font-semibold">Desktop Downloads Folder Watch Guard</h3>
                <p className={`text-xs leading-relaxed ${subtle}`}>
                  {watchStatus?.supported
                    ? `Continuously monitors ${watchStatus.downloadsDir || '~/Downloads'} for newly downloaded installers, archives, scripts, and PDFs and raises a Windows alert on high-risk files.`
                    : 'Available inside the standalone Windows/Linux/macOS desktop executable. Automatically scans newly downloaded files in ~/Downloads in real time.'}
                </p>
              </div>
              {watchStatus?.supported ? (
                <div className="flex items-center gap-3 shrink-0">
                  <span className="text-xs font-medium">
                    {watchStatus.enabled ? 'Watching' : 'Paused'}
                  </span>
                  {renderToggle(
                    watchStatus.enabled,
                    handleToggleWatchDownloads,
                    'Toggle desktop downloads folder watch guard',
                    watchBusy,
                  )}
                </div>
              ) : (
                <span className={`text-xs font-medium shrink-0 ${subtle}`}>Desktop Only</span>
              )}
            </div>
            {watchStatus?.supported && watchStatus.recentEvents.length > 0 && (
              <ul className={`divide-y ${divider}`}>
                {watchStatus.recentEvents.slice(0, 6).map((ev, idx) => (
                  <li key={`${ev.timestamp}-${idx}`} className="px-5 py-3 text-xs space-y-0.5">
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span
                        className={
                          ev.highestSeverity === 'CRITICAL' || ev.highestSeverity === 'HIGH'
                            ? 'text-rose-500 font-semibold'
                            : 'text-emerald-500 font-semibold'
                        }
                      >
                        {ev.fileName} ({ev.findingsCount} hit{ev.findingsCount === 1 ? '' : 's'}
                        {ev.topRuleId ? ` · ${ev.topRuleId}` : ''})
                      </span>
                      <span className={subtle}>{new Date(ev.timestamp).toLocaleString()}</span>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className={`rounded-xl border overflow-hidden ${panel}`}>
            <div className={`px-5 py-3.5 border-b flex items-center justify-between gap-3 ${divider}`}>
              <h3 className="text-sm font-semibold">Recent Blocked Events</h3>
              {clientFirewallEvents.length > 0 && (
                <button
                  type="button"
                  onClick={onClearClientFirewallEvents}
                  className="text-xs font-medium text-indigo-500 hover:underline"
                >
                  Clear Browser Log
                </button>
              )}
            </div>
            {serverEvents.length === 0 && clientFirewallEvents.length === 0 ? (
              <div className={`p-6 text-xs ${subtle}`}>
                No malicious requests or zip-bomb attempts intercepted so far.
              </div>
            ) : (
              <ul className={`divide-y ${divider}`}>
                {clientFirewallEvents.map((ev, i) => (
                  <li key={`c-${i}`} className="px-5 py-3 text-xs space-y-0.5">
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span className="text-amber-500 font-semibold">{ev.rule}</span>
                      <span className={subtle}>{new Date(ev.timestamp).toLocaleString()}</span>
                    </div>
                    <div className={subtle}>{ev.detail}</div>
                  </li>
                ))}
                {serverEvents.map((ev, i) => (
                  <li key={`s-${i}`} className="px-5 py-3 text-xs space-y-0.5">
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span className="text-rose-500 font-semibold">
                        {ev.rule} · {ev.method} {ev.path}
                      </span>
                      <span className={subtle}>{new Date(ev.timestamp).toLocaleString()}</span>
                    </div>
                    <div className={subtle}>{ev.detail}</div>
                  </li>
                ))}
              </ul>
            )}
          </section>
          </>
          )}
        </div>
      )}

      {/* Section 3: Account & Cloud Sync */}
      {activeSection === 'account' && (
        <div className="space-y-6">
          <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
            <div className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="flex items-start gap-3.5">
                <div className="w-10 h-10 rounded-xl bg-indigo-500/15 text-indigo-500 flex items-center justify-center shrink-0">
                  <KeyRound className="w-5 h-5" />
                </div>
                <div className="space-y-1">
                  <h2 className="text-base font-semibold">
                    {authUser ? authUser.displayName || authUser.email : 'Optional Google Sign-In'}
                  </h2>
                  <p className={`text-xs ${subtle}`}>
                    {authUser
                      ? `Signed in as ${authUser.email}. ${syncStatus || 'Preferences and ignore rules sync automatically.'}`
                      : 'Sign in with Google to sync your Watchlist, Ignore Rules, Presets, Firewall state, and redacted Scan History across devices. Local scanning works 100% offline without signing in.'}
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {authUser ? (
                  <>
                    <button
                      type="button"
                      disabled={authBusy}
                      onClick={onSyncNow}
                      className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border text-xs font-medium whitespace-nowrap ${secondaryBtn}`}
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${authBusy ? 'animate-spin' : ''}`} />
                      <span>Sync Now</span>
                    </button>
                    <button
                      type="button"
                      disabled={authBusy}
                      onClick={onSignOutGoogle}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-rose-500/40 text-rose-500 hover:bg-rose-500/10 text-xs font-medium whitespace-nowrap"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      <span>Sign Out</span>
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    disabled={authBusy}
                    onClick={onSignInGoogle}
                    className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-semibold whitespace-nowrap"
                  >
                    <LogIn className="w-4 h-4" />
                    <span>{authBusy ? 'Connecting…' : 'Sign in with Google'}</span>
                  </button>
                )}
              </div>
            </div>

            <div className="p-5 grid sm:grid-cols-2 gap-4 text-xs">
              <div className="space-y-1">
                <div className="font-semibold">What Syncs to Your Private Account</div>
                <p className={subtle}>
                  Scanner preset, experience mode, firewall toggle, and privacy-hashed (SHA-256) watchlist, ignore rules, and scan summary counts.
                </p>
              </div>
              <div className="space-y-1">
                <div className="font-semibold">What Never Leaves Your Device</div>
                <p className={subtle}>
                  Local files, source code, binaries, unredacted secret matches, and readable folder/project paths never leave your device.
                </p>
              </div>
            </div>
          </section>
        </div>
      )}

      {/* Section 4: Disclaimer & Statutory Compliance Menu */}
      {activeSection === 'compliance' && (
        <div className="space-y-5">
          <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
            <div className="p-5 flex items-start gap-3">
              <FileCheck2 className="w-5 h-5 text-emerald-500 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <h2 className="text-base font-semibold">Disclaimer &amp; Statutory Compliance Standards</h2>
                <p className={`text-xs leading-relaxed ${subtle}`}>
                  This application follows industry security, privacy minimization, and diagnostic reporting standards. Review the notices below for audit and organizational compliance documentation.
                </p>
              </div>
            </div>

            <div className="p-5 space-y-2">
              <h3 className="text-sm font-semibold">1. Read-Only Diagnostic Disclaimer &amp; Limitation of Liability</h3>
              <p className={`text-xs leading-relaxed ${subtle}`}>
                Stark Scan performs read-only heuristic, entropy, structural trait, and SHA-256 hash inspections locally on selected files. A clean report indicates no configured rule matched and does not certify absolute safety against zero-day threats or kernel-level rootkits. This tool complements — and does not replace — an active OS endpoint protection suite or formal security audit. Provided "as is" under the MIT License without warranty of merchantability or fitness for a particular purpose.
              </p>
            </div>

            <div className="p-5 space-y-2">
              <h3 className="text-sm font-semibold">2. Privacy by Design &amp; Data Minimization (GDPR / CCPA Alignment)</h3>
              <p className={`text-xs leading-relaxed ${subtle}`}>
                Zero-Upload Guarantee: local target files, folders, binaries, and extracted archive contents are processed entirely in volatile memory on your device and are never uploaded to third-party servers. Optional Google Sign-In collects only your verified email address, UID, and display name solely to isolate and sync user-configured settings and false-positive rules under strict owner-only Firestore security rules. Unauthenticated usage transmits no telemetry or analytics.
              </p>
            </div>

            <div className="p-5 space-y-2">
              <h3 className="text-sm font-semibold">3. Application Self-Protection &amp; Security Controls (OWASP Standards)</h3>
              <p className={`text-xs leading-relaxed ${subtle}`}>
                When the built-in App Firewall is enabled, server and client runtimes enforce OWASP-aligned hardening controls: strict Content-Security-Policy (no unsafe inline scripts), Permissions-Policy sensor lockdown, cross-origin mutation verification, JSON prototype pollution blocking, directory traversal confinement, burst API rate limiting, archive decompression ratio caps against zip-bombs, and strict outbound host allowlisting.
              </p>
            </div>

            <div className="p-5 space-y-2">
              <h3 className="text-sm font-semibold">4. Open Reporting &amp; Threat Feed Attribution</h3>
              <p className={`text-xs leading-relaxed ${subtle}`}>
                Scan exports adhere to OASIS SARIF v2.1.0 (Static Analysis Results Interchange Format) for interoperability with GitHub Code Scanning and CI security pipelines. Standard antivirus verification uses the EICAR test string. Optional community threat hashes are fetched over HTTPS from the open-source{' '}
                <code className="font-mono">romainmarcoux/malicious-hash</code> dataset after format validation.
              </p>
            </div>
          </section>
        </div>
      )}

      {/* Firewall Turn-Off Warning Modal */}
      {disableModalOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4"
          onClick={() => setDisableModalOpen(false)}
          role="dialog"
          aria-modal="true"
          aria-labelledby="fw-warn-title"
        >
          <div
            className={`w-full max-w-md rounded-xl border overflow-hidden shadow-2xl ${panel}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div className={`px-5 py-4 border-b flex items-center justify-between ${divider}`}>
              <div className="flex items-center gap-2 text-rose-500 font-semibold text-sm">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span id="fw-warn-title">Disable Application Firewall?</span>
              </div>
              <button
                type="button"
                onClick={() => setDisableModalOpen(false)}
                className={subtle}
                aria-label="Close warning dialog"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-3 text-xs leading-relaxed">
              <p>
                Turning off the built-in App Firewall exposes this application to higher risk during scans and API requests:
              </p>
              <ul className={`list-disc pl-5 space-y-1.5 ${subtle}`}>
                <li>Relaxes API rate limiting, strict origin checks, and payload traversal filtering.</li>
                <li>Raises archive decompression ceilings (zip-bomb memory protection becomes permissive).</li>
                <li>Suspends strict outbound host allowlist checks for definition fetches.</li>
              </ul>
              <p className="font-medium text-amber-500">
                Recommended: Keep the firewall enabled for everyday scanning.
              </p>
            </div>

            <div className={`px-5 py-3.5 border-t flex items-center justify-end gap-2 ${divider}`}>
              <button
                type="button"
                onClick={() => setDisableModalOpen(false)}
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold"
              >
                Keep Firewall Enabled
              </button>
              <button
                type="button"
                disabled={firewallBusy}
                onClick={confirmDisableFirewall}
                className="px-4 py-2 rounded-lg border border-rose-500/40 text-rose-500 hover:bg-rose-500/10 text-xs font-semibold"
              >
                {firewallBusy ? 'Disabling…' : 'Disable Anyway'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
