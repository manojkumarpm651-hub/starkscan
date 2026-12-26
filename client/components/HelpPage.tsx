import { BookOpen, Command, Database, FileSearch, Shield, ShieldCheck } from 'lucide-react';
import { useMemo, useState } from 'react';

interface HelpPageProps {
  darkMode: boolean;
  proMode: boolean;
  onEnableProMode: () => void;
  onOpenSettings: () => void;
  onOpenScanner: () => void;
}

interface RuleDoc {
  id: string;
  engine: 'Secrets' | 'Malware' | 'Traits' | 'Exposure' | 'Dependencies' | 'Scan';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  summary: string;
}

const RULE_CATALOG: RuleDoc[] = [
  { id: 'SEC001–SEC012', engine: 'Secrets', severity: 'CRITICAL', summary: 'AWS, GitHub, Stripe, Google, Anthropic, OpenAI, SendGrid, npm, and PEM private keys.' },
  { id: 'SEC013–SEC018', engine: 'Secrets', severity: 'HIGH', summary: 'Twilio auth pairs, URL credentials, JWT tokens, registry tokens, and PuTTY private keys.' },
  { id: 'SEC019', engine: 'Secrets', severity: 'MEDIUM', summary: 'Shannon entropy (>= 4.2 bits/char) credential assignment scoring.' },
  { id: 'MAL001', engine: 'Malware', severity: 'CRITICAL', summary: 'Exact SHA-256 hash match against loaded online or offline threat definitions.' },
  { id: 'MAL003–MAL007', engine: 'Malware', severity: 'HIGH', summary: 'EICAR test file, Office VBA macros, remote templates, and high-entropy packed executables.' },
  { id: 'MAL010–MAL017', engine: 'Malware', severity: 'HIGH', summary: 'Encoded PowerShell, download-and-execute cradles, LOLBins, eval obfuscation, and huge base64 blobs.' },
  { id: 'MAL018', engine: 'Malware', severity: 'HIGH', summary: 'Unsafe archive path traversal or zip-bomb structure inside .zip / .jar / .apk.' },
  { id: 'MAL019', engine: 'Malware', severity: 'CRITICAL', summary: 'Built-in & custom imported YARA (.yar) text, regex, and hex byte pattern matching.' },
  { id: 'TRT001–TRT007', engine: 'Traits', severity: 'HIGH', summary: 'Double extensions, Unicode bidi spoofing, space padding, magic header mismatch, and .lnk launchers.' },
  { id: 'APK001–APK002', engine: 'Traits', severity: 'CRITICAL', summary: 'AndroidManifest.xml spyware/dropper permission combos, debuggable flags, and cleartext traffic.' },
  { id: 'EXP001–EXP005', engine: 'Exposure', severity: 'MEDIUM', summary: 'Key/certificate files, SSH/shell histories, .env secrets, Git remote credentials, and config backups.' },
  { id: 'DEP001–DEP002', engine: 'Dependencies', severity: 'CRITICAL', summary: 'CycloneDX v1.5 SBOM CVEs via OSV.dev (npm/PyPI/Cargo/Go) & suspicious install lifecycle scripts.' },
  { id: 'SCAN01', engine: 'Scan', severity: 'LOW', summary: 'Notification when an oversized file exceeds the Max File MB limit and is skipped safely.' },
];

export function HelpPage({
  darkMode,
  proMode,
  onEnableProMode,
  onOpenSettings,
  onOpenScanner,
}: HelpPageProps) {
  const [ruleSearch, setRuleSearch] = useState('');

  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    if (!q) return RULE_CATALOG;
    return RULE_CATALOG.filter(
      (r) =>
        r.id.toLowerCase().includes(q) ||
        r.engine.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q),
    );
  }, [ruleSearch]);

  const panel = darkMode
    ? 'bg-[#0F1624] border-slate-800/90 text-slate-100'
    : 'bg-white border-slate-200/90 text-slate-900 shadow-xs';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-600';
  const divider = darkMode ? 'border-slate-800/85 divide-slate-800/85' : 'border-slate-200/90 divide-slate-200/90';
  const inputCls = darkMode
    ? 'bg-[#080D18] border-slate-800 text-slate-100 placeholder:text-slate-500'
    : 'bg-slate-50 border-slate-300 text-slate-900 placeholder:text-slate-400';

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2.5">
            <span className="w-8 h-8 rounded-lg bg-teal-500/15 border border-teal-500/25 text-teal-500 flex items-center justify-center shrink-0">
              <BookOpen className="w-4 h-4" />
            </span>
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight">Help &amp; Documentation</h1>
          </div>
          <p className={`text-sm ${subtle}`}>
            Quick start instructions, full detection rule catalog, offline definition updates, and keyboard shortcuts.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={onOpenScanner}
            className="px-4 py-2 rounded-lg bg-gradient-to-r from-indigo-600 via-blue-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-semibold shadow-sm shadow-indigo-500/20"
          >
            Back to Scanner
          </button>
          <button
            type="button"
            onClick={onOpenSettings}
            className={`px-3.5 py-2 rounded-lg border text-xs font-medium ${
              darkMode
                ? 'border-slate-700 bg-[#0A0F1C] hover:bg-slate-800 text-slate-200'
                : 'border-slate-300 bg-white hover:bg-slate-50 text-slate-800'
            }`}
          >
            Open Settings
          </button>
        </div>
      </div>

      {/* Quick Start Cards */}
      <section className={`rounded-xl border grid md:grid-cols-3 divide-y md:divide-y-0 md:divide-x ${panel} ${divider}`}>
        <div className="p-5 space-y-2.5">
          <div className="flex items-center gap-2.5 text-sm font-semibold">
            <span className="w-8 h-8 rounded-lg bg-sky-500/15 text-sky-500 flex items-center justify-center shrink-0">
              <FileSearch className="w-4 h-4" />
            </span>
            <span>1. Local Zero-Upload Scanning</span>
          </div>
          <p className={`text-xs leading-relaxed ${subtle}`}>
            Pick any folder or file (including .zip, .jar, and .apk archives) on the Scanner page. All checks run locally inside browser/device memory—nothing is sent to remote servers.
          </p>
        </div>

        <div className="p-5 space-y-2.5">
          <div className="flex items-center gap-2.5 text-sm font-semibold">
            <span className="w-8 h-8 rounded-lg bg-emerald-500/15 text-emerald-500 flex items-center justify-center shrink-0">
              <Database className="w-4 h-4" />
            </span>
            <span>2. Monthly Offline Definitions</span>
          </div>
          <p className={`text-xs leading-relaxed ${subtle}`}>
            Once every 30 days, Stark Scan reminds you to sync free SHA-256 definitions online. Air-gapped computers can export a <code className="font-mono">.txt</code> bundle and load it offline in Definitions.
          </p>
        </div>

        <div className="p-5 space-y-2.5">
          <div className="flex items-center gap-2.5 text-sm font-semibold">
            <span className="w-8 h-8 rounded-lg bg-violet-500/15 text-violet-500 flex items-center justify-center shrink-0">
              <ShieldCheck className="w-4 h-4" />
            </span>
            <span>3. Built-In App Firewall &amp; Sync</span>
          </div>
          <p className={`text-xs leading-relaxed ${subtle}`}>
            The self-protection firewall guards API routes and archive extraction automatically. Optionally sign in with Google in Settings to sync presets, watchlist, and ignore rules.
          </p>
        </div>
      </section>

      {/* Rule Reference Catalog (Security Pro Mode) */}
      {!proMode ? (
        <section className={`rounded-xl border p-5 flex flex-wrap items-center justify-between gap-3 ${panel}`}>
          <div className="space-y-0.5">
            <h2 className="text-sm font-semibold">Technical Rule Catalog</h2>
            <p className={`text-xs ${subtle}`}>
              Rule IDs (SEC, MAL, TRT, APK, DEP) and developer export formats are hidden in Standard Mode.
            </p>
          </div>
          <button
            type="button"
            onClick={onEnableProMode}
            className="text-xs font-medium text-indigo-500 hover:underline whitespace-nowrap"
          >
            Show Full Rule Catalog
          </button>
        </section>
      ) : (
        <section className={`rounded-xl border overflow-hidden ${panel}`}>
          <div className={`p-5 border-b flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${divider}`}>
            <div className="flex items-center gap-2">
              <BookOpen className="w-4 h-4 text-indigo-500" />
              <h2 className="text-sm font-semibold">Detection Rule Catalog</h2>
            </div>
            <input
              type="search"
              value={ruleSearch}
              onChange={(e) => setRuleSearch(e.target.value)}
              placeholder="Filter rule ID or keyword…"
              aria-label="Filter rule catalog"
              className={`text-xs px-3 py-1.5 rounded-lg border outline-none focus:border-indigo-500 sm:w-64 ${inputCls}`}
            />
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className={`border-b ${divider} ${subtle}`}>
                <tr>
                  <th className="px-5 py-3">Rule ID</th>
                  <th className="px-5 py-3">Engine</th>
                  <th className="px-5 py-3">Max Severity</th>
                  <th className="px-5 py-3">What It Checks</th>
                </tr>
              </thead>
              <tbody className={`divide-y ${divider}`}>
                {filteredRules.map((rule) => (
                  <tr key={rule.id}>
                    <td className="px-5 py-3 font-mono font-semibold text-indigo-500 whitespace-nowrap">
                      {rule.id}
                    </td>
                    <td className="px-5 py-3 font-medium whitespace-nowrap">{rule.engine}</td>
                    <td className="px-5 py-3 font-mono whitespace-nowrap">{rule.severity}</td>
                    <td className={`px-5 py-3 leading-relaxed ${subtle}`}>{rule.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Shortcuts & FAQ */}
      <section className={`rounded-xl border grid md:grid-cols-2 divide-y md:divide-y-0 md:divide-x ${panel} ${divider}`}>
        <div className="p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Command className="w-4 h-4 text-indigo-500" />
            <span>Keyboard Shortcuts</span>
          </div>
          <ul className={`space-y-2 text-xs ${subtle}`}>
            <li className="flex items-center justify-between gap-2">
              <span>Open Quick Jump Command Palette</span>
              <kbd className="font-mono px-2 py-0.5 rounded border border-slate-700/60">⌘K / Ctrl+K</kbd>
            </li>
            <li className="flex items-center justify-between gap-2">
              <span>Close active dialog or notice</span>
              <kbd className="font-mono px-2 py-0.5 rounded border border-slate-700/60">Esc</kbd>
            </li>
          </ul>
        </div>

        <div className="p-5 space-y-2">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Shield className="w-4 h-4 text-indigo-500" />
            <span>False Positives &amp; CI Export</span>
          </div>
          <p className={`text-xs leading-relaxed ${subtle}`}>
            To suppress a benign test token or fixture file, click any finding in Results and select <strong>Ignore False Positive</strong>. You can also export scans as <strong>SARIF v2.1.0</strong> directly from Results for GitHub Security or automated audits.
          </p>
        </div>
      </section>
    </div>
  );
}
