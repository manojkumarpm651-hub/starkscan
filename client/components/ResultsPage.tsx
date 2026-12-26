import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileSearch,
  History,
  PackageCheck,
  Play,
  Printer,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import { useState } from 'react';
import { formatDisplayPath } from '../cloud-privacy';
import type { ScanDiffSummary } from '../scanner-addons';
import type {
  FileGroupSummary,
  Finding,
  ResultViewTab,
  ScanHistoryEntry,
  ScanReport,
} from '../types';
import { formatBytes, severityBadgeClass } from '../utils';

interface ResultsPageProps {
  darkMode: boolean;
  proMode: boolean;
  onEnableProMode: () => void;
  report: ScanReport | null;
  visibleFindings: Finding[];
  visibleFiles: FileGroupSummary[];
  suppressedCount: number;
  scanDiff: ScanDiffSummary | null;
  scanHistory: ScanHistoryEntry[];
  severityFilter: string;
  searchQuery: string;
  activeTab: ResultViewTab;
  reportJsonText: string;
  reportPlainText: string;
  reportSarifText: string;
  reportSbomText: string;
  onChangeTab: (tab: ResultViewTab) => void;
  onChangeSeverityFilter: (sev: string) => void;
  onChangeSearchQuery: (q: string) => void;
  onSelectFinding: (id: string) => void;
  onSelectFile: (path: string) => void;
  onGoToScanner: () => void;
  onOpenSettings: () => void;
  onRescan: () => void;
  onDownloadReport: (filename: string, content: string, mime: string) => void;
}

export function ResultsPage({
  darkMode,
  proMode,
  onEnableProMode,
  report,
  visibleFindings,
  visibleFiles,
  suppressedCount,
  scanDiff,
  scanHistory,
  severityFilter,
  searchQuery,
  activeTab,
  reportJsonText,
  reportPlainText,
  reportSarifText,
  reportSbomText,
  onChangeTab,
  onChangeSeverityFilter,
  onChangeSearchQuery,
  onSelectFinding,
  onSelectFile,
  onGoToScanner,
  onOpenSettings,
  onRescan,
  onDownloadReport,
}: ResultsPageProps) {
  const [copied, setCopied] = useState(false);
  const [showHistory, setShowHistory] = useState(false);

  const panel = darkMode
    ? 'bg-[#0F1624] border-slate-800/90 text-slate-100'
    : 'bg-white border-slate-200/90 text-slate-900 shadow-xs';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-600';
  const divider = darkMode ? 'border-slate-800/85 divide-slate-800/85' : 'border-slate-200/90 divide-slate-200/90';
  const hoverRow = darkMode ? 'hover:bg-slate-800/45' : 'hover:bg-sky-50/50';
  const inputCls = darkMode
    ? 'bg-[#080D18] border-slate-800 text-slate-100 placeholder:text-slate-500'
    : 'bg-slate-50 border-slate-300 text-slate-900 placeholder:text-slate-400';
  const secondaryBtn = darkMode
    ? 'border-slate-700 bg-[#0A0F1C] hover:bg-slate-800 text-slate-200'
    : 'border-slate-300 bg-white hover:bg-slate-50 text-slate-800';

  const handleCopy = (text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  if (!report) {
    return (
      <div className="max-w-5xl mx-auto space-y-6">
        <div className={`rounded-xl border p-12 text-center space-y-4 ${panel}`}>
          <div className="w-11 h-11 rounded-xl bg-indigo-500/15 text-indigo-500 flex items-center justify-center mx-auto">
            <Shield className="w-5 h-5" />
          </div>
          <div className="space-y-1.5 max-w-md mx-auto">
            <h1 className="text-xl font-semibold">No scan results yet</h1>
            <p className={`text-sm ${subtle}`}>
              Select folders or files on the Scanner page and run a local scan to inspect findings, SBOM dependencies, and SARIF/JSON/PDF audit reports here.
            </p>
          </div>
          <div>
            <button
              type="button"
              onClick={onGoToScanner}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold whitespace-nowrap shrink-0"
            >
              <ArrowLeft className="w-4 h-4" />
              <span>Go to Scanner</span>
            </button>
          </div>
        </div>

        {scanHistory.length > 0 && (
          <section className={`rounded-xl border overflow-hidden ${panel}`}>
            <div className={`px-5 py-3.5 border-b flex items-center gap-2 text-sm font-semibold ${divider}`}>
              <History className="w-4 h-4 text-indigo-500" />
              <span>Saved Scan History ({scanHistory.length})</span>
            </div>
            <ul className={`divide-y ${divider}`}>
              {scanHistory.slice(0, 8).map((entry) => (
                <li key={entry.id} className="px-5 py-3 flex items-center justify-between gap-3 text-xs">
                  <div className="min-w-0 space-y-0.5">
                    <div className="font-medium truncate">
                      {entry.scannedRoots.map(formatDisplayPath).join(', ') || 'Local scan'}
                    </div>
                    <div className={`tabular-nums ${subtle}`}>
                      {new Date(entry.startedAt).toLocaleString()} · {entry.filesScanned} files
                      {proMode ? ` · ${entry.durationMs}ms` : ''}
                    </div>
                  </div>
                  <div className="font-mono text-xs tabular-nums shrink-0">
                    {entry.findingsCount} finding(s)
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    );
  }

  const critCount = report.counts_by_severity.CRITICAL ?? 0;
  const highCount = report.counts_by_severity.HIGH ?? 0;
  const medCount = report.counts_by_severity.MEDIUM ?? 0;
  const lowCount = report.counts_by_severity.LOW ?? 0;
  const sbomCount = report.sbom_components?.length ?? 0;

  const isCodeTab =
    activeTab === 'json' ||
    activeTab === 'text' ||
    activeTab === 'sarif' ||
    activeTab === 'sbom';

  const activeCodeText =
    activeTab === 'json'
      ? reportJsonText
      : activeTab === 'sarif'
        ? reportSarifText
        : activeTab === 'sbom'
          ? reportSbomText
          : reportPlainText;

  const downloadFilename =
    activeTab === 'json'
      ? 'starkscan-report.json'
      : activeTab === 'sarif'
        ? 'starkscan-report.sarif'
        : activeTab === 'sbom'
          ? 'starkscan-sbom.cdx.json'
          : 'starkscan-report.txt';

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      {/* Print-only Executive Compliance Summary */}
      <section className="hidden print:block border border-slate-300 rounded-lg p-6 text-black bg-white space-y-4">
        <div className="flex items-start justify-between border-b border-slate-300 pb-3">
          <div>
            <h1 className="text-xl font-bold">Stark Scan — Local Security &amp; SBOM Compliance Summary</h1>
            <p className="text-xs text-slate-600">
              Generated {new Date(report.started_at).toLocaleString()} · Read-only zero-upload inspection
            </p>
          </div>
          <div className="text-xs text-right font-mono">
            <div>Version: {report.version}</div>
            <div>SBOM Components: {sbomCount}</div>
          </div>
        </div>
        <div className="grid grid-cols-4 gap-3 text-xs">
          <div><strong>Files Scanned:</strong> {report.stats.files_scanned}</div>
          <div><strong>Critical:</strong> {critCount}</div>
          <div><strong>High:</strong> {highCount}</div>
          <div><strong>Med / Low:</strong> {medCount + lowCount}</div>
        </div>
        <div className="text-xs">
          <strong>Scanned Targets:</strong> {report.scanned_roots.join(', ') || 'Local targets'}
        </div>
      </section>

      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 print:hidden">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight">Scan Results</h1>
          <div className={`flex flex-wrap items-center gap-2 text-xs tabular-nums ${subtle}`}>
            <span>{new Date(report.started_at).toLocaleString()}</span>
            {proMode && (
              <>
                <span aria-hidden="true">·</span>
                <span>{report.duration_ms} ms</span>
                <span aria-hidden="true">·</span>
                <span>{report.checks_run.join(', ')}</span>
                {sbomCount > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>{sbomCount} SBOM package(s)</span>
                  </>
                )}
              </>
            )}
            {suppressedCount > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={onOpenSettings}
                  className="text-indigo-500 hover:underline"
                >
                  {suppressedCount} ignored in Settings
                </button>
              </>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => window.print()}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
          >
            <Printer className="w-3.5 h-3.5 text-indigo-500" />
            <span>Print / PDF</span>
          </button>
          {scanHistory.length > 0 && (
            <button
              type="button"
              onClick={() => setShowHistory((h) => !h)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
            >
              <History className="w-3.5 h-3.5 text-indigo-500" />
              <span>History ({scanHistory.length})</span>
            </button>
          )}
          <button
            type="button"
            onClick={onGoToScanner}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Targets</span>
          </button>
          <button
            type="button"
            onClick={onRescan}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-gradient-to-r from-indigo-600 via-blue-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 shadow-sm shadow-indigo-500/25"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Re-scan</span>
          </button>
        </div>
      </div>

      {/* Baseline Diff Strip (when previous scan exists) */}
      {scanDiff && (
        <section
          aria-label="Comparison with previous scan"
          className={`px-4 py-3 rounded-xl border flex flex-wrap items-center justify-between gap-3 text-xs print:hidden ${panel}`}
        >
          <span className="font-medium">Compared to previous scan:</span>
          <div className="flex items-center gap-4 font-mono tabular-nums">
            <span className={scanDiff.newCount > 0 ? 'text-rose-500 font-semibold' : subtle}>
              +{scanDiff.newCount} new
            </span>
            <span className={scanDiff.resolvedCount > 0 ? 'text-emerald-500 font-semibold' : subtle}>
              -{scanDiff.resolvedCount} resolved
            </span>
            <span className={subtle}>{scanDiff.unchangedCount} unchanged</span>
          </div>
        </section>
      )}

      {/* Expandable Scan History Drawer */}
      {showHistory && scanHistory.length > 0 && (
        <section className={`rounded-xl border overflow-hidden print:hidden ${panel}`}>
          <div className={`px-5 py-3 border-b text-xs font-semibold ${divider}`}>
            Recent Scans
          </div>
          <ul className={`divide-y ${divider}`}>
            {scanHistory.slice(0, 8).map((entry) => (
              <li key={entry.id} className="px-5 py-2.5 flex items-center justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <span className="font-medium">
                    {entry.scannedRoots.map(formatDisplayPath).join(', ') || 'Local scan'}
                  </span>
                  <span className={`ml-2 tabular-nums ${subtle}`}>
                    {new Date(entry.startedAt).toLocaleString()}
                  </span>
                </div>
                <span className="font-mono tabular-nums shrink-0">
                  {entry.filesScanned} files · {entry.findingsCount} findings
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* Summary Strip + Severity Spectrum */}
      <section className={`rounded-xl border divide-y overflow-hidden ${panel} ${divider}`}>
        <div
          aria-label="Scan summary metrics"
          className={`grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x ${divider}`}
        >
          <div className="p-4 flex items-start justify-between gap-2">
            <div>
              <div className={`text-xs ${subtle}`}>Files Scanned</div>
              <div className="text-2xl font-mono font-semibold mt-1 tabular-nums text-sky-500">
                {report.stats.files_scanned.toLocaleString()}
              </div>
              <div className={`text-xs mt-0.5 tabular-nums ${subtle}`}>
                {formatBytes(report.stats.bytes_read)} · {report.stats.dirs} dir(s)
              </div>
            </div>
            <span className="w-8 h-8 rounded-lg bg-sky-500/12 text-sky-500 flex items-center justify-center shrink-0">
              <FileSearch className="w-4 h-4" />
            </span>
          </div>

          <div className="p-4 flex items-start justify-between gap-2">
            <div>
              <div className={`text-xs ${subtle}`}>Critical &amp; High</div>
              <div
                className={`text-2xl font-mono font-semibold mt-1 tabular-nums ${
                  critCount + highCount > 0 ? 'text-rose-500' : 'text-emerald-500'
                }`}
              >
                {critCount + highCount}
              </div>
              <div className={`text-xs mt-0.5 tabular-nums ${subtle}`}>
                {critCount} critical · {highCount} high
              </div>
            </div>
            <span
              className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${
                critCount + highCount > 0
                  ? 'bg-rose-500/12 text-rose-500'
                  : 'bg-emerald-500/12 text-emerald-500'
              }`}
            >
              <ShieldAlert className="w-4 h-4" />
            </span>
          </div>

          <div className="p-4 flex items-start justify-between gap-2">
            <div>
              <div className={`text-xs ${subtle}`}>Medium &amp; Low</div>
              <div
                className={`text-2xl font-mono font-semibold mt-1 tabular-nums ${
                  medCount + lowCount > 0 ? 'text-amber-500' : ''
                }`}
              >
                {medCount + lowCount}
              </div>
              <div className={`text-xs mt-0.5 tabular-nums ${subtle}`}>
                {medCount} medium · {lowCount} low
              </div>
            </div>
            <span className="w-8 h-8 rounded-lg bg-amber-500/12 text-amber-500 flex items-center justify-center shrink-0">
              <AlertTriangle className="w-4 h-4" />
            </span>
          </div>

          <div className="p-4 flex items-start justify-between gap-2">
            <div>
              <div className={`text-xs ${subtle}`}>{proMode ? 'SBOM & Skipped' : 'Skipped Items'}</div>
              <div className="text-2xl font-mono font-semibold mt-1 tabular-nums text-emerald-500">
                {proMode ? sbomCount : report.stats.files_skipped_too_large}
              </div>
              <div className={`text-xs mt-0.5 tabular-nums ${subtle}`}>
                {report.stats.files_skipped_too_large} oversized · {report.stats.errors} errors
              </div>
            </div>
            <span className="w-8 h-8 rounded-lg bg-emerald-500/12 text-emerald-500 flex items-center justify-center shrink-0">
              <PackageCheck className="w-4 h-4" />
            </span>
          </div>
        </div>

        {report.findings.length > 0 && (
          <div className="px-4 py-2.5 flex items-center gap-3 print:hidden">
            <span className={`text-[11px] font-medium whitespace-nowrap ${subtle}`}>
              Severity Mix
            </span>
            <div className="flex-1 h-2 rounded-full overflow-hidden flex bg-slate-800/35">
              {critCount > 0 && (
                <div
                  style={{ width: `${(critCount / report.findings.length) * 100}%` }}
                  className="bg-rose-500 h-full"
                  title={`${critCount} Critical`}
                />
              )}
              {highCount > 0 && (
                <div
                  style={{ width: `${(highCount / report.findings.length) * 100}%` }}
                  className="bg-orange-500 h-full"
                  title={`${highCount} High`}
                />
              )}
              {medCount > 0 && (
                <div
                  style={{ width: `${(medCount / report.findings.length) * 100}%` }}
                  className="bg-amber-500 h-full"
                  title={`${medCount} Medium`}
                />
              )}
              {lowCount > 0 && (
                <div
                  style={{ width: `${(lowCount / report.findings.length) * 100}%` }}
                  className="bg-sky-500 h-full"
                  title={`${lowCount} Low`}
                />
              )}
            </div>
            <span className={`text-[11px] font-mono tabular-nums whitespace-nowrap ${subtle}`}>
              {report.findings.length} total
            </span>
          </div>
        )}
      </section>

      {/* Main Report Panel */}
      <section className={`rounded-xl border overflow-hidden ${panel}`}>
        {/* View Switch & Filter Toolbar */}
        <div className={`p-4 border-b flex flex-col md:flex-row md:items-center justify-between gap-3 print:hidden ${divider}`}>
          <div className="flex flex-wrap items-center gap-3">
            <div
              className={`inline-flex flex-wrap items-center gap-1 p-1 rounded-lg border self-start ${
                darkMode ? 'bg-[#080D18] border-slate-800' : 'bg-slate-100 border-slate-200'
              }`}
              role="tablist"
              aria-label="Report views"
            >
              {(
                proMode
                  ? [
                      { id: 'findings', label: `Findings (${report.findings.length})` },
                      { id: 'files', label: `Files (${report.scanned_files.length})` },
                      { id: 'json', label: 'JSON' },
                      { id: 'text', label: 'Text' },
                      { id: 'sarif', label: 'SARIF' },
                      { id: 'sbom', label: `SBOM (${sbomCount})` },
                    ]
                  : [
                      { id: 'findings', label: `Issues (${report.findings.length})` },
                      { id: 'files', label: `Files (${report.scanned_files.length})` },
                    ]
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  onClick={() => onChangeTab(tab.id as ResultViewTab)}
                  className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                    activeTab === tab.id
                      ? 'bg-gradient-to-r from-indigo-600 to-blue-600 text-white shadow-xs'
                      : darkMode
                        ? 'text-slate-400 hover:text-slate-200'
                        : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {!proMode && (
              <button
                type="button"
                onClick={onEnableProMode}
                className="text-xs font-medium text-sky-500 hover:underline whitespace-nowrap"
              >
                Show SARIF / SBOM / JSON
              </button>
            )}
          </div>

          {(activeTab === 'findings' || activeTab === 'files') && (
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => onChangeSearchQuery(e.target.value)}
                placeholder={activeTab === 'findings' ? 'Filter findings…' : 'Filter file path…'}
                aria-label="Filter results"
                className={`text-xs px-3 py-1.5 rounded-lg border outline-none focus:border-sky-500 w-48 ${inputCls}`}
              />
              {activeTab === 'findings' && (
                <div
                  className={`flex items-center gap-0.5 p-0.5 rounded-lg border ${
                    darkMode ? 'bg-[#080D18] border-slate-800' : 'bg-slate-100 border-slate-200'
                  }`}
                  role="group"
                  aria-label="Severity filter"
                >
                  {[
                    { sev: 'ALL', activeCls: 'bg-indigo-600 text-white' },
                    { sev: 'CRITICAL', activeCls: 'bg-rose-600 text-white' },
                    { sev: 'HIGH', activeCls: 'bg-orange-600 text-white' },
                    { sev: 'MEDIUM', activeCls: 'bg-amber-500 text-slate-950 font-semibold' },
                    { sev: 'LOW', activeCls: 'bg-sky-600 text-white' },
                  ].map(({ sev, activeCls }) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => onChangeSeverityFilter(sev)}
                      className={`px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap shrink-0 ${
                        severityFilter === sev
                          ? activeCls
                          : darkMode
                            ? 'text-slate-400 hover:text-slate-200'
                            : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {sev === 'ALL' ? 'All' : sev.charAt(0) + sev.slice(1).toLowerCase()}
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {isCodeTab && (
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => handleCopy(activeCodeText)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy'}</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  onDownloadReport(
                    downloadFilename,
                    activeCodeText,
                    activeTab === 'text' ? 'text/plain;charset=utf-8' : 'application/json',
                  )
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium whitespace-nowrap shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download</span>
              </button>
            </div>
          )}
        </div>

        {/* Active View Content */}
        {activeTab === 'findings' && (
          <>
            {report.findings.length === 0 ? (
              <div className="p-12 text-center space-y-2">
                <div className="w-10 h-10 rounded-xl bg-emerald-500/15 text-emerald-500 flex items-center justify-center mx-auto">
                  <CheckCircle2 className="w-5 h-5" />
                </div>
                <h2 className="text-base font-semibold">No findings detected</h2>
                <p className={`text-xs max-w-md mx-auto ${subtle}`}>
                  Scanned {report.stats.files_scanned} file(s) across {report.checks_run.join(', ')}. No active rules matched.
                </p>
              </div>
            ) : visibleFindings.length === 0 ? (
              <div className={`p-10 text-center text-sm ${subtle}`}>
                No findings match the current search or severity filter.
              </div>
            ) : (
              <div className={`divide-y ${divider}`}>
                {visibleFindings.map((f) => {
                  const isNew = scanDiff?.newIds.has(f.id) ?? false;
                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => onSelectFinding(f.id)}
                      className={`w-full text-left px-5 py-3.5 transition-colors flex flex-col sm:flex-row sm:items-center justify-between gap-2 ${hoverRow}`}
                    >
                      <div className="min-w-0 space-y-1">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <span
                            className={`text-[11px] font-semibold px-2 py-0.5 rounded border shrink-0 ${severityBadgeClass(
                              f.severity,
                            )}`}
                          >
                            {f.severity}
                          </span>
                          <span className="text-sm font-medium truncate">{f.title}</span>
                          {isNew && (
                            <span className="text-[11px] font-mono font-semibold text-indigo-500 shrink-0">
                              NEW
                            </span>
                          )}
                        </div>
                        <div className={`flex flex-wrap items-center gap-2 text-xs ${proMode ? 'font-mono' : ''} ${subtle}`}>
                          <span className="truncate max-w-lg">{f.path}</span>
                          {proMode && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="text-indigo-500">{f.rule_id}</span>
                              <span aria-hidden="true">·</span>
                              <span>{f.check}</span>
                            </>
                          )}
                        </div>
                      </div>
                      <span className={`text-xs font-mono shrink-0 tabular-nums ${subtle}`}>
                        {f.line ? `Line ${f.line}` : 'File'}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </>
        )}

        {activeTab === 'files' && (
          <>
            {visibleFiles.length === 0 ? (
              <div className={`p-10 text-center text-sm ${subtle}`}>
                No scanned files match the filter.
              </div>
            ) : (
              <div className={`divide-y ${divider}`}>
                {visibleFiles.map((file) => (
                  <button
                    key={file.path}
                    type="button"
                    onClick={() => onSelectFile(file.path)}
                    className={`w-full text-left px-5 py-3.5 transition-colors flex items-center justify-between gap-4 ${hoverRow}`}
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="font-mono text-sm font-medium text-indigo-500 truncate">
                        {file.path}
                      </div>
                      <div className={`text-xs tabular-nums ${subtle}`}>
                        {formatBytes(file.bytes)} · {file.findingsCount} finding(s)
                        {proMode && file.rules.length > 0 ? ` · ${file.rules.slice(0, 3).join(', ')}` : ''}
                      </div>
                    </div>
                    <span
                      className={`text-[11px] font-semibold px-2 py-0.5 rounded border shrink-0 ${severityBadgeClass(
                        file.highestSeverity,
                      )}`}
                    >
                      {file.highestSeverity}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </>
        )}

        {isCodeTab && (
          <div className="p-4">
            <pre className="rounded-lg bg-[#070A0F] border border-slate-800 p-4 font-mono text-xs text-slate-200 overflow-x-auto max-h-[540px] whitespace-pre-wrap break-all">
              {activeCodeText}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
}
