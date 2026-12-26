import { ArrowLeft, Check, Copy, FileJson, Star } from 'lucide-react';
import { useState } from 'react';
import type { FileGroupSummary, Finding, ViewMode } from '../types';
import { formatBytes, severityBadgeClass } from '../utils';

interface FileDetailViewProps {
  filePath: string;
  fileSummary: FileGroupSummary | undefined;
  findings: Finding[];
  darkMode: boolean;
  proMode: boolean;
  viewMode: ViewMode;
  isStarred: boolean;
  onChangeViewMode: (mode: ViewMode) => void;
  onToggleWatchlist: (path: string) => void;
  onSelectFinding: (id: string) => void;
  onBack: () => void;
}

export function FileDetailView({
  filePath,
  fileSummary,
  findings,
  darkMode,
  proMode,
  viewMode,
  isStarred,
  onChangeViewMode,
  onToggleWatchlist,
  onSelectFinding,
  onBack,
}: FileDetailViewProps) {
  const [copied, setCopied] = useState(false);

  const card = darkMode
    ? 'bg-[#0F1624] border-slate-800/90'
    : 'bg-white border-slate-200/90 shadow-xs';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-600';
  const hoverRow = darkMode ? 'hover:bg-slate-800/45' : 'hover:bg-sky-50/50';
  const divider = darkMode ? 'border-slate-800/85 divide-slate-800/85' : 'border-slate-200/90 divide-slate-200/90';

  const handleCopyPath = () => {
    navigator.clipboard?.writeText(filePath).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className={`flex items-center gap-1.5 text-sm hover:text-indigo-400 ${subtle}`}
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Results</span>
        </button>

        {proMode && (
          <button
            type="button"
            onClick={() => onChangeViewMode(viewMode === 'human' ? 'json' : 'human')}
            className={`flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border whitespace-nowrap ${card} ${hoverRow}`}
          >
            <FileJson className="w-3.5 h-3.5 text-indigo-400" />
            <span>{viewMode === 'human' ? 'View as JSON' : 'View as Human UI'}</span>
          </button>
        )}
      </div>

      {proMode && viewMode === 'json' ? (
        <pre className="p-4 rounded-xl bg-[#070A0F] border border-slate-800 text-xs font-mono text-emerald-300 overflow-x-auto">
          {JSON.stringify({ path: filePath, summary: fileSummary, findings }, null, 2)}
        </pre>
      ) : (
        <>
          <div className={`p-5 rounded-xl border flex flex-wrap items-center justify-between gap-4 ${card}`}>
            <div className="min-w-0">
              <div className={`text-xs ${subtle}`}>Inspected Local Target</div>
              <div className="flex items-center gap-2 mt-1">
                <h1 className="text-base sm:text-lg font-mono font-semibold break-all">{filePath}</h1>
                <button
                  type="button"
                  onClick={handleCopyPath}
                  aria-label="Copy path"
                  className={`shrink-0 ${subtle} hover:text-indigo-400`}
                >
                  {copied ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                </button>
              </div>
              <div className={`text-xs mt-1.5 flex items-center gap-2 tabular-nums ${subtle}`}>
                <span>{fileSummary ? formatBytes(fileSummary.bytes) : '0 B'}</span>
                <span aria-hidden="true">·</span>
                <span>{findings.length} finding(s)</span>
              </div>
            </div>

            <button
              type="button"
              onClick={() => onToggleWatchlist(filePath)}
              className={`flex items-center gap-1.5 text-xs font-medium px-3.5 py-2 rounded-lg border transition-colors whitespace-nowrap ${
                isStarred
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-400'
                  : `${card} ${hoverRow}`
              }`}
            >
              <Star className="w-4 h-4" />
              <span>{isStarred ? 'Starred in Watchlist' : 'Add to Watchlist'}</span>
            </button>
          </div>

          <div className={`rounded-xl border overflow-hidden ${card}`}>
            <div className={`px-4 py-3 border-b text-sm font-semibold ${divider}`}>
              Findings in This File
            </div>
            {findings.length === 0 ? (
              <div className={`p-6 text-sm ${subtle}`}>
                No findings matched the active checks in this file.
              </div>
            ) : (
              <div className={`divide-y ${divider}`}>
                {findings.map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => onSelectFinding(f.id)}
                    className={`w-full text-left px-4 py-3.5 flex items-center justify-between gap-4 transition-colors ${hoverRow}`}
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-2">
                        <span
                          className={`text-[11px] font-semibold px-2 py-0.5 rounded border ${severityBadgeClass(
                            f.severity,
                          )}`}
                        >
                          {f.severity}
                        </span>
                        {proMode && <span className="font-mono text-xs text-indigo-400">{f.rule_id}</span>}
                        <span className="text-sm font-medium truncate">{f.title}</span>
                      </div>
                      {f.evidence && (
                        <div className={`text-xs font-mono truncate ${subtle}`}>{f.evidence}</div>
                      )}
                    </div>
                    <span className={`text-xs font-mono shrink-0 tabular-nums ${subtle}`}>
                      {f.line ? `Line ${f.line}` : 'File'}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </section>
  );
}
