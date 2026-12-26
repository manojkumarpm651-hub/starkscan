import { ArrowLeft, ArrowRight, Check, Copy, EyeOff, FileJson } from 'lucide-react';
import { useState } from 'react';
import type { Finding, ViewMode } from '../types';
import { severityBadgeClass } from '../utils';

interface FindingDetailViewProps {
  finding: Finding;
  darkMode: boolean;
  proMode: boolean;
  viewMode: ViewMode;
  isIgnored?: boolean;
  onChangeViewMode: (mode: ViewMode) => void;
  onBack: () => void;
  onOpenFile: (path: string) => void;
  onIgnoreFinding: (finding: Finding) => void;
}

export function FindingDetailView({
  finding,
  darkMode,
  proMode,
  viewMode,
  isIgnored = false,
  onChangeViewMode,
  onBack,
  onOpenFile,
  onIgnoreFinding,
}: FindingDetailViewProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (text: string, id: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  const card = darkMode
    ? 'bg-[#101520] border-slate-800/80'
    : 'bg-white border-slate-200 shadow-sm';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-500';
  const divider = darkMode ? 'border-slate-800/60' : 'border-slate-200';

  return (
    <section className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className={`flex items-center gap-1.5 text-sm hover:text-indigo-400 transition-colors ${subtle}`}
        >
          <ArrowLeft className="w-4 h-4" />
          <span>Back to Results</span>
        </button>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={isIgnored}
            onClick={() => onIgnoreFinding(finding)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap ${
              isIgnored
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-500'
                : darkMode
                  ? 'border-slate-700 bg-slate-900/60 hover:bg-slate-800 text-slate-200'
                  : 'border-slate-300 bg-white hover:bg-slate-50 text-slate-700'
            }`}
          >
            <EyeOff className="w-3.5 h-3.5" />
            <span>{isIgnored ? 'Ignored Rule Active' : 'Ignore False Positive'}</span>
          </button>

          {proMode && (
            <div
              className={`flex items-center gap-1 p-1 rounded-lg border ${
                darkMode ? 'bg-slate-900/60 border-slate-800' : 'bg-slate-100 border-slate-200'
              }`}
            >
              <button
                type="button"
                onClick={() => onChangeViewMode('human')}
                className={`px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap ${
                  viewMode === 'human'
                    ? 'bg-indigo-600 text-white'
                    : darkMode
                      ? 'text-slate-400 hover:text-slate-200'
                      : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Human UI
              </button>
              <button
                type="button"
                onClick={() => onChangeViewMode('json')}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap ${
                  viewMode === 'json'
                    ? 'bg-indigo-600 text-white'
                    : darkMode
                      ? 'text-slate-400 hover:text-slate-200'
                      : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                <FileJson className="w-3.5 h-3.5" />
                <span>Raw JSON</span>
              </button>
            </div>
          )}
        </div>
      </div>

      {proMode && viewMode === 'json' ? (
        <div className={`rounded-xl border p-4 ${card}`}>
          <div className="flex items-center justify-between mb-3">
            <span className="text-xs font-mono text-indigo-400">
              {finding.rule_id} · {finding.check}
            </span>
            <button
              type="button"
              onClick={() => handleCopy(JSON.stringify(finding, null, 2), 'finding-json')}
              className="flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white whitespace-nowrap"
            >
              {copiedId === 'finding-json' ? (
                <Check className="w-3.5 h-3.5" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
              <span>{copiedId === 'finding-json' ? 'Copied JSON' : 'Copy JSON'}</span>
            </button>
          </div>
          <pre className="p-4 rounded-lg bg-[#070A0F] border border-slate-800 text-xs font-mono text-emerald-300 overflow-x-auto">
            {JSON.stringify(finding, null, 2)}
          </pre>
        </div>
      ) : (
        <>
          <div className="p-5 rounded-xl border border-indigo-500/30 bg-indigo-500/10 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 mb-1.5 text-xs">
                <span
                  className={`font-semibold px-2 py-0.5 rounded border ${severityBadgeClass(
                    finding.severity,
                  )}`}
                >
                  {finding.severity}
                </span>
                {proMode && (
                  <>
                    <span className="font-mono font-medium text-indigo-400">{finding.rule_id}</span>
                    <span aria-hidden="true" className={subtle}>·</span>
                    <span className={subtle}>{finding.check} check</span>
                  </>
                )}
              </div>
              <h1 className="text-lg sm:text-xl font-semibold">{finding.title}</h1>
              <div className={`text-xs font-mono mt-1.5 flex items-center gap-2 ${subtle}`}>
                <button
                  type="button"
                  onClick={() => onOpenFile(finding.path)}
                  className="text-indigo-400 hover:underline truncate text-left"
                >
                  {finding.line ? `${finding.path}:${finding.line}` : finding.path}
                </button>
                <button
                  type="button"
                  onClick={() => handleCopy(finding.path, 'finding-path')}
                  aria-label="Copy file path"
                  className="shrink-0"
                >
                  {copiedId === 'finding-path' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5 hover:text-indigo-400" />
                  )}
                </button>
              </div>
            </div>

            {proMode && (
              <div className="text-xs space-y-1 sm:text-right font-mono shrink-0">
                <div>
                  <span className={subtle}>Scope: </span>
                  <span className="text-emerald-400">READ-ONLY LOCAL</span>
                </div>
                <div>
                  <span className={subtle}>Line: </span>
                  <span className="tabular-nums">{finding.line ? `Line ${finding.line}` : 'File-level'}</span>
                </div>
              </div>
            )}
          </div>

          {proMode && (
            <div className={`rounded-xl border overflow-hidden ${card}`}>
              <div className={`px-4 py-3 border-b text-sm font-semibold ${divider}`}>
                Detection Metadata
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-left">
                  <thead className={`text-xs border-b ${divider} ${subtle}`}>
                    <tr>
                      <th className="px-4 py-2.5">Rule ID</th>
                      <th className="px-4 py-2.5">Engine</th>
                      <th className="px-4 py-2.5">Target File</th>
                      <th className="px-4 py-2.5 text-right">Line</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td className="px-4 py-3 font-mono text-xs text-indigo-400">{finding.rule_id}</td>
                      <td className="px-4 py-3 text-xs capitalize">{finding.check}</td>
                      <td className="px-4 py-3 font-mono text-xs">
                        <button
                          type="button"
                          onClick={() => onOpenFile(finding.path)}
                          className="text-indigo-400 hover:underline text-left break-all"
                        >
                          {finding.path}
                        </button>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-right tabular-nums">
                        {finding.line ?? '—'}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className={`rounded-xl border overflow-hidden ${card}`}>
            <div className={`px-4 py-3 border-b flex flex-wrap items-center justify-between gap-2 ${divider}`}>
              <div className="text-sm font-semibold">From Redacted Evidence to Remediation</div>
              {proMode && <div className="text-xs font-mono text-indigo-400">{finding.rule_id}</div>}
            </div>
            <div className="p-4 grid md:grid-cols-12 gap-3 items-center text-xs">
              <div className="md:col-span-5 font-mono break-all p-3 rounded-lg bg-[#070A0F] border border-slate-800 text-slate-200">
                {finding.evidence || finding.path}
              </div>
              <div className="hidden md:flex md:col-span-1 justify-center text-indigo-400">
                <ArrowRight className="w-4 h-4" />
              </div>
              <div className="md:col-span-6 p-3 rounded-lg bg-indigo-500/5 border border-indigo-500/20 space-y-1">
                <div className="font-semibold text-indigo-400">Recommended Action</div>
                <p className={`text-sm leading-relaxed ${darkMode ? 'text-slate-200' : 'text-slate-700'}`}>
                  {finding.detail}
                </p>
              </div>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
