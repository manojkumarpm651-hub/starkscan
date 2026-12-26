import { useMemo, useState } from 'react';
import {
  FileText,
  FolderOpen,
  HelpCircle,
  MonitorDown,
  Play,
  Search,
  Settings,
  Wrench,
  X,
} from 'lucide-react';
import type { FileGroupSummary, Finding } from '../types';
import { severityBadgeClass, shortenMiddle } from '../utils';

interface CommandPaletteProps {
  open: boolean;
  darkMode: boolean;
  findings: Finding[];
  files: FileGroupSummary[];
  onClose: () => void;
  onSelectFinding: (id: string) => void;
  onSelectFile: (path: string) => void;
  onPickFolder: () => void;
  onRunScan: () => void;
  onOpenResults: () => void;
  onOpenDefinitions: () => void;
  onOpenDownloads: () => void;
  onOpenSettings: () => void;
  onOpenHelp: () => void;
}

export function CommandPalette({
  open,
  darkMode,
  findings,
  files,
  onClose,
  onSelectFinding,
  onSelectFile,
  onPickFolder,
  onRunScan,
  onOpenResults,
  onOpenDefinitions,
  onOpenDownloads,
  onOpenSettings,
  onOpenHelp,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');

  const filteredFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = !q
      ? findings
      : findings.filter(
          (f) =>
            f.rule_id.toLowerCase().includes(q) ||
            f.title.toLowerCase().includes(q) ||
            f.path.toLowerCase().includes(q) ||
            f.check.toLowerCase().includes(q),
        );
    return list.slice(0, 6);
  }, [findings, query]);

  const filteredFiles = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = !q
      ? files
      : files.filter((f) => f.path.toLowerCase().includes(q));
    return list.slice(0, 5);
  }, [files, query]);

  if (!open) return null;

  const card = darkMode
    ? 'bg-[#0F1624] border-slate-800/90 text-slate-100'
    : 'bg-white border-slate-200/90 text-slate-900 shadow-2xl';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-600';
  const hoverRow = darkMode ? 'hover:bg-slate-800/55' : 'hover:bg-sky-50/70';

  const runAndClose = (fn: () => void) => {
    onClose();
    setQuery('');
    fn();
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-start justify-center pt-20 px-4"
      onClick={() => {
        onClose();
        setQuery('');
      }}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div
        className={`w-full max-w-xl rounded-2xl border overflow-hidden shadow-2xl ${card}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className={`flex items-center gap-3 px-4 py-3.5 border-b ${
            darkMode ? 'border-slate-800' : 'border-slate-200'
          }`}
        >
          <Search className="w-4 h-4 text-indigo-500 shrink-0" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to rule ID, finding, file path, or page…"
            className="w-full bg-transparent outline-none text-sm"
            aria-label="Command search"
          />
          <button
            type="button"
            onClick={() => {
              onClose();
              setQuery('');
            }}
            className={subtle}
            aria-label="Close command palette"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-96 overflow-y-auto p-2 space-y-3">
          <div>
            <div className={`px-2.5 py-1 text-xs font-semibold ${subtle}`}>
              Pages &amp; Actions
            </div>
            <div className="grid sm:grid-cols-2 gap-1">
              <button
                type="button"
                onClick={() => runAndClose(onPickFolder)}
                className={`text-left px-3 py-2 rounded-lg flex items-center gap-2 text-sm whitespace-nowrap ${hoverRow}`}
              >
                <FolderOpen className="w-4 h-4 text-indigo-500 shrink-0" />
                <span>Add folder target</span>
              </button>
              <button
                type="button"
                onClick={() => runAndClose(onRunScan)}
                className={`text-left px-3 py-2 rounded-lg flex items-center gap-2 text-sm whitespace-nowrap ${hoverRow}`}
              >
                <Play className="w-4 h-4 text-emerald-500 shrink-0" />
                <span>Run local scan</span>
              </button>
              <button
                type="button"
                onClick={() => runAndClose(onOpenResults)}
                className={`text-left px-3 py-2 rounded-lg flex items-center gap-2 text-sm whitespace-nowrap ${hoverRow}`}
              >
                <FileText className="w-4 h-4 text-indigo-500 shrink-0" />
                <span>Go to Results</span>
              </button>
              <button
                type="button"
                onClick={() => runAndClose(onOpenDefinitions)}
                className={`text-left px-3 py-2 rounded-lg flex items-center gap-2 text-sm whitespace-nowrap ${hoverRow}`}
              >
                <Wrench className="w-4 h-4 text-violet-500 shrink-0" />
                <span>Threat Definitions &amp; Hash Tool</span>
              </button>
              <button
                type="button"
                onClick={() => runAndClose(onOpenDownloads)}
                className={`text-left px-3 py-2 rounded-lg flex items-center gap-2 text-sm whitespace-nowrap ${hoverRow}`}
              >
                <MonitorDown className="w-4 h-4 text-indigo-500 shrink-0" />
                <span>Offline Downloads (.exe / APK)</span>
              </button>
              <button
                type="button"
                onClick={() => runAndClose(onOpenSettings)}
                className={`text-left px-3 py-2 rounded-lg flex items-center gap-2 text-sm whitespace-nowrap ${hoverRow}`}
              >
                <Settings className="w-4 h-4 text-indigo-500 shrink-0" />
                <span>Settings, Firewall &amp; Compliance</span>
              </button>
              <button
                type="button"
                onClick={() => runAndClose(onOpenHelp)}
                className={`text-left px-3 py-2 rounded-lg flex items-center gap-2 text-sm whitespace-nowrap ${hoverRow}`}
              >
                <HelpCircle className="w-4 h-4 text-emerald-500 shrink-0" />
                <span>Help &amp; Rule Docs</span>
              </button>
            </div>
          </div>

          {filteredFindings.length > 0 && (
            <div>
              <div className={`px-2.5 py-1 text-xs font-semibold ${subtle}`}>
                Findings
              </div>
              {filteredFindings.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => runAndClose(() => onSelectFinding(f.id))}
                  className={`w-full text-left px-3 py-2 rounded-lg flex items-center justify-between gap-3 text-sm ${hoverRow}`}
                >
                  <span className="flex items-center gap-2 min-w-0">
                    <span
                      className={`text-[11px] font-semibold px-1.5 py-0.5 rounded border shrink-0 ${severityBadgeClass(
                        f.severity,
                      )}`}
                    >
                      {f.rule_id}
                    </span>
                    <span className="truncate">{f.title}</span>
                  </span>
                  <span className={`text-xs font-mono shrink-0 ${subtle}`}>
                    {shortenMiddle(f.path, 12, 10)}
                  </span>
                </button>
              ))}
            </div>
          )}

          {filteredFiles.length > 0 && (
            <div>
              <div className={`px-2.5 py-1 text-xs font-semibold ${subtle}`}>
                Scanned Files
              </div>
              {filteredFiles.map((file) => (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => runAndClose(() => onSelectFile(file.path))}
                  className={`w-full text-left px-3 py-2 rounded-lg flex items-center justify-between gap-3 text-sm ${hoverRow}`}
                >
                  <span className="font-mono text-xs text-indigo-400 truncate">
                    {file.path}
                  </span>
                  <span className={`text-xs shrink-0 tabular-nums ${subtle}`}>
                    {file.findingsCount} finding(s)
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
