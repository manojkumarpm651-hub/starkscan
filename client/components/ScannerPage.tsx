import {
  Archive,
  ArrowRight,
  FileCode2,
  FilePlus2,
  FolderOpen,
  KeyRound,
  Pause,
  Play,
  RefreshCw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { type DefinitionsMeta, evaluateDefinitionFreshness } from '../definitions-logic';
import type { CheckId, ScanPreset, ScanReport, ScanTarget } from '../types';

export const CHECK_ENGINES: Array<{ id: CheckId; name: string; desc: string }> = [
  { id: 'secrets', name: 'Secrets', desc: 'API keys, tokens, entropy & private keys' },
  { id: 'malware', name: 'Malware', desc: 'SHA-256 hashes, YARA rules, macros & cradles' },
  { id: 'traits', name: 'Traits', desc: 'Double extensions, bidi, headers & APK risks' },
  { id: 'exposure', name: 'Exposure', desc: 'Key files, .env & git credentials' },
  { id: 'dependencies', name: 'Dependencies', desc: 'SBOM, supply-chain scripts & OSV CVEs' },
];

interface ScannerPageProps {
  darkMode: boolean;
  targets: ScanTarget[];
  preset: ScanPreset;
  enabledChecks: CheckId[];
  scanArchives: boolean;
  firewallEnabled: boolean;
  proMode: boolean;
  scanning: boolean;
  scanProgress: number;
  statusLabel: string;
  report: ScanReport | null;
  defsMeta: DefinitionsMeta;
  defsSyncing: boolean;
  onPickFolder: () => void;
  onPickFiles: () => void;
  onDropFiles: (files: FileList) => void;
  onRemoveTarget: (id: string) => void;
  onClearTargets: () => void;
  onRunScan: () => void;
  onCancelScan: () => void;
  onSyncDefinitionsOnline: () => void;
  onPickOfflineDefinitions: () => void;
  onSnoozeDefinitions: () => void;
  onOpenSettings: () => void;
  onOpenResults: () => void;
}

export function ScannerPage({
  darkMode,
  targets,
  preset,
  enabledChecks,
  scanArchives,
  firewallEnabled,
  proMode,
  scanning,
  scanProgress,
  statusLabel,
  report,
  defsMeta,
  defsSyncing,
  onPickFolder,
  onPickFiles,
  onDropFiles,
  onRemoveTarget,
  onClearTargets,
  onRunScan,
  onCancelScan,
  onSyncDefinitionsOnline,
  onPickOfflineDefinitions,
  onSnoozeDefinitions,
  onOpenSettings,
  onOpenResults,
}: ScannerPageProps) {
  const [dragOver, setDragOver] = useState(false);
  const freshness = evaluateDefinitionFreshness(defsMeta);

  const panel = darkMode
    ? 'bg-[#0F1624] border-slate-800/90 text-slate-100'
    : 'bg-white border-slate-200/90 text-slate-900 shadow-xs';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-600';
  const divider = darkMode ? 'border-slate-800/85' : 'border-slate-200/90';
  const secondaryBtn = darkMode
    ? 'border-slate-700 bg-[#0A0F1C] hover:bg-slate-800/80 text-slate-200'
    : 'border-slate-300 bg-white hover:bg-slate-50 text-slate-800';

  const presetLabel = preset.charAt(0).toUpperCase() + preset.slice(1);

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      {freshness.shouldPrompt && (
        <section
          aria-label="Monthly threat definition update notice"
          className={`p-4 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
            darkMode
              ? 'bg-gradient-to-r from-amber-500/12 via-orange-500/6 to-transparent border-amber-500/35 text-slate-100'
              : 'bg-gradient-to-r from-amber-50 via-orange-50/60 to-white border-amber-300 text-slate-900'
          }`}
        >
          <div className="flex items-start gap-3 min-w-0">
            <span className="w-8 h-8 rounded-lg bg-amber-500/15 text-amber-500 flex items-center justify-center shrink-0">
              <RefreshCw className={`w-4 h-4 ${defsSyncing ? 'animate-spin' : ''}`} />
            </span>
            <div className="text-xs space-y-0.5 min-w-0">
              <div className="font-semibold text-sm">
                {defsMeta.updatedAt
                  ? `Monthly definition check due (last updated ${freshness.daysAgo} days ago)`
                  : 'Threat definitions have not been downloaded yet'}
              </div>
              <p className={subtle}>
                Connect to the internet to update automatically from the free open threat feed, or load a downloaded{' '}
                <code className="font-mono">.txt</code> file offline.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={defsSyncing}
              onClick={onSyncDefinitionsOnline}
              className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 text-xs font-semibold whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${defsSyncing ? 'animate-spin' : ''}`} />
              <span>{defsSyncing ? 'Updating...' : 'Update Online'}</span>
            </button>
            <button
              type="button"
              onClick={onPickOfflineDefinitions}
              className={`flex items-center gap-1.5 px-3.5 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
            >
              <Upload className="w-3.5 h-3.5 text-emerald-500" />
              <span>Load Offline (.txt)</span>
            </button>
            <button
              type="button"
              onClick={onSnoozeDefinitions}
              className={`px-3 py-2 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 ${subtle} hover:underline`}
            >
              Remind in 7d
            </button>
          </div>
        </section>
      )}

      {/* Page Intro */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2.5">
            <span className="w-8 h-8 rounded-lg bg-gradient-to-br from-sky-500/20 to-indigo-500/20 border border-sky-500/25 text-sky-500 flex items-center justify-center shrink-0">
              <ShieldCheck className="w-4 h-4" />
            </span>
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-balance">
              Local Security Scanner
            </h1>
          </div>
          <p className={`text-sm ${subtle}`}>
            Read-only inspection for folders, files, and archives on this device. Nothing is uploaded.
          </p>
        </div>

        {report && (
          <button
            type="button"
            onClick={onOpenResults}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
          >
            <span
              className={`tabular-nums font-semibold ${
                report.findings.length > 0 ? 'text-rose-500' : 'text-emerald-500'
              }`}
            >
              Last report: {report.findings.length} finding(s)
            </span>
            <ArrowRight className="w-3.5 h-3.5 text-sky-500" />
          </button>
        )}
      </div>

      {/* Focused Daily Workspace Card */}
      <section className={`rounded-xl border divide-y overflow-hidden ${panel} ${divider}`}>
        <div className="p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">Scan Targets</h2>
              <p className={`text-xs mt-0.5 ${subtle}`}>
                {proMode
                  ? 'Choose one or more local folders, files, or .zip / .jar / .apk archives to inspect.'
                  : 'Choose any folder, file, or installer on this device to check safely.'}
              </p>
            </div>
            {targets.length > 0 && (
              <button
                type="button"
                onClick={onClearTargets}
                className="flex items-center gap-1.5 text-xs font-medium text-rose-500 hover:underline whitespace-nowrap shrink-0"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Clear all ({targets.length})</span>
              </button>
            )}
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              if (e.dataTransfer?.files?.length) {
                onDropFiles(e.dataTransfer.files);
              }
            }}
            className={`relative rounded-xl border border-dashed p-9 text-center transition-colors overflow-hidden ${
              dragOver
                ? 'border-sky-400 bg-sky-500/12'
                : darkMode
                  ? 'border-slate-700/90 bg-[#080D18] bg-dot-dark'
                  : 'border-slate-300 bg-slate-50/90 bg-dot-light'
            }`}
          >
            <div className="max-w-lg mx-auto space-y-5 relative z-10">
              {/* Multi-color visual discipline strip */}
              <div className="flex items-center justify-center gap-3" aria-hidden="true">
                <span className="w-9 h-9 rounded-lg bg-amber-500/12 border border-amber-500/25 text-amber-500 flex items-center justify-center">
                  <KeyRound className="w-4 h-4" />
                </span>
                <span className="w-9 h-9 rounded-lg bg-rose-500/12 border border-rose-500/25 text-rose-500 flex items-center justify-center">
                  <ShieldAlert className="w-4 h-4" />
                </span>
                <span className="w-9 h-9 rounded-lg bg-sky-500/12 border border-sky-500/25 text-sky-500 flex items-center justify-center">
                  <FileCode2 className="w-4 h-4" />
                </span>
                <span className="w-9 h-9 rounded-lg bg-violet-500/12 border border-violet-500/25 text-violet-500 flex items-center justify-center">
                  <Archive className="w-4 h-4" />
                </span>
              </div>

              <div className="space-y-1.5">
                <div className="text-base font-display font-semibold">
                  Drop folders or files here, or pick from your device
                </div>
                <p className={`text-xs ${subtle}`}>
                  Inspects source code, credentials, executables, documents, and compressed archives locally.
                </p>
              </div>

              <div className="flex flex-wrap items-center justify-center gap-3">
                <button
                  type="button"
                  onClick={onPickFolder}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-gradient-to-r from-indigo-600 via-blue-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 shadow-sm shadow-indigo-500/25"
                >
                  <FolderOpen className="w-4 h-4" />
                  <span>Add Folder</span>
                </button>
                <button
                  type="button"
                  onClick={onPickFiles}
                  className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
                >
                  <FilePlus2 className="w-4 h-4 text-sky-500" />
                  <span>Add Files</span>
                </button>
              </div>
            </div>
          </div>

          {targets.length > 0 && (
            <ul className={`divide-y rounded-lg border ${divider}`} aria-label="Queued scan targets">
              {targets.map((t) => (
                <li
                  key={t.id}
                  className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs"
                >
                  <span className="font-mono truncate">{t.label}</span>
                  <button
                    type="button"
                    onClick={() => onRemoveTarget(t.id)}
                    aria-label={`Remove ${t.label}`}
                    className={`p-1 rounded hover:text-rose-500 shrink-0 ${subtle}`}
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Live Scan Accent Bar when Running */}
        {scanning && (
          <div className="h-1.5 w-full bg-slate-800/30 overflow-hidden">
            <div className="h-full w-2/3 bg-gradient-to-r from-indigo-500 via-sky-500 to-emerald-400 animate-pulse" />
          </div>
        )}

        {/* Clean Single-Line Profile Summary + Run Action */}
        <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            <span className={`tabular-nums ${subtle}`}>
              {scanning ? `Scanning file #${scanProgress}…` : statusLabel}
            </span>
            <span aria-hidden="true" className={subtle}>·</span>
            {proMode ? (
              <>
                <span className={`tabular-nums ${subtle}`}>
                  {presetLabel} ({enabledChecks.length} engines{scanArchives ? ', ZIP' : ''})
                </span>
                <span aria-hidden="true" className={subtle}>·</span>
                <span className={firewallEnabled ? 'text-emerald-500 font-medium' : 'text-amber-500 font-medium'}>
                  Firewall {firewallEnabled ? 'On' : 'Off'}
                </span>
                <button
                  type="button"
                  onClick={onOpenSettings}
                  className="inline-flex items-center gap-1 text-sky-500 hover:underline font-medium"
                >
                  <Settings className="w-3.5 h-3.5" />
                  <span>Configure in Settings</span>
                </button>
              </>
            ) : (
              <>
                <span className={firewallEnabled ? 'text-emerald-500 font-medium' : 'text-amber-500 font-medium'}>
                  {firewallEnabled ? 'Protection Active' : 'Protection Paused'}
                </span>
                <button
                  type="button"
                  onClick={onOpenSettings}
                  className="inline-flex items-center gap-1 text-sky-500 hover:underline font-medium"
                >
                  <Settings className="w-3.5 h-3.5" />
                  <span>Settings</span>
                </button>
              </>
            )}
          </div>

          {scanning ? (
            <button
              type="button"
              onClick={onCancelScan}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 shadow-sm shadow-rose-500/20"
            >
              <Pause className="w-4 h-4" />
              <span className="tabular-nums">Stop Scan ({scanProgress})</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onRunScan}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-gradient-to-r from-indigo-600 via-blue-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 shadow-sm shadow-indigo-500/25"
            >
              <Play className="w-4 h-4" />
              <span>Run Local Scan</span>
            </button>
          )}
        </div>
      </section>
    </div>
  );
}
