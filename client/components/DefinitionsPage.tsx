import { Check, Copy, Database, Download, FileCode2, Hash, Plus, RefreshCw, Trash2, Upload } from 'lucide-react';
import { useRef, useState } from 'react';
import { type DefinitionsMeta, evaluateDefinitionFreshness } from '../definitions-logic';
import { computeSha256HexFromBytes, formatHashListEntry } from '../utils';
import type { YaraBundleMeta } from '../yara-store';

interface DefinitionsPageProps {
  darkMode: boolean;
  proMode: boolean;
  onEnableProMode: () => void;
  hashesText: string;
  hashesFileName: string;
  defsMeta: DefinitionsMeta;
  defsSyncing: boolean;
  defsError: string | null;
  yaraMeta: YaraBundleMeta;
  onSyncOnline: () => void;
  onExportOfflineBundle: () => void;
  onLoadHashesFile: (name: string, text: string) => void;
  onAppendHashEntry: (entryLine: string) => void;
  onClearHashes: () => void;
  onLoadYaraFile: (name: string, text: string) => void;
  onClearYaraRules: () => void;
}

export function DefinitionsPage({
  darkMode,
  proMode,
  onEnableProMode,
  hashesText,
  hashesFileName,
  defsMeta,
  defsSyncing,
  defsError,
  yaraMeta,
  onSyncOnline,
  onExportOfflineBundle,
  onLoadHashesFile,
  onAppendHashEntry,
  onClearHashes,
  onLoadYaraFile,
  onClearYaraRules,
}: DefinitionsPageProps) {
  const [sampleText, setSampleText] = useState('starkscan');
  const [computedHex, setComputedHex] = useState(
    '39589f2c1f74df092708f7c4f3164d84d491644865386416f8e2e66b1cc35d1e',
  );
  const [computedLabel, setComputedLabel] = useState('sample-input');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const fileHashInputRef = useRef<HTMLInputElement>(null);
  const listFileInputRef = useRef<HTMLInputElement>(null);
  const yaraFileInputRef = useRef<HTMLInputElement>(null);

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

  const handleCopy = (value: string, id: string) => {
    navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  const handleTextChange = async (val: string) => {
    setSampleText(val);
    setComputedLabel('text-input');
    try {
      const hex = await computeSha256HexFromBytes(new TextEncoder().encode(val));
      setComputedHex(hex);
    } catch {
      setComputedHex('(crypto unavailable)');
    }
  };

  const handleHashLocalFile = async (file: File | undefined) => {
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    const hex = await computeSha256HexFromBytes(buf);
    setComputedLabel(file.name);
    setSampleText(`[File: ${file.name} (${file.size} bytes)]`);
    setComputedHex(hex);
  };

  const handleLoadBlocklistFile = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    onLoadHashesFile(file.name, text);
  };

  const entryLine = formatHashListEntry(computedHex, computedLabel);
  const loadedCount = hashesText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#')).length;
  const freshness = evaluateDefinitionFreshness(defsMeta);

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="space-y-1.5">
        <div className="flex items-center gap-2.5">
          <span className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/25 text-emerald-500 flex items-center justify-center shrink-0">
            <Database className="w-4 h-4" />
          </span>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight">
            {proMode ? 'Threat Definitions & Hash Tool' : 'Threat Database'}
          </h1>
        </div>
        <p className={`text-sm ${subtle}`}>
          {proMode
            ? 'Automatic monthly threat feed sync, offline signature bundles, YARA rules, and local SHA-256 inspection.'
            : 'Monthly threat signature updates and offline file import.'}
        </p>
      </div>

      {/* Section 1: Threat Feed & Offline Database */}
      <section className={`rounded-xl border divide-y overflow-hidden ${panel} ${divider}`}>
        <div className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3.5 min-w-0">
            <span className="w-9 h-9 rounded-lg bg-emerald-500/12 text-emerald-500 flex items-center justify-center shrink-0 mt-0.5">
              <Database className="w-4 h-4" />
            </span>
            <div className="space-y-1 min-w-0">
              <h2 className="text-sm font-semibold">
                {proMode ? 'Active Malware Signature Database (MAL001)' : 'Malware Threat Signatures'}
              </h2>
              <div className={`flex flex-wrap items-center gap-2 text-xs tabular-nums ${subtle}`}>
                <span className={loadedCount > 0 ? 'text-emerald-500 font-medium' : ''}>
                  {loadedCount > 0
                    ? `${loadedCount.toLocaleString()} signature(s)`
                    : 'No threat definitions loaded yet'}
                </span>
                {proMode && (hashesFileName || defsMeta.provider) && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="truncate">{hashesFileName || defsMeta.provider}</span>
                  </>
                )}
              </div>
              {defsMeta.updatedAt && (
                <div className={`text-xs tabular-nums ${subtle}`}>
                  Updated {new Date(defsMeta.updatedAt).toLocaleDateString()} ·{' '}
                  {freshness.status === 'fresh'
                    ? `Next automatic check in ${freshness.daysRemaining}d`
                    : 'Monthly update due'}
                </div>
              )}
            </div>
          </div>

          {loadedCount > 0 && (
            <button
              type="button"
              onClick={onClearHashes}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-500 hover:underline whitespace-nowrap shrink-0 self-start sm:self-center"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear Definitions</span>
            </button>
          )}
        </div>

        {defsError && (
          <div className="px-6 py-3 bg-amber-500/10 text-xs text-amber-500 font-medium">
            {defsError}
          </div>
        )}

        <div className="p-6 flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={defsSyncing}
            onClick={onSyncOnline}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-emerald-600 to-teal-600 hover:from-emerald-500 hover:to-teal-500 disabled:opacity-50 text-white text-xs font-semibold whitespace-nowrap shrink-0 shadow-sm shadow-emerald-500/20"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${defsSyncing ? 'animate-spin' : ''}`} />
            <span>{defsSyncing ? 'Updating…' : 'Update Online'}</span>
          </button>

          <button
            type="button"
            onClick={() => listFileInputRef.current?.click()}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
          >
            <Upload className="w-3.5 h-3.5 text-indigo-500" />
            <span>Load Offline File</span>
          </button>

          {proMode && (
            <button
              type="button"
              disabled={loadedCount === 0}
              onClick={onExportOfflineBundle}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg border text-xs font-medium disabled:opacity-40 whitespace-nowrap shrink-0 ${secondaryBtn}`}
            >
              <Download className="w-3.5 h-3.5 text-indigo-500" />
              <span>Export Bundle (.txt)</span>
            </button>
          )}

          <input
            ref={listFileInputRef}
            type="file"
            accept=".txt,.sha256,.list"
            className="hidden"
            onChange={(e) => {
              handleLoadBlocklistFile(e.target.files?.[0]);
              e.target.value = '';
            }}
          />
        </div>
      </section>

      {!proMode ? (
        <section className={`rounded-xl border p-5 flex flex-wrap items-center justify-between gap-3 ${panel}`}>
          <p className={`text-xs ${subtle}`}>
            Need custom YARA rules (<code className="font-mono">.yar</code>), offline bundle export, or local SHA-256 hash tools?
          </p>
          <button
            type="button"
            onClick={onEnableProMode}
            className="text-xs font-medium text-indigo-500 hover:underline whitespace-nowrap"
          >
            Enable Security Pro Mode
          </button>
        </section>
      ) : (
        <>
          {/* Section 1B: YARA Pattern Matching Rules (.yar) */}
          <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
        <div className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3.5 min-w-0">
            <span className="w-9 h-9 rounded-lg bg-violet-500/15 text-violet-500 flex items-center justify-center shrink-0 mt-0.5">
              <FileCode2 className="w-4 h-4" />
            </span>
            <div className="space-y-1 min-w-0">
              <h2 className="text-sm font-semibold">YARA Pattern Rules (MAL019)</h2>
              <div className={`text-xs tabular-nums ${subtle}`}>
                <span className="text-violet-500 font-medium">{yaraMeta.count} active YARA rule(s)</span> · {yaraMeta.sourceName}
              </div>
              <p className={`text-xs ${subtle}`}>
                Detects webshells, AMSI bypasses, packed binary markers, and custom community <code className="font-mono">.yar</code> threat signatures locally.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => yaraFileInputRef.current?.click()}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border text-xs font-medium whitespace-nowrap ${secondaryBtn}`}
            >
              <Upload className="w-3.5 h-3.5 text-violet-500" />
              <span>Import .yar Rules</span>
            </button>
            {yaraMeta.updatedAt && (
              <button
                type="button"
                onClick={onClearYaraRules}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-500 hover:underline px-2 py-2 whitespace-nowrap"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>Reset Custom</span>
              </button>
            )}
            <input
              ref={yaraFileInputRef}
              type="file"
              accept=".yar,.yara,.txt"
              className="hidden"
              onChange={async (e) => {
                const file = e.target.files?.[0];
                e.target.value = '';
                if (!file) return;
                const text = await file.text();
                onLoadYaraFile(file.name, text);
              }}
            />
          </div>
        </div>
      </section>

      {/* Section 2: Local SHA-256 Digest Calculator */}
      <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
        <div className="p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-3.5">
              <span className="w-9 h-9 rounded-lg bg-sky-500/15 text-sky-500 flex items-center justify-center shrink-0 mt-0.5">
                <Hash className="w-4 h-4" />
              </span>
              <div>
                <h2 className="text-sm font-semibold">SHA-256 Hash Calculator</h2>
                <p className={`text-xs mt-0.5 ${subtle}`}>
                  Compute standard SHA-256 digests locally from text or any file without uploading it.
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => fileHashInputRef.current?.click()}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border text-xs font-medium whitespace-nowrap shrink-0 ${secondaryBtn}`}
            >
              <Upload className="w-3.5 h-3.5 text-sky-500" />
              <span>Hash Local File</span>
            </button>
            <input
              ref={fileHashInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                handleHashLocalFile(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
          </div>

          <input
            id="hash-input-text"
            aria-label="Input text or inspect a file locally"
            value={sampleText}
            onChange={(e) => handleTextChange(e.target.value)}
            placeholder="Type text or choose a local file to compute SHA-256…"
            className={`w-full px-3.5 py-2.5 rounded-lg border font-mono text-sm outline-none focus:border-indigo-500 ${inputCls}`}
          />
        </div>

        {[
          { label: 'SHA-256 (lowercase hex)', value: computedHex, id: 'hash-lower' },
          { label: 'SHA-256 (UPPERCASE)', value: computedHex.toUpperCase(), id: 'hash-upper' },
          { label: 'Blocklist entry (.txt format)', value: entryLine, id: 'hash-entry' },
        ].map((item) => (
          <div key={item.id} className="px-6 py-4 space-y-1.5">
            <div className={`flex items-center justify-between text-xs ${subtle}`}>
              <span>{item.label}</span>
              <button
                type="button"
                onClick={() => handleCopy(item.value, item.id)}
                className="inline-flex items-center gap-1 text-indigo-500 hover:underline whitespace-nowrap shrink-0"
              >
                {copiedId === item.id ? (
                  <Check className="w-3.5 h-3.5 text-emerald-500" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                <span>{copiedId === item.id ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <div className="font-mono text-xs break-all select-all">{item.value}</div>
          </div>
        ))}

        <div className="p-6 flex flex-wrap items-center justify-between gap-3">
          <span className={`text-xs ${subtle}`}>
            Append this digest to your active local known-bad list so scans flag matching files.
          </span>
          <button
            type="button"
            onClick={() => onAppendHashEntry(entryLine)}
            disabled={!/^[0-9a-f]{64}$/.test(computedHex)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add to Active Blocklist</span>
          </button>
        </div>
      </section>
        </>
      )}
    </div>
  );
}
