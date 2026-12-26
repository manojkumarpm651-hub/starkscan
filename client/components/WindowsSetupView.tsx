import { CheckCircle2, FolderOpen, MonitorDown, Play, Shield, Terminal } from 'lucide-react';
import { useState } from 'react';

export interface DesktopStatusInfo {
  isDesktopExe: boolean;
  platform: string;
  mode: 'setup' | 'app';
  installed: boolean;
  installDir?: string;
  installedExe?: string;
  execPath?: string;
  version?: string;
}

interface WindowsSetupViewProps {
  darkMode: boolean;
  status: DesktopStatusInfo | null;
  onContinueToScanner: () => void;
}

export function WindowsSetupView({
  darkMode,
  status,
  onContinueToScanner,
}: WindowsSetupViewProps) {
  const [desktopShortcut, setDesktopShortcut] = useState(true);
  const [startMenuShortcut, setStartMenuShortcut] = useState(true);
  const [launchAfterInstall, setLaunchAfterInstall] = useState(true);
  const [installing, setInstalling] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [installSuccess, setInstallSuccess] = useState<{
    installedExe: string;
    launchTriggered: boolean;
  } | null>(null);

  const card = darkMode
    ? 'bg-[#101520] border-slate-800/80 text-slate-100'
    : 'bg-white border-slate-200 text-slate-900 shadow-sm';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-500';
  const surface = darkMode ? 'bg-[#070A0F] border-slate-800' : 'bg-slate-50 border-slate-200';

  const isInsideDesktopExe = Boolean(status?.isDesktopExe);
  const targetDir = status?.installDir || '%LOCALAPPDATA%\\Programs\\starkscan';
  const targetExe = status?.installedExe || '%LOCALAPPDATA%\\Programs\\starkscan\\starkscan.exe';

  const handleInstall = async () => {
    setInstalling(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/desktop/install', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          createDesktopShortcut: desktopShortcut,
          createStartMenuShortcut: startMenuShortcut,
          launchAfterInstall,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Installation failed');
      }
      setInstallSuccess({
        installedExe: data.installedExe,
        launchTriggered: Boolean(data.launchTriggered),
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setInstalling(false);
    }
  };

  return (
    <div className="max-w-2xl mx-auto py-8">
      <div className={`rounded-2xl border overflow-hidden ${card}`}>
        <div
          className={`px-6 py-5 border-b flex items-center justify-between gap-4 ${
            darkMode ? 'border-slate-800/80' : 'border-slate-200'
          }`}
        >
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-indigo-500 via-violet-500 to-fuchsia-500 flex items-center justify-center text-white shadow-md shadow-indigo-500/20 shrink-0">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight">Install starkscan for Windows</h1>
              <p className={`text-xs ${subtle}`}>
                Offline standalone security scanner · No admin rights or internet required
              </p>
            </div>
          </div>
          <span className="text-[11px] font-mono px-2.5 py-1 rounded-md border border-indigo-500/30 bg-indigo-500/10 text-indigo-400 shrink-0">
            v{status?.version || '1.0.0'}
          </span>
        </div>

        <div className="p-6 space-y-5">
          {installSuccess ? (
            <div className="space-y-4">
              <div className="p-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 flex items-start gap-3">
                <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                <div className="space-y-1 min-w-0">
                  <div className="text-sm font-semibold text-emerald-400">
                    starkscan installed successfully
                  </div>
                  <p className={`text-xs break-all font-mono ${subtle}`}>
                    {installSuccess.installedExe}
                  </p>
                  <p className={`text-xs ${subtle}`}>
                    Registered in Windows Installed Apps and shortcuts created.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-3">
                <button
                  type="button"
                  onClick={onContinueToScanner}
                  className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-medium"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>Open Scanner Now</span>
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className={`p-4 rounded-xl border space-y-2 ${surface}`}>
                <div className={`text-xs font-medium flex items-center gap-1.5 ${subtle}`}>
                  <FolderOpen className="w-3.5 h-3.5 text-indigo-400" />
                  <span>Destination Folder (Per-User, No UAC Prompt)</span>
                </div>
                <div className="font-mono text-xs break-all">{targetDir}</div>
                <div className={`font-mono text-[11px] break-all ${subtle}`}>{targetExe}</div>
              </div>

              <div className="space-y-2.5">
                <label className={`flex items-center gap-3 p-3 rounded-xl border cursor-pointer ${surface}`}>
                  <input
                    type="checkbox"
                    checked={startMenuShortcut}
                    onChange={(e) => setStartMenuShortcut(e.target.checked)}
                    className="accent-indigo-600 w-4 h-4"
                  />
                  <div>
                    <div className="text-sm font-medium">Create Start Menu shortcut</div>
                    <div className={`text-xs ${subtle}`}>
                      Pin starkscan in Windows Start Menu &amp; Settings Apps list
                    </div>
                  </div>
                </label>

                <label className={`flex items-center gap-3 p-3 rounded-xl border cursor-pointer ${surface}`}>
                  <input
                    type="checkbox"
                    checked={desktopShortcut}
                    onChange={(e) => setDesktopShortcut(e.target.checked)}
                    className="accent-indigo-600 w-4 h-4"
                  />
                  <div>
                    <div className="text-sm font-medium">Create Desktop shortcut</div>
                    <div className={`text-xs ${subtle}`}>
                      Add a starkscan launcher icon to your Desktop
                    </div>
                  </div>
                </label>

                <label className={`flex items-center gap-3 p-3 rounded-xl border cursor-pointer ${surface}`}>
                  <input
                    type="checkbox"
                    checked={launchAfterInstall}
                    onChange={(e) => setLaunchAfterInstall(e.target.checked)}
                    className="accent-indigo-600 w-4 h-4"
                  />
                  <div>
                    <div className="text-sm font-medium">Launch starkscan after installation</div>
                    <div className={`text-xs ${subtle}`}>
                      Open the installed desktop window immediately once copied
                    </div>
                  </div>
                </label>
              </div>

              {!isInsideDesktopExe && (
                <div className="p-3 rounded-xl border border-amber-500/30 bg-amber-500/10 text-xs text-amber-300 flex items-start gap-2">
                  <Terminal className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>
                    Browser preview detected. Download and run <code className="font-mono">starkscan-setup.exe</code> on Windows 10/11 to write shortcuts and register the app.
                  </span>
                </div>
              )}

              {errorMsg && (
                <div className="p-3 rounded-xl border border-rose-500/30 bg-rose-500/10 text-xs text-rose-400">
                  {errorMsg}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                <button
                  type="button"
                  onClick={onContinueToScanner}
                  className={`px-4 py-2 rounded-lg border text-xs font-medium ${card} hover:border-indigo-500/50`}
                >
                  Run Portable (Skip Install)
                </button>

                <button
                  type="button"
                  disabled={installing || !isInsideDesktopExe}
                  onClick={handleInstall}
                  className="flex items-center gap-1.5 px-5 py-2.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-45 text-white text-xs font-semibold"
                >
                  <MonitorDown className="w-4 h-4" />
                  <span>{installing ? 'Installing...' : 'Install starkscan'}</span>
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
