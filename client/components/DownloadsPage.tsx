import { Check, Copy, Download, MonitorDown, Shield, Smartphone, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { formatBytes } from '../utils';
import type { DesktopStatusInfo } from './WindowsSetupView';

interface ArtifactMeta {
  id: string;
  available: boolean;
  source?: 'local' | 'external' | 'unavailable';
  filename: string;
  sizeBytes: number;
  sha256: string | null;
  externalUrl?: string | null;
}

interface PackageInfo {
  available: boolean;
  filename: string;
  sizeBytes: number;
  sha256: string | null;
  version?: string;
  targets?: Record<string, ArtifactMeta>;
}

type OsTab = 'windows' | 'linux' | 'macos' | 'mobile';

interface DownloadsPageProps {
  darkMode: boolean;
  desktopStatus: DesktopStatusInfo | null;
  canInstallPwa: boolean;
  isStandalone: boolean;
  isIOS: boolean;
  onInstallPwa: () => void;
  onOpenSetupWizard: () => void;
}

function detectInitialOsTab(): OsTab {
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes('android') || ua.includes('iphone') || ua.includes('ipad') || ua.includes('cros')) {
    return 'mobile';
  }
  if (ua.includes('mac os') || ua.includes('macintosh')) return 'macos';
  if (ua.includes('linux')) return 'linux';
  return 'windows';
}

export function DownloadsPage({
  darkMode,
  desktopStatus,
  canInstallPwa,
  isStandalone,
  isIOS,
  onInstallPwa,
  onOpenSetupWizard,
}: DownloadsPageProps) {
  const [pkg, setPkg] = useState<PackageInfo | null>(null);
  const [loading, setLoading] = useState(false);
  const [osTab, setOsTab] = useState<OsTab>(() => detectInitialOsTab());
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [uninstalling, setUninstalling] = useState(false);
  const [uninstallMessage, setUninstallMessage] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    fetch('/api/desktop/package-info')
      .then((res) => res.json())
      .then((data: PackageInfo) => {
        if (!cancelled) setPkg(data);
      })
      .catch(() => {
        if (!cancelled) {
          setPkg({
            available: false,
            filename: 'starkscan-setup.exe',
            sizeBytes: 0,
            sha256: null,
            targets: {},
          });
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const panel = darkMode
    ? 'bg-[#0F1624] border-slate-800/90 text-slate-100'
    : 'bg-white border-slate-200/90 text-slate-900 shadow-xs';
  const subtle = darkMode ? 'text-slate-400' : 'text-slate-600';
  const divider = darkMode ? 'border-slate-800/85 divide-slate-800/85' : 'border-slate-200/90 divide-slate-200/90';
  const secondaryBtn = darkMode
    ? 'border-slate-700 bg-[#0A0F1C] hover:bg-slate-800 text-slate-200'
    : 'border-slate-300 bg-white hover:bg-slate-50 text-slate-800';

  const copyText = (text: string, id: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  const handleUninstall = async () => {
    setUninstalling(true);
    setUninstallMessage(null);
    try {
      const res = await fetch('/api/desktop/uninstall', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Uninstall failed');
      setUninstallMessage('Desktop registration and shortcuts removed.');
    } catch (err) {
      setUninstallMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setUninstalling(false);
    }
  };

  const winMeta =
    pkg?.targets?.['windows-exe'] ??
    (pkg
      ? {
          id: 'windows-exe',
          available: pkg.available,
          filename: pkg.filename,
          sizeBytes: pkg.sizeBytes,
          sha256: pkg.sha256,
        }
      : null);
  const linuxMeta = pkg?.targets?.['linux-x64'] ?? null;
  const macArmMeta = pkg?.targets?.['macos-arm64'] ?? null;
  const macIntelMeta = pkg?.targets?.['macos-x64'] ?? null;
  const androidApkMeta = pkg?.targets?.['android-apk'] ?? null;

  const renderArtifactRow = (meta: ArtifactMeta | null, label: string, downloadKey: string) => (
    <div key={downloadKey} className="p-6 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="text-sm font-semibold">{label}</div>
          <div className="font-mono text-xs text-indigo-500 truncate">
            {meta?.filename || downloadKey}
          </div>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <span className={`text-xs font-mono tabular-nums ${subtle}`}>
            {loading
              ? 'Checking…'
              : meta?.available
                ? meta.sizeBytes > 0
                  ? formatBytes(meta.sizeBytes)
                  : 'External release'
                : 'External host unset'}
          </span>
          {meta?.available ? (
            <a
              href={`/api/download/${downloadKey}`}
              {...(meta.source === 'external'
                ? { target: '_blank', rel: 'noopener noreferrer' }
                : { download: meta.filename })}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-gradient-to-r from-indigo-600 via-blue-600 to-cyan-600 hover:from-indigo-500 hover:to-cyan-500 text-white text-xs font-semibold whitespace-nowrap shrink-0 shadow-sm shadow-indigo-500/20"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download</span>
            </a>
          ) : (
            <span className={`text-xs font-mono ${subtle}`}>Build or host URL</span>
          )}
        </div>
      </div>

      {meta?.sha256 && (
        <div className="flex items-center justify-between gap-3 pt-1">
          <div className="min-w-0 text-xs">
            <span className={`mr-2 ${subtle}`}>SHA-256:</span>
            <span className="font-mono break-all text-sky-500">{meta.sha256}</span>
          </div>
          <button
            type="button"
            onClick={() => copyText(meta.sha256!, downloadKey)}
            aria-label={`Copy ${label} SHA-256`}
            className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border text-xs shrink-0 ${secondaryBtn}`}
          >
            {copiedId === downloadKey ? (
              <Check className="w-3.5 h-3.5 text-emerald-500" />
            ) : (
              <Copy className="w-3.5 h-3.5" />
            )}
            <span>{copiedId === downloadKey ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      )}
    </div>
  );

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="space-y-1.5">
        <div className="flex items-center gap-2.5">
          <span className="w-8 h-8 rounded-lg bg-violet-500/15 border border-violet-500/25 text-violet-500 flex items-center justify-center shrink-0">
            <MonitorDown className="w-4 h-4" />
          </span>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight">
            Offline Installers &amp; Mobile Apps
          </h1>
        </div>
        <p className={`text-sm ${subtle}`}>
          Download standalone installers for Windows, Linux, macOS, or run Stark Scan offline on Android and iOS.
        </p>
      </div>

      {desktopStatus?.isDesktopExe ? (
        <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
          <div className="p-6 space-y-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-emerald-500">
              <Shield className="w-4 h-4" />
              <span>Running inside Offline Desktop App ({desktopStatus.platform})</span>
            </div>
            <div className={`text-xs font-mono break-all ${subtle}`}>{desktopStatus.execPath}</div>
            <div className={`text-xs ${subtle}`}>
              Status: {desktopStatus.installed ? 'Installed' : 'Running Portable'}
            </div>
          </div>

          {uninstallMessage && (
            <div className="px-6 py-3 text-xs font-medium text-indigo-500">{uninstallMessage}</div>
          )}

          <div className="p-6 flex flex-wrap items-center gap-3">
            {!desktopStatus.installed ? (
              <button
                type="button"
                onClick={onOpenSetupWizard}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold whitespace-nowrap shrink-0"
              >
                <MonitorDown className="w-4 h-4" />
                <span>Open Setup Wizard</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={uninstalling}
                onClick={handleUninstall}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 text-rose-500 text-xs font-semibold whitespace-nowrap shrink-0"
              >
                <Trash2 className="w-4 h-4" />
                <span>{uninstalling ? 'Uninstalling…' : 'Uninstall Stark Scan'}</span>
              </button>
            )}
          </div>
        </section>
      ) : (
        <section className={`rounded-xl border divide-y ${panel} ${divider}`}>
          <div className="p-4">
            <div
              className={`grid grid-cols-2 sm:grid-cols-4 gap-1 p-1 rounded-lg border ${
                darkMode ? 'bg-[#080D18] border-slate-800' : 'bg-slate-100 border-slate-200'
              }`}
              role="tablist"
              aria-label="Target operating system"
            >
              {(
                [
                  { id: 'windows', label: 'Windows (.exe)', activeCls: 'bg-sky-600 text-white shadow-xs' },
                  { id: 'linux', label: 'Linux', activeCls: 'bg-amber-500 text-slate-950 font-semibold shadow-xs' },
                  { id: 'macos', label: 'macOS', activeCls: 'bg-violet-600 text-white shadow-xs' },
                  { id: 'mobile', label: 'Android / Mobile', activeCls: 'bg-emerald-600 text-white shadow-xs' },
                ] as Array<{ id: OsTab; label: string; activeCls: string }>
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={osTab === tab.id}
                  onClick={() => setOsTab(tab.id)}
                  className={`px-3 py-2 rounded-md text-xs font-medium transition-colors whitespace-nowrap truncate ${
                    osTab === tab.id
                      ? tab.activeCls
                      : darkMode
                        ? 'text-slate-400 hover:text-slate-200'
                        : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {osTab === 'windows' && (
            <>
              <div className="p-6 space-y-2">
                <p className={`text-sm leading-relaxed ${subtle}`}>
                  Standalone Windows 10/11 (x64) installer executable. Double-click to install to your user Programs folder, Start Menu, and Desktop—or choose <em>Run Portable</em>.
                </p>
                <button
                  type="button"
                  onClick={onOpenSetupWizard}
                  className="text-xs font-medium text-indigo-500 hover:underline whitespace-nowrap shrink-0"
                >
                  Preview Windows Installer UI →
                </button>
              </div>
              {renderArtifactRow(winMeta, 'Windows 10 / 11 (x64)', 'windows-exe')}
            </>
          )}

          {osTab === 'linux' && (
            <>
              <div className="p-6 space-y-3">
                <p className={`text-sm leading-relaxed ${subtle}`}>
                  Self-contained Linux x64 binary embedding the offline security scanner and UI with zero runtime dependencies.
                </p>
                <div className="p-3.5 rounded-lg bg-[#070A0F] border border-slate-800 text-xs font-mono text-slate-200">
                  chmod +x starkscan-linux-x64 &amp;&amp; ./starkscan-linux-x64 --install
                </div>
              </div>
              {renderArtifactRow(linuxMeta, 'Linux (x86_64 ELF)', 'linux-x64')}
            </>
          )}

          {osTab === 'macos' && (
            <>
              <div className="p-6 space-y-3">
                <p className={`text-sm leading-relaxed ${subtle}`}>
                  Standalone macOS binaries bundling the scanner engine and UI for offline use.
                </p>
                <div className="p-3.5 rounded-lg bg-[#070A0F] border border-slate-800 text-xs font-mono text-slate-200">
                  chmod +x starkscan-macos-* &amp;&amp; ./starkscan-macos-* --install
                </div>
              </div>
              {renderArtifactRow(macArmMeta, 'macOS Apple Silicon (M1–M4)', 'macos-arm64')}
              {renderArtifactRow(macIntelMeta, 'macOS Intel (x64)', 'macos-x64')}
            </>
          )}

          {osTab === 'mobile' && (
            <>
              <div className="p-6 space-y-2">
                <div className="flex items-center gap-2 text-sm font-semibold">
                  <Smartphone className="w-4 h-4 text-indigo-500" />
                  <span>Android (.apk) &amp; Offline Mobile App</span>
                </div>
                <p className={`text-sm leading-relaxed ${subtle}`}>
                  Build the included Capacitor Android project via GitHub Actions or Android Studio, or install directly from your mobile browser for instant offline access.
                </p>
              </div>

              {androidApkMeta?.available ? (
                renderArtifactRow(androidApkMeta, 'Android 8.0+ (Offline APK)', 'android-apk')
              ) : (
                <div className="p-6 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-medium">Capacitor Android Project</span>
                    <span className="text-xs font-mono text-indigo-500">android/</span>
                  </div>
                  <p className={`text-xs ${subtle}`}>
                    Push to GitHub to produce <code className="font-mono">starkscan-android.apk</code> via{' '}
                    <code className="font-mono">.github/workflows/build-packages.yml</code>, or build locally with Android Studio /{' '}
                    <code className="font-mono">npm run build:apk</code>.
                  </p>
                </div>
              )}

              <div className="p-6 space-y-3">
                {isStandalone ? (
                  <div className="text-xs font-medium text-emerald-500">
                    Stark Scan is already running as an installed offline app on this device.
                  </div>
                ) : (
                  <>
                    <ol className={`text-xs space-y-1.5 list-decimal list-inside ${subtle}`}>
                      {isIOS ? (
                        <>
                          <li>Tap the <strong>Share</strong> button in Safari.</li>
                          <li>Scroll down and tap <strong>Add to Home Screen</strong>.</li>
                        </>
                      ) : (
                        <>
                          <li>On Android Chrome or Edge, tap <strong>⋮ → Install app</strong> for instant offline use.</li>
                          <li>On ChromeOS, click the <strong>Install</strong> icon in the address bar.</li>
                        </>
                      )}
                    </ol>
                    {canInstallPwa && (
                      <button
                        type="button"
                        onClick={onInstallPwa}
                        className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold whitespace-nowrap shrink-0"
                      >
                        <Download className="w-4 h-4" />
                        <span>Install Offline App Now</span>
                      </button>
                    )}
                  </>
                )}
              </div>
            </>
          )}
        </section>
      )}
    </div>
  );
}
