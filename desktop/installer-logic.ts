import path from 'node:path';

export interface DesktopCliArgs {
  install: boolean;
  uninstall: boolean;
  portable: boolean;
  silent: boolean;
  help: boolean;
  version: boolean;
  noLaunch: boolean;
  modeOverride?: 'setup' | 'app';
  port?: number;
}

export interface WindowsInstallPaths {
  installDir: string;
  installedExe: string;
  iconFile: string;
  webViewProfileDir: string;
  startMenuDir: string;
  startMenuShortcut: string;
  desktopDir: string;
  desktopShortcut: string;
  regUninstallKey: string;
}

export function parseDesktopArgs(argv: string[]): DesktopCliArgs {
  const out: DesktopCliArgs = {
    install: false,
    uninstall: false,
    portable: false,
    silent: false,
    help: false,
    version: false,
    noLaunch: false,
  };

  for (const raw of argv) {
    const arg = raw.trim();
    if (!arg) continue;
    const lower = arg.toLowerCase();
    if (lower === '--install' || lower === '/install') out.install = true;
    else if (lower === '--uninstall' || lower === '/uninstall') out.uninstall = true;
    else if (lower === '--portable' || lower === '/portable') out.portable = true;
    else if (lower === '--silent' || lower === '/s' || lower === '/silent') out.silent = true;
    else if (lower === '--no-launch') out.noLaunch = true;
    else if (lower === '-h' || lower === '--help' || lower === '/?') out.help = true;
    else if (lower === '-v' || lower === '--version') out.version = true;
    else if (lower === '--mode=setup') out.modeOverride = 'setup';
    else if (lower === '--mode=app') out.modeOverride = 'app';
    else if (lower.startsWith('--port=')) {
      const n = Number(arg.slice('--port='.length));
      if (Number.isInteger(n) && n >= 0 && n <= 65535) {
        out.port = n;
      }
    }
  }

  return out;
}

export function getWindowsInstallPaths(env: Record<string, string | undefined>): WindowsInstallPaths {
  const userProfile = env.USERPROFILE || 'C:\\Users\\Default';
  const localAppData = env.LOCALAPPDATA || path.win32.join(userProfile, 'AppData', 'Local');
  const appData = env.APPDATA || path.win32.join(userProfile, 'AppData', 'Roaming');

  const installDir = path.win32.join(localAppData, 'Programs', 'starkscan');
  const installedExe = path.win32.join(installDir, 'starkscan.exe');
  const iconFile = path.win32.join(installDir, 'starkscan.ico');
  const webViewProfileDir = path.win32.join(localAppData, 'starkscan', 'WebViewProfile');
  const startMenuDir = path.win32.join(appData, 'Microsoft', 'Windows', 'Start Menu', 'Programs');
  const startMenuShortcut = path.win32.join(startMenuDir, 'starkscan.lnk');
  const desktopDir = path.win32.join(userProfile, 'Desktop');
  const desktopShortcut = path.win32.join(desktopDir, 'starkscan.lnk');
  const regUninstallKey = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\starkscan';

  return {
    installDir,
    installedExe,
    iconFile,
    webViewProfileDir,
    startMenuDir,
    startMenuShortcut,
    desktopDir,
    desktopShortcut,
    regUninstallKey,
  };
}

export function normalizeWinPath(p: string): string {
  return path.win32.normalize(p).replace(/[\\\/]+$/, '').toLowerCase();
}

export function shouldOpenInstallerByDefault(
  execPath: string,
  installDir: string,
  args: DesktopCliArgs,
): 'setup' | 'app' {
  if (args.modeOverride) return args.modeOverride;
  if (args.portable || args.install || args.uninstall) return 'app';

  const normalizedExec = normalizeWinPath(execPath);
  const normalizedInstallDir = normalizeWinPath(installDir);
  if (normalizedExec.startsWith(normalizedInstallDir + '\\')) {
    return 'app';
  }

  const base = path.win32.basename(execPath).toLowerCase();
  if (base.includes('setup') || base.includes('install')) {
    return 'setup';
  }
  return 'app';
}

export function psQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

export function encodePowerShellUtf16Base64(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

export interface InstallScriptOptions {
  paths: WindowsInstallPaths;
  createStartMenuShortcut: boolean;
  createDesktopShortcut: boolean;
  version: string;
  estimatedSizeKb: number;
}

export function buildPowerShellInstallScript(opts: InstallScriptOptions): string {
  const { paths } = opts;
  const lines: string[] = [
    '$ErrorActionPreference = "Stop"',
    '$ws = New-Object -ComObject WScript.Shell',
  ];

  const emitShortcut = (lnkPath: string) => {
    lines.push(
      `$lnk = $ws.CreateShortcut(${psQuote(lnkPath)})`,
      `$lnk.TargetPath = ${psQuote(paths.installedExe)}`,
      `$lnk.WorkingDirectory = ${psQuote(paths.installDir)}`,
      `$lnk.IconLocation = ${psQuote(`${paths.iconFile},0`)}`,
      `$lnk.Description = ${psQuote('Stark Scan — Offline Read-Only Security Scanner')}`,
      '$lnk.Save()',
    );
  };

  if (opts.createStartMenuShortcut) {
    lines.push(`New-Item -ItemType Directory -Force -Path ${psQuote(paths.startMenuDir)} | Out-Null`);
    emitShortcut(paths.startMenuShortcut);
  }
  if (opts.createDesktopShortcut) {
    lines.push(`if (Test-Path ${psQuote(paths.desktopDir)}) {`);
    emitShortcut(paths.desktopShortcut);
    lines.push('}');
  }

  lines.push(
    `$regKey = ${psQuote(paths.regUninstallKey)}`,
    'New-Item -Path $regKey -Force | Out-Null',
    `New-ItemProperty -Path $regKey -Name 'DisplayName' -Value 'Stark Scan' -PropertyType String -Force | Out-Null`,
    `New-ItemProperty -Path $regKey -Name 'DisplayVersion' -Value ${psQuote(opts.version)} -PropertyType String -Force | Out-Null`,
    `New-ItemProperty -Path $regKey -Name 'Publisher' -Value 'Stark Scan' -PropertyType String -Force | Out-Null`,
    `New-ItemProperty -Path $regKey -Name 'InstallLocation' -Value ${psQuote(paths.installDir)} -PropertyType String -Force | Out-Null`,
    `New-ItemProperty -Path $regKey -Name 'DisplayIcon' -Value ${psQuote(paths.iconFile)} -PropertyType String -Force | Out-Null`,
    `New-ItemProperty -Path $regKey -Name 'UninstallString' -Value ${psQuote(`"${paths.installedExe}" --uninstall`)} -PropertyType String -Force | Out-Null`,
    `New-ItemProperty -Path $regKey -Name 'EstimatedSize' -Value ${Math.max(1, Math.round(opts.estimatedSizeKb))} -PropertyType DWord -Force | Out-Null`,
    `New-ItemProperty -Path $regKey -Name 'NoModify' -Value 1 -PropertyType DWord -Force | Out-Null`,
    `New-ItemProperty -Path $regKey -Name 'NoRepair' -Value 1 -PropertyType DWord -Force | Out-Null`,
  );

  return lines.join('\n');
}

export function buildPowerShellUninstallScript(paths: WindowsInstallPaths): string {
  return [
    '$ErrorActionPreference = "SilentlyContinue"',
    `Remove-Item -Path ${psQuote(paths.desktopShortcut)} -Force`,
    `Remove-Item -Path ${psQuote(paths.startMenuShortcut)} -Force`,
    `Remove-Item -Path ${psQuote(paths.regUninstallKey)} -Recurse -Force`,
  ].join('\n');
}

export function findWindowsBrowserCandidates(env: Record<string, string | undefined>): string[] {
  const pf = env.ProgramFiles || 'C:\\Program Files';
  const pf86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const localAppData = env.LOCALAPPDATA || '';

  const candidates = [
    path.win32.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    path.win32.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    path.win32.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
    path.win32.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
  ];

  if (localAppData) {
    candidates.push(
      path.win32.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.win32.join(localAppData, 'Programs', 'Opera', 'launcher.exe'),
    );
  }

  return candidates;
}
