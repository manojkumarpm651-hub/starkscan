import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EMBEDDED_ICON_BASE64, EMBEDDED_PNG_ICON_BASE64 } from './embedded-assets.generated.js';
import {
  buildPowerShellInstallScript,
  buildPowerShellUninstallScript,
  encodePowerShellUtf16Base64,
  getWindowsInstallPaths,
  normalizeWinPath,
} from './installer-logic.js';

export interface DesktopInstallOptions {
  createStartMenuShortcut: boolean;
  createDesktopShortcut: boolean;
  launchAfterInstall: boolean;
  version: string;
}

export interface DesktopInstallResult {
  ok: true;
  installDir: string;
  installedExe: string;
  iconFile: string;
  startMenuShortcut: string | null;
  desktopShortcut: string | null;
  launchTriggered: boolean;
}

function runPowerShellEncoded(script: string): void {
  const encoded = encodePowerShellUtf16Base64(script);
  execFileSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
    { stdio: 'pipe', windowsHide: true },
  );
}

export function isInstalledOnDesktop(env: NodeJS.ProcessEnv = process.env): boolean {
  if (process.platform === 'win32') {
    const paths = getWindowsInstallPaths(env);
    return fs.existsSync(paths.installedExe);
  }
  if (process.platform === 'darwin') {
    return fs.existsSync(path.join(os.homedir(), 'Applications', 'starkscan.app', 'Contents', 'MacOS', 'starkscan'));
  }
  if (process.platform === 'linux') {
    return fs.existsSync(path.join(os.homedir(), '.local', 'bin', 'starkscan'));
  }
  return false;
}

export function installOnDesktop(opts: DesktopInstallOptions): DesktopInstallResult {
  if (process.platform === 'win32') {
    return installOnWindows(opts);
  }
  if (process.platform === 'linux') {
    const home = os.homedir();
    const binDir = path.join(home, '.local', 'bin');
    const appsDir = path.join(home, '.local', 'share', 'applications');
    const iconDir = path.join(home, '.local', 'share', 'icons', 'hicolor', '512x512', 'apps');
    const installedExe = path.join(binDir, 'starkscan');
    const iconFile = path.join(iconDir, 'starkscan.png');
    const desktopFile = path.join(appsDir, 'starkscan.desktop');

    fs.mkdirSync(binDir, { recursive: true });
    fs.mkdirSync(appsDir, { recursive: true });
    fs.mkdirSync(iconDir, { recursive: true });

    if (path.resolve(process.execPath) !== path.resolve(installedExe)) {
      fs.copyFileSync(process.execPath, installedExe);
      fs.chmodSync(installedExe, 0o755);
    }
    if (EMBEDDED_PNG_ICON_BASE64) {
      fs.writeFileSync(iconFile, Buffer.from(EMBEDDED_PNG_ICON_BASE64, 'base64'));
    }

    if (opts.createStartMenuShortcut) {
      fs.writeFileSync(
        desktopFile,
        [
          '[Desktop Entry]',
          'Type=Application',
          'Name=Stark Scan',
          'Comment=Offline Read-Only Security Scanner',
          `Exec="${installedExe}" --mode=app`,
          `Icon=${iconFile}`,
          'Terminal=false',
          'Categories=Utility;Security;',
        ].join('\n') + '\n',
      );
    }

    return {
      ok: true,
      installDir: binDir,
      installedExe,
      iconFile,
      startMenuShortcut: opts.createStartMenuShortcut ? desktopFile : null,
      desktopShortcut: null,
      launchTriggered: false,
    };
  }
  if (process.platform === 'darwin') {
    const home = os.homedir();
    const appDir = path.join(home, 'Applications', 'starkscan.app');
    const contentsDir = path.join(appDir, 'Contents');
    const macOsDir = path.join(contentsDir, 'MacOS');
    const resDir = path.join(contentsDir, 'Resources');
    const installedExe = path.join(macOsDir, 'starkscan');
    const iconFile = path.join(resDir, 'starkscan.png');

    fs.mkdirSync(macOsDir, { recursive: true });
    fs.mkdirSync(resDir, { recursive: true });

    if (path.resolve(process.execPath) !== path.resolve(installedExe)) {
      fs.copyFileSync(process.execPath, installedExe);
      fs.chmodSync(installedExe, 0o755);
    }
    if (EMBEDDED_PNG_ICON_BASE64) {
      fs.writeFileSync(iconFile, Buffer.from(EMBEDDED_PNG_ICON_BASE64, 'base64'));
    }
    fs.writeFileSync(
      path.join(contentsDir, 'Info.plist'),
      [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0"><dict>',
        '<key>CFBundleName</key><string>Stark Scan</string>',
        '<key>CFBundleIdentifier</key><string>dev.starkscan.app</string>',
        `<key>CFBundleVersion</key><string>${opts.version}</string>`,
        '<key>CFBundleExecutable</key><string>starkscan</string>',
        '<key>CFBundlePackageType</key><string>APPL</string>',
        '</dict></plist>',
      ].join('\n'),
    );

    return {
      ok: true,
      installDir: appDir,
      installedExe,
      iconFile,
      startMenuShortcut: appDir,
      desktopShortcut: null,
      launchTriggered: false,
    };
  }
  throw new Error(`Unsupported platform for native install: ${process.platform}`);
}

export function installOnWindows(opts: DesktopInstallOptions): DesktopInstallResult {
  if (process.platform !== 'win32') {
    throw new Error('Windows installation can only execute on Windows.');
  }

  const paths = getWindowsInstallPaths(process.env);
  fs.mkdirSync(paths.installDir, { recursive: true });

  const currentExe = process.execPath;
  if (normalizeWinPath(currentExe) !== normalizeWinPath(paths.installedExe)) {
    fs.copyFileSync(currentExe, paths.installedExe);
  }

  if (EMBEDDED_ICON_BASE64) {
    fs.writeFileSync(paths.iconFile, Buffer.from(EMBEDDED_ICON_BASE64, 'base64'));
  }

  const exeBytes = fs.existsSync(paths.installedExe)
    ? fs.statSync(paths.installedExe).size
    : 55 * 1024 * 1024;
  const estimatedSizeKb = Math.max(1024, Math.round(exeBytes / 1024));

  const psScript = buildPowerShellInstallScript({
    paths,
    createStartMenuShortcut: opts.createStartMenuShortcut,
    createDesktopShortcut: opts.createDesktopShortcut,
    version: opts.version,
    estimatedSizeKb,
  });
  runPowerShellEncoded(psScript);

  let launchTriggered = false;
  if (opts.launchAfterInstall) {
    const child = spawn(paths.installedExe, ['--mode=app'], {
      detached: true,
      stdio: 'ignore',
      cwd: paths.installDir,
      windowsHide: true,
    });
    child.unref();
    launchTriggered = true;
  }

  return {
    ok: true,
    installDir: paths.installDir,
    installedExe: paths.installedExe,
    iconFile: paths.iconFile,
    startMenuShortcut: opts.createStartMenuShortcut ? paths.startMenuShortcut : null,
    desktopShortcut: opts.createDesktopShortcut ? paths.desktopShortcut : null,
    launchTriggered,
  };
}

export function uninstallOnDesktop(): { ok: true; installDir: string } {
  if (process.platform === 'win32') {
    return uninstallOnWindows();
  }
  if (process.platform === 'linux') {
    const home = os.homedir();
    fs.rmSync(path.join(home, '.local', 'bin', 'starkscan'), { force: true });
    fs.rmSync(path.join(home, '.local', 'share', 'applications', 'starkscan.desktop'), { force: true });
    return { ok: true, installDir: path.join(home, '.local', 'bin') };
  }
  if (process.platform === 'darwin') {
    const appDir = path.join(os.homedir(), 'Applications', 'starkscan.app');
    fs.rmSync(appDir, { recursive: true, force: true });
    return { ok: true, installDir: appDir };
  }
  throw new Error(`Unsupported platform: ${process.platform}`);
}

export function uninstallOnWindows(): { ok: true; installDir: string } {
  if (process.platform !== 'win32') {
    throw new Error('Windows uninstallation can only execute on Windows.');
  }

  const paths = getWindowsInstallPaths(process.env);
  const psScript = buildPowerShellUninstallScript(paths);
  runPowerShellEncoded(psScript);

  if (fs.existsSync(paths.installDir)) {
    const escapedDir = path.win32.normalize(paths.installDir).replace(/"/g, '');
    const cleanupCmd = `ping 127.0.0.1 -n 3 > nul & rmdir /s /q "${escapedDir}"`;
    const child = spawn('cmd.exe', ['/c', cleanupCmd], {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
    });
    child.unref();
  }

  return { ok: true, installDir: paths.installDir };
}

export const isInstalledOnWindows = isInstalledOnDesktop;
