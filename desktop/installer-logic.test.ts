import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildPowerShellInstallScript,
  buildPowerShellUninstallScript,
  encodePowerShellUtf16Base64,
  getWindowsInstallPaths,
  parseDesktopArgs,
  psQuote,
  shouldOpenInstallerByDefault,
} from './installer-logic';

test('parseDesktopArgs handles flags and port arguments', () => {
  const parsed = parseDesktopArgs(['--install', '--silent', '--port=4123']);
  assert.equal(parsed.install, true);
  assert.equal(parsed.silent, true);
  assert.equal(parsed.port, 4123);
  assert.equal(parsed.uninstall, false);

  const setup = parseDesktopArgs(['--mode=setup', '--no-launch']);
  assert.equal(setup.modeOverride, 'setup');
  assert.equal(setup.noLaunch, true);
});

test('shouldOpenInstallerByDefault detects setup executables outside installDir', () => {
  const env = {
    USERPROFILE: 'C:\\Users\\Alice',
    LOCALAPPDATA: 'C:\\Users\\Alice\\AppData\\Local',
    APPDATA: 'C:\\Users\\Alice\\AppData\\Roaming',
  };
  const paths = getWindowsInstallPaths(env);

  assert.equal(
    shouldOpenInstallerByDefault(
      'C:\\Users\\Alice\\Downloads\\starkscan-setup.exe',
      paths.installDir,
      parseDesktopArgs([]),
    ),
    'setup',
  );

  assert.equal(
    shouldOpenInstallerByDefault(
      paths.installedExe,
      paths.installDir,
      parseDesktopArgs([]),
    ),
    'app',
  );

  assert.equal(
    shouldOpenInstallerByDefault(
      'C:\\Users\\Alice\\Downloads\\starkscan-setup.exe',
      paths.installDir,
      parseDesktopArgs(['--portable']),
    ),
    'app',
  );
});

test('psQuote safely escapes embedded single quotes', () => {
  assert.equal(psQuote("C:\\Users\\O'Brien\\Desktop"), "'C:\\Users\\O''Brien\\Desktop'");
});

test('buildPowerShellInstallScript and UninstallScript include expected registry and shortcut actions', () => {
  const paths = getWindowsInstallPaths({
    USERPROFILE: "C:\\Users\\O'Brien",
    LOCALAPPDATA: "C:\\Users\\O'Brien\\AppData\\Local",
    APPDATA: "C:\\Users\\O'Brien\\AppData\\Roaming",
  });

  const installScript = buildPowerShellInstallScript({
    paths,
    createDesktopShortcut: true,
    createStartMenuShortcut: true,
    version: '1.0.0',
    estimatedSizeKb: 55000,
  });

  assert.match(installScript, /WScript\.Shell/);
  assert.match(installScript, /Uninstall\\starkscan/);
  assert.match(installScript, /--uninstall/);
  assert.match(installScript, /O''Brien/);

  const uninstallScript = buildPowerShellUninstallScript(paths);
  assert.match(uninstallScript, /Remove-Item/);
  assert.match(uninstallScript, /starkscan\.lnk/);

  const b64 = encodePowerShellUtf16Base64('Write-Output 1');
  assert.equal(Buffer.from(b64, 'base64').toString('utf16le'), 'Write-Output 1');
});
