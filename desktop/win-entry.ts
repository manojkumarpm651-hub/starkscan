import { spawn } from 'node:child_process';
import express from 'express';
import fs from 'node:fs';
import type http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { CheckRegistry } from '../src/checks/index.js';
import { fetchLatestThreatDefinitions } from '../src/definitions.js';
import { createAppFirewall } from '../src/firewall.js';
import { Report, renderTextReport } from '../src/report.js';
import { TOOL_NAME, TOOL_VERSION, executeScan } from '../src/runner.js';
import { createDownloadsWatcher } from './downloads-watch.js';
import { EMBEDDED_ASSETS } from './embedded-assets.generated.js';
import {
  installOnDesktop,
  isInstalledOnDesktop,
  uninstallOnDesktop,
} from './installer.js';
import {
  findWindowsBrowserCandidates,
  getWindowsInstallPaths,
  parseDesktopArgs,
  shouldOpenInstallerByDefault,
} from './installer-logic.js';

function printHelp(): void {
  console.log(
    [
      `Stark Scan ${TOOL_VERSION} — Offline Read-Only Security Scanner`,
      '',
      'Usage:',
      '  starkscan                        Launch scanner desktop window',
      '  starkscan --portable             Launch scanner without installing',
      '  starkscan --install              Install to user Programs/Applications folder',
      '  starkscan --install --silent     Install silently without opening window',
      '  starkscan --uninstall            Remove shortcuts and installed binary',
      '  starkscan --port=<n>             Bind local UI server to specific localhost port',
    ].join('\n'),
  );
}

function launchDesktopWindow(url: string, profileDir: string): ReturnType<typeof spawn> | null {
  if (process.platform === 'win32') {
    const candidates = findWindowsBrowserCandidates(process.env);
    for (const exe of candidates) {
      if (!fs.existsSync(exe)) continue;
      try {
        fs.mkdirSync(profileDir, { recursive: true });
      } catch {
        // ignore profile directory failure
      }
      return spawn(
        exe,
        [
          `--app=${url}`,
          `--user-data-dir=${profileDir}`,
          '--no-first-run',
          '--no-default-browser-check',
          '--disable-sync',
        ],
        {
          stdio: 'ignore',
          detached: false,
          windowsHide: false,
        },
      );
    }

    const fallback = spawn('cmd.exe', ['/c', 'start', '', url], {
      stdio: 'ignore',
      detached: true,
      windowsHide: true,
    });
    fallback.unref();
    return null;
  }

  if (process.platform === 'darwin') {
    const chromeApp = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
    const edgeApp = '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge';
    const appBrowser = fs.existsSync(chromeApp) ? chromeApp : fs.existsSync(edgeApp) ? edgeApp : null;
    if (appBrowser) {
      return spawn(appBrowser, [`--app=${url}`, `--user-data-dir=${profileDir}`, '--no-first-run'], {
        stdio: 'ignore',
        detached: false,
      });
    }
    const openProc = spawn('open', [url], { stdio: 'ignore', detached: true });
    openProc.unref();
    return null;
  }

  if (process.platform === 'linux') {
    const linuxBrowsers = [
      '/usr/bin/google-chrome',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
      '/usr/bin/microsoft-edge',
      '/usr/bin/brave-browser',
    ];
    for (const exe of linuxBrowsers) {
      if (fs.existsSync(exe)) {
        return spawn(exe, [`--app=${url}`, `--user-data-dir=${profileDir}`, '--no-first-run'], {
          stdio: 'ignore',
          detached: false,
        });
      }
    }
    const xdg = spawn('xdg-open', [url], { stdio: 'ignore', detached: true });
    xdg.unref();
    return null;
  }

  return null;
}

async function startDesktopServer(): Promise<void> {
  const args = parseDesktopArgs(process.argv.slice(2));
  if (args.help) {
    printHelp();
    process.exit(0);
  }
  if (args.version) {
    console.log(`${TOOL_NAME} ${TOOL_VERSION}`);
    process.exit(0);
  }

  if (args.uninstall) {
    uninstallOnDesktop();
    process.exit(0);
  }

  if (args.install && args.silent) {
    installOnDesktop({
      createStartMenuShortcut: true,
      createDesktopShortcut: true,
      launchAfterInstall: !args.noLaunch,
      version: TOOL_VERSION,
    });
    process.exit(0);
  }

  const paths = getWindowsInstallPaths(process.env);
  if (args.install) {
    installOnDesktop({
      createStartMenuShortcut: true,
      createDesktopShortcut: true,
      launchAfterInstall: false,
      version: TOOL_VERSION,
    });
  }

  const initialMode =
    process.platform === 'win32'
      ? shouldOpenInstallerByDefault(process.execPath, paths.installDir, args)
      : args.modeOverride ?? 'app';

  const app = express();
  app.disable('x-powered-by');
  const firewall = createAppFirewall({ isProd: true, initialEnabled: true });
  const downloadsWatcher = createDownloadsWatcher();

  app.use(firewall.middleware);
  app.use(express.json({ limit: '64mb' }));
  app.use(firewall.bodyGuard);

  app.get('/api/firewall/status', (_req, res) => {
    res.json(firewall.getStatus());
  });

  app.post('/api/firewall/policy', (req, res) => {
    const enabled = Boolean(req.body?.enabled);
    firewall.setEnabled(enabled);
    res.json(firewall.getStatus());
  });

  app.get('/api/desktop/watch', (_req, res) => {
    res.json(downloadsWatcher.getStatus());
  });

  app.post('/api/desktop/watch', (req, res) => {
    const enabled = Boolean(req.body?.enabled);
    downloadsWatcher.setEnabled(enabled);
    res.json(downloadsWatcher.getStatus());
  });

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, tool: TOOL_NAME, version: TOOL_VERSION, desktop: true });
  });

  app.get('/api/checks', (_req, res) => {
    const registry = new CheckRegistry();
    res.json({
      checks: registry.all().map((c) => ({ id: c.id, name: c.name })),
    });
  });

  app.get('/api/definitions/latest', async (_req, res) => {
    try {
      const payload = await fetchLatestThreatDefinitions();
      res.json(payload);
    } catch (err) {
      res.status(503).json({
        error: err instanceof Error ? err.message : 'Unable to reach threat definition provider',
      });
    }
  });

  app.get('/api/desktop/status', (_req, res) => {
    res.json({
      isDesktopExe: true,
      platform: process.platform,
      mode: initialMode,
      installed: isInstalledOnDesktop(),
      installDir:
        process.platform === 'win32'
          ? paths.installDir
          : process.platform === 'darwin'
            ? path.join(os.homedir(), 'Applications', 'starkscan.app')
            : path.join(os.homedir(), '.local', 'bin'),
      installedExe:
        process.platform === 'win32'
          ? paths.installedExe
          : process.platform === 'darwin'
            ? path.join(os.homedir(), 'Applications', 'starkscan.app', 'Contents', 'MacOS', 'starkscan')
            : path.join(os.homedir(), '.local', 'bin', 'starkscan'),
      execPath: process.execPath,
      version: TOOL_VERSION,
    });
  });

  app.get('/api/desktop/package-info', (_req, res) => {
    res.json({
      available: false,
      runningInsideExe: true,
      version: TOOL_VERSION,
      targets: {},
    });
  });

  app.post('/api/desktop/install', (req, res) => {
    try {
      const body = req.body ?? {};
      const result = installOnDesktop({
        createDesktopShortcut: body.createDesktopShortcut !== false,
        createStartMenuShortcut: body.createStartMenuShortcut !== false,
        launchAfterInstall: Boolean(body.launchAfterInstall),
        version: TOOL_VERSION,
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/desktop/uninstall', (_req, res) => {
    try {
      const result = uninstallOnDesktop();
      res.json(result);
      setTimeout(() => process.exit(0), 250);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  let httpServer: http.Server | null = null;

  app.post('/api/desktop/quit', (_req, res) => {
    res.json({ ok: true });
    setTimeout(() => {
      httpServer?.close(() => process.exit(0));
      process.exit(0);
    }, 150);
  });

  app.get('/api/fs/browse', (req, res) => {
    const requested =
      typeof req.query.path === 'string' && req.query.path.trim()
        ? req.query.path.trim()
        : process.env.USERPROFILE || os.homedir() || process.cwd();

    try {
      const resolved = path.resolve(requested);
      const stat = fs.lstatSync(resolved);
      if (!stat.isDirectory()) {
        res.status(400).json({ error: 'Path is not a directory' });
        return;
      }
      const dirents = fs.readdirSync(resolved, { withFileTypes: true });
      const entries = dirents
        .map((d) => {
          const fullPath = path.join(resolved, d.name);
          let size = 0;
          const isDir = d.isDirectory();
          try {
            if (!isDir && !d.isSymbolicLink()) {
              size = fs.lstatSync(fullPath).size;
            }
          } catch {
            // ignore unreadable metadata
          }
          return {
            name: d.name,
            path: fullPath,
            isDir,
            isSymlink: d.isSymbolicLink(),
            size,
          };
        })
        .sort((a, b) => {
          if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
          return a.name.localeCompare(b.name);
        });

      const parent = path.dirname(resolved);
      res.json({
        currentPath: resolved,
        parentPath: parent !== resolved ? parent : null,
        entries,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/scan', (req, res) => {
    const ac = new AbortController();
    req.on('close', () => {
      if (!res.writableEnded) ac.abort();
    });

    try {
      const body = req.body ?? {};
      const maxFileMB = Number(body.maxFileMB);
      const maxFileSize =
        Number.isFinite(maxFileMB) && maxFileMB > 0
          ? Math.floor(maxFileMB * 1024 * 1024)
          : 32 << 20;

      let exclude: string[] = [];
      if (Array.isArray(body.exclude)) {
        exclude = body.exclude.map(String);
      } else if (typeof body.exclude === 'string') {
        exclude = body.exclude
          .split(',')
          .map((s: string) => s.trim())
          .filter(Boolean);
      }

      const report = executeScan({
        targets: Array.isArray(body.targets) ? body.targets.map(String) : [],
        files: Array.isArray(body.files) ? body.files : [],
        checks: Array.isArray(body.checks) ? body.checks.map(String) : undefined,
        exclude,
        maxFileSize,
        minSeverity: typeof body.minSeverity === 'string' ? body.minSeverity : 'low',
        followHardLinks: Boolean(body.followHardLinks),
        hashesText: typeof body.hashesText === 'string' ? body.hashesText : undefined,
        signal: ac.signal,
      });

      res.json(report);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post('/api/report/text', (req, res) => {
    try {
      const report = req.body as Report;
      if (!report || !Array.isArray(report.findings)) {
        res.status(400).json({ error: 'Invalid report payload' });
        return;
      }
      res.type('text/plain; charset=utf-8').send(renderTextReport(report));
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : String(err) });
    }
  });

  app.use((req, res) => {
    const reqPath = req.path === '/' ? '/index.html' : req.path;
    const asset = EMBEDDED_ASSETS[reqPath] ?? EMBEDDED_ASSETS['/index.html'];
    if (!asset) {
      res.status(500).send('Embedded UI bundle missing. Run npm run build:exe.');
      return;
    }

    if (reqPath === '/sw.js') {
      res.setHeader('Cache-Control', 'no-cache');
      res.setHeader('Service-Worker-Allowed', '/');
    } else if (reqPath === '/manifest.json' || reqPath === '/index.html') {
      res.setHeader('Cache-Control', 'no-cache');
    }

    res.type(asset.mimeType);
    res.send(Buffer.from(asset.base64, 'base64'));
  });

  const listenPort = args.port ?? 0;
  httpServer = await new Promise<http.Server>((resolve) => {
    const srv = app.listen(listenPort, '127.0.0.1', () => resolve(srv));
  });

  const addr = httpServer.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : 3000;
  const appUrl =
    initialMode === 'setup'
      ? `http://127.0.0.1:${actualPort}/?desktop=1&setup=1`
      : `http://127.0.0.1:${actualPort}/?desktop=1`;

  console.log(`starkscan desktop running at ${appUrl}`);

  if (!args.noLaunch) {
    const profileDir =
      process.platform === 'win32'
        ? paths.webViewProfileDir
        : path.join(os.tmpdir(), 'starkscan-webview-profile');
    const startedAt = Date.now();
    const browserProc = launchDesktopWindow(appUrl, profileDir);
    if (browserProc) {
      browserProc.on('exit', () => {
        const elapsed = Date.now() - startedAt;
        if (elapsed > 2000) {
          httpServer?.close(() => process.exit(0));
          setTimeout(() => process.exit(0), 500);
        }
      });
    }
  }
}

startDesktopServer().catch((err) => {
  console.error(err);
  process.exit(1);
});
