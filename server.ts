import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CheckRegistry } from './src/checks/index.js';
import { fetchLatestThreatDefinitions } from './src/definitions.js';
import { createAppFirewall } from './src/firewall.js';
import { Report, renderTextReport } from './src/report.js';
import { TOOL_NAME, TOOL_VERSION, executeScan } from './src/runner.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(__dirname, 'public');
const distDir = path.join(__dirname, 'dist');
const desktopOutDir = path.join(__dirname, 'dist-desktop');
const isProd = process.env.NODE_ENV === 'production';
const releasesBaseUrl = (process.env.STARKSCAN_RELEASES_URL || '').trim().replace(/\/+$/, '');

const DESKTOP_ARTIFACTS: Record<
  string,
  { filename: string; mimeType: string }
> = {
  'windows-exe': {
    filename: 'starkscan-setup.exe',
    mimeType: 'application/vnd.microsoft.portable-executable',
  },
  'linux-x64': {
    filename: 'starkscan-linux-x64',
    mimeType: 'application/octet-stream',
  },
  'macos-arm64': {
    filename: 'starkscan-macos-arm64',
    mimeType: 'application/octet-stream',
  },
  'macos-x64': {
    filename: 'starkscan-macos-x64',
    mimeType: 'application/octet-stream',
  },
  'android-apk': {
    filename: 'starkscan-android.apk',
    mimeType: 'application/vnd.android.package-archive',
  },
};

function resolveExternalReleaseUrl(filename: string): string | null {
  if (!releasesBaseUrl) return null;
  try {
    const parsed = new URL(`${releasesBaseUrl}/${encodeURIComponent(filename)}`);
    if (parsed.protocol === 'https:' || (!isProd && parsed.protocol === 'http:')) {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function readArtifactMeta(key: string) {
  const meta = DESKTOP_ARTIFACTS[key];
  if (!meta) return null;
  const fullPath = path.join(desktopOutDir, meta.filename);
  if (!fs.existsSync(fullPath)) {
    const externalUrl = resolveExternalReleaseUrl(meta.filename);
    if (externalUrl) {
      return {
        id: key,
        available: true,
        source: 'external' as const,
        filename: meta.filename,
        sizeBytes: 0,
        sha256: null as string | null,
        externalUrl,
      };
    }
    return {
      id: key,
      available: false,
      source: 'unavailable' as const,
      filename: meta.filename,
      sizeBytes: 0,
      sha256: null as string | null,
      externalUrl: null as string | null,
    };
  }
  const stat = fs.statSync(fullPath);
  const shaFile = `${fullPath}.sha256`;
  let sha256: string | null = null;
  if (fs.existsSync(shaFile)) {
    sha256 = fs.readFileSync(shaFile, 'utf-8').trim().split(/\s+/)[0] || null;
  } else {
    sha256 = crypto.createHash('sha256').update(fs.readFileSync(fullPath)).digest('hex');
  }
  return {
    id: key,
    available: true,
    source: 'local' as const,
    filename: meta.filename,
    sizeBytes: stat.size,
    sha256,
    externalUrl: null as string | null,
  };
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  const firewall = createAppFirewall({ isProd, initialEnabled: true });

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

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, tool: TOOL_NAME, version: TOOL_VERSION });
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
      isDesktopExe: false,
      platform: process.platform,
      mode: 'app',
      installed: false,
      version: TOOL_VERSION,
    });
  });

  app.get('/api/desktop/watch', (_req, res) => {
    res.json({
      supported: false,
      enabled: false,
      downloadsDir: 'Available inside the Desktop Binary (.exe / Linux / macOS)',
      recentEvents: [],
    });
  });

  app.get('/api/desktop/package-info', (_req, res) => {
    try {
      const win = readArtifactMeta('windows-exe')!;
      const targets: Record<string, ReturnType<typeof readArtifactMeta>> = {};
      for (const key of Object.keys(DESKTOP_ARTIFACTS)) {
        targets[key] = readArtifactMeta(key);
      }
      res.json({
        available: win.available,
        filename: win.filename,
        sizeBytes: win.sizeBytes,
        sha256: win.sha256,
        version: TOOL_VERSION,
        targets,
      });
    } catch {
      res.json({
        available: false,
        filename: 'starkscan-setup.exe',
        sizeBytes: 0,
        sha256: null,
        version: TOOL_VERSION,
        targets: {},
      });
    }
  });

  app.get('/api/download/:target', (req, res) => {
    const meta = DESKTOP_ARTIFACTS[req.params.target];
    if (!meta) {
      res.status(404).json({ error: 'Unknown desktop package target.' });
      return;
    }
    const targetPath = path.join(desktopOutDir, meta.filename);
    if (!fs.existsSync(targetPath)) {
      const externalUrl = resolveExternalReleaseUrl(meta.filename);
      if (externalUrl) {
        res.redirect(302, externalUrl);
        return;
      }
      res.status(404).json({ error: `${meta.filename} is not bundled locally and STARKSCAN_RELEASES_URL is not configured.` });
      return;
    }
    res.setHeader('Content-Type', meta.mimeType);
    res.setHeader('Content-Disposition', `attachment; filename="${meta.filename}"`);
    res.sendFile(targetPath);
  });

  app.get('/api/fs/browse', (req, res) => {
    const baseDir = path.resolve(process.cwd());
    const requested =
      typeof req.query.path === 'string' && req.query.path.trim()
        ? req.query.path.trim()
        : baseDir;

    try {
      const resolved = path.resolve(requested);
      if (
        firewall.state.enabled &&
        resolved !== baseDir &&
        !resolved.startsWith(baseDir + path.sep)
      ) {
        firewall.recordBlock('FW-FS-01', req.path, 'Out-of-workspace browse path blocked');
        res.status(403).json({ error: 'Access outside workspace directory is blocked by firewall.' });
        return;
      }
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
      const msg = err instanceof Error ? err.message : String(err);
      res.status(400).json({ error: msg });
    }
  });

  app.post('/api/scan', (req, res) => {
    const ac = new AbortController();
    req.on('close', () => {
      if (!res.writableEnded) {
        ac.abort();
      }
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
      const msg = err instanceof Error ? err.message : String(err);
      res.status(400).json({ error: msg });
    }
  });

  app.post('/api/report/text', (req, res) => {
    try {
      const report = req.body as Report;
      if (!report || !Array.isArray(report.findings)) {
        res.status(400).json({ error: 'Invalid report payload' });
        return;
      }
      const text = renderTextReport(report);
      res.type('text/plain; charset=utf-8').send(text);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      res.status(400).json({ error: msg });
    }
  });

  const staticRoot = isProd && fs.existsSync(distDir) ? distDir : publicDir;

  app.get('/sw.js', (_req, res) => {
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Service-Worker-Allowed', '/');
    res.sendFile(path.join(staticRoot, 'sw.js'));
  });

  app.get('/manifest.json', (_req, res) => {
    res.setHeader('Cache-Control', 'no-cache');
    res.type('application/manifest+json');
    res.sendFile(path.join(staticRoot, 'manifest.json'));
  });

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir));
    app.use((_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`starkscan listening on http://0.0.0.0:${port}`);
  });
}

startServer();
