import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const distDir = path.join(rootDir, 'dist');
const publicDir = path.join(rootDir, 'public');
const desktopDir = path.join(rootDir, 'desktop');
const outDir = path.join(rootDir, 'dist-desktop');

const MIME_BY_EXT: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm',
};

interface DesktopTarget {
  id: string;
  bunTarget: string;
  filename: string;
  windowsOnlyFlags?: boolean;
}

const TARGETS: DesktopTarget[] = [
  {
    id: 'windows-x64',
    bunTarget: 'bun-windows-x64',
    filename: 'starkscan-setup.exe',
    windowsOnlyFlags: true,
  },
  {
    id: 'linux-x64',
    bunTarget: 'bun-linux-x64',
    filename: 'starkscan-linux-x64',
  },
  {
    id: 'macos-arm64',
    bunTarget: 'bun-darwin-arm64',
    filename: 'starkscan-macos-arm64',
  },
  {
    id: 'macos-x64',
    bunTarget: 'bun-darwin-x64',
    filename: 'starkscan-macos-x64',
  },
];

function buildMultiSizeIco(pngBuffers: Array<{ size: number; data: Buffer }>): Buffer {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(pngBuffers.length, 4);

  const dirEntries: Buffer[] = [];
  let offset = 6 + pngBuffers.length * 16;

  for (const img of pngBuffers) {
    const entry = Buffer.alloc(16);
    entry.writeUInt8(img.size >= 256 ? 0 : img.size, 0);
    entry.writeUInt8(img.size >= 256 ? 0 : img.size, 1);
    entry.writeUInt8(0, 2);
    entry.writeUInt8(0, 3);
    entry.writeUInt16LE(1, 4);
    entry.writeUInt16LE(32, 6);
    entry.writeUInt32LE(img.data.length, 8);
    entry.writeUInt32LE(offset, 12);
    dirEntries.push(entry);
    offset += img.data.length;
  }

  return Buffer.concat([header, ...dirEntries, ...pngBuffers.map((p) => p.data)]);
}

function collectFiles(dir: string, prefix = ''): Array<{ routePath: string; filePath: string }> {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const results: Array<{ routePath: string; filePath: string }> = [];

  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    const rel = `${prefix}/${entry.name}`;
    if (entry.isDirectory()) {
      results.push(...collectFiles(full, rel));
    } else if (entry.isFile()) {
      results.push({ routePath: rel, filePath: full });
    }
  }
  return results;
}

function main(): void {
  if (!fs.existsSync(path.join(distDir, 'index.html'))) {
    throw new Error('dist/index.html not found. Run npm run build before packaging.');
  }

  const buildAll = process.argv.includes('--all');
  const selectedTargets = buildAll ? TARGETS : TARGETS.filter((t) => t.id === 'windows-x64');

  // 1. Build starkscan.ico and PNG icon payload
  const png192Path = path.join(publicDir, 'pwa-192x192.png');
  const png512Path = path.join(publicDir, 'pwa-512x512.png');
  const iconFrames: Array<{ size: number; data: Buffer }> = [];
  if (fs.existsSync(png192Path)) {
    iconFrames.push({ size: 192, data: fs.readFileSync(png192Path) });
  }
  let png512Base64 = '';
  if (fs.existsSync(png512Path)) {
    const png512 = fs.readFileSync(png512Path);
    png512Base64 = png512.toString('base64');
    iconFrames.push({ size: 256, data: png512 });
  }
  if (iconFrames.length === 0) {
    throw new Error('No PNG icons found in public/ to build desktop icons.');
  }
  const icoBuffer = buildMultiSizeIco(iconFrames);
  const icoPath = path.join(desktopDir, 'starkscan.ico');
  fs.writeFileSync(icoPath, icoBuffer);

  // 2. Generate desktop/embedded-assets.generated.ts from dist/
  const files = collectFiles(distDir).sort((a, b) => a.routePath.localeCompare(b.routePath));
  const lines: string[] = [
    'export interface EmbeddedAssetEntry {',
    '  mimeType: string;',
    '  base64: string;',
    '}',
    '',
    'export const EMBEDDED_ASSETS: Record<string, EmbeddedAssetEntry> = {',
  ];

  for (const item of files) {
    const ext = path.extname(item.filePath).toLowerCase();
    const mimeType = MIME_BY_EXT[ext] ?? 'application/octet-stream';
    const base64 = fs.readFileSync(item.filePath).toString('base64');
    lines.push(
      `  ${JSON.stringify(item.routePath)}: { mimeType: ${JSON.stringify(mimeType)}, base64: ${JSON.stringify(base64)} },`,
    );
  }
  lines.push('};', '');
  lines.push(`export const EMBEDDED_ICON_BASE64 = ${JSON.stringify(icoBuffer.toString('base64'))};`);
  lines.push(`export const EMBEDDED_PNG_ICON_BASE64 = ${JSON.stringify(png512Base64)};`, '');

  const generatedPath = path.join(desktopDir, 'embedded-assets.generated.ts');
  fs.writeFileSync(generatedPath, lines.join('\n'), 'utf-8');

  // 3. Cross-compile selected desktop executables
  fs.mkdirSync(outDir, { recursive: true });
  const entryPath = path.join(desktopDir, 'win-entry.ts');

  for (const target of selectedTargets) {
    const outPath = path.join(outDir, target.filename);
    console.log(`Compiling ${target.id} (${target.bunTarget}) -> ${target.filename}...`);
    const bunArgs = ['build', '--compile', `--target=${target.bunTarget}`];

    if (target.windowsOnlyFlags) {
      bunArgs.push('--windows-hide-console');
      if (process.platform === 'win32') {
        bunArgs.push(
          `--windows-icon=${icoPath}`,
          '--windows-title=Stark Scan',
          '--windows-publisher=Stark Scan',
          '--windows-version=1.0.0.0',
          '--windows-description=Offline Read-Only Security Scanner',
          '--windows-copyright=Stark Scan',
        );
      }
    }

    bunArgs.push(entryPath, `--outfile=${outPath}`);
    execFileSync('bun', bunArgs, { cwd: rootDir, stdio: 'inherit' });

    const bytes = fs.readFileSync(outPath);
    if (target.id === 'windows-x64' && (bytes[0] !== 0x4d || bytes[1] !== 0x5a)) {
      throw new Error(`${target.filename} missing PE MZ header.`);
    }
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    fs.writeFileSync(`${outPath}.sha256`, `${sha256}  ${target.filename}\n`, 'utf-8');
    const sizeMB = (bytes.length / (1024 * 1024)).toFixed(2);
    console.log(`Built ${outPath} (${sizeMB} MB, SHA-256: ${sha256})`);
  }
}

main();
