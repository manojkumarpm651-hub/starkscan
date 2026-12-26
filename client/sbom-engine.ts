import { assertSafeEgress } from './firewall';
import type { Severity } from './types';

export type SbomEcosystem = 'npm' | 'PyPI' | 'crates.io' | 'Go';

export interface SbomComponent {
  ecosystem: SbomEcosystem;
  name: string;
  version: string;
  purl: string;
  sourcePath: string;
}

export interface ManifestRiskHit {
  title: string;
  detail: string;
  evidence: string;
  severity: Severity;
}

export interface OsvVulnerabilityMatch {
  component: SbomComponent;
  vulnId: string;
  summary: string;
  severity: Severity;
}

const MAX_COMPONENTS_PER_SCAN = 600;

function normalizeSemver(raw: string): string {
  const cleaned = String(raw || '').trim().replace(/^[\^~>=<\s]+/, '');
  const m = /^(\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?)/.exec(cleaned);
  return m ? m[1] : '';
}

function makePurl(eco: SbomEcosystem, name: string, version: string): string {
  const type =
    eco === 'npm'
      ? 'npm'
      : eco === 'PyPI'
        ? 'pypi'
        : eco === 'crates.io'
          ? 'cargo'
          : 'golang';
  const encodedName = name.startsWith('@') ? name.replace('@', '%40') : name;
  return version ? `pkg:${type}/${encodedName}@${version}` : `pkg:${type}/${encodedName}`;
}

export function isManifestFilename(path: string): boolean {
  const base = path.slice(path.lastIndexOf('/') + 1).toLowerCase();
  return (
    base === 'package.json' ||
    base === 'package-lock.json' ||
    base === 'requirements.txt' ||
    base === 'cargo.toml' ||
    base === 'go.mod'
  );
}

export function parseDependencyManifest(path: string, text: string): {
  components: SbomComponent[];
  risks: ManifestRiskHit[];
} {
  const base = path.slice(path.lastIndexOf('/') + 1).toLowerCase();
  const components: SbomComponent[] = [];
  const risks: ManifestRiskHit[] = [];
  const seen = new Set<string>();

  const pushComp = (eco: SbomEcosystem, name: string, rawVersion: string) => {
    const n = name.trim();
    const v = normalizeSemver(rawVersion);
    if (!n || !v) return;
    const key = `${eco}:${n}:${v}`;
    if (seen.has(key) || components.length >= MAX_COMPONENTS_PER_SCAN) return;
    seen.add(key);
    components.push({
      ecosystem: eco,
      name: n,
      version: v,
      purl: makePurl(eco, n, v),
      sourcePath: path,
    });
  };

  if (base === 'package.json') {
    try {
      const pkg = JSON.parse(text) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        scripts?: Record<string, string>;
      };
      const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      for (const [depName, depVer] of Object.entries(allDeps)) {
        const val = String(depVer || '');
        if (/^(?:http:\/\/|git\+|git:\/\/)/i.test(val)) {
          risks.push({
            title: 'Unpinned or insecure remote package dependency URL',
            detail: 'Installing packages directly from unencrypted HTTP or mutable git URLs bypasses registry integrity checks.',
            evidence: `${depName}: ${val}`.slice(0, 100),
            severity: val.startsWith('http://') ? 'HIGH' : 'MEDIUM',
          });
        }
        pushComp('npm', depName, val);
      }

      if (pkg.scripts) {
        const lifecycleKeys = ['preinstall', 'install', 'postinstall'];
        for (const k of lifecycleKeys) {
          const cmd = pkg.scripts[k];
          if (
            typeof cmd === 'string' &&
            /(?:\bcurl\b|\bwget\b|powershell|bash\s+-c|\beval\b|node\s+-e)/i.test(cmd)
          ) {
            risks.push({
              title: `Suspicious ${k} lifecycle script in package.json`,
              detail: 'Install-time lifecycle scripts run automatically on npm install and are a frequent software supply-chain vector.',
              evidence: `${k}: ${cmd.slice(0, 90)}`,
              severity: 'HIGH',
            });
          }
        }
      }
    } catch {
      // ignore malformed package.json
    }
  } else if (base === 'package-lock.json') {
    try {
      const lock = JSON.parse(text) as {
        packages?: Record<string, { version?: string }>;
        dependencies?: Record<string, { version?: string }>;
      };
      if (lock.packages) {
        for (const [pkgKey, meta] of Object.entries(lock.packages)) {
          if (!pkgKey || !meta?.version) continue;
          const idx = pkgKey.lastIndexOf('node_modules/');
          const name = idx >= 0 ? pkgKey.slice(idx + 'node_modules/'.length) : pkgKey;
          if (!name) continue;
          pushComp('npm', name, meta.version);
        }
      } else if (lock.dependencies) {
        for (const [name, meta] of Object.entries(lock.dependencies)) {
          if (meta?.version) pushComp('npm', name, meta.version);
        }
      }
    } catch {
      // ignore malformed lockfile
    }
  } else if (base === 'requirements.txt') {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.split('#')[0].trim();
      if (!line || line.startsWith('-')) continue;
      if (line.startsWith('http://')) {
        risks.push({
          title: 'Insecure HTTP package URL in requirements.txt',
          detail: 'Fetching Python dependencies over plain HTTP allows man-in-the-middle tampering.',
          evidence: line.slice(0, 100),
          severity: 'HIGH',
        });
      }
      const m = /^([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9_.\-]*)/.exec(line);
      if (m) pushComp('PyPI', m[1], m[2]);
    }
  } else if (base === 'cargo.toml') {
    let inDeps = false;
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.split('#')[0].trim();
      if (!line) continue;
      if (line.startsWith('[')) {
        inDeps = /^\[(?:dev-|build-)?dependencies\]$/i.test(line);
        continue;
      }
      if (!inDeps) continue;
      const simple = /^([A-Za-z0-9_\-]+)\s*=\s*"([^"]+)"/.exec(line);
      if (simple) {
        pushComp('crates.io', simple[1], simple[2]);
        continue;
      }
      const obj = /^([A-Za-z0-9_\-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/.exec(line);
      if (obj) pushComp('crates.io', obj[1], obj[2]);
    }
  } else if (base === 'go.mod') {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.split('//')[0].trim();
      const m = /^(?:require\s+)?([A-Za-z0-9.\-_\/]+)\s+v([0-9]+\.[0-9]+\.[0-9][^\s]*)/.exec(line);
      if (m) pushComp('Go', m[1], m[2]);
    }
  }

  return { components, risks };
}

function mapOsvSeverity(vuln: {
  database_specific?: { severity?: string };
  severity?: Array<{ score?: string }>;
}): Severity {
  const dbSev = String(vuln.database_specific?.severity || '').toUpperCase();
  if (dbSev === 'CRITICAL') return 'CRITICAL';
  if (dbSev === 'HIGH') return 'HIGH';
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return 'MEDIUM';
  if (dbSev === 'LOW') return 'LOW';
  return 'HIGH';
}

export async function queryOsvBatch(
  components: SbomComponent[],
  firewallEnabled: boolean,
  signal?: AbortSignal,
): Promise<OsvVulnerabilityMatch[]> {
  if (components.length === 0) return [];
  if (typeof navigator !== 'undefined' && navigator.onLine === false) return [];

  const OSV_URL = 'https://api.osv.dev/v1/querybatch';
  assertSafeEgress(OSV_URL, firewallEnabled);

  const uniqueMap = new Map<string, SbomComponent>();
  for (const c of components) {
    uniqueMap.set(`${c.ecosystem}:${c.name}@${c.version}`, c);
  }
  const unique = [...uniqueMap.values()].slice(0, 400);
  const matches: OsvVulnerabilityMatch[] = [];

  for (let i = 0; i < unique.length; i += 200) {
    if (signal?.aborted) break;
    const batch = unique.slice(i, i + 200);
    try {
      const res = await fetch(OSV_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: batch.map((c) => ({
            version: c.version,
            package: {
              name: c.name,
              ecosystem: c.ecosystem,
            },
          })),
        }),
        signal: signal ?? AbortSignal.timeout(8000),
      });
      if (!res.ok) continue;

      const data = (await res.json()) as {
        results?: Array<{
          vulns?: Array<{
            id?: string;
            summary?: string;
            database_specific?: { severity?: string };
            severity?: Array<{ score?: string }>;
          }>;
        }>;
      };

      const results = Array.isArray(data.results) ? data.results : [];
      results.forEach((entry, idx) => {
        const comp = batch[idx];
        if (!comp || !Array.isArray(entry.vulns)) return;
        for (const v of entry.vulns.slice(0, 3)) {
          if (!v?.id) continue;
          matches.push({
            component: comp,
            vulnId: v.id,
            summary: v.summary || `Known vulnerability affecting ${comp.name}@${comp.version}`,
            severity: mapOsvSeverity(v),
          });
        }
      });
    } catch {
      // Offline / timeout graceful fallback — SBOM still builds cleanly offline
      break;
    }
  }

  return matches;
}

export function renderCycloneDxSbom(
  components: SbomComponent[],
  metadata?: { toolName?: string; toolVersion?: string; timestamp?: string },
): string {
  const dedup = new Map<string, SbomComponent>();
  for (const c of components) {
    if (!dedup.has(c.purl)) dedup.set(c.purl, c);
  }

  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : '00000000-0000-4000-8000-000000000000'}`,
    version: 1,
    metadata: {
      timestamp: metadata?.timestamp || new Date().toISOString(),
      tools: [
        {
          vendor: 'starkscan',
          name: metadata?.toolName || 'starkscan',
          version: metadata?.toolVersion || '1.0.0',
        },
      ],
    },
    components: [...dedup.values()].map((c) => ({
      type: 'library',
      name: c.name,
      version: c.version,
      purl: c.purl,
      properties: [
        { name: 'starkscan:ecosystem', value: c.ecosystem },
        { name: 'starkscan:manifest', value: c.sourcePath },
      ],
    })),
  };

  return JSON.stringify(bom, null, 2);
}
