import fs from 'node:fs';
import path from 'node:path';
import { linkCount } from './platform.js';

export interface Root {
  display: string;
  real: string;
  isDir: boolean;
}

export interface LinkReport {
  outside: string[];
  multi: boolean;
  resolved: boolean;
}

function normalize(p: string): string {
  const cleaned = path.normalize(p);
  return process.platform === 'win32' ? cleaned.toLowerCase() : cleaned;
}

export function canonical(p: string): string {
  const abs = path.resolve(p);
  const real = fs.realpathSync(abs);
  return path.normalize(real);
}

/**
 * within reports containment by path component, never by string prefix, so
 * "/data/secrets" is not treated as living inside "/data/sec".
 */
export function within(root: string, p: string): boolean {
  const nRoot = normalize(root);
  const nPath = normalize(p);
  if (nRoot === nPath) {
    return true;
  }
  const rel = path.relative(nRoot, nPath);
  if (rel === '' || rel === '.') {
    return true;
  }
  if (path.isAbsolute(rel)) {
    return false;
  }
  if (rel === '..' || rel.startsWith('..' + path.sep)) {
    return false;
  }
  return true;
}

export class Scope {
  private readonly rootsList: Root[];

  private constructor(roots: Root[]) {
    this.rootsList = roots;
  }

  static create(paths: string[]): Scope {
    if (!paths || paths.length === 0) {
      throw new Error('no scan targets selected');
    }
    const roots: Root[] = [];
    const seen = new Set<string>();
    for (const p of paths) {
      let real: string;
      let info: fs.Stats;
      try {
        real = canonical(p);
        info = fs.lstatSync(real);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new Error(`target ${JSON.stringify(p)}: ${msg}`);
      }
      const isDir = info.isDirectory();
      const isFile = info.isFile();
      if (!isDir && !isFile) {
        throw new Error(`target ${JSON.stringify(p)}: not a regular file`);
      }
      const key = normalize(real);
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      roots.push({ display: p, real, isDir });
    }
    if (roots.length === 0) {
      throw new Error('no usable scan targets');
    }
    return new Scope(roots);
  }

  roots(): Root[] {
    return this.rootsList.map((r) => ({ ...r }));
  }

  contains(real: string): boolean {
    return this.rootFor(real) !== undefined;
  }

  private rootFor(real: string): Root | undefined {
    for (const r of this.rootsList) {
      if (within(r.real, real)) {
        return r;
      }
    }
    return undefined;
  }

  resolve(p: string): string {
    const real = canonical(p);
    if (!this.contains(real)) {
      throw new Error(`${JSON.stringify(p)}: path resolves outside the allowed scope`);
    }
    return real;
  }

  openReadOnly(p: string): { fd: number; stat: fs.Stats } {
    const real = this.resolve(p);
    const pre = fs.lstatSync(real);
    if (!pre.isFile()) {
      throw new Error(`${JSON.stringify(p)}: not a regular file`);
    }
    const fd = fs.openSync(real, 'r');
    try {
      const post = fs.fstatSync(fd);
      if (!post.isFile()) {
        throw new Error(`${JSON.stringify(p)}: not a regular file`);
      }
      return { fd, stat: post };
    } catch (err) {
      fs.closeSync(fd);
      throw err;
    }
  }

  inspectLinks(stat: fs.Stats): LinkReport {
    const { count, ok } = linkCount(stat);
    if (!ok) {
      return { outside: [], multi: false, resolved: false };
    }
    if (count <= 1) {
      return { outside: [], multi: false, resolved: true };
    }
    // POSIX offers no way to map an inode back to its names without walking
    // the entire filesystem, so report multi=true, resolved=false.
    return { outside: [], multi: true, resolved: false };
  }

  display(real: string): string {
    const r = this.rootFor(real);
    if (!r) {
      return real;
    }
    if (!r.isDir) {
      return r.display;
    }
    const rel = path.relative(r.real, real);
    if (!rel || rel === '.') {
      return r.display;
    }
    return path.join(r.display, rel);
  }
}
