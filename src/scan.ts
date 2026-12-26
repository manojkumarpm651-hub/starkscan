import fs from 'node:fs';
import path from 'node:path';
import {
  AlternateStream,
  Perm,
  hiddenAttr,
  inspectPerm,
  listStreams,
} from './platform.js';
import { LinkReport, Scope } from './scope.js';
import { Encoding, decodeText, looksBinary } from './text.js';

export interface ScanStats {
  dirs: number;
  files_scanned: number;
  bytes_read: number;
  files_skipped_too_large: number;
  paths_blocked_out_of_scope: number;
  errors: number;
}

export interface WalkOptions {
  maxFileSize?: number;
  exclude?: string[];
  followHardLinks?: boolean;
  signal?: AbortSignal;
}

export class ScanFile {
  readonly real: string;
  readonly disp: string;
  private readonly statInfo: fs.Stats | null;
  private readonly fileSize: number;
  private readonly sc: Scope | null;
  private readonly maxRead: number;
  private readonly memory: boolean;
  private readonly followLinked: boolean;

  private contentLoaded = false;
  private contentBuf: Buffer | null = null;
  private readErr: Error | null = null;

  private textLoaded = false;
  private textBuf: Buffer = Buffer.alloc(0);
  private detectedEnc: Encoding = 'bytes';

  private permCache: Perm | null = null;
  private streamsCache: AlternateStream[] | null = null;
  private lineIndex: number[] | null = null;
  private charLineIndex: number[] | null = null;
  private textStrCache: string | null = null;
  private links: LinkReport = { outside: [], multi: false, resolved: false };

  private constructor(opts: {
    real: string;
    disp: string;
    stat: fs.Stats | null;
    size: number;
    sc: Scope | null;
    maxRead: number;
    memory: boolean;
    followLinked: boolean;
    preloadedContent?: Buffer;
  }) {
    this.real = opts.real;
    this.disp = opts.disp;
    this.statInfo = opts.stat;
    this.fileSize = opts.size;
    this.sc = opts.sc;
    this.maxRead = opts.maxRead;
    this.memory = opts.memory;
    this.followLinked = opts.followLinked;
    if (opts.preloadedContent !== undefined) {
      this.contentLoaded = true;
      this.contentBuf = opts.preloadedContent;
    }
  }

  static fromDisk(opts: {
    real: string;
    disp: string;
    stat: fs.Stats;
    sc: Scope;
    maxRead: number;
    followLinked: boolean;
  }): ScanFile {
    return new ScanFile({
      real: opts.real,
      disp: opts.disp,
      stat: opts.stat,
      size: opts.stat.size,
      sc: opts.sc,
      maxRead: opts.maxRead,
      memory: false,
      followLinked: opts.followLinked,
    });
  }

  static fromMemory(display: string, content: Buffer): ScanFile {
    return new ScanFile({
      real: display,
      disp: display,
      stat: null,
      size: content.length,
      sc: null,
      maxRead: content.length,
      memory: true,
      followLinked: false,
      preloadedContent: content,
    });
  }

  content(): Buffer | null {
    if (this.contentLoaded) {
      return this.contentBuf;
    }
    this.contentLoaded = true;
    if (!this.sc) {
      return null;
    }
    let fd: number | undefined;
    try {
      const opened = this.sc.openReadOnly(this.real);
      fd = opened.fd;
      this.links = this.sc.inspectLinks(opened.stat);
      if (this.links.outside.length > 0 && !this.followLinked) {
        this.readErr = new Error(
          `${JSON.stringify(this.disp)} is also named ${this.links.outside[0]}: out of scope`,
        );
        return null;
      }

      const toRead = Math.min(opened.stat.size, this.maxRead);
      const chunks: Buffer[] = [];
      let total = 0;
      const chunkBuf = Buffer.allocUnsafe(64 * 1024);
      while (total < toRead) {
        const want = Math.min(chunkBuf.length, toRead - total);
        const bytesRead = fs.readSync(fd, chunkBuf, 0, want, null);
        if (bytesRead === 0) break;
        chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
        total += bytesRead;
      }
      this.contentBuf = Buffer.concat(chunks, total);
      return this.contentBuf;
    } catch (err) {
      this.readErr = err instanceof Error ? err : new Error(String(err));
      return null;
    } finally {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close error
        }
      }
    }
  }

  lastError(): Error | null {
    return this.readErr;
  }

  linkReport(): LinkReport {
    this.content();
    return this.links;
  }

  text(): Buffer {
    if (!this.textLoaded) {
      this.textLoaded = true;
      const c = this.content();
      if (c && c.length > 0) {
        const decoded = decodeText(c);
        this.textBuf = decoded.text;
        this.detectedEnc = decoded.encoding;
      }
    }
    return this.textBuf;
  }

  encoding(): Encoding {
    this.text();
    return this.detectedEnc;
  }

  perm(): Perm {
    if (!this.permCache) {
      if (this.memory || !this.statInfo) {
        this.permCache = {
          worldWritable: false,
          worldReadable: false,
          permsSupported: false,
          grantee: '',
          reason: 'content supplied in memory; there is no path to query',
        };
      } else {
        this.permCache = inspectPerm(this.real, this.statInfo);
      }
    }
    return this.permCache;
  }

  hidden(): boolean {
    if (this.memory || !this.statInfo) {
      return false;
    }
    return hiddenAttr(this.statInfo);
  }

  streams(): AlternateStream[] {
    if (!this.streamsCache) {
      if (this.memory) {
        this.streamsCache = [];
      } else {
        this.streamsCache = listStreams(this.real);
      }
    }
    return this.streamsCache;
  }

  /**
   * lineAt converts a UTF-8 byte offset in decoded text into a 1-based line number.
   */
  lineAt(byteOffset: number): number {
    if (!this.lineIndex) {
      this.lineIndex = [];
      const txt = this.text();
      for (let i = 0; i < txt.length; i++) {
        if (txt[i] === 0x0a) {
          this.lineIndex.push(i);
        }
      }
    }
    // Binary search: count entries strictly below byteOffset
    let lo = 0;
    let hi = this.lineIndex.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.lineIndex[mid] < byteOffset) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return lo + 1;
  }

  textString(): string {
    if (this.textStrCache === null) {
      this.textStrCache = this.text().toString('utf8');
    }
    return this.textStrCache;
  }

  lineAtChar(charOffset: number): number {
    if (!this.charLineIndex) {
      this.charLineIndex = [];
      const s = this.textString();
      for (let i = 0; i < s.length; i++) {
        if (s.charCodeAt(i) === 10) {
          this.charLineIndex.push(i);
        }
      }
    }
    let lo = 0;
    let hi = this.charLineIndex.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.charLineIndex[mid] < charOffset) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    return lo + 1;
  }

  header(n: number): Buffer | null {
    const b = this.content();
    if (!b || b.length === 0) return null;
    return b.length > n ? b.subarray(0, n) : b;
  }

  ext(): string {
    return path.extname(this.real).toLowerCase();
  }

  name(): string {
    return path.basename(this.real).toLowerCase();
  }

  size(): number {
    return this.fileSize;
  }

  isBinary(): boolean {
    return looksBinary(this.text());
  }
}

function globToRegex(pat: string): RegExp {
  let out = '^';
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i];
    if (ch === '*') {
      out += '[^/]*';
    } else if (ch === '?') {
      out += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      out += '\\' + ch;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out);
}

export function isExcluded(patterns: string[], name: string, display: string): boolean {
  if (!patterns || patterns.length === 0) {
    return false;
  }
  const slashed = display.split(path.sep).join('/');
  const segments = slashed.split('/');
  for (const pat of patterns) {
    if (!pat) continue;
    const re = globToRegex(pat);
    if (re.test(name) || re.test(slashed)) {
      return true;
    }
    if (!/[*?[\]]/.test(pat)) {
      if (segments.includes(pat)) {
        return true;
      }
    }
  }
  return false;
}

export interface WalkerCallbacks {
  onBlocked?: (display: string, target: string) => void;
  onError?: (display: string, err: Error) => void;
  onOversize?: (display: string, size: number) => void;
}

export function runWalk(
  sc: Scope,
  opts: WalkOptions,
  callbacks: WalkerCallbacks,
  visit: (f: ScanFile) => void,
): { stats: ScanStats; interrupted: boolean } {
  const maxFileSize = opts.maxFileSize && opts.maxFileSize > 0 ? opts.maxFileSize : 32 << 20;
  const exclude = opts.exclude ?? [];
  const followHardLinks = Boolean(opts.followHardLinks);

  const stats: ScanStats = {
    dirs: 0,
    files_scanned: 0,
    bytes_read: 0,
    files_skipped_too_large: 0,
    paths_blocked_out_of_scope: 0,
    errors: 0,
  };

  let interrupted = false;

  const emitFile = (real: string, info: fs.Stats): void => {
    if (opts.signal?.aborted) {
      interrupted = true;
      return;
    }
    if (info.size > maxFileSize) {
      stats.files_skipped_too_large++;
      callbacks.onOversize?.(sc.display(real), info.size);
      return;
    }
    stats.files_scanned++;
    stats.bytes_read += info.size;
    const file = ScanFile.fromDisk({
      real,
      disp: sc.display(real),
      stat: info,
      sc,
      maxRead: maxFileSize,
      followLinked: followHardLinks,
    });
    visit(file);
  };

  const walkDir = (dirReal: string): void => {
    if (opts.signal?.aborted) {
      interrupted = true;
      return;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dirReal, { withFileTypes: true });
    } catch (err) {
      stats.errors++;
      callbacks.onError?.(
        sc.display(dirReal),
        err instanceof Error ? err : new Error(String(err)),
      );
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const d of entries) {
      if (opts.signal?.aborted) {
        interrupted = true;
        return;
      }
      const p = path.join(dirReal, d.name);
      const display = sc.display(p);

      if (d.isSymbolicLink()) {
        let target = '<unresolvable>';
        let inScope = false;
        try {
          target = fs.realpathSync(p);
          inScope = sc.contains(target);
        } catch {
          inScope = false;
        }
        if (!inScope) {
          stats.paths_blocked_out_of_scope++;
          callbacks.onBlocked?.(display, target);
        }
        continue;
      }

      if (d.isDirectory()) {
        if (isExcluded(exclude, d.name, display)) {
          continue;
        }
        stats.dirs++;
        walkDir(p);
        continue;
      }

      if (!d.isFile()) {
        continue;
      }

      if (isExcluded(exclude, d.name, display)) {
        continue;
      }

      try {
        const info = fs.lstatSync(p);
        if (!info.isFile()) continue;
        emitFile(p, info);
      } catch (err) {
        stats.errors++;
        callbacks.onError?.(
          display,
          err instanceof Error ? err : new Error(String(err)),
        );
      }
    }
  };

  for (const root of sc.roots()) {
    if (opts.signal?.aborted) {
      interrupted = true;
      break;
    }
    if (!root.isDir) {
      try {
        const info = fs.lstatSync(root.real);
        emitFile(root.real, info);
      } catch (err) {
        stats.errors++;
        callbacks.onError?.(
          root.display,
          err instanceof Error ? err : new Error(String(err)),
        );
      }
      continue;
    }
    stats.dirs++;
    walkDir(root.real);
  }

  return { stats, interrupted };
}
