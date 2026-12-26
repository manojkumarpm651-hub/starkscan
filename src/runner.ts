import path from 'node:path';
import { CheckRegistry } from './checks/index.js';
import { Finding, Severity, makeFinding, parseSeverity } from './finding.js';
import { supportsPermissions } from './platform.js';
import { Report, finalizeReport } from './report.js';
import { ScanFile, ScanStats, isExcluded, runWalk } from './scan.js';
import { Scope } from './scope.js';

export const TOOL_NAME = 'starkscan';
export const TOOL_VERSION = '1.0.0';

export interface UploadedFileInput {
  path: string;
  contentBase64: string;
}

export interface ScanRequest {
  targets?: string[];
  files?: UploadedFileInput[];
  checks?: string[];
  exclude?: string[];
  maxFileSize?: number;
  minSeverity?: string;
  followHardLinks?: boolean;
  hashesText?: string;
  signal?: AbortSignal;
}

export function parseHashesText(raw?: string): Map<string, string> {
  const out = new Map<string, string>();
  if (!raw || !raw.trim()) return out;
  const lines = raw.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx].trim();
    if (!line || line.startsWith('#')) continue;
    const spaceIdx = line.search(/\s/);
    const digest = (spaceIdx >= 0 ? line.slice(0, spaceIdx) : line).trim().toLowerCase();
    const label = spaceIdx >= 0 ? line.slice(spaceIdx).trim() : '';
    if (!/^[0-9a-f]{64}$/.test(digest)) {
      throw new Error(`hashes line ${idx + 1}: ${JSON.stringify(digest)} is not a 64-character SHA-256 hex digest`);
    }
    out.set(digest, label);
  }
  return out;
}

export function executeScan(req: ScanRequest): Report {
  const minSev = parseSeverity(req.minSeverity ?? 'low');
  const maxFileSize =
    req.maxFileSize && req.maxFileSize > 0 ? req.maxFileSize : 32 << 20;
  const exclude = (req.exclude ?? []).map((s) => s.trim()).filter(Boolean);
  const followHardLinks = Boolean(req.followHardLinks);

  const targets = (req.targets ?? []).map((s) => s.trim()).filter(Boolean);
  const uploadedFiles = req.files ?? [];

  if (targets.length === 0 && uploadedFiles.length === 0) {
    throw new Error('no scan targets selected');
  }

  const hashList = parseHashesText(req.hashesText);
  const registry = new CheckRegistry({ hashList });
  const active = registry.select(req.checks);
  if (active.length === 0) {
    throw new Error('select at least one check to run');
  }

  const found: Finding[] = [];
  const notes: string[] = [];

  const emit = (f: Finding) => {
    if (parseSeverity(f.severity) < minSev) {
      return;
    }
    found.push(f);
  };

  const startedAt = new Date();
  const startedMs = Date.now();

  let combinedStats: ScanStats = {
    dirs: 0,
    files_scanned: 0,
    bytes_read: 0,
    files_skipped_too_large: 0,
    paths_blocked_out_of_scope: 0,
    errors: 0,
  };
  const rootNames: string[] = [];
  let interrupted = false;

  const inspectFile = (f: ScanFile) => {
    const links = f.linkReport();
    if (links.outside.length > 0) {
      const detail = followHardLinks
        ? 'Read anyway because -follow-hardlinks was given. The content below comes from outside the folder you selected.'
        : 'The file was not read. Path resolution cannot detect this: a hard link is not a reparse point, so the file genuinely has two equal directory entries and the content lives outside the folder you selected. Pass -follow-hardlinks to scan it anyway.';
      emit(
        makeFinding({
          rule_id: 'SCOPE02',
          check: 'scope',
          severity: Severity.High,
          title: 'File content is also reachable from outside the scope',
          detail,
          path: f.disp,
          evidence: links.outside.join(', '),
        }),
      );
      if (!followHardLinks) return;
    } else if (links.multi && !links.resolved) {
      emit(
        makeFinding({
          rule_id: 'SCOPE03',
          check: 'scope',
          severity: Severity.Low,
          title: 'File has more than one name',
          detail:
            'The content is reachable under another name. This platform offers no way to locate the other names, so whether any lies outside the selected scope is unknown.',
          path: f.disp,
        }),
      );
    }

    for (const c of active) {
      if (req.signal?.aborted) return;
      c.inspect(f, emit, req.signal);
    }
  };

  if (targets.length > 0) {
    const sc = Scope.create(targets);
    for (const r of sc.roots()) {
      rootNames.push(r.real);
    }

    const walkResult = runWalk(
      sc,
      {
        maxFileSize,
        exclude,
        followHardLinks,
        signal: req.signal,
      },
      {
        onBlocked: (display, target) => {
          emit(
            makeFinding({
              rule_id: 'SCOPE01',
              check: 'scope',
              severity: Severity.Medium,
              title: 'Link points outside the selected scope',
              detail:
                'The link was not followed. A link leading out of a scanned folder can be a way to reach files the scan was not meant to cover.',
              path: display,
              evidence: target,
            }),
          );
        },
        onOversize: (display, size) => {
          emit(
            makeFinding({
              rule_id: 'SCAN01',
              check: 'scan',
              severity: Severity.Low,
              title: 'File skipped: larger than the size limit',
              detail:
                'This file was never opened, so no check examined it and it was not hashed. Raise max-file-size to include it.',
              path: display,
              evidence: `${size} bytes`,
            }),
          );
        },
      },
      inspectFile,
    );

    combinedStats = walkResult.stats;
    interrupted = walkResult.interrupted;
  }

  if (uploadedFiles.length > 0) {
    const uploadedRoots = new Set<string>();
    for (const uf of uploadedFiles) {
      if (req.signal?.aborted) {
        interrupted = true;
        break;
      }
      const cleanPath = (uf.path || 'uploaded-file').replaceAll('\\', '/');
      const firstSeg = cleanPath.split('/').filter(Boolean)[0] ?? cleanPath;
      uploadedRoots.add(`upload://${firstSeg}`);

      const baseName = path.posix.basename(cleanPath);
      if (isExcluded(exclude, baseName, cleanPath)) {
        continue;
      }

      const buf = Buffer.from(uf.contentBase64 || '', 'base64');
      if (buf.length > maxFileSize) {
        combinedStats.files_skipped_too_large++;
        emit(
          makeFinding({
            rule_id: 'SCAN01',
            check: 'scan',
            severity: Severity.Low,
            title: 'File skipped: larger than the size limit',
            detail:
              'This file was never inspected beyond its size. Raise max-file-size to include it.',
            path: cleanPath,
            evidence: `${buf.length} bytes`,
          }),
        );
        continue;
      }

      combinedStats.files_scanned++;
      combinedStats.bytes_read += buf.length;
      const mf = ScanFile.fromMemory(cleanPath, buf);
      for (const c of active) {
        if (req.signal?.aborted) {
          interrupted = true;
          break;
        }
        c.inspect(mf, emit, req.signal);
      }
    }
    for (const r of uploadedRoots) {
      rootNames.push(r);
    }
  }

  const durationMs = Date.now() - startedMs;

  if (interrupted) {
    notes.push('Scan interrupted before completion; results below are partial.');
  }
  if (!supportsPermissions()) {
    notes.push('File permissions were not evaluated on this platform.');
  }
  if (uploadedFiles.length > 0 && targets.length === 0) {
    notes.push('Uploaded files were scanned in memory; OS file permissions were not evaluated.');
  }
  if (combinedStats.files_skipped_too_large > 0) {
    notes.push(
      `${combinedStats.files_skipped_too_large} file(s) exceeded max-file-size and were not read at all.`,
    );
  }
  if (minSev > Severity.Info) {
    notes.push(`Findings below ${minSev === Severity.Low ? 'LOW' : minSev === Severity.Medium ? 'MEDIUM' : minSev === Severity.High ? 'HIGH' : 'CRITICAL'} were suppressed by min-severity.`);
  }

  const rep: Report = {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    started_at: startedAt.toISOString(),
    duration_ms: durationMs,
    scanned_roots: rootNames,
    checks_run: active.map((c) => c.id),
    stats: combinedStats,
    findings: found,
    counts_by_severity: {},
  };
  if (notes.length > 0) {
    rep.notes = notes;
  }

  return finalizeReport(rep);
}
