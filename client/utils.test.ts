import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeSha256HexFromBytes,
  filterFindings,
  formatBytes,
  formatHashListEntry,
  shortenMiddle,
  summarizeFiles,
} from './utils';
import type { Finding, ScanReport } from './types';

const SAMPLE_FINDINGS: Finding[] = [
  {
    id: 'f-1',
    rule_id: 'SEC003',
    check: 'secrets',
    severity: 'CRITICAL',
    title: 'GitHub token',
    detail: 'Rotate credential.',
    path: 'app/.env',
    line: 2,
    evidence: 'ghp_****r8',
  },
  {
    id: 'f-2',
    rule_id: 'TRT001',
    check: 'traits',
    severity: 'HIGH',
    title: 'Executable disguised with a double extension',
    detail: 'Treat as hostile.',
    path: 'downloads/invoice.pdf.exe',
    evidence: 'invoice.pdf.exe',
  },
  {
    id: 'f-3',
    rule_id: 'EXP003',
    check: 'exposure',
    severity: 'MEDIUM',
    title: 'Environment file present',
    detail: 'Check gitignore.',
    path: 'app/.env',
  },
];

test('formatBytes renders human sizes accurately', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.0 KB');
  assert.equal(formatBytes(3 * 1024 * 1024), '3.0 MB');
});

test('shortenMiddle truncates long strings preserving head and tail', () => {
  assert.equal(shortenMiddle('short.txt', 8, 5), 'short.txt');
  assert.equal(
    shortenMiddle('very/long/nested/directory/path/secret.env', 10, 8),
    'very/long/…cret.env',
  );
});

test('filterFindings filters by severity and free-text query', () => {
  assert.equal(filterFindings(SAMPLE_FINDINGS, 'ALL', '').length, 3);
  assert.equal(filterFindings(SAMPLE_FINDINGS, 'CRITICAL', '').length, 1);
  assert.equal(filterFindings(SAMPLE_FINDINGS, 'ALL', 'invoice').length, 1);
  assert.equal(filterFindings(SAMPLE_FINDINGS, 'MEDIUM', 'app/.env').length, 1);
  assert.equal(filterFindings(SAMPLE_FINDINGS, 'LOW', '').length, 0);
});

test('summarizeFiles groups findings by file sorted by highest severity', () => {
  const report: ScanReport = {
    tool: 'starkscan',
    version: '1.0.0',
    started_at: '2026-12-25T00:00:00.000Z',
    duration_ms: 12,
    scanned_roots: ['app'],
    checks_run: ['secrets', 'traits', 'exposure'],
    stats: {
      dirs: 1,
      files_scanned: 3,
      bytes_read: 500,
      files_skipped_too_large: 0,
      paths_blocked_out_of_scope: 0,
      errors: 0,
    },
    findings: SAMPLE_FINDINGS,
    scanned_files: [
      { path: 'README.md', bytes: 100 },
      { path: 'app/.env', bytes: 200 },
      { path: 'downloads/invoice.pdf.exe', bytes: 200 },
    ],
    notes: [],
    counts_by_severity: { CRITICAL: 1, HIGH: 1, MEDIUM: 1 },
  };

  const summary = summarizeFiles(report);
  assert.equal(summary.length, 3);
  assert.equal(summary[0].path, 'app/.env');
  assert.equal(summary[0].highestSeverity, 'CRITICAL');
  assert.equal(summary[0].findingsCount, 2);
  assert.deepEqual(summary[0].rules, ['SEC003', 'EXP003']);
  assert.equal(summary[1].path, 'downloads/invoice.pdf.exe');
  assert.equal(summary[1].highestSeverity, 'HIGH');
  assert.equal(summary[2].path, 'README.md');
  assert.equal(summary[2].highestSeverity, 'CLEAN');
});

test('computeSha256HexFromBytes and formatHashListEntry produce standard digests', async () => {
  const bytes = new TextEncoder().encode('starkscan');
  const hex = await computeSha256HexFromBytes(bytes);
  assert.equal(hex.length, 64);
  assert.match(hex, /^[0-9a-f]{64}$/);
  assert.equal(
    formatHashListEntry(hex.toUpperCase(), 'test_sample.bin'),
    `${hex}  test_sample.bin`,
  );
});
