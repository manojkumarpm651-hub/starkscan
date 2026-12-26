import assert from 'node:assert/strict';
import { test } from 'node:test';
import { zipSync } from 'fflate';
import { STRICT_FIREWALL_LIMITS } from './firewall';
import {
  buildFindingFingerprint,
  diffFindingsAgainstPrevious,
  filterIgnoredFindings,
  findHighEntropySecretMatches,
  inspectArchiveBytesSafely,
  renderSarifReport,
} from './scanner-addons';
import type { Finding, ScanReport } from './types';

test('findHighEntropySecretMatches catches random high-entropy secret and skips placeholders', () => {
  const realSample = `const customSecret = "k9P#x2LmQ8vZ4nW7cR5tY1bN6mK3jH0gF";`;
  const fakeSample = `const customSecret = "changeme_example_placeholder_12345";`;
  const realMatches = findHighEntropySecretMatches(realSample);
  const fakeMatches = findHighEntropySecretMatches(fakeSample);

  assert.equal(realMatches.length, 1);
  assert.ok(realMatches[0].entropy >= 4.2);
  assert.equal(fakeMatches.length, 0);
});

test('inspectArchiveBytesSafely extracts normal zip and blocks zip path traversal or bomb limits', () => {
  const enc = new TextEncoder();
  const safeZip = zipSync({
    'src/config.env': enc.encode('SECRET=value'),
  });
  const ok = inspectArchiveBytesSafely(safeZip, STRICT_FIREWALL_LIMITS);
  assert.equal(ok.blockedReason, null);
  assert.equal(ok.entries.length, 1);
  assert.equal(ok.entries[0].name, 'src/config.env');

  const evilZip = zipSync({
    '../../etc/passwd': enc.encode('root:x:0:0:root:/root:/bin/bash'),
  });
  const blocked = inspectArchiveBytesSafely(evilZip, STRICT_FIREWALL_LIMITS);
  assert.ok(blocked.blockedReason);
  assert.equal(blocked.entries.length, 0);

  const tinyLimitRes = inspectArchiveBytesSafely(
    zipSync({
      'a.txt': enc.encode('1'),
      'b.txt': enc.encode('2'),
    }),
    { ...STRICT_FIREWALL_LIMITS, maxArchiveEntries: 1 },
  );
  assert.ok(tinyLimitRes.blockedReason);
});

test('filterIgnoredFindings removes matching ruleId + path pairs', () => {
  const findings: Finding[] = [
    {
      id: 'f1',
      rule_id: 'SEC015',
      check: 'secrets',
      severity: 'MEDIUM',
      title: 'JWT',
      detail: 'Test',
      path: 'src/demo.ts',
      line: 10,
    },
    {
      id: 'f2',
      rule_id: 'SEC003',
      check: 'secrets',
      severity: 'CRITICAL',
      title: 'GitHub token',
      detail: 'Live',
      path: 'src/prod.ts',
      line: 4,
    },
  ];
  const { kept, suppressedCount } = filterIgnoredFindings(findings, [
    { id: 'ig-1', ruleId: 'SEC015', path: 'src/demo.ts' },
  ]);
  assert.equal(suppressedCount, 1);
  assert.equal(kept.length, 1);
  assert.equal(kept[0].id, 'f2');
});

test('diffFindingsAgainstPrevious computes new and resolved counts accurately', () => {
  const prevFinding: Finding = {
    id: 'p1',
    rule_id: 'EXP003',
    check: 'exposure',
    severity: 'MEDIUM',
    title: '.env present',
    detail: 'check',
    path: '.env',
  };
  const sameFinding: Finding = {
    id: 'c1',
    rule_id: 'SEC001',
    check: 'secrets',
    severity: 'CRITICAL',
    title: 'AWS key',
    detail: 'rotate',
    path: 'app.ts',
    line: 2,
  };
  const newFinding: Finding = {
    id: 'c2',
    rule_id: 'SEC019',
    check: 'secrets',
    severity: 'MEDIUM',
    title: 'High-entropy secret',
    detail: 'rotate',
    path: 'auth.ts',
    line: 8,
  };

  const prevFps = [buildFindingFingerprint(prevFinding), buildFindingFingerprint(sameFinding)];
  const diff = diffFindingsAgainstPrevious([sameFinding, newFinding], prevFps);
  assert.equal(diff.unchangedCount, 1);
  assert.equal(diff.newCount, 1);
  assert.equal(diff.resolvedCount, 1);
  assert.ok(diff.newIds.has('c2'));
});

test('renderSarifReport emits OASIS SARIF v2.1.0 valid structure', () => {
  const report: ScanReport = {
    tool: 'starkscan',
    version: '1.0.0',
    started_at: '2026-12-25T10:00:00.000Z',
    duration_ms: 42,
    scanned_roots: ['repo'],
    checks_run: ['secrets'],
    stats: {
      dirs: 1,
      files_scanned: 1,
      bytes_read: 120,
      files_skipped_too_large: 0,
      paths_blocked_out_of_scope: 0,
      errors: 0,
    },
    findings: [
      {
        id: 'finding-1-SEC001',
        rule_id: 'SEC001',
        check: 'secrets',
        severity: 'CRITICAL',
        title: 'AWS access key ID',
        detail: 'Rotate immediately',
        path: 'repo/config.ts',
        line: 12,
        evidence: 'AKIA************XY',
      },
    ],
    scanned_files: [{ path: 'repo/config.ts', bytes: 120 }],
    notes: [],
    counts_by_severity: { CRITICAL: 1 },
  };

  const parsed = JSON.parse(renderSarifReport(report)) as {
    version: string;
    runs: Array<{
      tool: { driver: { name: string; rules: Array<{ id: string }> } };
      results: Array<{ ruleId: string; level: string }>;
    }>;
  };
  assert.equal(parsed.version, '2.1.0');
  assert.equal(parsed.runs[0].tool.driver.name, 'starkscan');
  assert.equal(parsed.runs[0].tool.driver.rules[0].id, 'SEC001');
  assert.equal(parsed.runs[0].results[0].level, 'error');
});
