import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { renderTextReport } from './report.js';
import { TOOL_NAME, executeScan, parseHashesText } from './runner.js';

const EICAR_BYTES =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

test('parseHashesText validates 64-char SHA-256 digests and ignores comments', () => {
  const validHex = 'a'.repeat(64);
  const parsed = parseHashesText(`# Comment line\n\n${validHex} sample-malware\n`);
  assert.equal(parsed.get(validHex), 'sample-malware');

  assert.throws(() => parseHashesText('not-a-valid-sha256'), /64-character SHA-256/);
});

test('executeScan inspects memory files for secrets, EICAR, and SHA-256 definitions', () => {
  const payloadText = 'custom-malware-signature-payload';
  const payloadDigest = crypto.createHash('sha256').update(payloadText).digest('hex');

  const report = executeScan({
    files: [
      {
        path: 'repo/.env',
        contentBase64: Buffer.from('GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234\n').toString('base64'),
      },
      {
        path: 'downloads/eicar.com.txt',
        contentBase64: Buffer.from(EICAR_BYTES).toString('base64'),
      },
      {
        path: 'downloads/dropper.bin',
        contentBase64: Buffer.from(payloadText).toString('base64'),
      },
    ],
    hashesText: `${payloadDigest} test-dropper`,
    minSeverity: 'low',
  });

  assert.equal(report.tool, TOOL_NAME);
  assert.equal(report.stats.files_scanned, 3);
  assert.ok(report.findings.some((f) => f.rule_id === 'MAL003'));
  assert.ok(report.findings.some((f) => f.rule_id === 'MAL001'));
  assert.ok(report.findings.some((f) => f.check === 'secrets' || f.check === 'exposure'));

  const textSummary = renderTextReport(report);
  assert.match(textSummary, /MAL001/);
  assert.match(textSummary, /MAL003/);
});

test('executeScan respects exclude patterns, size limits, and symlink scope boundaries on disk', () => {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-runner-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-runner-out-'));
  try {
    fs.writeFileSync(path.join(rootDir, 'ignored.log'), EICAR_BYTES, 'utf-8');
    fs.writeFileSync(path.join(rootDir, 'oversized.dat'), 'x'.repeat(256), 'utf-8');
    fs.writeFileSync(path.join(rootDir, 'invoice.pdf.exe'), 'MZdummy', 'utf-8');

    const outsideFile = path.join(outsideDir, 'outside.txt');
    fs.writeFileSync(outsideFile, 'do-not-read', 'utf-8');
    fs.symlinkSync(outsideFile, path.join(rootDir, 'escape-link.txt'));

    const report = executeScan({
      targets: [rootDir],
      exclude: ['*.log'],
      maxFileSize: 100,
      minSeverity: 'low',
    });

    assert.equal(report.findings.some((f) => f.path.endsWith('ignored.log')), false);
    assert.ok(report.findings.some((f) => f.rule_id === 'SCAN01' && f.path.endsWith('oversized.dat')));
    assert.ok(report.findings.some((f) => f.rule_id === 'SCOPE01'));
    assert.ok(report.findings.some((f) => f.rule_id === 'TRT001' && f.path.endsWith('invoice.pdf.exe')));
  } finally {
    fs.rmSync(rootDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('executeScan validates inputs and honors AbortSignal cancellation', () => {
  assert.throws(() => executeScan({}), /no scan targets/);
  assert.throws(
    () =>
      executeScan({
        files: [{ path: 'a.txt', contentBase64: Buffer.from('ok').toString('base64') }],
        checks: ['nonexistent-engine'],
      }),
    /select at least one check|unknown check/,
  );

  const ac = new AbortController();
  ac.abort();
  const abortedReport = executeScan({
    files: [{ path: 'a.txt', contentBase64: Buffer.from('ok').toString('base64') }],
    signal: ac.signal,
  });
  assert.ok(abortedReport.notes?.some((n) => n.includes('interrupted')));
});
