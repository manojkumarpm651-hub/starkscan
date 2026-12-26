import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { Scope, within } from './scope.js';

test('within enforces component-level containment and prevents prefix spoofing', () => {
  const base = path.resolve('/tmp/starkscan-sec');
  const sibling = path.resolve('/tmp/starkscan-secrets/key.txt');
  const child = path.resolve('/tmp/starkscan-sec/sub/file.txt');

  assert.equal(within(base, base), true);
  assert.equal(within(base, child), true);
  assert.equal(within(base, sibling), false);
});

test('Scope.create validates targets, deduplicates roots, and opens files read-only', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-scope-'));
  try {
    const insideFile = path.join(tmpDir, 'notes.txt');
    fs.writeFileSync(insideFile, 'hello world', 'utf-8');

    const scope = Scope.create([tmpDir, tmpDir]);
    assert.equal(scope.roots().length, 1);

    const resolved = scope.resolve(insideFile);
    assert.equal(scope.contains(resolved), true);
    assert.equal(scope.display(resolved), path.join(tmpDir, 'notes.txt'));

    const { fd, stat } = scope.openReadOnly(insideFile);
    try {
      assert.equal(stat.isFile(), true);
      assert.equal(stat.size, 11);
    } finally {
      fs.closeSync(fd);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Scope.resolve rejects symlinks pointing outside allowed roots', () => {
  const allowedDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-allowed-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-outside-'));
  try {
    const secretOutside = path.join(outsideDir, 'secret.txt');
    fs.writeFileSync(secretOutside, 'TOP_SECRET', 'utf-8');

    const escapeLink = path.join(allowedDir, 'escape-link.txt');
    fs.symlinkSync(secretOutside, escapeLink);

    const scope = Scope.create([allowedDir]);
    assert.throws(() => scope.resolve(escapeLink), /outside the allowed scope/);
  } finally {
    fs.rmSync(allowedDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('Scope.create throws on empty or missing targets', () => {
  assert.throws(() => Scope.create([]), /no scan targets/);
  assert.throws(
    () => Scope.create([path.join(os.tmpdir(), 'nonexistent-starkscan-target-999')]),
    /target/,
  );
});
