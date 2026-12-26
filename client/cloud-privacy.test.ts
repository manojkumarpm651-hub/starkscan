import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildPathTokenMap,
  formatDisplayPath,
  isCloudPathToken,
  pseudonymizePathForCloud,
  pseudonymizePathsForCloud,
  sanitizeReasonForCloud,
} from './cloud-privacy';

test('pseudonymizePathForCloud hides readable paths and is deterministic per uid', async () => {
  const secretPath = 'C:\\Users\\alice\\Desktop\\SecretClientApp\\.env';
  const tokenA = await pseudonymizePathForCloud('user-123', secretPath);
  const tokenB = await pseudonymizePathForCloud('user-123', 'C:/Users/alice/Desktop/SecretClientApp/.env');
  const tokenOtherUser = await pseudonymizePathForCloud('user-999', secretPath);

  assert.equal(isCloudPathToken(tokenA), true);
  assert.equal(tokenA, tokenB);
  assert.notEqual(tokenA, tokenOtherUser);
  assert.equal(tokenA.toLowerCase().includes('alice'), false);
  assert.equal(tokenA.toLowerCase().includes('.env'), false);
});

test('pseudonymizePathForCloud is idempotent on existing tokens', async () => {
  const token = await pseudonymizePathForCloud('uid-1', 'src/config.ts');
  const twice = await pseudonymizePathForCloud('uid-1', token);
  assert.equal(token, twice);
});

test('pseudonymizePathsForCloud deduplicates, strips raw names, and enforces limit', async () => {
  const result = await pseudonymizePathsForCloud(
    'uid-1',
    ['repo/a.ts', 'repo\\a.ts', 'repo/b.ts', 'repo/c.ts'],
    2,
  );
  assert.equal(result.length, 2);
  assert.ok(result.every((item) => isCloudPathToken(item)));
});

test('buildPathTokenMap maps local paths and sanitizeReasonForCloud strips paths', async () => {
  const map = await buildPathTokenMap('uid-abc', ['app/.env', 'app/.env', 'src/index.ts']);
  assert.equal(map.size, 2);
  assert.equal(isCloudPathToken(map.get('app/.env') || ''), true);
  assert.equal(sanitizeReasonForCloud('SEC001'), 'Suppressed SEC001 (local path redacted)');
  assert.match(formatDisplayPath(map.get('app/.env') || ''), /^Protected target \(sha256p:/);
});
