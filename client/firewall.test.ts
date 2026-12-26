import assert from 'node:assert/strict';
import test from 'node:test';
import {
  RELAXED_FIREWALL_LIMITS,
  STRICT_FIREWALL_LIMITS,
  assertSafeEgress,
  getActiveFirewallLimits,
  isAllowedEgressDestination,
} from './firewall';

test('getActiveFirewallLimits enforces strict vs relaxed archive and text bounds', () => {
  const strict = getActiveFirewallLimits(true);
  const relaxed = getActiveFirewallLimits(false);

  assert.deepEqual(strict, STRICT_FIREWALL_LIMITS);
  assert.deepEqual(relaxed, RELAXED_FIREWALL_LIMITS);
  assert.ok(strict.maxArchiveEntries < relaxed.maxArchiveEntries);
  assert.ok(strict.maxCompressionRatio < relaxed.maxCompressionRatio);
});

test('isAllowedEgressDestination permits relative, same-origin, and approved HTTPS hosts only', () => {
  assert.equal(isAllowedEgressDestination('/api/definitions/latest'), true);
  assert.equal(isAllowedEgressDestination('https://localhost:3000/api/scan', 'https://localhost:3000'), true);
  assert.equal(isAllowedEgressDestination('https://api.osv.dev/v1/querybatch'), true);
  assert.equal(isAllowedEgressDestination('https://raw.githubusercontent.com/org/repo/main/a.txt'), true);
  assert.equal(isAllowedEgressDestination('https://identitytoolkit.googleapis.com/v1/accounts'), true);

  // Reject unencrypted HTTP and unapproved domains
  assert.equal(isAllowedEgressDestination('http://api.osv.dev/v1/querybatch'), false);
  assert.equal(isAllowedEgressDestination('https://evil-exfil.example.com/collect'), false);
  assert.equal(isAllowedEgressDestination('javascript:alert(1)'), false);
});

test('assertSafeEgress blocks unapproved external requests when firewall is enabled', () => {
  assert.doesNotThrow(() => assertSafeEgress('https://api.osv.dev/v1/querybatch', true));
  assert.throws(
    () => assertSafeEgress('https://untrusted-webhook.example/leak', true),
    /Application firewall blocked outbound request/,
  );
  assert.doesNotThrow(() => assertSafeEgress('https://untrusted-webhook.example/leak', false));
});
