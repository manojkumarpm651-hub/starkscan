import assert from 'node:assert/strict';
import test from 'node:test';
import {
  SlidingWindowLimiter,
  buildSecurityHeaders,
  hasPrototypePollutionKey,
  isFirewallBlockedInput,
  isSameHostOrigin,
} from './firewall.js';

test('isFirewallBlockedInput catches path traversal, null bytes, and script injection', () => {
  assert.ok(isFirewallBlockedInput('/api/fs/browse?path=../../etc/passwd'));
  assert.ok(isFirewallBlockedInput('/api/test%00.txt'));
  assert.ok(isFirewallBlockedInput('/api/search?q=<script>alert(1)</script>'));
  assert.equal(isFirewallBlockedInput('/api/definitions/latest'), null);
});

test('hasPrototypePollutionKey detects __proto__ and constructor keys safely', () => {
  const malicious = JSON.parse('{"__proto__": {"admin": true}}');
  assert.equal(hasPrototypePollutionKey(malicious), true);
  assert.equal(hasPrototypePollutionKey({ nested: { constructor: {} } }), true);
  assert.equal(hasPrototypePollutionKey({ targets: ['src'], minSeverity: 'low' }), false);
});

test('isSameHostOrigin validates matching host and rejects foreign origins', () => {
  assert.equal(isSameHostOrigin(undefined, 'localhost:3000'), true);
  assert.equal(isSameHostOrigin('http://localhost:3000', 'localhost:3000'), true);
  assert.equal(isSameHostOrigin('https://evil.example', 'localhost:3000'), false);
});

test('SlidingWindowLimiter blocks bursts exceeding quota within window', () => {
  const limiter = new SlidingWindowLimiter(3, 1000);
  assert.equal(limiter.allow('1.2.3.4', 100), true);
  assert.equal(limiter.allow('1.2.3.4', 200), true);
  assert.equal(limiter.allow('1.2.3.4', 300), true);
  assert.equal(limiter.allow('1.2.3.4', 400), false);
  assert.equal(limiter.allow('1.2.3.4', 1500), true);
});

test('buildSecurityHeaders enforces strict CSP and Permissions-Policy when enabled', () => {
  const headers = buildSecurityHeaders({ isProd: true, firewallEnabled: true });
  assert.match(headers['Content-Security-Policy'], /object-src 'none'/);
  assert.match(headers['Permissions-Policy'], /camera=\(\)/);
  assert.equal(headers['X-Content-Type-Options'], 'nosniff');
});
