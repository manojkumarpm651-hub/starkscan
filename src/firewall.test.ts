import assert from 'node:assert/strict';
import test from 'node:test';
import {
  SlidingWindowLimiter,
  buildSecurityHeaders,
  createAppFirewall,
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

function runMiddlewareCheck(
  fw: ReturnType<typeof createAppFirewall>,
  opts: {
    method?: string;
    path?: string;
    originalUrl?: string;
    headers?: Record<string, string>;
    body?: unknown;
  },
) {
  const headersOut: Record<string, string> = {};
  let statusCode = 200;
  let jsonBody: unknown = null;
  let nextCalled = false;

  const req = {
    method: opts.method || 'GET',
    path: opts.path || '/api/health',
    originalUrl: opts.originalUrl || opts.path || '/api/health',
    ip: '127.0.0.1',
    socket: { remoteAddress: '127.0.0.1' },
    body: opts.body,
    get(name: string) {
      return opts.headers?.[name.toLowerCase()];
    },
  } as unknown as Parameters<typeof fw.middleware>[0];

  const res = {
    setHeader(k: string, v: string) {
      headersOut[k] = v;
    },
    status(code: number) {
      statusCode = code;
      return this;
    },
    json(payload: unknown) {
      jsonBody = payload;
      return this;
    },
  } as unknown as Parameters<typeof fw.middleware>[1];

  fw.middleware(req, res, () => {
    fw.bodyGuard(req, res, () => {
      nextCalled = true;
    });
  });

  return { statusCode, jsonBody, nextCalled, headersOut };
}

test('createAppFirewall blocks traversal, CSRF mutations, prototype pollution, and supports disable toggle', () => {
  const fw = createAppFirewall({ isProd: true, initialEnabled: true });

  const ok = runMiddlewareCheck(fw, { method: 'GET', path: '/api/health' });
  assert.equal(ok.nextCalled, true);
  assert.ok(ok.headersOut['Content-Security-Policy']);

  const traversal = runMiddlewareCheck(fw, {
    method: 'GET',
    path: '/api/fs/browse',
    originalUrl: '/api/fs/browse?path=../../etc/passwd',
  });
  assert.equal(traversal.statusCode, 403);
  assert.equal(traversal.nextCalled, false);

  const csrf = runMiddlewareCheck(fw, {
    method: 'POST',
    path: '/api/scan',
    headers: { host: 'localhost:3000', origin: 'https://attacker.example' },
  });
  assert.equal(csrf.statusCode, 403);

  const polluted = runMiddlewareCheck(fw, {
    method: 'POST',
    path: '/api/scan',
    headers: { host: 'localhost:3000', origin: 'http://localhost:3000' },
    body: JSON.parse('{"__proto__":{"polluted":true}}'),
  });
  assert.equal(polluted.statusCode, 400);
  assert.equal(fw.getStatus().blockedCount, 3);

  fw.setEnabled(false);
  const disabledPass = runMiddlewareCheck(fw, {
    method: 'POST',
    path: '/api/scan',
    headers: { host: 'localhost:3000', origin: 'https://attacker.example' },
  });
  assert.equal(disabledPass.nextCalled, true);
});

