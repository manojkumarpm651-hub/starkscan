import type { NextFunction, Request, Response } from 'express';

export interface FirewallEvent {
  timestamp: string;
  rule: string;
  path: string;
  reason: string;
}

export interface FirewallState {
  enabled: boolean;
  blockedCount: number;
  recentEvents: FirewallEvent[];
}

const MAX_EVENTS = 25;

export function isFirewallBlockedInput(raw: string): string | null {
  if (!raw) return null;
  if (raw.includes('\0') || /%00/i.test(raw)) {
    return 'Null byte sequence detected';
  }
  const decoded = (() => {
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  })();

  if (/(^|[\\/])\.\.([\\/]|$)/.test(decoded) || /%2e%2e/i.test(raw)) {
    return 'Path traversal sequence blocked';
  }
  if (/<script\b|javascript:|vbscript:|on(?:error|load|click)\s*=/i.test(decoded)) {
    return 'Script or event-handler injection pattern blocked';
  }
  return null;
}

export function hasPrototypePollutionKey(value: unknown, depth = 0): boolean {
  if (depth > 8 || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    for (let i = 0; i < Math.min(value.length, 200); i++) {
      if (hasPrototypePollutionKey(value[i], depth + 1)) return true;
    }
    return false;
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return true;
    }
    if (hasPrototypePollutionKey(obj[key], depth + 1)) return true;
  }
  return false;
}

export function isSameHostOrigin(originHeader: string | undefined, hostHeader: string | undefined): boolean {
  if (!originHeader) return true;
  if (!hostHeader) return false;
  try {
    const parsed = new URL(originHeader);
    return parsed.host.toLowerCase() === hostHeader.toLowerCase();
  } catch {
    return false;
  }
}

export class SlidingWindowLimiter {
  private hits = new Map<string, number[]>();
  private readonly maxRequests: number;
  private readonly windowMs: number;

  constructor(maxRequests = 120, windowMs = 60_000) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
  }

  allow(key: string, now = Date.now()): boolean {
    const cutoff = now - this.windowMs;
    const prev = this.hits.get(key) ?? [];
    const fresh = prev.filter((ts) => ts > cutoff);
    if (fresh.length >= this.maxRequests) {
      this.hits.set(key, fresh);
      return false;
    }
    fresh.push(now);
    this.hits.set(key, fresh);
    if (this.hits.size > 500) {
      for (const [k, list] of this.hits.entries()) {
        if (list.every((ts) => ts <= cutoff)) {
          this.hits.delete(k);
        }
      }
    }
    return true;
  }
}

export function buildSecurityHeaders(opts: {
  isProd: boolean;
  firewallEnabled: boolean;
  allowFirebase?: boolean;
}): Record<string, string> {
  const firebaseConnect = opts.allowFirebase !== false
    ? ' https://*.googleapis.com https://*.firebaseio.com https://*.firebaseapp.com https://apis.google.com https://accounts.google.com'
    : '';
  const firebaseScript = opts.allowFirebase !== false ? ' https://apis.google.com' : '';
  const firebaseFrame = opts.allowFirebase !== false
    ? " frame-src 'self' https://*.firebaseapp.com https://accounts.google.com;"
    : " frame-src 'none';";

  if (!opts.firewallEnabled) {
    return {
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
    };
  }

  const csp = opts.isProd
    ? `default-src 'self'; script-src 'self'${firebaseScript}; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://*.googleusercontent.com; connect-src 'self' https://raw.githubusercontent.com https://api.osv.dev${firebaseConnect};${firebaseFrame} object-src 'none'; base-uri 'self'; form-action 'self'`
    : `default-src 'self'; script-src 'self' 'unsafe-inline'${firebaseScript}; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://*.googleusercontent.com; connect-src 'self' ws: wss: https://raw.githubusercontent.com https://api.osv.dev${firebaseConnect};${firebaseFrame} object-src 'none'; base-uri 'self'; form-action 'self'`;

  return {
    'Content-Security-Policy': csp,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), usb=(), payment=()',
  };
}

export function createAppFirewall(options: { isProd: boolean; initialEnabled?: boolean }) {
  const state: FirewallState = {
    enabled: options.initialEnabled ?? true,
    blockedCount: 0,
    recentEvents: [],
  };
  const apiLimiter = new SlidingWindowLimiter(120, 60_000);

  const recordBlock = (rule: string, reqPath: string, reason: string) => {
    state.blockedCount += 1;
    state.recentEvents = [
      {
        timestamp: new Date().toISOString(),
        rule,
        path: reqPath.slice(0, 120),
        reason,
      },
      ...state.recentEvents,
    ].slice(0, MAX_EVENTS);
  };

  const middleware = (req: Request, res: Response, next: NextFunction) => {
    const headers = buildSecurityHeaders({
      isProd: options.isProd,
      firewallEnabled: state.enabled,
      allowFirebase: true,
    });
    for (const [k, v] of Object.entries(headers)) {
      res.setHeader(k, v);
    }

    if (!state.enabled) {
      next();
      return;
    }

    const urlBlocked = isFirewallBlockedInput(req.originalUrl || req.url || '');
    if (urlBlocked) {
      recordBlock('FW-URI-01', req.path || '/', urlBlocked);
      res.status(403).json({ error: `Blocked by application firewall: ${urlBlocked}` });
      return;
    }

    if (req.path.startsWith('/api/')) {
      const clientKey = req.ip || req.socket.remoteAddress || 'local';
      if (!apiLimiter.allow(clientKey)) {
        recordBlock('FW-RATE-01', req.path, 'API request rate limit exceeded');
        res.status(429).json({ error: 'Rate limit exceeded by application firewall.' });
        return;
      }

      if (req.method === 'POST' || req.method === 'PUT' || req.method === 'DELETE' || req.method === 'PATCH') {
        const host = req.get('x-forwarded-host') || req.get('host');
        if (!isSameHostOrigin(req.get('origin'), host)) {
          recordBlock('FW-CSRF-01', req.path, 'Cross-origin mutation rejected');
          res.status(403).json({ error: 'Cross-origin mutation blocked by firewall.' });
          return;
        }
      }
    }

    next();
  };

  const bodyGuard = (req: Request, res: Response, next: NextFunction) => {
    if (state.enabled && req.body && hasPrototypePollutionKey(req.body)) {
      recordBlock('FW-JSON-01', req.path, 'Prototype pollution payload blocked');
      res.status(400).json({ error: 'Unsafe JSON keys blocked by application firewall.' });
      return;
    }
    next();
  };

  return {
    state,
    middleware,
    bodyGuard,
    recordBlock,
    setEnabled(enabled: boolean) {
      state.enabled = Boolean(enabled);
    },
    getStatus() {
      return {
        enabled: state.enabled,
        blockedCount: state.blockedCount,
        recentEvents: state.recentEvents,
      };
    },
  };
}
