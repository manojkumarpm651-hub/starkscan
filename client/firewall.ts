export interface ClientFirewallEvent {
  timestamp: string;
  rule: string;
  detail: string;
}

export interface ClientFirewallLimits {
  maxArchiveEntries: number;
  maxArchiveUncompressedBytes: number;
  maxCompressionRatio: number;
  maxTextLineLength: number;
}

export const STRICT_FIREWALL_LIMITS: ClientFirewallLimits = {
  maxArchiveEntries: 500,
  maxArchiveUncompressedBytes: 64 * 1024 * 1024,
  maxCompressionRatio: 50,
  maxTextLineLength: 65_536,
};

export const RELAXED_FIREWALL_LIMITS: ClientFirewallLimits = {
  maxArchiveEntries: 2500,
  maxArchiveUncompressedBytes: 256 * 1024 * 1024,
  maxCompressionRatio: 250,
  maxTextLineLength: 262_144,
};

const FIREWALL_STORAGE_KEY = 'starkscan_firewall_enabled';
const FIREWALL_EVENTS_KEY = 'starkscan_firewall_events';

const ALLOWED_EGRESS_HOSTS = [
  'raw.githubusercontent.com',
  'api.osv.dev',
  'googleapis.com',
  'firebaseapp.com',
  'firebaseio.com',
  'accounts.google.com',
  'apis.google.com',
];

export function loadFirewallEnabled(): boolean {
  try {
    const raw = localStorage.getItem(FIREWALL_STORAGE_KEY);
    if (raw === null) return true;
    return raw !== 'false';
  } catch {
    return true;
  }
}

export function saveFirewallEnabled(enabled: boolean): void {
  try {
    localStorage.setItem(FIREWALL_STORAGE_KEY, String(enabled));
  } catch {
    // ignore storage failure
  }
}

export function loadClientFirewallEvents(): ClientFirewallEvent[] {
  try {
    const raw = localStorage.getItem(FIREWALL_EVENTS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 25) : [];
  } catch {
    return [];
  }
}

export function recordClientFirewallEvent(rule: string, detail: string): ClientFirewallEvent[] {
  const next: ClientFirewallEvent[] = [
    {
      timestamp: new Date().toISOString(),
      rule,
      detail: detail.slice(0, 200),
    },
    ...loadClientFirewallEvents(),
  ].slice(0, 25);
  try {
    localStorage.setItem(FIREWALL_EVENTS_KEY, JSON.stringify(next));
  } catch {
    // ignore storage failure
  }
  return next;
}

export function clearClientFirewallEvents(): void {
  try {
    localStorage.removeItem(FIREWALL_EVENTS_KEY);
  } catch {
    // ignore
  }
}

export function isAllowedEgressDestination(urlString: string, selfOrigin?: string): boolean {
  if (urlString.startsWith('/')) return true;
  try {
    const url = new URL(urlString);
    if (selfOrigin && url.origin === selfOrigin) return true;
    if (url.protocol !== 'https:') return false;
    const host = url.hostname.toLowerCase();
    return ALLOWED_EGRESS_HOSTS.some(
      (allowed) => host === allowed || host.endsWith(`.${allowed}`),
    );
  } catch {
    return false;
  }
}

export function assertSafeEgress(urlString: string, firewallEnabled: boolean): void {
  if (!firewallEnabled) return;
  const selfOrigin = typeof window !== 'undefined' ? window.location.origin : undefined;
  if (!isAllowedEgressDestination(urlString, selfOrigin)) {
    recordClientFirewallEvent('CLIENT-EGRESS-01', `Blocked unapproved destination: ${urlString}`);
    throw new Error(`Application firewall blocked outbound request to untrusted host: ${urlString}`);
  }
}

export function getActiveFirewallLimits(firewallEnabled: boolean): ClientFirewallLimits {
  return firewallEnabled ? STRICT_FIREWALL_LIMITS : RELAXED_FIREWALL_LIMITS;
}
