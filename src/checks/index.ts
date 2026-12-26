import { Finding } from '../finding.js';
import { ScanFile } from '../scan.js';
import { ExposureCheck } from './exposure.js';
import { MalwareCheck } from './malware.js';
import { SecretsCheck } from './secrets.js';
import { TraitsCheck } from './traits.js';

export interface Check {
  readonly id: string;
  readonly name: string;
  inspect(f: ScanFile, emit: (fd: Finding) => void, signal?: AbortSignal): void;
}

export interface CheckConfig {
  hashList?: Map<string, string>;
}

export class CheckRegistry {
  private readonly cfg: CheckConfig;

  constructor(cfg: CheckConfig = {}) {
    this.cfg = cfg;
  }

  all(): Check[] {
    return [
      new SecretsCheck(),
      new MalwareCheck(this.cfg.hashList),
      new TraitsCheck(),
      new ExposureCheck(),
    ];
  }

  select(ids?: string[]): Check[] {
    const allChecks = this.all();
    if (!ids || ids.length === 0) {
      return allChecks;
    }
    const byId = new Map<string, Check>();
    for (const c of allChecks) {
      byId.set(c.id, c);
    }
    const out: Check[] = [];
    const seen = new Set<string>();
    for (const raw of ids) {
      const id = raw.trim().toLowerCase();
      if (!id || seen.has(id)) continue;
      const c = byId.get(id);
      if (!c) {
        const names = [...byId.keys()].sort().join(', ');
        throw new Error(`unknown check ${JSON.stringify(id)} (available: ${names})`);
      }
      seen.add(id);
      out.push(c);
    }
    return out;
  }
}
