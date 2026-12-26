import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { executeScan } from '../src/runner.js';

export interface WatchScanEvent {
  timestamp: string;
  fileName: string;
  filePath: string;
  findingsCount: number;
  highestSeverity: string;
  topRuleId?: string;
}

const WATCH_EXTS = new Set([
  '.exe', '.msi', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js',
  '.zip', '.jar', '.apk', '.pdf', '.docm', '.xlsm', '.pptm', '.lnk',
]);

export function createDownloadsWatcher() {
  const downloadsDir = path.join(os.homedir(), 'Downloads');
  let activeWatcher: fs.FSWatcher | null = null;
  let enabled = false;
  let recentEvents: WatchScanEvent[] = [];
  const timers = new Map<string, ReturnType<typeof setTimeout>>();

  function notifyWindowsHighRisk(fileName: string, severity: string, ruleId: string) {
    if (process.platform !== 'win32') return;
    const msg = `Stark Scan Downloads Guard flagged ${fileName} (${severity}: ${ruleId})`;
    const safeMsg = msg.replace(/'/g, "''");
    const ps = `[void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms'); $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[System.Drawing.SystemIcons]::Warning; $n.Visible=$true; $n.ShowBalloonTip(4000,'Stark Scan Alert','${safeMsg}',[System.Windows.Forms.ToolTipIcon]::Warning);`;
    try {
      const child = spawn('powershell.exe', ['-NoProfile', '-WindowStyle', 'Hidden', '-Command', ps], {
        stdio: 'ignore',
        detached: true,
        windowsHide: true,
      });
      child.unref();
    } catch {
      // ignore toast failure
    }
  }

  function scanWatchedFile(fullPath: string) {
    try {
      if (!fs.existsSync(fullPath)) return;
      const stat = fs.lstatSync(fullPath);
      if (!stat.isFile() || stat.size === 0 || stat.size > 64 * 1024 * 1024) return;
      const ext = path.extname(fullPath).toLowerCase();
      if (!WATCH_EXTS.has(ext)) return;

      const report = executeScan({
        targets: [fullPath],
        minSeverity: 'low',
        maxFileSize: 64 * 1024 * 1024,
      });

      const highest = report.findings[0]?.severity || 'CLEAN';
      const topRuleId = report.findings[0]?.rule_id;
      const event: WatchScanEvent = {
        timestamp: new Date().toISOString(),
        fileName: path.basename(fullPath),
        filePath: fullPath,
        findingsCount: report.findings.length,
        highestSeverity: highest,
        topRuleId,
      };
      recentEvents = [event, ...recentEvents].slice(0, 25);

      if (highest === 'CRITICAL' || highest === 'HIGH') {
        notifyWindowsHighRisk(event.fileName, highest, topRuleId || 'ALERT');
      }
    } catch {
      // ignore locked/in-progress file reads
    }
  }

  function setEnabled(next: boolean): boolean {
    if (next === enabled) return enabled;
    if (!next) {
      enabled = false;
      activeWatcher?.close();
      activeWatcher = null;
      for (const t of timers.values()) clearTimeout(t);
      timers.clear();
      return enabled;
    }

    if (!fs.existsSync(downloadsDir)) {
      enabled = false;
      return enabled;
    }

    try {
      activeWatcher = fs.watch(downloadsDir, (_eventType, rawName) => {
        if (!rawName) return;
        const nameStr = String(rawName);
        if (nameStr.endsWith('.crdownload') || nameStr.endsWith('.part') || nameStr.endsWith('.tmp')) {
          return;
        }
        const fullPath = path.join(downloadsDir, nameStr);
        const existing = timers.get(fullPath);
        if (existing) clearTimeout(existing);
        timers.set(
          fullPath,
          setTimeout(() => {
            timers.delete(fullPath);
            scanWatchedFile(fullPath);
          }, 450),
        );
      });
      enabled = true;
    } catch {
      enabled = false;
    }
    return enabled;
  }

  return {
    setEnabled,
    getStatus() {
      return {
        supported: fs.existsSync(downloadsDir),
        enabled,
        downloadsDir,
        recentEvents,
      };
    },
  };
}
