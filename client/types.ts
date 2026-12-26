export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type CheckId = 'secrets' | 'malware' | 'traits' | 'exposure' | 'dependencies';
export type MinSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type ScanPreset = 'balanced' | 'developer' | 'triage';
export type WorkspaceTab = 'targets' | 'engines' | 'json' | 'text';
export type ViewMode = 'human' | 'json';

export interface FileSystemFileHandleLike {
  kind: 'file';
  name: string;
  getFile(): Promise<File>;
}

export interface FileSystemDirectoryHandleLike {
  kind: 'directory';
  name: string;
  values(): AsyncIterable<FileSystemFileHandleLike | FileSystemDirectoryHandleLike>;
}

export type ScanTarget =
  | { id: string; type: 'fs-dir'; label: string; handle: FileSystemDirectoryHandleLike }
  | { id: string; type: 'fs-file'; label: string; handle: FileSystemFileHandleLike }
  | { id: string; type: 'browser-files'; label: string; files: File[] };

export interface Finding {
  id: string;
  rule_id: string;
  check: CheckId | 'scan';
  severity: Severity;
  title: string;
  detail: string;
  path: string;
  line?: number;
  evidence?: string;
}

export interface ScannedFileMeta {
  path: string;
  bytes: number;
  skipped?: boolean;
}

export interface ScanStats {
  dirs: number;
  files_scanned: number;
  bytes_read: number;
  files_skipped_too_large: number;
  paths_blocked_out_of_scope: number;
  errors: number;
}

export interface ScanReport {
  tool: string;
  version: string;
  started_at: string;
  duration_ms: number;
  scanned_roots: string[];
  checks_run: CheckId[];
  stats: ScanStats;
  findings: Finding[];
  scanned_files: ScannedFileMeta[];
  notes: string[];
  counts_by_severity: Partial<Record<Severity, number>>;
  sbom_components?: Array<{
    ecosystem: 'npm' | 'PyPI' | 'crates.io' | 'Go';
    name: string;
    version: string;
    purl: string;
    sourcePath: string;
  }>;
}

export interface IgnoreRule {
  id: string;
  ownerId?: string;
  ruleId: string;
  path: string;
  reason?: string;
  createdAt?: string;
}

export interface ScanHistoryEntry {
  id: string;
  ownerId?: string;
  startedAt: string;
  durationMs: number;
  filesScanned: number;
  findingsCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  scannedRoots: string[];
  fingerprints?: string[];
  createdAt?: string;
}

export interface CloudUserProfile {
  uid: string;
  email: string;
  displayName?: string;
  preset: ScanPreset;
  minSeverity: MinSeverity;
  maxFileMB: number;
  excludePatterns: string;
  enabledChecks: CheckId[];
  firewallEnabled: boolean;
  scanArchives: boolean;
  entropyEnabled: boolean;
  proMode?: boolean;
  watchlist: string[];
}

export interface FileGroupSummary {
  path: string;
  bytes: number;
  skipped: boolean;
  findingsCount: number;
  highestSeverity: Severity | 'CLEAN';
  rules: string[];
}

export type ResultViewTab = 'findings' | 'files' | 'json' | 'text' | 'sarif' | 'sbom';

export type ActiveRoute =
  | { page: 'scanner' }
  | { page: 'results' }
  | { page: 'definitions' }
  | { page: 'downloads' }
  | { page: 'settings' }
  | { page: 'help' }
  | { page: 'setup' }
  | { page: 'finding'; id: string }
  | { page: 'file'; path: string };

