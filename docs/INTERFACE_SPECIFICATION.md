# Stark Scan — Interface Specification

This document specifies all **HTTP REST endpoints**, **Client/Server Data Contracts**, **Desktop CLI Flags**, and **Cloud Firestore Entity Schemas**.

---

## 1. HTTP REST API (`/api/*`)

Served by `server.ts` (Web Host, port `3000`) and `desktop/win-entry.ts` (Desktop Host, `127.0.0.1:<port>`). All `/api/*` endpoints are protected by `createAppFirewall`.

### 1.1 Health & Diagnostics

#### `GET /api/health`
Returns server readiness and version metadata.
- **Response `200 OK`**:
  ```json
  {
    "ok": true,
    "tool": "starkscan",
    "version": "1.0.0",
    "desktop": true
  }
  ```
  *(Note: `"desktop"` is present when running inside the compiled desktop binary.)*

#### `GET /api/checks`
Lists built-in server-side detection engines.
- **Response `200 OK`**:
  ```json
  {
    "checks": [
      { "id": "secrets", "name": "..." },
      { "id": "malware", "name": "..." },
      { "id": "traits", "name": "..." },
      { "id": "exposure", "name": "..." }
    ]
  }
  ```

---

### 1.2 Application Firewall Policy

#### `GET /api/firewall/status`
Returns current runtime firewall toggle state, cumulative block count, and up to 25 recent block events.
- **Response `200 OK`**:
  ```json
  {
    "enabled": true,
    "blockedCount": 0,
    "recentEvents": [
      {
        "timestamp": "2026-12-26T16:50:00.000Z",
        "rule": "FW-URI-01",
        "path": "/api/fs/browse",
        "reason": "Path traversal sequence blocked"
      }
    ]
  }
  ```

#### `POST /api/firewall/policy`
Enables or disables server firewall checks (requires matching `Origin` host).
- **Request Body**: `{ "enabled": boolean }`
- **Response `200 OK`**: Same schema as `GET /api/firewall/status`.

---

### 1.3 Threat Definitions

#### `GET /api/definitions/latest`
Fetches and validates SHA-256 definitions from `romainmarcoux/malicious-hash` (1-hour server cache, max 50,000 deduplicated entries).
- **Response `200 OK`**:
  ```json
  {
    "ok": true,
    "provider": "Open Threat Feed (romainmarcoux/malicious-hash)",
    "version": "2026-12-26",
    "updatedAt": "2026-12-26T16:50:00.000Z",
    "count": 50000,
    "hashesText": "# Stark Scan Threat Definitions\n..."
  }
  ```
- **Response `503 Service Unavailable`**: `{ "error": "Unable to reach threat definition provider" }`

---

### 1.4 Scanning & Reports (Node / Desktop Host)

#### `POST /api/scan`
Runs scoped filesystem and/or base64 memory scan on the local host runtime.
- **Request Body (`application/json`, max `64mb`)**:
  ```json
  {
    "targets": ["/path/to/folder"],
    "files": [{ "path": "sample.env", "contentBase64": "..." }],
    "checks": ["secrets", "malware", "traits", "exposure"],
    "exclude": ["node_modules", ".git"],
    "maxFileMB": 32,
    "minSeverity": "low",
    "followHardLinks": false,
    "hashesText": "<optional 64-hex SHA-256 lines>"
  }
  ```
- **Response `200 OK`**: `Report` object containing `tool`, `version`, `started_at`, `duration_ms`, `scanned_roots`, `checks_run`, `stats`, `findings`, `counts_by_severity`, and optional `notes`.
- **Response `400 Bad Request`**: `{ "error": "<validation or scope error>" }`.

#### `POST /api/report/text`
Formats a `ScanReport` JSON payload as a plain-text CLI-style audit report.
- **Request Body**: `Report` JSON (`findings` array required).
- **Response `200 OK`** (`text/plain; charset=utf-8`): Formatted text summary.

#### `GET /api/fs/browse?path=<dir>`
Lists directory entries inside `process.cwd()` (paths outside workspace are blocked with `403` when firewall is enabled).

---

### 1.5 Desktop Packaging, Setup & Downloads Watch

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/desktop/package-info` | `GET` | Returns build availability (`source`: `'local' \| 'external' \| 'unavailable'`), byte sizes, external URLs, and `.sha256` digests for `windows-exe`, `linux-x64`, `macos-arm64`, `macos-x64`, `android-apk`. |
| `/api/download/:target` | `GET` | Streams local binary attachment from `dist-desktop/` or redirects (`302`) to `STARKSCAN_RELEASES_URL/<filename>` if configured (`404` when neither exists). |
| `/api/desktop/status` | `GET` | Reports `isDesktopExe`, `platform`, `mode` (`setup` \| `app`), `installed`, `installDir`, `installedExe`, `execPath`, `version`. |
| `/api/desktop/install` | `POST` | *(Desktop binary only)* Executes native OS install (`createDesktopShortcut`, `createStartMenuShortcut`, `launchAfterInstall`). |
| `/api/desktop/uninstall` | `POST` | *(Desktop binary only)* Removes shortcuts/registry keys and exits server cleanly. |
| `/api/desktop/watch` | `GET` | Returns **Downloads Guard** status (`supported`, `enabled`, `downloadsDir`, `recentEvents`). |
| `/api/desktop/watch` | `POST` | *(Desktop binary only)* Enables/disables real-time `~/Downloads` watcher (`{ "enabled": boolean }`). |

---

## 2. Core TypeScript Interfaces (`client/types.ts`)

### `ScanReport`
```ts
export interface ScanReport {
  tool: string;
  version: string;
  started_at: string;
  duration_ms: number;
  scanned_roots: string[];
  checks_run: CheckId[]; // 'secrets' | 'malware' | 'traits' | 'exposure' | 'dependencies'
  stats: {
    dirs: number;
    files_scanned: number;
    bytes_read: number;
    files_skipped_too_large: number;
    paths_blocked_out_of_scope: number;
    errors: number;
  };
  findings: Finding[];
  scanned_files: { path: string; bytes: number; skipped?: boolean }[];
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
```

### Export Formats
1. **OASIS SARIF v2.1.0** (`renderSarifReport`): Emits `$schema`, `version: "2.1.0"`, `runs[0].tool.driver`, `results[]` with `ruleId`, mapped `level` (`error` \| `warning` \| `note`), `message.text`, and `locations[0].physicalLocation` (`artifactLocation.uri`, optional `region.startLine`).
2. **CycloneDX v1.5 SBOM** (`renderCycloneDxSbom`): Emits `bomFormat: "CycloneDX"`, `specVersion: "1.5"`, `metadata.tools.components`, and `components[]` (`type: "library"`, `name`, `version`, `purl`, and `starkscan:ecosystem` / `starkscan:manifest` properties).

---

## 3. Desktop CLI Interface (`desktop/installer-logic.ts`)

| Flag | Alias | Behavior |
| --- | --- | --- |
| `--install` | `/install` | Copies binary to user app folder and writes OS shortcuts / registry entries. |
| `--silent` | `/s`, `/silent` | Suppresses UI launch during scripted `--install`. |
| `--uninstall` | `/uninstall` | Removes desktop/menu shortcuts, Uninstall registry entry, and installed folder. |
| `--portable` | `/portable` | Skips Windows setup wizard and opens scanner UI directly. |
| `--mode=setup\|app` | — | Forces Windows setup wizard or main scanner mode. |
| `--port=<n>` | — | Binds local UI server to explicit localhost port `0–65535`. |
| `--no-launch` | — | Starts local server without spawning a browser window. |
| `-v` / `--version` | — | Prints `<TOOL_NAME> <TOOL_VERSION>` and exits. |
| `-h` / `--help` | `/?` | Prints CLI usage summary and exits. |

---

## 4. Cloud Firestore Contract (`firebase-blueprint.json`)

| Document Path | Required Fields | Constraints |
| --- | --- | --- |
| `/users/{userId}` | `uid`, `email`, `preset`, `minSeverity`, `maxFileMB`, `excludePatterns`, `enabledChecks`, `firewallEnabled`, `scanArchives`, `entropyEnabled`, `watchlist`, `createdAt`, `updatedAt` | `maxFileMB` in `1..4096`; `enabledChecks` 1–5 from fixed enum; `watchlist <= 50` (each `<= 400` chars, hashed `sha256p:`); `proMode` optional bool. |
| `/users/{userId}/ignores/{ignoreId}` | `ownerId`, `ruleId`, `path`, `createdAt` | `ruleId` matches `^[A-Z0-9_\-]+$`; `path` `1..400` chars (hashed `sha256p:`); optional `reason <= 240` chars. |
| `/users/{userId}/scanHistory/{scanId}` | `ownerId`, `startedAt`, `durationMs`, `filesScanned`, `findingsCount`, `criticalCount`, `highCount`, `mediumCount`, `lowCount`, `scannedRoots`, `createdAt` | Append-only (`update: false`); `scannedRoots <= 20` (hashed `sha256p:`). |
