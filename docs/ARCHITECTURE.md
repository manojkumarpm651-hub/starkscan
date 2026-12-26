# Stark Scan — Technical Architecture Outline

## 1. Architectural Principles

1. **Client-First, Zero-Upload Execution**: Browser scans run 100% locally inside the client runtime (`client/scanner.ts`), never transmitting file bytes or secrets to the Node server or Firestore.
2. **Defense-in-Depth Runtime Parity**: Both the Node.js Express server (`server.ts` / `src/*`) and browser client (`client/*`) enforce independent scope, decompression, egress, and firewall checks.
3. **Single Codebase, Multi-Target Delivery**:
   - **Web / PWA**: Vite + React 19 + Tailwind CSS v4 + Service Worker (`public/sw.js`).
   - **Desktop Binaries**: Bun single-file compiled executables (`desktop/win-entry.ts`) embedding `dist/` via `scripts/build-exe.ts` and launching a locked-down localhost WebView/app window.
   - **Android**: Capacitor 9 wrapper (`capacitor.config.ts`) bundling `dist/` into `android/app/src/main/assets/public`.

---

## 2. High-Level System Topology

```text
+-------------------------------------------------------------------+
|                   Presentation Layer (React SPA)                  |
|  client/App.tsx · BrandIcon · ScannerPage · ResultsPage           |
|  DefinitionsPage · DownloadsPage · SettingsPage · HelpPage        |
+---------------+-------------------+---------------+---------------+
                |                   |               |
       Local Memory Scans     Client Storage   Optional Cloud Sync
                v                   v               v
+---------------------+   +------------------+   +------------------+
| Client Scan Engines |   | Local Persistence|   | Firebase Client  |
| client/scanner.ts   |   | IndexedDB:       |   | client/firebase  |
| - Secrets/Entropy   |   |  starkscan_defs  |   | + Google Auth    |
| - YARA Engine       |   |  starkscan_yara  |   | + Cloud Privacy  |
| - APK Binary AXML   |   | localStorage:    |   |   (SHA-256p)     |
| - SBOM + OSV Batch  |   |  prefs, history  |   +--------+---------+
| - Safe ZIP (fflate) |   +------------------+            |
| - Client Firewall   |                                   v
+----------+----------+                        +--------------------+
           | HTTPS (Allowlisted Only)          | Firestore Database |
           v                                   | Owner-Isolated     |
+---------------------+                        | /users/{uid}/...   |
| api.osv.dev (CVEs)  |                        +--------------------+
+---------------------+

+-------------------------------------------------------------------+
|          Node.js / Express & Desktop Local Host Runtime           |
|  server.ts (Web Host)  |  desktop/win-entry.ts (Compiled Binary)  |
|  - src/firewall.ts (CSP, Rate Limit, CSRF, URI/JSON Guards)       |
|  - src/definitions.ts -> romainmarcoux/malicious-hash (1h cache)  |
|  - src/runner.ts + src/scope.ts + src/scan.ts + src/checks/*      |
|  - desktop/installer.ts + desktop/downloads-watch.ts              |
+-------------------------------------------------------------------+
```

---

## 3. Directory & Module Architecture

| Directory / File | Responsibility |
| --- | --- |
| `client/App.tsx` | Application shell, theme/sidebar state, route state, progressive `proMode` gating, IndexedDB/cloud synchronization, command palette (`⌘K`), scan lifecycle orchestration. |
| `client/components/*` | Modular views: `BrandIcon`, `ScannerPage`, `ResultsPage`, `FindingDetailView`, `FileDetailView`, `DefinitionsPage`, `DownloadsPage`, `SettingsPage`, `HelpPage`, `WindowsSetupView`, `CommandPalette`. |
| `client/scanner.ts` | Browser-native recursive scanner supporting File System Access API handles, `<input>` File lists, ZIP/JAR/APK archive unpacking, entropy scoring, YARA rules, APK inspection, SBOM assembly, and SARIF/Text output. |
| `client/yara-engine.ts` | Pure TypeScript YARA parser & evaluator supporting text (`ascii`/`wide`/`nocase`), regex, hex patterns with `??` wildcards, and condition boolean evaluation. |
| `client/apk-analyzer.ts` | Binary Android AXML (`0x00080003`) string-pool & plain-XML parser flagging high-risk spyware/dropper permissions, `android:debuggable`, and `usesCleartextTraffic`. |
| `client/sbom-engine.ts` | Dependency manifest parser (`package.json`, `requirements.txt`, `Cargo.toml`, `go.mod`), lifecycle script inspector, CycloneDX v1.5 formatter, and OSV.dev batch CVE fetcher. |
| `client/scanner-addons.ts` | Shannon entropy scorer, `fflate`-backed safe archive extractor (ratio/count/traversal caps), OASIS SARIF v2.1.0 serializer, ignore-rule filter, and scan diffing. |
| `client/cloud-privacy.ts` | Deterministic user-salted SHA-256 pseudonymizer (`sha256p:<hash>`) preventing cleartext local paths or folder structures from entering Firestore. |
| `client/firewall.ts` | Client firewall policy storage, strict vs. relaxed archive/line budgets, outbound URL allowlist verification (`assertSafeEgress`), and event logging. |
| `client/firebase.ts` | Firebase app initialization (`ai-studio-starkscan-...`), Google Sign-In popup auth, fail-closed owner CRUD wrappers for `UserProfile`, `IgnoreRule`, and `ScanHistoryEntry`. |
| `src/scope.ts` & `src/scan.ts` | Node/Desktop read-only filesystem confinement (`canonical`, `within` path-component check, symlink target blocking, post-open `fstat` regular-file verification, multi-hardlink inspection). |
| `src/runner.ts` & `src/checks/*` | Node/Desktop scan runner and modular check plugins (`secrets`, `malware`, `traits`, `exposure`). |
| `src/firewall.ts` | Express middleware enforcing security headers, URI/query traversal & script blocking, same-host origin verification, JSON prototype pollution blocking, and sliding-window IP rate limiting. |
| `src/definitions.ts` | Threat-feed fetcher (`romainmarcoux/malicious-hash`), 64-char hex validator, deduplicator (max 50,000), and 1-hour in-memory cache. |
| `desktop/*` | Native cross-platform entry point (`win-entry.ts`), OS installer/uninstaller (`installer.ts`, `installer-logic.ts`), `~/Downloads` real-time file watcher (`downloads-watch.ts`), and generated embedded asset bundle. |
| `scripts/*` | `build-exe.ts` (builds `.ico`, generates `embedded-assets.generated.ts`, cross-compiles 4 Bun desktop binaries + `.sha256`) and `build-apk.ts` (runs Vite + Capacitor + Gradle APK packaging). |

---

## 4. Data Flows & Storage Topology

| Store | Engine | Contents | Retention / Scope |
| --- | --- | --- | --- |
| **Threat Definitions** | IndexedDB (`starkscan_defs_db`) | Normalized 64-char SHA-256 threat list + metadata in `localStorage` | Persisted offline per browser/WebView; user-refreshable or clearable |
| **YARA Bundle** | IndexedDB (`starkscan_yara_db`) | Built-in + user-imported `.yar` rule text | Persisted offline; user-editable/resettable |
| **Preferences & UI State** | `localStorage` (`starkscan_*`) | Theme, collapsed sidebar, preset, checks, `proMode`, watchlist, ignores, scan history (last runs), firewall toggle | Browser-local |
| **Cloud Sync (Optional)** | Cloud Firestore (`ai-studio-starkscan-...`) | `/users/{uid}` profile, `/ignores/{ignoreId}`, `/scanHistory/{scanId}` | Owner-isolated, email-verified, path-pseudonymized |

---

## 5. Build, Bundling & Font Architecture

- **Typography & CSP Harmony**: `@fontsource/outfit`, `@fontsource/plus-jakarta-sans`, and `@fontsource/jetbrains-mono` are compiled directly into `dist/assets/*.woff2` by Vite. This preserves `default-src 'self'` CSP compliance and full offline typography across `.exe` binaries and Android WebViews.
- **PWA Offline Strategy (`public/sw.js`)**: Pre-caches core shell & icons (`starkscan-v3.5.0`); uses network-first with cache fallback for same-origin navigation/assets; never caches `/api/*` or cross-origin requests.
