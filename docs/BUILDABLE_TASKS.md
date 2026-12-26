# Stark Scan — Buildable Task Backlog

A structured, sprint-ready engineering backlog covering core scanning capabilities, application hardening, cross-platform builds, and verification gates. Each task includes concrete **Acceptance Criteria** and target modules.

---

## Epic 1: Core Read-Only Scanning & Scope Engine

| ID | Task | Target Modules | Acceptance Criteria |
| --- | --- | --- | --- |
| **T-101** | **Enforce Path-Component Scope Confinement** | `src/scope.ts`, `src/scan.ts` | `within()` prevents prefix spoofing (`/data/sec` vs `/data/secrets`); `Scope.resolve()` rejects symlinks escaping roots with `SCOPE01`; files open read-only via `openReadOnly()`. |
| **T-102** | **Implement Multi-Engine Secret & Entropy Detector** | `src/checks/secrets.ts`, `client/scanner.ts`, `client/scanner-addons.ts` | Flags AWS, GitHub, Stripe, Google, OpenAI, Anthropic, JWT, PEM/PuTTY keys (`SEC001`–`SEC018`) and high-entropy assignments `>= 4.2` bits/char (`SEC019`); all evidence strings masked via `redact()`. |
| **T-103** | **Implement Malware, Macro, Script & Archive Inspection** | `src/checks/malware.ts`, `client/scanner.ts`, `client/scanner-addons.ts` | Detects SHA-256 threat matches (`MAL001`), EICAR (`MAL003`), VBA macros, obfuscated PowerShell/LOLBins, and zip traversal / zip-bombs (`MAL018`). |
| **T-104** | **Build YARA Rule Parser & Evaluator** | `client/yara-engine.ts`, `client/yara-store.ts` | Parses `rule`, `meta`, `strings` (`ascii`, `wide`, `nocase`, `/regex/`, `{ hex ?? }`), and `condition` (`any of them`, `all of them`, `N of them`, `and`/`or`); persists custom bundles in IndexedDB. |
| **T-105** | **Build Android APK Binary Manifest Inspector** | `client/apk-analyzer.ts` | Parses both UTF-8 XML and Android binary AXML (`0x00080003`) inside `.apk` archives; flags spyware/dropper permissions (`APK001`) and `debuggable`/`cleartext` risks (`APK002`). |
| **T-106** | **Implement CycloneDX SBOM & OSV CVE Scanner** | `client/sbom-engine.ts` | Parses `package.json`, `requirements.txt`, `Cargo.toml`, `go.mod`; flags suspicious lifecycle scripts (`DEP002`); generates CycloneDX v1.5 JSON; queries `api.osv.dev` batch CVEs (`DEP001`). |
| **T-107** | **Implement OASIS SARIF v2.1.0 & Baseline Diffing** | `client/scanner-addons.ts`, `client/components/ResultsPage.tsx` | Produces valid SARIF v2.1.0 JSON; computes deterministic finding fingerprints to classify `New` vs. `Resolved` issues across consecutive scans. |

---

## Epic 2: Application Self-Protection & Security Controls

| ID | Task | Target Modules | Acceptance Criteria |
| --- | --- | --- | --- |
| **T-201** | **Server HTTP App Firewall Middleware** | `src/firewall.ts`, `server.ts`, `desktop/win-entry.ts` | Blocks null bytes, traversal (`..`), `<script`/event handlers (`FW-URI-01`), prototype pollution (`FW-JSON-01`), foreign-origin writes (`FW-CSRF-01`), and bursts `>120 req/min` (`FW-RATE-01`); emits strict CSP and `Permissions-Policy`. |
| **T-202** | **Client Archive & Egress Firewall** | `client/firewall.ts`, `client/scanner-addons.ts` | Enforces `500` archive entries / `64 MB` / `50x` ratio limits under strict mode; `assertSafeEgress()` blocks unapproved outbound URLs (`CLIENT-EGRESS-01`). |
| **T-203** | **Firewall Toggle Confirmation & Event Audit Log** | `client/components/SettingsPage.tsx` | Toggling firewall OFF triggers a modal warning confirmation; recent server + client block events remain inspectable and clearable. |
| **T-204** | **Statutory Compliance & Legal Disclosure Tab** | `client/components/SettingsPage.tsx` | Documents read-only non-warranty, GDPR/CCPA data minimization, OWASP ASVS firewall protections, and SARIF/EICAR/OSV attribution. |

---

## Epic 3: Identity, Cloud Sync & Privacy Minimization

| ID | Task | Target Modules | Acceptance Criteria |
| --- | --- | --- | --- |
| **T-301** | **Google Sign-In & Owner-Only Firestore Sync** | `client/firebase.ts`, `firebase-blueprint.json` | Optional Google popup login syncs `UserProfile`, `IgnoreRule[]`, and `ScanHistoryEntry[]` isolated to verified `request.auth.uid`. |
| **T-302** | **Client-Side Path Pseudonymization** | `client/cloud-privacy.ts` | Converts watchlist paths, ignore paths, and scan roots to `sha256p:<uid-salted-hash>` before writing to Firestore; strips local paths from synced ignore reasons. |
| **T-303** | **Hardened Firestore Security Rules & Linting** | `firestore.rules`, `security_spec.md` | Enforces `email_verified == true`, field allowlists (`hasOnly`), immutable `uid`/`ownerId`/`createdAt`, `request.time` checks, and passes `npx eslint firestore.rules` with zero warnings. |

---

## Epic 4: Progressive UX, Design System & Rebranding

| ID | Task | Target Modules | Acceptance Criteria |
| --- | --- | --- | --- |
| **T-401** | **Collapsible Icon-Only Sidebar & Command Palette** | `client/App.tsx`, `client/components/CommandPalette.tsx` | Sidebar toggles cleanly between 240px labeled mode and 64px icon-only mode with tooltips (`localStorage` persisted); `Cmd/Ctrl+K` switches pages/presets/theme. |
| **T-402** | **Standard Mode vs. Security Pro Progressive Disclosure** | `client/App.tsx`, `client/components/*` | Standard Mode hides SARIF/SBOM/JSON/YARA/rule-ID clutter by default; Security Pro unlocks full developer/audit controls without losing state. |
| **T-403** | **Multi-Hue Visual Hierarchy & Bundled Offline Fonts** | `client/index.css`, `client/main.tsx`, `client/components/*` | Bundles `Outfit`, `Plus Jakarta Sans`, and `JetBrains Mono` locally (CSP-safe); provides Light Pearl & Dark Obsidian themes with domain-coded accents and Severity Mix bar. |
| **T-404** | **Stark Scan Rebranding & Custom "SS" Crest Icon** | `client/components/BrandIcon.tsx`, `public/icon.svg`, `public/*.png`, `android/app/src/main/res/*` | Displays `Stark Scan` and geometric octagonal **SS** emblem uniformly across sidebar, mobile header, HTML/PWA manifest, desktop `.ico`, and Android mipmaps. |

---

## Epic 5: Definitions Lifecycle & Cross-Platform Distribution

| ID | Task | Target Modules | Acceptance Criteria |
| --- | --- | --- | --- |
| **T-501** | **Monthly Threat Feed Sync & Offline `.txt` Bundles** | `src/definitions.ts`, `client/definitions-logic.ts`, `client/definitions-store.ts` | Validates 64-hex hashes (`max 50,000`), stores in IndexedDB, tracks 30-day freshness + 7-day snooze, supports offline `.txt` import/export and SHA-256 calculator. |
| **T-502** | **Standalone Desktop Binaries & Windows Setup Wizard** | `scripts/build-exe.ts`, `desktop/win-entry.ts`, `desktop/installer*.ts`, `client/components/WindowsSetupView.tsx` | Cross-compiles Windows/Linux/macOS binaries with `.sha256` digests; Windows Setup writes user shortcuts/registry entries (`--install`, `--portable`, `--uninstall`). |
| **T-503** | **Desktop Downloads Guard Real-Time Watcher** | `desktop/downloads-watch.ts` | Watches `~/Downloads` (`450ms` debounce) for risky downloads and emits native Windows balloon alerts (`Stark Scan Alert`) on High/Critical hits. |
| **T-504** | **PWA Service Worker & Capacitor Android Packaging** | `public/sw.js`, `capacitor.config.ts`, `scripts/build-apk.ts`, `.github/workflows/build-packages.yml` | Offline service worker shell caching (`starkscan-v3.5.0`); `npm run cap:sync` syncs updated `dist/` into `android/`. |

---

## Epic 6: Automated Verification & Release Gate

| ID | Task | Target Modules | Acceptance Criteria |
| --- | --- | --- | --- |
| **T-601** | **Unit & Integration Test Suite Coverage** | `src/*.test.ts`, `client/*.test.ts`, `desktop/*.test.ts` | Covers scope confinement, runner scanning, server/client firewalls, secrets/entropy/archives, YARA, APK AXML, SBOM, definitions, privacy hashing, and installer scripts (`npm test` passes 100%). |
| **T-602** | **Compile, Typecheck & Rules Verification Gate** | `package.json`, `firestore.rules` | `tsc --noEmit`, `vite build`, `npx eslint firestore.rules`, `npm run build:desktop`, and `npm run cap:sync` succeed with zero errors. |
| **T-603** | **Headless Browser Visual & Accessibility Verification** | Playwright Chromium (`http://localhost:3000`) | Desktop (`1440x900`) and Mobile (`390x844`) layouts render Dark & Light themes, collapsed sidebar, and `Stark Scan` SS emblem with zero console errors or horizontal overflow. |
