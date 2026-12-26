# Stark Scan — Product Requirements Document (PRD)

- **Product Name**: Stark Scan (`starkscan`)
- **Version**: 1.0.0
- **Document Owner**: Product Management
- **Last Updated**: 2026-12-26
- **Platforms**: Web SPA / Offline PWA, Windows (`x64 .exe`), Linux (`x64 ELF`), macOS (`arm64` / `x64`), Android (Capacitor + APK / PWA)

---

## 1. Executive Summary & Vision

Traditional antivirus suites and cloud code-scanning SaaS tools force a false trade-off: cloud scanners require uploading proprietary source code and `.env` secrets to remote servers, while system-wide endpoint agents require administrative privileges, kernel drivers, and opaque background telemetry.

**Stark Scan** solves this by delivering an **air-gap-capable, read-only, scope-locked security and SBOM inspection platform** that runs identically across browser memory, standalone desktop executables, and Android devices. It enforces strict scope confinement (refusing to read outside user-named targets), ships a built-in application firewall against malicious scan payloads, and preserves cloud privacy through client-side path pseudonymization.

---

## 2. Target Personas & Jobs-to-be-Done

| Persona | Profile | Primary Need | Key Stark Scan Features |
| --- | --- | --- | --- |
| **Everyday User / Analyst** ("Standard Mode") | Downloads installers, resumes, or shared `.zip`/`.apk` files; wants clear verdicts without jargon. | Fast safety check on suspicious downloads with plain-English remediation. | Dropzone scan, Balanced preset, clean KPI summary, Severity Mix bar, Downloads Guard, Offline PWA. |
| **Software Engineer / AppSec** ("Security Pro") | Audits repos, dependencies, `.env` configs, and mobile builds before commit or CI release. | Secret detection, YARA rules, CycloneDX SBOM + CVE check, SARIF export, baseline diffing. | Developer preset, custom `.yar` import, OSV CVE audit, SARIF v2.1.0 & CycloneDX v1.5 downloads. |
| **Compliance / Air-Gapped Admin** | Operates offline networks; needs verifiable tool boundaries and statutory audit disclosures. | Offline threat definition bundles, read-only proof, SHA-256 package verification, compliance log. | Offline `.txt` feed import/export, Compliance settings tab, printed compliance summary, desktop `.sha256` digests. |

---

## 3. Product Goals & Non-Goals

### Goals
1. **Zero-Upload Privacy**: 100% of file reads, secret regex/entropy checks, YARA pattern matching, APK manifest decoding, and archive inspections execute locally on the user's device.
2. **Strict Scope Confinement**: Never traverse or follow symlinks/hard links outside explicitly authorized directories.
3. **Progressive Complexity**: Keep default UI calm and actionable (Standard Mode) while gating advanced security telemetry behind an explicit `Security Pro Mode` toggle.
4. **Application Self-Protection**: Protect the scanner runtime itself from weaponized inputs (zip bombs, path traversal, prototype pollution, XSS, SSRF/untrusted egress).
5. **Cross-Platform Parity**: Single React + TypeScript core packaged into Web/PWA, Windows/Linux/macOS single-file binaries, and Android.

### Non-Goals
- Real-time kernel filesystem minifilter or automatic file quarantine/deletion (Stark Scan is strictly read-only).
- Multi-tenant enterprise admin consoles or organization-wide telemetry aggregation.
- Uploading raw customer repositories or unmasked secrets to any backend database.

---

## 4. Functional Requirements

### FR-1: Scoped Local Target Ingestion & Scanning
- **FR-1.1**: Support folder selection (`showDirectoryPicker` + `webkitdirectory`), multi-file selection, and drag-and-drop.
- **FR-1.2**: Support pause, resume, and immediate `AbortController` cancellation (`Esc` key or button).
- **FR-1.3**: Skip files exceeding configurable `maxFileMB` (`1–4096 MB`), emitting `SCAN01` without reading oversized contents.
- **FR-1.4**: Reject symlinks pointing outside selected roots (`SCOPE01`) and detect multi-link ambiguity (`SCOPE02`/`SCOPE03`) on server/desktop FS scans.

### FR-2: Multi-Engine Threat & Secret Detection
- **FR-2.1 (Secrets)**: Detect cloud keys, tokens, PEM/PuTTY private keys (`SEC001`–`SEC018`) and high-entropy credential assignments (`SEC019`, Shannon entropy `>= 4.2`). Always redact evidence via `redact()` before rendering.
- **FR-2.2 (Malware & YARA)**: Match SHA-256 digests against up to 50,000 threat definitions (`MAL001`), EICAR (`MAL003`), macros (`MAL004`–`MAL006`), obfuscated PowerShell/LOLBins (`MAL010`–`MAL017`), archive traversal/zip-bombs (`MAL018`), and built-in/custom `.yar` rules (`MAL019`).
- **FR-2.3 (Traits & Android APK)**: Flag double extensions, Unicode bidi overrides, magic-byte spoofing, `.lnk` launchers (`TRT001`–`TRT007`), and decode binary/text `AndroidManifest.xml` inside `.apk` archives for spyware permissions, `debuggable="true"`, and `usesCleartextTraffic="true"` (`APK001`–`APK002`).
- **FR-2.4 (Exposure)**: Flag `.env` secrets, shell/SSH histories, keys/certs, Git credential remotes, and backup files (`EXP001`–`EXP005`).
- **FR-2.5 (SBOM & Dependency CVEs)**: Parse `package.json`, `requirements.txt`, `Cargo.toml`, and `go.mod`, flag suspicious install scripts (`DEP002`), generate CycloneDX v1.5 SBOM JSON, and batch-query OSV.dev (`DEP001`).

### FR-3: Threat Definitions & Offline Lifecycle
- **FR-3.1**: Persist definitions and YARA bundles locally in IndexedDB (`starkscan_defs_db`, `starkscan_yara_db`).
- **FR-3.2**: Evaluate freshness against a 30-day cadence; display a dismissible/snoozable (7-day) notice banner on Scanner when stale or empty.
- **FR-3.3**: Allow offline `.txt` bundle export/import and instant single-file SHA-256 lookup.

### FR-4: Built-in Application Firewall (Client + Server)
- **FR-4.1**: Default enabled (`initialEnabled = true`). Enforce CSP, Permissions-Policy, same-host mutation verification, rate limiting (`120 req/min`), path-traversal/XSS/null-byte blocking, and prototype pollution guards server-side.
- **FR-4.2**: Enforce archive decompression caps (`500` entries, `64 MB`, `50x` ratio) and HTTPS egress allowlisting (`raw.githubusercontent.com`, `api.osv.dev`, Firebase/Google auth hosts) client-side.
- **FR-4.3**: Require explicit user confirmation modal before allowing firewall disablement in Settings.

### FR-5: Accounts, Cloud Sync & Progressive Disclosure
- **FR-5.1**: Optional Google Sign-In via Firebase Auth (`email_verified == true` required by rules).
- **FR-5.2**: Sync presets, settings, `proMode`, pseudonymized watchlist, pseudonymized ignore rules, and redacted scan summaries per user (`/users/{uid}`).
- **FR-5.3**: Enforce `Standard Mode` by default; `Security Pro Mode` unlocks developer exports (`JSON`, `SARIF`, `SBOM`), engine checkboxes, YARA editor, and full rule table.

### FR-6: Desktop & Mobile Packaging
- **FR-6.1**: Compile self-contained Bun binaries for Windows x64, Linux x64, macOS arm64, and macOS x64 with embedded `dist/` assets and `.sha256` manifests.
- **FR-6.2**: Provide Windows interactive setup wizard (`Install Stark Scan for Windows`), Start Menu/Desktop shortcuts, Add/Remove Programs registration, `--portable`, `--uninstall`, and `~/Downloads` watcher (`Downloads Guard`).
- **FR-6.3**: Maintain Capacitor Android project (`dev.starkscan.app`, `Stark Scan`) and custom **SS** octagonal crest icon across all platforms.

---

## 5. Non-Functional Requirements

| Category | Requirement |
| --- | --- |
| **Performance** | Handle directory trees up to 10,000+ files cleanly with responsive progress bar, pause/abort, and zero UI thread lockups. |
| **Security & Privacy** | Zero telemetry; zero raw secret/path cloud storage; OWASP-aligned headers and `eslint`-validated Firestore rules. |
| **Accessibility** | WCAG AA contrast in both Obsidian Dark and Pearl Light themes; keyboard navigation (`Cmd/Ctrl+K`, `Esc`); accessible labels on collapsed icon controls. |
| **Offline Resilience** | Core scanner, definitions IndexedDB, YARA engine, and compiled desktop binaries function with zero internet connectivity. |

---

## 6. Success Metrics (KPIs)

- **Zero Scope Escapes**: `0` unauthorized reads outside selected target roots (`SCOPE01` / `within()` verified).
- **Zero Cleartext Path Leakage**: `100%` of cloud-synced paths match `sha256p:` pseudonymized tokens.
- **Firewall Efficacy**: `100%` block rate on test vectors (traversal, prototype pollution, zip-bombs, untrusted egress).
- **Cross-Platform Build Reliability**: Clean build & verification pass across Web/PWA, 4 desktop targets, Android asset sync, and automated unit suites.
