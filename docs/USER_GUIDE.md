# Stark Scan — User Guide

> **Offline, read-only local security & software bill of materials (SBOM) scanner** for Web/PWA, Windows, Linux, macOS, and Android. Stark Scan inspects only the folders, files, and archives you explicitly select and refuses to follow links outside that scope.

---

## Table of Contents

1. [Getting Started & Installation](#1-getting-started--installation)
2. [Workspace Overview & Modes](#2-workspace-overview--modes)
3. [Running a Local Scan](#3-running-a-local-scan)
4. [Understanding Scan Results & Exports](#4-understanding-scan-results--exports)
5. [Threat Definitions & Custom YARA Rules](#5-threat-definitions--custom-yara-rules)
6. [Settings, App Firewall & Privacy Sync](#6-settings-app-firewall--privacy-sync)
7. [Desktop & Mobile Workflows](#7-desktop--mobile-workflows)
8. [Keyboard Shortcuts & Troubleshooting](#8-keyboard-shortcuts--troubleshooting)

---

## 1. Getting Started & Installation

### Option A: Browser / Progressive Web App (Zero-Install)
1. Open the Stark Scan web app ([Preview](https://ais-dev-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app) or [Published URL](https://ais-pre-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app)) in Chrome, Edge, Brave, Firefox, or Safari.
2. All scanning executes inside local browser memory (`Web Crypto` + `fflate`). No selected files or folders are ever uploaded to a backend server.
3. To install as an offline desktop or mobile PWA:
   - **Desktop Chrome / Edge**: Click the **Install** icon in the address bar (or visit **Downloads → Android / Mobile → Install Offline App Now**).
   - **iOS Safari**: Tap **Share → Add to Home Screen**.
   - **Android Chrome**: Tap **⋮ → Install app**.

### Option B: Standalone Desktop Apps
Navigate to **Downloads** in the left sidebar and select your operating system:
- **Windows 10/11 (x64)**: Download `starkscan-setup.exe`. Double-click to open the per-user Setup Wizard (no administrator/UAC prompt required), choose Start Menu/Desktop shortcuts, or click **Run Portable (Skip Install)**.
  - Silent CLI options: `--install --silent`, `--portable`, `--uninstall`, `--port=<n>`.
- **Linux (x86_64 ELF)**: Download `starkscan-linux-x64` and install to `~/.local/bin`:
  ```bash
  chmod +x starkscan-linux-x64 && ./starkscan-linux-x64 --install
  ```
- **macOS (Apple Silicon & Intel)**: Download `starkscan-macos-arm64` or `starkscan-macos-x64` and run `--install` to create `~/Applications/starkscan.app`.
- Always verify the displayed **SHA-256 checksum** on the Downloads page before executing binaries on sensitive machines.

### Option C: Android
- Install as an offline PWA via Chrome, or build the bundled Capacitor Android project (`npm run build:apk` or GitHub Actions `.github/workflows/build-packages.yml`) to produce `starkscan-android.apk`.

---

## 2. Workspace Overview & Modes

| Navigation Item | Purpose |
| --- | --- |
| **Scanner** | Select folders, files, or compressed archives (`.zip`, `.jar`, `.apk`), monitor scan progress, and run inspections. |
| **Results** | View KPI summaries, severity distribution, individual findings, per-file grouping, and JSON/Text/SARIF/SBOM exports. |
| **Definitions** | Update online SHA-256 threat feeds, import/export `.txt` offline bundles, inspect built-in/custom YARA rules, and compute file SHA-256 hashes. |
| **Downloads** | Download verified desktop executables, manage desktop installation/uninstallation, or install the offline PWA. |
| **Settings** | Configure presets, Security Pro mode, detection engines, built-in App Firewall, Downloads Guard, Google Sync, and Compliance disclosures. |
| **Help** | Review Quick Start steps, the full Detection Rule Catalog (in Security Pro Mode), and keyboard shortcuts. |

### Standard Mode vs. Security Pro Mode
- **Standard Mode (Default)**: Streamlined interface hiding dense developer-only exports (`JSON`, `SARIF v2.1.0`, `CycloneDX SBOM`), raw rule IDs, YARA pattern editors, and technical sliders so everyday users can triage threats without noise.
- **Security Pro Mode**: Toggle on inside **Settings → Scanner & UI** (or click **"Show Pro Export Tabs"** / **"Show Full Rule Catalog"** inline) to unlock per-engine toggles, Shannon entropy thresholds, custom `.yar` imports, CycloneDX SBOM + OSV vulnerability lookups, and OASIS SARIF v2.1.0 exports.

### Theme & Sidebar Layout
- Use **Light mode / Dark mode** in the bottom of the sidebar (or the top-right theme button on mobile) to switch between Obsidian Dark and Pearl Light surfaces.
- Click **Collapse sidebar** (`PanelLeftClose`) to shrink navigation down to clean symbols with tooltips.

---

## 3. Running a Local Scan

1. Go to **Scanner**.
2. Choose targets via any method:
   - **Add Folder**: Uses the browser File System Access API (`showDirectoryPicker`, read-only) or folder `<input>` fallback to inspect every non-excluded file recursively.
   - **Add Files**: Pick source files, `.env` configs, scripts, documents, executables, or `.zip` / `.jar` / `.apk` archives.
   - **Drag & Drop**: Drag files or folders directly onto the dot-matrix dropzone.
3. Review the monthly **Threat Definitions Notice** if due (every 30 days) — click **Update Online** for the latest SHA-256 blocklist or **Load Offline (.txt)** on air-gapped networks.
4. Click **Run Local Scan** (or **Run Scan** in the top header).
5. You can **Pause** or **Stop (Esc)** at any time during a large folder scan; partial results remain inspectable.

### Supported Inspection Engines
- **Secrets (`secrets`)**: AWS, GitHub, Stripe, Google, Anthropic, OpenAI, SendGrid, npm, Twilio, JWTs, PEM/PuTTY private keys, and high-entropy credentials (`SEC001`–`SEC019`).
- **Malware (`malware`)**: Exact SHA-256 threat hash matching (`MAL001`), EICAR (`MAL003`), Office VBA macros (`MAL004`–`MAL006`), packed binaries, PowerShell cradles / LOLBins (`MAL010`–`MAL017`), archive zip-bomb/traversal (`MAL018`), and YARA rule matches (`MAL019`).
- **Traits (`traits`)**: Double extensions, Unicode bidirectional spoofing, magic header mismatches, `.lnk` launchers (`TRT001`–`TRT007`), plus Android APK `AndroidManifest.xml` spyware/dropper permissions and cleartext/debuggable flags (`APK001`–`APK002`).
- **Exposure (`exposure`)**: Committed `.env` secrets, SSH/shell history files, certificate private keys, Git remote credentials, and backup configs (`EXP001`–`EXP005`).
- **Dependencies (`dependencies`)**: Parses `package.json`, `requirements.txt`, `Cargo.toml`, and `go.mod` to flag suspicious install lifecycle scripts (`DEP002`), assemble a CycloneDX v1.5 SBOM, and query OSV.dev for known CVEs (`DEP001`).

---

## 4. Understanding Scan Results & Exports

- **KPI Row & Severity Spectrum**: Displays Files Scanned, Critical/High/Med+Low totals, and SBOM component count alongside a proportional **Severity Mix** bar.
- **Finding Detail View**: Click any finding to inspect matched evidence (secrets are automatically masked via `redact()`), line number, technical context, and recommended remediation steps.
  - **Ignore False Positive**: Suppresses matching `(rule_id, path)` alerts locally (and syncs a pseudonymized token if signed in).
  - **Star Watchlist**: Pins high-priority target files to the sidebar Watchlist.
- **Baseline Diffing**: When you re-scan a project, Stark Scan compares fingerprints against the prior run and highlights **New** vs. **Resolved** findings.
- **Reports & Exports**:
  - **Human Findings / Grouped Files**: Available in all modes.
  - **Print Summary**: Generates a clean executive/compliance print sheet (`window.print()`).
  - **JSON / Text / SARIF v2.1.0 / CycloneDX SBOM (Security Pro)**: Copy or download machine-readable reports for GitHub Security or audit archives.

---

## 5. Threat Definitions & Custom YARA Rules

1. Open **Definitions** in the sidebar.
2. **Online Threat Feed Sync**: Fetches verified 64-character SHA-256 hashes from `romainmarcoux/malicious-hash` (capped at 50,000 deduplicated entries, cached 1 hour server-side, stored offline in IndexedDB).
3. **Offline `.txt` Export & Import**: Export a portable definitions bundle on a connected machine (`starkscan-definitions-YYYY-MM-DD.txt`) and load it onto an air-gapped workstation.
4. **Custom YARA Rules (Security Pro)**: Paste or import `.yar` files supporting `strings:` (`text`, `ascii`, `wide`, `nocase`, `/regex/`, `{ hex ?? bytes }`) and boolean `condition:` expressions (`all of them`, `any of them`, `N of them`, `and`, `or`).
5. **Quick File SHA-256 Calculator**: Drop or pick any single file—or hash sample text—to compute its SHA-256 digest and check immediately whether it matches active definitions.

---

## 6. Settings, App Firewall & Privacy Sync

Settings are divided into four clear tabs:
1. **Scanner & UI**: Switch between `Balanced`, `Developer`, and `Triage` presets; toggle `Security Pro Mode`; configure `Min Severity`, `Max File MB`, `Exclude Patterns`, archive/entropy engines, and desktop **Downloads Guard** (on native desktop builds).
2. **App Firewall**:
   - Enabled by default to protect both client and server runtimes against directory traversal, prototype pollution, cross-origin mutations, rate bursts, zip-bombs (`500` entries / `64 MB` / `50x` ratio), and untrusted outbound URLs.
   - Toggling the firewall **OFF** requires explicit confirmation in a warning dialog before limits relax.
3. **Account & Sync**:
   - Sign in optionally with **Google** (`Firebase Authentication`).
   - Preferences, preset choices, watchlist entries, and ignore rules sync across devices to owner-isolated Firestore storage.
   - **Zero-Cleartext Cloud Privacy**: Watchlist paths, ignore-rule file paths, and scanned root labels are irreversibly pseudonymized client-side using user-salted `SHA-256` (`sha256p:<uid>:<path>`) before leaving your device. Raw file bytes and secret strings are never stored in Firestore.
4. **Disclaimer & Compliance**: Displays read-only diagnostic limitations, GDPR/CCPA privacy minimization disclosures, OWASP firewall controls, and SARIF/EICAR/OSV/feed attributions.

---

## 7. Desktop & Mobile Workflows

- **Desktop Downloads Guard**: When running inside the compiled desktop binary (`.exe` / Linux / macOS), toggle **Downloads Guard** in **Settings** to monitor `~/Downloads` for newly downloaded executables, scripts, archives, macros, and `.lnk` shortcuts (`450ms` debounce). Critical/High hits raise a native Windows toast notification (`Stark Scan Alert`).
- **Offline PWA Cache**: Service Worker (`starkscan-v3.5.0`) precaches static shell assets for instant offline launch while bypassing `/api/*` and external auth/threat feeds.

---

## 8. Keyboard Shortcuts & Troubleshooting

| Shortcut | Action |
| --- | --- |
| `Cmd+K` / `Ctrl+K` | Open **Quick Jump** Command Palette (switch pages, presets, theme, or run scan) |
| `Esc` | Cancel an active scan or close open dialogs/notices |

### Troubleshooting
- **"Definitions update failed / offline"**: Verify outbound HTTPS access to `raw.githubusercontent.com` or export/load an offline `.txt` bundle in **Definitions**.
- **"Archive blocked by firewall"**: The `.zip` / `.jar` / `.apk` exceeded `500` entries, `64 MB` uncompressed, or `50x` compression ratio under strict App Firewall mode. Inspect trusted oversized archives only after reviewing risk in **Settings → App Firewall**.
- **"Google Sign-In unavailable"**: Ensure popups are allowed for the app origin and your account has a verified email (`email_verified == true` is enforced by Firestore rules).
