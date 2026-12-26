# Stark Scan

- **Live Preview App:** https://ais-dev-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app
- **Published Share URL:** https://ais-pre-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app *(active after publishing)*

**Stark Scan** is a read-only, offline-capable local security and Software Bill of Materials (SBOM) inspection platform built with React 19, TypeScript, Vite 8, Express 5, Tailwind CSS v4, Firebase Auth/Firestore, Capacitor 9 (Android), and Bun standalone desktop packaging. It inspects **only the folders, files, and compressed archives you explicitly name**—directly in browser memory with zero file uploads—and protects its own runtime with a built-in client and server Application Firewall.

---

## Project Timeline

| Phase | Milestone | Highlights |
|---|---|---|
| **Phase 1** | Scope-Locked Core Engine | Path-component confinement (`within()`), symlink/hardlink guards, read-only file descriptors (`src/scope.ts`, `src/checks/*`) |
| **Phase 2** | Client Web App & PWA | Local File System Access & folder scanner (`client/scanner.ts`), IndexedDB SHA-256 definitions, offline Service Worker (`public/sw.js`) |
| **Phase 3** | Deep Analysis & SBOM | Custom YARA parser/evaluator, Shannon entropy secret matching + redaction, safe `fflate` ZIP extraction, Android AXML APK inspection, CycloneDX v1.5 SBOM + OSV.dev CVE queries, OASIS SARIF v2.1.0 export |
| **Phase 4** | Privacy Cloud Sync & Firewall | Google Auth (`email_verified == true`), owner-only `firestore.rules`, salted `sha256p:` path pseudonymization, HTTP/client App Firewall |
| **Phase 5** | Desktop & Android Packaging | Self-contained Bun binaries (`.exe`, Linux, macOS), Windows Setup Wizard & `~/Downloads` watcher, Capacitor Android project |
| **Phase 6** | UX Redesign & Rebrand | Standard vs. Security Pro progressive disclosure, Obsidian Dark / Pearl Light themes, `⌘K` Command Palette, Stark Scan **SS** crest emblem |
| **Phase 7** | Engineering Docs & Test Gate | Complete product, architecture, security, API, task, and test specs + **46 automated tests** + `firestore.rules` security linting |
| **Phase 8** | Production Build Slimming | Reduced deployable workspace from >418 MB to **9.8 MB** (**1.9 MB** `dist/`) and added `STARKSCAN_RELEASES_URL` external release hosting |

Full milestone details: [`docs/TIMELINE.md`](docs/TIMELINE.md)

---

## Complete Documentation Suite

| Document | Audience | Contents |
|---|---|---|
| [**Live Preview App**](https://ais-dev-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app) | All Users | Active Stark Scan web workspace preview & offline PWA |
| [**Published App URL**](https://ais-pre-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app) | Public Users | Shared production deployment (active after publishing) |
| [**Project Timeline**](docs/TIMELINE.md) | Contributors / Stakeholders | Complete 8-phase engineering timeline and document map |
| [**User Guide**](docs/USER_GUIDE.md) | End Users / Analysts | Browser, PWA, desktop setup wizard, Android workflows, and troubleshooting |
| [**Product Requirements (PRD)**](docs/PRD.md) | Product / Design | Personas, goals/non-goals, functional requirements (`FR-1`–`FR-6`), KPIs |
| [**Technical Architecture**](docs/ARCHITECTURE.md) | Engineers | System topology, module architecture, client/cloud storage stores, bundling |
| [**Security & Access Plan**](docs/SECURITY_AND_ACCESS_PLAN.md) | AppSec / Compliance | Threat model, scope invariants, `firestore.rules`, path pseudonymization, firewall rules |
| [**Firestore Rules Spec**](security_spec.md) | Security Reviewers | Firestore ownership/timestamp invariants and adversarial ("Dirty Dozen") vectors |
| [**Interface Specification**](docs/INTERFACE_SPECIFICATION.md) | Developers / Integrators | REST endpoints, desktop CLI flags, SARIF/CycloneDX/Firestore contracts |
| [**Buildable Tasks**](docs/BUILDABLE_TASKS.md) | Engineering Teams | Epic-based backlog (`T-101`–`T-603`) with module targets & acceptance criteria |
| [**Test Plan**](docs/TEST_PLAN.md) | QA / CI | Automated unit & rule lint coverage, security negative test matrix |

---

## Repository Structure

```text
client/          React 19 SPA, browser scanners (YARA, APK AXML, SBOM, fflate), Firebase client, UI components
src/             Node/Express scope gate, read-only FS walker, check plugins, HTTP firewall, threat-feed fetcher
desktop/         Cross-platform desktop host (win-entry.ts), Windows Setup Wizard scripts, Downloads Guard watcher
scripts/         Desktop executable compiler (build-exe.ts) and Android APK build helper (build-apk.ts)
public/          PWA manifest, service worker (sw.js), compressed app icons, SVG SS emblem
android/         Capacitor 9 Android project and mipmap assets
docs/            Full product, architecture, timeline, security, interface, task, and QA documentation
server.ts        Express 5 production/dev server and API host
firestore.rules  Owner-isolated Cloud Firestore security rules
```

---

## Development & Verification

```bash
npm install      # Install runtime & dev dependencies
npm run dev      # Start Express + Vite development server on http://localhost:3000
npm test         # Run 46 Node/tsx unit tests + eslint firestore.rules security checks
npm run lint     # Type-check with TypeScript (tsc --noEmit)
npm run build    # Build production SPA bundle into dist/
npm start        # Run production server (NODE_ENV=production)
```

---

## Cross-Platform Builds & CI

GitHub Actions ([`.github/workflows/build-packages.yml`](.github/workflows/build-packages.yml)) builds both the **Capacitor Android APK** (`starkscan-android.apk`) and **Standalone Desktop Executables** (`starkscan-setup.exe`, `starkscan-linux-x64`, `starkscan-macos-arm64`, `starkscan-macos-x64`) along with `.sha256` verification manifests.

```bash
npm run build:desktop   # Cross-compile desktop binaries into dist-desktop/
npm run build:apk       # Sync Capacitor web assets & assemble Android APK
```

To keep cloud web deployments compact, standalone binaries are excluded from the web bundle (`dist/` stays under **2 MB**). Configure `STARKSCAN_RELEASES_URL` in your server environment (`.env.example`) to serve `/api/download/:target` via redirect to your external release host (e.g., GitHub Releases).

---

## License

MIT. See [`LICENSE`](LICENSE).
