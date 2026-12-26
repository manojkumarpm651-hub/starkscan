# Stark Scan — Project Evolution & Build Timeline

- **Live Preview App:** [https://ais-dev-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app](https://ais-dev-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app)
- **Published Share URL:** [https://ais-pre-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app](https://ais-pre-q4nwmf77gyyplnmxy7yv5e-1030709590256.asia-southeast1.run.app) *(active after publishing)*

This timeline documents the complete engineering progression of **Stark Scan** from initial local scope-confinement engine through security hardening, UI redesign, cross-platform packaging, documentation, and production bundle optimization.

---

## Phase Timeline

| Phase | Milestone | Key Deliverables & Capabilities |
|---|---|---|
| **Phase 1** | **Scope-Locked Core Engine** | Read-only filesystem confinement (`src/scope.ts`, `src/scan.ts`), path-component validation (`within()`), symlink escape blocking (`SCOPE01`), hardlink audit (`SCOPE02`/`SCOPE03`), and modular Node detection checks (`secrets`, `malware`, `traits`, `exposure`). |
| **Phase 2** | **Client-First Web App & Offline PWA** | Browser-native recursive scanner (`client/scanner.ts`) via File System Access API & `<input webkitdirectory>`, IndexedDB threat definitions (`starkscan_defs_db`) with 30-day freshness banner, and service worker offline shell (`public/sw.js`). |
| **Phase 3** | **Deep Inspection & SBOM Intelligence** | Custom `.yar` YARA engine (`client/yara-engine.ts`), Shannon entropy secret detector + evidence redaction (`redact()`), safe `fflate` zip-bomb/traversal extractor, Android binary AXML manifest inspector (`client/apk-analyzer.ts`), CycloneDX v1.5 SBOM + OSV.dev CVE lookup (`client/sbom-engine.ts`), OASIS SARIF v2.1.0 exports, and scan baseline diffing. |
| **Phase 4** | **Firebase Identity, Pseudonymized Sync & App Firewall** | Optional Google Sign-In (`email_verified == true`), owner-isolated Firestore rules (`firestore.rules`), client-side SHA-256 path pseudonymization (`sha256p:` in `client/cloud-privacy.ts`), and dual server/client App Firewall (`src/firewall.ts`, `client/firewall.ts`) with strict CSP, rate limiting, CSRF origin verification, and outbound egress allowlists. |
| **Phase 5** | **Desktop Binaries & Mobile Packaging** | Single-file Bun desktop executables (`desktop/win-entry.ts`) for Windows x64, Linux x64, and macOS (arm64/x64), Windows interactive Setup Wizard + `~/Downloads` watcher (`Downloads Guard`), Capacitor 9 Android wrapper (`android/`), and GitHub Actions CI packaging (`.github/workflows/build-packages.yml`). |
| **Phase 6** | **Progressive Disclosure & Multi-Hue Redesign** | Standard Mode vs. Security Pro Mode gating (`proMode`), collapsible icon-only sidebar, `⌘K` Command Palette, domain-coded Obsidian Dark / Pearl Light color system, bundled local fonts (`Outfit`, `Plus Jakarta Sans`, `JetBrains Mono`), and custom geometric **SS** crest icon + **Stark Scan** rebranding (`BrandIcon.tsx`). |
| **Phase 7** | **Full Product Docs & Automated Verification Suite** | Authored complete documentation suite (`docs/USER_GUIDE.md`, `PRD.md`, `ARCHITECTURE.md`, `SECURITY_AND_ACCESS_PLAN.md`, `INTERFACE_SPECIFICATION.md`, `BUILDABLE_TASKS.md`, `TEST_PLAN.md`) and expanded `tsx --test` + `eslint` verification to **46 passing automated tests**. |
| **Phase 8** | **Production Bundle Optimization & External Hosting** | Eliminated **409 MB** of prebuilt binaries from deployable output, compressed icons (`favicon.ico` 257 KB → 15 KB), removed unused packages (`adm-zip`, `@capacitor/core`), added Vite chunk splitting with zero sourcemaps (**1.9 MB** `dist/`), and added `STARKSCAN_RELEASES_URL` support for externally hosted installers. |

---

## Supporting Documentation Index

- [`README.md`](../README.md) — Repository overview, live website link, architecture summary, and local commands
- [`docs/USER_GUIDE.md`](USER_GUIDE.md) — End-user setup, scanning workflows, and offline desktop/mobile instructions
- [`docs/PRD.md`](PRD.md) — Personas, product goals, functional/non-functional requirements, and KPIs
- [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) — Runtime topology, module breakdown, and client/cloud data stores
- [`docs/SECURITY_AND_ACCESS_PLAN.md`](SECURITY_AND_ACCESS_PLAN.md) — Threat model, App Firewall rules, Firestore RBAC, and privacy pseudonymization
- [`docs/INTERFACE_SPECIFICATION.md`](INTERFACE_SPECIFICATION.md) — REST endpoints, desktop CLI flags, SARIF/CycloneDX schemas, and Firestore contracts
- [`docs/BUILDABLE_TASKS.md`](BUILDABLE_TASKS.md) — Epic-organized implementation checklist and acceptance criteria
- [`docs/TEST_PLAN.md`](TEST_PLAN.md) — Automated unit/integration matrix, security negative vectors, and verification commands
- [`security_spec.md`](../security_spec.md) — Concise Firestore data invariants & adversarial rule test vectors
