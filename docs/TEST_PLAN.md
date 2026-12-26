# Stark Scan — Test Plan & Verification Matrix

## 1. Test Objectives

Validate that Stark Scan satisfies all functional, security, privacy, interface, and cross-platform packaging requirements without regressions across Node.js, Browser/PWA, Desktop binaries, and Firestore rules.

---

## 2. Automated Test Suites

Run the entire suite via:
```bash
npm test
```
Or target individual suites with `npx --yes tsx --test <file>`.

| Suite File | Layer Under Test | Key Assertions Covered |
| --- | --- | --- |
| `src/scope.test.ts` | Filesystem Scope Isolation | Prefix-spoof immunity (`within`), symlink outside-root blocking, deduplication, non-existent/device target errors, `openReadOnly` regular-file verification, relative `display()` formatting. |
| `src/runner.test.ts` | Server / Desktop Scanner Runner | Empty/invalid check validation, secret detection (`SEC001`), EICAR (`MAL003`), custom SHA-256 definitions (`MAL001`), double-extension traits (`TRT001`), exclude glob filtering, `maxFileSize` skip (`SCAN01`), `minSeverity` suppression, `AbortSignal` cancellation, plain-text report output. |
| `src/firewall.test.ts` | Server App Firewall & Middleware | Path traversal/null-byte/XSS URI blocking, prototype pollution key detection (`__proto__`, `constructor`), CSRF origin checks, sliding-window rate limiter, security CSP/Permissions headers, live Express-style middleware & `bodyGuard` enforcement, runtime toggle `setEnabled`. |
| `client/firewall.test.ts` | Client App Firewall | Strict vs. relaxed archive & line limits (`STRICT_FIREWALL_LIMITS` vs `RELAXED_FIREWALL_LIMITS`), HTTPS egress allowlist (`raw.githubusercontent.com`, `api.osv.dev`, Firebase hosts, same-origin), blocking `http://` & untrusted hosts (`assertSafeEgress`), event logging. |
| `client/scanner.test.ts` | Browser Zero-Upload Scanner | `redact()` secret masking, `parseSeverity()`, full `runLocalScan` over in-memory browser files (secrets, EICAR, SHA-256 threat match, YARA rules, archive zip-bomb firewall caps, SBOM extraction, ignore-rule suppression, exclusion filtering). |
| `client/scanner-addons.test.ts` | Entropy, Safe Zip, SARIF & Diffs | Shannon entropy scoring, `fflate` zip extraction + zip-traversal/ratio caps, OASIS SARIF v2.1.0 schema serialization, ignore filtering, new/resolved diffing. |
| `client/yara-engine.test.ts` | YARA Engine | Parsing & matching ASCII/wide/nocase strings, regex, hex wildcards (`??`), quantifier conditions (`2 of them`). |
| `client/apk-analyzer.test.ts` | Android APK Inspector | Plain-text manifest & binary AXML (`0x00080003`) string pool parsing for dropper/spyware combos, debuggable & cleartext flags. |
| `client/sbom-engine.test.ts` | SBOM & Dependencies | `package.json`, `requirements.txt`, `Cargo.toml`, `go.mod` parsing, PURL generation, lifecycle install script flagging, CycloneDX v1.5 output. |
| `client/definitions-logic.test.ts` | Definitions Freshness & Parsing | 64-hex hash feed validation, deduplication, 30-day staleness threshold, 7-day snooze window. |
| `client/cloud-privacy.test.ts` | Cloud Privacy Pseudonymization | Deterministic per-UID `sha256p:` hashing, cross-platform separator normalization, idempotency, array limits, redacted ignore reasons. |
| `client/utils.test.ts` | UI Helpers & Hashing | `formatBytes`, `shortenMiddle`, finding/file filters, `computeSha256HexFromBytes`, hash bundle formatting. |
| `desktop/installer-logic.test.ts` | Desktop CLI & Installer Logic | Argument parsing (`--install`, `--silent`, `--portable`, `--port`), setup vs. app routing, PowerShell quoting/UTF-16LE encoding, shortcut/registry script generation. |

---

## 3. Static Analysis & Rules Linting

| Check | Command | Purpose |
| --- | --- | --- |
| **TypeScript Strict Check** | `npm run lint` (`tsc --noEmit`) | Verifies type safety across `client/`, `src/`, `desktop/`, `scripts/`, and tests. |
| **Firestore Rules Security Lint** | `npx eslint firestore.rules` | Enforces `@firebase/eslint-plugin-security-rules` checks against privilege escalation and unvalidated writes. |
| **Production Web Build** | `npm run build` | Compiles production Vite bundle (`dist/`) including local `@fontsource` fonts and SVG/PNG assets. |
| **Desktop & Android Sync** | `npm run build:desktop && npm run cap:sync` | Verifies 4 Bun binary builds (`.exe`, Linux ELF, macOS ARM64/x64) + `.sha256` + Capacitor `android/` sync. |

---

## 4. End-to-End & Visual Acceptance Checklist

1. **Branding & Icon**: Browser `<title>` reads `Stark Scan`; custom **SS** octagonal crest renders crisply in Desktop sidebar (expanded & collapsed) and Mobile header (`390x844`).
2. **Dual Theme Contrast**: Obsidian Dark (`#070B14`) and Pearl Light (`#F4F7FB`) maintain high contrast across KPI cards, Severity Mix bar, dropzone, and modals.
3. **Progressive Disclosure**: Toggling **Security Pro Mode** dynamically shows/hides JSON/SARIF/SBOM tabs, YARA editor, and technical rule catalog.
4. **Firewall Confirmation Modal**: Disabling App Firewall in Settings prompts confirmation; cancelling keeps Firewall active; confirming lowers archive caps and shows warning banner.
5. **Zero Console Errors**: Headless Chromium renders initial load and navigation flows with `0` uncaught errors.
