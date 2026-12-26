# Stark Scan — Security & Access Plan

## 1. Threat Model & Trust Boundaries

| Trust Boundary | Untrusted Input / Adversary Vector | Mitigation Controls |
| --- | --- | --- |
| **Local Target Files & Archives** | Weaponized filenames, path-traversal zip entries (`../`), zip bombs, malicious JS/VBA/PS1 strings, forged magic bytes, symlinks pointing outside selected folders. | Read-only file opens (`fs.openSync(p, 'r')`), `Scope.within()` path-component containment, symlink escape rejection (`SCOPE01`), zip ratio/count/size caps, strict React JSX escaping (no raw HTML injection), secret redaction (`redact()`). |
| **HTTP Server & Local Desktop Port** | Cross-site mutations (`CSRF`), directory traversal on `/api/fs/browse`, oversized/polluted JSON payloads (`__proto__`), XSS query probes, API flood bursts. | `createAppFirewall` middleware (`FW-URI-01`, `FW-RATE-01`, `FW-CSRF-01`, `FW-JSON-01`, `FW-FS-01`), workspace root confinement, `120 req/60s` sliding-window rate limiter, `X-Powered-By` disabled. |
| **Outbound Egress** | Accidental SSRF, rogue YARA/OSV calls, or data exfiltration to non-approved third-party hosts. | Server fetches pinned exclusively to `romainmarcoux/malicious-hash`; client `assertSafeEgress()` strictly allows same-origin + allowlisted HTTPS hosts (`raw.githubusercontent.com`, `api.osv.dev`, Firebase/Google Auth domains). |
| **Cloud Firestore & Auth** | Unauthenticated reads/writes, cross-tenant data access, unverified accounts, shadow field injection (`isAdmin`), forged timestamps, unbounded arrays, cleartext local filesystem path exposure. | Default-deny Firestore rules, `email_verified == true` + `request.auth.uid == userId`, strict field allowlists (`hasOnly`), immutable `uid`/`ownerId`/`createdAt`, server-verified `request.time`, numeric/list bounds, and client-side `SHA-256p` path pseudonymization. |

---

## 2. Built-in Application Firewall Controls

### Server-Side Middleware (`src/firewall.ts`)
Active by default (`initialEnabled: true`). Can be toggled via **Settings → App Firewall** only after confirming a modal risk dialog.

| Rule ID | Guard | HTTP Status | Trigger Condition |
| --- | --- | --- | --- |
| `FW-URI-01` | URI & Query Sanitizer | `403 Forbidden` | Null bytes (`\0` / `%00`), `..` path traversal, `<script`, `javascript:`, `vbscript:`, or inline `on*= ` event handlers. |
| `FW-RATE-01` | Sliding-Window Limiter | `429 Too Many Requests` | `> 120` requests within `60,000 ms` per client IP on `/api/*`. |
| `FW-CSRF-01` | Same-Host Origin Check | `403 Forbidden` | State-mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) on `/api/*` where `Origin` host differs from `Host` / `X-Forwarded-Host`. |
| `FW-JSON-01` | Prototype Pollution Guard | `400 Bad Request` | Recursive key inspection (`depth <= 8`) detects `__proto__`, `constructor`, or `prototype` in parsed JSON body. |
| `FW-FS-01` | Workspace Browse Sandbox | `403 Forbidden` | `/api/fs/browse` path resolves outside `process.cwd()`. |

### Security Response Headers (`buildSecurityHeaders`)
When Firewall is **Enabled**:
- `Content-Security-Policy` (Prod): `default-src 'self'; script-src 'self' https://apis.google.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://*.googleusercontent.com; connect-src 'self' https://raw.githubusercontent.com https://api.osv.dev https://*.googleapis.com https://*.firebaseio.com https://*.firebaseapp.com https://apis.google.com https://accounts.google.com; frame-src 'self' https://*.firebaseapp.com https://accounts.google.com; object-src 'none'; base-uri 'self'; form-action 'self'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`
- `Cross-Origin-Opener-Policy: same-origin-allow-popups`
- `Permissions-Policy: camera=(), microphone=(), geolocation=(), usb=(), payment=()`

### Client-Side Self-Protection (`client/firewall.ts`)

| Protection | Firewall ON (Strict) | Firewall OFF (Relaxed) |
| --- | --- | --- |
| Max Archive Entries | `500` entries | `2,500` entries |
| Max Uncompressed Archive Size | `64 MB` | `256 MB` |
| Max Decompression Ratio | `50x` | `250x` |
| Max Line Length Scored | `65,536` chars | `262,144` chars |
| Outbound Egress Guard (`CLIENT-EGRESS-01`) | Strictly allowlisted HTTPS hosts | Bypassed (user warning confirmed) |

---

## 3. Authentication & Access Control Matrix

### Identity & Session Policy
- **Anonymous / Local Mode**: No account required. Zero network calls except user-initiated definition updates or Security Pro OSV CVE lookups.
- **Authenticated Mode (Optional)**: Google Sign-In (`GoogleAuthProvider` with `prompt: 'select_account'`) via Firebase Authentication.
- **Verification Gate**: `firestore.rules` rejects all reads/writes unless `request.auth != null && request.auth.token.email_verified == true`.

### Firestore RBAC / Ownership Matrix (`firestore.rules`)

| Collection Path | `get` | `list` | `create` | `update` | `delete` |
| --- | --- | --- | --- | --- | --- |
| `/{document=**}` (Default Deny) | Denied | Denied | Denied | Denied | Denied |
| `/users/{userId}` | Owner (`uid == userId`) | **Denied** (prevents user enumeration) | Owner + full schema + `createdAt == updatedAt == request.time` | Owner + immutable `uid`/`createdAt` + allowlisted diff keys | Owner |
| `/users/{userId}/ignores/{ignoreId}` | Owner + `existing.ownerId == userId` | Owner + `ownerId` filter match | Owner + valid `ruleId`/`path` + `createdAt == request.time` | Owner + only `['reason','path','ruleId']` mutable | Owner |
| `/users/{userId}/scanHistory/{scanId}` | Owner + `existing.ownerId == userId` | Owner + `ownerId` filter match | Owner + bounded metrics (`0..100000` / `0..1000000`) + `createdAt == request.time` | **Denied** (append-only immutable audit trail) | Owner |

---

## 4. Cloud Data Minimization & Pseudonymization (`client/cloud-privacy.ts`)

Before syncing user watchlists, ignore rules, or scan-history roots to Firestore:
1. Local paths are normalized (`\` -> `/`, trimmed, lowercased).
2. `pseudonymizePathForCloud(uid, path)` computes `sha256Hex("starkscan:v1:" + uid + ":" + normalized)` using Web Crypto `crypto.subtle.digest` and returns `sha256p:<32-hex-chars>`.
3. Already-tokenized entries (`sha256p:...`) pass through idempotently (`isCloudPathToken`).
4. Ignore-rule reasons written to Firestore use `sanitizeReasonForCloud(ruleId)` -> `"Suppressed <RULE_ID> (local path redacted)"`, ensuring directory names, usernames, and client project names never appear in cloud storage.

---

## 5. Statutory & Open-Standard Compliance Posture

- **Read-Only Non-Destructive Guarantee**: Scanner never modifies, quarantines, encrypts, or deletes inspected files.
- **GDPR / CCPA Alignment**: Purpose-limited sync (`email`, `uid`, `displayName` only when signed in); zero third-party analytics or ad trackers.
- **OWASP ASVS Alignment**: Strict CSP, anti-CSRF origin validation, prototype pollution rejection, zip-bomb resource limits, and parameterized rule validation.
- **Security Rules Linting**: Validated via `@firebase/eslint-plugin-security-rules` (`npx eslint firestore.rules`).
