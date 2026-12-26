# Stark Scan Security Specification (Firestore Rules)

> Full architecture & threat-model details: [`docs/SECURITY_AND_ACCESS_PLAN.md`](docs/SECURITY_AND_ACCESS_PLAN.md)

## Data Invariants
1. **Strict Ownership**: Every document under `/users/{userId}` and its subcollections (`/ignores/{ignoreId}`, `/scanHistory/{scanId}`) belongs exclusively to `userId == request.auth.uid` with `request.auth.token.email_verified == true`.
2. **No PII Exposure**: User emails and scan preferences are readable and writable only by the owning user; blanket signed-in reads are forbidden.
3. **Immutable Attribution & Server Timestamps**: `uid` / `ownerId` and `createdAt` cannot change after creation, and timestamps must equal `request.time`.
4. **Volumetric Caps**: String lengths, document IDs (`^[a-zA-Z0-9_\-]+$`), and bounded arrays (`enabledChecks <= 5`, `watchlist <= 50`, `scannedRoots <= 20`) are strictly enforced to prevent resource exhaustion.

## Adversarial Payloads ("Dirty Dozen")
1. Unauthenticated read of `/users/userA`.
2. Cross-user read of `/users/userA` while authenticated as `userB`.
3. Unverified email account attempting create/update on `/users/userA`.
4. Shadow field injection (`isAdmin: true`) during `UserProfile` creation or update.
5. Client-forged `createdAt` timestamp instead of `request.time`.
6. Mutating `uid` or `createdAt` during `UserProfile` update.
7. Oversized `excludePatterns` string (`> 500` chars).
8. Unbounded `watchlist` array (`> 50` entries) or non-string array element.
9. Poisoned path ID containing `/` or >128 chars on `/users/{userId}/ignores/{ignoreId}`.
10. Cross-user `ownerId` spoofing on `/users/userB/ignores/rule1` (`ownerId: 'userA'`).
11. Cross-user `list` query on `/users/userA/scanHistory` without ownership check.
12. Negative numeric counts (`findingsCount: -1`) or `maxFileMB: 99999` out-of-range injection.
