# Security review and operating notes

Reviewed and remediated on October 18, 2026. This is an implementation review with automated local regression coverage, not an independent audit or a guarantee against compromise.

## Existing secrets require action

The previous frontend called `new Uint8Array(vetKey)` on a `VetKey` object. The object has no array length, so that conversion produced an empty array. Hashing and expanding it generated a predictable key shared across records, instead of an identity-bound encryption key. **Previously stored passwords and recovery phrases must be treated as potentially exposed.** Access checks reduced exposure through the app API, but did not make the encryption itself confidential to anyone able to obtain ciphertext.

The updated app marks older ciphertext. When its owner reveals a marked item, it recovers the data in the browser, derives a real owner/item-specific key, and uploads version 2 ciphertext through an owner-scoped compare-and-swap operation. It also upgrades an existing attachment without another vetKD derivation. Failed or stale replacements do not overwrite newer data. Legacy decrypt code exists only for recovery; new saves require version 2 envelopes.

**After recovery, rotate passwords. For recovery phrases, create a fresh wallet with a new phrase and move assets using your wallet's normal procedure.** Re-encrypting data cannot invalidate ciphertext previously copied from the canister. Keep an offline backup and retain access to the same Internet Identity and app origin. The service cannot derive users' keys to migrate everyone's records automatically.

## Findings addressed

1. **Critical — predictable encryption key.** Replaced object coercion with the vetKeys SDK's HKDF material and WebCrypto `deriveKey`. AES keys are non-exportable. The ciphertext authenticates the owner, item label, and secret/image kind. Unit tests reproduce the original bug and verify key separation, deterministic recovery, random IVs, and tamper rejection.
2. **High — shared anonymous identity and missing access checks.** Every protected update authenticates its caller. Queries return no private metadata to anonymous callers. Key contexts, records, and deposit subaccounts are derived from the actual protocol caller. Ingress inspection is only an additional cycle optimization.
3. **High — plaintext persisted across refresh.** Removed plaintext session storage and removed previous `seed_` cache entries on startup. New authentication credentials use memory storage; previous browser-persisted delegations are removed. Revealed data clears after 60 seconds, on tab hide, Escape, refresh, and lock. In-flight decryption results cannot repopulate a cleared session. Image object URLs are revoked.
4. **High — operation interleaving and unvalidated ciphertext.** Per-caller guards cover financial and record operations across awaits, with cleanup in `finally`. Secret/image envelope sizes, IV lengths, complete optional image pairs, and 48-byte transport keys are checked before paid work. The ledger interface now includes all ICRC transfer-error variants and transfer timestamps.
5. **High — frontend-only payment and expensive pricing refresh.** Storage charging now runs on the backend, and expensive derivations require payment and a cycle reserve. Paid XRC calls and their retry loop were replaced with cached CMC reads. Conversion is batched and guarded, with a persistent pending block for notification retries. Audit history is bounded; labels and principals are no longer printed to canister logs.
6. **Medium — deployment/header and dependency hygiene.** The asset recipe now uses the supported sync plugin. Header configuration is copied into the deployed asset directory. CSP forbids external scripts and framing, raw asset access is disabled, and dependency advisories were resolved in the lockfile.

Implementation references: [key derivation](src/seed-vault-frontend/src/vault-crypto.js#L11), [authenticated encryption](src/seed-vault-frontend/src/vault-crypto.js#L33), [legacy recovery](src/seed-vault-frontend/src/vault-crypto.js#L94), [memory clearing](src/seed-vault-frontend/src/App.jsx#L575), [memory-only authentication](src/seed-vault-frontend/src/icp.js#L63), [caller guard](src/seed-vault-backend/main.mo#L164), [envelope validation](src/seed-vault-backend/main.mo#L185), [pricing](src/seed-vault-backend/main.mo#L412), [batched conversion](src/seed-vault-backend/main.mo#L473), and [owner-scoped migration](src/seed-vault-backend/main.mo#L1457).

## What is and is not private

- Plaintext is encrypted/decrypted in the browser and is never an argument to a canister method.
- Ciphertext and labels are in canister memory. Labels, principals, activity, payload lengths, and ICP transactions are not confidential to operators/controllers. Labels must contain no secret information.
- Standard IC subnets do not provide confidential execution. vetKD transports the derived key encrypted to a fresh browser transport key. The frontend verifies that response before deriving its AES key.
- An authenticated session can reveal its owner's data. A stolen Internet Identity, active session, or malicious extension can therefore expose it. Lost II access can mean permanent loss of data access.
- The app's controllers can upgrade its frontend/backend. A malicious frontend upgrade could read secrets when entered or revealed. Source availability and response certification do not prove that every deployed version is benign.
- Existing insecure ciphertext may remain in historical copies. Deletion from the current app is not a cryptographic erasure guarantee. Secret rotation is the remedy for prior exposure.
- Clearing state releases application references and overwrites temporary byte arrays where practical. Garbage collection, immutable JavaScript strings, OS memory, screenshots, browser extensions, and clipboard history are outside that guarantee. Clipboard clearing is best effort and cannot revoke copies made by other applications.
- Treat the browser as part of the trusted computing base. Keep offline backups and do not use this as the sole recovery mechanism for valuable assets.

## Verification and deployment

`npm test` checks cryptographic regressions. `npm run test:canister` checks real local vetKD and access/payment isolation using fake secrets and disposable identities. `npm run build` verifies frontend compilation. Old/new Motoko stable signatures are compared before upgrading. Production deployment uses the same canister IDs and key context with `--mode upgrade --no-create`; it does not reinstall or enumerate users' secrets.

Compute/memory allocation is zero. Pricing is cached for 15 minutes. There is no backend timer, no automatic frontend balance polling, and one vetKD derivation per save or combined reveal. Controllers should monitor real execution-cycle balances and fund them before the 1T derivation reserve is reached. Batched conversion may leave a small amount of collected ICP unconverted until the threshold is met. Refunds are best effort and ledger fees already spent cannot be recovered. A lost inter-canister ledger response may require controller-led reconciliation; the app does not blindly retry user transfers.

The Motoko compiler and stable storage types remain pinned to preserve deployed data. The legacy stable constants and actor references are retained even when replaced by new runtime paths. Their retention is intentional; do not remove or rename them as a cleanup without a separate state-migration review.

## Reporting vulnerabilities

Do not post real secrets or reproducible access to someone else's vault in a public issue. Contact the repository maintainer privately using GitHub's private vulnerability reporting where available.
