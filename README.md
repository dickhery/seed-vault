# Seed Vault

A personal vault for recovery phrases, passwords, and image attachments, hosted on the Internet Computer. The interface uses a dark vault design with brass details, a responsive layout, searchable labels, and explicit reveal and lock controls.

**If you used an earlier version, read [SECURITY.md](SECURITY.md).** The previous frontend derived a predictable AES key. Opening an older record in this version re-encrypts it with the correct identity-bound key, but you must rotate the original secret to address possible past exposure.

## Protection

- Internet Identity authenticates callers. The backend rejects anonymous operations and scopes all records and deposit accounts to the caller.
- The browser verifies a fresh encrypted vetKey and derives a non-exportable AES-256-GCM key with the maintained `@icp-sdk/vetkeys` library and WebCrypto HKDF-SHA-256.
- Version 2 ciphertext authenticates the owner's principal, exact item label, and payload kind as associated data. Each secret and image gets an independent random 12-byte IV and a 128-bit authentication tag.
- Secrets, attachment plaintext, AES keys, and sign-in credentials are held in tab memory. Refreshing locks the vault. Revealed items clear after 60 seconds; leaving the tab, pressing Escape, or locking clears revealed data and drafts. Sessions expire after 15 minutes and lock after 10 idle minutes.
- Labels are **not encrypted**. They are available only to the authenticated owner through the app API, but canister operators/controllers can inspect stored metadata. Choose non-sensitive labels.
- Certified frontend assets disable raw access, disallow framing and remote scripts, and use a restrictive Content Security Policy. There are no analytics, advertising scripts, external fonts, or image-generation requests in the app.

This is not an independent security audit or a substitute for an offline backup. A compromised device, browser extension, frontend controller, or Internet Identity can expose secrets. JavaScript cannot guarantee that every copy of a string is physically zeroed in memory. See [SECURITY.md](SECURITY.md) for the threat model and migration details.

## Conservative cycle usage

The frontend loads account information on login, manual refresh, and completed actions. It does not poll balances or force pricing updates in the background. Waiting for a deposit polls only during that explicit operation, up to 12 times at five-second intervals.

The backend reads the CMC's conversion rate without attaching cycles, caches it for 15 minutes, and coalesces concurrent refreshes. There are no paid XRC requests or automatic retry loops. A failed/stale rate uses a visibly marked cached/fallback estimate.

Production vetKD uses `key_1` (26,153,846,153 cycles per derivation). Reveal fetches the secret, optional image, and encrypted key in one paid request. Encryption/decryption runs in the browser. Backend storage is charged independently (1 billion estimated cycles per payload), so bypassing the frontend does not allow free storage. Prices include a 10% execution allowance and conversion-fee reserve; ledger fees are shown before confirmation. Saving with an image accounts for both payloads and both charging transfers.

Collected fees are converted with CMC `notify_top_up` in batches, at most once per hour. Conversion retains 0.01 ICP for refunds, requires another 0.01 ICP plus the ledger fee, and converts at most 1 ICP in one batch. Pending payment block IDs persist so a failed notification retries the same payment rather than sending another transfer. No timers run on the backend. Key derivation stops below a 1-trillion-cycle reserve.

Per-owner limits are 50 items, 2 KB per secret ciphertext, and 1 MB per encrypted image. Authenticated operations are limited to 60 per five minutes and 1,000 globally; each owner's audit history retains at most 100 entries. Concurrent mutations for the same caller are rejected. Compute and memory allocations remain at zero, and the backend keeps a 90-day freezing threshold.

## Develop and test

Requires Node.js 22+, `icp`, `ic-wasm`, and `mops`.

```sh
npm ci --ignore-scripts
npm test
npm run build
icp network start -d
icp deploy seed-vault-backend -e local
npm run test:canister
npm start --workspace seed-vault-frontend
```

The integration suite uses disposable identities, fake secrets, and **local test ICP only**. It exercises real vetKD key delivery, encryption/save/reveal, anonymous rejection, owner isolation, unpaid storage rejection, invalid envelopes, and compare-and-swap migration. Stop the local network with `icp network stop` when finished.

To test the certified frontend locally:

```sh
icp deploy -e local
```

Open the frontend URL printed by the CLI. Local Internet Identity is enabled in `icp.yaml`. Bindings are generated from `src/seed-vault-backend/seed_vault_backend.did`; regenerate this interface with the pinned Motoko compiler whenever public methods change.

## Mainnet upgrades

The existing canister mapping is committed in `.icp/data/mappings/ic.ids.json`:

- Backend: `skasa-hyaaa-aaaab-ac3rq-cai`
- Frontend: `s7hdn-gqaaa-aaaab-ac3sa-cai`
- [Open Seed Vault](https://s7hdn-gqaaa-aaaab-ac3sa-cai.icp0.io)

```sh
icp deploy -e ic --mode upgrade --no-create
```

Use upgrades, never reinstall the backend. Do not change its canister ID, production vetKD key name, `seed-vault-app` derivation context, principal context encoding, or existing labels: these participate in key derivation and are needed to recover data. The old compiler (`moc 1.3.0`), base types, and legacy stable bindings are deliberately retained for compatibility with deployed state; a wholesale Motoko/core migration is separate work requiring its own verified state migration. The live ICP catalog recommends newer tooling for new projects. The frontend uses the maintained vetKeys SDK while preserving the existing Internet Identity protocol and app principal derivation.

Security headers live in `src/seed-vault-frontend/public/.ic-assets.json5` so Vite copies them into `dist/`. The legacy asset-canister recipe is pinned to v2.2.1, which supports the installed CLI's plugin-based asset sync. Keep the existing certified asset-canister type and version during this upgrade.

## ICP guidance

Fetch [the official catalog](https://skills.internetcomputer.org/llms.txt) and the matching current skills before ICP changes. This project uses on-demand guidance, without installing skill sync hooks.

## License

See [LICENSE](LICENSE).
