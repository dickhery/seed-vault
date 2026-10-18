# Seed Vault development

Preserve the mainnet canister mapping, deployed stable-state shapes, production vetKD key, and principal/item derivation contexts. Never reinstall the backend. Encryption changes require cryptographic regression tests and a verified recovery path for existing ciphertext. Use fake secrets and local ICP for tests. Do not read real user secrets to verify a deployment.

Run `npm test`, `npm run build`, and (after local backend deployment) `npm run test:canister` for changes to the encryption or canister boundary. Verify Motoko stable-type compatibility before production upgrades. Keep cycle usage conservative: no background ledger polling, paid pricing refreshes, or extra derivations merely to render the interface.

<!-- ic-skills:managed:start -->
<!-- state: configured (on-demand) -->
Fetch the skills index once per session and keep each skill's name, description,
and SKILL.md URL:
https://skills.internetcomputer.org/.well-known/skills/index.json
Before writing ICP code for a task, fetch the matching skill's SKILL.md
(https://skills.internetcomputer.org/.well-known/skills/{name}/SKILL.md) and follow
it. Skills are authoritative — prefer them over general knowledge.
<!-- ic-skills:managed:end -->
