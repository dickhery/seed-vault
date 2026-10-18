// Local network only. Uses disposable identities and fake secrets; never mainnet.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { Actor, HttpAgent } from "@icp-sdk/core/agent";
import { IDL } from "@icp-sdk/core/candid";
import { Ed25519KeyIdentity } from "@icp-sdk/core/identity";
import {
  DerivedPublicKey,
  EncryptedVetKey,
  TransportSecretKey,
} from "@icp-sdk/vetkeys";
import {
  keyFromVetKey,
  encryptVault,
  decryptVault,
} from "../src/seed-vault-frontend/src/vault-crypto.js";

const network = JSON.parse(
  execFileSync("icp", ["network", "status", "-e", "local", "--json"], {
    encoding: "utf8",
  }),
);
assert.match(network.api_url, /^http:\/\/(127\.0\.0\.1|localhost):/);
const canisterId = execFileSync(
  "icp",
  ["canister", "status", "seed-vault-backend", "-e", "local", "--id-only"],
  { encoding: "utf8" },
).trim();
const blob = IDL.Vec(IDL.Nat8);
const result = (ok) => IDL.Variant({ ok, err: IDL.Text });
const schema = () =>
  IDL.Service({
    get_account_details: IDL.Func(
      [],
      [
        IDL.Record({
          owner: IDL.Text,
          canister: IDL.Text,
          subaccount: blob,
          balance: IDL.Nat,
        }),
      ],
      [],
    ),
    add_seed: IDL.Func(
      [IDL.Text, blob, blob, IDL.Opt(blob), IDL.Opt(blob)],
      [result(IDL.Null)],
      [],
    ),
    add_image: IDL.Func([IDL.Text, blob, blob], [result(IDL.Null)], []),
    get_seed_names: IDL.Func(
      [],
      [IDL.Vec(IDL.Record({ name: IDL.Text, has_image: IDL.Bool }))],
      ["query"],
    ),
    get_seed_cipher: IDL.Func([IDL.Text], [result(IDL.Tuple(blob, blob))], []),
    get_ciphers_and_key: IDL.Func(
      [IDL.Text, blob],
      [result(IDL.Tuple(blob, blob, IDL.Opt(blob), IDL.Opt(blob), blob))],
      [],
    ),
    delete_seed: IDL.Func([IDL.Text], [result(IDL.Null)], []),
    public_key: IDL.Func([], [blob], []),
    encrypted_symmetric_key_for_seed: IDL.Func([IDL.Text, blob], [blob], []),
    upgrade_seed_cipher: IDL.Func(
      [IDL.Text, blob, blob, blob, IDL.Opt(blob), IDL.Opt(blob)],
      [result(IDL.Null)],
      [],
    ),
  });
const aliceIdentity = Ed25519KeyIdentity.generate();
const make = async (identity) =>
  Actor.createActor(schema, {
    canisterId,
    agent: await HttpAgent.create({
      host: network.api_url,
      rootKey: Uint8Array.from(Buffer.from(network.root_key, "hex")),
      ...(identity ? { identity } : {}),
    }),
  });
const [alice, bob, anonymous] = await Promise.all([
  make(aliceIdentity),
  make(Ed25519KeyIdentity.generate()),
  make(),
]);
const owner = aliceIdentity.getPrincipal().toText();
const label = "Disposable integration fixture";
const fake = new Uint8Array([83, 86, 50, 0, ...new Uint8Array(16)]);
const iv = new Uint8Array(12);

assert.deepEqual(await anonymous.get_seed_names(), []);
await assert.rejects(anonymous.add_seed(label, fake, iv, [], []));
await assert.rejects(anonymous.public_key());
assert.ok(
  "err" in (await alice.add_seed(label, fake, iv, [], [])),
  "unfunded storage must be rejected",
);
assert.ok(
  "err" in (await alice.add_seed(label, fake, iv.subarray(1), [], [])),
  "malformed IV rejected",
);
assert.ok(
  "err" in (await alice.add_seed(label, fake, iv, [fake], [])),
  "incomplete image pair rejected",
);
await assert.rejects(
  alice.encrypted_symmetric_key_for_seed(label, new Uint8Array(2)),
  /transport/i,
);
console.log(
  "PASS anonymous, unfunded storage, malformed envelopes, and transport bounds",
);

const account = await alice.get_account_details();
const subaccount = [...account.subaccount].join(";");
const args = `(record { to = record { owner = principal "${canisterId}"; subaccount = opt vec { ${subaccount} } }; amount = 10000000 : nat; fee = opt (10000 : nat); memo = null; from_subaccount = null; created_at_time = null })`;
const funding = execFileSync(
  "icp",
  [
    "canister",
    "call",
    "ryjl3-tyaaa-aaaaa-aaaba-cai",
    "icrc1_transfer",
    args,
    "-e",
    "local",
  ],
  { encoding: "utf8" },
);
assert.match(funding, /Ok/);

const transport = TransportSecretKey.random();
const [encrypted, publicBytes] = await Promise.all([
  alice.encrypted_symmetric_key_for_seed(label, transport.publicKeyBytes()),
  alice.public_key(),
]);
const vetKey = EncryptedVetKey.deserialize(
  new Uint8Array(encrypted),
).decryptAndVerify(
  transport,
  DerivedPublicKey.deserialize(new Uint8Array(publicBytes)),
  new TextEncoder().encode(label),
);
const key = await keyFromVetKey(vetKey);
const payload = await encryptVault(
  "test-only recovery phrase",
  key,
  owner,
  label,
);
assert.ok(
  "ok" in (await alice.add_seed(label, payload.cipher, payload.iv, [], [])),
);
assert.deepEqual(
  (await alice.get_seed_names()).map((x) => x.name),
  [label],
);
assert.deepEqual(await bob.get_seed_names(), []);
assert.ok("err" in (await bob.get_seed_cipher(label)));
assert.ok("err" in (await bob.delete_seed(label)));
assert.ok(
  "err" in
    (await bob.upgrade_seed_cipher(label, payload.cipher, fake, iv, [], [])),
);
assert.ok(
  "err" in (await alice.add_seed(label, payload.cipher, payload.iv, [], [])),
  "duplicate rejected",
);
console.log(
  "PASS funded save, owner-only labels/ciphertexts/deletion, duplicate protection",
);

const revealTransport = TransportSecretKey.random();
const revealed = await alice.get_ciphers_and_key(
  label,
  revealTransport.publicKeyBytes(),
);
assert.ok("ok" in revealed, JSON.stringify(revealed));
const [cipher, storedIv, , , encryptedKey] = revealed.ok;
const recoveredVetKey = EncryptedVetKey.deserialize(
  new Uint8Array(encryptedKey),
).decryptAndVerify(
  revealTransport,
  DerivedPublicKey.deserialize(new Uint8Array(publicBytes)),
  new TextEncoder().encode(label),
);
const bytes = await decryptVault(
  new Uint8Array(cipher),
  new Uint8Array(storedIv),
  await keyFromVetKey(recoveredVetKey),
  owner,
  label,
);
assert.equal(new TextDecoder().decode(bytes), "test-only recovery phrase");
console.log("PASS real local vetKD save/reveal encryption round trip");

const replacement = await encryptVault(
  "replacement test fixture",
  key,
  owner,
  label,
);
assert.ok(
  "err" in
    (await alice.upgrade_seed_cipher(
      label,
      fake,
      replacement.cipher,
      replacement.iv,
      [],
      [],
    )),
  "stale CAS rejected",
);
assert.ok(
  "ok" in
    (await alice.upgrade_seed_cipher(
      label,
      payload.cipher,
      replacement.cipher,
      replacement.iv,
      [],
      [],
    )),
);
assert.ok("ok" in (await alice.delete_seed(label)));
assert.deepEqual(await alice.get_seed_names(), []);
console.log("PASS compare-and-swap migration and cleanup");
