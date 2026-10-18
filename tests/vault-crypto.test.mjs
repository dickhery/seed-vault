import test from "node:test";
import assert from "node:assert/strict";
import { VetKey } from "@icp-sdk/vetkeys";
import { bls12_381 } from "@noble/curves/bls12-381";
import {
  keyFromVetKey,
  encryptVault,
  decryptVault,
  decryptLegacy,
  isCurrentCipher,
  purgeLegacyPlaintext,
} from "../src/seed-vault-frontend/src/vault-crypto.js";

const decoder = new TextDecoder();
const vetKey = (scalar) =>
  VetKey.deserialize(
    bls12_381.G1.ProjectivePoint.BASE.multiply(BigInt(scalar)).toRawBytes(true),
  );

test("real VetKey objects produce deterministic, non-exportable, identity-specific AES keys", async () => {
  const first = vetKey(1);
  assert.equal(
    new Uint8Array(first).length,
    0,
    "regression: object coercion creates an empty byte array",
  );
  const key = await keyFromVetKey(first);
  assert.equal(key.extractable, false);
  assert.equal(key.algorithm.length, 256);
  const encrypted = await encryptVault(
    "do not use a real secret in tests",
    key,
    "owner-a",
    "Wallet",
  );
  assert.ok(isCurrentCipher(encrypted.cipher));
  assert.equal(encrypted.iv.length, 12);
  const restored = await decryptVault(
    encrypted.cipher,
    encrypted.iv,
    await keyFromVetKey(vetKey(1)),
    "owner-a",
    "Wallet",
  );
  assert.equal(decoder.decode(restored), "do not use a real secret in tests");
  await assert.rejects(
    decryptVault(
      encrypted.cipher,
      encrypted.iv,
      await keyFromVetKey(vetKey(2)),
      "owner-a",
      "Wallet",
    ),
  );
  await assert.rejects(crypto.subtle.exportKey("raw", key));
});

test("authentication binds ciphertext to owner, item label, and payload kind", async () => {
  const key = await keyFromVetKey(vetKey(3));
  const { cipher, iv } = await encryptVault(
    "test-only",
    key,
    "owner-a",
    "Wallet",
  );
  for (const [owner, label, kind] of [
    ["owner-b", "Wallet", "secret"],
    ["owner-a", "Other", "secret"],
    ["owner-a", "Wallet", "image"],
  ]) {
    await assert.rejects(decryptVault(cipher, iv, key, owner, label, kind));
  }
  const tampered = cipher.slice();
  tampered[10] ^= 1;
  await assert.rejects(decryptVault(tampered, iv, key, "owner-a", "Wallet"));
  await assert.rejects(
    decryptVault(cipher, iv.subarray(1), key, "owner-a", "Wallet"),
  );
  const damagedHeader = cipher.slice();
  damagedHeader[0] ^= 1;
  await assert.rejects(
    decryptVault(damagedHeader, iv, key, "owner-a", "Wallet"),
  );
});

test("fresh IVs and image encryption preserve original input bytes", async () => {
  const key = await keyFromVetKey(vetKey(4));
  const bytes = new Uint8Array([137, 80, 78, 71, 1, 2, 3]);
  const before = bytes.slice();
  const first = await encryptVault(bytes, key, "owner", "Image", "image");
  const second = await encryptVault(bytes, key, "owner", "Image", "image");
  assert.deepEqual(bytes, before);
  assert.notDeepEqual(first.iv, second.iv);
  assert.deepEqual(
    await decryptVault(first.cipher, first.iv, key, "owner", "Image", "image"),
    before,
  );
});

test("legacy recovery re-encrypts under the actual vetKey and rejects the old key", async () => {
  const hash = await crypto.subtle.digest("SHA-256", new Uint8Array());
  const hmac = await crypto.subtle.importKey(
    "raw",
    hash,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const material = await crypto.subtle.sign(
    "HMAC",
    hmac,
    new TextEncoder().encode("aes-256-gcm-seed-vault"),
  );
  const legacyKey = await crypto.subtle.importKey(
    "raw",
    material,
    "AES-GCM",
    false,
    ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const old = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      legacyKey,
      new TextEncoder().encode("legacy fixture"),
    ),
  );
  assert.equal(isCurrentCipher(old), false);
  const plaintext = await decryptLegacy(old, iv);
  assert.equal(decoder.decode(plaintext), "legacy fixture");
  const key = await keyFromVetKey(vetKey(5));
  const upgraded = await encryptVault(plaintext, key, "owner", "Legacy");
  assert.equal(
    decoder.decode(
      await decryptVault(upgraded.cipher, upgraded.iv, key, "owner", "Legacy"),
    ),
    "legacy fixture",
  );
  await assert.rejects(decryptLegacy(upgraded.cipher, upgraded.iv));
});

test("startup removes all old plaintext cache entries without touching unrelated data", () => {
  const values = new Map([
    ["seed_owner_a", '{"value":"legacy"}'],
    ["seed_other_b", "legacy"],
    ["theme", "dark"],
  ]);
  const storage = {
    get length() {
      return values.size;
    },
    key: (i) => [...values.keys()][i],
    removeItem: (key) => values.delete(key),
  };
  purgeLegacyPlaintext(storage);
  assert.deepEqual([...values.keys()], ["theme"]);
});
