// Versioned envelopes keep old records readable without allowing the legacy
// predictable-key bug to be used for any new encryption.
const HEADER = new Uint8Array([83, 86, 50, 0]);
const DOMAIN = "seed-vault-app:aes-256-gcm:v2";
const encoder = new TextEncoder();

export function isCurrentCipher(cipher) {
  return HEADER.every((byte, i) => cipher[i] === byte);
}

export async function keyFromVetKey(vetKey) {
  // A VetKey is an object, NOT a byte array. Let the SDK perform HKDF and
  // return a non-exportable AES key instead of coercing the object to bytes.
  const material = await vetKey.asDerivedKeyMaterial();
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(),
      info: encoder.encode(DOMAIN),
    },
    material.getCryptoKey(),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

function associatedData(owner, name, kind) {
  return encoder.encode(JSON.stringify([DOMAIN, owner, name, kind]));
}

export async function encryptVault(
  plaintext,
  key,
  owner,
  name,
  kind = "secret",
) {
  const bytes =
    typeof plaintext === "string"
      ? encoder.encode(plaintext)
      : new Uint8Array(plaintext);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  try {
    const encrypted = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: associatedData(owner, name, kind),
          tagLength: 128,
        },
        key,
        bytes,
      ),
    );
    const cipher = new Uint8Array(HEADER.length + encrypted.length);
    cipher.set(HEADER);
    cipher.set(encrypted, HEADER.length);
    return { cipher, iv };
  } finally {
    bytes.fill(0);
  }
}

export async function decryptVault(
  cipher,
  iv,
  key,
  owner,
  name,
  kind = "secret",
) {
  if (iv.length !== 12 || cipher.length < 20 || !isCurrentCipher(cipher)) {
    throw new Error("Invalid encrypted vault envelope.");
  }
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: associatedData(owner, name, kind),
        tagLength: 128,
      },
      key,
      cipher.subarray(HEADER.length),
    ),
  );
}

// Recovery only. The old frontend hashed an empty array when given a VetKey
// object. Re-encrypt a recovered record immediately and advise secret rotation.
export async function decryptLegacy(cipher, iv) {
  const hashed = await crypto.subtle.digest("SHA-256", new Uint8Array());
  const hmac = await crypto.subtle.importKey(
    "raw",
    hashed,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expanded = new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      hmac,
      encoder.encode("aes-256-gcm-seed-vault"),
    ),
  );
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      expanded,
      "AES-GCM",
      false,
      ["decrypt"],
    );
    return new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher),
    );
  } finally {
    expanded.fill(0);
  }
}

export function purgeLegacyPlaintext(storage) {
  for (let i = storage.length - 1; i >= 0; i -= 1) {
    const key = storage.key(i);
    if (key?.startsWith("seed_")) storage.removeItem(key);
  }
}
