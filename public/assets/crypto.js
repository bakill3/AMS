// AMS end-to-end protocol, browser side.
// Mirrors src/Crypto/Protocol.php byte for byte, on top of libsodium.js (loaded as a
// classic script before this module). Everything secret stays in this tab.

/** random.org's RSA-4096 public key, pinned from https://api.random.org/server.crt
 *  (certificate SHA-256 A2:F2:16:42:F1:E7:F2:05:29:53:26:5F:46:DC:3D:AA:82:61:3D:15:AC:32:8E:CE:A4:68:6E:ED:B7:20:33:51). */
const RANDOM_ORG_SPKI = 'MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA7O3HQWLnTzCCj/qwoI4vj/T9237we74rwcJW2w4SuzIKVlAn5yhaJcaeQpdpmHwmQt3aU8G1ba7n3xl7hdePkh+aEkYM3iVOhJZdkCKjzw2x7lUSQInZksgns8R4iGklJPInX6fmBjErt1YrjI8B5Hqz3koibkqIZgVuZ1QfJogbmsrT64imgiDdeG3XDcOY4yDzS734bNqRUNYha3aDnwvxrubyMhfWtBl2y6nXKDbeMKJ9NWu723V7L+BGFeEvYMPq8ieRVJ7ycavKeSXEoi9GvgzCjuy2GBJOXs41O5f07VnqGxci6uqyblEgr0SoNETYFnJsSVkryyTPtO7lh5jdFg4QmHBUEfzfcWQMkxj4LbDvRHMn5UIrofkA7g+97Wf/IQnZzhlZh+DgIb3jjXD50GqJsd7cd0ojJZuzGf6BLSZ8g2KZOJ3KtB1u/nZ4HVQUdP6ZNop3mEx7Miar7wSDjRzGg4ayfxHa8pOtE6o8pe0d7lVu3XTHC9kL5qZ3Xqld6Sx9tJ2ZQ2oDjTPlPIhYGMLdeEhXmYUrhnDChpOJrWvsb/eh4M38sWUccBQTl9sBvWRkrbSCazlxZA+Y5KOPEJ3NIR8GjKFNwbd8Bk9Yk3LnbocSp3E82BVD1gi4zRd9MtBhClGc//xi8S5WrFho8l+sZ+dCq/iuVYLTkGUCAwEAAQ==';

export const KDF_OPS = 2;              // crypto_pwhash_OPSLIMIT_INTERACTIVE
export const KDF_MEM = 67108864;       // crypto_pwhash_MEMLIMIT_INTERACTIVE (64 MiB)
export const PAD_BUCKETS = [256, 1024, 4096, 16384, 65536];
export const CHUNK_BYTES = 32;

let sodium = null;
const enc = new TextEncoder();
const dec = new TextDecoder();

/** Wait for libsodium's WebAssembly to load. */
export async function ready() {
  if (!sodium) {
    await window.sodium.ready;
    sodium = window.sodium;
  }
  return sodium;
}

export const utf8 = (s) => enc.encode(s);
export const b64 = (bytes) => sodium.to_base64(bytes, sodium.base64_variants.ORIGINAL);
export const unb64 = (s) => sodium.from_base64(s, sodium.base64_variants.ORIGINAL);
export const hex = (bytes) => sodium.to_hex(bytes);
export const random = (n) => sodium.randombytes_buf(n);

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

/* ---------------------------------------------------------------- accounts */

/** password → { auth, unlock } via Argon2id; the password itself never leaves the tab. */
export function deriveKeys(password, salt, ops = KDF_OPS, mem = KDF_MEM) {
  // The cost comes from the server at sign-in. Below the floor every account is created
  // with, a hostile server would get an auth key cheap enough to brute-force the password.
  if (!(ops >= KDF_OPS && mem >= KDF_MEM)) throw new Error('The server asked for key-derivation settings weaker than AMS allows; refusing to derive keys.');
  const out = sodium.crypto_pwhash(64, password, salt, ops, mem, sodium.crypto_pwhash_ALG_ARGON2ID13);
  return { auth: out.slice(0, 32), unlock: out.slice(32, 64) };
}

export function newIdentity() {
  const box = sodium.crypto_box_keypair();
  const sign = sodium.crypto_sign_keypair();
  return { boxPublic: box.publicKey, boxSecret: box.privateKey, signPublic: sign.publicKey, signSecret: sign.privateKey };
}

export const identityContext = (username) => `ams:identity:v2:${username}`;

/*
 * Account recovery. A 32-byte code is shown to the user once. Two keys come from it:
 * one proves possession to the server, the other wraps the identity. The server sees a
 * hash of the first and ciphertext under the second; the code itself never leaves the
 * user's hands, so a recovery changes nothing about who can read messages.
 */
export const recoveryContext = (username) => `ams:recovery:v1:${username}`;
export const newRecoveryCode = () => random(32);
/** 64 hex characters in groups of four, easy to write down and to read back. */
export const formatRecoveryCode = (bytes) => hex(bytes).toUpperCase().match(/.{4}/g).join('-');
export function parseRecoveryCode(text) {
  const clean = text.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
  if (clean.length !== 64) throw new Error('A recovery code has 64 letters and digits.');
  return sodium.from_hex(clean);
}
export const recoveryKeys = (code) => ({
  auth: blake2b(concat(utf8('ams:recovery-auth:v1:'), code), 32),
  wrap: blake2b(concat(utf8('ams:recovery-wrap:v1:'), code), 32),
});
export const passkeyContext = (username) => `ams:identity-passkey:v2:${username}`;

export function sealIdentity(boxSecret, signSecret, wrapKey, context) {
  const nonce = random(24);
  return concat(nonce, sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(concat(boxSecret, signSecret), utf8(context), null, nonce, wrapKey));
}

export function openIdentity(blob, wrapKey, context) {
  const plain = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, blob.slice(24), utf8(context), blob.slice(0, 24), wrapKey);
  return { boxSecret: plain.slice(0, 32), signSecret: plain.slice(32) };
}

/** A wrapping key from a passkey's PRF output (WebAuthn extension). */
export const prfWrapKey = (prfOutput) => sodium.crypto_generichash(32, prfOutput, utf8('ams:prf-wrap:v2'));

/* ---------------------------------------------------------- conversation keys */

/** BLAKE2b-256(domain ‖ noise ‖ 32 local random bytes). The local half keeps the key secret even from the server. */
export function mixKey(noise) {
  return sodium.crypto_generichash(32, concat(utf8('ams:key-mix:v2\0'), noise ?? new Uint8Array(0), random(32)), null);
}

export const sealKey = (key, recipientBoxPublic) => sodium.crypto_box_seal(key, recipientBoxPublic);
export const boxKeypair = () => sodium.crypto_box_keypair();
export const openKey = (sealed, boxPublic, boxSecret) => sodium.crypto_box_seal_open(sealed, boxPublic, boxSecret);

/* ---------------------------------------------------------------- messages */

export function pad(data) {
  const length = data.length + 1;
  const bucket = PAD_BUCKETS.find((b) => length <= b);
  if (!bucket) throw new Error('Message too large.');
  const out = new Uint8Array(bucket);
  out.set(data);
  out[data.length] = 0x80;
  return out;
}

export function unpad(data) {
  let end = data.length - 1;
  while (end >= 0 && data[end] === 0) end--;
  if (end < 0 || data[end] !== 0x80) throw new Error('Invalid padding.');
  return data.slice(0, end);
}

// Envelope version 3 puts the sender's per-epoch counter into the associated data and
// the signature, so a replayed, dropped or reordered message is noticed. Version 2
// envelopes from before that change still have to decrypt.
export const VERSION = 3;

const messageAad = (cid, epoch, sender, counter, version = VERSION) =>
  utf8(version === 2 ? `ams:msg:v2:${cid}:${epoch}:${sender}` : `ams:msg:v3:${cid}:${epoch}:${sender}:${counter}`);
const signedBytes = (cid, epoch, sender, counter, nonce, ct, version = VERSION) =>
  concat(utf8(version === 2 ? `ams:sig:v2:${cid}:${epoch}:${sender}:` : `ams:sig:v3:${cid}:${epoch}:${sender}:${counter}:`), nonce, ct);

export function encryptMessage(payload, key, cid, epoch, sender, counter, signSecret) {
  if (!(counter >= 1)) throw new Error('message counters start at 1');
  const nonce = random(24);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(pad(utf8(JSON.stringify(payload))), messageAad(cid, epoch, sender, counter), null, nonce, key);
  const signature = sodium.crypto_sign_detached(signedBytes(cid, epoch, sender, counter, nonce, ciphertext), signSecret);
  return { nonce, ciphertext, signature };
}

export function verifySignature(cid, epoch, sender, counter, nonce, ciphertext, signature, signPublic, version = VERSION) {
  try {
    return sodium.crypto_sign_verify_detached(signature, signedBytes(cid, epoch, sender, counter, nonce, ciphertext, version), signPublic);
  } catch {
    return false;
  }
}

export function decryptMessage(nonce, ciphertext, key, cid, epoch, sender, counter, version = VERSION) {
  const padded = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ciphertext, messageAad(cid, epoch, sender, counter, version), nonce, key);
  return JSON.parse(dec.decode(unpad(padded)));
}

/* ------------------------------------------------------------- attachments */

const fileAad = (cid, epoch, fileId) => utf8(`ams:file:v2:${cid}:${epoch}:${fileId}`);

export function encryptFile(bytes, key, cid, epoch, fileId) {
  const nonce = random(24);
  return concat(nonce, sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes, fileAad(cid, epoch, fileId), null, nonce, key));
}

export function decryptFile(blob, key, cid, epoch, fileId) {
  return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, blob.slice(24), fileAad(cid, epoch, fileId), blob.slice(0, 24), key);
}

// Large files: each chunk is sealed on its own (STREAM-style), with its index and the
// chunk count in the associated data, so chunks cannot be swapped, reordered, dropped
// or cut short without the decryption failing.
const chunkAad = (cid, fileId, index, count) => utf8(`ams:file-chunk:v1:${cid}:${fileId}:${index}/${count}`);

export function sealChunk(bytes, key, cid, fileId, index, count) {
  const nonce = random(24);
  return concat(nonce, sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(bytes, chunkAad(cid, fileId, index, count), null, nonce, key));
}

export function openChunk(blob, key, cid, fileId, index, count) {
  return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, blob.slice(24), chunkAad(cid, fileId, index, count), blob.slice(0, 24), key);
}

/* ---------------------------------------------------------- fingerprints */

/* Small general-purpose helpers used by the MLS layer to wrap its own state. */
export const signDetached = (message, signSecret) => sodium.crypto_sign_detached(message, signSecret);
export const verifyDetached = (signature, message, signPublic) => sodium.crypto_sign_verify_detached(signature, message, signPublic);
export const blake2b = (input, length = 32, key = null) => sodium.crypto_generichash(length, input, key);
export const sha256 = (input) => sodium.crypto_hash_sha256(input);
/** HMAC-SHA512-256 (crypto_auth): 32-byte key, 32-byte tag. Mirrors sodium_crypto_auth on the server. */
export const auth = (message, key) => sodium.crypto_auth(message, key);
export const NONCE_BYTES = 24; // crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
export const aeadEncrypt = (plain, ad, nonce, key) => sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, ad, null, nonce, key);
export const aeadDecrypt = (cipher, ad, nonce, key) => sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, cipher, ad, nonce, key);

export const fingerprint = (key) => hex(sodium.crypto_generichash(16, key, utf8('ams-fingerprint-v1')).slice(0, 8));

export function safetyNumber(signPublic, boxPublic) {
  const digest = sodium.crypto_generichash(32, concat(signPublic, boxPublic), utf8('ams-safety-number-v2'));
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  return Array.from({ length: 6 }, (_, i) => String(view.getUint32(i * 4) % 100000).padStart(5, '0')).join(' ');
}

/* ------------------------------------------------------ random.org receipts */

let randomOrgKey = null;

/** Verify random.org's RSA signature over the exact signed JSON, in the browser. */
export async function verifyRandomOrg(randomJson, signatureB64) {
  randomOrgKey ??= await crypto.subtle.importKey(
    'spki',
    Uint8Array.from(atob(RANDOM_ORG_SPKI), (c) => c.charCodeAt(0)),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' },
    false,
    ['verify'],
  );
  const signature = Uint8Array.from(atob(signatureB64), (c) => c.charCodeAt(0));
  return crypto.subtle.verify('RSASSA-PKCS1-v1_5', randomOrgKey, signature, utf8(randomJson));
}

/**
 * Turn an entropy draw into 32 bytes of noise, but only after checking random.org's
 * signature and that the batch was committed to AMS key seeding. A forged or
 * tampered batch is refused outright.
 */
export async function noiseFromDraw(draw) {
  // An unsigned provider (ANU QRNG) hands over raw bytes with nothing to check. They are
  // still mixed in with local randomness, but the key is reported as not verified.
  if (draw.verifiable === false && typeof draw.chunk === 'string') {
    const noise = unb64(draw.chunk);
    if (noise.length !== CHUNK_BYTES) throw new Error('Entropy chunk has the wrong size.');
    return { noise, verified: false, provider: draw.source };
  }
  if (draw.source !== 'random.org') return { noise: null, verified: false };

  if (!(await verifyRandomOrg(draw.random, draw.signature))) {
    throw new Error('random.org signature did not verify - refusing this entropy.');
  }
  const random = JSON.parse(draw.random);
  if (random.method !== 'generateSignedBlobs' || random.userData?.app !== 'AMS' || random.serialNumber !== draw.serial) {
    throw new Error('Entropy batch does not match its signed receipt.');
  }
  const bytes = unb64(random.data[0]);
  const start = draw.index * CHUNK_BYTES;
  if (start + CHUNK_BYTES > bytes.length) throw new Error('Entropy chunk out of range.');
  return { noise: bytes.slice(start, start + CHUNK_BYTES), verified: true, provider: 'random.org' };
}

/** A fresh conversation key, seeded by a verified draw. */
export async function keyFromDraw(draw) {
  const { noise, verified, provider = null } = await noiseFromDraw(draw);
  return { key: mixKey(noise), verified, provider };
}
