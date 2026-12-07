// Hybrid post-quantum seal for objects an account keeps for itself: history handed to a
// new device of the same account (device-sync.js) and backup files (backup.js).
//
// The construction lives in the Rust core (core/src/pq_seal.rs): HPKE (RFC 9180) base
// mode with the X-Wing KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-06),
// HKDF-SHA256 and ChaCha20-Poly1305, through the same openmls_rust_crypto / hpke-rs code
// the MLS hybrid ciphersuite uses. Layout: "AMS-PQ" ‖ version ‖ purpose ‖ enc ‖ ciphertext.
//
// The X-Wing key pair is derived from 32 bytes of key material, which come from the
// account identity's Ed25519 secret key (seed ‖ public key) under a label. Every device of
// the account holds that secret (it is unwrapped at sign-in), so the device that seals
// derives the recipient public key itself: nothing new is published, and there is no
// public key the server could swap. The X25519 box secret is deliberately not used: Shor's
// algorithm recovers it from the published box public key. From the Ed25519 public key it
// recovers only the signing scalar, which is a SHA-512 output of the seed, not the seed.

import * as C from './crypto.js';

export const PURPOSE = Object.freeze({ history: 1, backup: 2 });
const MAGIC = C.utf8('AMS-PQ');
const IKM_LABEL = C.utf8('ams:pq-seal:v1:');

let core = null;

/** Hand over the loaded ams-core module (mls.js does this once the wasm is verified). */
export function use(mod) {
  core = typeof mod?.pqSeal === 'function' ? mod : null;
}
export const ready = () => core !== null;

function need() {
  if (!core) throw new Error('The post-quantum seal is unavailable because the ams-core module did not load.');
  return core;
}

/** True if the bytes carry the hybrid header. Says nothing about whether they open. */
export const labelledHybrid = (bytes) => bytes.length >= MAGIC.length + 2 && MAGIC.every((b, i) => bytes[i] === b);

export const keyMaterial = (identity) => C.blake2b(C.concat(IKM_LABEL, identity.signSecret), 32);

/** Seal `plaintext` for this account (the X-Wing key derived from its identity). */
export function seal(identity, purpose, plaintext) {
  const m = need();
  return m.pqSeal(m.pqPublicKey(keyMaterial(identity)), purpose, plaintext);
}

/** Open an object sealed by `seal` for the same purpose. Throws on anything else. */
export function open(identity, purpose, sealed) {
  return need().pqOpen(keyMaterial(identity), purpose, sealed);
}
