// Shared setup for tests of the post-quantum seal (pq-seal.js and its callers).
//
// Loads libsodium.js the way the page does, then the ams-core wasm from
// public/assets/core. If that build predates core/src/pq_seal.rs (core/ changed and the
// wasm-rebuild job has not run yet), a stand-in with the same wire header is used so
// the JavaScript logic is still tested; `real` says which one is in use, and the tests
// that need the real construction skip when it is false.
import { readFileSync } from 'node:fs';
import { runInThisContext } from 'node:vm';

const vendor = new URL('../../public/assets/vendor/', import.meta.url);
globalThis.window = globalThis;
if (!globalThis.sodium) {
  const nodeProcess = globalThis.process;
  globalThis.process = undefined;
  try {
    runInThisContext(readFileSync(new URL('libsodium.js', vendor), 'utf8'));
    runInThisContext(readFileSync(new URL('libsodium-wrappers.js', vendor), 'utf8'));
  } finally {
    globalThis.process = nodeProcess;
  }
}
export const C = await import('../../public/assets/crypto.js');
await C.ready();
export const PqSeal = await import('../../public/assets/pq-seal.js');

const mod = await import('../../public/assets/core/ams_core.js');
await mod.default({ module_or_path: readFileSync(new URL('../../public/assets/core/ams_core_bg.wasm', import.meta.url)) });

export const real = typeof mod.pqSeal === 'function';

// Test-only stand-in: same header, secretbox under the key material. Not the real
// construction; it exists so the callers' version and downgrade checks run anyway.
const standIn = {
  pqPublicKey: (ikm) => Uint8Array.from(ikm),
  pqSeal: (pk, purpose, pt) => {
    const nonce = C.random(24);
    return C.concat(C.utf8('AMS-PQ'), Uint8Array.of(1, purpose), nonce, window.sodium.crypto_secretbox_easy(pt, nonce, pk));
  },
  pqOpen: (ikm, purpose, sealed) => {
    const head = C.concat(C.utf8('AMS-PQ'), Uint8Array.of(1, purpose));
    if (sealed.length < 8 + 24 + 16 || !head.every((b, i) => sealed[i] === b)) throw new Error('refused');
    return window.sodium.crypto_secretbox_open_easy(sealed.slice(32), sealed.slice(8, 32), ikm);
  },
};

export const core = real ? mod : standIn;
PqSeal.use(core);

export const account = () => {
  const { boxPublic, boxSecret, signPublic, signSecret } = C.newIdentity();
  return { boxPublic, boxSecret, signPublic, signSecret };
};
