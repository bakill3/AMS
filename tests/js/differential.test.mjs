// Differential tests: crypto.js and transparency.js claim to mirror src/Crypto/Protocol.php
// and src/Transparency/MerkleTree.php byte for byte. fast-check generates cases, a PHP
// oracle (tests/js/php-oracle.php) runs them, and each side must accept the other's output.
//
// PHP is found through AMS_PHP (default: php on PATH). Without PHP these tests are skipped,
// unless AMS_REQUIRE_PHP=1, which CI sets so a missing PHP fails instead of passing quietly.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runInThisContext } from 'node:vm';
import fc from 'fast-check';

const runs = Number(process.env.FC_RUNS ?? 100);
const seed = process.env.FC_SEED ? Number(process.env.FC_SEED) : undefined;
fc.configureGlobal({ numRuns: runs, ...(seed === undefined ? {} : { seed }) });

const vendor = new URL('../../public/assets/vendor/', import.meta.url);
globalThis.window = globalThis;
const nodeProcess = globalThis.process;
globalThis.process = undefined; // see properties.test.mjs: keeps libsodium.js on its browser path
try {
  runInThisContext(readFileSync(new URL('libsodium.js', vendor), 'utf8'));
  runInThisContext(readFileSync(new URL('libsodium-wrappers.js', vendor), 'utf8'));
} finally {
  globalThis.process = nodeProcess;
}
const C = await import('../../public/assets/crypto.js');
const T = await import('../../public/assets/transparency.js');
const sodium = await C.ready();

const php = process.env.AMS_PHP || 'php';
const oracle = fileURLToPath(new URL('php-oracle.php', import.meta.url));
const probe = spawnSync(php, ['-r', 'echo function_exists("sodium_crypto_sign_detached") ? "ok" : "no";'], { encoding: 'utf8' });
const phpReady = probe.stdout === 'ok';
if (!phpReady && process.env.AMS_REQUIRE_PHP === '1') throw new Error(`PHP with sodium is required (AMS_PHP=${php}): ${probe.error?.message ?? probe.stdout}`);
const skip = phpReady ? false : 'PHP with sodium not found; set AMS_PHP';

/** Run a batch of cases through PHP in one process. */
function viaPhp(cases) {
  const r = spawnSync(php, [oracle], { input: JSON.stringify(cases), encoding: 'utf8', maxBuffer: 64 << 20 });
  if (r.status !== 0) throw new Error(`php-oracle failed: ${r.stderr || r.stdout}`);
  return JSON.parse(r.stdout);
}

const b64 = (u8) => Buffer.from(u8).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
/** Generate a batch, send it to PHP once, then check each case against its result. */
const batch = (arb, toCase, check) => {
  const samples = fc.sample(arb, { numRuns: runs, ...(seed === undefined ? {} : { seed }) });
  const results = viaPhp(samples.map(toCase));
  return Promise.all(samples.map((s, i) => check(s, results[i])));
};

const tree = fc.uniqueArray(fc.string({ maxLength: 16, unit: 'grapheme' }), { minLength: 1, maxLength: 33 }).chain((leaves) =>
  fc.record({ leaves: fc.constant(leaves), index: fc.nat(leaves.length - 1), first: fc.integer({ min: 1, max: leaves.length }) }));

test('PHP Merkle roots and proofs verify in the browser code', { skip }, async () => {
  await batch(tree, (t) => ({ op: 'merkle', ...t }), async (t, r) => {
    assert.ok(await T.verifyInclusion(await T.leafHash(t.leaves[t.index]), t.index, t.leaves.length, r.inclusion, r.root), `inclusion ${JSON.stringify(t)}`);
    assert.ok(await T.verifyConsistency(t.first, t.leaves.length, r.firstRoot, r.root, r.consistency), `consistency ${JSON.stringify(t)}`);
  });
});

test('browser and PHP Merkle verifiers agree on real and altered proofs', { skip }, async () => {
  // Build proofs in PHP, alter some, and require both verifiers to return the same answer.
  const arb = fc.tuple(tree, fc.nat(), fc.constantFrom('none', 'path', 'root', 'index', 'size'));
  const samples = fc.sample(arb, { numRuns: runs, ...(seed === undefined ? {} : { seed }) });
  const built = viaPhp(samples.map(([t]) => ({ op: 'merkle', ...t })));
  const flip = (hx, at) => (hx.length ? hx.slice(0, (at % (hx.length / 2)) * 2) + ((parseInt(hx.substr((at % (hx.length / 2)) * 2, 2), 16) ^ 1).toString(16).padStart(2, '0')) + hx.slice((at % (hx.length / 2)) * 2 + 2) : hx);
  const cases = samples.map(([t, at, how], i) => {
    const r = built[i];
    const c = { op: 'verify-merkle', leaf: t.leaves[t.index], index: t.index, size: t.leaves.length, path: r.inclusion, root: r.root, first: t.first, firstRoot: r.firstRoot, proof: r.consistency };
    if (how === 'path' && c.path.length) c.path = c.path.map((p, j) => (j === at % c.path.length ? flip(p, at) : p));
    if (how === 'path' && c.proof.length) c.proof = c.proof.map((p, j) => (j === at % c.proof.length ? flip(p, at) : p));
    if (how === 'root') c.root = flip(c.root, at);
    if (how === 'index') c.index = (c.index + 1 + (at % c.size)) % (c.size + 1);
    if (how === 'size') c.size += 1 + (at % 3);
    return c;
  });
  const fromPhp = viaPhp(cases);
  for (const [i, c] of cases.entries()) {
    const js = {
      inclusion: await T.verifyInclusion(await T.leafHash(c.leaf), c.index, c.size, c.path, c.root),
      consistency: await T.verifyConsistency(c.first, c.size, c.firstRoot, c.root, c.proof),
    };
    assert.deepEqual(js, fromPhp[i], `verifiers disagree on ${JSON.stringify({ ...c, how: samples[i][2] })}`);
  }
});

test('padding is identical byte for byte', { skip }, async () => {
  await batch(fc.uint8Array({ maxLength: 5000 }), (d) => ({ op: 'pad', data: b64(d) }), (d, r) => {
    assert.equal(r.padded, b64(C.pad(d)));
  });
});

const ids = fc.record({ cid: fc.integer({ min: 1, max: 2 ** 31 - 1 }), epoch: fc.integer({ min: 0, max: 2 ** 31 - 1 }), sender: fc.integer({ min: 1, max: 2 ** 31 - 1 }), counter: fc.integer({ min: 1, max: 2 ** 31 - 1 }) });
// Message payloads as the client builds them: objects of strings, numbers and booleans.
// Keys start with a letter: PHP decodes {"0": x} as the list [x], and real payloads
// only use named fields (text, v, id, ...).
const payload = fc.dictionary(fc.stringMatching(/^[a-z][a-z0-9_]{0,11}$/), fc.oneof(fc.string({ maxLength: 120, unit: 'grapheme' }), fc.integer(), fc.boolean()), { maxKeys: 6, noNullPrototype: true });

test('an envelope sealed in PHP opens in the browser, and only under its own ids', { skip }, async () => {
  const signer = sodium.crypto_sign_keypair();
  const key32 = fc.uint8Array({ minLength: 32, maxLength: 32 });
  await batch(fc.tuple(payload, ids, key32), ([p, id, key]) => ({ op: 'seal', payload: p, key: b64(key), ...id, signSecret: b64(signer.privateKey) }), ([p, id, key], r) => {
    const env = { nonce: unb64(r.nonce), ciphertext: unb64(r.ciphertext), signature: unb64(r.signature) };
    // PHP encodes an empty array as [], so an empty payload comes back as one.
    assert.deepEqual(C.decryptMessage(env.nonce, env.ciphertext, key, id.cid, id.epoch, id.sender, id.counter), Object.keys(p).length ? p : []);
    assert.ok(C.verifySignature(id.cid, id.epoch, id.sender, id.counter, env.nonce, env.ciphertext, env.signature, signer.publicKey));
    assert.throws(() => C.decryptMessage(env.nonce, env.ciphertext, key, id.cid, id.epoch, id.sender, id.counter + 1));
  });
});

test('an envelope sealed in the browser opens in PHP, and only under its own ids', { skip }, async () => {
  const signer = sodium.crypto_sign_keypair();
  const arb = fc.tuple(payload, ids, fc.boolean());
  const samples = fc.sample(arb, { numRuns: runs, ...(seed === undefined ? {} : { seed }) });
  const cases = samples.map(([p, id, wrongCounter]) => {
    const key = C.random(32);
    const env = C.encryptMessage(p, key, id.cid, id.epoch, id.sender, id.counter, signer.privateKey);
    return { op: 'open', key: b64(key), ...id, counter: id.counter + (wrongCounter ? 1 : 0), nonce: b64(env.nonce), ciphertext: b64(env.ciphertext), signature: b64(env.signature), signPublic: b64(signer.publicKey) };
  });
  const results = viaPhp(cases);
  for (const [i, [p, , wrongCounter]] of samples.entries()) {
    if (wrongCounter) {
      assert.equal(results[i].payload, null, 'PHP opened an envelope under the wrong counter');
      assert.equal(results[i].signed, false, 'PHP accepted a signature under the wrong counter');
    } else {
      // PHP decodes JSON objects as associative arrays; an empty one comes back as [].
      assert.deepEqual(results[i].payload, Object.keys(p).length ? p : [], `PHP read a different payload for ${JSON.stringify(p)}`);
      assert.equal(results[i].signed, true);
    }
  }
});
