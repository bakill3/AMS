// Property-based tests for the browser's security-sensitive pure code: transparency
// proof verification, message padding, envelope and chunk binding, recovery codes and
// contact-binding checks. fast-check generates the inputs and shrinks any failure to a
// minimal case; FC_SEED and FC_RUNS reproduce or deepen a run.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInThisContext } from 'node:vm';
import { createHash } from 'node:crypto';
import fc from 'fast-check';

const runs = Number(process.env.FC_RUNS ?? 200);
const seed = process.env.FC_SEED ? Number(process.env.FC_SEED) : undefined;
fc.configureGlobal({ numRuns: runs, ...(seed === undefined ? {} : { seed }) });

// libsodium.js is loaded the way the page loads it: as classic scripts that set globals.
const vendor = new URL('../../public/assets/vendor/', import.meta.url);
// libsodium.js switches to require() when it sees Node, so process is hidden while the
// scripts run and they take the same browser path as the page.
globalThis.window = globalThis;
const nodeProcess = globalThis.process;
globalThis.process = undefined;
try {
  runInThisContext(readFileSync(new URL('libsodium.js', vendor), 'utf8'));
  runInThisContext(readFileSync(new URL('libsodium-wrappers.js', vendor), 'utf8'));
} finally {
  globalThis.process = nodeProcess;
}
const C = await import('../../public/assets/crypto.js');
const T = await import('../../public/assets/transparency.js');
const sodium = await C.ready();

/* ------------------------------------------------ RFC 9162 reference tree */
// Written from the definitions in RFC 9162 §2.1 (recursive MTH, PATH and PROOF), with
// none of the iterative tricks the verifiers use.
const h = (...parts) => new Uint8Array(createHash('sha256').update(Buffer.concat(parts.map((p) => Buffer.from(p)))).digest());
const leafOf = (s) => h([0], new TextEncoder().encode(s));
const split = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
const mth = (leaves) => (leaves.length === 1 ? leafOf(leaves[0]) : h([1], mth(leaves.slice(0, split(leaves.length))), mth(leaves.slice(split(leaves.length)))));
const path = (m, leaves) => {
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return m < k ? [...path(m, leaves.slice(0, k)), mth(leaves.slice(k))] : [...path(m - k, leaves.slice(k)), mth(leaves.slice(0, k))];
};
const subproof = (m, leaves, complete) => {
  const n = leaves.length;
  if (m === n) return complete ? [] : [mth(leaves)];
  const k = split(n);
  return m <= k ? [...subproof(m, leaves.slice(0, k), complete), mth(leaves.slice(k))] : [...subproof(m - k, leaves.slice(k), false), mth(leaves.slice(0, k))];
};
const hex = T.toHex;

// Distinct leaves: with two equal leaves, swapping their indexes gives a proof that is
// correctly valid, and real log entries always differ (each names its own index).
const tree = fc.uniqueArray(fc.string({ maxLength: 12 }), { minLength: 1, maxLength: 40 });
const flip = (hx, at) => { const b = Buffer.from(hx, 'hex'); b[at % b.length] ^= 1 + (at % 255); return b.toString('hex'); };

test('inclusion proofs: every real proof verifies, every altered one fails', async () => {
  await fc.assert(fc.asyncProperty(tree, fc.nat(), fc.nat(), async (leaves, pick, at) => {
    const i = pick % leaves.length;
    const root = hex(mth(leaves));
    const proof = path(i, leaves).map(hex);
    const leaf = await T.leafHash(leaves[i]);
    assert.ok(await T.verifyInclusion(leaf, i, leaves.length, proof, root));
    assert.equal(await T.verifyInclusion(leaf, i, leaves.length, proof, flip(root, at)), false, 'wrong root accepted');
    if (proof.length) {
      const bad = proof.slice(); bad[at % bad.length] = flip(bad[at % bad.length], at);
      assert.equal(await T.verifyInclusion(leaf, i, leaves.length, bad, root), false, 'altered path accepted');
      assert.equal(await T.verifyInclusion(leaf, i, leaves.length, proof.slice(0, -1), root), false, 'shortened path accepted');
      assert.equal(await T.verifyInclusion(leaf, i, leaves.length, [...proof, proof[0]], root), false, 'lengthened path accepted');
    }
    const other = (i + 1 + (at % leaves.length)) % leaves.length;
    if (leaves[other] !== leaves[i]) assert.equal(await T.verifyInclusion(await T.leafHash(leaves[other]), i, leaves.length, proof, root), false, 'other leaf accepted');
    if (other !== i) assert.equal(await T.verifyInclusion(leaf, other, leaves.length, proof, root), false, 'other index accepted');
    assert.equal(await T.verifyInclusion(leaf, leaves.length, leaves.length, proof, root), false, 'index past the end accepted');
  }));
});

test('consistency proofs: every real proof verifies, every altered one fails', async () => {
  await fc.assert(fc.asyncProperty(tree, fc.nat(), fc.nat(), async (leaves, pick, at) => {
    const m = 1 + (pick % leaves.length);
    const n = leaves.length;
    const r1 = hex(mth(leaves.slice(0, m)));
    const r2 = hex(mth(leaves));
    const proof = m === n ? [] : subproof(m, leaves, true).map(hex);
    assert.ok(await T.verifyConsistency(m, n, r1, r2, proof));
    assert.equal(await T.verifyConsistency(m, n, flip(r1, at), r2, proof), false, 'wrong old root accepted');
    assert.equal(await T.verifyConsistency(m, n, r1, flip(r2, at), proof), false, 'wrong new root accepted');
    if (proof.length) {
      const bad = proof.slice(); bad[at % bad.length] = flip(bad[at % bad.length], at);
      assert.equal(await T.verifyConsistency(m, n, r1, r2, bad), false, 'altered proof accepted');
      assert.equal(await T.verifyConsistency(m, n, r1, r2, proof.slice(1)), false, 'shortened proof accepted');
    }
    // A log that rewrote any earlier entry cannot prove it only grew.
    if (m < n || m > 1) {
      const j = at % m;
      const forked = leaves.slice(); forked[j] = forked[j] + '!';
      const forkedProof = m === n ? [] : subproof(m, forked, true).map(hex);
      assert.equal(await T.verifyConsistency(m, n, r1, hex(mth(forked)), forkedProof), false, 'rewritten history accepted');
    }
  }));
});

test('proof verifiers never throw on arbitrary input', async () => {
  const hx = fc.uint8Array({ maxLength: 40 }).map((b) => Buffer.from(b).toString('hex'));
  await fc.assert(fc.asyncProperty(fc.integer({ min: -4, max: 70 }), fc.integer({ min: -4, max: 70 }), fc.array(hx, { maxLength: 8 }), hx, hx, async (a, b, proof, r1, r2) => {
    assert.equal(typeof await T.verifyInclusion(Buffer.from(r1, 'hex'), a, b, proof, r2), 'boolean');
    assert.equal(typeof await T.verifyConsistency(a, b, r1, r2, proof), 'boolean');
  }));
});

/* --------------------------------------------------------------- padding */

test('padding round-trips, hides length within a bucket, and rejects junk', () => {
  fc.assert(fc.property(fc.uint8Array({ maxLength: C.PAD_BUCKETS.at(-1) - 1 }), (data) => {
    const padded = C.pad(data);
    assert.ok(C.PAD_BUCKETS.includes(padded.length));
    assert.equal(padded.length, C.PAD_BUCKETS.find((b) => data.length + 1 <= b));
    assert.deepEqual(C.unpad(padded), data);
  }));
  assert.throws(() => C.pad(new Uint8Array(C.PAD_BUCKETS.at(-1))), /too large/);
  fc.assert(fc.property(fc.uint8Array({ maxLength: 300 }), (junk) => {
    try { C.unpad(junk); } catch (e) { assert.match(e.message, /Invalid padding/); }
  }));
});

/* ------------------------------------------------- envelopes and chunks */

const ids = fc.record({ cid: fc.integer({ min: 1, max: 1e9 }), epoch: fc.integer({ min: 0, max: 1e6 }), sender: fc.integer({ min: 1, max: 1e9 }), counter: fc.integer({ min: 1, max: 1e9 }) });
const payload = fc.record({ type: fc.constantFrom('text', 'file', 'reaction'), body: fc.string({ maxLength: 200 }) }, { noNullPrototype: true });

test('a v3 envelope opens only under the exact conversation, epoch, sender and counter', () => {
  const signer = sodium.crypto_sign_keypair();
  fc.assert(fc.property(payload, ids, fc.constantFrom('cid', 'epoch', 'sender', 'counter'), fc.integer({ min: 1, max: 1000 }), (p, id, field, delta) => {
    const key = C.random(32);
    const env = C.encryptMessage(p, key, id.cid, id.epoch, id.sender, id.counter, signer.privateKey);
    assert.deepEqual(C.decryptMessage(env.nonce, env.ciphertext, key, id.cid, id.epoch, id.sender, id.counter), p);
    assert.ok(C.verifySignature(id.cid, id.epoch, id.sender, id.counter, env.nonce, env.ciphertext, env.signature, signer.publicKey));
    const moved = { ...id, [field]: id[field] + delta };
    assert.throws(() => C.decryptMessage(env.nonce, env.ciphertext, key, moved.cid, moved.epoch, moved.sender, moved.counter));
    assert.equal(C.verifySignature(moved.cid, moved.epoch, moved.sender, moved.counter, env.nonce, env.ciphertext, env.signature, signer.publicKey), false);
    // A v3 envelope must not be accepted by the v2 path, which ignores the counter.
    assert.throws(() => C.decryptMessage(env.nonce, env.ciphertext, key, id.cid, id.epoch, id.sender, id.counter, 2));
  }));
});

test('any altered byte of an envelope is refused', () => {
  const signer = sodium.crypto_sign_keypair();
  fc.assert(fc.property(payload, ids, fc.nat(), fc.integer({ min: 1, max: 255 }), fc.constantFrom('nonce', 'ciphertext', 'signature'), (p, id, at, x, part) => {
    const key = C.random(32);
    const env = C.encryptMessage(p, key, id.cid, id.epoch, id.sender, id.counter, signer.privateKey);
    const bad = { ...env, [part]: env[part].slice() };
    bad[part][at % bad[part].length] ^= x;
    assert.equal(C.verifySignature(id.cid, id.epoch, id.sender, id.counter, bad.nonce, bad.ciphertext, bad.signature, signer.publicKey), false);
    if (part !== 'signature') assert.throws(() => C.decryptMessage(bad.nonce, bad.ciphertext, key, id.cid, id.epoch, id.sender, id.counter));
  }));
});

test('file chunks cannot be reordered, moved between files, or cut short', () => {
  const fileId = fc.stringMatching(/^[a-f0-9]{8,32}$/);
  fc.assert(fc.property(fc.uint8Array({ minLength: 1, maxLength: 64 }), fc.integer({ min: 1, max: 1e6 }), fileId, fileId, fc.integer({ min: 2, max: 50 }), fc.nat(), (bytes, cid, f1, f2, count, pick) => {
    const key = C.random(32);
    const index = pick % count;
    const sealed = C.sealChunk(bytes, key, cid, f1, index, count);
    assert.deepEqual(C.openChunk(sealed, key, cid, f1, index, count), bytes);
    assert.throws(() => C.openChunk(sealed, key, cid, f1, (index + 1) % count, count), undefined, 'reordered chunk opened');
    assert.throws(() => C.openChunk(sealed, key, cid, f1, index, count - 1 > index ? count - 1 : count + 1), undefined, 'truncated file accepted');
    assert.throws(() => C.openChunk(sealed, key, cid + 1, f1, index, count), undefined, 'chunk moved to another conversation');
    if (f1 !== f2) assert.throws(() => C.openChunk(sealed, key, cid, f2, index, count), undefined, 'chunk moved to another file');
  }));
});

/* --------------------------------------------------------- recovery codes */

test('recovery codes round-trip through their printed form and reject typos', () => {
  fc.assert(fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.nat(), (code, at) => {
    const printed = C.formatRecoveryCode(code);
    assert.deepEqual(C.parseRecoveryCode(printed), code);
    assert.deepEqual(C.parseRecoveryCode(printed.toLowerCase().replaceAll('-', ' ')), code);
    const chars = [...printed.replaceAll('-', '')];
    chars.splice(at % chars.length, 1);
    assert.throws(() => C.parseRecoveryCode(chars.join('')), undefined, 'a code with a missing character was accepted');
  }));
});

/* ------------------------------------------------- identity seal and keys */

test('a sealed identity opens only under its own wrap key and context', () => {
  const ctx = fc.string({ minLength: 1, maxLength: 30 });
  fc.assert(fc.property(ctx, ctx, (u1, u2) => {
    const id = C.newIdentity();
    const wrap = C.random(32);
    const blob = C.sealIdentity(id.boxSecret, id.signSecret, wrap, C.identityContext(u1));
    const back = C.openIdentity(blob, wrap, C.identityContext(u1));
    assert.deepEqual(back.boxSecret, id.boxSecret);
    assert.deepEqual(back.signSecret, id.signSecret);
    assert.throws(() => C.openIdentity(blob, C.random(32), C.identityContext(u1)));
    if (u1 !== u2) assert.throws(() => C.openIdentity(blob, wrap, C.identityContext(u2)), undefined, 'identity opened under another username');
  }), { numRuns: Math.min(runs, 50) });
});
