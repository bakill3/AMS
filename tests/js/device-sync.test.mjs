// Device-sync blobs (kept MLS history handed from one of an account's devices to
// another). The server stores and forwards them, so it must not be able to forge one,
// readdress one, use one to overwrite history a device already holds, or downgrade one
// from the post-quantum seal to X25519.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { C, PqSeal, account, real } from './pq-core.mjs';

const S = await import('../../public/assets/device-sync.js');

const alice = account();
const mallory = account();

const from = { row: 11, device_id: 'aa'.repeat(16) };
const to = { row: 12, device_id: 'bb'.repeat(16) };
const messages = { 101: { p: { v: 2, text: 'hello' }, s: 'alice' }, 102: { p: { v: 2, text: 'second' }, s: 'bob' } };

const item = (blob, overrides = {}) => ({ id: 1, from_device: from.row, conversation_id: 7, blob, ...overrides });
const classical = { classical: true };

// What clients wrote before the post-quantum seal (version 2): crypto_box_seal to the
// account box key, signed under the v2 label.
const body = (v, id = C.hex(C.random(16))) => C.utf8(JSON.stringify({ v, id, from, to, conversation_id: 7, created: Date.now(), messages }));
const signed = (label, json, signer) => C.concat(C.signDetached(C.concat(C.utf8(label), json), signer.signSecret), json);
const sealV2 = (identity, signer = identity) => C.b64(C.sealKey(signed('ams:device-sync:v2:', body(2), signer), identity.boxPublic));

test(`the test core is the real ams-core build (${real ? 'yes' : 'no: the committed wasm predates pq_seal, using a stand-in'})`, { skip: !real && 'wasm not rebuilt yet' }, () => {
  assert.ok(real);
});

test('a blob sealed and signed by the account opens on the device it was addressed to', () => {
  const blob = S.seal({ from, to, conversationId: 7, messages }, alice);
  assert.ok(PqSeal.labelledHybrid(C.unb64(blob)));
  const out = S.open(item(blob), to, alice);
  assert.equal(out.conversationId, 7);
  assert.equal(out.hybrid, true);
  assert.deepEqual(out.messages, messages);
  assert.match(out.id, /^[0-9a-f]{32}$/);
});

test('a version 2 blob (X25519 only) opens while classical blobs are allowed, and is refused otherwise', () => {
  const blob = sealV2(alice);
  const out = S.open(item(blob), to, alice, classical);
  assert.equal(out.hybrid, false);
  assert.deepEqual(out.messages, messages);
  assert.throws(() => S.open(item(blob), to, alice), (e) => e instanceof S.SyncRefused && /X25519 only/.test(e.message));
  assert.throws(() => S.open(item(blob), to, alice, { classical: false }), S.SyncRefused);
});

test('a blob labelled hybrid that is really a classical seal is refused, even where classical is allowed', () => {
  // The server prefixes the hybrid header to a box it sealed to the public box key.
  const fake = C.concat(C.utf8('AMS-PQ'), Uint8Array.of(1, 1), C.unb64(sealV2(alice)));
  assert.throws(() => S.open(item(C.b64(fake)), to, alice, classical), (e) => e instanceof S.SyncRefused && /labelled post-quantum/.test(e.message));
  // A real classical blob with the header cut off is just a broken classical blob.
  const raw = C.unb64(S.seal({ from, to, conversationId: 7, messages }, alice));
  assert.throws(() => S.open(item(C.b64(raw.slice(8))), to, alice, classical), S.SyncRefused);
});

test('a body cannot move between seals: v3 under X25519 and v2 under the hybrid seal are refused', () => {
  const v3inBox = C.b64(C.sealKey(signed('ams:device-sync:v3:', body(3), alice), alice.boxPublic));
  assert.throws(() => S.open(item(v3inBox), to, alice, classical), S.SyncRefused);
  const v2inPq = C.b64(PqSeal.seal(alice, PqSeal.PURPOSE.history, signed('ams:device-sync:v2:', body(2), alice)));
  assert.throws(() => S.open(item(v2inPq), to, alice, classical), S.SyncRefused);
  // The right label with the wrong version number inside is refused too.
  const v2label3 = C.b64(PqSeal.seal(alice, PqSeal.PURPOSE.history, signed('ams:device-sync:v3:', body(2), alice)));
  assert.throws(() => S.open(item(v2label3), to, alice), S.SyncRefused);
});

test('a hybrid blob sealed for a backup, or by another account, is refused', () => {
  const json = body(3);
  const asBackup = C.b64(PqSeal.seal(alice, PqSeal.PURPOSE.backup, signed('ams:device-sync:v3:', json, alice)));
  assert.throws(() => S.open(item(asBackup), to, alice), S.SyncRefused);
  const byMallory = S.seal({ from, to, conversationId: 7, messages }, mallory);
  assert.throws(() => S.open(item(byMallory), to, alice), S.SyncRefused);
});

test('an unsigned blob in the old format is not applied', () => {
  // What every client wrote before signing: the server (which knows the account box
  // key) can produce exactly this for any text and any sender name.
  const forged = C.b64(C.sealKey(C.utf8(JSON.stringify({ conversation_id: 7, messages: { 101: { p: { text: 'invented' }, s: 'bob' } } })), alice.boxPublic));
  assert.throws(() => S.open(item(forged), to, alice, classical), (e) => e instanceof S.SyncRefused && e.legacy === true);
  assert.throws(() => S.open(item(forged), to, alice), S.SyncRefused);
});

test('a blob signed by another account key is refused', () => {
  // Sealed to Alice's box key (public), signed by Mallory: well formed, wrong signer.
  assert.throws(() => S.open(item(sealV2(alice, mallory)), to, alice, classical), S.SyncRefused);
});

test('a blob with a bare signature over other bytes is refused', () => {
  const json = body(2);
  const sig = C.signDetached(json, alice.signSecret); // no domain label
  const forged = C.b64(C.sealKey(C.concat(sig, json), alice.boxPublic));
  assert.throws(() => S.open(item(forged), to, alice, classical), S.SyncRefused);
});

test('a blob readdressed to another device, conversation or sender is refused', () => {
  const blob = S.seal({ from, to, conversationId: 7, messages }, alice);
  assert.throws(() => S.open(item(blob), { row: 13, device_id: to.device_id }, alice), S.SyncRefused);
  assert.throws(() => S.open(item(blob), { row: to.row, device_id: 'dd'.repeat(16) }, alice), S.SyncRefused);
  assert.throws(() => S.open(item(blob, { conversation_id: 8 }), to, alice), S.SyncRefused);
  assert.throws(() => S.open(item(blob, { from_device: 99 }), to, alice), S.SyncRefused);
});

test('a flipped byte anywhere is refused', () => {
  for (const raw of [C.unb64(S.seal({ from, to, conversationId: 7, messages }, alice)), C.unb64(sealV2(alice))]) {
    for (const i of [0, 7, 40, raw.length >> 1, raw.length - 1]) {
      const bad = raw.slice();
      bad[i] ^= 1;
      assert.throws(() => S.open(item(C.b64(bad)), to, alice, classical), S.SyncRefused);
    }
  }
});

test('no classical fallback when sealing: without the core, seal throws', async () => {
  const fresh = await import(`../../public/assets/pq-seal.js?nocore=${Date.now()}`);
  assert.equal(fresh.ready(), false);
  assert.throws(() => fresh.seal(alice, fresh.PURPOSE.history, C.utf8('x')), /unavailable/);
});

function memoryStore(initial = {}) {
  const kept = new Map(Object.entries(initial).map(([k, v]) => [Number(k), v]));
  const seen = new Set();
  return {
    kept,
    seen,
    recall: (id) => kept.get(id) ?? null,
    remember: (id, p, c, s) => kept.set(id, { p, c, s }),
    expired: (p) => p.expired === true,
    seenBefore: (id) => seen.has(id),
    markSeen: (id) => seen.add(id),
  };
}

test('applying a blob never overwrites an entry the device already keeps', () => {
  const store = memoryStore({ 101: { p: { text: 'what I really read' }, c: 7, s: 'alice' } });
  const opened = S.open(item(S.seal({ from, to, conversationId: 7, messages }, alice)), to, alice);
  const added = S.apply(opened, store);
  assert.equal(added, 1);
  assert.deepEqual(store.kept.get(101), { p: { text: 'what I really read' }, c: 7, s: 'alice' });
  assert.deepEqual(store.kept.get(102), { p: { v: 2, text: 'second' }, c: 7, s: 'bob' });
});

test('expired entries, malformed entries and a replayed blob are skipped', () => {
  const store = memoryStore();
  const odd = { 103: { p: { text: 'gone', expired: true }, s: 'alice' }, abc: { p: { text: 'x' } }, 104: { p: 'not an object' }, 105: null };
  const opened = S.open(item(S.seal({ from, to, conversationId: 7, messages: { ...messages, ...odd } }, alice)), to, alice);
  assert.equal(S.apply(opened, store), 2);
  assert.deepEqual([...store.kept.keys()].sort(), [101, 102]);
  // A message that disappeared after the first apply must not come back from a replay.
  store.kept.delete(101);
  assert.equal(S.apply(opened, store), 0);
  assert.equal(store.kept.has(101), false);
});
