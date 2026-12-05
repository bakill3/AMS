// Device-sync blobs (kept MLS history handed from one of an account's devices to
// another). The server stores and forwards them, so it must not be able to forge one,
// readdress one, or use one to overwrite history a device already holds.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInThisContext } from 'node:vm';

// libsodium.js is loaded the way the page loads it (see properties.test.mjs).
const vendor = new URL('../../public/assets/vendor/', import.meta.url);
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
const S = await import('../../public/assets/device-sync.js');
await C.ready();

const account = () => {
  const { boxPublic, boxSecret, signPublic, signSecret } = C.newIdentity();
  return { boxPublic, boxSecret, signPublic, signSecret };
};
const alice = account();
const mallory = account();

const from = { row: 11, device_id: 'aa'.repeat(16) };
const to = { row: 12, device_id: 'bb'.repeat(16) };
const messages = { 101: { p: { v: 2, text: 'hello' }, s: 'alice' }, 102: { p: { v: 2, text: 'second' }, s: 'bob' } };

const item = (blob, overrides = {}) => ({ id: 1, from_device: from.row, conversation_id: 7, blob, ...overrides });

test('a blob sealed and signed by the account opens on the device it was addressed to', () => {
  const blob = S.seal({ from, to, conversationId: 7, messages }, alice);
  const out = S.open(item(blob), to, alice);
  assert.equal(out.conversationId, 7);
  assert.deepEqual(out.messages, messages);
  assert.match(out.id, /^[0-9a-f]{32}$/);
});

test('an unsigned blob in the old format is not applied', () => {
  // What every client wrote before signing: the server (which knows the account box
  // key) can produce exactly this for any text and any sender name.
  const forged = C.b64(C.sealKey(C.utf8(JSON.stringify({ conversation_id: 7, messages: { 101: { p: { text: 'invented' }, s: 'bob' } } })), alice.boxPublic));
  assert.throws(() => S.open(item(forged), to, alice), (e) => e instanceof S.SyncRefused && e.legacy === true);
});

test('a blob signed by another account key is refused', () => {
  // Sealed to Alice's box key (public), signed by Mallory: well formed, wrong signer.
  const forged = S.seal({ from, to, conversationId: 7, messages }, { ...mallory, boxPublic: alice.boxPublic });
  assert.throws(() => S.open(item(forged), to, alice), S.SyncRefused);
});

test('a blob with a bare signature over other bytes is refused', () => {
  const json = C.utf8(JSON.stringify({ v: 2, id: 'cc'.repeat(16), from, to, conversation_id: 7, created: Date.now(), messages }));
  const sig = C.signDetached(json, alice.signSecret); // no domain label
  const forged = C.b64(C.sealKey(C.concat(sig, json), alice.boxPublic));
  assert.throws(() => S.open(item(forged), to, alice), S.SyncRefused);
});

test('a blob readdressed to another device, conversation or sender is refused', () => {
  const blob = S.seal({ from, to, conversationId: 7, messages }, alice);
  assert.throws(() => S.open(item(blob), { row: 13, device_id: to.device_id }, alice), S.SyncRefused);
  assert.throws(() => S.open(item(blob), { row: to.row, device_id: 'dd'.repeat(16) }, alice), S.SyncRefused);
  assert.throws(() => S.open(item(blob, { conversation_id: 8 }), to, alice), S.SyncRefused);
  assert.throws(() => S.open(item(blob, { from_device: 99 }), to, alice), S.SyncRefused);
});

test('a flipped byte anywhere is refused', () => {
  const raw = C.unb64(S.seal({ from, to, conversationId: 7, messages }, alice));
  for (const i of [0, 40, raw.length - 1]) {
    const bad = raw.slice();
    bad[i] ^= 1;
    assert.throws(() => S.open(item(C.b64(bad)), to, alice), S.SyncRefused);
  }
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
