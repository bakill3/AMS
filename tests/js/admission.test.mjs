// Tests for public/assets/admission.js: which MLS leaves a commit may add (internal review
// finding 2). The server's device ledger and remote lists are attacker-controlled input
// here; the transparency log result is what the client verified itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInThisContext } from 'node:vm';

const vendor = new URL('../../public/assets/vendor/', import.meta.url);
globalThis.window = globalThis;
const nodeProcess = globalThis.process;
globalThis.process = undefined; // keeps libsodium.js on its browser path (see properties.test.mjs)
try {
  runInThisContext(readFileSync(new URL('libsodium.js', vendor), 'utf8'));
  runInThisContext(readFileSync(new URL('libsodium-wrappers.js', vendor), 'utf8'));
} finally {
  globalThis.process = nodeProcess;
}
const C = await import('../../public/assets/crypto.js');
const A = await import('../../public/assets/admission.js');
await C.ready();

const verify = (sig, statement, key) => C.verifyDetached(C.unb64(sig), C.utf8(statement), C.unb64(key));

/** An account with one logged identity key and some logged devices. */
function account(id, username) {
  const identity = window.sodium.crypto_sign_keypair();
  const devices = [];
  const add = (deviceId) => {
    const mls = C.b64(window.sodium.crypto_sign_keypair().publicKey);
    const sig = C.b64(C.signDetached(C.utf8(A.bindingStatement(id, deviceId, mls)), identity.privateKey));
    devices.push({ deviceId, mls, sig });
    return { user_id: id, device_id: deviceId, mls_signature_public: mls, registration_signature: sig };
  };
  return { id, username, identity, devices, add };
}

function logOf(...accounts) {
  const keys = new Map();
  const devices = new Map();
  for (const a of accounts) {
    keys.set(a.id, [{ sign: C.b64(a.identity.publicKey), box: '', username: a.username, index: 0 }]);
    devices.set(a.id, a.devices.map((d) => ({ deviceId: d.deviceId, mlsSign: d.mls, username: a.username, index: 1 })));
  }
  return { keys, devices };
}

const at = (c, log, epoch, proofs = new Map()) => A.leavesAt(A.candidates(c, log, proofs, verify).candidates, epoch);
const names = (leaves) => leaves.map((l) => l.identity).sort();

test('a logged, signed device in the ledger is admitted for the epochs it was in the tree', () => {
  const alice = account(1, 'alice');
  const bob = account(2, 'bob');
  const a1 = alice.add('a'.repeat(32));
  const b1 = bob.add('b'.repeat(32));
  const c = { current_epoch: 9, device_ledger: [{ ...a1, joined_epoch: 1, removed_epoch: null }, { ...b1, joined_epoch: 3, removed_epoch: 6 }] };
  const log = logOf(alice, bob);
  assert.deepEqual(names(at(c, log, 2)), [`alice/${'a'.repeat(32)}`]);
  assert.deepEqual(names(at(c, log, 3)), [`alice/${'a'.repeat(32)}`, `bob/${'b'.repeat(32)}`].sort());
  assert.deepEqual(names(at(c, log, 5)).length, 2);
  assert.deepEqual(names(at(c, log, 6)), [`alice/${'a'.repeat(32)}`], 'removed at epoch 6');
  const leaf = at(c, log, 3).find((l) => l.identity.startsWith('bob/'));
  assert.equal(leaf.signatureKey, b1.mls_signature_public, 'the key is the one the log binds');
});

test('a ledger row the server invented or altered is not admitted', () => {
  const alice = account(1, 'alice');
  const mallory = account(3, 'mallory');
  const real = alice.add('a'.repeat(32));
  const log = logOf(alice, mallory);
  const other = C.b64(window.sodium.crypto_sign_keypair().publicKey);
  const rows = [
    // Not in the log at all.
    { user_id: 1, device_id: 'f'.repeat(32), mls_signature_public: other, registration_signature: real.registration_signature },
    // In the log, but the ledger names another key.
    { ...real, mls_signature_public: other },
    // Right key, signature by someone else.
    { ...real, registration_signature: C.b64(C.signDetached(C.utf8(A.bindingStatement(1, real.device_id, real.mls_signature_public)), mallory.identity.privateKey)) },
    // Right key, no signature.
    { ...real, registration_signature: '' },
  ];
  for (const row of rows) {
    const c = { current_epoch: 2, device_ledger: [{ ...row, joined_epoch: 1, removed_epoch: null }] };
    assert.deepEqual(at(c, log, 2), [], JSON.stringify(row));
  }
});

test('an account with two identity keys in the log admits nothing', () => {
  const alice = account(1, 'alice');
  const row = alice.add('a'.repeat(32));
  const log = logOf(alice);
  log.keys.get(1).push({ sign: C.b64(window.sodium.crypto_sign_keypair().publicKey), box: '', username: 'alice', index: 5 });
  const c = { current_epoch: 2, device_ledger: [{ ...row, joined_epoch: 1, removed_epoch: null }] };
  const { candidates, skipped } = A.candidates(c, log, new Map(), verify);
  assert.deepEqual(candidates, []);
  assert.match(skipped[0], /2 identity keys/);
});

test('the username comes from the log, never from the ledger', () => {
  const alice = account(1, 'alice');
  const row = alice.add('a'.repeat(32));
  const log = logOf(alice);
  const c = { current_epoch: 2, device_ledger: [{ ...row, username: 'bob', joined_epoch: 1, removed_epoch: null }] };
  assert.deepEqual(names(at(c, log, 2)), [`alice/${'a'.repeat(32)}`]);
  // A device logged under a different username than the account's identity entry is refused.
  log.devices.get(1)[0].username = 'bob';
  assert.deepEqual(at(c, log, 2), []);
});

test('without a verified log no local device is admitted', () => {
  const alice = account(1, 'alice');
  const c = { current_epoch: 2, device_ledger: [{ ...alice.add('a'.repeat(32)), joined_epoch: 1, removed_epoch: null }] };
  assert.deepEqual(at(c, null, 2), []);
});

test('remote devices: listed ones at any epoch, proven but unlisted ones only before the current epoch', () => {
  const key = (n) => C.b64(new Uint8Array(32).fill(n));
  const c = { current_epoch: 7, members: [{ id: 'bob@peer.example', remote: true, devices: ['p1'] }] };
  const proofs = new Map([['bob@peer.example', { devices: [{ device_id: 'p1', mls_signature_public: key(1) }, { device_id: 'p2', mls_signature_public: key(2) }] }]]);
  const now = names(at(c, null, 7, proofs));
  assert.deepEqual(now, ['bob/p1', 'bob@peer.example/p1']);
  assert.deepEqual(names(at(c, null, 6, proofs)), ['bob/p1', 'bob/p2', 'bob@peer.example/p1', 'bob@peer.example/p2']);
  // A device the home server's log does not prove is never admitted, listed or not.
  c.members[0].devices.push('p3');
  assert.ok(!names(at(c, null, 7, proofs)).some((n) => n.endsWith('/p3')));
  // Nobody looked up: nothing admitted.
  assert.deepEqual(at(c, null, 7, new Map()), []);
});

test('unadmitted() names tree leaves that are not admitted, including a right name with the wrong key', () => {
  const alice = account(1, 'alice');
  const row = alice.add('a'.repeat(32));
  const log = logOf(alice);
  const c = { current_epoch: 2, device_ledger: [{ ...row, joined_epoch: 1, removed_epoch: null }] };
  const list = A.candidates(c, log, new Map(), verify).candidates;
  const good = { index: 0, identity: `alice/${'a'.repeat(32)}`, signatureKey: row.mls_signature_public };
  const impostor = { index: 1, identity: `alice/${'a'.repeat(32)}`, signatureKey: C.b64(new Uint8Array(32).fill(9)) };
  const hidden = { index: 2, identity: 'eve/x', signatureKey: C.b64(new Uint8Array(32).fill(8)) };
  assert.deepEqual(A.unadmitted([good, impostor, hidden], list, 2), [impostor, hidden]);
  assert.deepEqual(A.unadmitted([good], list, 2), []);
});

// Attribution (internal review 2, finding 2). The cases follow the review's probe: device
// ids are client-chosen and unique only per account, and a stale remote leaf must never
// turn into the local account with the same name.
const D = 'd'.repeat(32);
const key = (n) => C.b64(new Uint8Array(32).fill(n));
const from = (list, identity, signatureKey, epoch) => A.attribute(list, { identity, signatureKey }, epoch);

test('a sender is the candidate matching its whole credential and key, not its device id', () => {
  // Local mallory registers a device whose id equals dave@honest's device id.
  const mallory = account(3, 'mallory');
  const row = mallory.add(D);
  const c = {
    current_epoch: 3,
    device_ledger: [{ ...row, joined_epoch: 1, removed_epoch: null }],
    remote_members: [{ address: 'dave@honest.example', devices: [D] }, { address: 'carol@evil.example', devices: [D] }],
  };
  // carol@evil's server logs dave's device id under carol, with carol's own key.
  const proofs = new Map([
    ['dave@honest.example', { devices: [{ device_id: D, mls_signature_public: key(1) }] }],
    ['carol@evil.example', { devices: [{ device_id: D, mls_signature_public: key(2) }] }],
  ]);
  const list = A.candidates(c, logOf(mallory), proofs, verify).candidates;

  assert.deepEqual(from(list, `mallory/${D}`, row.mls_signature_public, 3), { name: 'mallory', userId: 3, remote: false });
  assert.deepEqual(from(list, `carol/${D}`, key(2), 3), { name: 'carol@evil.example', userId: 'carol@evil.example', remote: true });
  assert.deepEqual(from(list, `carol@evil.example/${D}`, key(2), 3)?.name, 'carol@evil.example');
  assert.deepEqual(from(list, `dave/${D}`, key(1), 3)?.name, 'dave@honest.example');
  // Right credential, someone else's key; right key, someone else's name.
  assert.equal(from(list, `dave/${D}`, key(2), 3), null);
  assert.equal(from(list, `dave@honest.example/${D}`, row.mls_signature_public, 3), null);
  assert.equal(from(list, `carol/${D}`, key(1), 3), null);
});

test('a remote-only leaf is never attributed to the local account with the same name', () => {
  const X = 'a'.repeat(32);
  const Y = 'b'.repeat(32);
  const alice = account(1, 'alice');
  const row = alice.add(Y);
  // alice@evil lists only Y; its log also proves X.
  const c = (current) => ({ current_epoch: current, device_ledger: [{ ...row, joined_epoch: 1, removed_epoch: null }], remote_members: [{ address: 'alice@evil.example', devices: [Y] }] });
  const proofs = new Map([['alice@evil.example', { devices: [{ device_id: X, mls_signature_public: key(5) }, { device_id: Y, mls_signature_public: key(6) }] }]]);
  const list = (current) => A.candidates(c(current), logOf(alice), proofs, verify).candidates;

  // Catching up on an earlier epoch: the unlisted device is alice@evil's, never local alice.
  assert.deepEqual(from(list(6), `alice/${X}`, key(5), 5), { name: 'alice@evil.example', userId: 'alice@evil.example', remote: true });
  // At the current epoch it is not admitted, so it is nobody.
  assert.equal(from(list(6), `alice/${X}`, key(5), 6), null);
  // A leaf no candidate matches is nobody, whatever its credential says.
  assert.equal(from(list(6), `alice/${'f'.repeat(32)}`, key(7), 6), null);
  assert.equal(from(list(6), 'admin/x', key(7), 6), null);
  // Local alice's own device is still hers.
  assert.equal(from(list(6), `alice/${Y}`, row.mls_signature_public, 6)?.name, 'alice');
});

test('a credential and key that match two different people are attributed to neither', () => {
  // A server logs a copy of local carol's device key for its own carol@evil.example.
  const carol = account(4, 'carol');
  const row = carol.add(D);
  const c = { current_epoch: 2, device_ledger: [{ ...row, joined_epoch: 1, removed_epoch: null }], remote_members: [{ address: 'carol@evil.example', devices: [D] }] };
  const proofs = new Map([['carol@evil.example', { devices: [{ device_id: D, mls_signature_public: row.mls_signature_public }] }]]);
  const list = A.candidates(c, logOf(carol), proofs, verify).candidates;
  assert.equal(from(list, `carol/${D}`, row.mls_signature_public, 2), null);
  // Without the copy, carol's leaf is hers.
  assert.equal(from(A.candidates(c, logOf(carol), new Map(), verify).candidates, `carol/${D}`, row.mls_signature_public, 2)?.name, 'carol');
});

test('a removed device is attributed only for the epochs it was in the tree', () => {
  const bob = account(2, 'bob');
  const row = bob.add('b'.repeat(32));
  const c = { current_epoch: 9, device_ledger: [{ ...row, joined_epoch: 3, removed_epoch: 6 }] };
  const list = A.candidates(c, logOf(bob), new Map(), verify).candidates;
  assert.equal(from(list, `bob/${'b'.repeat(32)}`, row.mls_signature_public, 5)?.name, 'bob');
  assert.equal(from(list, `bob/${'b'.repeat(32)}`, row.mls_signature_public, 6), null);
  assert.equal(from(list, `bob/${'b'.repeat(32)}`, row.mls_signature_public, 2), null);
  assert.equal(A.attribute(list, null, 5), null);
});
