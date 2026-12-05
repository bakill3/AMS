// Conversation-to-group pinning (public/assets/group-pins.js): the server's record
// names the MLS group a conversation runs on; this device pins the first one it holds
// and refuses a server-chosen switch, while letting a verified re-keying through.

import { test } from 'node:test';
import assert from 'node:assert/strict';

const P = await import('../../public/assets/group-pins.js');

const leaf = (index, identity, signatureKey = `sk:${identity}`) => ({ index, identity, signatureKey });

// What this device's MLS client holds: group id -> leaves.
function device(groups) {
  return { holds: (g) => g in groups, membersOf: (g) => groups[g] ?? null };
}

const A = 'a'.repeat(32);
const B = 'b'.repeat(32);
const N = 'c'.repeat(32);
const alice = 'alice/dev1';
const bob = 'bob/dev2';
const carol = 'carol/dev3';
const mallory = 'mallory/dev9';

test('the first group held for a conversation is pinned', () => {
  const pins = P.empty('me');
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] });
  assert.deepEqual(P.judge(pins, 7, A, env), { ok: true, changed: true });
  assert.deepEqual(P.judge(pins, 7, A, env), { ok: true, changed: false });
  assert.equal(pins.byConv['7'], A);
  assert.equal(pins.byGroup[A], 7);
});

test('a conversation whose record later names another held group is refused', () => {
  const pins = P.empty('me');
  // Two unrelated groups this device is in, e.g. a private chat and a group with others.
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)], [B]: [leaf(0, carol), leaf(1, bob)] });
  P.judge(pins, 7, A, env);
  const r = P.judge(pins, 7, B, env);
  assert.equal(r.ok, false);
  assert.match(r.problem, /different MLS group/);
  assert.equal(pins.byConv['7'], A, 'the pin is not moved');
});

test('a group pinned to one conversation is refused for another', () => {
  const pins = P.empty('me');
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] });
  P.judge(pins, 7, A, env);
  const r = P.judge(pins, 8, A, env);
  assert.equal(r.ok, false);
  assert.match(r.problem, /belongs to another conversation/);
  assert.equal(pins.byConv['8'], undefined);
});

test('a verified re-keying onto a fresh group moves the pin, and the old group stays bound', () => {
  const pins = P.empty('me');
  const env = device({
    [A]: [leaf(0, alice), leaf(1, bob), leaf(2, carol)],
    // Bob re-keyed: his device created the new group and added everyone else.
    [N]: [leaf(0, bob), leaf(1, alice), leaf(2, carol)],
  });
  P.judge(pins, 7, A, env);
  assert.deepEqual(P.judge(pins, 7, N, env), { ok: true, changed: true });
  assert.equal(pins.byConv['7'], N);
  assert.equal(pins.byGroup[A], 7, 'the old group cannot be reattached to another conversation');
  assert.equal(P.judge(pins, 9, A, env).ok, false);
});

test('a switch to a group created by a device outside the old group is refused', () => {
  const pins = P.empty('me');
  const env = device({
    [A]: [leaf(0, alice), leaf(1, bob)],
    [N]: [leaf(0, carol), leaf(1, alice), leaf(2, bob)],
  });
  P.judge(pins, 7, A, env);
  const r = P.judge(pins, 7, N, env);
  assert.equal(r.ok, false);
  assert.match(r.problem, /not created by a device of the old one/);
});

test('a creator with the right name but another signature key is refused', () => {
  const pins = P.empty('me');
  const env = device({
    [A]: [leaf(0, alice), leaf(1, bob)],
    [N]: [leaf(0, bob, 'sk:forged'), leaf(1, alice)],
  });
  P.judge(pins, 7, A, env);
  assert.equal(P.judge(pins, 7, N, env).ok, false);
});

test('a re-keying that brings in someone new is refused', () => {
  const pins = P.empty('me');
  const env = device({
    [A]: [leaf(0, alice), leaf(1, bob)],
    [N]: [leaf(0, bob), leaf(1, alice), leaf(2, mallory)],
  });
  P.judge(pins, 7, A, env);
  const r = P.judge(pins, 7, N, env);
  assert.equal(r.ok, false);
  assert.match(r.problem, /mallory/);
});

test('a migration onto a group already pinned elsewhere is refused', () => {
  const pins = P.empty('me');
  const env = device({
    [A]: [leaf(0, alice), leaf(1, bob)],
    [B]: [leaf(0, bob), leaf(1, alice)],
  });
  P.judge(pins, 7, A, env);
  P.judge(pins, 8, B, env);
  // Same people, created by a member: would pass as a migration, but B is conversation 8's.
  assert.equal(P.judge(pins, 7, B, env).ok, false);
});

test('a record naming a group this device is not in is left for later', () => {
  const pins = P.empty('me');
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] });
  P.judge(pins, 7, A, env);
  assert.deepEqual(P.judge(pins, 7, N, env), { ok: true, changed: false });
  assert.equal(pins.byConv['7'], A);
  assert.deepEqual(P.judge(pins, 7, null, env), { ok: true, changed: false });
});

test('stored pins survive a round trip and are dropped for another device registration', () => {
  const pins = P.pin(P.empty('dev-1'), 7, A);
  const raw = JSON.stringify(pins);
  assert.deepEqual(P.parse(raw, 'dev-1'), pins);
  assert.deepEqual(P.parse(raw, 'dev-2'), P.empty('dev-2'));
  assert.deepEqual(P.parse('not json', 'dev-1'), P.empty('dev-1'));
  assert.deepEqual(P.parse(null, 'dev-1'), P.empty('dev-1'));
});
