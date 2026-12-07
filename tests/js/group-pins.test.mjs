// Conversation-to-group pinning (public/assets/group-pins.js): the server's record
// names the MLS group a conversation runs on; this device pins the first one it holds
// and refuses a server-chosen switch, while letting a verified re-keying through. Bound
// groups must also carry the record's conversation uid and host.

import { test } from 'node:test';
import assert from 'node:assert/strict';

const P = await import('../../public/assets/group-pins.js');

const leaf = (index, identity, signatureKey = `sk:${identity}`) => ({ index, identity, signatureKey });

// What this device's MLS client holds: group id -> leaves, and group id -> binding.
function device(groups, bindings = {}, host = 'here.example') {
  return { holds: (g) => g in groups, membersOf: (g) => groups[g] ?? null, bindingOf: (g) => bindings[g] ?? null, host };
}

const A = 'a'.repeat(32);
const B = 'b'.repeat(32);
const N = 'c'.repeat(32);
const alice = 'alice/dev1';
const bob = 'bob/dev2';
const carol = 'carol/dev3';
const mallory = 'mallory/dev9';
const U1 = '1'.repeat(32);
const U2 = '2'.repeat(32);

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
    // Bob re-keyed: his device created the new group and added everyone else, bound to
    // the uid the server now keeps for the conversation.
    [N]: [leaf(0, bob), leaf(1, alice), leaf(2, carol)],
  }, { [N]: { uid: U1, host: 'here.example' } });
  P.judge(pins, 7, A, env);
  assert.deepEqual(P.judge(pins, 7, N, env, { conversation_uid: U1 }), { ok: true, changed: true });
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

// Conversation bindings.

const rec = (uid, origin = null) => ({ conversation_uid: uid, origin_host: origin });

test('a bound group whose uid and host match the record is pinned with its uid', () => {
  const pins = P.empty('me');
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] }, { [A]: { uid: U1, host: 'here.example' } });
  assert.deepEqual(P.judge(pins, 7, A, env, rec(U1)), { ok: true, changed: true });
  assert.equal(pins.uidOf['7'], `|${U1}`);
  assert.deepEqual(P.judge(pins, 7, A, env, rec(U1)), { ok: true, changed: false });
});

test('a group bound to another conversation is refused on first contact and not pinned', () => {
  const pins = P.empty('me');
  // The server delivers the Welcome of conversation U1's group under conversation 8 (uid U2).
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] }, { [A]: { uid: U1, host: 'here.example' } });
  const r = P.judge(pins, 8, A, env, rec(U2));
  assert.equal(r.ok, false);
  assert.match(r.problem, /bound to another conversation/);
  assert.equal(pins.byGroup[A], undefined, 'nothing was pinned');
  // The true record still works afterwards.
  assert.equal(P.judge(pins, 7, A, env, rec(U1)).ok, true);
});

test('an unbound group is refused for a record that has a uid', () => {
  const pins = P.empty('me');
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] });
  const r = P.judge(pins, 7, A, env, rec(U1));
  assert.equal(r.ok, false);
  assert.match(r.problem, /carries no conversation binding/);
});

test('a bound group is refused for a record without a uid (the server cannot strip it)', () => {
  const pins = P.empty('me');
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] }, { [A]: { uid: U1, host: 'here.example' } });
  const r = P.judge(pins, 7, A, env, rec(null));
  assert.equal(r.ok, false);
  assert.match(r.problem, /record names none/);
});

test('an unbound group with a record without a uid is accepted, as before the binding', () => {
  const pins = P.empty('me');
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] });
  assert.deepEqual(P.judge(pins, 7, A, env, rec(null)), { ok: true, changed: true });
  assert.equal(pins.uidOf['7'], undefined);
});

test('a uid once pinned cannot be dropped or changed by later records', () => {
  const pins = P.empty('me');
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] }, { [A]: { uid: U1, host: 'here.example' } });
  P.judge(pins, 7, A, env, rec(U1));
  // A legacy-looking record for the same conversation, naming an unbound group it holds.
  const legacy = device({ [A]: [leaf(0, alice), leaf(1, bob)], [B]: [leaf(0, alice), leaf(1, bob)] }, { [A]: { uid: U1, host: 'here.example' } });
  const r = P.judge(pins, 7, B, legacy, rec(null));
  assert.equal(r.ok, false);
  assert.match(r.problem, /dropped the conversation uid/);
});

test('one uid cannot be given to two conversations', () => {
  const pins = P.empty('me');
  const env = device(
    { [A]: [leaf(0, alice), leaf(1, bob)], [B]: [leaf(0, alice), leaf(1, bob)] },
    { [A]: { uid: U1, host: 'here.example' }, [B]: { uid: U1, host: 'here.example' } },
  );
  P.judge(pins, 7, A, env, rec(U1));
  const r = P.judge(pins, 8, B, env, rec(U1));
  assert.equal(r.ok, false);
  assert.match(r.problem, /uid of another conversation/);
});

test('the host must be the origin server for a federated record and this server otherwise', () => {
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] }, { [A]: { uid: U1, host: 'there.example' } });
  assert.equal(P.judge(P.empty('me'), 7, A, env, rec(U1, 'there.example')).ok, true);
  assert.equal(P.judge(P.empty('me'), 7, A, env, rec(U1, 'elsewhere.example')).ok, false);
  const r = P.judge(P.empty('me'), 7, A, env, rec(U1));
  assert.equal(r.ok, false);
  assert.match(r.problem, /on there\.example, not on here\.example/);
  // A group made while this server had no federation host is bound to the empty host.
  const early = device({ [A]: [leaf(0, alice), leaf(1, bob)] }, { [A]: { uid: U1, host: '' } });
  assert.equal(P.judge(P.empty('me'), 7, A, early, rec(U1)).ok, true);
  assert.equal(P.judge(P.empty('me'), 7, A, early, rec(U1, 'there.example')).ok, false);
});

test('a malformed binding is refused', () => {
  const env = device({ [A]: [leaf(0, alice), leaf(1, bob)] });
  env.bindingOf = () => { throw new Error('malformed'); };
  const r = P.judge(P.empty('me'), 7, A, env, rec(U1));
  assert.equal(r.ok, false);
  assert.match(r.problem, /cannot be read/);
});

test('a re-keying keeps the binding: a new group bound elsewhere or unbound is refused', () => {
  const groups = { [A]: [leaf(0, alice), leaf(1, bob)], [N]: [leaf(0, bob), leaf(1, alice)] };
  const old = { uid: U1, host: 'here.example' };
  const ok = device(groups, { [A]: old, [N]: old });
  const pins = P.empty('me');
  P.judge(pins, 7, A, ok, rec(U1));
  assert.deepEqual(P.judge(pins, 7, N, ok, rec(U1)), { ok: true, changed: true });

  const unbound = P.empty('me');
  P.judge(unbound, 7, A, device(groups, { [A]: old }), rec(U1));
  // The server would also have to drop the uid from the record; either way it is refused.
  assert.equal(P.judge(unbound, 7, N, device(groups, { [A]: old }), rec(U1)).ok, false);
  assert.equal(P.judge(unbound, 7, N, device(groups, { [A]: old }), rec(null)).ok, false);

  const moved = P.empty('me');
  P.judge(moved, 7, A, device(groups, { [A]: old, [N]: { uid: U2, host: 'here.example' } }), rec(U1));
  const r = P.judge(moved, 7, N, device(groups, { [A]: old, [N]: { uid: U2, host: 'here.example' } }), rec(U2));
  assert.equal(r.ok, false);
  assert.match(r.problem, /changed the conversation uid/);
  assert.match(P.verifiedMigration(A, N, (g) => groups[g], (g) => ({ [A]: old, [N]: { uid: U2, host: 'here.example' } })[g]), /bound to another conversation than the old one/);
});

test('a legacy conversation re-keyed onto a bound group takes the uid from then on', () => {
  const groups = { [A]: [leaf(0, alice), leaf(1, bob)], [N]: [leaf(0, bob), leaf(1, alice)] };
  const env = device(groups, { [N]: { uid: U1, host: 'here.example' } });
  const pins = P.empty('me');
  P.judge(pins, 7, A, env, rec(null));
  assert.deepEqual(P.judge(pins, 7, N, env, rec(U1)), { ok: true, changed: true });
  assert.equal(pins.uidOf['7'], `|${U1}`);
  // Going back to the unbound group, or to a record without the uid, is refused.
  assert.equal(P.judge(pins, 7, A, env, rec(null)).ok, false);
});

test('pins saved before uids existed are read with empty uid maps', () => {
  const old = JSON.stringify({ v: 1, device: 'dev-1', byConv: { 7: A }, byGroup: { [A]: 7 } });
  const pins = P.parse(old, 'dev-1');
  assert.deepEqual(pins.uidOf, {});
  assert.deepEqual(pins.byUid, {});
  assert.equal(pins.byConv['7'], A);
});
