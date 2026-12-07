// The thread model decides who may edit, delete, pin and vote on a message, so its rules
// are checked here directly, including that the result does not depend on the order in
// which the server delivers control messages.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as M from '../../public/assets/thread-model.js';

let nextId = 1;
const msg = (sender, payload) => ({ id: nextId++, sender_id: sender, payload });
const shown = (t, m) => { if (!M.absorb(t, m)) { t.messages.push(m); M.indexMessage(t, m); } };

function* permutations(xs) {
  if (xs.length <= 1) { yield xs; return; }
  for (let i = 0; i < xs.length; i++) for (const rest of permutations([...xs.slice(0, i), ...xs.slice(i + 1)])) yield [xs[i], ...rest];
}

// Everything that can be observed about a message after control messages are applied.
const observe = (t, pid) => {
  const m = t.byPid.get(pid);
  const flat = (map) => JSON.stringify([...(map ?? [])].map(([k, v]) => [k, v instanceof Map ? [...v].sort() : v]).sort());
  return JSON.stringify({ text: m.payload.text, deleted: !!m.deleted, reactions: flat(m.reactions), votes: flat(m.votes), pin: t.pins.get(pid) ?? null });
};

test('only the author can edit or delete a message', () => {
  const t = M.newThread();
  const original = msg(1, { id: 'a', text: 'hello' });
  shown(t, original);
  shown(t, msg(2, { edit: { of: 'a' }, text: 'forged' }));
  shown(t, msg(2, { del: { of: 'a' } }));
  assert.equal(original.payload.text, 'hello');
  assert.ok(!original.deleted);
  shown(t, msg(1, { edit: { of: 'a' }, text: 'edited' }));
  assert.equal(original.payload.text, 'edited');
  shown(t, msg(1, { del: { of: 'a' } }));
  assert.ok(original.deleted);
  assert.equal(original.payload.text, '');
  shown(t, msg(1, { edit: { of: 'a' }, text: 'back from the dead' }));
  assert.equal(original.payload.text, '', 'a deleted message cannot be edited back');
});

test('a sealed message with no sender cannot be edited by another sealed message', () => {
  const t = M.newThread();
  const original = { id: nextId++, sender_id: null, sender_name: null, payload: { id: 's', text: 'sealed' } };
  shown(t, original);
  shown(t, { id: nextId++, sender_id: null, sender_name: null, payload: { edit: { of: 's' }, text: 'changed' } });
  assert.equal(original.payload.text, 'sealed');
});

test('control messages that arrive before their target are applied when it arrives', () => {
  const t = M.newThread();
  shown(t, msg(2, { react: { to: 'b', emoji: '👍' } }));
  assert.equal(t.messages.length, 0);
  shown(t, msg(1, { id: 'b', text: 'late' }));
  assert.deepEqual(M.reactionCounts(t.byPid.get('b'), 2), [{ emoji: '👍', count: 1, mine: true }]);
});

test('unknown reactions and malformed ballots change nothing', () => {
  const t = M.newThread();
  shown(t, msg(1, { id: 'p', poll: { q: 'Lunch?', options: ['soup', 'salad'] } }));
  shown(t, msg(2, { react: { to: 'p', emoji: '💩' } }));
  for (const choices of [[2], [-1], [0, 0], [0, 1], ['0']]) shown(t, msg(3, { vote: { of: 'p', choices } }));
  const m = t.byPid.get('p');
  assert.equal(m.reactions, undefined);
  assert.equal(m.votes.size, 0, 'out of range, repeated, multiple on a single-choice poll, or not integers');
});

test('the outcome does not depend on delivery order', () => {
  // Server-assigned ids fix which change is newer; the server may deliver in any order.
  const target = msg(1, { id: 'x', text: 'v0', poll: { q: 'Pick', options: ['a', 'b', 'c'], multi: true } });
  const controls = [
    msg(1, { edit: { of: 'x' }, text: 'v1' }),
    msg(1, { edit: { of: 'x' }, text: 'v2' }),
    msg(2, { react: { to: 'x', emoji: '🔥' } }),
    msg(2, { react: { to: 'x', emoji: '🔥', on: false } }),
    msg(3, { pin: { of: 'x' } }),
    msg(2, { pin: { of: 'x', on: false } }),
    msg(3, { vote: { of: 'x', choices: [0] } }),
    msg(3, { vote: { of: 'x', choices: [1, 2] } }),
  ];
  let expected = null;
  let orders = 0;
  // Every order of the target and five controls, then the rest in sequence: 720 orders.
  for (const order of permutations([target, ...controls.slice(0, 5)])) {
    const t = M.newThread();
    for (const m of [...order, ...controls.slice(5)]) shown(t, structuredClone(m));
    const seen = observe(t, 'x');
    expected ??= seen;
    assert.equal(seen, expected, `order ${order.map((m) => m.id).join(',')}`);
    orders++;
  }
  assert.equal(orders, 720);
  const final = JSON.parse(expected);
  assert.equal(final.text, 'v2');
  assert.equal(final.pin.on, false);
});

test('reply threads resolve to their root and stop on cycles', () => {
  const t = M.newThread();
  const root = msg(1, { id: 'r', text: 'root' });
  const a = msg(2, { id: 'a', text: 'a', reply: { id: 'r' } });
  const b = msg(3, { id: 'b', text: 'b', reply: { id: 'a' } });
  for (const m of [root, a, b]) shown(t, m);
  assert.equal(M.threadRoot(t, b), root);
  assert.deepEqual(M.threadOf(t, root).map((m) => m.payload.id), ['r', 'a', 'b']);
  const c1 = msg(1, { id: 'c1', reply: { id: 'c2' } });
  const c2 = msg(1, { id: 'c2', reply: { id: 'c1' } });
  shown(t, c1); shown(t, c2);
  assert.ok(['c1', 'c2'].includes(M.threadRoot(t, c1).payload.id), 'a reply cycle ends instead of looping');
});

test('polls, documents, mentions and timers', () => {
  assert.equal(M.pollOf({ poll: { q: 'q', options: ['a', 'a'] } }), null, 'duplicate options');
  assert.equal(M.pollOf({ poll: { q: 'q', options: Array.from({ length: 11 }, (_, i) => `o${i}`) } }), null, 'too many options');
  assert.deepEqual(M.docOf({ doc: { title: '  Notes  ' } }), { title: 'Notes' });
  assert.ok(M.mentions({ text: 'hi @alice!' }, 'alice'));
  assert.ok(!M.mentions({ text: 'hi @alice_b' }, 'alice'));
  assert.equal(M.timerLabel(3600), '1 hour');
  assert.ok(M.expired({ expires: Date.now() - 1 }));
  assert.ok(!M.expired({ expires: Date.now() + 60000 }));
  assert.equal(M.timeLeft(90 * 60 * 1000), '2h');
  assert.ok(M.isHidden({ cover: true }) && M.isHidden({ call: { op: 'offer' } }) && !M.isHidden({ call: { op: 'ring' } }));
});

test('a payload naming several changes applies only the first valid one', () => {
  const t = M.newThread();
  const docOps = [];
  const hooks = { onDocOp: (target, ops, who) => docOps.push({ pid: target.payload.id, ops, who }) };
  const send = (m) => { if (!M.absorb(t, m, hooks)) { t.messages.push(m); M.indexMessage(t, m, hooks); } };
  send(msg(1, { id: 'm', text: 'hello' }));
  send(msg(1, { id: 'd', text: 'Plan', doc: { title: 'Plan' } }));
  send(msg(1, { id: 'p', text: 'q?', poll: { q: 'q?', options: ['a', 'b'] } }));
  const m = t.byPid.get('m');

  // A valid reaction wins over everything after it.
  send(msg(1, { react: { to: 'm', emoji: '👍' }, edit: { of: 'm' }, text: 'edited', del: { of: 'm' } }));
  assert.equal(m.payload.text, 'hello');
  assert.ok(!m.deleted);
  // An invalid reaction falls through to the edit, which wins over the deletion.
  send(msg(1, { react: { to: 'm', emoji: '💩' }, edit: { of: 'm' }, text: 'edited', del: { of: 'm' } }));
  assert.equal(m.payload.text, 'edited');
  assert.ok(!m.deleted);
  // Someone else's edit is not allowed, and neither is their deletion; their pin is.
  send(msg(2, { edit: { of: 'm' }, text: 'forged', del: { of: 'm' }, pin: { of: 'm' } }));
  assert.equal(m.payload.text, 'edited');
  assert.ok(!m.deleted);
  assert.equal(t.pins.get('m').on, true);
  // A pin wins over document edits and votes.
  send(msg(2, { pin: { of: 'd', on: false }, docop: { of: 'd', ops: [] } }));
  assert.equal(docOps.length, 0);
  // Document edits reach the hook, capped at 200 operations.
  send(msg(2, { docop: { of: 'd', ops: Array.from({ length: 250 }, (_, i) => i) } }));
  assert.equal(docOps.length, 1);
  assert.equal(docOps[0].ops.length, 200);
  assert.equal(docOps[0].who, 2);
  // A ballot on something that is not a poll changes nothing; on the poll it counts.
  send(msg(2, { vote: { of: 'm', choices: [0] } }));
  assert.equal(m.votes, undefined);
  send(msg(2, { vote: { of: 'p', choices: [1] } }));
  assert.deepEqual(t.byPid.get('p').votes.get(2).choices, [1]);
});
