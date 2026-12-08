// Convergence and intent checks for the document CRDT: random editing sessions on
// several replicas, delivered in different causally consistent orders, must end with
// identical text.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TextDoc, valid, newSite } from '../../public/assets/crdt.js';

// A tiny seeded PRNG so a failure can be replayed.
function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; };
}

test('concurrent inserts at the same spot keep both, in the same order everywhere', () => {
  const a = new TextDoc('aaaaaaaaaaaa');
  const b = new TextDoc('bbbbbbbbbbbb');
  const base = a.insert(0, 'ac');
  b.apply(base);
  const x = a.insert(1, 'X');
  const y = b.insert(1, 'Y');
  a.apply(y);
  b.apply(x);
  assert.equal(a.text, b.text);
  assert.match(a.text, /^a(XY|YX)c$/);
});

test('a delete and a concurrent insert inside the deleted range both survive', () => {
  const a = new TextDoc('aaaaaaaaaaaa');
  const b = new TextDoc('bbbbbbbbbbbb');
  b.apply(a.insert(0, 'hello'));
  const del = a.remove(1, 3); // "ho"
  const ins = b.insert(3, '!'); // "hel!lo"
  a.apply(ins);
  b.apply(del);
  assert.equal(a.text, 'h!o');
  assert.equal(b.text, a.text);
});

test('an op whose anchor has not arrived is held, then applied', () => {
  const a = new TextDoc('aaaaaaaaaaaa');
  const b = new TextDoc('bbbbbbbbbbbb');
  const first = a.insert(0, 'ab');
  const second = a.insert(2, 'cd');
  assert.equal(b.apply(second), false);
  assert.equal(b.text, '');
  b.apply(first);
  assert.equal(b.text, 'abcd');
});

test('edit() turns a textarea change into ops another replica can apply', () => {
  const a = new TextDoc('aaaaaaaaaaaa');
  const b = new TextDoc('bbbbbbbbbbbb');
  for (const next of ['Hello world', 'Hello, brave world', 'Hi, brave world!', '', 'emoji 🙂 ok', 'emoji 🙂🙂 ok']) {
    for (const op of a.edit(next)) b.apply(structuredClone(op));
    assert.equal(a.text, next);
    assert.equal(b.text, next);
  }
});

test('malformed ops are refused without touching state', () => {
  const d = new TextDoc('aaaaaaaaaaaa');
  for (const bad of [null, {}, { t: 'i', id: [1, 'zz'], after: null, s: 'x' }, { t: 'i', id: [0, 'aaaaaaaaaaaa'], after: null, s: 'x' },
    { t: 'i', id: [1, 'aaaaaaaaaaaa'], after: null, s: '' }, { t: 'd', ids: [] }, { t: 'd', ids: [[1, 'aaaaaaaaaaaa', 0]] }, { t: 'x' }]) {
    assert.equal(valid(bad), false);
    assert.equal(d.apply(bad), false);
  }
  assert.equal(d.text, '');
});

test('random sessions converge whatever the delivery order', () => {
  for (let seed = 1; seed <= 150; seed++) {
    const rand = rng(seed);
    const sites = Array.from({ length: 3 }, (_, i) => String(i + 1).repeat(12));
    const replicas = sites.map((s) => new TextDoc(s));
    // log[i] = ops replica i has generated; seen[i][j] = how many of j's ops i has applied.
    const log = replicas.map(() => []);
    const seen = replicas.map(() => replicas.map(() => 0));
    for (let step = 0; step < 60; step++) {
      const i = Math.floor(rand() * replicas.length);
      const r = replicas[i];
      if (rand() < 0.35) {
        // Deliver some pending ops from one other replica, in its order (causal per sender).
        const j = Math.floor(rand() * replicas.length);
        const upto = seen[i][j] + Math.floor(rand() * (log[j].length - seen[i][j] + 1));
        for (; seen[i][j] < upto; seen[i][j]++) r.apply(structuredClone(log[j][seen[i][j]]));
        continue;
      }
      const len = r.text.length;
      let op;
      if (len && rand() < 0.4) op = r.remove(Math.floor(rand() * len), 1 + Math.floor(rand() * 3));
      else op = r.insert(Math.floor(rand() * (len + 1)), 'abcdefgh'.slice(0, 1 + Math.floor(rand() * 4)));
      if (op) { log[i].push(op); seen[i][i]++; }
    }
    // Deliver everything that is left, each replica in its own random interleaving.
    for (let i = 0; i < replicas.length; i++) {
      const order = replicas.map((_, j) => j).sort(() => rand() - 0.5);
      for (const j of order) for (; seen[i][j] < log[j].length; seen[i][j]++) replicas[i].apply(structuredClone(log[j][seen[i][j]]));
    }
    const texts = replicas.map((r) => r.text);
    assert.ok(texts.every((t) => t === texts[0]), `seed ${seed} diverged: ${JSON.stringify(texts)}`);
    assert.ok(replicas.every((r) => r.pending.length === 0), `seed ${seed} left ops pending`);
  }
});

test('site ids are 12 hex characters', () => {
  assert.match(newSite(), /^[0-9a-f]{12}$/);
});

test('an insert that reuses existing ids is refused, so every character stays deletable', () => {
  const a = new TextDoc('aaaaaaaaaaaa');
  const b = new TextDoc('bbbbbbbbbbbb');
  const honest = a.insert(0, 'abc'); // ids [1..3, a]
  b.apply(honest);
  // A member forges an op from a's session whose ids overlap a's last two characters.
  const forged = { t: 'i', id: [2, 'aaaaaaaaaaaa'], after: null, s: 'XYZ' };
  for (const doc of [a, b]) {
    assert.equal(doc.apply(structuredClone(forged)), false);
    assert.equal(doc.text, 'abc');
    assert.equal(doc.length, 3);
  }
  // Deleting everything still empties both copies.
  const del = a.remove(0, 3);
  b.apply(del);
  assert.equal(a.text, '');
  assert.equal(b.text, '');
  assert.equal(a.length, 0);
  assert.equal(b.length, 0);
});

test('replicas given the same ops in the same order agree even with forged overlaps', () => {
  const ops = [];
  const a = new TextDoc('aaaaaaaaaaaa');
  ops.push(a.insert(0, 'hello'));
  ops.push({ t: 'i', id: [4, 'aaaaaaaaaaaa'], after: [1, 'aaaaaaaaaaaa'], s: '!!!' });
  ops.push(a.insert(5, ' world'));
  ops.push(a.remove(0, 2));
  const x = new TextDoc('cccccccccccc');
  const y = new TextDoc('dddddddddddd');
  for (const op of ops) { x.apply(structuredClone(op)); y.apply(structuredClone(op)); }
  assert.equal(x.text, a.text);
  assert.equal(y.text, a.text);
  assert.equal(x.length, [...a.text].length);
});

test('ops whose anchor never arrives are held only up to a bound', () => {
  const doc = new TextDoc('aaaaaaaaaaaa');
  for (let i = 1; i <= 1500; i++) doc.apply({ t: 'i', id: [i, 'bbbbbbbbbbbb'], after: [i, 'cccccccccccc'], s: 'x' });
  assert.equal(doc.pending.length, 1000);
  assert.equal(doc.text, '');
});

test('apply() reports a change only when the text changed', () => {
  const a = new TextDoc('aaaaaaaaaaaa');
  const b = new TextDoc('bbbbbbbbbbbb');
  const op = a.insert(0, 'hi');
  assert.equal(b.apply(op), true);
  assert.equal(b.apply(structuredClone(op)), false); // replay
  const del = a.remove(0, 1);
  assert.equal(b.apply(del), true);
  assert.equal(b.apply(structuredClone(del)), false); // already deleted
});
