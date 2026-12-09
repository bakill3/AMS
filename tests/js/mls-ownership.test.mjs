// Which tab drives the account's MLS device. Two tabs driving one device would fork its
// ratchet, so only the holder of the account's Web Lock uses the stored device. A reload
// must not lose it to the page being replaced, which can hold the lock for a moment.
import { test } from 'node:test';
import assert from 'node:assert/strict';

// mls.js reads the page's meta tags when it loads.
globalThis.document ??= { querySelector: () => null };
const { claimOwnership } = await import('../../public/assets/mls.js');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// Holds the account lock the way a tab does, until release() is called.
function holdLock(userId) {
  let release;
  const held = new Promise((granted) => {
    navigator.locks.request(`ams.mls.${userId}`, () => { granted(); return new Promise((r) => { release = r; }); });
  });
  return held.then(() => () => release());
}

test('a tab with the lock free owns the device', async () => {
  assert.equal(await claimOwnership(101), true);
});

test('the owner keeps the lock, so a second tab does not own the device', async () => {
  assert.equal(await claimOwnership(102), true);
  assert.equal(await claimOwnership(102, 100), false);
});

test('a reload waits for the page it replaces to let go of the lock', async () => {
  const release = await holdLock(103);
  const claim = claimOwnership(103, 2000);
  await sleep(300); // the old page is still unloading
  release();
  assert.equal(await claim, true);
});

test('a tab still waiting when the time is up shares the account with an open tab', async () => {
  const release = await holdLock(104);
  const started = Date.now();
  assert.equal(await claimOwnership(104, 150), false);
  assert.ok(Date.now() - started >= 140);
  release();
});
