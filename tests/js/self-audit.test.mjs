// Full-log self-audit (internal review #3). A malicious server answers the per-user audit
// with whatever entries it likes; the browser must notice when an entry about its own
// account sits in the tree but was left out, and must refuse any page of leaves that does
// not rebuild the signed root. The server here is a mock with knobs for each lie.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInThisContext } from 'node:vm';
import { createHash } from 'node:crypto';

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
const T = await import('../../public/assets/transparency.js');
const sodium = await C.ready();

// A Map-backed localStorage, fresh for every test.
class Storage {
  #m = new Map();
  getItem(k) { return this.#m.has(k) ? this.#m.get(k) : null; }
  setItem(k, v) { this.#m.set(k, String(v)); }
  removeItem(k) { this.#m.delete(k); }
  clear() { this.#m.clear(); }
}
beforeEach(() => {
  Object.defineProperty(globalThis, 'localStorage', { value: new Storage(), configurable: true, writable: true });
});

// --- RFC 9162 reference tree over leaf hashes (independent of transparency.js) ---
const sha = (...parts) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const leafOf = (payload) => sha(Buffer.from([0]), Buffer.from(payload, 'utf8'));
const split = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
function mth(h) {
  if (h.length === 0) return sha();
  if (h.length === 1) return h[0];
  const k = split(h.length);
  return sha(Buffer.from([1]), mth(h.slice(0, k)), mth(h.slice(k)));
}
function path(m, h) {
  if (h.length <= 1) return [];
  const k = split(h.length);
  return m < k ? [...path(m, h.slice(0, k)), mth(h.slice(k))] : [...path(m - k, h.slice(k)), mth(h.slice(0, k))];
}
function subproof(m, h, b) {
  if (m === h.length) return b ? [] : [mth(h)];
  const k = split(h.length);
  return m <= k ? [...subproof(m, h.slice(0, k), b), mth(h.slice(k))] : [...subproof(m - k, h.slice(k), false), mth(h.slice(0, k))];
}
const hex = (b) => Buffer.from(b).toString('hex');

// --- A mock server ---
const logKeys = sodium.crypto_sign_keypair();
const b64 = (u8) => sodium.to_base64(u8, sodium.base64_variants.ORIGINAL);
const ME = { id: 7, username: 'alice' };
const IDENTITY = { box: b64(sodium.randombytes_buf(32)), sign: b64(sodium.randombytes_buf(32)) };
const THIS_DEVICE = { device_id: 'a'.repeat(32), mlsSign: b64(sodium.randombytes_buf(32)) };
const OTHER = 'b'.repeat(32);
const OTHER_KEY = b64(sodium.randombytes_buf(32));

const P = {
  identity: (uid, username, box, sign) => JSON.stringify({ v: 1, type: 'identity', user_id: uid, username, box_public: box, sign_public: sign, logged_at: '2026-12-01T00:00:00Z' }),
  device: (uid, username, id, key) => JSON.stringify({ v: 1, type: 'device', user_id: uid, username, device_id: id, mls_signature_public: key, logged_at: '2026-12-01T00:00:00Z' }),
  revoked: (uid, username, id) => JSON.stringify({ v: 1, type: 'device-revoked', user_id: uid, username, device_id: id, logged_at: '2026-12-01T00:00:00Z' }),
};

/** Filler: other people's identities, so pages hold more than our own entries. */
function others(from, count) {
  return Array.from({ length: count }, (_, i) => P.identity(100 + from + i, `user${from + i}`, b64(new Uint8Array(32).fill(i)), b64(new Uint8Array(32).fill(i + 1))));
}

function honestLog() {
  return [
    ...others(0, 5),
    P.identity(ME.id, ME.username, IDENTITY.box, IDENTITY.sign),
    P.device(ME.id, ME.username, THIS_DEVICE.device_id, THIS_DEVICE.mlsSign),
    ...others(5, 4),
    P.device(ME.id, ME.username, OTHER, OTHER_KEY),
    ...others(9, 3),
  ];
}

/**
 * @param {string[]} payloads the real log
 * @param {object} lies
 *   omit: Set of indices left out of the per-user audit answer
 *   ownDevices: device ids the server claims are active (default: derived honestly)
 *   page: (start, entries) => entries   tampers with a leaf page
 *   consistency: (proof) => proof       tampers with a consistency proof
 *   fail: true                          the leaf endpoint errors
 *   onLeaves: () => void                runs while a leaf page is being served
 */
function server(payloads, lies = {}) {
  const calls = [];
  const hashes = () => payloads.map(leafOf);
  const head = () => {
    const size = payloads.length;
    const root = hex(mth(hashes()));
    const timestamp = 1_700_000_000_000;
    const sig = sodium.crypto_sign_detached(new TextEncoder().encode(`ams:sth:v1:${size}:${root}:${timestamp}`), logKeys.privateKey);
    return { tree_size: size, root_hash: root, timestamp, signature: b64(sig), log_public_key: b64(logKeys.publicKey) };
  };
  const honestDevices = (uid) => {
    const active = new Map();
    for (const raw of payloads) {
      const p = JSON.parse(raw);
      if (p.user_id !== uid) continue;
      if (p.type === 'device') active.set(p.device_id, true);
      if (p.type === 'device-revoked') active.delete(p.device_id);
    }
    return [...active.keys()];
  };
  const api = async (url) => {
    const u = new URL(url, 'https://ams.test');
    calls.push(u.pathname + u.search);
    const h = hashes();
    if (u.pathname === '/api/transparency/audit') {
      const users = (u.searchParams.get('users') ?? '').split(',').filter(Boolean).map(Number);
      const from = Number(u.searchParams.get('from') ?? 0);
      const entries = {};
      for (const uid of users) {
        entries[uid] = payloads
          .map((payload, index) => ({ payload, index }))
          .filter(({ payload, index }) => JSON.parse(payload).user_id === uid && !lies.omit?.has(index))
          .map(({ payload, index }) => ({ index, payload, proof: path(index, h).map(hex) }));
      }
      return {
        head: head(),
        consistency: from > 0 && from <= h.length ? subproof(from, h, true).map(hex) : null,
        entries,
        witnesses: [],
        witness_keys: [],
        own_devices: lies.ownDevices ?? honestDevices(ME.id),
      };
    }
    if (u.pathname === '/api/transparency/leaves') {
      if (lies.fail) { const e = new Error('Server error'); e.status = 500; throw e; }
      lies.onLeaves?.();
      const start = Number(u.searchParams.get('start'));
      const end = Math.min(Number(u.searchParams.get('end')), start + 500, payloads.length);
      let entries = payloads.slice(start, end).map((payload, i) => ({ index: start + i, payload }));
      if (lies.page) entries = lies.page(start, entries);
      const body = { start, entries };
      if (u.searchParams.has('tree_size')) {
        const size = Number(u.searchParams.get('tree_size'));
        let proof = end === size ? [] : subproof(end, h.slice(0, size), true).map(hex);
        if (lies.consistency) proof = lies.consistency(proof);
        body.consistency = proof;
      }
      return body;
    }
    throw new Error(`unexpected ${url}`);
  };
  return { api, calls, payloads };
}

async function run(srv, opts = {}) {
  const audited = await T.audit(sodium, srv.api, [ME.id]);
  const { device = THIS_DEVICE, ...limits } = opts;
  const scan = await T.selfAudit(srv.api, audited, ME, IDENTITY, device, limits);
  return { audited, scan };
}

const leafCalls = (srv) => srv.calls.filter((c) => c.startsWith('/api/transparency/leaves'));

test('an honest log passes and the scan is remembered', async () => {
  const srv = server(honestLog());
  const { audited, scan } = await run(srv);
  assert.equal(audited.ok, true, audited.problems.join(' '));
  assert.deepEqual(scan.problems, []);
  assert.equal(scan.ok, true);
  assert.equal(scan.complete, true);
  assert.equal(scan.scanned, srv.payloads.length);
  assert.deepEqual(scan.notices, [], 'the first scan is a baseline, not news');

  // Nothing new: no leaf requests at all.
  srv.calls.length = 0;
  const again = await run(srv);
  assert.equal(again.scan.ok, true);
  assert.equal(leafCalls(srv).length, 0);
});

test('the scan is incremental: only new leaves are fetched', async () => {
  const srv = server(honestLog());
  await run(srv);
  const before = srv.payloads.length;
  srv.payloads.push(...others(50, 3));
  srv.calls.length = 0;
  const { scan } = await run(srv);
  assert.equal(scan.ok, true, scan.problems.join(' '));
  assert.deepEqual(leafCalls(srv), [`/api/transparency/leaves?start=${before}&end=${before + 3}`]);
});

test('a device-revoked entry left out of my audit is caught', async () => {
  const log = honestLog();
  log.push(P.revoked(ME.id, ME.username, OTHER));
  const revokedAt = log.length - 1;
  // The server hides the revocation from me, and tells me the device is still active.
  const srv = server(log, { omit: new Set([revokedAt]), ownDevices: [THIS_DEVICE.device_id, OTHER] });
  const { audited, scan } = await run(srv);
  assert.equal(audited.ok, true, 'the per-user audit alone cannot see the omission');
  assert.equal(scan.ok, false);
  assert.ok(scan.problems.some((p) => p.includes(`#${revokedAt}`) && p.includes('left') && p.includes('revoked')), scan.problems.join(' | '));
});

test('an extra device bound to my account but hidden from my audit is caught', async () => {
  const log = honestLog();
  const intruder = 'c'.repeat(32);
  log.push(P.device(ME.id, ME.username, intruder, b64(sodium.randombytes_buf(32))));
  const at = log.length - 1;
  const srv = server(log, { omit: new Set([at]), ownDevices: [THIS_DEVICE.device_id, OTHER] });
  const { audited, scan } = await run(srv);
  assert.equal(audited.ok, true);
  assert.ok(scan.problems.some((p) => p.includes(`#${at}`) && p.includes('out of your audit')), scan.problems.join(' | '));
  assert.ok(scan.problems.some((p) => p.includes(intruder.slice(0, 8)) && p.includes('does not list')), 'unknown device named');
});

test('a device the log binds to me that the server does not list is an unknown device', async () => {
  const log = honestLog();
  const intruder = 'd'.repeat(32);
  log.push(P.device(ME.id, ME.username, intruder, b64(sodium.randombytes_buf(32))));
  const srv = server(log, { ownDevices: [THIS_DEVICE.device_id, OTHER] });
  const { scan } = await run(srv);
  assert.equal(scan.ok, false);
  assert.ok(scan.problems.some((p) => p.includes(intruder.slice(0, 8))), scan.problems.join(' | '));
});

test('a revocation in the log that the server does not reflect is flagged', async () => {
  const log = honestLog();
  log.push(P.revoked(ME.id, ME.username, OTHER));
  const srv = server(log, { ownDevices: [THIS_DEVICE.device_id, OTHER] });
  const { scan } = await run(srv);
  assert.ok(scan.problems.some((p) => p.includes(OTHER.slice(0, 8)) && p.includes('still lists')), scan.problems.join(' | '));
});

test('a revocation I did not perform is reported once; one I performed is not', async () => {
  const log = honestLog();
  const srv = server(log);
  await run(srv); // baseline
  log.push(P.revoked(ME.id, ME.username, OTHER));
  const first = await run(srv);
  assert.equal(first.scan.ok, true, first.scan.problems.join(' '));
  assert.ok(first.scan.notices.some((n) => n.includes(OTHER.slice(0, 8)) && n.includes('revoked')), first.scan.notices.join(' | '));
  const second = await run(srv);
  assert.deepEqual(second.scan.notices, first.scan.notices, 'a notice stays until the user acknowledges it');
  T.acknowledgeNotices(ME.id);
  const third0 = await run(srv);
  assert.deepEqual(third0.scan.notices, [], 'acknowledged notices are gone');

  // A new device, revoked from this browser: no notice for the revocation.
  const mine = 'e'.repeat(32);
  log.push(P.device(ME.id, ME.username, mine, b64(sodium.randombytes_buf(32))));
  await run(srv);
  T.acknowledgeNotices(ME.id);
  T.noteRevokedHere(ME.id, mine);
  log.push(P.revoked(ME.id, ME.username, mine));
  const third = await run(srv);
  assert.equal(third.scan.ok, true, third.scan.problems.join(' '));
  assert.deepEqual(third.scan.notices, []);
});

test('a new device added from elsewhere is a notice', async () => {
  const log = honestLog();
  const srv = server(log);
  await run(srv);
  const added = 'f'.repeat(32);
  log.push(P.device(ME.id, ME.username, added, b64(sodium.randombytes_buf(32))));
  const { scan } = await run(srv);
  assert.equal(scan.ok, true, scan.problems.join(' '));
  assert.ok(scan.notices.some((n) => n.includes(added.slice(0, 8)) && n.includes('added')), scan.notices.join(' | '));
});

test('a new device the person confirmed in this browser is not news; others still are', async () => {
  const log = honestLog();
  const srv = server(log);
  await run(srv);
  const confirmed = 'c3'.repeat(16);
  const unknown = 'd4'.repeat(16);
  log.push(P.device(ME.id, ME.username, confirmed, b64(sodium.randombytes_buf(32))));
  log.push(P.device(ME.id, ME.username, unknown, b64(sodium.randombytes_buf(32))));
  T.noteAddedHere(ME.id, confirmed);
  const { scan } = await run(srv);
  assert.equal(scan.ok, true, scan.problems.join(' '));
  assert.equal(scan.notices.length, 1, scan.notices.join(' | '));
  assert.ok(scan.notices[0].includes(unknown.slice(0, 8)));
});

test('this browser\'s own new device is not news, even if it was set up after the scan', async () => {
  const log = honestLog();
  const srv = server(log);
  await run(srv);
  const fresh = 'a1'.repeat(16);
  const key = b64(sodium.randombytes_buf(32));
  log.push(P.device(ME.id, ME.username, fresh, key));
  const before = await run(srv, { device: null });
  assert.equal(before.scan.notices.length, 1, 'unknown while this browser has no device');
  const after = await run(srv, { device: { device_id: fresh, mlsSign: key } });
  assert.deepEqual(after.scan.notices, [], 'once this browser holds the device, the entry is its own');
});

test('an acknowledgement made while a scan is loading is kept', async () => {
  const log = honestLog();
  const srv = server(log);
  await run(srv);
  log.push(P.revoked(ME.id, ME.username, OTHER));
  assert.equal((await run(srv)).scan.notices.length, 1);
  log.push(P.device(ME.id, ME.username, 'b2'.repeat(16), b64(sodium.randombytes_buf(32))));
  const slow = server(log, { onLeaves: () => T.acknowledgeNotices(ME.id) });
  const { scan } = await run(slow);
  assert.equal(scan.notices.length, 1, scan.notices.join(' | '));
  assert.ok(scan.notices[0].includes('b2b2b2b2'), 'only the change the user has not seen yet');
});

test('identity keys I never registered are flagged, even when left out of my audit', async () => {
  const log = honestLog();
  log.push(P.identity(ME.id, ME.username, b64(sodium.randombytes_buf(32)), b64(sodium.randombytes_buf(32))));
  const at = log.length - 1;
  const srv = server(log, { omit: new Set([at]) });
  const { audited, scan } = await run(srv);
  assert.equal(audited.ok, true);
  assert.ok(scan.problems.some((p) => p.includes(`#${at}`) && p.includes('identity keys you never registered')), scan.problems.join(' | '));
});

test('my username bound to another account after my registration is flagged', async () => {
  const log = honestLog();
  log.push(P.identity(999, ME.username, b64(sodium.randombytes_buf(32)), b64(sodium.randombytes_buf(32))));
  const at = log.length - 1;
  const srv = server(log);
  const { scan } = await run(srv);
  assert.ok(scan.problems.some((p) => p.includes(`#${at}`) && p.includes('username')), scan.problems.join(' | '));
});

test('an earlier holder of my username, before I registered, is not flagged', async () => {
  const log = [P.identity(3, ME.username, b64(sodium.randombytes_buf(32)), b64(sodium.randombytes_buf(32))), ...honestLog()];
  const { scan } = await run(server(log));
  assert.deepEqual(scan.problems, []);
});

test('a different key bound to this device id is flagged even when hidden', async () => {
  const log = honestLog();
  log.push(P.device(ME.id, ME.username, THIS_DEVICE.device_id, b64(sodium.randombytes_buf(32))));
  const at = log.length - 1;
  const srv = server(log, { omit: new Set([at]) });
  const { scan } = await run(srv);
  assert.ok(scan.problems.some((p) => p.includes(`#${at}`) && p.includes('different key')), scan.problems.join(' | '));
});

for (const [name, page] of [
  ['a tampered payload', (start, e) => e.map((x, i) => (i === 2 ? { ...x, payload: x.payload.replace('user', 'usex') } : x))],
  ['a missing leaf', (start, e) => e.slice(0, -1)],
  ['an extra leaf', (start, e) => [...e, { index: start + e.length, payload: P.identity(1, 'ghost', 'AA==', 'AA==') }]],
  ['two leaves swapped', (start, e) => { const c = [...e]; [c[1], c[2]] = [c[2], c[1]]; return c; }],
  ['leaves swapped with their indices', (start, e) => { const c = e.map((x) => ({ ...x })); [c[1].payload, c[2].payload] = [c[2].payload, c[1].payload]; return c; }],
  ['a leaf dropped and the rest renumbered', (start, e) => e.filter((_, i) => i !== 3).map((x, i) => ({ ...x, index: start + i }))],
  ['a page from a forked log', (start, e) => e.map((x, i) => (start + i === 6 ? { ...x, payload: P.device(ME.id, ME.username, OTHER, OTHER_KEY) } : x))],
]) {
  test(`a page with ${name} is refused and the scan does not advance`, async () => {
    const srv = server(honestLog(), { page });
    const { scan } = await run(srv);
    assert.equal(scan.ok, false);
    assert.ok(scan.problems.length > 0);
    assert.equal(scan.scanned, 0, 'nothing from a refused page is kept');
    assert.equal(localStorage.getItem(`ams.transparency.scan.${ME.id}`), null);
  });
}

test('a page that does not rebuild the signed root is refused (wrong root)', async () => {
  // The server serves leaves of a different log than the head it signs.
  const real = honestLog();
  const srv = server(real);
  const forged = server([...real.slice(0, -1), P.identity(1, 'other', 'AA==', 'AA==')]);
  const audited = await T.audit(sodium, srv.api, [ME.id]);
  const scan = await T.selfAudit(forged.api, audited, ME, IDENTITY, THIS_DEVICE);
  assert.equal(scan.ok, false);
  assert.ok(scan.problems.some((p) => p.includes('signed log head')), scan.problems.join(' | '));
});

test('a capped scan resumes across runs, each stop proven by a consistency proof', async () => {
  const srv = server(honestLog());
  const n = srv.payloads.length; // 15
  const opts = { page: 4, maxPages: 1 };
  let last;
  const seen = [];
  for (let i = 0; i < 10; i++) {
    last = (await run(srv, opts)).scan;
    assert.equal(last.ok, true, last.problems.join(' '));
    seen.push(last.scanned);
    if (last.complete) break;
  }
  assert.deepEqual(seen, [4, 8, 12, 15]);
  assert.equal(last.complete, true);
  assert.ok(leafCalls(srv).some((c) => c.includes('tree_size=')), 'stops asked for a consistency proof');
  assert.ok(n === 15);
});

test('a capped scan with a forged consistency proof is refused', async () => {
  const srv = server(honestLog(), { consistency: (p) => p.map((h, i) => (i === 0 ? h.replace(/^./, (c) => (c === '0' ? '1' : '0')) : h)) });
  const { scan } = await run(srv, { page: 4, maxPages: 1 });
  assert.equal(scan.ok, false);
  assert.equal(scan.scanned, 0);
});

test('unknown-device checks wait until the scan has caught up', async () => {
  const log = honestLog();
  log.push(P.revoked(ME.id, ME.username, OTHER));
  // Honest server; after a partial scan the revocation is not seen yet, which must not
  // look like a device the server forgot to list.
  const srv = server(log);
  const { scan } = await run(srv, { page: 8, maxPages: 1 });
  assert.equal(scan.complete, false);
  assert.deepEqual(scan.problems, []);
});

test('a log that shrank below what was scanned is flagged', async () => {
  const log = honestLog();
  const srv = server(log);
  await run(srv);
  log.pop();
  localStorage.removeItem('ams.transparency'); // let audit() pass so only the scanner can notice
  const { scan } = await run(srv);
  assert.ok(scan.problems.some((p) => p.includes('shrank')), scan.problems.join(' | '));
});

test('a leaf endpoint that fails is a problem, not a silent pass', async () => {
  const srv = server(honestLog(), { fail: true });
  const { scan } = await run(srv);
  assert.equal(scan.ok, false);
  assert.ok(scan.problems.some((p) => p.includes('could not finish')), scan.problems.join(' | '));
});

test('a head that fails verification is not scanned and nothing is stored', async () => {
  const srv = server(honestLog());
  const audited = await T.audit(sodium, srv.api, [ME.id]);
  const forged = { ...audited, headTrusted: false };
  const scan = await T.selfAudit(srv.api, forged, ME, IDENTITY, THIS_DEVICE);
  assert.equal(scan.ok, false);
  assert.ok(scan.problems.some((p) => p.includes('did not run')), scan.problems.join(' | '));
  assert.equal(leafCalls(srv).length, 0, 'no leaves fetched');
  assert.equal(localStorage.getItem(`ams.transparency.scan.${ME.id}`), null);
});

test('audit() marks a head with a bad signature as untrusted', async () => {
  const srv = server(honestLog());
  const api = async (url) => {
    const r = await srv.api(url);
    if (r.head) r.head = { ...r.head, root_hash: '00'.repeat(32) };
    return r;
  };
  const audited = await T.audit(sodium, api, [ME.id]);
  assert.equal(audited.headTrusted, false);
});

test('compact range roots match the reference tree for every size', async () => {
  const payloads = others(0, 40);
  let frontier = [];
  for (let n = 0; n < payloads.length; n++) {
    assert.equal(T.toHex(await T.compactRoot(frontier)), hex(mth(payloads.slice(0, n).map(leafOf))), `size ${n}`);
    frontier = await T.compactAppend(frontier, n, await T.leafHash(payloads[n]));
  }
});

// Internal review 2, finding 4: an entry of a type the log does not have is a problem,
// never an identity key that contacts would encrypt to.
test('an entry of an unknown type is a problem in the audit and the scan, not an identity key', async () => {
  const log = honestLog();
  const evil = b64(sodium.randombytes_buf(32));
  log.push(JSON.stringify({ v: 1, type: 'x', user_id: ME.id, username: ME.username, box_public: evil, sign_public: evil, logged_at: '2026-12-01T00:00:00Z' }));
  const at = log.length - 1;
  const srv = server(log);
  const { audited, scan } = await run(srv);
  assert.equal(audited.ok, false);
  assert.ok(audited.problems.some((p) => p.includes(`#${at}`) && p.includes('unknown type')), audited.problems.join(' | '));
  assert.deepEqual(audited.keys.get(ME.id).map((k) => k.box), [IDENTITY.box], 'the entry is not read as an identity key');
  assert.ok(scan.problems.some((p) => p.includes(`#${at}`) && p.includes('unknown type')), scan.problems.join(' | '));
});

test('an entry whose type is not a string is not an identity key either', async () => {
  const log = honestLog();
  const evil = b64(sodium.randombytes_buf(32));
  log.push(JSON.stringify({ v: 1, type: true, user_id: ME.id, username: ME.username, box_public: evil, sign_public: evil, logged_at: '2026-12-01T00:00:00Z' }));
  log.push(JSON.stringify({ v: 1, user_id: ME.id, username: ME.username, box_public: evil, sign_public: evil, logged_at: '2026-12-01T00:00:00Z' }));
  const srv = server(log);
  const { audited, scan } = await run(srv);
  assert.deepEqual(audited.keys.get(ME.id).map((k) => k.box), [IDENTITY.box]);
  assert.equal(audited.problems.filter((p) => p.includes('unknown type')).length, 2, audited.problems.join(' | '));
  assert.equal(scan.problems.filter((p) => p.includes('unknown type')).length, 2, scan.problems.join(' | '));
});
