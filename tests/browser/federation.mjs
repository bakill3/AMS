import { chromium } from 'playwright';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// A conversation across two AMS servers, driven in two real browsers. alice signs in on
// AMS_URL, bob on AMS_PEER_URL, and the two servers relay MLS ciphertext between them.
// AMS_PEER is the peer's federation host (the part after @ in bob's address).
const BASE = process.env.AMS_URL || 'http://localhost:8080';
const PEER_URL = process.env.AMS_PEER_URL || 'http://localhost:8083';
const PEER = process.env.AMS_PEER || new URL(PEER_URL).host;
const OUT = process.env.AMS_SHOTS || join(dirname(fileURLToPath(import.meta.url)), 'out');
mkdirSync(OUT, { recursive: true });
// Fake media devices for the call steps; plain host candidates so two profiles on one
// machine can reach each other without a STUN server.
const browser = await chromium.launch({ executablePath: process.env.AMS_CHROME || undefined, args: ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream', '--disable-features=WebRtcHideLocalIpsWithMdns'] });
const results = []; const errors = [];
const ok = (n) => { results.push(`PASS ${n}`); console.log(`PASS ${n}`); };
const fail = (n, e) => { const line = `FAIL ${n}: ${e?.message ?? e}`; results.push(line); console.log(line); if (process.env.GITHUB_ACTIONS) console.log(`::error title=federation::${line.split(String.fromCharCode(10)).join(' | ').slice(0, 900)}`); };
// A step that could not run here is reported as skipped, never as passed.
const skip = (n, why) => { const line = `SKIP ${n}: ${why}`; results.push(line); console.log(line); };
const step = async (n, fn) => { try { await fn(); ok(n); } catch (e) { fail(n, e); } };
async function session(label, base) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 820 }, colorScheme: 'dark', permissions: ['microphone'] });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => errors.push(`${label}: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') { errors.push(`${label} console.${m.type()}: ${m.text()}`); console.log(`[${label}] ${m.text()}`); } });
  return { ctx, page, label, base };
}
async function login(s, user) {
  await s.page.goto(`${s.base}/login`);
  await s.page.fill('input[name=username]', user);
  await s.page.fill('input[name=password]', 'atmospheric');
  await Promise.all([s.page.waitForURL('**/chat**', { timeout: 30000 }), s.page.click('#auth-submit')]);
  await s.page.waitForSelector('.conversation-list .row', { timeout: 20000 });
  await s.page.waitForFunction(() => Object.keys(localStorage).some((k) => k.endsWith('.device')), undefined, { timeout: 30000, polling: 250 });
}
const dumpThread = (s) => s.page.evaluate(() => [...document.querySelectorAll('#messages .msg')].map((n) => n.className + ' | ' + n.textContent.trim().slice(0, 120)));
const suffix = Math.random().toString(16).slice(2, 8);
const address = `bob@${PEER}`;

const alice = await session('alice', BASE);
const bob = await session('bob', PEER_URL);
await step('alice signs in on her server, bob on his', async () => { await Promise.all([login(alice, 'alice'), login(bob, 'bob')]); });

await step('alice finds bob on the other server and starts a conversation', async () => {
  // Bob's device has to be in his server's log before alice can add it.
  const ready = await alice.page.evaluate(async (a) => {
    for (let i = 0; i < 30; i++) {
      const r = await fetch(`/api/federation/lookup?address=${encodeURIComponent(a)}`);
      const body = await r.json().catch(() => ({}));
      if (r.ok && body.devices?.length) return null;
      await new Promise((ok) => setTimeout(ok, 1000));
      if (i === 29) return { status: r.status, body };
    }
    return null;
  }, address);
  if (ready) throw new Error('bob never showed a device: ' + JSON.stringify(ready).slice(0, 400));
  await alice.page.fill('#search', address);
  // Local results can show first; only the answer from bob's server has the remote row.
  const remoteRow = '#search-results:has(.section-label:text-is("On another server")) .row-name:text-is("Bob Tanaka")';
  await alice.page.waitForSelector(remoteRow, { timeout: 20000 });
  await alice.page.click(remoteRow);
  try {
    await alice.page.waitForSelector('#remote-message:not([disabled])', { timeout: 15000 });
  } catch (e) {
    console.log('ALICE DRAWER', JSON.stringify(await alice.page.evaluate(() => ({ drawer: document.querySelector('.drawer')?.innerText, results: document.querySelector('#search-results')?.innerText, toasts: [...document.querySelectorAll('.toast')].map((t) => t.textContent), hash: location.hash }))));
    await alice.page.screenshot({ path: `${OUT}/federation-lookup-fail.png` });
    throw e;
  }
  // What alice's server proved from the other log must be the key bob holds on his own.
  const shown = await alice.page.textContent('#remote-fp');
  const own = await bob.page.evaluate(async () => {
    const C = await import('/assets/crypto.js');
    const { fpFormat } = await import('/assets/dom.js');
    const me = await (await fetch('/api/me')).json();
    return fpFormat(C.fingerprint(C.unb64(me.user.sign_public)));
  });
  if (shown !== own) throw new Error(`remote fingerprint ${shown} differs from bob's own ${own}`);
  await alice.page.click('#remote-message');
  await alice.page.waitForFunction(() => /#c\d+/.test(location.hash), undefined, { timeout: 30000 });
  const c = await alice.page.evaluate(() => Number(location.hash.match(/#c(\d+)/)[1]));
  const info = await alice.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}`)).json()).conversation, c);
  if (info.protocol !== 'mls') throw new Error('not MLS: ' + JSON.stringify(info).slice(0, 300));
  if (info.origin_host !== null) throw new Error('alice\'s server should host it, got origin ' + info.origin_host);
  if (!info.remote_members.some((m) => m.address === address && m.verified)) throw new Error('bob is not a verified remote member: ' + JSON.stringify(info.remote_members));
});

let mirrorId = null;
await step('bob\'s server mirrors it and bob joins from the welcome', async () => {
  const mirrors = async () => (await bob.page.evaluate(async () => (await (await fetch('/api/conversations')).json()).conversations))
    .filter((c) => c.origin_host && c.remote_members?.some((m) => m.address.startsWith('alice@')))
    .sort((a, b) => b.id - a.id);
  let list = [];
  for (let i = 0; i < 30 && !(list = await mirrors()).length; i++) await bob.page.waitForTimeout(1000);
  if (!list.length) throw new Error('no mirrored conversation on bob\'s server');
  mirrorId = list[0].id;
  // The stream announces it, so it shows up in the list without a reload.
  await bob.page.waitForSelector(`#conversation-list .row[data-id="${mirrorId}"]`, { timeout: 30000 });
  await bob.page.click(`#conversation-list .row[data-id="${mirrorId}"]`);
  try {
    await bob.page.waitForFunction(() => document.querySelector('#peer-name')?.textContent.includes('Alice') && !document.querySelector('#composer-input')?.disabled, undefined, { timeout: 30000, polling: 250 });
  } catch (e) {
    const state = await bob.page.evaluate(() => ({ hash: location.hash, peer: document.querySelector('#peer-name')?.textContent, status: document.querySelector('#peer-status')?.textContent, disabled: document.querySelector('#composer-input')?.disabled, placeholder: document.querySelector('#composer-input')?.placeholder, toasts: [...document.querySelectorAll('.toast')].map((t) => t.textContent) }));
    console.log('BOB STATE', JSON.stringify(state));
    throw e;
  }
});

await step('alice writes; bob decrypts it on his server', async () => {
  const text = `across servers ${suffix}`;
  await alice.page.fill('#composer-input', text);
  await alice.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .msg.me .bubble:has-text("${text}")`, { timeout: 15000 });
  try {
    await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
  } catch (e) { console.log('BOB THREAD', JSON.stringify(await dumpThread(bob), null, 1)); throw e; }
});

await step('bob answers; alice decrypts it and sees who wrote it', async () => {
  const text = `answer from ${PEER} ${suffix}`;
  await bob.page.fill('#composer-input', text);
  await bob.page.click('#send-btn');
  await bob.page.waitForSelector(`#messages .msg.me .bubble:has-text("${text}")`, { timeout: 30000 });
  try {
    await alice.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
  } catch (e) { console.log('ALICE THREAD', JSON.stringify(await dumpThread(alice), null, 1)); throw e; }
});

// AMS_BENCH_ROUNDS=n times n messages from alice's click to bob's screen: MLS encryption,
// alice's server, the signed federation hop, bob's server, his stream and decryption.
if (Number(process.env.AMS_BENCH_ROUNDS) > 0) {
  await step('benchmark: delivery time across the two servers', async () => {
    const rounds = Number(process.env.AMS_BENCH_ROUNDS);
    const times = [];
    for (let i = 0; i < rounds; i++) {
      const text = `bench ${i} ${suffix}`;
      await alice.page.fill('#composer-input', text);
      const t = Date.now();
      await alice.page.click('#send-btn');
      await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
      times.push(Date.now() - t);
      // Stays well under the send limit (40 per 10 s) whatever the round count.
      await alice.page.waitForTimeout(300);
    }
    const sorted = [...times].sort((x, y) => x - y);
    const at = (p) => sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))];
    const result = { rounds, p50_ms: at(0.5), p95_ms: at(0.95), max_ms: sorted.at(-1), samples_ms: times };
    writeFileSync(`${OUT}/bench-federation.json`, JSON.stringify(result, null, 1));
    console.log('federation delivery', JSON.stringify(result));
    if (process.env.GITHUB_ACTIONS) console.log(`::notice title=federation benchmark::${rounds} messages, p50 ${result.p50_ms} ms, p95 ${result.p95_ms} ms`);
  });
}

await step('both servers hold ciphertext only', async () => {
  const c = await alice.page.evaluate(() => Number(location.hash.match(/#c(\d+)/)[1]));
  const origin = await alice.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}/messages`)).json()).messages, c);
  const mirror = await bob.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}/messages`)).json()).messages, mirrorId);
  const dump = JSON.stringify([origin, mirror]);
  if (dump.includes('across servers') || dump.includes('answer from')) throw new Error('plaintext reached a server');
  const count = (rows) => rows.filter((r) => r.kind === 'message').length;
  if (count(origin) < 2 || count(mirror) < 2) throw new Error(`message rows: origin ${count(origin)}, mirror ${count(mirror)}`);
});

await step('a contact on another server raises no transparency warning', async () => {
  // Bob's keys are in his own server's log, not alice's; her server checked them on lookup.
  // A reload audits again with bob among the known users.
  await alice.page.reload();
  await alice.page.waitForSelector('.conversation-list .row', { timeout: 30000 });
  await alice.page.waitForSelector('#trust-bar.ok, #trust-bar.bad', { timeout: 30000 });
  const bar = await alice.page.locator('#trust-bar').innerText();
  if (!bar.startsWith('Keys verified')) throw new Error(`trust bar says: ${bar}`);
  // The reload reopens the conversation from the URL; the next step uses it.
  await alice.page.waitForSelector('#peer-name:has-text("Bob")', { timeout: 30000 });
});
await step('the member list shows bob as a member on another server', async () => {
  await alice.page.click('#key-chip');
  await alice.page.waitForSelector(`.drawer .member strong:has-text("${address}")`, { timeout: 15000 });
  const badge = await alice.page.locator(`.drawer .member:has(strong:has-text("${address}")) .log-badge`).getAttribute('class');
  if (!badge.includes('ok')) throw new Error('bob is not shown as proven against his log: ' + badge);
  await alice.page.screenshot({ path: `${OUT}/federation-members.png` });
  await alice.page.keyboard.press('Escape');
});

// A call between the two servers: every offer and answer is an MLS message that the
// origin orders and the outbox carries across, and neither server sees SDP.
async function placeCall(label) {
  const posted = [];
  const watch = (r) => { if (r.method() === 'POST') posted.push(r.postDataBuffer() ?? Buffer.alloc(0)); };
  alice.page.on('request', watch);
  bob.page.on('request', watch);
  try {
    await alice.page.click('#call-voice');
    await bob.page.waitForSelector('#call-incoming button:has-text("Accept")', { timeout: 40000 });
    await bob.page.click('#call-incoming button:has-text("Accept")');
    const connected = '#call-panel .call-tile figcaption small:has-text("connected")';
    await alice.page.waitForSelector(connected, { timeout: 45000 });
    await bob.page.waitForSelector(connected, { timeout: 45000 });
    for (const b of posted) {
      for (const marker of ['a=fingerprint', 'a=ice-ufrag', 'v=0\r\n']) if (b.includes(Buffer.from(marker))) throw new Error(`${label}: a POST carried "${marker.trim()}" in the clear`);
    }
    return Promise.all([alice, bob].map((s) => s.page.locator(connected).first().textContent()));
  } finally {
    alice.page.off('request', watch);
    bob.page.off('request', watch);
  }
}
async function hangUp() {
  await alice.page.click('#call-panel .call-btn.hangup');
  await bob.page.waitForSelector('#call-panel', { state: 'detached', timeout: 30000 });
  await alice.page.waitForSelector('#call-panel', { state: 'detached', timeout: 10000 });
}

await step('a call between the two servers connects, with signalling inside MLS', async () => {
  await placeCall('direct');
  await alice.page.screenshot({ path: `${OUT}/federation-call.png` });
  await hangUp();
});

// The new-group picker finds people on other servers by address; a group with one of them
// and a local contact must reach both.
await step('a group made from the picker includes a contact on another server', async () => {
  const group = `Across ${suffix}`;
  await alice.page.click('#new-group');
  await alice.page.fill('#modal input[placeholder^="Group name"]', group);
  for (const [query, handle] of [[address, `@${address}`], ['carol', '@carol']]) {
    await alice.page.fill('#modal input[placeholder^="Search people"]', query);
    const row = `#modal .picker-results .row-sub:text-is("${handle}")`;
    await alice.page.waitForSelector(row, { timeout: 20000 });
    await alice.page.click(row);
  }
  await alice.page.click('#modal button.btn-primary:has-text("Create encrypted group")');
  await alice.page.waitForSelector(`#peer-name:text-is("${group}")`, { timeout: 45000 });
  const text = `group across servers ${suffix}`;
  await alice.page.fill('#composer-input', text);
  await alice.page.click('#send-btn');
  await bob.page.waitForSelector(`#conversation-list .row-name:text-is("${group}")`, { timeout: 45000 });
  await bob.page.click(`#conversation-list .row-name:text-is("${group}")`);
  await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
});

// The relay step needs a TURN server behind both servers' ICE settings. CI starts coturn
// and sets AMS_TURN=1, which turns a missing relay into a failure instead of a skip.
const relayOffered = await alice.page.evaluate(async () => (await (await fetch('/api/calls/ice-servers')).json()).relay === true);
if (!relayOffered && process.env.AMS_TURN !== '1') {
  skip('a relay-only call goes through the TURN server', 'no TURN server configured on this stack');
} else {
  await step('a relay-only call goes through the TURN server', async () => {
    if (!relayOffered) throw new Error('AMS_TURN=1 but the server offers no TURN relay');
    for (const s of [alice, bob]) await s.page.evaluate(() => localStorage.setItem('ams.callRelayOnly', '1'));
    try {
      const labels = await placeCall('relay');
      if (!labels.every((t) => t.includes('via relay'))) throw new Error(`not relayed: ${JSON.stringify(labels)}`);
      if (process.env.GITHUB_ACTIONS) console.log(`::notice title=federation::relay-only call connected through TURN: ${labels.join(' / ')}`);
      await hangUp();
    } finally {
      for (const s of [alice, bob]) await s.page.evaluate(() => localStorage.removeItem('ams.callRelayOnly'));
    }
  });
}

await alice.page.screenshot({ path: `${OUT}/federation-alice.png` });
await bob.page.screenshot({ path: `${OUT}/federation-bob.png` });
await browser.close();
console.log('\n' + results.join('\n'));
const relevant = errors.filter((e) => !/favicon|Download the React/.test(e));
if (relevant.length) { console.log('\nBrowser errors:'); relevant.slice(0, 20).forEach((e) => console.log('  ' + e)); }
process.exit(results.some((r) => r.startsWith('FAIL')) ? 1 : 0);
