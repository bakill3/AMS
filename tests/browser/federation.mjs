import { writeFileSync } from 'node:fs';
import { BASE, OUT, apiGet, createGroup, createReport, introduceServers, launchBrowser, openConversation, openConversationId, openSession, send, signIn, skipStep, threadText, waitForMessage, waitUntil } from './harness.mjs';

// A conversation across two AMS servers, driven in two real browsers. alice signs in on
// AMS_URL, bob on AMS_PEER_URL, and the two servers relay MLS ciphertext between them.
// AMS_PEER is the peer's federation host (the part after @ in bob's address).
const PEER_URL = process.env.AMS_PEER_URL || 'http://localhost:8083';
const PEER = process.env.AMS_PEER || new URL(PEER_URL).host;
const browser = await launchBrowser({ media: true });
const report = createReport('federation');
const { step } = report;
const suffix = Math.random().toString(16).slice(2, 8);
// bob is a new account on every run. A stack used before keeps the last run's direct
// conversation with the old bob, whose group holds only that run's devices, which are gone:
// nobody could add this run's devices to it, and the Message button would reopen it.
const bobName = `bob_${suffix}`;
const address = `${bobName}@${PEER}`;

const alice = await openSession(browser, report, 'alice', { base: BASE, permissions: ['microphone'] });
const bob = await openSession(browser, report, 'bob', { base: PEER_URL, permissions: ['microphone'] });
await step('alice signs in on her server, bob on his', async () => {
  await Promise.all([signIn(alice, 'alice', { device: true }), signIn(bob, bobName, { displayName: 'Bob Tanaka', ready: '#new-group', device: true })]);
});

// The conversation alice starts with bob; later steps read it and its mirror on bob's server.
let originId = null;
let originUid = null;
let mirrorId = null;
const needConversation = () => { if (!originId || !mirrorId) throw new Error('needs the conversation from the first steps, which did not complete'); };

await step('alice finds bob on the other server and starts a conversation', async () => {
  await introduceServers(alice, bob);
  // Bob's device has to be in his server's log before alice can add it.
  await waitUntil(alice.page, async (a) => {
    const r = await fetch(`/api/federation/lookup?address=${encodeURIComponent(a)}`);
    const body = await r.json().catch(() => ({}));
    return r.ok && body.devices?.length > 0;
  }, address, { timeout: 30000, interval: 1000, what: 'a device of bob' }).catch(async (e) => {
    const r = await alice.page.evaluate(async (a) => { const x = await fetch(`/api/federation/lookup?address=${encodeURIComponent(a)}`); return { status: x.status, body: await x.text() }; }, address);
    throw new Error(`bob never showed a device: ${JSON.stringify(r).slice(0, 400)} (${e.message.split(String.fromCharCode(10))[0]})`);
  });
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
  const c = await openConversationId(alice);
  const info = (await apiGet(alice, `/api/conversations/${c}`)).conversation;
  if (info.protocol !== 'mls') throw new Error('not MLS: ' + JSON.stringify(info).slice(0, 300));
  if (info.origin_host !== null) throw new Error('alice\'s server should host it, got origin ' + info.origin_host);
  if (!info.remote_members.some((m) => m.address === address && m.verified)) throw new Error('bob is not a verified remote member: ' + JSON.stringify(info.remote_members));
  if (!info.conversation_uid) throw new Error('the conversation has no uid to find its mirror by');
  originId = c;
  originUid = info.conversation_uid;
});

await step('bob\'s server mirrors it and bob joins from the welcome', async () => {
  if (!originId) throw new Error('needs the conversation from the previous step, which did not complete');
  // The mirror carries the origin's uid. On a stack used before, alice's Message button
  // reopens the direct conversation from the last run, so the newest mirror is not it.
  mirrorId = await waitUntil(bob.page, async (uid) => {
    const { conversations } = await (await fetch('/api/conversations')).json();
    return conversations.find((c) => c.origin_host && c.conversation_uid === uid)?.id ?? false;
  }, originUid, { timeout: 30000, interval: 1000 }).catch(() => { throw new Error('no mirrored conversation on bob\'s server'); });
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
  needConversation();
  const text = `across servers ${suffix}`;
  await send(alice, text);
  await waitForMessage(alice, text, { from: 'me', timeout: 15000 });
  try {
    await waitForMessage(bob, text, { timeout: 45000 });
  } catch (e) { console.log('BOB THREAD', JSON.stringify(await threadText(bob), null, 1)); throw e; }
});

await step('bob answers; alice decrypts it and sees who wrote it', async () => {
  needConversation();
  const text = `answer from ${PEER} ${suffix}`;
  await send(bob, text);
  await waitForMessage(bob, text, { from: 'me' });
  try {
    await waitForMessage(alice, text, { timeout: 45000 });
  } catch (e) { console.log('ALICE THREAD', JSON.stringify(await threadText(alice), null, 1)); throw e; }
});

// AMS_BENCH_ROUNDS=n times n messages from alice's click to bob's screen: MLS encryption,
// alice's server, the signed federation hop, bob's server, his stream and decryption.
if (Number(process.env.AMS_BENCH_ROUNDS) > 0) {
  await step('benchmark: delivery time across the two servers', async () => {
    needConversation();
    const rounds = Number(process.env.AMS_BENCH_ROUNDS);
    const times = [];
    for (let i = 0; i < rounds; i++) {
      const text = `bench ${i} ${suffix}`;
      await alice.page.fill('#composer-input', text);
      const t = Date.now();
      await alice.page.click('#send-btn');
      await waitForMessage(bob, text, { timeout: 45000 });
      times.push(Date.now() - t);
      // Paces the rounds to stay well under the send limit (40 per 10 s) whatever the count.
      await alice.page.waitForTimeout(300);
    }
    const sorted = [...times].sort((x, y) => x - y);
    const at = (p) => sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))];
    const result = { rounds, p50_ms: at(0.5), p95_ms: at(0.95), max_ms: sorted.at(-1), samples_ms: times };
    writeFileSync(`${OUT}/bench-federation.json`, JSON.stringify(result, null, 1));
    console.log('federation delivery', JSON.stringify(result));
    // Every sample in the notice: with 20 messages the p95 is one or two of them, and the
    // notice is readable without downloading the artifact.
    if (process.env.GITHUB_ACTIONS) console.log(`::notice title=federation benchmark::${rounds} messages, p50 ${result.p50_ms} ms, p95 ${result.p95_ms} ms, max ${result.max_ms} ms; in order: ${times.join(' ')}`);
  });
}

await step('both servers hold ciphertext only', async () => {
  needConversation();
  const origin = (await apiGet(alice, `/api/conversations/${originId}/messages`)).messages;
  const mirror = (await apiGet(bob, `/api/conversations/${mirrorId}/messages`)).messages;
  const dump = JSON.stringify([origin, mirror]);
  if (dump.includes('across servers') || dump.includes('answer from')) throw new Error('plaintext reached a server');
  const count = (rows) => rows.filter((r) => r.kind === 'message').length;
  if (count(origin) < 2 || count(mirror) < 2) throw new Error(`message rows: origin ${count(origin)}, mirror ${count(mirror)}`);
});

await step('a contact on another server raises no transparency warning', async () => {
  needConversation();
  // Bob's keys are in his own server's log, not alice's; her server checked them on lookup.
  // A reload audits again with bob among the known users.
  await alice.page.reload();
  await alice.page.waitForSelector('.conversation-list .row', { timeout: 30000 });
  await alice.page.waitForSelector('#trust-bar.ok, #trust-bar.bad', { timeout: 30000 });
  const bar = await alice.page.locator('#trust-bar').innerText();
  if (!bar.startsWith('Keys verified')) throw new Error(`trust bar says: ${bar}`);
  // The reload reopens the conversation from the URL.
  await alice.page.waitForSelector('#peer-name:has-text("Bob")', { timeout: 30000 });
});

await step('the member list shows bob as a member on another server', async () => {
  needConversation();
  await alice.page.click(`#conversation-list .row[data-id="${originId}"]`);
  await alice.page.waitForSelector('#peer-name:has-text("Bob")', { timeout: 15000 });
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
  needConversation();
  await alice.page.click(`#conversation-list .row[data-id="${originId}"]`);
  await alice.page.waitForSelector('#peer-name:has-text("Bob")', { timeout: 15000 });
  await bob.page.click(`#conversation-list .row[data-id="${mirrorId}"]`);
  await bob.page.waitForSelector('#peer-name:has-text("Alice")', { timeout: 15000 });
  await placeCall('direct');
  await alice.page.screenshot({ path: `${OUT}/federation-call.png` });
  await hangUp();
});

// The new-group picker finds people on other servers by address; a group with one of them
// and a local contact must reach both.
const acrossGroup = `Across ${suffix}`;
let acrossGroupMade = false;
await step('a group made from the picker includes a contact on another server', async () => {
  await createGroup(alice, acrossGroup, [address, 'carol'], { timeout: 45000 });
  const text = `group across servers ${suffix}`;
  await send(alice, text);
  await bob.page.waitForSelector(`#conversation-list .row-name:text-is("${acrossGroup}")`, { timeout: 45000 });
  await bob.page.click(`#conversation-list .row-name:text-is("${acrossGroup}")`);
  await waitForMessage(bob, text, { timeout: 45000 });
  acrossGroupMade = true;
});

// Alice now shares two conversations with bob. A reload audits both at once; bob must be
// looked up once at a time, since the server allows each user 30 lookups a minute and a
// larger account would run out on page load.
await step('a reload looks a person on another server up once at a time, however many conversations share them', async () => {
  if (!acrossGroupMade) throw new Error('needs the group across servers');
  const inFlight = new Map();
  let most = 0;
  let total = 0;
  const lookupOf = (r) => (r.url().includes('/api/federation/lookup?') ? new URL(r.url()).searchParams.get('address') : null);
  const started = (r) => {
    const a = lookupOf(r);
    if (!a) return;
    total++;
    inFlight.set(a, (inFlight.get(a) ?? 0) + 1);
    most = Math.max(most, inFlight.get(a));
  };
  const ended = (r) => { const a = lookupOf(r); if (a) inFlight.set(a, inFlight.get(a) - 1); };
  alice.page.on('request', started);
  alice.page.on('requestfinished', ended);
  alice.page.on('requestfailed', ended);
  try {
    await alice.page.reload();
    await alice.page.waitForSelector('#trust-bar.ok, #trust-bar.bad', { timeout: 30000 });
    await alice.page.waitForTimeout(1500);
  } finally {
    alice.page.off('request', started);
    alice.page.off('requestfinished', ended);
    alice.page.off('requestfailed', ended);
  }
  if (total === 0) throw new Error('the reload looked nobody up');
  if (most > 1) throw new Error(`${address} was looked up ${most} times at once (${total} lookups in all)`);
});

// The relay step needs a TURN server behind both servers' ICE settings. CI starts coturn
// and sets AMS_TURN=1, which turns a missing relay into a failure instead of a skip.
await step('a relay-only call goes through the TURN server', async () => {
  const relayOffered = (await apiGet(alice, '/api/calls/ice-servers')).relay === true;
  if (!relayOffered && process.env.AMS_TURN !== '1') skipStep('no TURN server configured on this stack');
  if (!relayOffered) throw new Error('AMS_TURN=1 but the server offers no TURN relay');
  // A group call in the group across the two servers; carol stays offline.
  if (!acrossGroupMade) throw new Error('needs the group from the picker step, which did not complete');
  await openConversation(alice, acrossGroup);
  await openConversation(bob, acrossGroup);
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

await alice.page.screenshot({ path: `${OUT}/federation-alice.png` });
await bob.page.screenshot({ path: `${OUT}/federation-bob.png` });
await report.finish(browser);
