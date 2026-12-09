import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { BASE, OUT, answerReauth, apiGet, closeSession, createGroup, createReport, introduceServers, launchBrowser, openConversation, openConversationId, openSession, pickPeople, replacePage, send, signIn, skipStep, threadText, waitForDevice, waitForMessage, waitForSettledText, watchPage } from './harness.mjs';

// Drives the real app in a real browser. Needs a running AMS with the demo users seeded
// (SEED_DEMO=true); see harness.mjs for AMS_URL, AMS_CHROME and AMS_SHOTS. AMS_PEER (and
// AMS_PEER_URL, to introduce the two servers first) enable the federation lookup step.
const browser = await launchBrowser({ media: true });
const report = createReport('mls');
const { step } = report;
const session = (label) => openSession(browser, report, label, { permissions: ['microphone'] });
const suffix = Math.random().toString(16).slice(2, 8);
const alice = await session('alice'); const bob = await session('bob'); const carol = await session('carol');
// When bob last posted to a conversation: the cover-traffic step waits out the read marker
// that his browser sends a few seconds after each of his sealed posts.
let bobLastSealedPost = 0;
bob.page.on('request', (r) => { if (r.method() === 'POST' && /\/(sealed|messages)$/.test(r.url())) bobLastSealedPost = Date.now(); });

// What later steps build on. The step that makes each one fills it in; a step that needs one
// calls need() first, so when the setup step failed it fails at once and names the missing
// setup, instead of timing out on a selector. inGroup() then puts the tabs it uses on the
// group, so a step does not depend on where the previous one left them.
const groupName = `MLS squad ${suffix}`;
const communityName = `Hill Runners ${suffix}`;
const channelName = `Announcements ${suffix}`;
const made = { group: null, bound: null, community: false, channel: false, secondDevice: false };
const SETUP = {
  group: 'alice creates an MLS group with bob and carol',
  bound: 'a Welcome the server delivers under another conversation on first contact is refused by its MLS binding',
  community: 'alice starts a community and adds bob and carol',
  channel: 'a channel: the owner posts, members read, and a member\'s forged post is dropped by every browser',
  secondDevice: 'a second device of alice joins the group and receives history',
};
function need(...what) {
  for (const w of what) if (!made[w]) throw new Error(`needs the setup from "${SETUP[w]}", which did not complete`);
}
/** Opens the MLS group in each tab that is not already showing it. */
async function inGroup(...sessions) {
  need('group');
  for (const s of sessions) {
    if ((await s.page.textContent('#peer-name').catch(() => null)) === groupName) continue;
    const row = `#conversation-list .row[data-id="${made.group.id}"]`;
    await s.page.waitForSelector(row, { timeout: 30000 });
    await s.page.click(row);
    await s.page.waitForSelector(`#peer-name:text-is("${groupName}")`, { timeout: 15000 });
  }
}
/** Opens the community's channel in each tab that is not already showing it. */
async function openChannel(...sessions) {
  need('channel');
  for (const s of sessions) {
    if ((await s.page.textContent('#peer-name').catch(() => null)) === channelName) continue;
    await s.page.click(`#conversation-list .row[data-id="${made.channel.id}"]`);
    await s.page.waitForSelector(`#peer-name:text-is("${channelName}")`, { timeout: 15000 });
  }
}
/**
 * Has the peer server (AMS_PEER_URL) and this one pin each other before alice's lookup, as
 * federation.mjs does; see introduceServers for why a local stack needs it. Signs in the
 * peer's seeded carol, an account no other suite uses, and closes that tab again.
 */
async function introducePeer() {
  if (!process.env.AMS_PEER_URL) return;
  const peerCarol = await openSession(browser, report, 'carol on the peer', { base: process.env.AMS_PEER_URL });
  try {
    await signIn(peerCarol, 'carol');
    await introduceServers(alice, peerCarol);
  } finally {
    await closeSession(report, peerCarol);
  }
}
/** Shows the community in the side drawer, where its owner manages channels and members. */
async function openCommunity(s) {
  need('community');
  if (await s.page.locator(`#drawer.open #drawer-title:text-is("${communityName}")`).count()) return;
  await s.page.click('#communities-btn');
  await s.page.click(`.drawer .community-row:has-text("${communityName}")`);
  await s.page.waitForSelector(`#drawer-title:text-is("${communityName}")`, { timeout: 15000 });
}
await step('the page pins every module and the wasm core: altered or unlisted code is refused', async () => {
  const page = await alice.ctx.newPage();
  try {
    await page.route('**/assets/crdt.js', async (r) => { const orig = await r.fetch(); await r.fulfill({ response: orig, body: (await orig.text()) + String.fromCharCode(10) + '// altered' }); });
    await page.route('**/assets/core/ams_core_bg.wasm', async (r) => { const orig = await r.fetch(); const b = await orig.body(); b[100] ^= 1; await r.fulfill({ response: orig, body: b }); });
    await page.goto(`${BASE}/login`);
    const got = await page.evaluate(async () => {
      const load = (u) => import(u).then(() => 'loaded', () => 'blocked');
      const pin = document.querySelector('meta[name="core-wasm-integrity"]')?.content;
      const wasm = await fetch('/assets/core/ams_core_bg.wasm', { integrity: pin }).then((r) => r.arrayBuffer()).then(() => 'loaded', () => 'blocked');
      return { genuine: await load('/assets/transparency.js'), altered: await load('/assets/crdt.js'), unlisted: await load('/assets/noise.js?unlisted'), wasm };
    });
    const want = { genuine: 'loaded', altered: 'blocked', unlisted: 'blocked', wasm: 'blocked' };
    if (JSON.stringify(got) !== JSON.stringify(want)) throw new Error('integrity pins not enforced: ' + JSON.stringify(got));
  } finally {
    await page.close();
  }
});
await step('three users sign in', async () => { await Promise.all([signIn(alice, 'alice'), signIn(bob, 'bob'), signIn(carol, 'carol')]); });
await step('each tab registered an MLS device', async () => {
  for (const s of [alice, bob, carol]) {
    await waitForDevice(s.page);
  }
  const devices = await alice.page.evaluate(async () => (await (await fetch('/api/devices')).json()).devices);
  if (!devices.some((d) => d.packages >= 10)) throw new Error('no key packages published: ' + JSON.stringify(devices));
});
await step('contact discovery sends a hash bucket, never the name', async () => {
  const urls = [];
  const seen = (r) => { if (r.url().includes('/api/users')) urls.push(r.url()); };
  alice.page.on('request', seen);
  // Someone alice has never talked to: the browser has to ask the server, by bucket.
  const handle = `stranger_${suffix}`;
  await alice.page.fill('#search', handle);
  await alice.page.waitForSelector('#search-results .empty-note', { timeout: 15000 });
  // Someone she knows resolves too, with or without a round trip.
  await alice.page.fill('#search', 'carol');
  await alice.page.waitForSelector('#search-results .row-name:text-is("Carol Okafor")', { timeout: 15000 });
  await alice.page.keyboard.press('Escape');
  alice.page.off('request', seen);
  if (!urls.length) throw new Error('no discovery request was made');
  for (const u of urls) {
    if (!/\/api\/users\/discover\?bucket=\d+$/.test(u)) throw new Error('unexpected lookup URL: ' + u);
    if (u.includes(handle) || u.includes('carol')) throw new Error('the username reached the server: ' + u);
  }
});
await step('a key package the server swaps between devices is refused before anyone is added', async () => {
  // The server rotates the packages so each row carries the next device's package. Every
  // package is validly signed, but by a device other than the one its row names.
  const swap = async (route) => {
    const res = await route.fetch();
    // A refusal (say, the claim limit) goes to the page as it is, and the step reports it.
    if (!res.ok()) return route.fulfill({ response: res });
    const body = await res.json();
    const withPkg = body.devices.filter((d) => d.key_package);
    if (withPkg.length < 2) throw new Error('expected at least two devices with key packages');
    const pkgs = withPkg.map((d) => d.key_package);
    withPkg.forEach((d, i) => { d.key_package = pkgs[(i + 1) % pkgs.length]; });
    await route.fulfill({ response: res, json: body });
  };
  await alice.page.route('**/api/mls/key-packages/claim', swap);
  const before = await alice.page.evaluate(async () => (await (await fetch('/api/conversations')).json()).conversations.length);
  const outcome = await alice.page.evaluate(async () => {
    try { await (await import('/assets/mls.js')).create('group', ['bob', 'carol'], 'should not exist'); return 'created'; } catch (e) { return e.message; }
  });
  await alice.page.unroute('**/api/mls/key-packages/claim', swap);
  if (outcome === 'created' || !/different device|signed by a key other/.test(outcome)) throw new Error('a swapped key package was not refused: ' + outcome);
  const after = await alice.page.evaluate(async () => (await (await fetch('/api/conversations')).json()).conversations.length);
  if (after !== before) throw new Error('a conversation was created from swapped key packages');
});
await step('a device the server slips into a claim for someone else is refused', async () => {
  // alice asks for bob only. The server also returns carol's genuine, logged device: once
  // as a local row and once relabelled as a remote device of an address nobody asked for.
  for (const variant of ['another account', 'relabelled as remote']) {
    const inject = async (route) => {
      const res = await route.fetch({ postData: JSON.stringify({ usernames: ['bob', 'carol'] }) });
      if (!res.ok()) return route.fulfill({ response: res });
      const body = await res.json();
      const carolId = body.users.find((u) => u.username === 'carol')?.id;
      const extra = body.devices.find((d) => d.user_id === carolId && d.key_package);
      if (!extra) throw new Error('carol has no device with a key package');
      if (variant === 'relabelled as remote') Object.assign(extra, { remote: true, address: 'bob@elsewhere.example', user_id: 'bob@elsewhere.example', id: 'bob@elsewhere.example/' + extra.device_id });
      body.devices = body.devices.filter((d) => d.user_id !== carolId || d === extra);
      await route.fulfill({ response: res, json: body });
    };
    await alice.page.route('**/api/mls/key-packages/claim', inject);
    const before = await alice.page.evaluate(async () => (await (await fetch('/api/conversations')).json()).conversations.length);
    const outcome = await alice.page.evaluate(async () => {
      try { await (await import('/assets/mls.js')).create('group', ['bob'], 'should not exist'); return 'created'; } catch (e) { return e.message; }
    });
    await alice.page.unroute('**/api/mls/key-packages/claim', inject);
    if (!/not asked for/.test(outcome)) throw new Error(`${variant}: an unrequested device was not refused: ${outcome}`);
    const after = await alice.page.evaluate(async () => (await (await fetch('/api/conversations')).json()).conversations.length);
    if (after !== before) throw new Error(`${variant}: a conversation was created with an unrequested device`);
  }
});
await step('alice creates an MLS group with bob and carol', async () => {
  await createGroup(alice, groupName, ['bob', 'carol']);
  const c = await openConversationId(alice);
  const info = (await apiGet(alice, `/api/conversations/${c}`)).conversation;
  if (info.protocol !== 'mls') throw new Error('conversation is not MLS: ' + JSON.stringify(info));
  made.group = { id: c };
});
await step('bob and carol receive the welcome and see the group', async () => {
  need('group');
  for (const s of [bob, carol]) await s.page.waitForSelector(`#conversation-list .row[data-id="${made.group.id}"] .row-name:text-is("${groupName}")`, { timeout: 30000 });
});
await step('alice sends; bob and carol decrypt through MLS', async () => {
  await inGroup(alice);
  const text = `mls hello ${suffix}`;
  await alice.page.fill('#composer-input', text);
  await alice.page.click('#send-btn');
  for (const s of [bob, carol]) {
    await inGroup(s);
    try {
      await s.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
    } catch (e) {
      console.log('THREAD DUMP for', s.label, JSON.stringify(await threadText(s), null, 1));
      throw e;
    }
  }
  await alice.page.waitForSelector(`#messages .msg.me .bubble:has-text("${text}")`, { timeout: 15000 });
});
await step('server stored ciphertext only', async () => {
  need('group');
  const c = made.group.id;
  const rows = await alice.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}/messages`)).json()).messages, c);
  const dump = JSON.stringify(rows);
  if (dump.includes('mls hello')) throw new Error('plaintext leaked');
  if (!rows.some((r) => r.version === 4 && r.kind === 'message')) throw new Error('no v4 message rows: ' + dump.slice(0, 300));
});
await step('sealed sender: the stored row names no sender, members still see the name', async () => {
  await inGroup(bob);
  const c = made.group.id;
  const rows = await alice.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}/messages`)).json()).messages, c);
  const msgs = rows.filter((r) => r.version === 4 && r.kind === 'message');
  if (msgs.some((r) => r.sender_id !== null || r.device_id !== null)) throw new Error('a sealed message row names its sender: ' + JSON.stringify(msgs));
  if (msgs.some((r) => !r.sealed_tag)) throw new Error('a message row has no sealed tag');
  const conv = await alice.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}`)).json()).conversation, c);
  if (conv.sealed !== true) throw new Error('conversation is not marked sealed');
  // A commit registers the epoch's key in the background and the next send registers it
  // again; overlapping calls must share one request, or the second can be refused as a
  // different key while the first is still being stored (seen in CI on a forward).
  const posts = [];
  const count = (r) => { if (r.method() === 'POST' && r.url().endsWith(`/conversations/${c}/delivery-key`)) posts.push(r.url()); };
  alice.page.on('request', count);
  const shared = await alice.page.evaluate(async (conversation) => {
    const M = await import('/assets/mls.js');
    const first = M.registerDeliveryKey(conversation);
    const second = M.registerDeliveryKey(conversation);
    await Promise.all([first, second]);
    return first === second;
  }, conv);
  alice.page.off('request', count);
  if (!shared || posts.length !== 1) throw new Error(`two overlapping registrations made ${posts.length} requests (shared promise: ${shared})`);
  // Bob attributes alice's message from the MLS credential, not from the server.
  const sender = await bob.page.evaluate((s) => [...document.querySelectorAll('#messages .msg.peer')].find((n) => n.textContent.includes(`mls hello ${s}`))?.querySelector('.sender')?.textContent ?? null, suffix);
  if (!sender || !sender.startsWith('Alice')) throw new Error(`bob sees sender ${JSON.stringify(sender)}, expected Alice`);
  // The cipher view shows the stored row, not the sender bob's browser worked out.
  await bob.page.click('#cipher-toggle');
  await bob.page.waitForSelector('.messages.cipher .cipher-nonce');
  await waitForSettledText(bob.page, '#messages');
  const label = await bob.page.evaluate((s) => [...document.querySelectorAll('#messages .msg.peer')].find((n) => n.dataset.id && n.querySelector('.cipher-nonce'))?.querySelector('.cipher-nonce')?.textContent ?? null, suffix);
  const banner = await bob.page.textContent('#cipher-banner');
  await bob.page.click('#cipher-toggle');
  if (!label?.includes('stored with no sender')) throw new Error(`cipher view says ${JSON.stringify(label)}`);
  if (!banner.includes('MLS')) throw new Error(`cipher banner describes the wrong protocol: ${banner}`);
  // Replaying a stored blob with its tag is refused, and a cookie-less post with a bad tag is too.
  // The server turns away a post for an epoch the group has left before looking at its tag, so
  // a bad tag is a 403 only while the row's epoch is still the current one.
  const replay = await alice.page.evaluate(async ({ id, row }) => {
    const r = await fetch(`/api/mls/conversations/${id}/sealed`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'omit', body: JSON.stringify({ epoch: row.epoch, message: row.ciphertext, tag: row.sealed_tag }) });
    const bad = await fetch(`/api/mls/conversations/${id}/sealed`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'omit', body: JSON.stringify({ epoch: row.epoch, message: row.ciphertext, tag: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))) }) });
    const { conversation } = await (await fetch(`/api/conversations/${id}`)).json();
    return [r.status, bad.status, conversation.current_epoch];
  }, { id: c, row: msgs[msgs.length - 1] });
  const badTag = msgs[msgs.length - 1].epoch === replay[2] ? 403 : 409;
  if (replay[0] !== 409) throw new Error(`replay returned ${replay[0]}, expected 409`);
  if (replay[1] !== badTag) throw new Error(`bad tag returned ${replay[1]}, expected ${badTag} (row epoch ${msgs[msgs.length - 1].epoch}, group at ${replay[2]})`);
});
await step('bob replies; alice and carol decrypt', async () => {
  await inGroup(alice, bob, carol);
  const text = `bob replies ${suffix}`;
  await bob.page.fill('#composer-input', text);
  await bob.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
  await carol.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
});
await step('on a phone-sized screen the open thread fits the width, with the back and send buttons on screen', async () => {
  await inGroup(carol);
  try {
    for (const width of [390, 360]) {
      await carol.page.setViewportSize({ width, height: 760 });
      await carol.page.waitForSelector('#back-btn', { state: 'visible', timeout: 5000 });
      const fit = await carol.page.evaluate(() => {
        const box = (sel) => document.querySelector(sel).getBoundingClientRect();
        const inside = (r) => r.left >= 0 && r.right <= innerWidth;
        return { scroll: document.documentElement.scrollWidth, width: innerWidth, back: inside(box('#back-btn')), send: inside(box('#send-btn')), input: box('#composer-input').width };
      });
      if (fit.scroll > fit.width) throw new Error(`at ${width}px the page is ${fit.scroll}px wide`);
      if (!fit.back || !fit.send) throw new Error(`at ${width}px the ${fit.back ? 'send' : 'back'} button is off screen`);
      if (fit.input < width / 2) throw new Error(`at ${width}px the message box is only ${Math.round(fit.input)}px wide`);
    }
  } finally {
    await carol.page.setViewportSize({ width: 1280, height: 820 });
  }
});
await step('unsent text stays with its conversation, and a send that fails after a switch comes back to it', async () => {
  await inGroup(carol);
  const { page } = carol;
  const groupRow = `#conversation-list .row[data-id="${made.group.id}"]`;
  const otherRow = `#conversation-list .row:not([data-id="${made.group.id}"])`;
  const leftGroup = () => page.waitForFunction((id) => location.hash !== `#c${id}`, made.group.id, { timeout: 15000 });
  const backToGroup = async () => { await page.click(groupRow); await page.waitForSelector(`#peer-name:text-is("${groupName}")`, { timeout: 15000 }); };
  await page.waitForSelector(otherRow, { timeout: 15000 });

  const draft = `draft for the group ${suffix}`;
  await page.fill('#composer-input', draft);
  await page.click(otherRow);
  await leftGroup();
  if (await page.inputValue('#composer-input') !== '') throw new Error('text written for the group followed into another conversation');
  await backToGroup();
  if (await page.inputValue('#composer-input') !== draft) throw new Error('the group\'s unsent text was not kept');

  // The send is held until carol has opened another conversation, then fails.
  let release;
  const held = new Promise((r) => { release = r; });
  const sealed = `**/api/mls/conversations/${made.group.id}/sealed`;
  const fail = async (route) => { await held; await route.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ error: 'The hosting server could not be reached.' }) }); };
  await page.route(sealed, fail);
  const text = `failed send ${suffix}`;
  try {
    await page.fill('#composer-input', text);
    await page.click('#send-btn');
    await page.click(otherRow);
    await leftGroup();
    release();
    await page.waitForSelector('.toast:has-text("could not be reached")', { timeout: 15000 });
    if ((await page.inputValue('#composer-input')).includes(text)) throw new Error('the failed message landed in the composer of another conversation');
  } finally {
    release();
    await page.unroute(sealed, fail);
  }
  await backToGroup();
  if (await page.inputValue('#composer-input') !== text) throw new Error(`the failed message did not come back to the group: ${JSON.stringify(await page.inputValue('#composer-input'))}`);
  await page.fill('#composer-input', '');
});
await step('a file sent in an MLS group decrypts for others; the server holds ciphertext', async () => {
  await inGroup(alice, bob);
  const marker = `plain file body ${suffix}`;
  const name = `notes-${suffix}.txt`;
  const upload = alice.page.waitForRequest((r) => r.method() === 'POST' && /\/attachments\/[0-9a-f]{32}$/.test(r.url()), { timeout: 15000 });
  await alice.page.setInputFiles('#file-input', { name, mimeType: 'text/plain', buffer: Buffer.from(marker) });
  // The key travels inside the MLS message; what the server receives must not contain the text.
  const sent = (await upload).postDataBuffer();
  if (!sent || sent.length < marker.length + 40 || sent.includes(Buffer.from(marker))) throw new Error('upload was not ciphertext');
  await alice.page.waitForSelector('#attach-tray .tray-chip:not(.busy)', { timeout: 15000 });
  await alice.page.click('#send-btn');
  const button = bob.page.locator(`#messages .msg.peer .att-file:has-text("${name}")`);
  await button.waitFor({ timeout: 30000 });
  const [download] = await Promise.all([bob.page.waitForEvent('download', { timeout: 15000 }), button.click()]);
  const body = readFileSync(await download.path(), 'utf8');
  if (body !== marker) throw new Error(`bob decrypted ${JSON.stringify(body.slice(0, 40))}`);
});
await step('a large file uploads in sealed chunks, resumes after a reload, and decrypts for others', async () => {
  await inGroup(alice, bob);
  // 2.5 MiB of random bytes: three chunks, the last one short.
  const size = Math.floor(2.5 * 1024 * 1024);
  const body = Buffer.alloc(size);
  for (let i = 0; i < size; i += 65536) crypto.getRandomValues(body.subarray(i, Math.min(i + 65536, size)));
  const name = `big-${suffix}.bin`;
  const file = join(tmpdir(), name);
  writeFileSync(file, body);
  const sent = [];
  const seen = (r) => { if (r.method() === 'POST' && /\/api\/uploads\/[0-9a-f]{32}\/chunks\/\d+$/.test(r.url())) sent.push(r.postDataBuffer() ?? Buffer.alloc(0)); };
  alice.page.on('request', seen);
  // Cut the connection after two chunks, the way a dropped network would.
  let chunks = 0;
  const cut = (route) => (++chunks > 2 ? route.abort('internetdisconnected') : route.continue());
  await alice.page.route(/\/api\/uploads\/[0-9a-f]{32}\/chunks\/\d+$/, cut);
  try {
    await alice.page.setInputFiles('#file-input', file);
    await alice.page.waitForSelector('#upload-progress', { timeout: 15000 });
    await alice.page.waitForFunction(() => /resumed/.test([...document.querySelectorAll('.toast')].map((t) => t.textContent).join(' ')), null, { timeout: 60000 });
  } finally {
    await alice.page.unroute(/\/api\/uploads\/[0-9a-f]{32}\/chunks\/\d+$/, cut);
  }

  // A reload forgets the file but not the upload: the tray offers to resume it.
  await alice.page.goto(`${BASE}/chat`);
  await alice.page.waitForSelector('.conversation-list .row', { timeout: 20000 });
  await inGroup(alice);
  const chip = alice.page.locator(`#attach-tray .tray-chip:has-text("Unfinished upload: ${name}")`);
  await chip.waitFor({ timeout: 15000 });
  const before = sent.length;
  const [chooser] = await Promise.all([alice.page.waitForEvent('filechooser', { timeout: 10000 }), chip.locator('button:has-text("Resume")').click()]);
  await chooser.setFiles(file);
  // The finished attachment, not the "Unfinished upload" chip it replaces.
  await alice.page.waitForSelector(`#attach-tray .tray-chip:has-text("${name}"):not(.busy):not([data-upload])`, { timeout: 60000 });
  alice.page.off('request', seen);
  const resumed = sent.length - before;
  if (resumed !== 1) throw new Error(`resuming sent ${resumed} chunks; only the missing one should go`);
  const marker = body.subarray(1000, 1064);
  if (sent.some((b) => b.includes(marker))) throw new Error('a chunk went up in the clear');

  await alice.page.click('#send-btn');
  const button = bob.page.locator(`#messages .msg.peer .att-file:has-text("${name}")`);
  await button.waitFor({ timeout: 30000 });
  const [download] = await Promise.all([bob.page.waitForEvent('download', { timeout: 60000 }), button.click()]);
  const got = readFileSync(await download.path());
  if (!got.equals(body)) throw new Error(`bob got ${got.length} bytes that do not match the ${body.length} sent`);
});
await step('a voice message records, encrypts and plays back on another device', async () => {
  await inGroup(alice, bob);
  await alice.page.click('#mic-btn');
  await alice.page.waitForSelector('#attach-tray .tray-chip.recording', { timeout: 10000 });
  // Record until the tray's own clock shows the clip is long enough to have a length to show.
  await alice.page.waitForSelector('#attach-tray .tray-chip.recording:has-text("Recording 0:02")', { timeout: 10000 });
  await alice.page.click('#attach-tray button[aria-label="Stop and attach"]');
  await alice.page.waitForSelector('#attach-tray .tray-chip:has-text("voice-message"):not(.busy)', { timeout: 15000 });
  await alice.page.click('#send-btn');
  const play = bob.page.locator('#messages .msg.peer .voice-play').last();
  await play.waitFor({ timeout: 30000 });
  const label = await play.textContent();
  if (!/Voice message\s*0:0[1-3]/.test(label)) throw new Error(`unexpected label ${label}`);
  await play.click();
  await bob.page.waitForSelector('#messages .att-voice audio[src^="blob:"]', { timeout: 15000 }).catch(async (e) => {
    const toasts = await bob.page.locator('.toast').allTextContents().catch(() => []);
    throw new Error(`${e.message.split(String.fromCharCode(10))[0]} toasts=${JSON.stringify(toasts)}`);
  });
  const duration = await bob.page.evaluate(() => new Promise((resolve) => {
    const a = [...document.querySelectorAll('#messages .att-voice audio')].pop();
    if (a.readyState >= 1) return resolve(a.duration);
    a.addEventListener('loadedmetadata', () => resolve(a.duration), { once: true });
    a.addEventListener('error', () => resolve(-1), { once: true });
  }));
  if (duration === -1) throw new Error('bob could not decode the decrypted audio');
});
await step('a group call connects over WebRTC with signalling only inside MLS messages', async () => {
  // Everything alice posts during the call: none of it may carry SDP in the clear.
  const bodies = [];
  const watch = (r) => { if (r.method() === 'POST') bodies.push(r.postDataBuffer() ?? Buffer.alloc(0)); };
  await inGroup(alice, bob, carol);
  alice.page.on('request', watch);
  try {
    await alice.page.click('#call-voice');
    await alice.page.waitForSelector('#call-panel', { timeout: 10000 });
    await bob.page.waitForSelector('#call-incoming button:has-text("Accept")', { timeout: 20000 });
    await carol.page.waitForSelector('#call-incoming', { timeout: 20000 });
    await bob.page.click('#call-incoming button:has-text("Accept")');
    const connected = '#call-panel .call-tile figcaption small:text-is("connected")';
    await alice.page.waitForSelector(connected, { timeout: 30000 });
    await bob.page.waitForSelector(connected, { timeout: 30000 });
    // Audio actually flows: bob's tile for alice holds a live audio track. A plain function:
    // waitForFunction takes the promise an async one returns as truthy and never checks.
    await bob.page.waitForFunction(() => {
      for (const v of document.querySelectorAll('#call-panel .call-tile video')) {
        const track = v.srcObject?.getAudioTracks?.()[0];
        if (track && track.readyState === 'live' && !v.classList.contains('self')) return true;
      }
      return false;
    }, null, { timeout: 15000 });
    await alice.page.screenshot({ path: `${OUT}/call.png` });
    for (const b of bodies) {
      for (const marker of ['a=fingerprint', 'a=ice-ufrag', 'v=0\r\n']) if (b.includes(Buffer.from(marker))) throw new Error(`a POST carried "${marker.trim()}" in the clear`);
    }
    if (bodies.length < 2) throw new Error(`expected the ring and an offer to be posted, saw ${bodies.length} requests`);
    await alice.page.click('#call-panel .call-btn.hangup');
    await alice.page.waitForSelector('#call-panel', { state: 'detached', timeout: 10000 });
    await bob.page.waitForSelector('#call-panel', { state: 'detached', timeout: 20000 });
    // Carol never answered; the caller leaving takes the ring away.
    await carol.page.waitForSelector('#call-incoming', { state: 'detached', timeout: 20000 });
    await bob.page.waitForSelector('#messages .sys.call-row', { timeout: 10000 });
    // The call is over for everyone, so its row no longer offers to join it.
    for (const s of [alice, bob]) await s.page.waitForFunction(() => { const rows = document.querySelectorAll('#messages .sys.call-row'); return rows.length && !rows[rows.length - 1].querySelector('button'); }, null, { timeout: 15000 }).catch((e) => { throw new Error(`${s.label} still offers to join the ended call: ${e.message.split(String.fromCharCode(10))[0]}`); });
  } finally {
    alice.page.off('request', watch);
  }
});
await step('call signals that are stale, unattributed or from outside the group do not ring', async () => {
  // Fed straight to the call module that the app uses, as decrypted payloads would be.
  await inGroup(carol);
  const outcome = await carol.page.evaluate(async (cid) => {
    const Calls = await import('/assets/calls.js');
    const mls = await import('/assets/mls.js');
    const c = (await (await fetch(`/api/conversations/${cid}`)).json()).conversation;
    const member = mls.membersOf(c).map((m) => m.identity).find((id) => id.startsWith('bob/'));
    const id = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
    let n = -1000;
    const ring = (from, at) => Calls.receive(cid, { id: n--, created_at: new Date().toISOString(), payload: { call: { id: id(), op: 'ring', at } } }, from);
    const banner = () => !!document.getElementById('call-incoming');
    ring(member, Date.now() - 10 * 60_000); const old = banner();
    ring(member, undefined); const unsigned = banner();
    ring('mallory/ffffffffffffffff', Date.now()); const outsider = banner();
    ring(null, Date.now()); const unattributed = banner();
    ring(member, Date.now()); const valid = banner();
    Calls.decline();
    return { member: !!member, old, unsigned, outsider, unattributed, valid };
  }, made.group.id);
  if (!outcome.member) throw new Error('bob has no leaf in carol\'s tree');
  if (!outcome.valid) throw new Error('control: a fresh ring from a member did not ring');
  for (const k of ['old', 'unsigned', 'outsider', 'unattributed']) if (outcome[k]) throw new Error(`a ${k} ring was shown`);
});
await step('polls, pins and on-device search work inside the MLS group, server-blind', async () => {
  await inGroup(alice, bob, carol);
  const question = `Which storm next ${suffix}?`;
  const posted = [];
  const watch = (r) => { if (r.method() === 'POST') posted.push(r.postDataBuffer() ?? Buffer.alloc(0)); };
  alice.page.on('request', watch);
  try {
    await alice.page.click('#poll-btn');
    await alice.page.fill('#poll-question', question);
    const opts = alice.page.locator('#modal .poll-options input');
    await opts.nth(0).fill('Supercell');
    await opts.nth(1).fill('Derecho');
    await opts.nth(2).fill('Haboob');
    await alice.page.click('#poll-create');
    // Bob and carol vote; everyone converges on the same tally.
    for (const [s, choice] of [[bob, 'Derecho'], [carol, 'Derecho'], [alice, 'Supercell']]) {
      const opt = s.page.locator(`#messages .msg .poll:has-text("${question}") .poll-opt:has-text("${choice}")`);
      await opt.waitFor({ timeout: 30000 });
      await opt.click();
      await s.page.waitForSelector(`#messages .msg .poll:has-text("${question}") .poll-opt.picked:has-text("${choice}")`, { timeout: 30000 });
    }
    for (const s of [alice, bob, carol]) {
      await s.page.waitForSelector(`#messages .poll:has-text("${question}") .poll-opt:has-text("Derecho") small:text-is("2 · 67%")`, { timeout: 30000 });
      await s.page.waitForSelector(`#messages .poll:has-text("${question}") .poll-foot:has-text("3 votes")`, { timeout: 30000 });
    }
    // Changing a vote replaces the earlier ballot instead of adding one.
    await bob.page.click(`#messages .poll:has-text("${question}") .poll-opt:has-text("Haboob")`);
    await carol.page.waitForSelector(`#messages .poll:has-text("${question}") .poll-opt:has-text("Haboob") small:text-is("1 · 33%")`, { timeout: 30000 });
    await carol.page.waitForSelector(`#messages .poll:has-text("${question}") .poll-opt:has-text("Derecho") small:text-is("1 · 33%")`, { timeout: 30000 });

    // Carol pins the poll; the bar appears for everyone and jumps to it.
    const pollMsg = carol.page.locator(`#messages .msg:has(.poll:has-text("${question}"))`);
    await pollMsg.hover();
    await pollMsg.locator('[data-act="pin"]').click();
    for (const s of [alice, bob, carol]) await s.page.waitForSelector(`#pin-bar:not([hidden]) .pin-text:has-text("${question}")`, { timeout: 30000 });
    // Rendered again straight after the jump, as a receipt or a refresh does: the highlight
    // and the position must survive it (the render used to snap back to the bottom).
    await alice.page.evaluate(async () => {
      const thread = await import('/assets/chat/thread.js');
      document.querySelector('#pin-bar .pin-jump').click();
      thread.renderMessages();
    });
    await alice.page.waitForSelector(`#messages .msg.flash:has(.poll:has-text("${question}"))`, { timeout: 10000 });
    await alice.page.waitForTimeout(1500);
    const inView = await alice.page.evaluate((q) => {
      const box = document.querySelector('#messages').getBoundingClientRect();
      const r = [...document.querySelectorAll('#messages .msg')].find((n) => n.querySelector('.poll')?.textContent.includes(q))?.getBoundingClientRect();
      return !!r && r.bottom > box.top && r.top < box.bottom;
    }, question);
    if (!inView) throw new Error('the jump to the pinned poll was undone by a render');
    await alice.page.screenshot({ path: `${OUT}/poll.png` });

    // Nothing alice posted carried the question or the options in the clear.
    for (const b of posted) for (const t of [question, 'Supercell', 'Derecho', 'Haboob']) if (b.includes(Buffer.from(t))) throw new Error(`a POST carried "${t}" in the clear`);
  } finally {
    alice.page.off('request', watch);
  }

  // Search runs in the browser: typing a query sends no request containing it.
  const needle = `vortex${suffix}`;
  await bob.page.fill('#composer-input', `the ${needle} formed at dusk`);
  await bob.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .bubble:has-text("${needle}")`, { timeout: 30000 });
  const urls = [];
  const spy = (r) => urls.push(r.url() + ' ' + (r.postData() ?? ''));
  alice.page.on('request', spy);
  try {
    await alice.page.click('#search');
    await alice.page.fill('#search', needle);
    await alice.page.waitForSelector(`#search-results .msg-hit:has(mark:text-is("${needle}"))`, { timeout: 15000 });
    if (urls.some((u) => u.includes(needle))) throw new Error('the search query was sent to the server');
    await alice.page.click(`#search-results .msg-hit:has(mark:text-is("${needle}"))`);
    await alice.page.waitForSelector(`#messages .msg.flash .bubble:has-text("${needle}")`, { timeout: 10000 });
  } finally {
    alice.page.off('request', spy);
  }
  // After a reload no thread is open in memory: the hit can only come from the plaintext
  // this device kept, encrypted at rest, for MLS history.
  await alice.page.goto(`${BASE}/chat`);
  await alice.page.waitForSelector('.conversation-list .row', { timeout: 20000 });
  await waitForDevice(alice.page);
  const loaded = await alice.page.evaluate(() => document.querySelectorAll('#messages .msg').length);
  if (loaded) throw new Error('expected no conversation open after the reload');
  const stored = await alice.page.evaluate((n) => Object.values(localStorage).some((v) => v.includes(n)), needle);
  if (stored) throw new Error('kept plaintext is readable in localStorage');
  await alice.page.click('#search');
  await alice.page.fill('#search', needle);
  await alice.page.waitForSelector(`#search-results .msg-hit:has(mark:text-is("${needle}"))`, { timeout: 15000 });
  await alice.page.click(`#search-results .msg-hit:has(mark:text-is("${needle}"))`);
  await alice.page.waitForSelector(`#messages .msg .bubble:has-text("${needle}")`, { timeout: 20000 });
});
await step('search by meaning runs a model in the browser and finds what shares no words with the query', async () => {
  // The model files are installed by `bin/ams ai:fetch` (the Docker image does it at build
  // time). Without them the setting stays disabled and the step cannot run, so it is skipped,
  // except under GitHub Actions or with AMS_AI=1, where the image is expected to have them.
  const ready = await alice.page.evaluate(async () => {
    const r = await fetch('/ai/ready.json', { cache: 'no-cache' });
    return r.ok ? (await r.json().catch(() => null))?.features ?? null : null;
  });
  if (!ready?.embed) {
    if (process.env.GITHUB_ACTIONS || process.env.AMS_AI === '1') throw new Error('the server has no embedding model under /ai/ (bin/ams ai:fetch)');
    skipStep('no embedding model under /ai/ on this server (run bin/ams ai:fetch to install it)');
  }
  await inGroup(alice, bob);
  const said = `My flight lands around nine tomorrow morning ${suffix}`;
  await bob.page.fill('#composer-input', said);
  await bob.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .bubble:has-text("${said}")`, { timeout: 30000 });
  await alice.page.click('#me-button');
  await alice.page.waitForFunction(() => document.querySelector('#ai-toggle') && !document.querySelector('#ai-toggle').disabled, null, { timeout: 15000 });
  if (!(await alice.page.isChecked('#ai-toggle'))) await alice.page.check('#ai-toggle');
  await alice.page.keyboard.press('Escape');
  // Every request while the model loads and runs must stay on this deployment (its realtime
  // server and relay are other localhost ports here): no CDN, no model hub.
  const away = [];
  const spy = (r) => { const u = new URL(r.url()); if (/^https?:$/.test(u.protocol) && u.hostname !== new URL(BASE).hostname) away.push(r.url()); };
  alice.page.on('request', spy);
  try {
    await alice.page.click('#search');
    await alice.page.fill('#search', 'airplane arrival');
    await alice.page.waitForSelector(`#search-results .msg-hit:has-text("${suffix}"):has-text("flight lands")`, { timeout: 180000 });
    if (away.length) throw new Error(`requests left the server: ${away.slice(0, 3).join(', ')}`);
  } finally {
    alice.page.off('request', spy);
  }
  await alice.page.click('#search-results .msg-hit:has-text("flight lands")');
  await alice.page.waitForSelector(`#messages .msg .bubble:has-text("${said}")`, { timeout: 10000 });
});
await step('a reply starts a thread that members open and continue in a side panel', async () => {
  await inGroup(alice, bob, carol);
  const root = `thread root ${suffix}`;
  await alice.page.fill('#composer-input', root);
  await alice.page.click('#send-btn');
  const rootMsg = (s) => s.page.locator(`#messages .msg:has(.bubble:text-is("${root}")), #messages .msg:has(.bubble:has-text("${root}"))`).last();
  await bob.page.waitForSelector(`#messages .bubble:has-text("${root}")`, { timeout: 30000 });
  await rootMsg(bob).hover();
  await rootMsg(bob).locator('[data-act="reply"]').click();
  await bob.page.fill('#composer-input', `first in thread ${suffix}`);
  await bob.page.click('#send-btn');
  await carol.page.waitForSelector(`#messages .msg:has(.bubble:has-text("${root}")) .thread-chip:has-text("1 reply")`, { timeout: 30000 });
  await carol.page.click(`#messages .msg:has(.bubble:has-text("${root}")) .thread-chip`);
  await carol.page.waitForSelector(`.drawer.open .thread-item.root:has-text("${root}")`, { timeout: 10000 });
  await carol.page.waitForSelector(`.drawer.open .thread-item:has-text("first in thread ${suffix}")`, { timeout: 10000 });
  await carol.page.fill('#thread-input', `second in thread ${suffix}`);
  await carol.page.click('#thread-send');
  for (const s of [alice, bob, carol]) await s.page.waitForSelector(`#messages .msg:has(.bubble:has-text("${root}")) .thread-chip:has-text("2 replies")`, { timeout: 30000 });
  // Alice has the panel open when bob's next reply arrives: it updates in place.
  await alice.page.click(`#messages .msg:has(.bubble:has-text("${root}")) .thread-chip`);
  await alice.page.waitForSelector(`.drawer.open .thread-item:has-text("second in thread ${suffix}")`, { timeout: 10000 });
  await bob.page.click(`#messages .msg:has(.bubble:has-text("${root}")) .thread-chip`);
  await bob.page.fill('#thread-input', `third in thread ${suffix}`);
  await bob.page.click('#thread-send');
  await alice.page.waitForSelector(`.drawer.open .thread-item:has-text("third in thread ${suffix}")`, { timeout: 30000 });
  // Closing the panel while a reply is still being sent must keep it closed.
  for (const s of [alice, bob, carol]) { await s.page.keyboard.press('Escape'); await s.page.waitForSelector('#scrim', { state: 'hidden', timeout: 5000 }); }
  // This checks that something does not happen, so there is no state to wait for: give a
  // late re-render from the reply in flight time to reopen the panel.
  await bob.page.waitForTimeout(1500);
  if (await bob.page.locator('.drawer.open').count()) throw new Error('the thread panel reopened after it was closed');
});
await step('a scheduled message stays in the browser until its time, then arrives encrypted', async () => {
  const text = `scheduled ${suffix}`;
  const posted = [];
  const watch = (r) => { if (r.method() === 'POST') posted.push(r.postDataBuffer() ?? Buffer.alloc(0)); };
  await inGroup(alice, bob);
  alice.page.on('request', watch);
  try {
    await alice.page.fill('#composer-input', text);
    await alice.page.click('#send-btn', { button: 'right' });
    await alice.page.waitForSelector('#schedule-at', { timeout: 5000 });
    // A few seconds out; the input works in local minutes, so set the time directly.
    const at = await alice.page.evaluate(async ([t, cid]) => {
      const S = await import('/assets/scheduled.js');
      const when = Date.now() + 6000;
      S.add(cid, when, { v: 2, text: t });
      return when;
    }, [text, made.group.id]);
    await alice.page.keyboard.press('Escape');
    await alice.page.evaluate(() => { document.querySelector('#composer-input').value = ''; });
    await alice.page.click(`#conversation-list .row-name:text-is("${groupName}")`);
    await alice.page.waitForSelector(`#scheduled-bar:not([hidden]) .scheduled-item:has-text("${text}")`, { timeout: 5000 });
    // Nothing is on the server before the time, and the queue is not readable at rest.
    const early = await alice.page.evaluate((t) => Object.values(localStorage).some((v) => v.includes(t)), text);
    if (early) throw new Error('the scheduled text is readable in localStorage');
    if (posted.some((b) => b.includes(Buffer.from(text)))) throw new Error('the scheduled text was posted in the clear');
    const seenEarly = await bob.page.locator(`#messages .bubble:has-text("${text}")`).count();
    if (seenEarly) throw new Error('bob saw the message before its time');
    await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 40000 });
    if (Date.now() < at - 1000) throw new Error('sent early');
    await alice.page.waitForSelector('#scheduled-bar', { state: 'hidden', timeout: 10000 });
    if (posted.some((b) => b.includes(Buffer.from(text)))) throw new Error('the scheduled text was posted in the clear');
  } finally {
    alice.page.off('request', watch);
  }
});
await step('alice starts a community and adds bob and carol', async () => {
  await alice.page.click('#communities-btn');
  await alice.page.fill('#community-title', communityName);
  await alice.page.click('#community-create');
  await alice.page.waitForSelector(`#drawer-title:text-is("${communityName}")`, { timeout: 15000 });
  await alice.page.click('#community-add');
  await pickPeople(alice.page, ['bob', 'carol']);
  await alice.page.click('#modal button.btn-primary:has-text("Add to community")');
  await alice.page.waitForSelector('.drawer .member[data-username="carol"]', { timeout: 15000 });
  made.community = true;
  // The others learn about it from the realtime event, without reloading.
  await bob.page.click('#communities-btn');
  await bob.page.waitForSelector(`.drawer .community-row:has-text("${communityName}")`, { timeout: 15000 });
  await bob.page.keyboard.press('Escape');
});
await step('a channel: the owner posts, members read, and a member\'s forged post is dropped by every browser', async () => {
  await openCommunity(alice);
  await alice.page.click('#community-new-channel');
  await alice.page.fill('#community-conv-title', channelName);
  await alice.page.click('#community-conv-create');
  await alice.page.waitForSelector(`#peer-name:text-is("${channelName}")`, { timeout: 30000 });
  const channelId = await openConversationId(alice);
  const info = (await apiGet(alice, `/api/conversations/${channelId}`)).conversation;
  if (!info.broadcast || info.protocol !== 'mls' || !info.community_id) throw new Error('not an MLS channel: ' + JSON.stringify({ b: info.broadcast, p: info.protocol, k: info.community_id }));
  made.channel = { id: channelId };
  for (const s of [bob, carol]) {
    await s.page.waitForSelector(`#conversation-list .row-name:text-is("${channelName}")`, { timeout: 30000 });
    await s.page.click(`#conversation-list .row-name:text-is("${channelName}")`);
    await s.page.waitForSelector('#composer-input[disabled]', { timeout: 15000 });
  }
  const first = `Trail closed Saturday ${suffix}`;
  await alice.page.fill('#composer-input', first);
  await alice.page.click('#send-btn');
  for (const s of [bob, carol]) await s.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${first}")`, { timeout: 30000 });

  // Bob goes around his own UI and posts straight into the channel. The server cannot
  // tell (the post is sealed); alice's and carol's browsers check the MLS sender.
  const forged = `Forged by a member ${suffix}`;
  await bob.page.evaluate(async ([text, cid]) => {
    const m = await import('/assets/mls.js');
    const c = (await (await fetch(`/api/conversations/${cid}`)).json()).conversation;
    const id = [...crypto.getRandomValues(new Uint8Array(8))].map((b) => b.toString(16).padStart(2, '0')).join('');
    const { message, tag } = m.seal(c, { v: 2, id, ts: Date.now(), text });
    await m.postSealed(c, message, tag);
  }, [forged, channelId]);
  const after = `Meet at the gate instead ${suffix}`;
  await alice.page.fill('#composer-input', after);
  await alice.page.click('#send-btn');
  for (const s of [alice, carol]) {
    await s.page.waitForSelector(`#messages .bubble:has-text("${after}")`, { timeout: 30000 });
    if (await s.page.locator(`#messages .bubble:has-text("${forged}")`).count()) throw new Error(`${s.label} shows the forged channel post`);
    if (await s.page.locator(`#conversation-list .row:has-text("${forged}")`).count()) throw new Error(`${s.label} previews the forged channel post`);
  }

  // Made an admin, bob can post, and the others accept it.
  await openCommunity(alice);
  await alice.page.click('.drawer .member[data-username="bob"] button:has-text("Make admin")');
  await bob.page.waitForSelector('#composer-input:not([disabled])', { timeout: 30000 });
  const byAdmin = `Water at the 10k mark ${suffix}`;
  await bob.page.fill('#composer-input', byAdmin);
  await bob.page.click('#send-btn');
  await carol.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${byAdmin}")`, { timeout: 30000 });
  await alice.page.keyboard.press('Escape');
});
await step('a conversation the server points at another of the device\'s groups is refused, not switched', async () => {
  // Bob holds the group and the channel. The server now says the channel runs on the
  // group's MLS group: replies would be encrypted to the group, in the channel's name.
  need('group', 'channel');
  // Bob's tab shows the channel, so the reloads below reopen it from the URL.
  await openChannel(bob);
  const ids = await bob.page.evaluate(async ([g, k]) => {
    const list = (await (await fetch('/api/conversations')).json()).conversations;
    const pick = (t) => list.find((c) => c.title === t);
    return { channel: pick(k).id, groupGid: pick(g).group_id, channelGid: pick(k).group_id };
  }, [groupName, channelName]);
  if (!ids.groupGid || !ids.channelGid || ids.groupGid === ids.channelGid) throw new Error('unexpected group ids ' + JSON.stringify(ids));
  const repoint = async (route) => {
    const res = await route.fetch();
    const body = await res.json();
    for (const c of body.conversations ?? [body.conversation]) if (c && c.id === ids.channel) c.group_id = ids.groupGid;
    await route.fulfill({ response: res, json: body });
  };
  const one = `**/api/conversations/${ids.channel}`;
  await bob.page.route('**/api/conversations', repoint);
  await bob.page.route(one, repoint);
  try {
    await bob.page.reload();
    await bob.page.waitForSelector(`#peer-name:text-is("${channelName}")`, { timeout: 30000 });
    await bob.page.waitForSelector('.toast:has-text("belongs to another conversation")', { timeout: 30000 });
    await bob.page.waitForSelector('#composer-input[disabled]', { timeout: 15000 });
  } finally {
    await bob.page.unroute('**/api/conversations', repoint);
    await bob.page.unroute(one, repoint);
  }
  // With the true record back, the channel works again: the pins did not move.
  await bob.page.reload();
  await bob.page.waitForSelector(`#peer-name:text-is("${channelName}")`, { timeout: 30000 });
  const again = `Still the right channel ${suffix}`;
  await openChannel(alice);
  await alice.page.fill('#composer-input', again);
  await alice.page.click('#send-btn');
  await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${again}")`, { timeout: 30000 });
  const problem = await bob.page.evaluate(() => document.querySelector('#composer-input')?.placeholder ?? '');
  if (problem.includes('refused')) throw new Error('the channel is still refused after the true record came back');
});
await step('a Welcome the server delivers under another conversation on first contact is refused by its MLS binding', async () => {
  // Alice starts two groups with Carol. Carol's server hands her the Welcome of the
  // first one under the second one's conversation id and record, and says that record
  // runs on the first group: on first contact there is no pin yet, so only the binding
  // inside the group can tell. The second group's own Welcome is held back.
  const realName = `Bound ${suffix}`;
  const decoyName = `Decoy ${suffix}`;
  const startGroup = async (title) => {
    await createGroup(alice, title, ['carol']);
    return (await apiGet(alice, '/api/conversations')).conversations.find((c) => c.title === title);
  };
  const ids = {};
  // Carol's tab reloads while a drain may still be fetching through these handlers; a
  // request the reload cancelled cannot be fulfilled any more, and that is not a failure.
  const gone = (e) => { if (!/already handled|closed|cancel/i.test(String(e))) throw e; };
  const relabel = async (route) => {
    const res = await route.fetch().catch(gone);
    if (!res) return;
    const body = await res.json();
    if (ids.real && ids.decoy) {
      body.welcomes = (body.welcomes ?? []).filter((w) => w.conversation_id !== ids.decoy.id).map((w) => (w.conversation_id === ids.real.id
        ? { ...w, conversation_id: ids.decoy.id, conversation_uid: ids.decoy.conversation_uid, title: ids.decoy.title }
        : w));
    } else {
      body.welcomes = [];
    }
    await route.fulfill({ response: res, json: body }).catch(gone);
  };
  const repoint = async (route) => {
    const res = await route.fetch().catch(gone);
    if (!res) return;
    let body;
    try { body = await res.json(); } catch { return route.fulfill({ response: res }).catch(gone); }
    for (const c of body.conversations ?? [body.conversation]) if (c && ids.decoy && ids.real && c.id === ids.decoy.id) c.group_id = ids.real.group_id;
    await route.fulfill({ response: res, json: body }).catch(gone);
  };
  await carol.page.route('**/api/devices/*/welcomes', relabel);
  await carol.page.route('**/api/conversations', repoint);
  await carol.page.route('**/api/conversations/*', repoint);
  try {
    ids.decoy = await startGroup(decoyName);
    ids.real = await startGroup(realName);
    if (!ids.real.conversation_uid || !ids.decoy.conversation_uid || ids.real.conversation_uid === ids.decoy.conversation_uid) throw new Error('expected two conversation uids ' + JSON.stringify([ids.real.conversation_uid, ids.decoy.conversation_uid]));
    await carol.page.reload();
    await carol.page.waitForSelector('.toast:has-text("bound to another conversation")', { timeout: 30000 });
    await carol.page.click(`#conversation-list .row-name:text-is("${decoyName}")`);
    await carol.page.waitForSelector(`#peer-name:text-is("${decoyName}")`, { timeout: 15000 });
    await carol.page.waitForSelector('#composer-input[disabled]', { timeout: 15000 });
    const pinned = await carol.page.evaluate((gid) => {
      for (const store of [localStorage, sessionStorage]) for (let i = 0; i < store.length; i++) {
        const k = store.key(i);
        if (k.endsWith('.pins')) { const p = JSON.parse(store.getItem(k)); if (gid in p.byGroup) return p.byGroup[gid]; }
      }
      return null;
    }, ids.real.group_id);
    if (pinned === ids.decoy.id) throw new Error('the relabelled group was pinned to the decoy conversation');
  } finally {
    await carol.page.unroute('**/api/devices/*/welcomes', relabel);
    await carol.page.unroute('**/api/conversations', repoint);
    await carol.page.unroute('**/api/conversations/*', repoint);
  }
  // With the true records back, the group shows under its own conversation and works.
  await carol.page.reload();
  await carol.page.waitForSelector(`#conversation-list .row-name:text-is("${realName}")`, { timeout: 30000 });
  const text = `Only in the bound group ${suffix}`;
  await openConversation(alice, realName);
  await send(alice, text);
  await openConversation(carol, realName);
  await waitForMessage(carol, text);
  made.bound = ids.real.id;
});
await step('a Welcome whose tree holds a device the conversation does not admit is not joined until it is', async () => {
  // Every leaf of a Welcome's tree is checked against the conversation's device ledger and
  // the log before the group is stored (internal review 2, finding 1). Bob's server hides
  // Alice's device from the ledger, so the tree holds a device nobody admitted: Bob's
  // browser must not join, and must keep the Welcome so it can join once the true record
  // is back.
  const title = `Ledger ${suffix}`;
  const hide = async (route) => {
    const res = await route.fetch();
    let body;
    try { body = await res.json(); } catch { return route.fulfill({ response: res }); }
    for (const c of body.conversations ?? [body.conversation]) {
      if (!c || c.title !== title) continue;
      const alice = (c.members ?? []).find((m) => m.username === 'alice');
      c.device_ledger = (c.device_ledger ?? []).filter((d) => d.user_id !== alice?.id);
    }
    await route.fulfill({ response: res, json: body });
  };
  await bob.page.route('**/api/conversations', hide);
  await bob.page.route('**/api/conversations/*', hide);
  try {
    await createGroup(alice, title, ['bob']);
    await bob.page.waitForSelector(`.toast:has-text("It was not joined")`, { timeout: 30000 });
    await bob.page.click(`#conversation-list .row-name:text-is("${title}")`);
    await bob.page.waitForSelector('#composer-input[disabled]', { timeout: 15000 });
    const pending = await bob.page.evaluate(async (t) => {
      const { devices } = await (await fetch('/api/devices')).json();
      const live = devices.filter((d) => !d.revoked_at);
      const lists = await Promise.all(live.map(async (d) => (await (await fetch(`/api/devices/${d.device_id}/welcomes`)).json()).welcomes ?? []));
      return lists.flat().some((w) => w.title === t);
    }, title);
    if (!pending) throw new Error('the refused Welcome was acknowledged');
  } finally {
    await bob.page.unroute('**/api/conversations', hide);
    await bob.page.unroute('**/api/conversations/*', hide);
  }
  // The Welcome was not acknowledged, so with the true record it is joined.
  await bob.page.reload();
  await bob.page.waitForSelector(`#conversation-list .row-name:text-is("${title}")`, { timeout: 30000 });
  const text = `Admitted at last ${suffix}`;
  await openConversation(alice, title);
  await send(alice, text);
  await openConversation(bob, title);
  await waitForMessage(bob, text, { timeout: 60000 });
});
await step('leaving a community leaves its channels', async () => {
  need('channel');
  await openCommunity(carol);
  carol.page.once('dialog', (d) => d.accept());
  await carol.page.click('#community-leave');
  await carol.page.waitForSelector(`#conversation-list .row-name:text-is("${channelName}")`, { state: 'detached', timeout: 30000 });
  await carol.page.waitForSelector('#scrim', { state: 'hidden', timeout: 15000 });
  await openCommunity(alice);
  await alice.page.waitForSelector('.drawer .member[data-username="carol"]', { state: 'detached', timeout: 15000 });
  await alice.page.keyboard.press('Escape');
  await alice.page.waitForSelector('#scrim', { state: 'hidden', timeout: 5000 });
});
await step('folders are sealed in the browser, filter the list and follow the account to other tabs', async () => {
  need('group');
  const folderName = `Crew ${suffix}`;
  await alice.page.click('#folders-edit');
  await alice.page.click('#folder-new');
  await alice.page.fill('#folder-name', folderName);
  await alice.page.check(`#modal .check-row:has-text("${groupName}") input`);
  await alice.page.click('#folder-save');
  await alice.page.waitForSelector(`#folder-tabs .folder-tab.active:has-text("${folderName}")`, { timeout: 15000 });
  const names = await alice.page.$$eval('#conversation-list .row-name', (els) => els.map((e) => e.textContent.trim()));
  if (names.length !== 1 || names[0] !== groupName) throw new Error(`the folder shows ${JSON.stringify(names)}`);
  // The server holds a padded blob that does not contain the name or the conversation.
  const stored = await alice.page.evaluate(async () => (await (await fetch('/api/account/blobs/folders')).json()));
  const bytes = Buffer.from(stored.blob, 'base64');
  if (bytes.length % 256 !== 0) throw new Error(`folder blob is ${bytes.length} bytes, not padded`);
  if (bytes.includes(Buffer.from(folderName)) || bytes.includes(Buffer.from(groupName))) throw new Error('the folder blob is readable');
  // Another tab of the account unlocks and sees the same folder, then picks up a rename live.
  const tab = await alice.ctx.newPage();
  watchPage(report, alice, tab, 'alice-folders');
  try {
    await tab.goto(`${BASE}/chat`);
    await tab.waitForSelector('#unlock:not([hidden])');
    await tab.fill('#unlock-form input[name=password]', 'atmospheric');
    await tab.click('#unlock-form button[type=submit]');
    await tab.waitForSelector(`#folder-tabs .folder-tab:has-text("${folderName}")`, { timeout: 20000 });
    await alice.page.click('#folders-edit');
    await alice.page.click(`#modal .member:has-text("${folderName}") button:has-text("Edit")`);
    await alice.page.fill('#folder-name', `${folderName} renamed`);
    await alice.page.click('#folder-save');
    await tab.waitForSelector(`#folder-tabs .folder-tab:has-text("${folderName} renamed")`, { timeout: 20000 });
  } finally {
    await tab.close();
  }
  // Leave the list showing everything: later steps find conversations in it.
  await alice.page.click('#folder-tabs .folder-tab[data-folder="all"]');
  await alice.page.waitForSelector('#folder-tabs .folder-tab.active[data-folder="all"]', { timeout: 10000 });
});
await step('a backup restores history this browser lost, and a forged backup is refused', async () => {
  const text = `kept by backup ${suffix}`;
  await inGroup(alice);
  await send(alice, text);
  await alice.page.waitForSelector(`#messages .msg.me .bubble:has-text("${text}")`, { timeout: 30000 });
  const gid = made.group.id;

  await alice.page.click('#me-button');
  const [download] = await Promise.all([alice.page.waitForEvent('download', { timeout: 30000 }), alice.page.click('#backup-download')]);
  const file = join(tmpdir(), `alice-${suffix}.amsbackup`);
  await download.saveAs(file);
  const bytes = readFileSync(file);
  if (!bytes.subarray(0, 13).equals(Buffer.from('AMS-BACKUP-2\n'))) throw new Error(`not a version 2 backup file: ${JSON.stringify(bytes.subarray(0, 13).toString())}`);
  if (!bytes.subarray(13, 21).equals(Buffer.from('AMS-PQ\x01\x02', 'latin1'))) throw new Error('the backup is not sealed with the post-quantum seal');
  if (bytes.includes(Buffer.from(text))) throw new Error('the backup holds the message in the clear');
  await alice.page.keyboard.press('Escape');

  // Lose what this browser kept: the MLS group state stays, the read history goes.
  const dropped = await alice.page.evaluate(() => {
    const keys = Object.keys(localStorage).filter((k) => /^ams\.mls\.\d+\.m\.\d+$/.test(k));
    for (const k of keys) localStorage.removeItem(k);
    return keys.length;
  });
  if (!dropped) throw new Error('nothing was kept to lose');
  await alice.page.goto(`${BASE}/chat`);
  await alice.page.waitForSelector('.conversation-list .row', { timeout: 20000 });
  await inGroup(alice);
  await alice.page.waitForSelector('#messages .msg', { timeout: 20000 });
  if (await alice.page.locator(`#messages .bubble:has-text("${text}")`).count()) throw new Error('history survived without the backup');

  // A backup sealed to alice's key but signed by someone else must not be imported.
  const forged = join(tmpdir(), `forged-${suffix}.amsbackup`);
  const forgedBytes = await alice.page.evaluate(async ([gid, fake]) => {
    const C = await import('/assets/crypto.js');
    const me = JSON.parse(document.querySelector('#app').dataset.me);
    const json = C.utf8(JSON.stringify({ v: 1, user: me.username, created: Date.now(), messages: { 999999: { c: gid, p: { v: 2, id: 'ff', ts: Date.now(), text: fake }, s: me.username } } }));
    const packed = new Uint8Array(await new Response(new Blob([json]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer());
    const other = window.sodium.crypto_sign_keypair();
    const sig = C.signDetached(C.concat(C.utf8('ams:backup:v1:'), packed), other.privateKey);
    const sealed = C.sealKey(C.concat(sig, packed), C.unb64(me.box_public));
    return [...C.concat(C.utf8('AMS-BACKUP-1\n'), sealed)];
  }, [gid, `forged ${suffix}`]);
  writeFileSync(forged, Buffer.from(forgedBytes));
  await alice.page.click('#me-button');
  await alice.page.setInputFiles('#backup-file', forged);
  await alice.page.waitForSelector('.toast:has-text("not made by your account")', { timeout: 15000 });
  // The same classical box relabelled as a post-quantum (version 2) file is refused before
  // anything is opened: no downgrade by rewriting the first line.
  const relabelled = join(tmpdir(), `relabelled-${suffix}.amsbackup`);
  writeFileSync(relabelled, Buffer.concat([Buffer.from('AMS-BACKUP-2\n'), Buffer.from(forgedBytes).subarray(13)]));
  await alice.page.setInputFiles('#backup-file', relabelled);
  await alice.page.waitForSelector('.toast:has-text("says it is post-quantum sealed but is not")', { timeout: 15000 });

  await alice.page.setInputFiles('#backup-file', file);
  await alice.page.waitForSelector('.toast:has-text("Restored")', { timeout: 30000 });
  await alice.page.keyboard.press('Escape');
  await alice.page.waitForSelector(`#messages .msg.me .bubble:has-text("${text}")`, { timeout: 30000 });
  if (await alice.page.locator(`#messages .bubble:has-text("forged ${suffix}")`).count()) throw new Error('the forged history was imported');
});
await step('a shared document: members edit at once, every copy converges, the server sees ciphertext', async () => {
  const docTitle = `Trip plan ${suffix}`;
  await inGroup(alice, bob);
  const gid = made.group.id;
  const since = await alice.page.evaluate(async (id) => Math.max(0, ...(await (await fetch(`/api/conversations/${id}/messages`)).json()).messages.map((r) => r.id)), gid);

  await alice.page.click('#doc-btn');
  await alice.page.fill('#doc-title', docTitle);
  await alice.page.click('#doc-create');
  const card = (s) => s.page.locator(`#messages .doc-card:has-text("${docTitle}")`);
  await card(alice).waitFor({ timeout: 30000 });
  await card(alice).click();
  await alice.page.waitForSelector('#doc-editor', { timeout: 15000 });
  const opening = `Day one: hike ${suffix}.`;
  await alice.page.type('#doc-editor', opening);
  await alice.page.waitForSelector('#doc-status:text-is("Saved")', { timeout: 30000 });

  // Bob sees the text arrive, then both type at once at opposite ends.
  await card(bob).waitFor({ timeout: 30000 });
  await card(bob).click();
  await bob.page.waitForFunction((t) => document.querySelector('#doc-editor')?.value === t, opening, { timeout: 30000 });
  await alice.page.focus('#doc-editor');
  await alice.page.keyboard.press('Control+End');
  await bob.page.focus('#doc-editor');
  await bob.page.keyboard.press('Control+Home');
  await Promise.all([alice.page.keyboard.type(' Day two: lake.', { delay: 15 }), bob.page.keyboard.type('Packing list. ', { delay: 15 })]);
  for (const s of [alice, bob]) await s.page.locator('#doc-editor').blur();
  const want = `Packing list. ${opening} Day two: lake.`;
  for (const s of [alice, bob]) {
    await s.page.waitForFunction((t) => document.querySelector('#doc-editor')?.value === t, want, { timeout: 30000 })
      .catch(async () => { throw new Error(`${s.label} has ${JSON.stringify(await s.page.inputValue('#doc-editor'))}, wanted ${JSON.stringify(want)}`); });
  }

  // Carol, who never opened it, rebuilds the same text from the messages.
  await inGroup(carol);
  await card(carol).waitFor({ timeout: 30000 });
  await card(carol).click();
  await carol.page.waitForFunction((t) => document.querySelector('#doc-editor')?.value === t, want, { timeout: 30000 });

  const rows = await alice.page.evaluate(async ([id, after]) => (await (await fetch(`/api/conversations/${id}/messages`)).json()).messages.filter((r) => r.id > after), [gid, since]);
  if (rows.length < 3) throw new Error(`only ${rows.length} rows stored for the document`);
  const blob = JSON.stringify(rows);
  for (const plain of [docTitle, 'Day two', 'Packing list', 'hike']) if (blob.includes(plain)) throw new Error(`"${plain}" stored in the clear`);
  // Closing the editor sends anything still waiting.
  for (const s of [alice, bob, carol]) { await s.page.keyboard.press('Escape'); await s.page.waitForSelector('#scrim', { state: 'hidden', timeout: 5000 }); }
  // The conversation list names the last edit for what it is.
  const preview = await carol.page.textContent(`#conversation-list .row:has(.row-name:text-is("${groupName}")) .row-preview`);
  if (!/edited a document/.test(preview)) throw new Error(`group preview after document edits: ${preview}`);
});

await step('settings lists this device', async () => {
  await bob.page.click('#me-button');
  await bob.page.waitForSelector('.drawer .member strong:has-text("(this one)")', { timeout: 15000 });
  await bob.page.screenshot({ path: `${OUT}/devices.png` });
  await bob.page.keyboard.press('Escape');
});
await step('alice closes the tab, reopens, same device still reads the group', async () => {
  need('group');
  const text = `after reopen ${suffix}`;
  const before = await alice.page.evaluate(() => Object.entries(localStorage).find(([k]) => k.endsWith('.device'))[1]);
  await alice.page.close();
  const tab = await alice.ctx.newPage();
  // From here on alice is this tab, also for later steps if this one fails.
  replacePage(report, alice, tab);
  await tab.goto(`${BASE}/chat`);
  await tab.waitForSelector('#unlock:not([hidden])');
  await tab.fill('#unlock-form input[name=password]', 'atmospheric');
  await tab.click('#unlock-form button[type=submit]');
  await tab.waitForSelector('.conversation-list .row', { timeout: 20000 });
  const after = await tab.evaluate(() => Object.entries(localStorage).find(([k]) => k.endsWith('.device'))[1]);
  if (JSON.parse(before).device_id !== JSON.parse(after).device_id) throw new Error('device changed across reopen');
  await inGroup(alice, bob);
  await tab.waitForSelector(`#messages .msg.peer .bubble:has-text("bob replies ${suffix}")`, { timeout: 15000 });
  await tab.fill('#composer-input', text);
  await tab.click('#send-btn');
  await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
});
await step('every tab agrees on the MLS epoch', async () => {
  need('group');
  const epochs = [];
  for (const s of [alice, bob, carol]) {
    const e = await s.page.evaluate(async (id) => {
      const m = await import('/assets/mls.js');
      const c = (await (await fetch(`/api/conversations/${id}`)).json()).conversation;
      return m.epochOf(c);
    }, made.group.id);
    epochs.push(e);
  }
  if (new Set(epochs).size !== 1 || epochs[0] === null) throw new Error('epochs differ: ' + epochs.join(','));
});

// Alice signs in on a second browser profile: a brand-new device. Her first tab must
// add it to the group and hand over what it has read, with no help from Bob or Carol.
// Her first tab asks before adding a device it did not see registered in this browser
// (internal review #4); she says yes.
const alice2 = await session('alice2');
await step('a second device of alice joins the group and receives history', async () => {
  need('group');
  let asked = null;
  alice.page.once('dialog', (d) => { asked = d.message(); d.accept(); });
  await signIn(alice2, 'alice');
  await alice2.page.waitForSelector(`#conversation-list .row-name:text-is("${groupName}")`, { timeout: 30000 });
  if (!asked?.includes('new device')) throw new Error(`the first tab added the new device without asking: ${asked}`);
  await inGroup(alice2, bob);
  // "bob replies" was sent before this device existed: it can only come from the history sync.
  await alice2.page.waitForSelector(`#messages .msg.peer .bubble:has-text("bob replies ${suffix}")`, { timeout: 30000 });
  const text = `from my second device ${suffix}`;
  await alice2.page.fill('#composer-input', text);
  await alice2.page.click('#send-btn');
  await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 }).catch(async (e) => {
    // Say where the message stopped: never posted, posted at another epoch, or not decoded.
    const view = (s) => s.page.evaluate(async (id) => {
      const m = await import('/assets/mls.js');
      const c = (await (await fetch(`/api/conversations/${id}`)).json()).conversation;
      const last = [...document.querySelectorAll('#messages .msg')].slice(-3).map((n) => `${n.className}: ${n.textContent.slice(0, 60)}`);
      return { local: m.epochOf(c), server: c.current_epoch, last };
    }, made.group.id).catch((err) => ({ error: err.message }));
    throw new Error(`${e.message.split(String.fromCharCode(10))[0]} bob=${JSON.stringify(await view(bob))} alice2=${JSON.stringify(await view(alice2))}`);
  });
  await alice.page.waitForSelector(`#messages .msg .bubble:has-text("${text}")`, { timeout: 30000 });
  made.secondDevice = true;
});
await step('sync blobs the server makes are not applied and never replace kept history', async () => {
  need('secondDevice');
  await inGroup(alice2);
  // The server can seal anything to alice's account box key. It tries an unsigned blob
  // in the old layout, a signed one under a key that is not alice's, and that one again
  // behind the post-quantum header, all rewriting bob's reply that alice's second device
  // already keeps.
  const target = await alice2.page.evaluate((t) => {
    const node = [...document.querySelectorAll('#messages .msg.peer')].find((n) => n.textContent.includes(t));
    return node ? Number(node.dataset.id) : null;
  }, `bob replies ${suffix}`);
  if (!target) throw new Error('no kept message to aim at on the second device');
  const forgedText = `server wrote this ${suffix}`;
  const pulled = alice2.page.waitForResponse((r) => r.request().method() === 'POST' && r.url().endsWith('/sync/take'), { timeout: 15000 });
  await alice.page.evaluate(async ([id, text, title]) => {
    const C = await import('/assets/crypto.js');
    const { api } = await import('/assets/api.js');
    const me = JSON.parse(document.querySelector('#app').dataset.me);
    const cid = (await api('/api/conversations')).conversations.find((c) => c.title === title).id;
    const fromId = JSON.parse(Object.entries(localStorage).find(([k]) => k.endsWith('.device'))[1]).device_id;
    const { devices } = await api('/api/devices');
    const from = devices.find((d) => d.device_id === fromId);
    const to = devices.find((d) => d.device_id !== fromId);
    const box = C.unb64(me.box_public);
    const messages = { [id]: { p: { v: 2, id: 'f0f0f0f0', ts: Date.now(), text }, s: 'bob' } };
    const unsigned = C.sealKey(C.utf8(JSON.stringify({ conversation_id: cid, messages })), box);
    const other = window.sodium.crypto_sign_keypair();
    const json = C.utf8(JSON.stringify({ v: 2, id: 'a'.repeat(32), conversation_id: cid, from: { row: from.id, device_id: from.device_id }, to: { row: to.id, device_id: to.device_id }, messages }));
    const signed = C.sealKey(C.concat(C.signDetached(C.concat(C.utf8('ams:device-sync:v2:'), json), other.privateKey), json), box);
    // The post-quantum header in front of a box sealed to the public X25519 key: a
    // downgrade dressed up as a hybrid blob.
    const relabelled = C.concat(C.utf8('AMS-PQ'), Uint8Array.of(1, 1), signed);
    for (const blob of [unsigned, signed, relabelled]) {
      await api(`/api/devices/${fromId}/sync`, { method: 'POST', body: { to_device: to.id, conversation_id: cid, blob: C.b64(blob) } });
    }
  }, [target, forgedText, groupName]);
  // The second device pulls them on the realtime event, and again on reload. Wait for the
  // first pull to be answered; if no event comes, the reload still pulls them.
  await pulled.catch(() => console.log('NOTE the second device did not pull its sync queue on the realtime event; the reload does'));
  await alice2.page.reload();
  await alice2.page.waitForSelector(`#conversation-list .row-name:text-is("${groupName}")`, { timeout: 30000 });
  await inGroup(alice2);
  await alice2.page.waitForSelector(`#messages .msg.peer .bubble:has-text("bob replies ${suffix}")`, { timeout: 30000 });
  if (await alice2.page.locator(`#messages .bubble:has-text("${forgedText}")`).count()) throw new Error('a sync blob the server made was applied');
});

await step('MLS inspector shows suite, epoch and every leaf', async () => {
  // Counts alice's second device among the leaves.
  need('secondDevice');
  await inGroup(bob);
  await bob.page.click('#key-chip');
  await bob.page.waitForSelector('.drawer strong:has-text("MLKEM768X25519")', { timeout: 15000 });
  const leaves = await bob.page.locator('.drawer .members .member').count();
  // Every leaf's signature key is checked against the device binding in the transparency log.
  await bob.page.waitForSelector('.drawer .member .fine:has-text("Transparency log #")', { timeout: 15000 });
  // The drawer re-audits once if a leaf was logged after the last audit; give it that chance.
  await bob.page.waitForFunction(() => document.querySelectorAll('.drawer .member.unlogged').length === 0, null, { timeout: 15000 }).catch(() => {});
  const unlogged = await bob.page.locator('.drawer .member.unlogged').count();
  // Optional sections that are absent leave nothing behind, not a stray "null".
  const stray = await bob.page.evaluate(() => [...document.querySelector('#drawer-body').childNodes].some((n) => n.nodeType === 3 && /null|undefined/.test(n.textContent)));
  if (stray) throw new Error('the inspector printed "null" for an absent section');
  // The long ciphersuite name must wrap, not widen every card past the drawer's edge.
  const overflow = await bob.page.evaluate(() => { const b = document.querySelector('#drawer-body'); return b.scrollWidth - b.clientWidth; });
  if (overflow > 1) throw new Error(`the inspector is ${overflow}px wider than the drawer`);
  await bob.page.screenshot({ path: `${OUT}/mls-inspector.png` });
  await bob.page.keyboard.press('Escape');
  if (leaves < 4 + 3) throw new Error('expected 4 leaves + 3 members, saw ' + leaves);
  if (unlogged) throw new Error(`${unlogged} leaves are not in the transparency log`);
});

await step('revoking the second device blocks sending until a member removes its leaf', async () => {
  need('secondDevice');
  await inGroup(alice, bob, carol, alice2);
  const secondId = await alice2.page.evaluate(() => JSON.parse(Object.entries(localStorage).find(([k]) => k.endsWith('.device'))[1]).device_id);
  // The second device is in a call with bob when it is revoked: both ends must drop it.
  await alice2.page.click('#call-voice');
  await bob.page.waitForSelector('#call-incoming button:has-text("Accept")', { timeout: 20000 });
  await bob.page.click('#call-incoming button:has-text("Accept")');
  await bob.page.waitForSelector('#call-panel .call-tile figcaption small:text-is("connected")', { timeout: 30000 });
  await carol.page.waitForSelector('#call-incoming', { timeout: 20000 });
  await alice.page.click('#me-button');
  await alice.page.waitForSelector('.drawer .member strong:has-text("(this one)")', { timeout: 15000 });
  // The device list arrives after the drawer opens; wait for the second device's own row
  // before counting rows.
  await alice.page.waitForSelector(`.drawer .member:has(.member-main span:has-text("${secondId.slice(0, 8)}")) button`, { timeout: 15000 });
  alice.page.once('dialog', (d) => d.accept());
  // Revoking is an account change: if her sign-in is more than a few minutes old, she
  // confirms her password first.
  answerReauth(alice.page);
  // A locator, not an index into a row count: the list may re-render while we look.
  const rows = alice.page.locator('.drawer .member');
  const row = rows.filter({ hasText: secondId.slice(0, 8) }).filter({ hasNotText: '(this one)' });
  const clicked = await Promise.all([alice.page.waitForResponse((r) => r.url().includes('/revoke') && r.request().method() === 'POST' && r.ok(), { timeout: 30000 }), row.locator('button').click({ timeout: 15000 })]).then(() => true, () => false);
  if (!clicked) {
    const listed = await alice.page.evaluate(async () => (await (await fetch('/api/devices')).json()).devices.map((d) => `${d.device_id.slice(0, 8)}${d.revoked_at ? ' revoked' : ''}`));
    const shown = await rows.allTextContents();
    throw new Error(`second device ${secondId.slice(0, 8)} not listed for revocation; server lists ${JSON.stringify(listed)}, drawer shows ${JSON.stringify(shown.map((t) => t.slice(0, 40)))}`);
  }
  await alice.page.keyboard.press('Escape');
  await alice2.page.waitForSelector('#call-panel', { state: 'detached', timeout: 20000 });
  await bob.page.waitForSelector('#call-panel', { state: 'detached', timeout: 20000 });
  // Carol never answered; a ring from a revoked device goes away too.
  await carol.page.waitForSelector('#call-incoming', { state: 'detached', timeout: 20000 });
  // The server now refuses MLS traffic for this group until the stale leaf is gone.
  const c = made.group.id;
  const refused = await bob.page.evaluate(async (id) => {
    const r = await fetch(`/api/conversations/${id}`); const info = (await r.json()).conversation;
    return { stale: info.stale_devices?.length ?? 0, required: info.rotation_required };
  }, c);
  if (refused.stale !== 1 || !refused.required) throw new Error('server did not flag the stale device: ' + JSON.stringify(refused));
  // Bob just sends: the client commits the removal first, then the message.
  const text = `after revocation ${suffix}`;
  await bob.page.fill('#composer-input', text);
  await bob.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
  await carol.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
  const after = await bob.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}`)).json()).conversation, c);
  if (after.stale_devices.length !== 0 || after.devices.some((d) => d.device_id === secondId)) throw new Error('leaf not removed: ' + JSON.stringify({ stale: after.stale_devices, devices: after.devices.length }));
  // The revoked device must not be able to read the new epoch.
  const seen = await alice2.page.locator(`#messages .msg .bubble:has-text("${text}")`).count();
  if (seen) throw new Error('revoked device decrypted a message from the new epoch');
});
// The revoked device has no further part to play.
await closeSession(report, alice2);

await step('a v3 envelope injected into an MLS group is refused as a downgrade', async () => {
  need('group');
  const c = made.group.id;
  const status = await bob.page.evaluate(async (id) => {
    const { api } = await import('/assets/api.js');
    try {
      await api(`/api/conversations/${id}/messages`, { method: 'POST', body: { epoch: 1, counter: 1, nonce: btoa('x'.repeat(24)), ciphertext: btoa('y'.repeat(64)), signature: btoa('z'.repeat(64)) } });
      return 200;
    } catch (e) { return e.status; }
  }, c);
  if (status !== 422) throw new Error('server accepted v3 traffic in an MLS conversation: HTTP ' + status);
});

await step('transparency audit still passes with the revocation logged', async () => {
  for (const s of [alice, bob]) await s.page.waitForSelector('.trust-bar.ok', { timeout: 15000 });
});

// Cover traffic: with the setting on, this browser posts rows the server cannot tell
// from real messages, and the other members' threads do not grow.
await step('cover traffic adds stored rows that nobody sees as messages', async () => {
  // Cover rows are spread over every conversation this browser can send in, so count
  // the newest row id across all of Alice's conversations (row ids are global).
  await inGroup(alice, bob);
  const c = made.group.id;
  const newest = (page) => page.evaluate(async () => {
    const { conversations } = await (await fetch('/api/conversations')).json();
    let max = 0;
    for (const x of conversations) {
      const { messages } = await (await fetch(`/api/conversations/${x.id}/messages`)).json();
      for (const r of messages) max = Math.max(max, r.id);
    }
    return max;
  });
  const shown = (page) => page.evaluate(() => document.querySelectorAll('#messages .msg').length);
  // A sealed post's own read marker goes out 3 to 20 s after the post (app.js markOwnRead)
  // and clears that post from the badge. Wait until 21 s after bob's last sealed post before
  // taking the baseline, or a marker lands inside the window. The app gives no signal when
  // that random timer has run, so this wait is on the clock.
  const markerDue = bobLastSealedPost + 21000 - Date.now();
  if (markerDue > 0) await bob.page.waitForTimeout(markerDue);
  const before = await newest(alice.page);
  const bobShown = await shown(bob.page);
  // Unread badges must not move: seeded messages Bob never opened stay unread, cover rows add nothing.
  const badges = (page) => page.$$eval('.conversation-list .row', (els) => els.map((e) => `${e.querySelector('.row-name')?.textContent}=${e.querySelector('.badge')?.textContent ?? ''}`).sort().join(','));
  const bobBadges = await badges(bob.page);
  // Record every failed post so a CI failure says why (the sealed path is rate limited).
  const failed = [];
  const onResponse = (r) => { if (r.status() >= 400 && /\/(sealed|messages)$/.test(r.url())) failed.push(`${r.status()} ${r.url().replace(/^.*\/api/, '')}`); };
  alice.page.on('response', onResponse);
  await alice.page.evaluate(() => localStorage.setItem('ams.cover.mean', '1'));
  await alice.page.click('#me-button');
  await alice.page.check('#cover-toggle');
  await alice.page.keyboard.press('Escape');
  const deadline = Date.now() + 60000;
  let after = before;
  while (after < before + 3 && Date.now() < deadline) { await alice.page.waitForTimeout(1000); after = await newest(alice.page); }
  alice.page.off('response', onResponse);
  if (after < before + 3) throw new Error(`only ${after - before} cover rows stored in 60s; failed posts: ${failed.join(', ') || 'none'}`);
  if (await shown(bob.page) !== bobShown) throw new Error('bob sees cover traffic as messages');
  const bobAfter = await badges(bob.page);
  if (bobAfter !== bobBadges) throw new Error(`cover traffic changed the unread badges: before ${bobBadges} after ${bobAfter}`);
  // Cover rows in the MLS group look exactly like real ones: sealed, no sender, no device.
  const rows = await alice.page.evaluate(async ([id, since]) => (await (await fetch(`/api/conversations/${id}/messages`)).json()).messages.filter((r) => r.kind === 'message' && r.id > since), [c, before]);
  if (rows.some((r) => r.sender_id !== null || !r.sealed_tag)) throw new Error('a cover row names its sender or has no tag');
  await alice.page.click('#me-button');
  await alice.page.uncheck('#cover-toggle');
  await alice.page.keyboard.press('Escape');
});

// The server signs its ciphersuite policy with the transparency log key and the browser
// pins the version. A tab that believes a newer policy ignores the server's older one,
// and a group on a suite the policy no longer allows is re-keyed before the next send.
const X25519_ONLY = 'MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519';
const HYBRID = 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519';
const HYBRID_256 = 'MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519';
const reopen = async (s, expectSuite) => {
  // Same tab, so the unlocked identity is still in sessionStorage; the MLS core and the
  // policy are loaded again from scratch. A device whose preferred suite changed
  // republishes its key packages on load; wait for that, or a re-key that needs them
  // would find this member missing.
  await s.page.goto(`${BASE}/chat`);
  await s.page.waitForSelector('.conversation-list .row', { timeout: 20000 });
  await s.page.waitForFunction((want) => {
    const entry = Object.entries(localStorage).find(([k]) => k.endsWith('.device'));
    return !!entry && JSON.parse(entry[1]).suite === want;
  }, expectSuite, { timeout: 30000 });
  await inGroup(s);
};
const suiteShown = async (s) => {
  await s.page.click('#key-chip');
  await s.page.waitForSelector('.drawer #suite-status', { timeout: 15000 });
  const r = await s.page.evaluate(() => ({ suite: document.querySelector('.drawer .source-card strong').textContent, status: document.querySelector('#suite-status').textContent }));
  await s.page.keyboard.press('Escape');
  return r;
};
await step('the ciphersuite policy is signed by the log key and a tampered one is refused', async () => {
  await inGroup(bob);
  const r = await bob.page.evaluate(async () => {
    const C = await import('/assets/crypto.js');
    const { policy } = await (await fetch('/api/mls/policy')).json();
    const { head } = await (await fetch('/api/transparency/head')).json();
    const body = JSON.stringify({ allowed: policy.allowed, preferred: policy.preferred, deprecated: policy.deprecated, version: policy.version });
    const sig = C.unb64(policy.signature);
    const good = C.verifyDetached(sig, C.utf8(`ams:mls-policy:v1:${body}`), C.unb64(head.log_public_key));
    const tampered = C.verifyDetached(sig, C.utf8(`ams:mls-policy:v1:${body.replace('"version":', '"version":1')}`), C.unb64(head.log_public_key));
    const pinned = JSON.parse(localStorage.getItem('ams.mls.policy') || 'null');
    return { good, tampered, sameKey: head.log_public_key === policy.log_public_key, pinnedVersion: pinned?.version, version: policy.version, preferred: policy.preferred };
  });
  if (!r.good || !r.sameKey) throw new Error('policy signature does not verify under the log key: ' + JSON.stringify(r));
  if (r.tampered) throw new Error('a tampered policy verified');
  if (r.pinnedVersion !== r.version) throw new Error(`browser pinned version ${r.pinnedVersion}, server says ${r.version}`);
  const shown = await suiteShown(bob);
  if (shown.suite !== r.preferred || !shown.status.includes('Preferred')) throw new Error('inspector does not show the preferred suite: ' + JSON.stringify(shown));
});
await step('a deprecated suite re-keys the group before the next send, and back again', async () => {
  need('group');
  // Pretend every tab has already seen a newer policy that moves to the other hybrid suite.
  const fake = { allowed: [HYBRID_256], preferred: HYBRID_256, deprecated: [HYBRID], version: 99 };
  for (const s of [alice, bob, carol]) {
    await s.page.evaluate((p) => localStorage.setItem('ams.mls.policy', JSON.stringify(p)), fake);
    await reopen(s, HYBRID_256);
  }
  const problem = await bob.page.evaluate(async () => (await import('/assets/mls.js')).policyInfo()?.problem ?? null);
  if (!problem || !problem.includes('older')) throw new Error('the server\'s older policy was not refused: ' + problem);
  let shown = await suiteShown(bob);
  if (!shown.status.includes('Deprecated')) throw new Error('inspector does not flag the deprecated suite: ' + JSON.stringify(shown));
  const first = (await apiGet(alice, `/api/conversations/${made.group.id}`)).conversation.group_id;
  // Hold one Welcome fetch of alice's, answered before bob re-keys, so bob's Welcome
  // arrives while that stale drain is still running: it must still be picked up.
  let held = false;
  let holding;
  const fetchHeld = new Promise((resolve) => { holding = resolve; });
  await alice.page.route('**/welcomes', async (route) => {
    if (held) return route.continue();
    held = true;
    holding();
    const response = await route.fetch();
    await new Promise((r) => setTimeout(r, 4000));
    await route.fulfill({ response });
  });
  await alice.page.evaluate(async () => { (await import('/assets/mls.js')).drainWelcomes(); });
  // Bob sends once alice's drain is waiting on the held fetch (the old fixed 500 ms wait
  // assumed it got there by then).
  const drainWaiting = await Promise.race([fetchHeld.then(() => true), alice.page.waitForTimeout(10000).then(() => false)]);
  if (!drainWaiting) console.log('NOTE alice\'s drain had not fetched its welcomes after 10 s; bob sends anyway');
  const text = `after re-key ${suffix}`;
  await bob.page.fill('#composer-input', text);
  await bob.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
  await carol.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
  await alice.page.unroute('**/welcomes');
  if (!held) throw new Error('the Welcome fetch was not held');
  const second = (await apiGet(alice, `/api/conversations/${made.group.id}`)).conversation.group_id;
  if (second === first) throw new Error('the group was not re-keyed');
  shown = await suiteShown(bob);
  if (shown.suite !== HYBRID_256) throw new Error('group is not on the new suite: ' + JSON.stringify(shown));
  // Forget the pretend policy: the real one takes over and the group moves back to hybrid.
  for (const s of [alice, bob, carol]) {
    await s.page.evaluate(() => localStorage.removeItem('ams.mls.policy'));
    await reopen(s, HYBRID);
  }
  const back = `back on hybrid ${suffix}`;
  await alice.page.fill('#composer-input', back);
  await alice.page.click('#send-btn');
  await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${back}")`, { timeout: 45000 });
  await carol.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${back}")`, { timeout: 45000 });
  shown = await suiteShown(bob);
  if (shown.suite !== HYBRID || !shown.status.includes('Preferred')) throw new Error('group did not return to the preferred suite: ' + JSON.stringify(shown));
  // The whole history is still readable on every tab.
  for (const s of [alice, bob, carol]) {
    await s.page.waitForSelector(`#messages .msg .bubble:has-text("mls hello ${suffix}")`, { timeout: 15000 });
  }
  await bob.page.screenshot({ path: `${OUT}/mls-rekey.png` });
});
await step('a policy that drops to classical key exchange is refused', async () => {
  // A newer, validly versioned policy that only allows the classical suite: what a
  // server holding the log key could sign. The browser's floor must refuse it.
  // Planted as if this tab had already accepted it, then the page is loaded again.
  need('group');
  const fake = { allowed: [X25519_ONLY], preferred: X25519_ONLY, deprecated: [HYBRID], version: 999 };
  await bob.page.evaluate((p) => localStorage.setItem('ams.mls.policy', JSON.stringify(p)), fake);
  await reopen(bob, HYBRID);
  const r = await bob.page.evaluate(async (classical) => {
    const Mls = await import('/assets/mls.js');
    return { info: Mls.policyInfo(), status: Mls.suiteStatus(classical), stored: JSON.parse(localStorage.getItem('ams.mls.policy') || 'null') };
  }, X25519_ONLY);
  if (!r.info || r.info.preferred !== HYBRID || r.info.allowed.includes(X25519_ONLY)) throw new Error('a classical-only policy was accepted: ' + JSON.stringify(r));
  if (r.status === 'preferred' || r.status === 'allowed') throw new Error('the classical suite is still usable: ' + JSON.stringify(r));
  if (r.stored?.version === 999) throw new Error('the refused policy is still pinned: ' + JSON.stringify(r.stored));
  const shown = await suiteShown(bob);
  if (shown.suite !== HYBRID) throw new Error('group left the hybrid suite: ' + JSON.stringify(shown));
});

// Replies, reactions, edits and deletions travel inside the encrypted payload. The
// server stores one more opaque row for each; only members see what it did.
await step('replies, reactions, edits and deletions stay inside the ciphertext', async () => {
  await inGroup(alice, bob, carol);
  const hello = `mls hello ${suffix}`;
  const bobMsg = bob.page.locator(`#messages .msg.peer:has-text("${hello}")`).first();
  await bobMsg.hover();
  await bobMsg.locator('.msg-actions [data-act=reply]').click();
  await bob.page.waitForSelector('#composer-context:has-text("Replying to")', { timeout: 5000 });
  const replyText = `reply ${suffix}`;
  await bob.page.fill('#composer-input', replyText);
  await bob.page.click('#send-btn');
  const aliceReply = alice.page.locator(`#messages .msg.peer:has-text("${replyText}")`).first();
  await aliceReply.waitFor({ timeout: 45000 });
  const quoted = await aliceReply.locator('.quote span').textContent();
  if (!quoted.includes(hello)) throw new Error(`alice's copy of the reply does not quote the original: ${quoted}`);
  await aliceReply.hover();
  await aliceReply.locator('.msg-actions [data-act=react][data-emoji="👍"]').click();
  const bobOwn = bob.page.locator(`#messages .msg.me:has-text("${replyText}")`).first();
  await bobOwn.locator('.reactions .reaction:has-text("👍")').waitFor({ timeout: 45000 });
  await bob.page.waitForSelector(`#conversation-list .row:has-text("${groupName}") .row-preview:has-text("reacted 👍")`, { timeout: 15000 }).catch(() => {});
  await bobOwn.hover();
  await bobOwn.locator('.msg-actions [data-act=edit]').click();
  await bob.page.waitForSelector('#composer-context:has-text("Editing")', { timeout: 5000 });
  const edited = `${replyText} (edited)`;
  await bob.page.fill('#composer-input', edited);
  await bob.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .msg.peer:has-text("${edited}") .edited`, { timeout: 45000 });
  await carol.page.waitForSelector(`#messages .msg.peer:has-text("${edited}") .edited`, { timeout: 45000 });
  const n = await alice.page.locator(`#messages .msg:has-text("${replyText}")`).count();
  if (n !== 1) throw new Error(`alice shows ${n} copies of the edited message`);
  const stillReacted = await alice.page.locator(`#messages .msg:has-text("${edited}") .reactions .reaction:has-text("👍")`).count();
  if (stillReacted !== 1) throw new Error('the reaction did not survive the edit');
  bob.page.once('dialog', (d) => d.accept());
  const bobEdited = bob.page.locator(`#messages .msg.me:has-text("${edited}")`).first();
  await bobEdited.hover();
  await bobEdited.locator('.msg-actions [data-act=delete]').click();
  await alice.page.waitForSelector('#messages .msg.deleted:has-text("Message deleted")', { timeout: 45000 });
  await carol.page.waitForSelector('#messages .msg.deleted:has-text("Message deleted")', { timeout: 45000 });
  const leaked = await alice.page.evaluate((s) => document.querySelector('#messages').textContent.includes(`reply ${s}`), suffix);
  if (leaked) throw new Error('the deleted text is still shown');
  const rows = (await apiGet(alice, `/api/conversations/${made.group.id}/messages`)).messages;
  const dump = JSON.stringify(rows);
  if (dump.includes('reply ') || dump.includes('👍') || dump.includes('"react"') || dump.includes('"edit"') || dump.includes('"del"')) throw new Error('control payloads are visible to the server');
  await alice.page.screenshot({ path: `${OUT}/mls-replies.png` });
});

// Toolbars are built when a message is first hovered or focused (thread.js revealActions).
await step('message actions open from the keyboard, and idle messages carry no toolbar', async () => {
  await inGroup(alice, bob);
  await bob.page.mouse.move(0, 0);
  const text = `keyboard ${suffix}`;
  await alice.page.fill('#composer-input', text);
  await alice.page.click('#send-btn');
  const onBob = bob.page.locator(`#messages .msg.peer:has-text("${text}")`).first();
  await onBob.waitFor({ timeout: 45000 });
  const built = await bob.page.locator('#messages .msg-actions').count();
  if (built) throw new Error(`${built} toolbars were built with nothing hovered or focused`);
  await onBob.focus();
  await bob.page.keyboard.press('Tab');
  const act = await bob.page.evaluate(() => (document.activeElement?.closest('.msg-actions') ? document.activeElement.dataset.act : document.activeElement?.className));
  if (act !== 'react') throw new Error(`Tab from a message lands on ${act}, not its first action`);
  await bob.page.keyboard.press('Enter');
  await alice.page.locator(`#messages .msg.me:has-text("${text}") .reactions .reaction`).waitFor({ timeout: 45000 });
});

// Another member's commit can move the group on between sealing and posting.
await step('a reaction that meets a moved epoch is posted again, not dropped', async () => {
  await inGroup(alice, bob);
  const text = `keyboard ${suffix}`;
  const msg = bob.page.locator(`#messages .msg.peer:has-text("${text}")`).first();
  const sealed = `**/api/mls/conversations/${made.group.id}/sealed`;
  let posts = 0;
  const refuseFirst = (route) => {
    if (route.request().method() !== 'POST' || posts++) return route.continue();
    return route.fulfill({ status: 409, contentType: 'application/json', body: JSON.stringify({ error: 'The group moved to a new epoch. Process pending commits and try again.' }) });
  };
  await bob.page.route(sealed, refuseFirst);
  try {
    await msg.hover();
    await msg.locator('.msg-actions [data-act=react][data-emoji="❤️"]').click();
    await alice.page.locator(`#messages .msg.me:has-text("${text}") .reactions .reaction:has-text("❤️")`).waitFor({ timeout: 45000 });
  } finally {
    await bob.page.unroute(sealed, refuseFirst);
  }
  if (posts < 2) throw new Error(`the reaction was posted ${posts} time(s)`);
});

// Disappearing messages, mentions and forwarding ride inside the payload too.
await step('a timer makes messages vanish from every device; mentions and forwards render', async () => {
  need('bound');
  await inGroup(alice, bob, carol);
  // Bob sets a 30 second timer; everyone sees the notice.
  await bob.page.click('#timer-btn');
  await bob.page.waitForSelector('#modal #timer-30', { timeout: 10000 });
  await bob.page.click('#modal #timer-30');
  await alice.page.waitForSelector('#messages .sys:has-text("set messages to disappear after 30 seconds")', { timeout: 45000 });
  const status = await bob.page.textContent('#peer-status');
  if (!status.includes('30 seconds')) throw new Error(`bob's header does not show the timer: ${status}`);
  const text = `vanish @alice ${suffix}`;
  await bob.page.fill('#composer-input', text);
  await bob.page.click('#send-btn');
  const onAlice = alice.page.locator(`#messages .msg.peer:has-text("${text}")`).first();
  await onAlice.waitFor({ timeout: 45000 });
  if (!(await onAlice.locator('.bubble-meta .expiring').count())) throw new Error('the message does not show its countdown');
  if (!(await onAlice.locator('.mention.me').count())) throw new Error('alice is not highlighted as mentioned');
  const preview = await alice.page.textContent(`#conversation-list .row:has(.row-name:text-is("${groupName}")) .row-preview`);
  if (!preview.startsWith('@ ')) throw new Error(`alice's preview does not flag the mention: ${preview}`);
  // The vanishing message's own row: the newest row in the group can be a cover row.
  const rowId = Number(await onAlice.getAttribute('data-id'));
  if (!rowId) throw new Error('the vanishing message has no row id');
  // Forward the hello message into some other conversation, if alice has one.
  const hello = alice.page.locator(`#messages .msg:has-text("mls hello ${suffix}")`).first();
  await hello.hover();
  await hello.locator('.msg-actions [data-act=forward]').click();
  await alice.page.waitForSelector('#modal', { timeout: 10000 });
  // Forward into the bound group from the Welcome-binding step, picked and opened by id: the
  // picker orders by recent activity, which cover traffic changes from run to run.
  // Toasts last 4.5 s, so keep them for the error message if the forward never shows up.
  await alice.page.evaluate(() => {
    window.seenToasts = [];
    new MutationObserver(() => { for (const t of document.querySelectorAll('#toasts .toast')) if (!window.seenToasts.includes(t.textContent)) window.seenToasts.push(t.textContent); })
      .observe(document.getElementById('toasts'), { childList: true });
  });
  await alice.page.click(`#forward-targets .member[data-id="${made.bound}"]`);
  await alice.page.click(`#conversation-list .row[data-id="${made.bound}"]`);
  await alice.page.waitForSelector(`#messages .msg.me:has-text("mls hello ${suffix}") .fwd-label`, { timeout: 30000 }).catch(async (e) => {
    const toasts = await alice.page.evaluate(() => window.seenToasts).catch(() => null);
    throw new Error(`${e.message.split(String.fromCharCode(10))[0]} toasts=${JSON.stringify(toasts)}`);
  });
  await alice.page.click(`#conversation-list .row:has(.row-name:text-is("${groupName}"))`);
  await alice.page.waitForSelector(`#peer-name:text-is("${groupName}")`, { timeout: 15000 });
  // Within a minute the message is gone from alice's thread and from the plaintext she kept.
  await alice.page.waitForFunction((t) => !document.querySelector('#messages').textContent.includes(t), text, { timeout: 60000 });
  const kept = await alice.page.evaluate((id) => Object.keys(localStorage).some((k) => k.endsWith(`.m.${id}`)), rowId);
  if (kept) throw new Error('alice still keeps the plaintext of the vanished message');
  const stillStored = await alice.page.evaluate(async ([cid, mid]) => (await (await fetch(`/api/conversations/${cid}/messages`)).json()).messages.some((m) => m.id === mid), [made.group.id, rowId]).catch(() => null);
  if (stillStored === false) throw new Error('the server row vanished too, which the protocol does not promise');
  await bob.page.click('#timer-btn');
  await bob.page.waitForSelector('#modal #timer-0', { timeout: 10000 });
  await bob.page.click('#modal #timer-0');
  await alice.page.waitForSelector('#messages .sys:has-text("turned disappearing messages off")', { timeout: 45000 });
  await alice.page.screenshot({ path: `${OUT}/mls-vanish.png` });
});

// Federation: a name@host address asks our server to fetch that person from theirs and
// prove the keys against the other transparency log before the browser sees them.
// AMS_PEER names a host that reaches an AMS server from where ours runs.
await step('a remote address resolves to keys proven by the other transparency log', async () => {
  const peer = process.env.AMS_PEER;
  if (!peer) skipStep('AMS_PEER is not set, so there is no other server to look up');
  await introducePeer();
  // Focusing the box first lists people alice knows; the remote row replaces that list.
  await alice.page.fill('#search', `bob@${peer}`);
  await alice.page.waitForSelector(`#search-results .row-sub:text-is("@bob@${peer}"), #search-results #remote-error`, { timeout: 30000 });
  const err = await alice.page.$('#remote-error');
  if (err) throw new Error('lookup failed: ' + await err.textContent());
  await alice.page.click(`#search-results .row:has(.row-sub:text-is("@bob@${peer}"))`);
  await alice.page.waitForSelector('.drawer #remote-fp', { timeout: 15000 });
  // Bob on the peer is a different account from bob here, with no device until he signs
  // in there; federation.mjs does that and checks his devices and this number.
  const fp = await alice.page.textContent('#remote-fp');
  if (!/^([0-9a-f]{4} ){3}[0-9a-f]{4}/.test(fp)) throw new Error(`no fingerprint shown: ${fp}`);
  await alice.page.screenshot({ path: `${OUT}/federation.png` });
  await alice.page.keyboard.press('Escape');
  await alice.page.fill('#search', '');
  await alice.page.keyboard.press('Escape');
});

// Sealed-sender posts can go through a privacy relay that cannot read them. The server
// lists the relays it suggests, signs the gate key with the log key, and the browser
// seals each request to that key with a fresh reply key.
await step('a sealed post through the privacy relay arrives with no sender and no session', async () => {
  const info = await carol.page.evaluate(async () => (await (await fetch('/api/relay/key')).json()).relay);
  if (!info.relays.length) skipStep('the server lists no relays (RELAY_URLS unset)');
  await inGroup(alice, bob, carol);
  const relayUrl = info.relays[0];
  await carol.page.click('#me-button');
  await carol.page.waitForSelector('.drawer #relay-select', { timeout: 15000 });
  await carol.page.selectOption('#relay-select', relayUrl);
  await carol.page.keyboard.press('Escape');
  const chosen = await carol.page.evaluate(() => localStorage.getItem('ams.relay'));
  if (chosen !== relayUrl) throw new Error(`relay not chosen: ${chosen}`);
  const seen = [];
  const onRequest = (req) => { if (req.url().startsWith(relayUrl)) seen.push(req.method()); };
  carol.page.on('request', onRequest);
  const text = `via relay ${suffix}`;
  await carol.page.fill('#composer-input', text);
  await carol.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
  await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
  carol.page.off('request', onRequest);
  if (!seen.includes('POST')) throw new Error(`no POST went to the relay; relay requests seen: ${seen.join(', ') || 'none'}`);
  const rows = (await apiGet(alice, `/api/conversations/${made.group.id}/messages`)).messages;
  const last = rows[rows.length - 1];
  if (last.sender_id !== null || last.sender) throw new Error('the relayed row names a sender: ' + JSON.stringify({ sender_id: last.sender_id, sender: last.sender }));
  await carol.page.evaluate(() => localStorage.removeItem('ams.relay'));
  await carol.page.screenshot({ path: `${OUT}/relay.png` });
});

await alice.page.screenshot({ path: `${OUT}/alice.png` });
await bob.page.screenshot({ path: `${OUT}/bob.png` });
await report.finish(browser);