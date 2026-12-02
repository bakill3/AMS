import { chromium } from 'playwright';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Drives the real app in a real browser. Needs a running AMS with the demo users seeded
// (SEED_DEMO=true). AMS_URL picks the server, AMS_CHROME a Chrome binary instead of the
// Playwright one, and screenshots land in AMS_SHOTS (default: tests/browser/out).
const BASE = process.env.AMS_URL || 'http://localhost:8080';
const OUT = process.env.AMS_SHOTS || join(dirname(fileURLToPath(import.meta.url)), 'out');
mkdirSync(OUT, { recursive: true });
const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'docs', 'screenshots', 'mobile.png');
const browser = await chromium.launch({ executablePath: process.env.AMS_CHROME || undefined });
const results = []; const errors = [];
const ok = (n) => { results.push(`PASS ${n}`); console.log(`PASS ${n}`); };
const fail = (n, e) => { results.push(`FAIL ${n}: ${e?.message ?? e}`); console.log(`FAIL ${n}: ${e?.message ?? e}`); };
const step = async (n, fn) => { try { await fn(); ok(n); } catch (e) { fail(n, e); } };
async function session(label) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 820 }, colorScheme: 'dark' });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => errors.push(`${label}: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') { errors.push(`${label} console.${m.type()}: ${m.text()}`); console.log(`[${label}] ${m.text()}`); } });
  return { ctx, page, label };
}
async function login(s, user) {
  await s.page.goto(`${BASE}/login`);
  await s.page.fill('input[name=username]', user);
  await s.page.fill('input[name=password]', 'atmospheric');
  await Promise.all([s.page.waitForURL('**/chat**', { timeout: 30000 }), s.page.click('#auth-submit')]);
  await s.page.waitForSelector('.conversation-list .row', { timeout: 20000 });
}
const suffix = Math.random().toString(16).slice(2, 8);
const alice = await session('alice'); const bob = await session('bob'); const carol = await session('carol');
await step('three users sign in', async () => { await Promise.all([login(alice, 'alice'), login(bob, 'bob'), login(carol, 'carol')]); });
await step('each tab registered an MLS device', async () => {
  for (const s of [alice, bob, carol]) {
    await s.page.waitForFunction(() => Object.keys(localStorage).some((k) => k.endsWith('.device')), undefined, { timeout: 30000, polling: 250 });
  }
  const devices = await alice.page.evaluate(async () => (await (await fetch('/api/devices')).json()).devices);
  if (!devices.some((d) => d.packages >= 10)) throw new Error('no key packages published: ' + JSON.stringify(devices));
});
const groupName = `MLS squad ${suffix}`;
await step('alice creates an MLS group with bob and carol', async () => {
  await alice.page.click('#new-group');
  await alice.page.fill('#modal input[placeholder^="Group name"]', groupName);
  for (const [u, name] of [['bob', 'Bob Tanaka'], ['carol', 'Carol Okafor']]) {
    await alice.page.fill('#modal input[placeholder^="Search people"]', u);
    await alice.page.waitForSelector(`#modal .picker-results .row-name:text-is("${name}")`, { timeout: 15000 });
    await alice.page.click(`#modal .picker-results .row-name:text-is("${name}")`);
  }
  console.log('STATE', JSON.stringify(await alice.page.evaluate(() => ({ chips: [...document.querySelectorAll('#modal .chip')].map((c) => c.textContent), disabled: document.querySelector('#modal button.btn-primary')?.disabled, title: document.querySelector('#modal input[placeholder^="Group name"]')?.value, results: [...document.querySelectorAll('#modal .picker-results .row-name')].map((r) => r.textContent) }))));
  alice.page.on('response', (r) => { if (r.url().includes('/api/mls/') || r.url().includes('/api/devices')) r.text().then((t) => console.log('HTTP', r.status(), r.url().replace(/^.*\/api/, '/api'), t.slice(0, 300))); });
  await alice.page.click('#modal button.btn-primary:has-text("Create encrypted group")');
  await alice.page.waitForTimeout(8000);
  console.log('TOASTS', await alice.page.evaluate(() => [...document.querySelectorAll('#toasts *')].map((e) => e.textContent).join(' | ')));
  console.log('MODAL', await alice.page.evaluate(() => document.querySelector('#modal')?.hidden + ' ' + (document.querySelector('#modal button.btn-primary')?.textContent ?? '')));
  await alice.page.waitForSelector(`#peer-name:text-is("${groupName}")`, { timeout: 30000 });
  const c = await alice.page.evaluate(() => { const m = location.hash.match(/#c(\d+)/); return m && Number(m[1]); });
  const info = await alice.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}`)).json()).conversation, c);
  if (info.protocol !== 'mls') throw new Error('conversation is not MLS: ' + JSON.stringify(info));
});
await step('bob and carol receive the welcome and see the group', async () => {
  for (const s of [bob, carol]) await s.page.waitForSelector(`#conversation-list .row-name:text-is("${groupName}")`, { timeout: 30000 });
});
await step('alice sends; bob and carol decrypt through MLS', async () => {
  const text = `mls hello ${suffix}`;
  await alice.page.fill('#composer-input', text);
  await alice.page.click('#send-btn');
  for (const s of [bob, carol]) {
    await s.page.click(`#conversation-list .row-name:text-is("${groupName}")`);
    try {
      await s.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
    } catch (e) {
      const dump = await s.page.evaluate(() => [...document.querySelectorAll('#messages .msg')].map((n) => n.className + ' | ' + n.textContent.trim().slice(0, 120) + ' | ' + (n.querySelector('[title]')?.title ?? '')));
      console.log('THREAD DUMP for', s.name, JSON.stringify(dump, null, 1));
      throw e;
    }
  }
  await alice.page.waitForSelector(`#messages .msg.me .bubble:has-text("${text}")`, { timeout: 15000 });
});
await step('server stored ciphertext only', async () => {
  const c = await alice.page.evaluate(() => Number(location.hash.match(/#c(\d+)/)[1]));
  const rows = await alice.page.evaluate(async (id) => (await (await fetch(`/api/conversations/${id}/messages`)).json()).messages, c);
  const dump = JSON.stringify(rows);
  if (dump.includes('mls hello')) throw new Error('plaintext leaked');
  if (!rows.some((r) => r.version === 4 && r.kind === 'message')) throw new Error('no v4 message rows: ' + dump.slice(0, 300));
});
await step('bob replies; alice and carol decrypt', async () => {
  const text = `bob replies ${suffix}`;
  await bob.page.fill('#composer-input', text);
  await bob.page.click('#send-btn');
  await alice.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
  await carol.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
});
await step('settings lists this device', async () => {
  await bob.page.click('#me-button');
  await bob.page.waitForSelector('.drawer .member strong:has-text("(this one)")', { timeout: 15000 });
  await bob.page.screenshot({ path: `${OUT}/devices.png` });
  await bob.page.keyboard.press('Escape');
});
await step('alice closes the tab, reopens, same device still reads the group', async () => {
  const text = `after reopen ${suffix}`;
  const before = await alice.page.evaluate(() => Object.entries(localStorage).find(([k]) => k.endsWith('.device'))[1]);
  await alice.page.close();
  const tab = await alice.ctx.newPage();
  tab.on('pageerror', (e) => errors.push(`alice-reopen: ${e.message}`));
  await tab.goto(`${BASE}/chat`);
  await tab.waitForSelector('#unlock:not([hidden])');
  await tab.fill('#unlock-form input[name=password]', 'atmospheric');
  await tab.click('#unlock-form button[type=submit]');
  await tab.waitForSelector('.conversation-list .row', { timeout: 20000 });
  alice.page = tab;
  const after = await tab.evaluate(() => Object.entries(localStorage).find(([k]) => k.endsWith('.device'))[1]);
  if (JSON.parse(before).device_id !== JSON.parse(after).device_id) throw new Error('device changed across reopen');
  await tab.click(`#conversation-list .row-name:text-is("${groupName}")`);
  await tab.waitForSelector(`#messages .msg.peer .bubble:has-text("bob replies ${suffix}")`, { timeout: 15000 });
  await tab.fill('#composer-input', text);
  await tab.click('#send-btn');
  await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
});
await step('every tab agrees on the MLS epoch', async () => {
  const epochs = [];
  for (const s of [alice, bob, carol]) {
    const e = await s.page.evaluate(async () => {
      const m = await import('/assets/mls.js');
      const id = Number(location.hash.match(/#c(\d+)/)[1]);
      const c = (await (await fetch(`/api/conversations/${id}`)).json()).conversation;
      return m.epochOf(c);
    });
    epochs.push(e);
  }
  if (new Set(epochs).size !== 1 || epochs[0] === null) throw new Error('epochs differ: ' + epochs.join(','));
});

// Alice signs in on a second browser profile: a brand-new device. Her first tab must
// add it to the group and hand over what it has read, with no help from Bob or Carol.
const alice2 = await session('alice2');
alice2.page.on('response', (r) => { if (r.status() >= 400) console.log('[alice2 http]', r.status(), r.url()); });
await step('a second device of alice joins the group and receives history', async () => {
  await login(alice2, 'alice');
  await alice2.page.waitForSelector(`#conversation-list .row-name:text-is("${groupName}")`, { timeout: 30000 });
  await alice2.page.click(`#conversation-list .row-name:text-is("${groupName}")`);
  try {
    await alice2.page.waitForSelector(`#messages .msg.peer .bubble:has-text("bob replies ${suffix}")`, { timeout: 30000 });
  } catch (e) {
    const dump = await alice2.page.evaluate(() => [...document.querySelectorAll('#messages .msg')].map((n) => n.className + ' | ' + n.textContent.trim().slice(0, 80) + ' | ' + (n.querySelector('[title]')?.title ?? '')));
    const keys = await alice2.page.evaluate(() => Object.keys(localStorage).filter((k) => k.includes('.m.')).length);
    console.log('ALICE2 DUMP', keys, JSON.stringify(dump, null, 1));
    throw e;
  }
  const text = `from my second device ${suffix}`;
  await alice2.page.fill('#composer-input', text);
  await alice2.page.click('#send-btn');
  try {
    await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 30000 });
  } catch (e) {
    for (const s of [alice2, bob]) {
      const d = await s.page.evaluate(async () => {
        const t = await import('/assets/transparency.js'); const a = await import('/assets/api.js');
        const problems = (await t.audit(window.sodium, a.api, [1, 2, 3])).problems;
        const m = location.hash.match(/#c(\d+)/); const id = m ? Number(m[1]) : 0;
        const rows = id ? (await (await fetch(`/api/conversations/${id}/messages`)).json()).messages.map((m) => [m.id, m.kind, m.epoch, m.device_id, m.sender_id]) : [];
        return { href: location.href, title: document.title, unlock: !document.querySelector('#unlock')?.hidden, problems, toasts: [...document.querySelectorAll('.toast')].map((n) => n.textContent), rows: rows.slice(-5), msgs: [...document.querySelectorAll('#messages .msg')].slice(-4).map((n) => n.className + ' | ' + n.textContent.trim().slice(0, 60) + ' | ' + (n.querySelector('[title]')?.title ?? '')) };
      });
      console.log('DUMP', JSON.stringify(d));
    }
    throw e;
  }
  await alice.page.waitForSelector(`#messages .msg .bubble:has-text("${text}")`, { timeout: 30000 });
});

await step('MLS inspector shows suite, epoch and every leaf', async () => {
  await bob.page.click('#key-chip');
  await bob.page.waitForSelector('.drawer strong:has-text("MLKEM768X25519")', { timeout: 15000 });
  const leaves = await bob.page.locator('.drawer .members .member').count();
  await bob.page.screenshot({ path: `${OUT}/mls-inspector.png` });
  await bob.page.keyboard.press('Escape');
  if (leaves < 4 + 3) throw new Error('expected 4 leaves + 3 members, saw ' + leaves);
});

await step('revoking the second device blocks sending until a member removes its leaf', async () => {
  const secondId = await alice2.page.evaluate(() => JSON.parse(Object.entries(localStorage).find(([k]) => k.endsWith('.device'))[1]).device_id);
  await alice.page.click('#me-button');
  await alice.page.waitForSelector('.drawer .member strong:has-text("(this one)")', { timeout: 15000 });
  alice.page.once('dialog', (d) => d.accept());
  const rows = alice.page.locator('.drawer .member');
  const n = await rows.count();
  let clicked = false;
  for (let i = 0; i < n && !clicked; i++) {
    const t = await rows.nth(i).textContent();
    if (t.includes(secondId.slice(0, 8)) && !t.includes('(this one)')) { await rows.nth(i).locator('button').click(); clicked = true; }
  }
  if (!clicked) throw new Error('second device not listed for revocation');
  await alice.page.keyboard.press('Escape');
  // The server now refuses MLS traffic for this group until the stale leaf is gone.
  const c = await bob.page.evaluate(() => Number(location.hash.match(/#c(\d+)/)[1]));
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

await step('a v3 envelope injected into an MLS group is refused as a downgrade', async () => {
  const c = await bob.page.evaluate(() => Number(location.hash.match(/#c(\d+)/)[1]));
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

await alice.page.screenshot({ path: `${OUT}/alice.png` });
await bob.page.screenshot({ path: `${OUT}/bob.png` });
await browser.close();
console.log('\n' + results.join('\n'));
const relevant = errors.filter((e) => !/favicon|Download the React/.test(e));
if (relevant.length) { console.log('\nBrowser errors:'); relevant.slice(0, 20).forEach((e) => console.log('  ' + e)); }
process.exit(results.some((r) => r.startsWith('FAIL')) ? 1 : 0);