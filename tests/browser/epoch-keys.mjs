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
const errors = [];
const results = [];
const ok = (name) => { results.push(`PASS ${name}`); console.log(`PASS ${name}`); };
// Under GitHub Actions a failure is also an annotation, readable from the checks API.
const fail = (name, e) => { const line = `FAIL ${name}: ${e?.message ?? e}`; results.push(line); console.log(line); if (process.env.GITHUB_ACTIONS) console.log(`::error title=epoch-keys::${line.split(String.fromCharCode(10)).join(" | ").slice(0, 900)}`); };

async function session(label, viewport = { width: 1440, height: 900 }) {
  const ctx = await browser.newContext({ viewport, deviceScaleFactor: 1, colorScheme: 'dark' });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => errors.push(`${label} pageerror: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`${label} console: ${m.text()}`); });
  return { ctx, page };
}

async function login(page, user) {
  await page.goto(`${BASE}/login`);
  await page.fill('input[name=username]', user);
  await page.fill('input[name=password]', 'atmospheric');
  await Promise.all([page.waitForURL('**/chat**', { timeout: 30000 }), page.click('#auth-submit')]);
  await page.waitForSelector('.conversation-list .row', { timeout: 20000 });
}

const step = async (name, fn) => { try { await fn(); ok(name); } catch (e) { fail(name, e); } };
// Account changes ask for the password again once the sign-in is a few minutes old.
// Answer the prompt if it shows up; the caller waits for the change itself.
const answerReauth = (page) => page.waitForSelector('#reauth input[name=password]', { timeout: 15000 })
  .then(async (input) => { await input.fill('atmospheric'); await page.click('#reauth button[type=submit]'); })
  .catch(() => {});

// A. Registration: keys generated in the browser
const E = await session('erin');
await step('register new user (browser-side keygen + Argon2id)', async () => {
  await E.page.goto(`${BASE}/register`);
  await E.page.fill('input[name=username]', 'erin_' + Date.now().toString(36).slice(-5));
  await E.page.fill('input[name=display_name]', 'Erin Castillo');
  await E.page.fill('input[name=password]', 'atmospheric-erin');
  await Promise.all([E.page.waitForURL('**/chat**', { timeout: 30000 }), E.page.click('#auth-submit')]);
  await E.page.waitForSelector('.trust-bar.ok', { timeout: 15000 });
});

// B. Alice and Bob sign in
const A = await session('alice');
const B = await session('bob');
await step('alice and bob sign in (zero-knowledge login)', async () => { await login(A.page, 'alice'); await login(B.page, 'bob'); });
await step('transparency audit passes for alice', () => A.page.waitForSelector('.trust-bar.ok', { timeout: 15000 }));
await step('the browser refuses key-derivation settings below the floor', async () => {
  const refused = await A.page.evaluate(async () => {
    const C = await import('/assets/crypto.js');
    try { C.deriveKeys('password', new Uint8Array(16), 1, 8192); return false; } catch { return true; }
  });
  if (!refused) throw new Error('deriveKeys accepted ops=1, mem=8 KiB');
});

// C. Seeded messages decrypt and verify
await step('seeded E2E messages decrypt with verified signatures', async () => {
  await A.page.click('.conversation-list .row:has(.row-name:text-is("Bob Tanaka"))');
  await A.page.waitForSelector('.msg .verified');
  if (await A.page.locator('.msg.tampered').count()) throw new Error('tampered messages shown');
  await B.page.click('.conversation-list .row:has(.row-name:text-is("Alice Moreau"))');
  await B.page.waitForSelector('.msg .verified');
});

// D. Realtime through the ReactPHP server
await step('realtime delivery via async server', async () => {
  await B.page.fill('#composer-input', 'Sent through the ReactPHP realtime server, end to end ⛈️');
  await B.page.press('#composer-input', 'Enter');
  await A.page.waitForSelector('.msg:has-text("ReactPHP realtime server")', { timeout: 15000 });
});

// E/F. Cipher view and key receipt
await step('cipher view shows ciphertext + signature', async () => {
  await A.page.click('#cipher-toggle');
  await A.page.waitForSelector('.messages.cipher .cipher-sig');
  await A.page.waitForTimeout(900);
  await A.page.screenshot({ path: `${OUT}/cipher-view.png` });
  await A.page.click('#cipher-toggle');
});
await step('random.org receipt verified in browser', async () => {
  await A.page.click('#key-chip');
  // Without RANDOM_ORG_KEY in .env the key is local CSPRNG only; that reads as a pass with a note.
  await A.page.waitForSelector('.receipt-status .ok-text, .receipt-status:has-text("CSPRNG")', { timeout: 15000 });
  if (!(await A.page.$('.receipt-status .ok-text'))) console.log('NOTE: random.org not configured; local entropy only');
  await A.page.waitForTimeout(400);
  await A.page.screenshot({ path: `${OUT}/key-drawer.png` });
  await A.page.keyboard.press('Escape');
});

// G. Encrypted attachment
const imgTag = Date.now().toString(36).slice(-5);
await step('encrypted image attachment round-trip', async () => {
  await A.page.setInputFiles('#file-input', FIXTURE);
  await A.page.waitForSelector('.tray-chip:not(.busy)', { timeout: 15000 });
  await A.page.fill('#composer-input', `Encrypted in my browser before upload ${imgTag} 📎`);
  await A.page.press('#composer-input', 'Enter');
  await B.page.waitForSelector(`.msg:has-text("upload ${imgTag}") .att-image-wrap:not(.loading) img`, { timeout: 15000 });
});

// G2. A v3 conversation moves onto MLS: old messages stay readable, new ones take the
// group ratchet, and the stored row for a new message names no sender.
const mlsTag = Date.now().toString(36).slice(-5);
await step('v3 conversation upgrades to MLS and keeps its history', async () => {
  await A.page.click('#key-chip');
  const button = A.page.locator('#migrate-mls');
  if (!(await button.count())) throw new Error('no upgrade button: MLS is not available in this browser');
  A.page.once('dialog', (d) => d.accept());
  await button.click();
  await A.page.waitForSelector('.toast:has-text("Moved onto MLS")', { timeout: 20000 });
  await A.page.waitForSelector('.drawer:has-text("Sealed sender")', { timeout: 15000 });
  await A.page.keyboard.press('Escape');
  // The v3 history before the move still decrypts for both sides.
  for (const page of [A.page, B.page]) {
    await page.waitForSelector(`.msg:has-text("upload ${imgTag}") .verified`, { timeout: 15000 });
    if (await page.locator('.msg:has-text("Refused: this message uses a different protocol")').count()) throw new Error('old history flagged as a downgrade');
  }
  // Bob joined through his Welcome; the next message is MLS in both directions.
  await B.page.fill('#composer-input', `First MLS message after the upgrade ${mlsTag}`);
  await B.page.press('#composer-input', 'Enter');
  await A.page.waitForSelector(`.msg:has-text("upgrade ${mlsTag}")`, { timeout: 20000 });
  await A.page.fill('#composer-input', `And back, sealed ${mlsTag}`);
  await A.page.press('#composer-input', 'Enter');
  await B.page.waitForSelector(`.msg:has-text("sealed ${mlsTag}")`, { timeout: 20000 });
  // The server must refuse v3 traffic now: a v3 send against the migrated conversation.
  const refused = await A.page.evaluate(async () => {
    const r = await fetch('/api/conversations', { credentials: 'same-origin' }).then((x) => x.json());
    const c = r.conversations.find((x) => x.protocol === 'mls' && x.v3_epochs > 0);
    const csrf = document.querySelector('meta[name="csrf-token"]')?.content;
    const res = await fetch(`/api/conversations/${c.id}/messages`, { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-csrf-token': csrf }, body: JSON.stringify({ epoch: c.v3_epochs, counter: 999, nonce: btoa('x'.repeat(24)), ciphertext: btoa('y'.repeat(64)), signature: btoa('z'.repeat(64)) }) });
    return res.status;
  });
  if (refused !== 422) throw new Error(`v3 send after migration returned ${refused}, expected 422`);
});

// H. Groups: add a member (rotates the key)
await step('group: add dave rotates to epoch 2', async () => {
  await A.page.click('.conversation-list .row:has(.row-name:text-is("Storm Chasers ⛈️"))');
  await A.page.waitForSelector('.msg .verified');
  await A.page.click('#key-chip');
  if (await A.page.locator('.drawer .member:has-text("Dave")').count()) {
    // Dave is still in from an earlier run against this database; nothing to add.
    console.log('NOTE: dave already a member, skipping the add');
    await A.page.keyboard.press('Escape');
    return;
  }
  await A.page.click('.drawer button:has-text("Add people")');
  await A.page.fill('.modal .input[placeholder="Search people…"]', 'dave');
  await A.page.click('.picker-results .row:has(.row-sub:text-is("@dave"))');
  await A.page.click('.modal button:has-text("Add & rotate key")');
  await A.page.waitForSelector('#key-chip .epoch-tag', { timeout: 15000 });
  await A.page.waitForSelector('.modal', { state: 'detached', timeout: 15000 }).catch(() => {});
});
await step('group: message in new epoch decrypts for others', async () => {
  await A.page.fill('#composer-input', 'Welcome Dave! You got a fresh key - nothing before this is readable to you.');
  await A.page.press('#composer-input', 'Enter');
  await B.page.click('.conversation-list .row:has(.row-name:text-is("Storm Chasers ⛈️"))');
  await B.page.waitForSelector('.msg:has-text("Welcome Dave") .verified', { timeout: 15000 });
  await B.page.waitForSelector('.epoch-divider');
});

const C = await session('carol');
await step('group: member leaves, next sender auto-rotates', async () => {
  await login(C.page, 'carol');
  const row = '.conversation-list .row:has(.row-name:text-is("Storm Chasers ⛈️"))';
  if (!(await C.page.waitForSelector(row, { timeout: 5000 }).catch(() => null))) {
    // Carol left in an earlier run of this script; put her back first.
    await A.page.click('#key-chip');
    await A.page.click('.drawer button:has-text("Add people")');
    await A.page.fill('.modal .input[placeholder="Search people…"]', 'carol');
    await A.page.click('.picker-results .row:has(.row-sub:text-is("@carol"))');
    await A.page.click('.modal button:has-text("Add & rotate key")');
    await A.page.waitForSelector('.modal', { state: 'detached', timeout: 15000 }).catch(() => {});
    await C.page.waitForSelector(row, { timeout: 15000 });
  }
  await C.page.click(row);
  const before = Number((await B.page.textContent('#key-chip .epoch-tag')).replace(/[^0-9]/g, ''));
  await C.page.click('#key-chip');
  C.page.once('dialog', (d) => d.accept());
  await C.page.click('.drawer button:has-text("Leave group")');
  await A.page.waitForTimeout(1500);
  await B.page.fill('#composer-input', 'Carol left - this message forced a rotation first.');
  await B.page.press('#composer-input', 'Enter');
  await B.page.waitForSelector(`#key-chip .epoch-tag:has-text("e${before + 1}")`, { timeout: 15000 });
  await A.page.waitForSelector('.msg:has-text("forced a rotation") .verified', { timeout: 15000 });
  await A.page.screenshot({ path: `${OUT}/group.png` });
});

// J/K. Passkeys with PRF (virtual authenticator)
const cdp = await A.ctx.newCDPSession(A.page);
await cdp.send('WebAuthn.enable');
await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true } });
await step('passkey registration with PRF-wrapped identity', async () => {
  await A.page.click('#me-button');
  answerReauth(A.page);
  await A.page.click('.drawer button:has-text("Add a passkey")');
  await A.page.waitForSelector('.member:has-text("unlocks keys")', { timeout: 15000 });
  await A.page.screenshot({ path: `${OUT}/settings.png` });
  await A.page.keyboard.press('Escape');
});
await step('passkey sign-in unlocks keys without password', async () => {
  await A.page.keyboard.press('Escape'); // the settings drawer from the previous step may still be closing
  await A.page.waitForSelector('#scrim', { state: 'hidden', timeout: 5000 }).catch(() => {});
  await A.page.click('#logout-form button');
  await A.page.waitForURL('**/login**');
  await A.page.click('#passkey-login');
  await A.page.waitForURL('**/chat**', { timeout: 15000 });
  await A.page.waitForSelector('.conversation-list .row');
  if (await A.page.isVisible('#unlock')) throw new Error('unlock prompt shown');
  await A.page.click('.conversation-list .row:has(.row-name:text-is("Bob Tanaka"))');
  await A.page.waitForSelector('.msg .verified');
});

// L. New tab has no keys -> unlock with password
await step('new tab asks to unlock, password unlocks locally', async () => {
  const tab = await A.ctx.newPage();
  tab.on('pageerror', (e) => errors.push(`alice-tab pageerror: ${e.message}`));
  await tab.goto(`${BASE}/chat`);
  await tab.waitForSelector('#unlock:not([hidden])');
  await tab.screenshot({ path: `${OUT}/unlock.png` });
  await tab.fill('#unlock-form input[name=password]', 'atmospheric');
  await tab.click('#unlock-form button[type=submit]');
  await tab.waitForSelector('.conversation-list .row', { timeout: 20000 });
  await tab.close();
});

// M. Public audit pages
const P = await session('public');
await step('ledger page verifies random.org signatures', async () => {
  await P.page.goto(`${BASE}/ledger`);
  // A stack without RANDOMORG_API_KEY has an empty ledger; the page says so instead of listing batches.
  await P.page.waitForSelector('.verify, #batches .muted', { timeout: 15000 });
  if (await P.page.$('.verify.bad')) throw new Error('a random.org signature failed to verify');
  if (!(await P.page.$('.verify.ok'))) console.log('NOTE: ledger has no random.org-signed draws to verify');
  await P.page.screenshot({ path: `${OUT}/ledger.png`, fullPage: false });
});
await step('transparency page recomputes the Merkle root', async () => {
  await P.page.goto(`${BASE}/transparency`);
  await P.page.waitForSelector('.head-card .source-card:not(.local)', { timeout: 15000 });
  await P.page.screenshot({ path: `${OUT}/transparency.png` });
});

console.log('\n' + results.filter((r) => r.startsWith('FAIL')).length + ' failures');
console.log(errors.length ? `ERRORS:\n${errors.join('\n')}` : 'no console errors');
// Account recovery: a code wraps the identity in the browser; proving it swaps the
// password and nothing else, so the safety number and the history stay.
await step('a recovery code resets the password and keeps the identity', async () => {
  const D = await session('dave');
  try { await recoveryFlow(D); } catch (e) {
    console.log('recovery failed at', D.page.url(), '·', (await D.page.textContent('body').catch(() => '')).replace(/\s+/g, ' ').slice(0, 300));
    await D.page.screenshot({ path: `${OUT}/recovery-fail.png` }).catch(() => {});
    throw e;
  }
});
async function recoveryFlow(D) {
  await login(D.page, 'dave');
  await D.page.click('#me-button');
  await D.page.waitForSelector('.drawer #recovery-create', { timeout: 15000 });
  const fpBefore = await D.page.textContent('.drawer .fp-value');
  await D.page.click('#recovery-create');
  await D.page.waitForSelector('#recovery-code', { timeout: 15000 });
  const code = await D.page.textContent('#recovery-code');
  if (!/^([0-9A-F]{4}-){15}[0-9A-F]{4}$/.test(code)) throw new Error(`unexpected code format: ${code}`);
  await D.page.click('#recovery-saved');
  await D.page.waitForSelector('#recovery-status:has-text("set up")', { timeout: 15000 });
  await D.page.screenshot({ path: `${OUT}/recovery.png` });
  await D.page.keyboard.press('Escape');
  // Sign out, forget the password, recover with the code.
  await D.page.evaluate(() => document.querySelector('#logout-form')?.requestSubmit());
  await D.page.waitForURL('**/login**', { timeout: 15000 });
  await D.page.goto(`${BASE}/recover`);
  await D.page.fill('input[name=username]', 'dave');
  await D.page.fill('input[name=recovery_code]', code.toLowerCase().replace(/-/g, ' '));
  await D.page.fill('input[name=password]', 'a brand new passphrase');
  await Promise.all([D.page.waitForURL('**/chat**', { timeout: 45000 }), D.page.click('#auth-submit')]);
  await D.page.waitForSelector('.conversation-list .row', { timeout: 20000 });
  await D.page.click('#me-button');
  await D.page.waitForSelector('.drawer .fp-value', { timeout: 15000 });
  const fpAfter = await D.page.textContent('.drawer .fp-value');
  if (fpAfter !== fpBefore) throw new Error(`safety number changed: ${fpBefore} -> ${fpAfter}`);
  await D.page.keyboard.press('Escape');
  // The new password signs in; the old one does not; a wrong code is refused.
  await D.page.evaluate(() => document.querySelector('#logout-form')?.requestSubmit());
  await D.page.waitForURL('**/login**', { timeout: 15000 });
  await D.page.fill('input[name=username]', 'dave');
  await D.page.fill('input[name=password]', 'atmospheric');
  await D.page.click('#auth-submit');
  await D.page.waitForSelector('#auth-error:not([hidden])', { timeout: 30000 });
  await D.page.fill('input[name=password]', 'a brand new passphrase');
  await Promise.all([D.page.waitForURL('**/chat**', { timeout: 45000 }), D.page.click('#auth-submit')]);
  await D.page.waitForSelector('#me-button', { timeout: 20000 });
  await D.page.evaluate(() => document.querySelector('#logout-form')?.requestSubmit());
  await D.page.waitForURL('**/login**', { timeout: 15000 });
  await D.page.goto(`${BASE}/recover`);
  await D.page.fill('input[name=username]', 'dave');
  await D.page.fill('input[name=recovery_code]', code.replace(/A/g, 'B').replace(/^[0-9A-F]/, (c) => (c === '0' ? '1' : '0')));
  await D.page.fill('input[name=password]', 'another new passphrase');
  await D.page.click('#auth-submit');
  await D.page.waitForSelector('#auth-error:not([hidden])', { timeout: 30000 });
  const err = await D.page.textContent('#auth-error span');
  if (!err.includes("don't match")) throw new Error(`unexpected error for a wrong code: ${err}`);
  await D.ctx.close();
}

await browser.close();
process.exit(results.some((r) => r.startsWith('FAIL')) ? 1 : 0);
