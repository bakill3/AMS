// Opt-in stress test, not part of npm test: a fresh device of alice joins an MLS group
// and sends at once, N times (default 6) under CPU throttling (default 4x). It found the
// stale-epoch sealed-post race (now retried in send()). Run: npm run stress
import { chromium } from 'playwright';
const BASE = process.env.AMS_URL || 'http://localhost:8090';
const N = Number(process.env.N || 6), RATE = Number(process.env.AMS_CPU_THROTTLE || 4);
const browser = await chromium.launch();
async function session(label) {
  const ctx = await browser.newContext(); const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') console.log(`[${label}] ${m.text()}`); });
  if (RATE > 1) await (await ctx.newCDPSession(page)).send('Emulation.setCPUThrottlingRate', { rate: RATE });
  return { ctx, page, label };
}
async function login(s, user) {
  await s.page.goto(`${BASE}/login`);
  await s.page.fill('input[name=username]', user); await s.page.fill('input[name=password]', 'atmospheric');
  await Promise.all([s.page.waitForURL('**/chat**', { timeout: 60000 }), s.page.click('#auth-submit')]);
  await s.page.waitForSelector('.conversation-list .row', { timeout: 60000 });
  await s.page.waitForFunction(() => Object.keys(localStorage).some((k) => k.endsWith('.device')), null, { timeout: 60000 });
}
const view = (s) => s.page.evaluate(async () => {
  const m = await import('/assets/mls.js');
  const id = Number(location.hash.match(/#c(\d+)/)?.[1]);
  const c = (await (await fetch(`/api/conversations/${id}`)).json()).conversation;
  const input = document.querySelector('#composer-input'); const send = document.querySelector('#send-btn');
  return { input: input?.value, inputDisabled: input?.disabled, sendDisabled: send?.disabled, local: m.epochOf(c), server: c.current_epoch, toasts: [...document.querySelectorAll('.toast')].map((t) => t.textContent), last: [...document.querySelectorAll('#messages .msg')].slice(-2).map((n) => n.textContent.slice(0, 70)) };
}).catch((e) => ({ error: e.message }));

const alice = await session('alice'), bob = await session('bob');
await Promise.all([login(alice, 'alice'), login(bob, 'bob')]);
const groupName = `stress ${Math.random().toString(16).slice(2, 6)}`;
await alice.page.click('#new-group');
await alice.page.fill('#modal input[placeholder^="Group name"]', groupName);
await alice.page.fill('#modal input[placeholder^="Search people"]', 'bob');
await alice.page.waitForSelector('#modal .picker-results .row:has-text("@bob"):not(:has-text("@bob@"))', { timeout: 30000 });
await alice.page.click('#modal .picker-results .row:has-text("@bob"):not(:has-text("@bob@"))', { timeout: 30000 });
await alice.page.click('#modal button.btn-primary:has-text("Create encrypted group")');
await alice.page.waitForSelector(`#peer-name:text-is("${groupName}")`, { timeout: 60000 });
await bob.page.click(`#conversation-list .row-name:text-is("${groupName}")`, { timeout: 60000 });
let ok = 0;
for (let i = 0; i < N; i++) {
  const d = await session(`alice${i + 2}`);
  const text = `stress ${i} ${Date.now()}`;
  try {
    await login(d, 'alice');
    await d.page.click(`#conversation-list .row-name:text-is("${groupName}")`, { timeout: 60000 });
    await d.page.fill('#composer-input', text);
    await d.page.click('#send-btn');
    await bob.page.waitForSelector(`#messages .msg.peer .bubble:has-text("${text}")`, { timeout: 45000 });
    ok++; console.log(`run ${i}: ok`);
  } catch (e) {
    console.log(`run ${i}: FAIL ${e.message.split('\n')[0]} bob=${JSON.stringify(await view(bob))} dev=${JSON.stringify(await view(d))}`);
  }
  await d.ctx.close();
}
console.log(`${ok}/${N} delivered`);
await browser.close();
