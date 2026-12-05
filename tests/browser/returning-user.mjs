import { chromium } from 'playwright';
// Someone signs in again on a browser that kept nothing: a new device, with their old one
// still registered but gone. Nobody of theirs is online to add the new device, so another
// member's browser has to, after checking it against the transparency log. Messages sent
// before stay unreadable to the new device (forward secrecy); messages after must decrypt.
const BASE = process.env.AMS_URL || 'http://localhost:8080';
const browser = await chromium.launch({ executablePath: process.env.AMS_CHROME || undefined });
const results = [];
const ok = (n) => { results.push(`PASS ${n}`); console.log(`PASS ${n}`); };
const fail = (n, e) => { const line = `FAIL ${n}: ${e?.message ?? e}`; results.push(line); console.log(line); if (process.env.GITHUB_ACTIONS) console.log(`::error title=returning-user::${line.split(String.fromCharCode(10)).join(' | ').slice(0, 900)}`); };
const step = async (n, fn) => { try { await fn(); ok(n); } catch (e) { fail(n, e); } };

async function session(label, user) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 820 } });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.log(`[${label}] pageerror ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'warning' && !/Permissions-Policy/.test(m.text())) console.log(`[${label}] ${m.text()}`); });
  await page.goto(`${BASE}/login`);
  await page.fill('input[name=username]', user);
  await page.fill('input[name=password]', 'atmospheric');
  await Promise.all([page.waitForURL('**/chat**', { timeout: 30000 }), page.click('#auth-submit')]);
  await page.waitForSelector('#new-group', { timeout: 20000 });
  await page.waitForFunction(() => Object.keys(localStorage).some((k) => k.endsWith('.device')), undefined, { timeout: 30000, polling: 250 });
  return { ctx, page, label };
}
const send = async (s, text) => { await s.page.fill('#composer-input', text); await s.page.click('#send-btn'); };
const open = (s, name) => s.page.click(`#conversation-list .row-name:text-is("${name}")`);

const suffix = Math.random().toString(16).slice(2, 8);
const group = `Returning ${suffix}`;
const carol = await session('carol', 'carol');
let dave = await session('dave', 'dave');

await step('carol and dave share an MLS group', async () => {
  await carol.page.click('#new-group');
  await carol.page.fill('#modal input[placeholder^="Group name"]', group);
  await carol.page.fill('#modal input[placeholder^="Search people"]', 'dave');
  await carol.page.waitForSelector('#modal .picker-results .row-sub:text-is("@dave")', { timeout: 15000 });
  await carol.page.click('#modal .picker-results .row-sub:text-is("@dave")');
  await carol.page.click('#modal button.btn-primary:has-text("Create encrypted group")');
  await carol.page.waitForSelector(`#peer-name:text-is("${group}")`, { timeout: 30000 });
  await send(carol, `before ${suffix}`);
  await dave.page.waitForSelector(`#conversation-list .row-name:text-is("${group}")`, { timeout: 30000 });
  await open(dave, group);
  await dave.page.waitForSelector(`#messages .msg.peer .bubble:has-text("before ${suffix}")`, { timeout: 30000 });
});

await step('dave comes back on a browser that kept nothing, and carol adds his new device', async () => {
  await dave.ctx.close();
  dave = await session('dave-again', 'dave');
  // No other device of dave's is online; carol's browser finds the logged device that is
  // missing from the tree and adds it after its random 2 to 12 s wait.
  await dave.page.waitForSelector(`#conversation-list .row-name:text-is("${group}")`, { timeout: 30000 });
  const inTree = () => dave.page.evaluate(async (name) => {
    const row = [...document.querySelectorAll('#conversation-list .row')].find((r) => r.querySelector('.row-name')?.textContent === name);
    if (!row) return false;
    const { conversation } = await (await fetch(`/api/conversations/${row.dataset.id}`)).json();
    const mine = Object.keys(localStorage).find((k) => k.endsWith('.device'));
    const id = mine && JSON.parse(localStorage.getItem(mine) || '{}').device_id;
    return Boolean(id) && conversation.devices.some((d) => d.device_id === id);
  }, group);
  const deadline = Date.now() + 60000;
  while (!(await inTree())) {
    if (Date.now() > deadline) throw new Error('nobody added the new device within 60 s');
    await dave.page.waitForTimeout(1000);
  }
});

await step('a message after his return decrypts on the new device', async () => {
  await open(carol, group);
  await send(carol, `after ${suffix}`);
  await open(dave, group);
  try {
    await dave.page.waitForSelector(`#messages .msg.peer .bubble:has-text("after ${suffix}")`, { timeout: 45000 });
  } catch (e) {
    const dump = await dave.page.evaluate(async () => {
      const id = Number(location.hash.slice(2));
      const { conversation } = await (await fetch(`/api/conversations/${id}`)).json();
      const { messages } = await (await fetch(`/api/conversations/${id}/messages`)).json();
      return {
        shown: [...document.querySelectorAll('#messages .msg')].map((n) => `${n.dataset.id} ${n.textContent.replace(/\s+/g, ' ').slice(0, 50)} [${n.querySelector('[title]')?.title ?? ''}]`),
        epoch: conversation.current_epoch,
        rows: messages.map((m) => `${m.id}:${m.kind}:e${m.epoch}:${m.sealed_tag ? 'sealed' : 'plain'}`),
      };
    });
    dump.carol = await carol.page.evaluate(() => [...document.querySelectorAll('#messages .msg, #messages .sys')].map((n) => `${n.dataset.id} ${n.textContent.replace(/\s+/g, ' ').slice(0, 50)} [${n.querySelector('[title]')?.title ?? ''}]`));
    dump.carolComposer = await carol.page.evaluate(() => document.querySelector('#composer-input')?.value + ' | ' + [...document.querySelectorAll('.toast')].map((t) => t.textContent).join(' / '));
    throw new Error(`${e.message.split(String.fromCharCode(10))[0]}; thread: ${JSON.stringify(dump)}`);
  }
});

await step('dave can answer from the new device and carol reads it', async () => {
  await send(dave, `back ${suffix}`);
  await carol.page.waitForSelector(`#messages .msg.peer .bubble:has-text("back ${suffix}")`, { timeout: 45000 });
});

await browser.close();
const failed = results.filter((r) => r.startsWith('FAIL'));
console.log(`\n${results.length - failed.length}/${results.length} passed`);
process.exit(failed.length ? 1 : 0);
