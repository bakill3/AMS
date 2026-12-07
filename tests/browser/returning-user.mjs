import { closeSession, createGroup, createReport, launchBrowser, openConversation, openSession, send, signIn, threadText, waitForMessage, waitUntil } from './harness.mjs';

// Someone signs in again on a browser that kept nothing: a new device, with their old one
// still registered but gone. Nobody of theirs is online to add the new device, so another
// member's browser has to, after checking it against the transparency log. Messages sent
// before stay unreadable to the new device (forward secrecy); messages after must decrypt.
const browser = await launchBrowser();
const report = createReport('returning-user');
const { step } = report;

// Two accounts of its own, so the scenario does not depend on what other suites did to
// the seeded ones (epoch-keys.mjs changes dave's password, for one).
const suffix = Math.random().toString(16).slice(2, 8);
const group = `Returning ${suffix}`;
const PASSWORD = `returning ${suffix}`;
const users = { carol: `rcarol_${suffix}`, dave: `rdave_${suffix}` };

/** Registers (first time) or signs in on a fresh browser context, and waits for its device. */
async function session(label, user, { register = false } = {}) {
  const s = await openSession(browser, report, label);
  await signIn(s, user, { password: PASSWORD, displayName: register ? label : null, ready: '#new-group', device: true });
  return s;
}

let carol;
let dave;

await step('carol and dave share an MLS group', async () => {
  carol = await session('Carol R', users.carol, { register: true });
  dave = await session('Dave R', users.dave, { register: true });
  await createGroup(carol, group, [users.dave]);
  await send(carol, `before ${suffix}`);
  await openConversation(dave, group);
  await waitForMessage(dave, `before ${suffix}`);
});

await step('dave comes back on a browser that kept nothing, and carol adds his new device', async () => {
  await closeSession(report, dave);
  dave = await session('Dave R (again)', users.dave);
  // No other device of dave's is online; carol's browser finds the logged device that is
  // missing from the tree and adds it after its random 2 to 12 s wait.
  await dave.page.waitForSelector(`#conversation-list .row-name:text-is("${group}")`, { timeout: 30000 });
  await waitUntil(dave.page, async (name) => {
    const row = [...document.querySelectorAll('#conversation-list .row')].find((r) => r.querySelector('.row-name')?.textContent === name);
    if (!row) return false;
    const { conversation } = await (await fetch(`/api/conversations/${row.dataset.id}`)).json();
    const mine = Object.keys(localStorage).find((k) => k.endsWith('.device'));
    const id = mine && JSON.parse(localStorage.getItem(mine) || '{}').device_id;
    return Boolean(id) && conversation.devices.some((d) => d.device_id === id);
  }, group, { timeout: 60000, interval: 1000 }).catch(() => { throw new Error('nobody added the new device within 60 s'); });
});

await step('a message after his return decrypts on the new device', async () => {
  await openConversation(carol, group);
  await send(carol, `after ${suffix}`);
  await openConversation(dave, group);
  try {
    await waitForMessage(dave, `after ${suffix}`, { timeout: 45000 });
  } catch (e) {
    // What both threads show, so a failure in CI explains itself without the screenshots.
    throw new Error(`${e.message.split(String.fromCharCode(10))[0]}; dave: ${JSON.stringify(await threadText(dave))}; carol: ${JSON.stringify(await threadText(carol))}`);
  }
});

await step('dave can answer from the new device and carol reads it', async () => {
  await send(dave, `back ${suffix}`);
  await waitForMessage(carol, `back ${suffix}`, { timeout: 45000 });
});

await report.finish(browser);
