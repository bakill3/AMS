// Opt-in benchmark, not part of npm test: how long one render of a long thread takes.
// Every new message, reaction or receipt re-renders the open thread, so this time is paid
// per event. bob opens a group with one real message; the page then fills the thread with
// SIZES readable copies of it (default 200,1000,3000) and times renderMessages, including
// the layout it forces, 15 times per size. Run: npm run render-bench
// (AMS_URL as for the other suites; BENCH_JSON=path writes the results as JSON.)
import { writeFileSync } from 'node:fs';
import { createGroup, createReport, launchBrowser, openSession, send, signIn, waitForMessage } from './harness.mjs';

const SIZES = (process.env.SIZES || '200,1000,3000').split(',').map(Number);
const browser = await launchBrowser();
const report = createReport('render-bench');
const { step } = report;
const suffix = Math.random().toString(16).slice(2, 8);
const groupName = `Render ${suffix}`;
const alice = await openSession(browser, report, 'alice');
const bob = await openSession(browser, report, 'bob');
let results = [];

await step('alice and bob share a group with one message', async () => {
  await Promise.all([signIn(alice, 'alice', { device: true }), signIn(bob, 'bob', { device: true })]);
  await createGroup(alice, groupName, ['bob']);
  await bob.page.click(`#conversation-list .row-name:text-is("${groupName}")`, { timeout: 30000 });
  await bob.page.locator(`#peer-name:text-is("${groupName}")`).waitFor({ timeout: 30000 });
  await send(alice, `render ${suffix}`);
  await (await waitForMessage(bob, `render ${suffix}`, { timeout: 30000 })).dispose();
});

await step(`time renders of ${SIZES.join(', ')} messages`, async () => {
  results = await bob.page.evaluate(async (sizes) => {
    // The same module instances the page runs (same URLs), so this drives the real thread.
    const T = await import('/assets/chat/thread.js');
    const S = await import('/assets/chat/state.js');
    const box = document.querySelector('#messages');
    const before = box.firstChild;
    T.renderMessages();
    if (box.firstChild === before) throw new Error('could not reach the page\'s own thread module');
    const t = S.thread(S.state.activeId);
    const real = t.messages.find((m) => m.status === 'ok' && m.payload?.text);
    if (!real) throw new Error('no readable message to copy');
    const original = t.messages;
    const out = [];
    for (const n of sizes) {
      t.messages = Array.from({ length: n }, (_, i) => ({
        ...real, id: 1e9 + i, sender_id: i % 3 ? real.sender_id : S.me.id,
        payload: { ...real.payload, id: `bench${i}`, text: `bench message ${i} with a little text` },
      }));
      T.renderMessages();
      const times = [];
      for (let k = 0; k < 15; k++) {
        const a = performance.now();
        T.renderMessages();
        void box.offsetHeight;
        times.push(performance.now() - a);
      }
      times.sort((a, b) => a - b);
      out.push({ messages: n, medianMs: +times[7].toFixed(1), maxMs: +times[14].toFixed(1), elements: box.getElementsByTagName('*').length });
    }
    t.messages = original;
    T.renderMessages();
    return out;
  }, SIZES);
  for (const r of results) console.log(`${r.messages} messages: median ${r.medianMs} ms, max ${r.maxMs} ms, ${r.elements} elements`);
});

if (process.env.BENCH_JSON) writeFileSync(process.env.BENCH_JSON, JSON.stringify(results, null, 2));
await report.finish(browser);
