// Opt-in soak test, not part of npm test: looks for leaks in a tab that stays open.
// alice and bob share an MLS group. Phase 1 sends MESSAGES messages (default 200) and
// samples bob's tab every SAMPLE messages; the thread grows, so some growth per message is
// expected. Phase 2 switches bob away from the group and back CYCLES times (default 40)
// with nothing new arriving; listeners and DOM nodes should then stay flat.
// Each sample is taken after a forced garbage collection. Every element handle the test gets
// is disposed straight away: an undisposed handle keeps its element, and a re-rendered thread
// would then look like a leak. Run: npm run soak
// (AMS_URL as for the other suites; SOAK_JSON=path writes the samples as JSON.)
import { writeFileSync } from 'node:fs';
import { createGroup, createReport, launchBrowser, openSession, send, signIn, waitForMessage } from './harness.mjs';

const MESSAGES = Number(process.env.MESSAGES || 200);
const SAMPLE = Number(process.env.SAMPLE || 25);
const CYCLES = Number(process.env.CYCLES || 40);
const browser = await launchBrowser();
const report = createReport('soak');
const { step } = report;
const suffix = Math.random().toString(16).slice(2, 8);
const groupName = `Soak ${suffix}`;
const alice = await openSession(browser, report, 'alice');
const bob = await openSession(browser, report, 'bob');

async function sample(session) {
  session.cdp ??= await session.ctx.newCDPSession(session.page);
  await session.cdp.send('HeapProfiler.collectGarbage');
  await session.cdp.send('Performance.enable');
  const { metrics } = await session.cdp.send('Performance.getMetrics');
  const metric = (name) => metrics.find((m) => m.name === name)?.value ?? 0;
  const wasm = await session.page.evaluate(() => window.__amsDiagnostics?.().wasmMb ?? 0);
  return { heapMb: +(metric('JSHeapUsedSize') / 1048576).toFixed(2), listeners: metric('JSEventListeners'), nodes: metric('Nodes'), wasmMb: +wasm.toFixed(1) };
}

// Least-squares slope of y over x.
function slope(points, key) {
  const n = points.length;
  const mx = points.reduce((s, p) => s + p.x, 0) / n;
  const my = points.reduce((s, p) => s + p[key], 0) / n;
  const num = points.reduce((s, p) => s + (p.x - mx) * (p[key] - my), 0);
  const den = points.reduce((s, p) => s + (p.x - mx) ** 2, 0);
  return den === 0 ? 0 : num / den;
}
const describe = (points, unit) => ['heapMb', 'listeners', 'nodes', 'wasmMb']
  .map((k) => `${k} ${points[0][k]} -> ${points.at(-1)[k]} (${(slope(points, k) * 100).toFixed(2)} per 100 ${unit})`).join(', ');

const traffic = [];
const navigation = [];
await step('alice and bob sign in and share a group', async () => {
  await Promise.all([signIn(alice, 'alice', { device: true }), signIn(bob, 'bob', { device: true })]);
  await createGroup(alice, groupName, ['bob']);
  await bob.page.click(`#conversation-list .row-name:text-is("${groupName}")`, { timeout: 30000 });
  await bob.page.locator(`#peer-name:text-is("${groupName}")`).waitFor({ timeout: 30000 });
});

await step(`phase 1: ${MESSAGES} messages, bob's tab sampled every ${SAMPLE}`, async () => {
  traffic.push({ x: 0, ...(await sample(bob)) });
  for (let i = 1; i <= MESSAGES; i++) {
    const text = `soak ${suffix} #${i}`;
    await send(alice, text);
    await (await waitForMessage(bob, text, { timeout: 30000 })).dispose();
    if (i % SAMPLE === 0) traffic.push({ x: i, ...(await sample(bob)) });
  }
  console.log(`traffic: ${describe(traffic, 'messages')}`);
});

await step(`phase 2: bob leaves the group and comes back ${CYCLES} times`, async () => {
  const groupRow = `#conversation-list .row:has(.row-name:text-is("${groupName}"))`;
  const otherRow = `#conversation-list .row:not(:has(.row-name:text-is("${groupName}")))`;
  for (let i = 0; i <= CYCLES; i++) {
    if (i > 0) {
      await bob.page.click(otherRow);
      await bob.page.waitForFunction((name) => document.querySelector('#peer-name')?.textContent !== name, groupName, { timeout: 15000 });
      await bob.page.click(groupRow);
      await bob.page.locator(`#peer-name:text-is("${groupName}")`).waitFor({ timeout: 15000 });
      await bob.page.locator(`#messages .msg .bubble:has-text("soak ${suffix} #${MESSAGES}")`).waitFor({ timeout: 15000 });
    }
    if (i % 5 === 0) navigation.push({ x: i, ...(await sample(bob)) });
  }
  console.log(`navigation: ${describe(navigation, 'cycles')}`);
  // After the first cycles warm caches, a leak shows as steady growth with nothing new to show.
  const settled = navigation.slice(1);
  const perCycle = { listeners: slope(settled, 'listeners'), nodes: slope(settled, 'nodes') };
  if (perCycle.listeners > 2 || perCycle.nodes > 20) {
    throw new Error(`bob's tab grows by ${perCycle.listeners.toFixed(1)} listeners and ${perCycle.nodes.toFixed(0)} DOM nodes per switch`);
  }
});

if (process.env.SOAK_JSON) writeFileSync(process.env.SOAK_JSON, JSON.stringify({ traffic, navigation }, null, 2));
await report.finish(browser);
