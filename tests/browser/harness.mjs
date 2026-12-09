import { chromium } from 'playwright';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// What the browser suites share: the server under test, step reporting, browser sessions
// and the few UI moves every suite makes (sign in, open a conversation, send, wait for a
// message). AMS_URL picks the server, AMS_CHROME a Chrome binary instead of the Playwright
// one, and screenshots land in AMS_SHOTS (default: tests/browser/out).
const HERE = dirname(fileURLToPath(import.meta.url));
export const BASE = process.env.AMS_URL || 'http://localhost:8080';
export const OUT = process.env.AMS_SHOTS || join(HERE, 'out');
mkdirSync(OUT, { recursive: true });
export const FIXTURE_IMAGE = join(HERE, '..', '..', 'docs', 'screenshots', 'mobile.png');
/** The password of the seeded demo users (SEED_DEMO=true). */
export const DEMO_PASSWORD = 'atmospheric';
const NEWLINE = String.fromCharCode(10);

// Under GitHub Actions, or with AMS_DIAG=1, every step boundary logs each tab's memory and
// realtime connections, so a crashed tab leaves a trail of what grew before it died.
const DIAG = Boolean(process.env.GITHUB_ACTIONS) || process.env.AMS_DIAG === '1';
// The last lines Chromium itself printed, shown when a tab crashes: an out-of-memory kill
// and other renderer deaths look the same from the page's side.
const browserLog = [];

/**
 * Chromium for one suite. With media, fake devices let the voice-message and call steps run
 * without hardware or a prompt, and plain host candidates let two profiles on one machine
 * reach each other without a STUN server.
 */
export function launchBrowser({ media = false } = {}) {
  const args = media ? ['--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream', '--disable-features=WebRtcHideLocalIpsWithMdns'] : [];
  if (DIAG) args.push('--enable-logging=stderr', '--v=0');
  const logger = {
    isEnabled: (name) => name === 'browser',
    log: (name, severity, message) => {
      browserLog.push(String(message));
      if (browserLog.length > 400) browserLog.shift();
    },
  };
  return chromium.launch({ executablePath: process.env.AMS_CHROME || undefined, args, logger });
}

/** Thrown inside a step that cannot run on this stack; the step is reported as skipped. */
class StepSkipped extends Error {}
export function skipStep(reason) { throw new StepSkipped(reason); }

/**
 * Results for one suite. Every step ends as exactly one PASS, FAIL or SKIP line; a step that
 * could not run is never reported as passed. Under GitHub Actions a failure is also an
 * annotation, readable from the checks API.
 */
export function createReport(suite) {
  const results = [];
  const errors = [];
  const sessions = [];
  const timings = [];
  let running = '';
  let crashed = false;
  const record = (line) => { results.push(line); console.log(line); };
  const fail = (name, e) => {
    const line = `FAIL ${name}: ${e?.message ?? e}`;
    record(line);
    if (process.env.GITHUB_ACTIONS) console.log(`::error title=${suite}::${line.split(NEWLINE).join(' | ').slice(0, 900)}`);
  };
  const skip = (name, reason) => record(`SKIP ${name}: ${reason}`);
  // A failed step still fails; afterwards every tab dismisses panels it may have left open,
  // so the next step reports its own result instead of a click blocked by a backdrop.
  const tidy = async () => {
    for (const s of sessions) {
      await s.page.evaluate(() => {
        const modal = document.getElementById('modal');
        if (modal) modal.hidden = true;
        document.getElementById('reauth')?.remove();
        document.getElementById('drawer')?.classList.remove('open');
        const scrim = document.getElementById('scrim');
        if (scrim) scrim.hidden = true;
      }).catch(() => {});
    }
  };
  const step = async (name, fn) => {
    running = name;
    const started = Date.now();
    try {
      await fn();
      record(`PASS ${name}`);
    } catch (e) {
      if (e instanceof StepSkipped) skip(name, e.message);
      else { fail(name, e); await tidy(); }
    } finally {
      timings.push([name, Date.now() - started]);
      running = '';
      if (DIAG) await logDiagnostics(name);
    }
  };
  // One line per tab: JS heap, wasm memory, and how many EventSource and WebSocket objects
  // the page has created and how many are still open (see trackConnections).
  const logDiagnostics = async (after) => {
    const parts = [];
    for (const s of sessions) parts.push(`${s.label} ${await tabDiagnostics(s)}`);
    console.log(`DIAG after "${after}": ${parts.join('; ')}`);
  };
  /** A tab crashed: report it with the step it died in, what it logged last, and Chromium's own output. */
  const crash = (session, recent) => {
    crashed = true;
    fail(`${session.label}'s tab crashed during "${running || 'setup'}"`, [
      `last diagnostics: ${session.lastDiagnostics ?? 'none'}`,
      `last console lines:${NEWLINE}${recent.join(NEWLINE) || 'none'}`,
    ].join(NEWLINE));
    console.log(`Chromium output before the crash:${NEWLINE}${browserLog.slice(-120).join(NEWLINE) || '(none)'}`);
  };
  /** Prints the summary and browser errors, closes the browser and exits non-zero on a failure. */
  const finish = async (browser) => {
    await browser.close();
    const count = (kind) => results.filter((r) => r.startsWith(kind)).length;
    console.log(`${NEWLINE}${results.join(NEWLINE)}`);
    console.log(`${NEWLINE}${suite}: ${count('PASS')} passed, ${count('FAIL')} failed, ${count('SKIP')} skipped`);
    const relevant = errors.filter((e) => !/favicon|Download the React/.test(e));
    if (relevant.length) { console.log(`${NEWLINE}Browser errors:`); relevant.slice(0, 20).forEach((e) => console.log('  ' + e)); }
    if (crashed) console.log(`${NEWLINE}Chromium output at the end:${NEWLINE}${browserLog.slice(-60).join(NEWLINE)}`);
    // Job logs need a signed-in download; annotations show on the public run page, so the
    // figures that tell a slow runner from a growing tab go there too.
    if (process.env.GITHUB_ACTIONS) {
      const note = (title, lines) => console.log(`::notice title=${suite} ${title}::${lines.join(' | ').slice(0, 3000)}`);
      note('slowest steps', [...timings].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([n, ms]) => `${(ms / 1000).toFixed(1)} s ${n.slice(0, 70)}`));
      note('tabs at the end', sessions.map((x) => `${x.label}: ${x.lastDiagnostics ?? 'none'}`));
      if (relevant.length) note('browser errors', relevant.slice(0, 15).map((e) => e.slice(0, 180)));
    }
    process.exit(count('FAIL') ? 1 : 0);
  };
  return { results, errors, sessions, step, fail, skip, crash, finish, running: () => running };
}

/**
 * Counts the EventSource and WebSocket objects a page creates, and keeps a handle on each
 * wasm instance's memory, for the per-step diagnostics. Runs before the page's own scripts.
 * The constructors are subclassed, not replaced, so instanceof and the static constants
 * the app may read keep working.
 */
function trackConnections() {
  const live = { EventSource: new Set(), WebSocket: new Set() };
  const made = { EventSource: 0, WebSocket: 0 };
  for (const kind of ['EventSource', 'WebSocket']) {
    const Original = window[kind];
    if (!Original) continue;
    window[kind] = class extends Original {
      constructor(...args) {
        super(...args);
        made[kind]++;
        live[kind].add(this);
      }
    };
  }
  const memories = [];
  const keep = (result) => {
    const exports = (result.instance ?? result).exports;
    if (exports?.memory instanceof WebAssembly.Memory) memories.push(exports.memory);
    return result;
  };
  for (const name of ['instantiate', 'instantiateStreaming']) {
    const original = WebAssembly[name];
    if (original) WebAssembly[name] = (...args) => original.apply(WebAssembly, args).then(keep);
  }
  window.__amsDiagnostics = () => {
    const open = (kind) => [...live[kind]].filter((c) => c.readyState !== 2 && c.readyState !== 3).length;
    return {
      eventSources: `${open('EventSource')} open/${made.EventSource} made`,
      webSockets: `${open('WebSocket')} open/${made.WebSocket} made`,
      wasmMb: memories.reduce((sum, m) => sum + m.buffer.byteLength, 0) / 1048576,
    };
  };
}

/** JS heap (from CDP), wasm memory and connection counts of one tab, as one short string. */
async function tabDiagnostics(session) {
  try {
    session.cdp ??= await session.ctx.newCDPSession(session.page);
    await session.cdp.send('Performance.enable');
    const { metrics } = await session.cdp.send('Performance.getMetrics');
    const metric = (name) => metrics.find((m) => m.name === name)?.value ?? 0;
    const page = await session.page.evaluate(() => window.__amsDiagnostics?.() ?? null);
    const mb = (bytes) => `${(bytes / 1048576).toFixed(0)} MB`;
    session.lastDiagnostics = `heap ${mb(metric('JSHeapUsedSize'))} of ${mb(metric('JSHeapTotalSize'))}, `
      + `documents ${metric('Documents')}, listeners ${metric('JSEventListeners')}`
      + (page ? `, wasm ${page.wasmMb.toFixed(0)} MB, EventSource ${page.eventSources}, WebSocket ${page.webSockets}` : '');
  } catch (e) {
    session.lastDiagnostics = `unavailable (${e.message.split(NEWLINE)[0]})`;
  }
  return session.lastDiagnostics;
}

/**
 * Watches a page of a session: page errors and console errors and warnings are collected for
 * the summary, and a crash is reported with the step it died in (a crashed tab fails every
 * later step with "Target crashed", which says nothing about why).
 */
export function watchPage(report, session, page, label = session.label) {
  const recent = [];
  page.on('pageerror', (e) => report.errors.push(`${label} pageerror: ${e.message}`));
  page.on('console', (m) => {
    recent.push(`${m.type()}: ${m.text().slice(0, 2000)}`);
    if (recent.length > 40) recent.shift();
    if ((m.type() === 'error' || m.type() === 'warning') && !/Permissions-Policy/.test(m.text())) {
      report.errors.push(`${label} console.${m.type()}: ${m.text()}`);
      console.log(`[${label}] ${m.text()}`);
    }
  });
  // The console says only "502 (Bad Gateway)"; name the request and the server's reason.
  page.on('response', async (r) => {
    if (r.status() < 500) return;
    const reason = await r.json().then((b) => b?.error ?? '', () => '');
    report.errors.push(`${label} ${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}${reason ? `: ${reason}` : ''}`);
  });
  page.on('crash', () => report.crash({ ...session, label }, recent));
}

/**
 * A fresh browser context (its own storage, so its own device) with one page, watched as
 * watchPage describes.
 */
export async function openSession(browser, report, label, { base = BASE, viewport = { width: 1280, height: 820 }, permissions = [] } = {}) {
  const ctx = await browser.newContext({ viewport, deviceScaleFactor: 1, colorScheme: 'dark', permissions });
  await ctx.addInitScript(trackConnections);
  const page = await ctx.newPage();
  const session = { ctx, page, label, base, cdp: null, lastDiagnostics: null };
  watchPage(report, session, page);
  // AMS_CPU_THROTTLE=4 slows every tab down like a busy CI runner, to shake out races.
  if (Number(process.env.AMS_CPU_THROTTLE) > 1) await (await ctx.newCDPSession(page)).send('Emulation.setCPUThrottlingRate', { rate: Number(process.env.AMS_CPU_THROTTLE) });
  report.sessions.push(session);
  return session;
}

/** Points a session at a new page of its context (after the old tab was closed). */
export function replacePage(report, session, page) {
  watchPage(report, session, page);
  session.page = page;
  session.cdp = null;
}

/** Closes a session's context (and every page in it) and stops tidying it. */
export async function closeSession(report, session) {
  const at = report.sessions.indexOf(session);
  if (at >= 0) report.sessions.splice(at, 1);
  await session.ctx.close();
}

/**
 * Signs in (or registers, with displayName) through the login form and waits until the
 * chat has loaded: `ready` is a selector that shows it, and `device` also waits for this
 * browser's MLS device to be registered.
 */
export async function signIn(session, username, { password = DEMO_PASSWORD, displayName = null, ready = '.conversation-list .row', device = false } = {}) {
  const { page } = session;
  const register = displayName !== null;
  await page.goto(`${session.base}/${register ? 'register' : 'login'}`);
  await page.fill('input[name=username]', username);
  if (register) await page.fill('input[name=display_name]', displayName);
  await page.fill('input[name=password]', password);
  await Promise.all([page.waitForURL('**/chat**', { timeout: 30000 }), page.click('#auth-submit')]).catch(async (e) => {
    const shown = await page.locator('#auth-error').textContent().catch(() => '');
    throw new Error(`${username} did not get past ${register ? 'registration' : 'sign-in'} (${shown?.trim() || 'no error shown'}): ${e.message.split(NEWLINE)[0]}`);
  });
  await page.waitForSelector(ready, { timeout: 20000 });
  if (device) await waitForDevice(page);
}

/** Waits until this browser has registered its MLS device. */
export function waitForDevice(page) {
  return page.waitForFunction(() => Object.keys(localStorage).some((k) => k.endsWith('.device')), undefined, { timeout: 30000, polling: 250 });
}

/** Opens a conversation from the list by its name and waits until its header shows it. */
export async function openConversation(session, name, { timeout = 30000 } = {}) {
  const row = `#conversation-list .row:has(.row-name:text-is("${name}"))`;
  await session.page.waitForSelector(row, { timeout });
  await session.page.click(row);
  await session.page.waitForSelector(`#peer-name:text-is("${name}")`, { timeout: 15000 });
}

/** The id of the conversation open in this tab, from the URL. */
export const openConversationId = (session) => session.page.evaluate(() => Number(location.hash.match(/#c(\d+)/)?.[1] ?? NaN));

/** Types a message into the composer and sends it. */
export async function send(session, text) {
  await session.page.fill('#composer-input', text);
  await session.page.click('#send-btn');
}

/** Waits for a message bubble containing text; from 'peer', 'me' or null for either. */
export function waitForMessage(session, text, { from = 'peer', timeout = 30000 } = {}) {
  const who = from ? `.${from}` : '';
  return session.page.waitForSelector(`#messages .msg${who} .bubble:has-text("${text}")`, { timeout });
}

/**
 * Waits until the text under selector stops changing for a few animation frames: the cipher
 * view's decode animation rewrites it every frame for 700 ms, then leaves the real text.
 */
export const waitForSettledText = (page, selector) => page.waitForFunction((sel) => {
  const text = [...document.querySelectorAll(sel)].map((n) => n.textContent).join(String.fromCharCode(10));
  const w = window;
  w.__amsSettle = w.__amsSettle?.text === text ? { text, frames: w.__amsSettle.frames + 1 } : { text, frames: 0 };
  return w.__amsSettle.frames >= 3;
}, selector, { polling: 'raf', timeout: 5000 });

/**
 * Waits until no finite CSS transition or animation is running, e.g. before a screenshot of
 * a drawer sliding in. Looping animations (pulses, spinners) never finish and are ignored.
 */
export const waitForAnimations = (page) => page.waitForFunction(() => document.getAnimations()
  .every((a) => a.playState !== 'running' || a.effect?.getComputedTiming().iterations === Infinity), undefined, { timeout: 5000 });

/**
 * Creates an encrypted group from the new-group picker and waits until it is open. Members
 * are picked by handle (username, or name@host for someone on another server), not by
 * display name: a person on another server can have the same name.
 */
export async function createGroup(session, name, handles, { timeout = 30000 } = {}) {
  const { page } = session;
  await page.click('#new-group');
  await page.fill('#modal input[placeholder^="Group name"]', name);
  await pickPeople(page, handles);
  await page.click('#modal button.btn-primary:has-text("Create encrypted group")');
  await page.waitForSelector(`#peer-name:text-is("${name}")`, { timeout });
}

/** Picks people by handle in the open people picker (new group, add to community). */
export async function pickPeople(page, handles) {
  for (const handle of handles) {
    const row = `#modal .picker-results .row-sub:text-is("@${handle}")`;
    await page.fill('#modal input[placeholder^="Search people"]', handle);
    await page.waitForSelector(row, { timeout: 20000 });
    await page.click(row);
  }
}

/** What the open thread shows, for failure messages. */
export const threadText = (session) => session.page.evaluate(() => [...document.querySelectorAll('#messages .msg')]
  .map((n) => `${n.className} | ${n.textContent.replace(/\s+/g, ' ').trim().slice(0, 120)} | ${n.querySelector('[title]')?.title ?? ''}`));

/**
 * Runs fn in the page until it returns something truthy, and returns that. Unlike
 * page.waitForFunction, this awaits an async fn: waitForFunction treats the promise an
 * async function returns as truthy and resolves at once.
 */
export async function waitUntil(page, fn, arg, { timeout = 30000, interval = 500, what = 'the condition' } = {}) {
  const deadline = Date.now() + timeout;
  for (;;) {
    const value = await page.evaluate(fn, arg);
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`gave up after ${timeout} ms waiting for ${what}`);
    await page.waitForTimeout(interval);
  }
}

/** GET a JSON API path with the tab's session cookie. */
export const apiGet = (session, path) => session.page.evaluate(async (p) => (await fetch(p)).json(), path);

/**
 * Account changes ask for the password again once the sign-in is a few minutes old.
 * Answers the prompt if it shows up; the caller waits for the change itself.
 */
export const answerReauth = (page, password = DEMO_PASSWORD) => page.waitForSelector('#reauth input[name=password]', { timeout: 15000 })
  .then(async (input) => { await input.fill(password); await page.click('#reauth button[type=submit]'); })
  .catch(() => {});

/** Looks a name@host address up through this tab's server; returns the status and raw body. */
export const federationLookup = (session, address) => session.page.evaluate(async (a) => {
  const r = await fetch(`/api/federation/lookup?address=${encodeURIComponent(a)}`);
  return { status: r.status, body: await r.text() };
}, address);

/**
 * Makes the servers of two signed-in sessions pin each other, so that lookups between them
 * from then on need no nested request. Call it before the first federated step.
 *
 * A server that receives a signed request from a host it has not pinned fetches that host's
 * document (/.well-known/ams) before it answers. On a first contact the asking server is
 * still waiting for that answer, so a single-threaded server (php -S, as on a local stack)
 * cannot serve the fetch: both requests hang until the 8 s transport timeout. The asker's
 * timeout fires first, and whether the answering server still gets the document before its
 * own timeout is a race of a few milliseconds, so the same lookup again usually hangs again.
 * The asker has pinned the other server by then, though (it fetched that document before
 * asking), so a lookup the other way needs no nested request. Afterwards both directions
 * answer at once.
 *
 * The servers in CI (Apache in the Docker image) run several workers and answer the first
 * lookup directly; there, and for any error other than that timeout, a failed first lookup
 * fails the caller.
 */
export async function introduceServers(a, b) {
  const addressOf = async (s) => {
    const { host } = await s.page.evaluate(async () => (await fetch('/.well-known/ams')).json());
    return `${(await apiGet(s, '/api/me')).user.username}@${host}`;
  };
  const [aAddress, bAddress] = [await addressOf(a), await addressOf(b)];
  const failure = (s, address, r) => new Error(`${s.label}'s server could not look up ${address}: HTTP ${r.status} ${r.body.slice(0, 300)}`);
  const first = await federationLookup(a, bAddress);
  if (first.status !== 200) {
    if (!/timed out/i.test(first.body) || process.env.GITHUB_ACTIONS) throw failure(a, bAddress, first);
    console.log(`NOTE ${a.label}'s server timed out on first contact with ${bAddress}, as single-threaded servers do; introducing them the other way`);
  }
  for (const [s, address] of [[b, aAddress], [a, bAddress]]) {
    const r = await federationLookup(s, address);
    if (r.status !== 200) throw failure(s, address, r);
  }
}
