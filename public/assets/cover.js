// Cover traffic: messages that carry nothing, sent on a schedule the server cannot tell
// from real ones. Recipients decrypt them like any other message and drop them.
//
// Two schedules run together while the setting is on:
//   - a background Poisson process with a configurable mean interval, so the server
//     sees traffic whether or not anyone is talking;
//   - adaptive padding: a real send or receipt may be followed by one or two cover
//     messages within a few seconds, so reply patterns are harder to pick out.
// This hides when you talk, not who you talk to: the server still sees the group a
// row belongs to, and a browser tab in the background runs timers at most once a
// minute, which flattens the distribution. Every cover message is a stored row.
import * as C from './crypto.js';

const KEY = 'ams.cover';
const MEAN_KEY = 'ams.cover.mean'; // seconds; an advanced knob, mostly for tests
const DEFAULT_MEAN = 300;

let deps = null;
let timer = null;
let sending = false;

const read = (k) => { try { return localStorage.getItem(k); } catch { return null; } };
export const enabled = () => read(KEY) === '1';
const mean = () => Math.max(1, Number(read(MEAN_KEY)) || DEFAULT_MEAN);

// Exponential inter-arrival time in ms: a Poisson process.
const wait = (meanSeconds) => -Math.log(1 - Math.random()) * meanSeconds * 1000;

/** The payload has the shape of a real message so that padding treats it the same. */
export function payload() {
  // Most real messages fit the smallest bucket; one in ten lands in the next one.
  const fill = Math.random() < 0.1 ? C.hex(C.random(200)) : undefined;
  return { v: 2, id: C.hex(C.random(8)), ts: Date.now(), cover: true, ...(fill ? { fill } : {}) };
}

export const isCover = (p) => p?.cover === true;

/**
 * @param {{ candidates: () => object[], transmit: (c: object, payload: object) => Promise<unknown> }} d
 *   candidates: conversations this device can currently send in; transmit: the real send path.
 */
export function start(d) {
  deps = d;
  schedule();
}

export function setEnabled(on) {
  try { localStorage.setItem(KEY, on ? '1' : '0'); } catch { /* storage unavailable: the choice lasts until reload */ }
  schedule();
}

function schedule() {
  clearTimeout(timer);
  timer = null;
  if (!deps || !enabled()) return;
  timer = setTimeout(async () => { await sendOne(); schedule(); }, wait(mean()));
}

async function sendOne() {
  if (!deps || !enabled() || sending || !navigator.onLine) return;
  const pool = deps.candidates();
  if (!pool.length) return;
  const c = pool[Math.floor(Math.random() * pool.length)];
  sending = true;
  try { await deps.transmit(c, payload()); } catch { /* a failed cover message is just a gap */ } finally { sending = false; }
}

/** Called after real activity. Adds one or two cover messages soon after, half the time. */
export function onActivity() {
  if (!deps || !enabled() || Math.random() < 0.5) return;
  const n = 1 + (Math.random() < 0.3 ? 1 : 0);
  for (let i = 0; i < n; i++) setTimeout(sendOne, 2000 + Math.random() * 18000);
}
