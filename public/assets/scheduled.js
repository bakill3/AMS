// Scheduled messages, kept in this browser until their time.
//
// Telegram and others hold scheduled messages on the server, which then knows what will
// be sent and when. Here the payload never leaves the browser before its time: it is
// sealed under a key derived from the unlocked identity and kept in localStorage, and
// the tab sends it, end-to-end encrypted like any other message, when the time comes.
// The trade-off is stated in the UI: a scheduled message goes out only while one of the
// sender's tabs on this browser is open and unlocked; if none is at that moment, it goes
// out the next time one is.

import * as C from './crypto.js';

const AD = C.utf8('ams:scheduled:v1');
let key = null;
let storageKey = null;
let timer = null;
let onDue = null;
let busy = false;

/** Unlock the queue for this account. `due(item)` must send the item and resolve or throw. */
export function init(me, identity, due) {
  key = C.blake2b(C.concat(C.utf8('ams:scheduled:v1:'), identity.signSecret), 32);
  storageKey = `ams.scheduled.${me.id}`;
  onDue = due;
  // Another tab of the same account may change the queue.
  addEventListener('storage', (e) => { if (e.key === storageKey) arm(); });
  arm();
}

function read() {
  if (!key) return [];
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return [];
    const bytes = C.unb64(raw);
    const plain = C.aeadDecrypt(bytes.slice(C.NONCE_BYTES), AD, bytes.slice(0, C.NONCE_BYTES), key);
    const list = JSON.parse(new TextDecoder().decode(plain));
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function write(list) {
  if (!key) throw new Error('Unlock first.');
  if (!list.length) { localStorage.removeItem(storageKey); return; }
  const nonce = C.random(C.NONCE_BYTES);
  localStorage.setItem(storageKey, C.b64(C.concat(nonce, C.aeadEncrypt(C.utf8(JSON.stringify(list)), AD, nonce, key))));
}

/** Pending items, soonest first: {id, cid, at, payload}. */
export const list = (cid = null) => read().filter((i) => cid === null || i.cid === cid).sort((a, b) => a.at - b.at);

export function add(cid, at, payload) {
  if (!Number.isFinite(at) || at <= Date.now()) throw new Error('Pick a time in the future.');
  const item = { id: C.hex(C.random(8)), cid, at, payload };
  write([...read(), item]);
  arm();
  return item;
}

export function cancel(id) {
  write(read().filter((i) => i.id !== id));
  arm();
}

/** Drop everything queued for a conversation, e.g. after leaving it. */
export function forgetConversation(cid) {
  write(read().filter((i) => i.cid !== cid));
  arm();
}

// Wake up at the soonest item. Timers are clamped to about 24.8 days, and a background
// tab may be throttled, so check again at least every minute.
function arm() {
  clearTimeout(timer);
  const next = list()[0];
  if (!next) return;
  timer = setTimeout(flush, Math.max(0, Math.min(next.at - Date.now(), 60_000)));
}

async function flush() {
  if (busy) return;
  busy = true;
  // One tab at a time across the whole browser, so two tabs never send the same item.
  try {
    if (navigator.locks) await navigator.locks.request(`${storageKey}.lock`, sendDue);
    else await sendDue();
  } finally {
    busy = false;
    arm();
  }
}

async function sendDue() {
  for (const item of list().filter((i) => i.at <= Date.now())) {
    // Re-read under the lock: another tab may have sent it already.
    const before = read();
    if (!before.some((i) => i.id === item.id)) continue;
    write(before.filter((i) => i.id !== item.id));
    try {
      await onDue(item);
    } catch (e) {
      // Put it back and stop for now; the next wake-up tries again.
      write([...read(), item]);
      console.warn('scheduled message not sent yet', e);
      break;
    }
  }
}
