// Payload kinds beyond plain text: control payloads (reactions, edits, deletions),
// disappearing-message timers, forwarding, scheduled messages, shared documents and polls.
import * as C from '../crypto.js';
import * as Mls from '../mls.js';
import * as Cover from '../cover.js';
import * as Scheduled from '../scheduled.js';
import * as Crdt from '../crdt.js';
import * as Model from '../thread-model.js';
import { TIMER_OPTIONS, expired, timerLabel, docOf, MAX_POLL_OPTIONS } from '../thread-model.js';
import { toast, h, icon, dateTimeFmt } from '../dom.js';
import { autosize, renderComposerContext, transmit, updateComposer } from './composer.js';
import { CHANNEL_OPEN, activity, postingLocked, renderList } from './conversations.js';
import { openDrawer } from './drawers.js';
import { addEnvelope, retryUndecoded } from './envelopes.js';
import { MAX_CHARS, closeModal, convAvatar, current, els, me, nameOf, openModal, peerOf, senderName, state, thread } from './state.js';
import { renderMessages, updatePeerStatus } from './thread.js';

// Replies, reactions, edits and deletions all travel inside the encrypted payload, keyed by
// the payload id the sender chose, so the server stores one more opaque row and learns
// nothing. A payload with `react`, `edit` or `del` is a control payload: it changes the
// message it points at and is never shown as a message itself. Edits and deletions are
// honoured only from the original sender; reactions from anyone in the group. Each control
// row carries the server's id, so a late page of history cannot undo a newer state.

// One editing session per tab: its own site id for the ids of characters it types.
const DOC_SITE = Crdt.newSite();
// Shared-document edits from absorb(): any member may edit. Unsent local typing goes
// first, so a remote change is never read as the user deleting it.
function applyDocOps(target, ops, who) {
  const open = docEditorFor(target);
  if (open) flushDoc();
  target.docState ??= new Crdt.TextDoc(DOC_SITE);
  const anchors = open ? docSelection(target, open) : null;
  let changed = false;
  for (const op of ops) changed = target.docState.apply(op) || changed;
  target.docEditors ??= new Set();
  target.docEditors.add(who);
  if (changed && open) refreshDocEditor(target, anchors);
}
const modelHooks = { onDocOp: applyDocOps };
export const absorb = (t, msg) => Model.absorb(t, msg, modelHooks);
export const indexMessage = (t, msg) => Model.indexMessage(t, msg, modelHooks);
export const mentionsMe = (p) => Model.mentions(p, me.username);
export const reactionCounts = (m) => Model.reactionCounts(m, me.id);

// A member sets a timer for the conversation with a `timer` payload; from then
// on every message they send carries an absolute `expires`. Receivers honour
// the sender's `expires`, drop the message and its kept plaintext when it
// passes, and never show one that has already passed. The server keeps the
// ciphertext row; in an MLS group the key that opened it is already gone.

export function timerOf(c) {
  if (c.timer === undefined) {
    try { c.timer = Number(localStorage.getItem(`ams.timer.${c.id}`) || 0); } catch { c.timer = 0; }
  }
  return c.timer;
}
export function applyTimer(c, msg) {
  const seconds = Number(msg.payload.timer.seconds) || 0;
  if (!TIMER_OPTIONS.some(([v]) => v === seconds)) return;
  if ((msg.timerId ?? 0) < (c.timerSetBy ?? 0)) return; // an older setting that arrived late
  c.timer = seconds;
  c.timerSetBy = msg.id;
  try { localStorage.setItem(`ams.timer.${c.id}`, String(seconds)); } catch { /* storage unavailable */ }
  if (state.activeId === c.id) updatePeerStatus();
}

/** Remove a message this device must no longer have: from the thread, the decode cache and the kept plaintext. */
export function dropMessage(t, m) {
  t.messages = t.messages.filter((x) => x.id !== m.id);
  state.decoded.delete(m.id);
  Mls.forgetMessage(m.id);
  if (m.payload?.id) t.byPid.delete(m.payload.id);
  for (const att of m.payload?.att ?? []) {
    const url = state.objectUrls.get(att.id);
    if (url) { URL.revokeObjectURL(url); state.objectUrls.delete(att.id); }
  }
}

export function sweepExpired() {
  let changed = false;
  for (const [id, t] of state.threads) {
    const gone = t.messages.filter((m) => expired(m.payload));
    if (!gone.length) continue;
    for (const m of gone) dropMessage(t, m);
    const c = state.conversations.get(id);
    if (c && gone.some((m) => m.id === c.last_message?.id)) renderList();
    if (state.activeId === id) renderMessages();
    changed = true;
  }
  if (!changed && state.activeId !== null && thread(state.activeId).messages.some((m) => m.payload?.expires)) renderMessages();
}

async function setTimer(c, seconds) {
  try {
    const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), timer: { seconds } });
    addEnvelope(message);
    if (c.protocol === 'mls') retryUndecoded(c.id);
    renderMessages({ scroll: 'bottom' });
    toast(seconds ? `Messages disappear after ${timerLabel(seconds)}.` : 'Messages no longer disappear.', 'ok');
  } catch (e) { toast(e.message); }
}

export function openTimerPicker(c) {
  const now = timerOf(c);
  openModal('Disappearing messages', [
    h('p', { class: 'muted' }, 'Messages sent after this vanish from every device once the time is up, counted from when they were sent. Everyone in the conversation sees the change. The server keeps the encrypted row; in an MLS conversation the key that opened it is already deleted.'),
    h('div', { class: 'members' }, ...TIMER_OPTIONS.map(([s, label]) => h('button', {
      class: `member choice${s === now ? ' active' : ''}`, type: 'button', id: `timer-${s}`,
      onclick: () => { closeModal(); if (s !== now) setTimer(c, s); },
    }, h('span', { class: 'pillar-icon small' }, icon(s ? 'timer' : 'x')), h('div', { class: 'member-main' }, h('strong', {}, label)), s === now ? icon('check') : null))),
  ]);
}

/* Forwarding and mentions */

export function openForwardPicker(m) {
  const text = m.payload?.text ?? '';
  const who = m.sender_id === me.id ? 'You' : senderName(m);
  const targets = [...state.conversations.values()].filter((x) => x.id !== m.conversation_id).sort((a, b) => activity(b) - activity(a));
  openModal('Forward to', [
    m.payload?.att?.length ? h('p', { class: 'muted' }, 'Only the text is forwarded; attachments are encrypted for their own conversation.') : null,
    targets.length ? h('div', { class: 'members', id: 'forward-targets' }, ...targets.map((x) => h('button', {
      class: 'member choice', type: 'button', 'data-id': x.id,
      onclick: async () => {
        closeModal();
        try {
          const { message } = await transmit(x, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), text, fwd: { who }, ...(timerOf(x) ? { expires: Date.now() + timerOf(x) * 1000 } : {}) });
          addEnvelope(message);
          if (x.protocol === 'mls') retryUndecoded(x.id);
          Cover.onActivity();
          toast(`Forwarded to ${nameOf(x)}.`, 'ok');
          if (state.activeId === x.id) renderMessages({ scroll: 'bottom' });
        } catch (e) { toast(e.message); }
      },
    }, convAvatar(x, 'sm'), h('div', { class: 'member-main' }, h('strong', {}, nameOf(x)), h('span', {}, x.kind === 'group' ? `${x.members.length} members` : `@${peerOf(x).username}`)))))
      : h('p', { class: 'fine' }, 'No other conversation to forward to yet.'),
  ]);
}

/**
 * Send later. The text (and reply, if any) is taken from the composer now, sealed in this
 * browser, and sent by whichever of this account's tabs is open when the time comes.
 */
export function openScheduler() {
  const c = current();
  const text = els.input.value.trim();
  if (!c || !text || text.length > MAX_CHARS || postingLocked(c)) return;
  const pad = (n) => String(n).padStart(2, '0');
  const local = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  const soon = new Date(Date.now() + 60 * 60_000);
  const when = h('input', { class: 'input', type: 'datetime-local', id: 'schedule-at', value: local(soon), min: local(new Date(Date.now() + 60_000)) });
  const go = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'schedule-confirm' }, icon('timer'), 'Schedule');
  go.addEventListener('click', () => {
    const at = new Date(when.value).getTime();
    const payload = { v: 2, text };
    const replyTo = state.replyTo;
    if (replyTo?.payload?.id) payload.reply = { id: replyTo.payload.id, who: replyTo.sender_id === me.id ? me.display_name : senderName(replyTo), text: (replyTo.payload.text || '').slice(0, 140) };
    try {
      Scheduled.add(c.id, at, payload);
    } catch (e) { toast(e.message); return; }
    els.input.value = '';
    state.replyTo = null;
    renderComposerContext();
    autosize();
    updateComposer();
    closeModal();
    renderScheduled(c);
    toast(`Scheduled for ${dateTimeFmt.format(new Date(at))}.`, 'ok');
  });
  openModal('Send later', [
    h('p', { class: 'fine' }, 'The message stays in this browser, encrypted, until then. The server does not see it or the time. It goes out only while AMS is open and unlocked in this browser; otherwise it is sent the next time it is.'),
    when, go]);
}

/** The scheduled messages for this conversation, above the thread, each cancellable. */
export function renderScheduled(c) {
  const items = c ? Scheduled.list(c.id) : [];
  els.scheduledBar.hidden = !items.length;
  els.scheduledBar.replaceChildren(...items.map((i) => h('div', { class: 'scheduled-item', dataset: { id: i.id } },
    icon('timer'),
    h('span', { class: 'scheduled-text' }, h('strong', {}, dateTimeFmt.format(new Date(i.at))), ` · ${i.payload.text.replace(/\s+/g, ' ').slice(0, 100)}`),
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => { Scheduled.cancel(i.id); renderScheduled(c); } }, 'Cancel'),
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => { Scheduled.cancel(i.id); sendScheduled({ ...i, at: Date.now() }).catch((e) => toast(e.message)); } }, 'Send now'))));
}

/** Called by the queue when an item is due; throws to keep it queued. */
export async function sendScheduled(item) {
  const c = state.conversations.get(item.cid);
  if (!c) return; // the conversation is gone; drop the message
  const payload = { ...item.payload, id: C.hex(C.random(8)), ts: Date.now(), ...(timerOf(c) ? { expires: Date.now() + timerOf(c) * 1000 } : {}) };
  const { message } = await transmit(c, payload);
  addEnvelope(message);
  if (c.protocol === 'mls') retryUndecoded(c.id);
  if (state.activeId === c.id) renderMessages({ scroll: 'bottom' });
  renderList();
}

/** Send a control payload (pin, vote) and apply it locally at once. */
export async function sendControl(c, control) {
  if (postingLocked(c) && !CHANNEL_OPEN(control)) { toast('Only the owner and admins can do that in a channel.'); return; }
  try {
    const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), ...control });
    addEnvelope(message);
    if (c.protocol === 'mls') retryUndecoded(c.id);
    if (state.activeId === c.id) renderMessages();
    Cover.onActivity();
  } catch (e) { toast(e.message); }
}

export async function react(c, m, emoji, on) {
  if (typeof m.payload?.id !== 'string') return;
  await sendControl(c, { react: { to: m.payload.id, emoji, on } });
}

export async function deleteMessage(c, m) {
  if (typeof m.payload?.id !== 'string' || !confirm('Delete this message for everyone? Devices that already decrypted it may keep a copy.')) return;
  try {
    const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), del: { of: m.payload.id } });
    addEnvelope(message);
    if (state.activeId === c.id) renderMessages();
    renderList();
  } catch (e) { toast(e.message); }
}

/** Compose a poll: a question and 2 to 10 options, sent as one encrypted message. */
/* ----------------------------------------------------------------- Documents */

// Sends a payload composed in a modal; on failure the modal stays open to try again.
async function postFromModal(c, button, fields) {
  try {
    const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), ...fields });
    addEnvelope(message);
    if (c.protocol === 'mls') retryUndecoded(c.id);
    closeModal();
    if (state.activeId === c.id) renderMessages({ scroll: 'bottom' });
    renderList();
  } catch (e) { button.disabled = false; toast(e.message); }
}

export function openDocComposer() {
  const c = current();
  if (!c || postingLocked(c)) return;
  const title = h('input', { class: 'input', id: 'doc-title', placeholder: 'Document title, e.g. Trip plan', maxlength: '100' });
  const create = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'doc-create', disabled: true }, icon('file'), 'Create document');
  title.addEventListener('input', () => { create.disabled = !title.value.trim(); });
  create.addEventListener('click', async () => {
    create.disabled = true;
    const doc = { title: title.value.trim() };
    await postFromModal(c, create, { text: doc.title, doc });
  });
  openModal('New shared document', [
    h('p', { class: 'fine' }, 'Everyone in this conversation can edit it at the same time. Every keystroke batch travels as an encrypted message; the server sees that edits happen, never the text.'),
    title, create]);
}

// The open editor: which document, the textarea, and edits waiting to be sent.
const docEdit = { cid: null, pid: null, timer: null, queue: Promise.resolve() };

const docTarget = () => (docEdit.pid ? state.threads.get(docEdit.cid)?.byPid.get(docEdit.pid) ?? null : null);
const docTextarea = () => els.drawerBody.querySelector('#doc-editor');
/** The editor's textarea if it is showing this document. */
function docEditorFor(m) {
  const ta = docTextarea();
  return ta && els.drawer.classList.contains('open') && m?.payload?.id && ta.dataset.pid === m.payload.id ? ta : null;
}

export function openDoc(c, m) {
  m.docState ??= new Crdt.TextDoc(DOC_SITE);
  docEdit.cid = c.id;
  docEdit.pid = m.payload.id;
  const locked = postingLocked(c);
  const ta = h('textarea', { class: 'input doc-editor', id: 'doc-editor', rows: 18, spellcheck: 'true', dataset: { pid: m.payload.id }, ...(locked ? { readonly: true } : {}) });
  ta.value = m.docState.text;
  ta.addEventListener('input', () => { clearTimeout(docEdit.timer); docEdit.timer = setTimeout(flushDoc, 350); });
  ta.addEventListener('blur', flushDoc);
  openDrawer(docOf(m.payload).title, [
    h('p', { class: 'fine' }, locked ? 'Only the owner and admins edit documents in this channel.' : 'Changes from everyone merge as they arrive. Edits are end-to-end encrypted.'),
    ta,
    h('div', { class: 'fine', id: 'doc-status' }, 'Saved'),
  ]);
  if (!locked) ta.focus();
}

/** Turn the textarea's unsent changes into operations, apply them, and queue them to send. */
export function flushDoc() {
  clearTimeout(docEdit.timer);
  const m = docTarget();
  const ta = m && docEditorFor(m);
  if (!ta || ta.readOnly) return;
  const c = state.conversations.get(docEdit.cid);
  if (!c) return;
  m.docState ??= new Crdt.TextDoc(DOC_SITE);
  let ops;
  try {
    ops = m.docState.edit(ta.value);
  } catch (e) {
    toast(e.message);
    ta.value = m.docState.text;
    return;
  }
  if (!ops.length) return;
  const pid = m.payload.id;
  const status = els.drawerBody.querySelector('#doc-status');
  if (status) status.textContent = 'Saving…';
  for (const batch of docBatches(ops)) {
    docEdit.queue = docEdit.queue.then(async () => {
      const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), docop: { of: pid, ops: batch } });
      addEnvelope(message);
    }).catch((e) => toast(`Edit not saved: ${e.message}`));
  }
  docEdit.queue.then(() => {
    const s = els.drawerBody.querySelector('#doc-status');
    if (s && docEdit.pid === pid) s.textContent = 'Saved';
    if (state.activeId === c.id) renderMessages();
  });
}

/**
 * Split operations so each message stays well inside the largest padding bucket. A long
 * insert becomes consecutive inserts, each anchored on the last character of the one
 * before, which the CRDT applies exactly as it would the original.
 */
function docBatches(ops) {
  const PIECE = 2000;
  const out = [];
  for (const op of ops) {
    if (op.t === 'i') {
      const chars = [...op.s];
      for (let off = 0; off < chars.length; off += PIECE) {
        out.push([{ t: 'i', id: [op.id[0] + off, op.id[1]], after: off ? [op.id[0] + off - 1, op.id[1]] : op.after, s: chars.slice(off, off + PIECE).join('') }]);
      }
    } else {
      for (let off = 0; off < op.ids.length; off += PIECE) out.push([{ t: 'd', ids: op.ids.slice(off, off + PIECE) }]);
    }
  }
  return out;
}

/**
 * The selection as the characters just before its two ends, so it can follow those
 * characters through remote edits. Textarea offsets count UTF-16 units; the document
 * counts code points.
 */
function docSelection(m, ta) {
  const vis = m.docState.visible();
  const at = (offset) => { const i = [...ta.value.slice(0, offset)].length; return i > 0 ? vis[i - 1] ?? null : null; };
  return [at(ta.selectionStart), at(ta.selectionEnd)];
}

/** Show remote changes in the editor, keeping the cursor next to the same characters. */
function refreshDocEditor(m, anchors) {
  const ta = docEditorFor(m);
  if (!ta) return;
  const text = m.docState.text;
  if (ta.value === text) return;
  // Code-point position just after a node (tombstones stay in the list, so a deleted
  // anchor still has a place), then as a UTF-16 offset into the new text.
  const offsetAfter = (node) => {
    if (!node) return 0;
    let i = 0;
    for (let n = m.docState.head.next; n; n = n.next) {
      if (n === node) { if (!n.deleted) i++; break; }
      if (!n.deleted) i++;
    }
    return [...text].slice(0, i).join('').length;
  };
  const focused = document.activeElement === ta;
  ta.value = text;
  if (focused && anchors) ta.setSelectionRange(offsetAfter(anchors[0]), offsetAfter(anchors[1]));
}

export function openPollComposer() {
  const c = current();
  if (!c) return;
  const q = h('input', { class: 'input', id: 'poll-question', placeholder: 'Ask a question', maxlength: '300' });
  const list = h('div', { class: 'poll-options' });
  const multi = h('input', { type: 'checkbox', id: 'poll-multi' });
  const create = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'poll-create', disabled: true }, icon('poll'), 'Send poll');
  const values = () => [...list.querySelectorAll('input')].map((i) => i.value.trim()).filter(Boolean);
  const refresh = () => {
    const v = values();
    create.disabled = !q.value.trim() || v.length < 2 || new Set(v).size !== v.length;
    // Keep one empty field at the end until the limit.
    const inputs = [...list.querySelectorAll('input')];
    if (inputs.every((i) => i.value.trim()) && inputs.length < MAX_POLL_OPTIONS) addOption();
  };
  const addOption = () => list.append(h('input', { class: 'input', placeholder: `Option ${list.children.length + 1}`, maxlength: '100', oninput: refresh }));
  addOption(); addOption();
  q.addEventListener('input', refresh);
  create.addEventListener('click', async () => {
    create.disabled = true;
    const poll = { q: q.value.trim(), options: values(), multi: multi.checked };
    await postFromModal(c, create, { text: poll.q, poll, ...(timerOf(c) ? { expires: Date.now() + timerOf(c) * 1000 } : {}) });
  });
  openModal('New poll', [
    h('p', { class: 'fine' }, 'The question, options and every vote are end-to-end encrypted. The server stores them as ordinary messages and cannot count them.'),
    q, list,
    h('label', { class: 'toggle-row' }, multi, h('div', { class: 'member-main' }, h('strong', {}, 'Allow several answers'))),
    create]);
}
