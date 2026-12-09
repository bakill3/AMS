// The open conversation: header, message rendering, the reply thread panel, pins,
// attachments and the cipher view.
import * as C from '../crypto.js';
import * as Mls from '../mls.js';
import * as Calls from '../calls.js';
import * as Transfers from '../transfers.js';
import { timerLabel, pollOf, docOf, REACTIONS, threadOf, timeLeft } from '../thread-model.js';
import { api, apiBytes } from '../api.js';
import { h, toast, icon, fpFormat, dayLabel, timeFmt, dateTimeFmt, bytes, scramble } from '../dom.js';
import { clearAttachment, markRead, mediaType, renderComposerContext, restoreDraft, saveDraft, startEdit, startReply, transmit } from './composer.js';
import { renderComposerLock, renderList } from './conversations.js';
import { closeDrawer, openDrawer } from './drawers.js';
import { addEnvelope, epochKey, retryUndecoded } from './envelopes.js';
import { deleteMessage, openDoc, openForwardPicker, react, reactionCounts, renderScheduled, sendControl, timerOf } from './payloads.js';
import { AUDIO_TYPES, IMAGE_TYPES, MAX_CHARS, MAX_FILE, MAX_VOICE_SECONDS, NOISE, convAvatar, current, els, epochInfo, me, nameOf, peerOf, rendered, root, sameSender, senderName, state, thread, userName } from './state.js';

/** Text with @mentions of members highlighted; the user's own handle stands out. */
function renderText(node, text, c) {
  const handles = new Set(c.members.map((m) => m.username));
  const parts = text.split(/(@[a-z0-9_]{3,24})/i);
  node.replaceChildren(...parts.map((part) => {
    const handle = part.startsWith('@') ? part.slice(1).toLowerCase() : null;
    if (handle && handles.has(handle)) return h('span', { class: `mention${handle === me.username ? ' me' : ''}` }, part);
    return document.createTextNode(part);
  }));
}

export async function openConversation(id) {
  if (!state.conversations.has(id)) return;
  const switching = state.activeId !== id;
  if (switching) {
    state.pinIndex = 0;
    saveDraft();
  }
  state.activeId = id;
  renderPinBar(null);
  history.replaceState(null, '', `#c${id}`);
  root.classList.add('thread-open');
  els.empty.hidden = true;
  els.thread.hidden = false;
  clearAttachment();
  state.replyTo = null;
  state.editing = null;
  if (switching) restoreDraft(id);
  renderComposerContext();
  renderHeader();
  renderList();

  const t = thread(id);
  if (!t.loaded) {
    els.messages.replaceChildren(h('div', { class: 'loading-more' }, 'Verifying signatures & decrypting…'));
    await loadHistory(id);
  }
  if (state.activeId !== id) return;
  renderMessages({ scroll: 'bottom' });
  markRead(id);
  if (matchMedia('(min-width: 761px)').matches) els.input.focus();
}

export function closeThread() {
  saveDraft();
  state.activeId = null;
  root.classList.remove('thread-open');
  els.thread.hidden = true;
  els.empty.hidden = false;
  history.replaceState(null, '', location.pathname);
  renderList();
}

export async function loadHistory(id, beforeId = null) {
  const t = thread(id);
  if (t.loading) return;
  t.loading = true;
  try {
    const data = await api(`/api/conversations/${id}/messages${beforeId ? `?before=${beforeId}` : ''}`);
    data.messages.forEach(addEnvelope);
    t.hasMore = data.has_more;
    t.loaded = true;
  } catch (e) {
    toast(e.message);
  } finally {
    t.loading = false;
  }
}

export function renderHeader() {
  const c = current();
  if (!c) return;
  cipherBannerText(c);
  const info = epochInfo(c);
  const key = epochKey(c, c.current_epoch);
  els.peerAvatar.replaceChildren(convAvatar(c, 'sm'));
  els.peerName.textContent = nameOf(c);
  const mls = c.protocol === 'mls';
  els.keyChip.className = `key-chip ${mls ? 'mls' : info?.source === NOISE ? 'noise' : 'local'}`;
  els.keyChip.replaceChildren(
    icon(mls ? 'shield' : info?.source === NOISE ? 'cloud' : 'key'),
    h('span', { class: 'fp-short' }, mls ? (state.mls && Mls.haveGroup(c) ? `${Mls.membersOf(c).length} leaves` : c.groupProblem ? 'group refused' : 'no group') : key ? fpFormat(C.fingerprint(key)).slice(0, 9) : 'locked'),
    h('span', { class: 'proto-tag' }, mls ? 'MLS' : 'v3'),
    h('span', { class: 'epoch-tag' }, `e${c.current_epoch}`));
  // A channel is for reading, not for ringing everyone in a community.
  const callable = mls && !c.broadcast && state.mls && Mls.haveGroup(c) && Calls.supported();
  renderComposerLock(c);
  els.callVoice.hidden = !callable;
  els.callVideo.hidden = !callable;
  els.keyChip.title = mls ? 'MLS group: ciphersuite, epoch, devices in the tree, members and safety numbers' : 'Conversation key: fingerprint, entropy receipt, members and safety numbers';
  updatePeerStatus();
}

export function updatePeerStatus() {
  const c = current();
  if (!c) return;
  const s = els.peerStatus;
  if (state.typing.has(c.id)) {
    s.textContent = c.kind === 'group' ? `${userName(state.typing.get(c.id).userId).split(' ')[0]} is typing…` : 'typing…';
    s.className = 'typing';
  } else if (c.broadcast) {
    s.textContent = `Channel${state.communities.get(c.community_id) ? ` in ${state.communities.get(c.community_id).title}` : ''} · ${c.members.length} members`;
    s.className = '';
  } else if (c.kind === 'group') {
    s.textContent = `${c.members.length} members · ${c.members.filter((m) => m.id !== me.id).map((m) => m.display_name.split(' ')[0]).join(', ')}`;
    s.className = '';
  } else if (state.online.has(peerOf(c).id)) {
    s.textContent = 'Online';
    s.className = 'online';
  } else {
    s.textContent = `@${peerOf(c).username}`;
    s.className = '';
  }
  if (timerOf(c)) s.textContent = `⏳ ${timerLabel(timerOf(c))} · ${s.textContent}`;
  els.timerBtn.classList.toggle('active', timerOf(c) > 0);
}

function seenLabel(c, t) {
  const mine = [...t.messages].reverse().find((m) => m.sender_id === me.id);
  if (!mine) return null;
  const readers = c.members.filter((m) => m.id !== me.id && m.last_read >= mine.id);
  if (!readers.length) return null;
  return { id: mine.id, text: c.kind === 'direct' ? 'Seen' : readers.length === c.members.length - 1 ? 'Seen by everyone' : `Seen by ${readers.map((r) => r.display_name.split(' ')[0]).join(', ')}` };
}

export function renderMessages({ scroll = 'auto' } = {}) {
  const c = current();
  if (!c) return;
  renderPinBar(c);
  renderScheduled(c);
  if (state.openThread?.cid === c.id && threadShowing() && !els.drawerBody.querySelector('#thread-input')?.value) renderThread();
  const t = thread(c.id);
  const box = els.messages;
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 140;
  const prevHeight = box.scrollHeight;
  const prevTop = box.scrollTop;

  const frag = document.createDocumentFragment();
  frag.append(t.hasMore
    ? h('div', { class: 'loading-more' }, t.loading ? 'Decrypting older messages…' : 'Scroll up for older messages')
    : h('div', { class: 'history-start' },
      h('strong', {}, c.kind === 'group' ? `Welcome to ${c.title}.` : `This is the beginning of your conversation with ${nameOf(c)}.`),
      'Messages are encrypted and signed in your browser. Only the members below hold the key.'));

  const seen = seenLabel(c, t);
  let lastDay = null;
  let prev = null;
  let lastEpoch = null;
  for (const m of [...t.messages, ...t.pending]) {
    if (m.status === 'handshake') continue; // MLS commits and proposals: ratchet traffic, nothing to show
    const d = new Date(m.created_at);
    if (d.toDateString() !== lastDay) {
      frag.append(h('div', { class: 'day' }, dayLabel(d)));
      lastDay = d.toDateString();
      prev = null;
    }
    if (lastEpoch !== null && m.epoch && m.epoch !== lastEpoch) {
      frag.append(h('div', { class: 'epoch-divider' }, icon('rotate'), `Key rotated · epoch ${m.epoch}`));
      prev = null;
    }
    if (m.epoch) lastEpoch = m.epoch;
    const cont = prev && sameSender(prev, m) && d - new Date(prev.created_at) < 5 * 60e3;
    frag.append(messageNode(c, m, { cont, gap: prev && !cont, seen: seen?.id === m.id ? seen.text : null }));
    prev = m;
  }

  // The rebuild replaces every node: carry over the toolbar under the pointer, and keyboard focus.
  const hovered = box.querySelector('.msg:hover')?.dataset.id;
  const focused = box.contains(document.activeElement) && document.activeElement.matches(':focus-visible') ? document.activeElement.closest('.msg')?.dataset.id : undefined;
  box.replaceChildren(frag);
  const byId = (id) => (id ? box.querySelector(`.msg[data-id="${CSS.escape(id)}"]`) : null);
  revealActions(byId(hovered));
  byId(focused)?.focus({ preventScroll: true });
  syncTypingRow();
  // A jump (jumpTo, a quote) scrolls smoothly; a render during that scroll must not send
  // the thread back to the bottom it started from.
  const jumped = flashing && performance.now() < flashing.until ? byId(flashing.id) : null;
  if (scroll === 'bottom' || (scroll === 'auto' && nearBottom && !jumped)) box.scrollTop = box.scrollHeight;
  else if (scroll === 'auto' && jumped) jumped.scrollIntoView({ block: 'center' });
  else if (scroll === 'preserve') box.scrollTop = box.scrollHeight - prevHeight + prevTop;
}

const STATUS_TEXT = {
  'bad-signature': '⚠ Signature invalid: this message was not sent by who it claims to be from.',
  undecryptable: '⚠ Failed authentication: tampered with or corrupted.',
  'no-key': '🔒 Encrypted to an epoch you were not part of.',
  refused: '⛔ Refused: a change from a member would add a device this conversation does not list, or that the transparency log does not vouch for. It was not applied, so later messages wait until it can be verified.',
  'refused-sender': '⛔ Refused: sent from a device this conversation does not list, or that the transparency log does not vouch for. It is shown once the device can be verified.',
  rebound: '⛔ Refused: a change from a member would bind this MLS group to another conversation. It was not applied, so later changes to the group cannot be read.',
  downgrade: '⛔ Refused: this message uses a different protocol than the conversation. The server may be trying a downgrade.',
  'unknown-sender': '⚠ From a sender whose key could not be verified.',
  replayed: '⚠ Replayed: this message was already delivered once.',
};

function messageNode(c, m, { cont, gap, seen }) {
  if (m.payload?.call) {
    const who = m.sender_id === me.id ? 'You' : senderName(m);
    const { id, video } = m.payload.call;
    return h('div', { class: 'sys call-row', dataset: { id: String(m.id) } }, icon(video ? 'video' : 'phone'),
      `${who} started a ${video ? 'video' : 'voice'} call`,
      Calls.isLive(id) ? h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => Calls.join(c.id, id, video === true) }, 'Join') : null);
  }
  if (m.payload?.timer) {
    const who = m.sender_id === me.id ? 'You' : senderName(m);
    return h('div', { class: 'sys', dataset: { id: String(m.id) } }, icon('timer'), `${who} ${m.payload.timer.seconds ? `set messages to disappear after ${timerLabel(m.payload.timer.seconds)}` : 'turned disappearing messages off'}`);
  }
  const mine = m.sender_id === me.id;
  const classes = ['msg', mine ? 'me' : 'peer'];
  if (cont) classes.push('cont');
  if (gap) classes.push('gap');
  if (m.pending) classes.push('pending');
  if (m.status && m.status !== 'ok') classes.push('tampered');
  if (!rendered.has(m.id)) { classes.push('fresh'); rendered.add(m.id); }
  if (flashing?.id === String(m.id) && performance.now() < flashing.until) classes.push('flash');

  const text = h('span', { class: 'bubble-text' });
  const meta = h('span', { class: 'bubble-meta' });
  const media = h('div', { class: 'bubble-media' });
  fillBubble(c, m, text, meta, media, state.cipher);

  if (m.deleted) classes.push('deleted');

  const poll = m.deleted ? null : pollOf(m.payload);
  const doc = m.deleted ? null : docOf(m.payload);
  if (poll || doc) text.replaceChildren();
  // Messages that can be acted on take focus, so the keyboard reaches their toolbar (see revealActions).
  const actionable = !(m.pending || m.deleted || (m.status && m.status !== 'ok'));
  const node = h('div', { class: classes.join(' '), tabindex: actionable ? '0' : null, dataset: { id: String(m.id), ...(m.payload?.id ? { pid: m.payload.id } : {}) } },
    !mine && c.kind === 'group' && !cont ? h('span', { class: 'sender' }, senderName(m)) : null,
    h('div', { class: 'bubble' }, quoteNode(c, m), media, poll ? pollNode(c, m, poll) : null, doc ? docNode(c, m, doc) : null, text, meta),
    reactionsNode(c, m),
    threadChip(c, m));
  if (seen) node.append(h('span', { class: 'seen' }, icon('checks'), seen));
  return node;
}

/** The quoted message a reply points at. The excerpt travels inside the reply, so it shows even when the original is not loaded. */
function quoteNode(c, m) {
  const r = m.payload?.reply;
  if (!r || typeof r.id !== 'string') return null;
  const target = thread(c.id).byPid.get(r.id);
  const who = target ? (target.sender_id === me.id ? 'You' : senderName(target)) : (r.who ?? 'Earlier message');
  const excerpt = target ? (target.deleted ? 'Message deleted' : target.payload?.text || (target.payload?.att?.[0] ? `📎 ${target.payload.att[0].name}` : '')) : (r.text ?? '');
  return h('button', {
    class: 'quote', type: 'button', title: 'Go to the original message',
    onclick: () => {
      const node = els.messages.querySelector(`.msg[data-pid="${r.id}"]`);
      if (!node) { toast('The original is further up than what is loaded.'); return; }
      flash(node);
    },
  }, h('strong', {}, who), h('span', {}, excerpt.replace(/\s+/g, ' ').slice(0, 140)));
}

/** A poll: the server stores it and every ballot as ordinary padded ciphertext, so only members see the question, options and tally. */
/** A document in the thread: a card that opens the shared editor. */
function docNode(c, m, doc) {
  const chars = m.docState?.length ?? 0;
  const editors = m.docEditors?.size ?? 0;
  return h('button', { class: 'doc-card', type: 'button', onclick: () => openDoc(c, m) },
    icon('file'),
    h('span', { class: 'doc-card-main' }, h('strong', {}, doc.title),
      h('small', {}, `Shared document · ${chars.toLocaleString()} character${chars === 1 ? '' : 's'}${editors ? ` · ${editors} editor${editors === 1 ? '' : 's'}` : ''}`)),
    h('span', { class: 'doc-card-open' }, 'Open'));
}

function pollNode(c, m, poll) {
  const ballots = [...(m.votes?.values() ?? [])];
  const counts = poll.options.map((_, i) => ballots.filter((b) => b.choices.includes(i)).length);
  const voters = ballots.filter((b) => b.choices.length).length;
  const mineBallot = m.votes?.get(me.id)?.choices ?? [];
  const choose = (i) => {
    let next;
    if (poll.multi) next = mineBallot.includes(i) ? mineBallot.filter((x) => x !== i) : [...mineBallot, i].sort((a, b) => a - b);
    else next = mineBallot.includes(i) ? [] : [i];
    sendControl(c, { vote: { of: m.payload.id, choices: next } });
  };
  return h('div', { class: 'poll', role: 'group', 'aria-label': `Poll: ${poll.q}` },
    h('strong', { class: 'poll-q' }, icon('poll'), poll.q),
    ...poll.options.map((o, i) => {
      const share = voters ? Math.round((counts[i] / voters) * 100) : 0;
      const picked = mineBallot.includes(i);
      const opt = h('button', { class: `poll-opt${picked ? ' picked' : ''}`, type: 'button', 'aria-pressed': picked ? 'true' : 'false', disabled: m.pending ? true : undefined, onclick: () => choose(i) },
        h('span', { class: 'poll-label' }, picked ? icon('check') : null, o), h('small', {}, `${counts[i]} · ${share}%`));
      // Through the CSSOM: the CSP forbids inline style attributes.
      opt.style.setProperty('--share', `${share}%`);
      return opt;
    }),
    h('small', { class: 'poll-foot' }, `${voters} ${voters === 1 ? 'vote' : 'votes'} · ${poll.multi ? 'pick any' : 'pick one'} · tap again to take a vote back`));
}

function reactionsNode(c, m) {
  const counts = reactionCounts(m);
  if (!counts.length) return null;
  return h('div', { class: 'reactions' }, ...counts.map((r) => h('button', {
    class: `reaction${r.mine ? ' mine' : ''}`, type: 'button', title: r.mine ? 'Remove your reaction' : 'React the same way',
    onclick: () => react(c, m, r.emoji, !r.mine),
  }, r.emoji, h('small', {}, String(r.count)))));
}

/**
 * A message's toolbar is built when the pointer or keyboard focus first reaches the message.
 * Building one per message on every render cost about 30 hidden elements and 9 listeners a
 * message, and laying them out made a render of 1,000 messages take hundreds of milliseconds.
 */
function revealActions(node) {
  if (!node?.matches('.msg[tabindex]') || node.querySelector(':scope > .msg-actions')) return;
  const c = current();
  const m = c && findMessage(node.dataset.id);
  if (m) node.insertBefore(actionsNode(c, m), node.querySelector(':scope > .seen'));
}
for (const type of ['mouseover', 'focusin']) els.messages?.addEventListener(type, (e) => revealActions(e.target.closest?.('.msg')));

function actionsNode(c, m) {
  const mine = m.sender_id === me.id;
  return h('div', { class: 'msg-actions', role: 'toolbar', 'aria-label': 'Message actions' },
    ...REACTIONS.map((e) => h('button', { class: 'act', type: 'button', 'data-act': 'react', 'data-emoji': e, title: `React ${e}`, onclick: () => react(c, m, e, !reactionCounts(m).some((r) => r.emoji === e && r.mine)) }, e)),
    h('button', { class: 'act', type: 'button', 'data-act': 'reply', title: 'Reply', onclick: () => startReply(m) }, icon('reply')),
    m.payload?.text ? h('button', { class: 'act', type: 'button', 'data-act': 'forward', title: 'Forward', onclick: () => openForwardPicker(m) }, icon('forward')) : null,
    mine && !m.payload?.att?.length ? h('button', { class: 'act', type: 'button', 'data-act': 'edit', title: 'Edit', onclick: () => startEdit(m) }, icon('edit')) : null,
    h('button', { class: 'act', type: 'button', 'data-act': 'pin', title: isPinned(c, m) ? 'Unpin for everyone' : 'Pin for everyone', onclick: () => sendControl(c, { pin: { of: m.payload.id, on: !isPinned(c, m) } }) }, icon('pin')),
    mine ? h('button', { class: 'act danger', type: 'button', 'data-act': 'delete', title: 'Delete for everyone', onclick: () => deleteMessage(c, m) }, icon('trash')) : null);
}

const isPinned = (c, m) => typeof m.payload?.id === 'string' && thread(c.id).pins.get(m.payload.id)?.on === true;

function threadChip(c, m) {
  if (m.payload?.reply || m.deleted || typeof m.payload?.id !== 'string') return null;
  const t = thread(c.id);
  const replies = threadOf(t, m).length - 1;
  if (replies < 1) return null;
  return h('button', { class: 'thread-chip', type: 'button', onclick: () => openThread(c, m) },
    icon('reply'), `${replies} ${replies === 1 ? 'reply' : 'replies'}`);
}

const threadShowing = () => els.drawer.classList.contains('open') && els.drawerTitle.textContent === 'Thread';

/** The thread panel: the root, its replies, and a composer that replies in the thread. */
function openThread(c, root) {
  state.openThread = { cid: c.id, pid: root.payload.id };
  renderThread();
  els.drawerBody.querySelector('#thread-input')?.focus();
}

function renderThread() {
  // Rebuilding replaces the panel's nodes; remember focus outside it to restore after.
  const refocus = els.drawer.contains(document.activeElement) ? null : document.activeElement;
  const hadInputFocus = document.activeElement?.id === 'thread-input';
  const open = state.openThread;
  const c = open && state.conversations.get(open.cid);
  const t = c && thread(c.id);
  const root = t?.byPid.get(open.pid);
  if (!root || root.deleted) {
    if (open && threadShowing()) closeDrawer();
    state.openThread = null;
    return;
  }
  const items = threadOf(t, root);
  const input = h('textarea', { class: 'input thread-input', id: 'thread-input', rows: 2, maxlength: String(MAX_CHARS), placeholder: 'Reply in thread' });
  const sendIt = async () => {
    const text = input.value.trim();
    if (!text) return;
    input.disabled = true;
    // Reply to the newest message in the thread, so the chain stays one thread.
    const last = items[items.length - 1];
    const who = last.sender_id === me.id ? me.display_name : senderName(last);
    try {
      const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), text,
        reply: { id: last.payload.id, who, text: (last.payload.text || '').slice(0, 140) },
        ...(timerOf(c) ? { expires: Date.now() + timerOf(c) * 1000 } : {}) });
      addEnvelope(message);
      if (c.protocol === 'mls') retryUndecoded(c.id);
      if (state.activeId === c.id) renderMessages();
      renderList();
      // The panel may have been closed, or switched to another thread, while sending.
      if (state.openThread === open && threadShowing()) { renderThread(); els.drawerBody.querySelector('#thread-input')?.focus(); }
    } catch (e) { input.disabled = false; toast(e.message); }
  };
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendIt(); } });
  const row = (m) => h('div', { class: `thread-item${m === root ? ' root' : ''}`, dataset: { pid: m.payload.id } },
    h('strong', {}, m.sender_id === me.id ? 'You' : senderName(m)),
    h('span', { class: 'thread-time' }, timeFmt.format(new Date(m.created_at))),
    h('p', {}, m.payload?.text || (m.payload?.att?.[0] ? `📎 ${m.payload.att[0].name}` : '')));
  openDrawer('Thread', [
    h('div', { class: 'thread-list', role: 'log', 'aria-live': 'polite' }, ...items.map(row)),
    h('div', { class: 'thread-compose' }, input, h('button', { class: 'btn btn-primary', type: 'button', id: 'thread-send', onclick: sendIt }, icon('send'), 'Reply')),
  ]);
  // openDrawer focuses its close button; a live refresh must not move focus at all.
  if (hadInputFocus) els.drawerBody.querySelector('#thread-input')?.focus();
  else if (refocus) refocus.focus();
}

/** The bar above the thread: the newest pinned message, cycling through the rest on click. */
function renderPinBar(c) {
  const t = c ? thread(c.id) : null;
  const pinned = t ? [...t.pins.entries()].filter(([pid, p]) => p.on && t.byPid.has(pid) && !t.byPid.get(pid).deleted).sort((a, b) => b[1].id - a[1].id).map(([pid]) => t.byPid.get(pid)) : [];
  els.pinBar.hidden = !pinned.length;
  if (!pinned.length) { els.pinBar.replaceChildren(); return; }
  const at = Math.min(state.pinIndex ?? 0, pinned.length - 1);
  const m = pinned[at];
  const excerpt = (pollOf(m.payload)?.q ?? m.payload?.text ?? (m.payload?.att?.[0] ? `📎 ${m.payload.att[0].name}` : '')).replace(/\s+/g, ' ').slice(0, 120);
  els.pinBar.replaceChildren(h('button', {
    class: 'pin-jump', type: 'button', title: pinned.length > 1 ? 'Go to this message; click again for the next pinned one' : 'Go to the pinned message',
    onclick: () => { jumpTo(m.id); state.pinIndex = (at + 1) % pinned.length; renderPinBar(c); },
  }, icon('pin'), h('span', { class: 'pin-text' }, h('strong', {}, pinned.length > 1 ? `Pinned ${at + 1} of ${pinned.length}` : 'Pinned'), h('span', {}, excerpt))));
}

/** Scroll to a message by its row id and flash it; says so when it is not loaded. */
export function jumpTo(id) {
  const node = els.messages.querySelector(`.msg[data-id="${id}"]`);
  if (!node) { toast('That message is further up than what is loaded.'); return false; }
  flash(node);
  return true;
}

// A render rebuilds every message node, and new events often arrive right after a jump
// (receipts, the message that was jumped from), so the highlight is kept by id for as
// long as its animation runs (app.css .flash) rather than on the node alone.
const FLASH_MS = 1200;
let flashing = null;
function flash(node) {
  node.scrollIntoView({ block: 'center', behavior: 'smooth' });
  node.classList.remove('flash'); void node.offsetWidth; node.classList.add('flash');
  flashing = { id: node.dataset.id, until: performance.now() + FLASH_MS };
}

function fillBubble(c, m, text, meta, media, cipher) {
  text.replaceChildren();
  meta.replaceChildren();
  media.replaceChildren();

  if (cipher && m.ciphertext) {
    if (m.version === 4) {
      // One opaque MLS PrivateMessage: nonce, sender leaf and signature all sit inside the
      // ciphertext. What the server stored next to it is shown as-is.
      const row = m.stored ?? m;
      const stored = row.sender_id == null && m.kind === 'message'
        ? `stored with no sender · sealed tag ${m.sealed_tag ? C.hex(C.unb64(m.sealed_tag)).slice(0, 16) : '?'}…`
        : `stored with sender #${row.sender_id ?? '?'}${row.device_id != null ? ` · device row ${row.device_id}` : ''}`;
      text.append(
        h('span', { class: 'cipher-nonce' }, `MLS ${m.kind === 'message' ? 'PrivateMessage' : m.kind} · ${stored}`),
        h('span', { class: 'cipher-body' }, m.ciphertext),
        h('span', { class: 'cipher-sig' }, m.sender_leaf ? `credential ${m.sender_leaf} · AES-128-GCM under a one-time key · Ed25519 inside` : 'decrypts under this epoch\'s one-time key'),
      );
      meta.append(icon('lock'), ` ${m.bytes} B · epoch ${m.epoch} · padded`);
      return;
    }
    text.append(
      h('span', { class: 'cipher-nonce' }, `nonce ${C.hex(C.unb64(m.nonce))}`),
      h('span', { class: 'cipher-body' }, m.ciphertext),
      h('span', { class: 'cipher-sig' }, `ed25519 ${C.hex(C.unb64(m.signature)).slice(0, 32)}…`),
    );
    meta.append(icon('lock'), ` ${m.bytes} B · epoch ${m.epoch}${m.version >= 3 ? ` · #${m.counter}` : ''} · padded`);
    return;
  }

  if (m.status && m.status !== 'ok') {
    text.textContent = STATUS_TEXT[m.status];
    if (m.reason) text.title = m.reason;
  } else if (m.deleted) {
    text.textContent = '🗑 Message deleted';
  } else {
    renderText(text, m.payload?.text ?? '', c);
    if (m.payload?.fwd) text.prepend(h('span', { class: 'fwd-label' }, icon('forward'), `Forwarded${m.payload.fwd.who ? ` from ${m.payload.fwd.who}` : ''}`));
    for (const att of m.payload?.att ?? []) media.append(attachmentNode(c, att));
  }
  meta.append(timeFmt.format(new Date(m.created_at)));
  if (typeof m.payload?.expires === 'number') meta.append(h('span', { class: 'expiring', title: `Disappears ${dateTimeFmt.format(new Date(m.payload.expires))}` }, ` · ⏳ ${timeLeft(m.payload.expires - Date.now())}`));
  if (m.editedId && !m.deleted) meta.append(h('span', { class: 'edited', title: 'Edited by the sender' }, ' · edited'));
  if (m.pending) meta.append(' · encrypting…');
  else if (m.status === 'ok') meta.append(h('span', { class: 'verified', title: 'Signature verified · decrypted locally' }, icon('shield')));
  if (m.gap) meta.append(h('span', { class: 'gap', title: `${m.gap} earlier message${m.gap > 1 ? 's' : ''} from this sender never arrived` }, ` · ${m.gap} missing`));
}

function attachmentNode(c, att) {
  if (IMAGE_TYPES.includes(att.type) && att.size <= MAX_FILE) {
    const img = h('img', { class: 'att-image', alt: att.name, loading: 'lazy' });
    const wrap = h('div', { class: 'att-image-wrap loading' }, img, h('span', { class: 'att-loading' }, icon('lock'), 'Decrypting image…'));
    decryptAttachment(c, att).then((url) => {
      // Images grow the thread after decrypting; stay pinned to the bottom if the reader was there.
      const box = els.messages;
      const pinned = box.scrollHeight - box.scrollTop - box.clientHeight < 160;
      img.addEventListener('load', () => { if (pinned) box.scrollTop = box.scrollHeight; }, { once: true });
      img.src = url;
      wrap.classList.remove('loading');
    }).catch(() => wrap.replaceChildren(h('span', { class: 'att-error' }, '⚠ Could not decrypt this image')));
    return wrap;
  }
  if (AUDIO_TYPES.includes(att.type) && att.size <= MAX_FILE) return voiceNode(c, att);
  return h('button', {
    class: 'att-file',
    type: 'button',
    title: 'Decrypt and download',
    onclick: async (e) => {
      const btn = e.currentTarget;
      const small = btn.querySelector('small');
      btn.disabled = true;
      try {
        const url = await decryptAttachment(c, att, (p) => { small.textContent = `${bytes(att.size)} · decrypting ${Math.round(p * 100)}%`; });
        small.textContent = bytes(att.size);
        const a = h('a', { href: url, download: att.name });
        document.body.append(a);
        a.click();
        a.remove();
      } catch (err) { small.textContent = bytes(att.size); toast(err.message); } finally { btn.disabled = false; }
    },
  }, h('span', { class: 'att-icon' }, icon('file')), h('span', { class: 'att-name' }, att.name, h('small', {}, bytes(att.size))), icon('download'));
}

export const clock = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;

// Voice messages decrypt on first play, so scrolling past them costs nothing.
function voiceNode(c, att) {
  const dur = Number.isFinite(att.dur) ? Math.min(MAX_VOICE_SECONDS, Math.max(0, att.dur)) : null;
  const wrap = h('div', { class: 'att-voice', dataset: { att: String(att.id) } });
  const player = (url) => h('audio', { controls: true, preload: 'metadata', src: url });
  // Once decrypted, a redraw of the message list keeps the player instead of the button.
  if (state.objectUrls.has(att.id)) {
    wrap.append(player(state.objectUrls.get(att.id)));
    return wrap;
  }
  const play = h('button', {
    class: 'att-file voice-play',
    type: 'button',
    title: 'Decrypt and play',
    onclick: async () => {
      play.disabled = true;
      try {
        const url = await decryptAttachment(c, att);
        // The list may have been redrawn while decrypting; update whichever copy is on screen.
        for (const w of [...document.querySelectorAll('.att-voice')].filter((n) => n.dataset.att === String(att.id))) {
          const audio = player(url);
          w.replaceChildren(audio);
          if (w === wrap || !wrap.isConnected) audio.play().catch(() => {}); // autoplay refused: the controls remain
        }
      } catch (e) {
        play.disabled = false;
        toast(e.message);
      }
    },
  }, h('span', { class: 'att-icon' }, icon('mic')), h('span', { class: 'att-name' }, 'Voice message', h('small', {}, dur !== null ? clock(dur) : bytes(att.size))), icon('play'));
  wrap.append(play);
  return wrap;
}

async function decryptAttachment(c, att, onProgress = () => {}) {
  if (state.objectUrls.has(att.id)) return state.objectUrls.get(att.id);
  // A per-file key comes inside an MLS message, which the group authenticated. Files
  // sent before a conversation moved to MLS carry none and use their v3 epoch key.
  let key = null;
  if (c.protocol === 'mls' && typeof att.k === 'string') {
    try { key = C.unb64(att.k); } catch { key = null; }
    if (key?.length !== 32) key = null;
  } else {
    key = epochKey(c, att.epoch);
  }
  if (!key) throw new Error('No key for this attachment.');
  if (Number.isInteger(att.chunks) && att.chunks > 0 && att.chunks <= Transfers.MAX_BYTES / Transfers.CHUNK) {
    const file = await Transfers.download(c.id, att, key, { onProgress });
    const url = URL.createObjectURL(file.type === mediaType(att.type) ? file : new Blob([file], { type: mediaType(att.type) }));
    state.objectUrls.set(att.id, url);
    return url;
  }
  const blob = await apiBytes(`/api/attachments/${att.id}`);
  const plain = C.decryptFile(blob, key, c.id, att.epoch, att.id);
  const url = URL.createObjectURL(new Blob([plain], { type: mediaType(att.type) }));
  state.objectUrls.set(att.id, url);
  return url;
}

function findMessage(id) {
  const t = thread(state.activeId);
  return [...t.messages, ...t.pending].find((m) => String(m.id) === id);
}

export function syncTypingRow() {
  const existing = els.messages.querySelector('.typing-row');
  const typing = state.activeId !== null && state.typing.has(state.activeId);
  if (typing && !existing) {
    const nearBottom = els.messages.scrollHeight - els.messages.scrollTop - els.messages.clientHeight < 140;
    els.messages.append(h('div', { class: 'typing-row', 'aria-label': 'typing' }, h('i'), h('i'), h('i')));
    if (nearBottom) els.messages.scrollTop = els.messages.scrollHeight;
  } else if (!typing && existing) {
    existing.remove();
  }
}

/** The cipher view banner describes the open conversation's protocol. */
function cipherBannerText(c) {
  els.cipherBanner.querySelector('span').textContent = c?.protocol === 'mls'
    ? 'This is everything the server holds: MLS PrivateMessages encrypted with AES-128-GCM under one-time keys, padded, with no sender on the row. It has no key to read any of it.'
    : 'This is everything the server holds: a nonce, padded XChaCha20-Poly1305 ciphertext and an Ed25519 signature. It has no key to read any of it.';
}

export function setCipher(on, animate = true) {
  state.cipher = on;
  els.cipherToggle.setAttribute('aria-pressed', String(on));
  els.messages.classList.toggle('cipher', on);
  els.cipherBanner.hidden = !on;
  try { localStorage.setItem('ams.cipher', on ? '1' : '0'); } catch { /* storage unavailable: the choice lasts until reload */ }
  const c = current();
  if (!c) return;
  cipherBannerText(c);
  const box = els.messages;
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 140;
  for (const node of box.querySelectorAll('.msg')) {
    const m = findMessage(node.dataset.id);
    if (!m) continue;
    const visible = node.offsetTop + node.offsetHeight >= box.scrollTop && node.offsetTop <= box.scrollTop + box.clientHeight;
    const text = node.querySelector('.bubble-text');
    fillBubble(c, m, text, node.querySelector('.bubble-meta'), node.querySelector('.bubble-media'), on);
    if (animate && visible) scramble(text);
  }
  if (atBottom) box.scrollTop = box.scrollHeight;
}
