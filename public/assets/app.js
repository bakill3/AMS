// AMS chat client. End-to-end encrypted: every key, decryption and signature lives here.
import { mountAllNoise } from './noise.js';
import * as C from './crypto.js';
import * as Vault from './vault.js';
import * as Passkeys from './passkeys.js';
import { audit, selfAudit, acknowledgeNotices, noteRevokedHere, noteAddedHere } from './transparency.js';
import * as Mls from './mls.js';
import * as Admission from './admission.js';
import * as Cover from './cover.js';
import * as Relay from './relay.js';
import * as Calls from './calls.js';
import * as Scheduled from './scheduled.js';
import * as Transfers from './transfers.js';
import * as Backup from './backup.js';
import * as DeviceSync from './device-sync.js';
import * as GroupPins from './group-pins.js';
import * as Crdt from './crdt.js';
import * as Folders from './folders.js';
import * as Model from './thread-model.js';
import * as Ai from './ai.js';
import * as Reauth from './reauth.js';
import { api, apiBytes, setCsrf, startSignOut } from './api.js';
import {
  $, h, icon, avatar, toast, debounce, timeFmt, dateTimeFmt, shortTime, dayLabel, number, bytes, fpFormat, scramble,
} from './dom.js';

const root = $('#app');
const me = JSON.parse(root.dataset.me);
const NOISE = 'random.org';
const MAX_CHARS = 4000;
const MAX_FILE = 10 * 1024 * 1024;
const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif'];
const AUDIO_TYPES = ['audio/webm', 'audio/ogg', 'audio/mp4'];
const MAX_VOICE_SECONDS = 300;

/* -------------------------------------------------------------------------- */
/* State                                                                       */
/* -------------------------------------------------------------------------- */

const state = {
  identity: null,
  conversations: new Map(),
  // Uploads that finished after the user moved to another conversation, by conversation.
  readyAttachments: new Map(),
  communities: new Map(),
  folder: 'all',
  openCommunity: null,
  threads: new Map(),
  activeId: null,
  cipher: false,
  online: new Set(),
  typing: new Map(),
  entropy: null,
  ledger: null,
  lastTypingSent: 0,
  searchSeq: 0,
  trust: { ok: null, size: 0, problems: [], keys: new Map() },
  // People on other servers, as their home server's log proved them on lookup: address -> {devices, at}.
  remoteProofs: new Map(),
  // Conversations holding a commit that was refused (see admission.js), with when they were last refreshed for it.
  refused: new Map(),
  keyCache: new Map(),
  users: new Map(),
  decoded: new Map(),
  sequence: new Map(),
  receipts: new Map(),
  attachment: null,
  objectUrls: new Map(),
  mls: false,
  sentMls: new Map(),
};
const rendered = new Set();
let tempSeq = 0;

const els = Object.fromEntries(Object.entries({
  list: '#conversation-list', search: '#search', results: '#search-results', empty: '#empty-state', stats: '#entropy-stats',
  thread: '#thread', messages: '#messages', composer: '#composer', input: '#composer-input', counter: '#counter', send: '#send-btn',
  peerAvatar: '#peer-avatar', peerName: '#peer-name', peerStatus: '#peer-status', keyChip: '#key-chip', cipherToggle: '#cipher-toggle',
  cipherBanner: '#cipher-banner', back: '#back-btn', drawer: '#drawer', drawerTitle: '#drawer-title', drawerBody: '#drawer-body',
  drawerClose: '#drawer-close', folderTabs: '#folder-tabs', communitiesBtn: '#communities-btn', scrim: '#scrim', pill: '#entropy-pill', conn: '#conn-status', meAvatar: '#me-avatar', meButton: '#me-button',
  newGroup: '#new-group', trustBar: '#trust-bar', attachBtn: '#attach-btn', pollBtn: '#poll-btn', docBtn: '#doc-btn', pinBar: '#pin-bar', scheduledBar: '#scheduled-bar', micBtn: '#mic-btn', callVoice: '#call-voice', callVideo: '#call-video', fileInput: '#file-input', tray: '#attach-tray', timerBtn: '#timer-btn',
  modal: '#modal', modalTitle: '#modal-title', modalBody: '#modal-body', modalClose: '#modal-close',
  unlock: '#unlock', unlockForm: '#unlock-form', unlockError: '#unlock-error', unlockPasskey: '#unlock-passkey', logout: '#logout-form',
}).map(([k, sel]) => [k, $(sel)]));

const current = () => state.conversations.get(state.activeId);
const peerOf = (c) => c.members.find((m) => m.id !== me.id) ?? c.members[0];
const nameOf = (c) => (c.kind === 'group' ? c.title : peerOf(c)?.display_name ?? 'Conversation');
const convAvatar = (c, size = '') => (c.kind === 'group'
  ? avatar(c.title, c.title, size, null, false, true)
  : avatar(peerOf(c).username, peerOf(c).display_name, size, peerOf(c).id, state.online.has(peerOf(c).id)));
const epochInfo = (c, epoch = c.current_epoch) => c.keys.find((k) => k.epoch === epoch);
const userName = (id) => (id === me.id ? 'You' : state.users.get(id)?.display_name ?? `User #${id}`);
// Sealed MLS envelopes carry no sender id; the name comes from the credential inside.
const senderName = (m) => (m.sender_id != null ? userName(m.sender_id) : (m.sender_name ?? 'Former member'));
const sameSender = (a, b) => (a.sender_id ?? a.sender_name) === (b.sender_id ?? b.sender_name);
const userIdByName = (username) => [...state.users.values()].find((u) => u.username === username)?.id ?? null;
const { REACTIONS, MAX_POLL_OPTIONS, TIMER_OPTIONS, isControl, isSignal, isHidden, controlTarget, docOf, pollOf, threadRoot, threadOf, timerLabel, expired, timeLeft } = Model;


/* -------------------------------------------------------------------------- */
/* Replies, reactions, edits and deletions                                      */
/*                                                                            */
/* All of it travels inside the encrypted payload, keyed by the payload id the  */
/* sender chose, so the server stores one more opaque row and learns nothing.  */
/* A payload with `react`, `edit` or `del` is a control payload: it changes the */
/* message it points at and is never shown as a message itself. Edits and      */
/* deletions are honoured only from the original sender; reactions from anyone */
/* in the group. Each control row carries the server's id, so a late page of   */
/* history cannot undo a newer state.                                          */
/* -------------------------------------------------------------------------- */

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
const absorb = (t, msg) => Model.absorb(t, msg, modelHooks);
const indexMessage = (t, msg) => Model.indexMessage(t, msg, modelHooks);
const mentionsMe = (p) => Model.mentions(p, me.username);
const reactionCounts = (m) => Model.reactionCounts(m, me.id);
function thread(id) {
  if (!state.threads.has(id)) state.threads.set(id, Model.newThread());
  return state.threads.get(id);
}

/* -------------------------------------------------------------------------- */
/* Disappearing messages                                                      */
/*                                                                            */
/* A member sets a timer for the conversation with a `timer` payload; from then */
/* on every message they send carries an absolute `expires`. Receivers honour   */
/* the sender's `expires`, drop the message and its kept plaintext when it      */
/* passes, and never show one that has already passed. The server keeps the     */
/* ciphertext row; in an MLS group the key that opened it is already gone.      */
/* -------------------------------------------------------------------------- */

function timerOf(c) {
  if (c.timer === undefined) {
    try { c.timer = Number(localStorage.getItem(`ams.timer.${c.id}`) || 0); } catch { c.timer = 0; }
  }
  return c.timer;
}
function applyTimer(c, msg) {
  const seconds = Number(msg.payload.timer.seconds) || 0;
  if (!TIMER_OPTIONS.some(([v]) => v === seconds)) return;
  if ((msg.timerId ?? 0) < (c.timerSetBy ?? 0)) return; // an older setting that arrived late
  c.timer = seconds;
  c.timerSetBy = msg.id;
  try { localStorage.setItem(`ams.timer.${c.id}`, String(seconds)); } catch { /* storage unavailable */ }
  if (state.activeId === c.id) updatePeerStatus();
}

/** Remove a message this device must no longer have: from the thread, the decode cache and the kept plaintext. */
function dropMessage(t, m) {
  t.messages = t.messages.filter((x) => x.id !== m.id);
  state.decoded.delete(m.id);
  Mls.forgetMessage(m.id);
  if (m.payload?.id) t.byPid.delete(m.payload.id);
  for (const att of m.payload?.att ?? []) {
    const url = state.objectUrls.get(att.id);
    if (url) { URL.revokeObjectURL(url); state.objectUrls.delete(att.id); }
  }
}

function sweepExpired() {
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

function openTimerPicker(c) {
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

function openForwardPicker(m) {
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


/* -------------------------------------------------------------------------- */
/* Keys & decryption                                                           */
/* -------------------------------------------------------------------------- */

function epochKey(c, epoch) {
  const cacheKey = `${c.id}:${epoch}`;
  if (state.keyCache.has(cacheKey)) return state.keyCache.get(cacheKey);
  const entry = epochInfo(c, epoch);
  if (!entry) return null;
  try {
    const key = C.openKey(C.unb64(entry.sealed_key), state.identity.boxPublic, state.identity.boxSecret);
    state.keyCache.set(cacheKey, key);
    return key;
  } catch {
    return null;
  }
}

// This device's MLS credential, which is how call signals address it.
const callSelf = () => `${me.username}/${Mls.deviceInfo()?.device_id}`;

// Devices that may take part in a call: leaves of the MLS tree this device holds, minus
// any the server reports as revoked or belonging to someone who left, which stay in the
// tree until a member commits their removal.
function callMembers(cid) {
  const c = state.conversations.get(cid);
  if (!c || !state.mls || !Mls.haveGroup(c)) return new Set();
  const stale = new Set((c.stale_devices ?? []).map((d) => `${d.username}/${d.device_id}`));
  return new Set(Mls.membersOf(c).map((m) => m.identity).filter((id) => id && !stale.has(id)));
}

// Who sent a call signal: the MLS credential for anything the group decrypted, this
// device for what it sent itself, and unknown for history restored from storage.
function callSender(env, msg) {
  if (msg.sender_leaf) return msg.sender_leaf;
  return state.sentMls.has(env.id) || (env.sealed_tag && state.sentMls.has(env.sealed_tag)) ? callSelf() : null;
}

// Who sent an MLS message: the admitted candidate whose credential and signature key both
// equal the sender leaf's (Admission.attribute, internal review 2 finding 2). A leaf that
// matches no one is shown without a sender, never under the name its credential claims.
// Call signals name peers by leaf credential; leafNames maps those back to whoever the
// last verified message from that leaf was attributed to.
const leafNames = new Map();
function senderOf(c, sender, epoch) {
  const who = c && sender ? Admission.attribute(admissionOf(c).candidates, sender, epoch) : null;
  if (who && c) leafNames.set(`${c.id} ${sender.identity}`, who.name);
  return who;
}
function leafName(cid, credential) {
  if (credential && credential === callSelf()) return me.username;
  return leafNames.get(`${cid} ${credential}`) ?? null;
}

// Map a verified sender name (a local username, or the address of someone elsewhere) back
// to a member; someone who has since left keeps their name but has no id to click on. The
// server's own sender fields are never used for an MLS message.
function attributeMls(msg, name) {
  msg.sender_name = name ?? null;
  msg.sender_id = name == null ? null : name === me.username ? me.id : (userIdByName(name) ?? null);
}

// Leaves an MLS commit may add or replace (internal review finding 2, see admission.js).
function admissionOf(c) {
  const log = state.trust.bound ? { keys: state.trust.keys, devices: state.trust.bound } : null;
  const verify = (sig, statement, key) => C.verifyDetached(C.unb64(sig), C.utf8(statement), C.unb64(key));
  return Admission.candidates(c, log, state.remoteProofs, verify);
}
/**
 * Conversation epoch minus the group's own epoch. A group's epochs start at 1 where it began
 * (group_since: created, converted from v3 or moved to another suite); a mirror of a group on
 * another server numbers its epochs like the origin, so there the v3 offset is all there is.
 */
const groupBase = (c) => (c.origin_host || !c.group_since ? (c.v3_epochs || 0) : c.group_since - 1);
/** Whether this device's copy of the group is at the conversation's current epoch. */
const groupCurrent = (c) => Mls.epochOf(c) + groupBase(c) === c.current_epoch;
const admittedAt = (c, epoch) => Admission.leavesAt(admissionOf(c).candidates, epoch);

/** Look up remote members through this server, which checks their home server's log. */
async function loadRemoteProofs(c, force = false) {
  await Promise.all(Admission.remoteMembers(c).map(async ({ address }) => {
    const known = state.remoteProofs.get(address);
    if (known && !force && Date.now() - known.at < 10 * 60_000) return;
    try {
      const { devices } = await api(`/api/federation/lookup?address=${encodeURIComponent(address)}`);
      state.remoteProofs.set(address, { devices: devices ?? [], at: Date.now() });
    } catch { /* unreachable for now: its devices stay unadmitted */ }
  }));
}

/**
 * A commit was refused. The ledger, the log or a remote lookup may simply be older than the
 * commit, so fetch all three again (at most every 15 seconds per conversation); the audit
 * then retries the conversation. A commit still refused after that stays refused.
 */
function reviewRefused(c) {
  const last = state.refused.get(c.id);
  if (last && Date.now() - last < 15_000) return;
  state.refused.set(c.id, Date.now());
  loadRemoteProofs(c, true).then(() => refreshConversation(c.id)).catch(() => {});
}

function signKeyOf(userId) {
  const member = state.users.get(userId);
  if (member) return member.sign_public;
  const logged = state.trust.keys.get(userId);
  return logged?.length ? logged[logged.length - 1].sign : null;
}

/** Verify the Ed25519 signature, then decrypt. Never trusts the server's word for either. */
function decode(env) {
  if (state.decoded.has(env.id)) return state.decoded.get(env.id);
  const c = state.conversations.get(env.conversation_id);
  // stored: the row as the server keeps it. Decryption later fills in sender_id from the
  // MLS credential, and the cipher view must not mistake that for what the server knows.
  const msg = { ...env, payload: null, status: 'ok', stored: { sender_id: env.sender_id ?? null, device_id: env.device_id ?? null } };
  // A conversation has one protocol. An envelope in the other one is a downgrade
  // attempt by whoever controls the server, never something a member sent. The one
  // exception is history from before a v3 conversation moved onto MLS: those epochs
  // stay v3 and the keys for them are still sealed to each member.
  if (c && (c.protocol === 'mls' ? env.version < 4 && env.epoch > (c.v3_epochs || 0) : env.version === 4)) {
    msg.status = 'downgrade';
    state.decoded.set(env.id, msg);
    return msg;
  }

  // MLS envelopes: the group ratchet authenticates and decrypts. Each is processed
  // exactly once, in id order, which is why decode() caches by id.
  if (env.version === 4) {
    // Commits still name their sender. Sealed messages do not, and our own are matched
    // by the tag we computed before posting, so the stream can never beat the POST reply.
    const own = env.sender_id === me.id && env.device_id === Mls.deviceInfo()?.row;
    // A message key is deleted once used, so anything already opened on this device
    // comes from the local plaintext store (which is also how our own messages show).
    const kept = state.sentMls.get(env.id) ?? (env.sealed_tag ? state.sentMls.get(env.sealed_tag) : undefined) ?? Mls.recall(env.id);
    if (kept) {
      msg.payload = kept.p;
      attributeMls(msg, kept.s);
    } else if (own) {
      if (env.kind === 'message') { msg.status = 'no-key'; return msg; } // stream beat the POST reply
      msg.status = 'handshake';
    } else if (!c || !c.group_id || !state.mls || !Mls.haveGroup(c)) {
      // The welcome may still be on its way; leave this one uncached so it is retried.
      msg.status = 'no-key';
      return msg;
    } else if (env.kind !== 'message' && env.epoch - groupBase(c) < Mls.epochOf(c)) {
      // A commit we already applied: the Welcome put us at this epoch, or we merged it.
      msg.status = 'handshake';
    } else {
      // A commit may add or replace only leaves admitted at the epoch it starts. The group
      // keeps no keys for past epochs, so an application message is read at the group's
      // current epoch, and only from a leaf admitted then.
      const message = env.kind === 'message';
      const now = Mls.epochOf(c) + groupBase(c);
      const out = Mls.process(c, env, message ? admittedAt(c, now) : admittedAt(c, env.epoch + 1));
      if (out.kind === 'refused' && out.problem && !message) { msg.status = 'rebound'; msg.reason = out.problem; return msg; }
      if (out.kind === 'refused') {
        msg.status = message ? 'refused-sender' : 'refused';
        msg.reason = out.problem ?? `Not admitted: ${out.refused.map((l) => l.identity).join(', ')}`;
        reviewRefused(c);
        return msg;
      }
      if (out.kind === 'ahead') {
        // From an epoch this device has not reached: an earlier commit is still missing or was
        // refused. Left uncached, so it is tried again once that commit is merged.
        msg.status = 'no-key';
        return msg;
      }
      state.refused.delete(c.id);
      if (out.kind === 'message') {
        const who = senderOf(c, out.sender, now)?.name ?? null;
        msg.payload = out.payload;
        msg.sender_leaf = out.sender?.identity ?? null;
        attributeMls(msg, who);
        if (refusedInChannel(c, msg)) msg.payload = { ...msg.payload, channelHeld: true };
        Mls.remember(env.id, msg.payload, env.conversation_id, who);
      } else if (out.kind === 'past') {
        // This device joined later, or has already deleted that epoch's keys. Not evidence
        // of tampering.
        msg.status = 'no-key';
      } else if (out.kind === 'error') { msg.status = 'undecryptable'; msg.reason = out.error; }
      else if (out.kind === 'own') { msg.status = 'undecryptable'; msg.reason = 'Sent from this device, but its text was not kept.'; }
      else msg.status = 'handshake';
      if (out.kind === 'commit' && c) refreshConversation(c.id).catch(() => {});
    }
    state.decoded.set(env.id, msg);
    return msg;
  }

  const signKey = signKeyOf(env.sender_id);
  const nonce = C.unb64(env.nonce);
  const ct = C.unb64(env.ciphertext);

  if (!signKey) {
    msg.status = 'unknown-sender';
  } else if (!C.verifySignature(env.conversation_id, env.epoch, env.sender_id, env.counter, nonce, ct, C.unb64(env.signature), C.unb64(signKey), env.version)) {
    msg.status = 'bad-signature';
  } else {
    const key = c ? epochKey(c, env.epoch) : null;
    if (!key) msg.status = 'no-key';
    else {
      try { msg.payload = C.decryptMessage(nonce, ct, key, env.conversation_id, env.epoch, env.sender_id, env.counter, env.version); } catch { msg.status = 'undecryptable'; }
    }
  }
  if (msg.status === 'ok' && env.version >= 3) checkSequence(env, msg);
  if (msg.status !== 'unknown-sender') state.decoded.set(env.id, msg);
  return msg;
}

// Highest counter seen per sender and epoch. A message that repeats a counter is a
// replay; one that skips ahead means something between was withheld. Both are flagged
// but the message still shows, since the signature is fine.
function checkSequence(env, msg) {
  const k = `${env.conversation_id}:${env.epoch}:${env.sender_id}`;
  const seen = state.sequence.get(k) ?? { max: 0, counters: new Set() };
  if (seen.counters.has(env.counter)) msg.status = 'replayed';
  else if (env.counter > seen.max + 1 && seen.max > 0) msg.gap = env.counter - seen.max - 1;
  seen.counters.add(env.counter);
  seen.max = Math.max(seen.max, env.counter);
  state.sequence.set(k, seen);
}

function addEnvelope(env) {
  const t = thread(env.conversation_id);
  if (t.ids.has(env.id)) return null;
  const msg = decode(env);
  t.ids.add(env.id);
  t.seenUpTo = Math.max(t.seenUpTo || 0, env.id);
  // Cover traffic decrypts like anything else and is dropped here, so the server's
  // row count and the thread the user sees differ by design.
  if (Cover.isCover(msg.payload)) return null;
  if (heldBack(state.conversations.get(env.conversation_id), msg)) { t.held.set(env.id, env); return null; }
  if (msg.payload?.call) {
    Calls.receive(env.conversation_id, msg, callSender(env, msg));
    if (isSignal(msg.payload)) return null;
  }
  // A reaction, edit or deletion changes another message and is not shown itself.
  if (absorb(t, msg)) { msg.control = true; return msg; }
  if (expired(msg.payload)) { dropMessage(t, msg); msg.control = true; msg.expired = true; return msg; }
  if (msg.payload?.timer) { const c = state.conversations.get(env.conversation_id); if (c) applyTimer(c, msg); }
  t.messages.push(msg);
  t.messages.sort((a, b) => a.id - b.id);
  indexMessage(t, msg);
  return msg;
}

// Messages that arrived before the key did (an MLS Welcome, or a v3 epoch key after a
// rotation) were left as no-key. Once the key is here, decode them in the order the
// server assigned. One that turns out to be cover traffic was counted as a real unread
// message meanwhile; take that back.
function retryUndecoded(conversationId) {
  const t = state.threads.get(conversationId);
  if (!t) return;
  const c = state.conversations.get(conversationId);
  let changed = false;
  t.messages = t.messages.flatMap((m) => {
    if (m.payload) return [m];
    if (m.version === 4 && m.status === 'undecryptable' && !Mls.recall(m.id)) return [m];
    if (m.status !== 'no-key' && m.status !== 'refused' && m.status !== 'refused-sender' && !(m.version === 4 && m.status === 'undecryptable')) return [m];
    state.decoded.delete(m.id);
    const again = decode(m);
    if (again.status !== m.status) changed = true;
    if (isHidden(again.payload)) {
      if (c && again.sender_id !== me.id && state.activeId !== conversationId) {
        c.unread = Math.max(0, (c.unread || 0) - 1);
        c.coverUnread = (c.coverUnread || 0) + 1;
      }
      changed = true;
      return [];
    }
    if (heldBack(c, again)) { t.held.set(again.id, m); changed = true; return []; }
    if (absorb(t, again)) { changed = true; return []; }
    if (expired(again.payload)) { dropMessage(t, again); changed = true; return []; }
    if (again.payload?.timer && c) applyTimer(c, again);
    if (again.payload) indexMessage(t, again);
    return [again];
  });
  if (changed) {
    if (state.activeId === conversationId) renderMessages();
    renderList();
  }
}

function rememberMembers(c) {
  for (const m of c.members) state.users.set(m.id, m);
}

// People on other servers are members too. They have no local id, so their address
// stands in for it: it is also how the server labels their devices and key packages.
function withRemoteMembers(c) {
  if (!Array.isArray(c.remote_members) || !Array.isArray(c.members)) return c;
  const local = c.members.filter((m) => !m.remote);
  const remote = c.remote_members.map((r) => ({
    id: r.address, username: r.address, display_name: r.display_name, box_public: r.box_public, sign_public: r.sign_public,
    role: 'member', joined_epoch: r.joined_epoch, last_read: 0, remote: true, verified: r.verified, verifyError: r.verify_error ?? null, devices: r.devices,
  }));
  return { ...c, members: [...local, ...remote] };
}

// The MLS group a conversation runs on is pinned on this device (group-pins.js), and a
// bound group must carry the record's conversation uid. A record that names another
// group without a verified re-keying, or a group bound to another conversation, is
// refused: its group id is dropped, so nothing is decrypted or sent with it, and the
// problem is shown.
const groupPinsKey = () => `ams.mls.${me.id}.pins`;
const groupRefusals = new Map();
const groupView = {
  holds: (g) => Mls.haveGroup({ group_id: g }),
  membersOf: (g) => { try { return Mls.membersOf({ group_id: g }); } catch { return null; } },
  bindingOf: (g) => Mls.bindingOf(g),
  get host() { return Mls.ownHost(); },
};
// Kept next to the device state (sessionStorage in a tab that does not own the device).
const pinStore = () => Mls.deviceStore() ?? localStorage;
function loadPins(mine) {
  try { return GroupPins.parse(pinStore().getItem(groupPinsKey()), mine.device_id); } catch { return GroupPins.empty(mine.device_id); }
}
function checkGroupPin(c) {
  const mine = state.mls ? Mls.deviceInfo() : null;
  if (c.protocol !== 'mls' || !c.group_id || !mine) return c;
  const pins = loadPins(mine);
  const verdict = GroupPins.judge(pins, c.id, c.group_id, groupView, c);
  if (verdict.ok) {
    if (verdict.changed) { try { pinStore().setItem(groupPinsKey(), JSON.stringify(pins)); } catch { /* checked again next load */ } }
    groupRefusals.delete(c.id);
    return { ...c, groupProblem: Mls.haveGroup(c) ? null : welcomeRefusals.get(c.id)?.problem ?? null };
  }
  if (groupRefusals.get(c.id) !== verdict.problem) {
    groupRefusals.set(c.id, verdict.problem);
    console.warn('AMS: refused MLS group', c.id, c.group_id, verdict.problem);
    let name = 'A conversation';
    try { name = nameOf(c); } catch { /* members not loaded yet */ }
    toast(`${name}: ${verdict.problem}`);
  }
  return { ...c, group_id: null, groupProblem: verdict.problem };
}

// Join pending Welcomes and pin each new group to the conversation it was delivered
// for, before any conversation record can name it for another one. A group bound to
// another conversation than the one it was delivered for is not pinned; the record check
// in upsert() refuses it again and locks the conversation.
//
// A Welcome's tree is checked like a commit before anything is stored (internal review 2,
// finding 1): every leaf in it other than this device's own must be admitted at the epoch
// the Welcome starts at. A refused Welcome is kept on the server; the ledger, the log or a
// lookup may just be older than it, so all three are fetched again once and the Welcome is
// tried again (welcomeRetry). If it is still refused, it stays refused until the next
// drain, and the conversation shows why it has no group.
async function drainWelcomes() {
  const { joined, refused } = await Mls.drainWelcomes(welcomeAdmission);
  for (const r of refused) refuseWelcome(r);
  const mine = Mls.deviceInfo();
  if (!mine || !joined.length) return joined;
  for (const { conversation_id: cid } of joined) welcomeRefusals.delete(cid);
  const pins = loadPins(mine);
  let changed = false;
  for (const { conversation_id: cid, group_id: gid, record } of joined) {
    const verdict = GroupPins.judge(pins, cid, gid, groupView, record);
    if (verdict.ok) { changed ||= verdict.changed; continue; }
    console.warn('AMS: refused the MLS group of a Welcome', cid, gid, verdict.problem);
    if (groupRefusals.get(cid) !== verdict.problem) { groupRefusals.set(cid, verdict.problem); toast(verdict.problem); }
  }
  if (changed) { try { pinStore().setItem(groupPinsKey(), JSON.stringify(pins)); } catch { /* pinned on the next record check */ } }
  return joined;
}

/**
 * For Mls.drainWelcomes: fetch the record of every conversation with a pending Welcome,
 * make sure the log has been read for every account in their device ledgers and their
 * remote members have been looked up, then hand back, per Welcome, the leaves admitted at
 * a given group epoch (undefined: try later; null: the conversation is gone).
 */
async function welcomeAdmission(welcomes) {
  const records = new Map();
  await Promise.all(welcomes.map(async ({ conversation_id: id }) => {
    try { records.set(id, (await api(`/api/conversations/${id}`)).conversation); } catch (e) { if (e.status === 404) records.set(id, null); }
  }));
  const known = [];
  for (const record of records.values()) {
    if (!record) continue;
    upsert(record);
    known.push(state.conversations.get(record.id));
  }
  await Promise.all(known.map((c) => loadRemoteProofs(c)));
  if (known.some((c) => (c.device_ledger ?? []).some((d) => !state.trust.bound?.has(d.user_id)))) await runAudit();
  return ({ conversation_id: id }) => {
    if (!records.has(id)) return undefined;
    const c = state.conversations.get(id);
    if (!records.get(id) || !c) return null;
    return (epoch) => admittedAt(state.conversations.get(id) ?? c, epoch + groupBase(c));
  };
}

const welcomeRefusals = new Map();
const welcomeRetry = { pending: false, last: 0 };

function refuseWelcome({ conversation_id: cid, refused, problem }) {
  const c = state.conversations.get(cid);
  const why = problem
    ? `The MLS group of this conversation could not be checked yet: ${problem}`
    : `The MLS group this device was added to holds devices the conversation does not list or the log does not vouch for (${refused.map((l) => l.identity).join(', ')}). It was not joined.`;
  const seen = welcomeRefusals.get(cid);
  welcomeRefusals.set(cid, { problem: why, retried: seen?.retried ?? false });
  if (seen?.problem !== why && !problem) {
    console.warn('AMS: refused the MLS group of a Welcome', cid, refused);
    let name = 'A conversation';
    try { if (c) name = nameOf(c); } catch { /* members not loaded yet */ }
    toast(`${name}: ${why}`);
  }
  if (c) state.conversations.set(cid, checkGroupPin(c));
  if (seen?.retried) return;
  welcomeRefusals.get(cid).retried = true;
  if (welcomeRetry.pending) return;
  welcomeRetry.pending = true;
  setTimeout(async () => {
    welcomeRetry.pending = false;
    welcomeRetry.last = Date.now();
    await Promise.all([...welcomeRefusals.keys()].map((id) => state.conversations.get(id)).filter(Boolean).map((x) => loadRemoteProofs(x, true)));
    await runAudit();
    for (const { conversation_id: id } of await drainWelcomes().catch(() => [])) {
      await refreshConversation(id);
      retryUndecoded(id);
    }
  }, Math.max(1_000, welcomeRetry.last + 15_000 - Date.now()));
}

// A group this device just created for a conversation (re-keying) is pinned directly.
function pinOwnGroup(conversationId, groupId, uid) {
  const mine = Mls.deviceInfo();
  if (!mine || !groupId) return;
  try {
    pinStore().setItem(groupPinsKey(), JSON.stringify(GroupPins.pin(loadPins(mine), conversationId, groupId, uid)));
  } catch { /* storage unavailable: judged as a migration on the next load */ }
}

function upsert(c) {
  c = checkGroupPin(withRemoteMembers(c));
  rememberMembers(c);
  const existing = state.conversations.get(c.id);
  // The server counts every row as unread, cover rows included; this client knows
  // which of those it has already decrypted and dropped.
  if (existing?.coverUnread && typeof c.unread === 'number') c = { ...c, unread: Math.max(0, c.unread - existing.coverUnread) };
  // Our own sealed posts, until a read marker passes them (see send()).
  if (existing?.ownSealed?.size && typeof c.unread === 'number') {
    for (const id of existing.ownSealed) if (id <= (existing.readUpTo || 0)) existing.ownSealed.delete(id);
    c = { ...c, unread: Math.max(0, c.unread - existing.ownSealed.size) };
  }
  // A cover row must not move the conversation up the list or replace its preview.
  if (existing?.last_message && c.last_message && isHidden(decode(c.last_message).payload)) c = { ...c, last_message: existing.last_message };
  state.conversations.set(c.id, existing ? { ...existing, ...c } : c);
  if (existing && existing.protocol !== c.protocol) {
    // A v3 conversation moved onto MLS. Anything refused as a downgrade while this
    // client still thought it was v3 (the founding commit, typically) is judged again.
    const t = state.threads.get(c.id);
    if (t) t.messages = t.messages.map((m) => { if (m.status !== 'downgrade') return m; state.decoded.delete(m.id); return decode(m); });
  }
}

/* -------------------------------------------------------------------------- */
/* Entropy: draw signed noise, verify it, mix it                               */
/* -------------------------------------------------------------------------- */

async function freshKey() {
  const { draw } = await api('/api/entropy/draw', { method: 'POST', body: {} });
  const { key, verified } = await C.keyFromDraw(draw);
  return { key, draw, verified };
}

/** Make sure every recipient's keys are in the transparency log before sealing anything to them. */
async function vetRecipients(users) {
  const others = users.filter((u) => u.id !== me.id);
  const local = others.filter((u) => !u.remote);
  if (local.length) {
    const result = await audit(window.sodium, api, local.map((u) => u.id));
    for (const [id, list] of result.keys) state.trust.keys.set(id, list);
    for (const u of local) {
      const latest = state.trust.keys.get(u.id)?.at(-1);
      if (!latest || latest.box !== u.box_public || latest.sign !== u.sign_public) {
        throw new Error(`${u.display_name}'s keys are not in the transparency log. Refusing to encrypt to them.`);
      }
    }
  }
  // People on other servers are in their own server's log, which this server checks on
  // lookup (the same proof a federated key-package claim relies on).
  await Promise.all(others.filter((u) => u.remote).map(async (u) => {
    const { user } = await lookupRemote(u.id);
    if (user.box_public !== u.box_public || user.sign_public !== u.sign_public) {
      throw new Error(`${u.display_name}'s keys do not match their server's transparency log. Refusing to encrypt to them.`);
    }
  }));
}

function sealFor(key, users) {
  return Object.fromEntries(users.map((u) => [String(u.id), C.b64(C.sealKey(key, C.unb64(u.box_public)))]));
}

const meAsMember = () => ({ id: me.id, username: me.username, display_name: me.display_name, box_public: me.box_public, sign_public: me.sign_public });

async function startDirect(user) {
  const existing = [...state.conversations.values()].find((c) => c.kind === 'direct' && c.members.some((m) => m.id === user.id));
  if (existing) return openConversation(existing.id);

  await vetRecipients([user]);
  if (state.mls) {
    // Prefer MLS when the other side has a device with key packages; fall back to v3 otherwise.
    try {
      const { conversation } = await Mls.create('direct', [user.username], null);
      upsert(conversation);
      sealAfterCommit(conversation);
      renderList();
      await openConversation(conversation.id);
      toast('Conversation started with MLS: every message gets its own key.', 'ok');
      return;
    } catch (e) {
      if (!/MLS-capable device/.test(e.message)) throw e;
    }
  }
  const { key, draw, verified } = await freshKey();
  const { conversation, created } = await api('/api/conversations', {
    method: 'POST',
    body: { kind: 'direct', usernames: [user.username], draw_id: draw.draw_id, sealed_keys: sealFor(key, [meAsMember(), user]) },
  });
  if (created) state.keyCache.set(`${conversation.id}:1`, key);
  upsert(conversation);
  renderList();
  await openConversation(conversation.id);
  if (created) announceKey(verified, draw);
}

async function createGroup(title, users) {
  await vetRecipients(users);
  if (state.mls) {
    try {
      const { conversation } = await Mls.create('group', users.map((u) => u.username), title);
      upsert(conversation);
      sealAfterCommit(conversation);
      renderList();
      await openConversation(conversation.id);
      toast('Group started with MLS (RFC 9420).', 'ok');
      return;
    } catch (e) {
      if (!/MLS-capable device/.test(e.message)) throw e;
    }
  }
  // v3 keys are sealed through this server's log only; people elsewhere need MLS.
  if (users.some((u) => u.remote)) throw new Error('Groups with people on other servers need MLS, and not everyone has an MLS device yet.');
  const { key, draw, verified } = await freshKey();
  const { conversation } = await api('/api/conversations', {
    method: 'POST',
    body: { kind: 'group', title, usernames: users.map((u) => u.username), draw_id: draw.draw_id, sealed_keys: sealFor(key, [meAsMember(), ...users]) },
  });
  state.keyCache.set(`${conversation.id}:1`, key);
  upsert(conversation);
  renderList();
  await openConversation(conversation.id);
  announceKey(verified, draw);
}

/** Start a new key epoch: after someone left, on schedule, on demand, or to add people. */
async function rotate(c, addUsers = []) {
  const recipients = [...c.members, ...addUsers];
  await vetRecipients(recipients);
  if (c.protocol === 'mls') {
    let conversation = c;
    if (c.stale_devices?.length) {
      ({ conversation } = await Mls.commitMembership(c, { removeDevices: c.stale_devices }));
      upsert(conversation);
      conversation = state.conversations.get(c.id); // as checked against the group pin
      sealAfterCommit(conversation);
    }
    if (addUsers.length || !c.stale_devices?.length) {
      ({ conversation } = await Mls.commitMembership(conversation, { add: addUsers.map((u) => u.username) }));
      upsert(conversation);
      sealAfterCommit(conversation);
    }
    if (state.activeId === c.id) renderHeader();
    renderList();
    return { conversation, verified: false, draw: null };
  }
  const { key, draw, verified } = await freshKey();
  const { conversation } = await api(`/api/conversations/${c.id}/epochs`, {
    method: 'POST',
    body: { expected_epoch: c.current_epoch, draw_id: draw.draw_id, sealed_keys: sealFor(key, recipients), add_usernames: addUsers.map((u) => u.username) },
  });
  state.keyCache.set(`${conversation.id}:${conversation.current_epoch}`, key);
  upsert(conversation);
  if (state.activeId === c.id) renderHeader();
  renderList();
  return { conversation, verified, draw };
}

function announceKey(verified, draw) {
  toast(verified
    ? `Fresh key from signed atmospheric noise ⛈️ (random.org #${draw.serial} verified)`
    : draw.verifiable === false
      ? `Fresh key mixed with ${draw.source} noise (unsigned, so not verified)`
      : 'Fresh key from your device\'s randomness', 'ok');
  refreshEntropy();
}

/* -------------------------------------------------------------------------- */
/* Conversation list                                                           */
/* -------------------------------------------------------------------------- */

const activity = (c) => Date.parse(c.last_message?.created_at ?? c.created_at);

function previewText(c) {
  if (state.typing.has(c.id)) return 'typing…';
  if (!c.last_message) return c.kind === 'group' ? `${c.members.length} members · say hi 👋` : 'New conversation · say hi 👋';
  const msg = decode(c.last_message);
  const who = msg.sender_id === me.id ? 'You: ' : c.kind === 'group' ? `${senderName(msg).split(' ')[0]}: ` : '';
  if (msg.status === 'handshake') return c.protocol === 'mls' ? '🔐 Group keys updated' : '';
  if (msg.status !== 'ok') return '⚠ Unverified message';
  if (heldBack(c, msg)) return '📣 Channel';
  if (Cover.isCover(msg.payload)) return '🕶 Cover traffic';
  if (msg.payload.call) return `${who}📞 ${msg.payload.call.video ? 'Video' : 'Voice'} call`;
  if (pollOf(msg.payload)) return `${who}📊 ${pollOf(msg.payload).q}`;
  if (docOf(msg.payload)) return `${who}📝 ${docOf(msg.payload).title}`;
  if (expired(msg.payload)) return '⏳ Message disappeared';
  if (msg.payload.timer) return `${msg.sender_id === me.id ? 'You' : senderName(msg).split(' ')[0]} ${msg.payload.timer.seconds ? `set messages to disappear after ${timerLabel(msg.payload.timer.seconds)}` : 'turned disappearing messages off'}`;
  if (isControl(msg.payload)) {
    const actor = msg.sender_id === me.id ? 'You' : senderName(msg).split(' ')[0];
    const p = msg.payload;
    const did = p.react ? (p.react.on === false ? 'removed a reaction' : `reacted ${p.react.emoji}`)
      : p.edit ? 'edited a message'
      : p.pin ? (p.pin.on === false ? 'unpinned a message' : 'pinned a message')
      : p.vote ? 'voted in a poll'
      : p.docop ? 'edited a document'
      : 'deleted a message';
    return `${actor} ${did}`;
  }
  const att = msg.payload.att?.[0];
  const at = msg.sender_id !== me.id && mentionsMe(msg.payload) ? '@ ' : '';
  return at + who + (msg.payload.text?.replace(/\s+/g, ' ') || (att ? (AUDIO_TYPES.includes(att.type) ? '🎤 Voice message' : `📎 ${att.name}`) : ''));
}

function renderList() {
  const everything = [...state.conversations.values()].sort((a, b) => activity(b) - activity(a));
  renderFolderTabs(everything);
  const conversations = everything.filter(folderTest(currentFolder()));
  if (!everything.length) {
    els.list.replaceChildren(h('div', { class: 'list-empty' }, h('strong', {}, 'No conversations yet'), 'Search for someone above, or start a group.'));
    updateTitle();
    return;
  }
  if (!conversations.length) {
    els.list.replaceChildren(h('div', { class: 'list-empty' }, h('strong', {}, currentFolder() === 'unread' ? 'All caught up' : 'Nothing in this folder'), currentFolder().startsWith('f:') ? 'Edit the folder to add conversations.' : ''));
    updateTitle();
    return;
  }
  els.list.replaceChildren(...conversations.map((c) => {
    const source = epochInfo(c)?.source;
    return h('button', { class: `row${c.id === state.activeId ? ' active' : ''}${c.unread ? ' unread' : ''}`, type: 'button', 'data-id': c.id, onclick: () => openConversation(c.id) },
      convAvatar(c),
      h('div', { class: 'row-main' },
        h('div', { class: 'row-top' },
          h('span', { class: 'row-name' }, c.broadcast ? icon('megaphone') : null, nameOf(c)),
          communityTag(c),
          h('span', { class: 'row-time' }, shortTime(c.last_message?.created_at ?? c.created_at))),
        h('div', { class: 'row-bottom' },
          h('span', { class: `row-preview${state.typing.has(c.id) ? ' typing' : ''}` }, previewText(c)),
          h('span', { class: `row-source${source === NOISE ? ' noise' : ''}`, title: source === NOISE ? 'Key seeded by signed atmospheric noise' : 'Key from local randomness' }, icon(source === NOISE ? 'cloud' : 'cpu')),
          c.unread ? h('span', { class: 'badge' }, c.unread > 99 ? '99+' : String(c.unread)) : null)));
  }));
  updateTitle();
}

function updateTitle() {
  const unread = [...state.conversations.values()].reduce((sum, c) => sum + (c.unread || 0), 0);
  document.title = unread ? `(${unread}) AMS` : 'AMS';
}

async function loadConversations() {
  const { conversations } = await api('/api/conversations');
  for (const c of conversations) upsert(c);
  renderList();
}

async function refreshConversation(id) {
  try {
    const { conversation } = await api(`/api/conversations/${id}`);
    upsert(conversation);
    retryUndecoded(id);
    releaseHeld(id);
    if (state.activeId === id) { renderHeader(); renderMessages(); }
    renderList();
    Calls.reconcile(id);
    runAudit();
  } catch (e) {
    if (e.status === 404) removeConversation(id);
  }
}

function removeConversation(id) {
  state.conversations.delete(id);
  Scheduled.forgetConversation(id);
  Calls.reconcile(id);
  if (state.activeId === id) closeThread();
  renderList();
}

/* -------------------------------------------------------------------------- */
/* Thread                                                                      */
/* -------------------------------------------------------------------------- */

async function openConversation(id) {
  if (!state.conversations.has(id)) return;
  if (state.activeId !== id) state.pinIndex = 0;
  state.activeId = id;
  renderPinBar(null);
  history.replaceState(null, '', `#c${id}`);
  root.classList.add('thread-open');
  els.empty.hidden = true;
  els.thread.hidden = false;
  clearAttachment();
  state.replyTo = null;
  state.editing = null;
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

function closeThread() {
  state.activeId = null;
  root.classList.remove('thread-open');
  els.thread.hidden = true;
  els.empty.hidden = false;
  history.replaceState(null, '', location.pathname);
  renderList();
}

async function loadHistory(id, beforeId = null) {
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

function renderHeader() {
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

function updatePeerStatus() {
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

function renderMessages({ scroll = 'auto' } = {}) {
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

  box.replaceChildren(frag);
  syncTypingRow();
  if (scroll === 'bottom' || (scroll === 'auto' && nearBottom)) box.scrollTop = box.scrollHeight;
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

  const text = h('span', { class: 'bubble-text' });
  const meta = h('span', { class: 'bubble-meta' });
  const media = h('div', { class: 'bubble-media' });
  fillBubble(c, m, text, meta, media, state.cipher);

  if (m.deleted) classes.push('deleted');

  const poll = m.deleted ? null : pollOf(m.payload);
  const doc = m.deleted ? null : docOf(m.payload);
  if (poll || doc) text.replaceChildren();
  const node = h('div', { class: classes.join(' '), dataset: { id: String(m.id), ...(m.payload?.id ? { pid: m.payload.id } : {}) } },
    !mine && c.kind === 'group' && !cont ? h('span', { class: 'sender' }, senderName(m)) : null,
    h('div', { class: 'bubble' }, quoteNode(c, m), media, poll ? pollNode(c, m, poll) : null, doc ? docNode(c, m, doc) : null, text, meta),
    reactionsNode(c, m),
    threadChip(c, m),
    m.pending || m.deleted || (m.status && m.status !== 'ok') ? null : actionsNode(c, m));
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
      node.scrollIntoView({ block: 'center', behavior: 'smooth' });
      node.classList.remove('flash'); void node.offsetWidth; node.classList.add('flash');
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

/**
 * Send later. The text (and reply, if any) is taken from the composer now, sealed in this
 * browser, and sent by whichever of this account's tabs is open when the time comes.
 */
function openScheduler() {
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
function renderScheduled(c) {
  const items = c ? Scheduled.list(c.id) : [];
  els.scheduledBar.hidden = !items.length;
  els.scheduledBar.replaceChildren(...items.map((i) => h('div', { class: 'scheduled-item', dataset: { id: i.id } },
    icon('timer'),
    h('span', { class: 'scheduled-text' }, h('strong', {}, dateTimeFmt.format(new Date(i.at))), ` · ${i.payload.text.replace(/\s+/g, ' ').slice(0, 100)}`),
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => { Scheduled.cancel(i.id); renderScheduled(c); } }, 'Cancel'),
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => { Scheduled.cancel(i.id); sendScheduled({ ...i, at: Date.now() }).catch((e) => toast(e.message)); } }, 'Send now'))));
}

/** Called by the queue when an item is due; throws to keep it queued. */
async function sendScheduled(item) {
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
async function sendControl(c, control) {
  if (postingLocked(c) && !CHANNEL_OPEN(control)) { toast('Only the owner and admins can do that in a channel.'); return; }
  try {
    const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), ...control });
    addEnvelope(message);
    if (c.protocol === 'mls') retryUndecoded(c.id);
    if (state.activeId === c.id) renderMessages();
    Cover.onActivity();
  } catch (e) { toast(e.message); }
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
function jumpTo(id) {
  const node = els.messages.querySelector(`.msg[data-id="${id}"]`);
  if (!node) { toast('That message is further up than what is loaded.'); return false; }
  node.scrollIntoView({ block: 'center', behavior: 'smooth' });
  node.classList.remove('flash'); void node.offsetWidth; node.classList.add('flash');
  return true;
}

async function react(c, m, emoji, on) {
  if (typeof m.payload?.id !== 'string') return;
  try {
    const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), react: { to: m.payload.id, emoji, on } });
    addEnvelope(message);
    if (c.protocol === 'mls') retryUndecoded(c.id);
    if (state.activeId === c.id) renderMessages();
    Cover.onActivity();
  } catch (e) { toast(e.message); }
}

async function deleteMessage(c, m) {
  if (typeof m.payload?.id !== 'string' || !confirm('Delete this message for everyone? Devices that already decrypted it may keep a copy.')) return;
  try {
    const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), del: { of: m.payload.id } });
    addEnvelope(message);
    if (state.activeId === c.id) renderMessages();
    renderList();
  } catch (e) { toast(e.message); }
}

function startReply(m) {
  if (typeof m.payload?.id !== 'string') return;
  state.editing = null;
  state.replyTo = m;
  renderComposerContext();
  els.input.focus();
}

function startEdit(m) {
  if (typeof m.payload?.id !== 'string') return;
  state.replyTo = null;
  state.editing = m;
  clearAttachment();
  els.input.value = m.payload.text ?? '';
  autosize();
  updateComposer();
  renderComposerContext();
  els.input.focus();
  els.input.setSelectionRange(els.input.value.length, els.input.value.length);
}

function clearComposerContext() {
  if (state.editing) { els.input.value = ''; autosize(); updateComposer(); }
  state.replyTo = null;
  state.editing = null;
  renderComposerContext();
}

/** The chip above the composer that says what the next message does: reply to, or edit. */
function renderComposerContext() {
  const existing = els.tray.querySelector('.tray-chip.context');
  existing?.remove();
  const m = state.replyTo ?? state.editing;
  if (!m) { if (!els.tray.children.length) els.tray.hidden = true; return; }
  const who = m.sender_id === me.id ? 'yourself' : senderName(m);
  const excerpt = (m.payload?.text || (m.payload?.att?.[0] ? `📎 ${m.payload.att[0].name}` : '')).replace(/\s+/g, ' ').slice(0, 90);
  els.tray.hidden = false;
  els.tray.prepend(h('span', { class: 'tray-chip context', id: 'composer-context' },
    icon(state.editing ? 'edit' : 'reply'),
    h('span', {}, h('strong', {}, state.editing ? 'Editing' : `Replying to ${who}`), excerpt ? ` · ${excerpt}` : ''),
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Cancel', onclick: clearComposerContext }, icon('x'))));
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

const clock = (s) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;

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
          if (w === wrap || !wrap.isConnected) audio.play().catch(() => {});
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

function syncTypingRow() {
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

function setCipher(on, animate = true) {
  state.cipher = on;
  els.cipherToggle.setAttribute('aria-pressed', String(on));
  els.messages.classList.toggle('cipher', on);
  els.cipherBanner.hidden = !on;
  try { localStorage.setItem('ams.cipher', on ? '1' : '0'); } catch { /* ignore */ }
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

/* -------------------------------------------------------------------------- */
/* Composer: send, attach, typing                                              */
/* -------------------------------------------------------------------------- */

function autosize() {
  els.input.style.height = 'auto';
  els.input.style.height = `${Math.min(els.input.scrollHeight, 180)}px`;
}

function updateComposer() {
  const len = els.input.value.trim().length;
  els.send.disabled = (len === 0 && !state.attachment) || len > MAX_CHARS;
  const show = els.input.value.length > MAX_CHARS - 500;
  els.counter.hidden = !show;
  if (show) {
    els.counter.textContent = `${els.input.value.length} / ${MAX_CHARS}`;
    els.counter.classList.toggle('over', els.input.value.length > MAX_CHARS);
  }
}

/** Rotate first if the server requires it (someone left) or the key is due for renewal. */
async function ensureFreshEpoch(c) {
  if (!c.rotation_required && !c.rotation_due) return c;
  const { conversation } = await rotate(c);
  toast(c.protocol === 'mls' ? 'Removed stale devices from the group 🔁' : c.rotation_required ? 'Someone left: rotated to a key they never had 🔁' : 'Key rotated on schedule 🔁', 'ok');
  return conversation;
}

// Make sure this epoch has a delivery key on the server. Every member derives the same
// one from the group, so whoever gets here first registers it and the rest just see
// `sealed` on the conversation. A 409 means the epoch moved under us; the caller refreshes.
async function ensureSealed(c) {
  if (c.sealed) return c;
  await Mls.registerDeliveryKey(c);
  c.sealed = true;
  return c;
}

// After our own commit, register the new epoch's delivery key at once. The commit already
// told the server who made it, so this tells it nothing new, and the epoch's first sealed
// post then needs no session-carrying request right before it (internal review #6).
function sealAfterCommit(conversation) {
  if (conversation?.protocol !== 'mls' || conversation.sealed) return;
  Promise.resolve().then(() => Mls.registerDeliveryKey(conversation)).then(() => {
    const c = state.conversations.get(conversation.id);
    if (c && c.current_epoch === conversation.current_epoch) c.sealed = true;
  }).catch(() => {});
}

async function send(retried = false) {
  let c = current();
  const text = els.input.value.trim();
  const att = state.attachment;
  if (!c || (!text && !att) || text.length > MAX_CHARS || postingLocked(c)) return;

  els.input.value = '';
  autosize();
  clearAttachment();
  updateComposer();
  state.lastTypingSent = 0;

  const editing = state.editing;
  const replyTo = state.replyTo;
  state.editing = null;
  state.replyTo = null;
  renderComposerContext();
  if (editing && text === (editing.payload.text ?? '')) return;

  // An edit changes the text only; attachments stay as they were sent.
  const payload = { v: 2, id: C.hex(C.random(8)), ts: Date.now(), text, ...(att && !editing ? { att: [att] } : {}) };
  if (editing) payload.edit = { of: editing.payload.id };
  else if (timerOf(c)) payload.expires = Date.now() + timerOf(c) * 1000;
  if (replyTo) {
    // The excerpt lets the reply render even where the original is not loaded.
    const who = replyTo.sender_id === me.id ? 'You' : senderName(replyTo);
    payload.reply = { id: replyTo.payload.id, who, text: (replyTo.payload.text || (replyTo.payload.att?.[0] ? `📎 ${replyTo.payload.att[0].name}` : '')).slice(0, 140) };
  }
  const t = thread(c.id);
  const temp = editing ? null : { id: `tmp-${++tempSeq}`, conversation_id: c.id, sender_id: me.id, payload, status: 'ok', created_at: new Date().toISOString(), pending: true };
  if (temp) t.pending.push(temp);
  renderMessages({ scroll: editing ? 'auto' : 'bottom' });

  try {
    const { message } = await transmit(c, payload);
    t.pending = t.pending.filter((p) => p !== temp);
    const msg = addEnvelope(message) ?? decode(message);
    const conv = state.conversations.get(c.id);
    if (conv && msg) conv.last_message = message;
    if (c.protocol === 'mls') {
      retryUndecoded(c.id);
      // The server cannot mark our own sealed row read: it does not know we sent it. A
      // signed-in "read up to N" milliseconds after row N would tell it, so the marker
      // waits a random 3 to 20 s, like a recipient opening the message, and then reads
      // up to our own row, whether or not the conversation is still open. Until then the
      // server counts the row as unread for us, so upsert() leaves it out of the badge
      // for as long as no read marker has passed it.
      if (conv) (conv.ownSealed ??= new Set()).add(message.id);
      setTimeout(() => markOwnRead(c.id, message.id), 3000 + Math.random() * 17000);
    }
    Cover.onActivity();
  } catch (e) {
    t.pending = t.pending.filter((p) => p !== temp);
    // 409: the group moved on. 403 on a sealed post: this tab sealed under a stale view of
    // the conversation (a device that loaded it just before the commit that added it).
    // Either way, reload the conversation and its pending commits, then try once more.
    if ((e.status === 409 || (e.status === 403 && c.protocol === 'mls')) && !retried) {
      await refreshConversation(c.id);
      els.input.value = text;
      state.attachment = att;
      return send(true);
    }
    if (!els.input.value) els.input.value = text;
    if (att) setAttachment(att);
    autosize();
    updateComposer();
    toast(e.message);
  }
  if (state.activeId === c.id) renderMessages({ scroll: 'bottom' });
  renderList();
}

/**
 * Move a conversation onto a fresh MLS group on the ciphersuite the deployment
 * prefers now. Used to upgrade a v3 conversation and to re-key an MLS group whose
 * suite the policy has deprecated.
 */
async function rekey(c) {
  const { conversation, made_group: made, made_uid: uid } = await Mls.migrate(c);
  pinOwnGroup(c.id, made, GroupPins.uidKey({ conversation_uid: uid, origin_host: c.origin_host }));
  upsert(conversation);
  const checked = state.conversations.get(conversation.id);
  if (checked.groupProblem) throw new Error(checked.groupProblem);
  await ensureSealed(checked).catch(() => {});
  return checked;
}

/**
 * Encrypt and post one payload on whichever protocol the conversation runs. This is
 * the whole network side of sending; cover traffic uses it too, so a cover message
 * is built, padded, sealed and stored exactly like a real one.
 */
async function transmit(c, payload) {
  if (c.protocol === 'mls') {
    if (c.groupProblem) throw new Error(c.groupProblem);
    // A device just added to the group can see the conversation (and history synced from
    // another of its owner's devices) before it has processed its Welcome. Pick the
    // Welcome up now rather than refuse the message.
    if (state.mls && !Mls.haveGroup(c)) {
      // Whoever drains a Welcome owns the follow-up: the realtime handler will find
      // nothing left, so refresh here, or the header keeps showing "no group".
      for (const { conversation_id: id } of await drainWelcomes().catch(() => [])) {
        refreshConversation(id).then(() => retryUndecoded(id)).catch(() => {});
      }
      if (state.activeId === c.id) renderHeader();
    }
    if (!state.mls || !Mls.haveGroup(c)) throw new Error('This device has not been added to the group yet. Another member has to add it first.');
    if (Mls.needsRekey(c)) c = await rekey(c);
    c = await ensureFreshEpoch(c);
    c = await ensureSealed(c);
    const { message: blob, tag } = Mls.seal(c, payload);
    const kept = { p: payload, s: me.username };
    state.sentMls.set(tag, kept);
    // A 403 means no key the server holds for this epoch is ours: another member
    // registered a wrong one first. Add ours and post the same ciphertext once more.
    const { message } = await Mls.postSealed(c, blob, tag).catch(async (e) => {
      if (e?.status !== 403) throw e;
      await Mls.registerDeliveryKey(c);
      return Mls.postSealed(c, blob, tag);
    });
    state.sentMls.set(message.id, kept);
    Mls.remember(message.id, payload, c.id, me.username);
    rendered.add(message.id);
    return { message, c };
  }
  c = await ensureFreshEpoch(c);
  const key = epochKey(c, c.current_epoch);
  if (!key) throw new Error('You do not hold the current key for this conversation.');
  const counter = c.next_counter || 1;
  const sealed = C.encryptMessage(payload, key, c.id, c.current_epoch, me.id, counter, state.identity.signSecret);
  const { message } = await api(`/api/conversations/${c.id}/messages`, {
    method: 'POST',
    body: { epoch: c.current_epoch, counter, nonce: C.b64(sealed.nonce), ciphertext: C.b64(sealed.ciphertext), signature: C.b64(sealed.signature) },
  });
  rendered.add(message.id);
  const conv = state.conversations.get(c.id);
  if (conv) conv.next_counter = counter + 1;
  return { message, c };
}

// Conversations this device can send cover traffic in right now.
// Skipped while one needs a rotation or a re-key: a cover message must never be the
// thing that commits to a group, or the commit would give it away and change the group.
function coverCandidates() {
  return [...state.conversations.values()].filter((c) => !c.rotation_required && !c.rotation_due && (c.protocol === 'mls'
    ? state.mls && Mls.haveGroup(c) && !Mls.needsRekey(c) && !postingLocked(c)
    : !!epochKey(c, c.current_epoch)));
}

async function coverTransmit(c, payload) {
  const { message } = await transmit(c, payload);
  // Keep our own row out of the thread but count it as seen, like any cover row.
  addEnvelope(message);
}

// Strip codec parameters: `audio/webm;codecs=opus` is stored and matched as `audio/webm`.
const mediaType = (type) => {
  const base = String(type || '').split(';')[0].trim().toLowerCase();
  return IMAGE_TYPES.includes(base) || AUDIO_TYPES.includes(base) ? base : 'application/octet-stream';
};

/**
 * Encrypt a file and upload the ciphertext. v3 conversations use the epoch key every
 * member already holds. MLS conversations have no shared epoch key outside the group
 * state, so each file gets a fresh random key that travels inside the MLS-encrypted
 * message (`k`), the way Signal handles attachments.
 */
async function uploadFile(file, extra = {}) {
  let c = current();
  c = await ensureFreshEpoch(c);
  if (c.protocol === 'mls' && file.size > Transfers.CHUNK) return { ...(await uploadLarge(c, file)), epoch: c.current_epoch, ...extra };
  const fileId = C.hex(C.random(16));
  const fileKey = c.protocol === 'mls' ? C.random(32) : epochKey(c, c.current_epoch);
  if (!fileKey) throw new Error('No key for this conversation yet.');
  const plain = new Uint8Array(await file.arrayBuffer());
  const blob = C.encryptFile(plain, fileKey, c.id, c.current_epoch, fileId);
  await api(`/api/conversations/${c.id}/attachments/${fileId}`, { method: 'POST', raw: blob });
  const type = mediaType(file.type);
  if (type !== 'application/octet-stream') state.objectUrls.set(fileId, URL.createObjectURL(new Blob([plain], { type })));
  return { id: fileId, name: (file.name || 'file').slice(0, 120), type, size: file.size, epoch: c.current_epoch, ...(c.protocol === 'mls' ? { k: C.b64(fileKey) } : {}), ...extra };
}

async function attachFile(file) {
  const c = current();
  if (!c || !file) return;
  if (c.protocol === 'mls' ? file.size > Transfers.MAX_BYTES : file.size > MAX_FILE) return toast(c.protocol === 'mls' ? 'Files are limited to 2 GB.' : 'Files are limited to 10 MB in this conversation.');
  els.tray.hidden = false;
  els.tray.replaceChildren(h('span', { class: 'tray-chip busy' }, icon('lock'), `Encrypting ${file.name}…`));
  try {
    attachTo(c, await uploadFile(file));
  } catch (e) {
    if (current()?.id === c.id) clearAttachment();
    toast(e.message);
  }
}

/**
 * An attachment belongs to the conversation it was encrypted for. If the user moved on
 * while it uploaded, keep it for that conversation instead of the one now open.
 */
function attachTo(c, att) {
  if (current()?.id === c.id) { setAttachment(att); return; }
  state.readyAttachments.set(c.id, att);
  toast(`${att.name} is uploaded. Open ${nameOf(c)} to send it.`, 'ok');
}

/**
 * A large file: sealed chunk by chunk, with progress and Cancel in the tray. If the
 * page closes or the connection drops for good, the upload is offered again later.
 */
async function uploadLarge(c, file, record = null) {
  const abort = new AbortController();
  const bar = h('span', { class: 'tray-progress' }, h('span', { class: 'tray-progress-fill' }));
  if (current()?.id !== c.id) throw new Error('Open the conversation to upload to it.');
  const label = h('span', {}, `Encrypting and uploading ${file.name || 'file'}…`);
  els.tray.hidden = false;
  els.tray.replaceChildren(h('span', { class: 'tray-chip busy', id: 'upload-progress' }, icon('lock'), label, bar,
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Cancel upload', onclick: () => abort.abort() }, icon('x'))));
  try {
    return await Transfers.upload(c.id, file, {
      record,
      signal: abort.signal,
      onProgress: (p) => { bar.firstChild.style.width = `${Math.round(p * 100)}%`; label.textContent = `Uploading ${file.name || 'file'} · ${Math.round(p * 100)}%`; },
    });
  } catch (e) {
    if (abort.signal.aborted) throw new Error('Upload cancelled. You can resume it from this conversation.');
    throw new Error(`${e.message} The upload can be resumed from this conversation.`);
  }
}

/** Uploads this browser started in the conversation and did not finish. */
function renderPendingUploads(c) {
  if (!c || state.attachment || recorder.rec) return;
  const ready = state.readyAttachments.get(c.id);
  if (ready) { state.readyAttachments.delete(c.id); setAttachment(ready); return; }
  const items = Transfers.pending().filter((p) => p.cid === c.id);
  if (!items.length) return;
  els.tray.hidden = false;
  els.tray.replaceChildren(...items.map((p) => h('span', { class: 'tray-chip', dataset: { upload: p.id } }, icon('paperclip'),
    `Unfinished upload: ${p.name} · ${bytes(p.size)}`,
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => resumeUpload(c, p) }, 'Resume'),
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Discard upload', onclick: () => { Transfers.forget(p.id); clearAttachment(); renderPendingUploads(c); } }, icon('x')))));
}

/** The file is not kept between visits, so the user picks it again. */
function resumeUpload(c, record) {
  const input = h('input', { type: 'file', hidden: true });
  input.addEventListener('change', async () => {
    const file = input.files[0];
    input.remove();
    if (!file) return;
    try {
      attachTo(c, { ...(await uploadLarge(c, file, record)), epoch: c.current_epoch });
    } catch (e) {
      if (current()?.id === c.id) { clearAttachment(); renderPendingUploads(c); }
      toast(e.message);
    }
  });
  document.body.append(input);
  input.click();
}

function setAttachment(att) {
  state.attachment = att;
  els.tray.hidden = false;
  els.tray.replaceChildren(h('span', { class: 'tray-chip' }, icon('paperclip'), `${att.name} · ${bytes(att.size)} · encrypted`,
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Remove attachment', onclick: clearAttachment }, icon('x'))));
  renderComposerContext();
  updateComposer();
}

/* Voice messages: recorded with MediaRecorder, then sent like any encrypted file. */
const recorder = { rec: null, stream: null, timer: null, started: 0, cancelled: false };

function recorderType() {
  if (typeof MediaRecorder === 'undefined') return null;
  return ['audio/webm;codecs=opus', 'audio/ogg;codecs=opus', 'audio/mp4'].find((t) => MediaRecorder.isTypeSupported(t)) ?? '';
}

async function toggleRecording() {
  if (recorder.rec) return stopRecording(false);
  const c = current();
  if (!c) return;
  const type = recorderType();
  if (type === null || !navigator.mediaDevices?.getUserMedia) return toast('This browser cannot record audio.');
  try {
    recorder.stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  } catch {
    return toast('Microphone access was refused.');
  }
  const chunks = [];
  const rec = new MediaRecorder(recorder.stream, type ? { mimeType: type } : {});
  recorder.rec = rec;
  recorder.cancelled = false;
  recorder.started = Date.now();
  rec.addEventListener('dataavailable', (e) => { if (e.data.size) chunks.push(e.data); });
  rec.addEventListener('stop', async () => {
    const seconds = Math.round((Date.now() - recorder.started) / 1000);
    recorder.stream?.getTracks().forEach((t) => t.stop());
    clearInterval(recorder.timer);
    Object.assign(recorder, { rec: null, stream: null, timer: null });
    els.micBtn.classList.remove('recording');
    els.micBtn.setAttribute('aria-pressed', 'false');
    if (recorder.cancelled || !chunks.length) return clearAttachment();
    const blob = new Blob(chunks, { type: rec.mimeType || type || 'audio/webm' });
    if (blob.size > MAX_FILE) { clearAttachment(); return toast('That recording is over 10 MB.'); }
    els.tray.replaceChildren(h('span', { class: 'tray-chip busy' }, icon('lock'), 'Encrypting voice message…'));
    try {
      const ext = mediaType(blob.type) === 'audio/mp4' ? 'm4a' : mediaType(blob.type) === 'audio/ogg' ? 'ogg' : 'webm';
      setAttachment(await uploadFile(new File([blob], `voice-message.${ext}`, { type: blob.type }), { dur: seconds }));
    } catch (e) {
      clearAttachment();
      toast(e.message);
    }
  });
  rec.start(1000);
  els.micBtn.classList.add('recording');
  els.micBtn.setAttribute('aria-pressed', 'true');
  const label = h('span', {}, 'Recording 0:00');
  els.tray.hidden = false;
  els.tray.replaceChildren(h('span', { class: 'tray-chip recording' }, icon('mic'), label,
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Stop and attach', title: 'Stop', onclick: () => stopRecording(false) }, icon('check')),
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Discard recording', title: 'Discard', onclick: () => stopRecording(true) }, icon('x'))));
  recorder.timer = setInterval(() => {
    const s = (Date.now() - recorder.started) / 1000;
    label.textContent = `Recording ${clock(s)}`;
    if (s >= MAX_VOICE_SECONDS) stopRecording(false);
  }, 250);
}

function stopRecording(cancel) {
  if (!recorder.rec) return;
  // Stopping twice (the time limit and a click together) must not undo a discard.
  recorder.cancelled ||= cancel;
  if (recorder.rec.state !== 'inactive') recorder.rec.stop();
}

function clearAttachment() {
  // Leaving a conversation mid-recording discards it rather than sending it to the next one.
  if (recorder.rec) stopRecording(true);
  state.attachment = null;
  els.tray.hidden = true;
  els.tray.replaceChildren();
  els.fileInput.value = '';
  renderComposerContext();
  updateComposer();
  renderPendingUploads(current());
}

// The delayed marker for our own sealed post (see send). It never moves past rows from
// others that arrived since: those stay unread until the user opens the conversation.
async function markOwnRead(id, ownId) {
  const c = state.conversations.get(id);
  if (!c || (c.readUpTo || 0) >= ownId) return;
  const t = thread(id);
  if (t.messages.some((m) => m.id > ownId && m.sender_id !== me.id && !m.control && !isHidden(m.payload))) return;
  c.readUpTo = ownId;
  try { await api(`/api/conversations/${id}/read`, { method: 'POST', body: { message_id: ownId } }); } catch { /* non-critical */ }
}

async function markRead(id) {
  const c = state.conversations.get(id);
  const t = thread(id);
  if (!c || document.hidden || state.activeId !== id || !t.messages.length) return;
  // Up to the newest row seen, cover rows included, so the server's unread count
  // does not pile up on messages the user was never meant to see.
  const lastId = Math.max(t.messages[t.messages.length - 1].id, t.seenUpTo || 0);
  if (c.readUpTo >= lastId) return;
  c.readUpTo = lastId;
  c.coverUnread = 0;
  if (c.unread) { c.unread = 0; renderList(); }
  try { await api(`/api/conversations/${id}/read`, { method: 'POST', body: { message_id: lastId } }); } catch { /* non-critical */ }
}

function sendTyping() {
  const id = state.activeId;
  if (id === null || !els.input.value.trim()) return;
  const now = Date.now();
  if (now - state.lastTypingSent < 2500) return;
  state.lastTypingSent = now;
  api(`/api/conversations/${id}/typing`, { method: 'POST', body: {} }).catch(() => {});
}

/* -------------------------------------------------------------------------- */
/* Realtime                                                                    */
/* -------------------------------------------------------------------------- */

function onMessage(env) {
  const t = thread(env.conversation_id);
  // Sealed envelopes do not say who sent them; decode() works it out from the tag or
  // the credential, and caches, so asking first costs nothing.
  const mine = decode(env).sender_id === me.id;
  if (mine && t.pending.length) {
    const msg = decode(env);
    const i = t.pending.findIndex((p) => p.payload.id === msg.payload?.id);
    if (i !== -1) { t.pending.splice(i, 1); rendered.add(env.id); }
  }
  const msg = addEnvelope(env);
  if (msg?.control) {
    // A reaction, edit or deletion of a message already here: redraw, and let a
    // reaction from someone else count as something new to see.
    const c = state.conversations.get(env.conversation_id);
    if (c) c.last_message = env;
    if (!mine && msg.payload.react) {
      if (state.activeId === env.conversation_id && !document.hidden) markRead(env.conversation_id);
      else if (c) c.unread = (c.unread || 0) + 1;
    } else if (!mine && state.activeId === env.conversation_id && !document.hidden) markRead(env.conversation_id);
    // Document edits arrive in bursts; the server counts each one unread, so take them
    // back out of the badge the way cover rows are.
    else if (!mine && msg.payload.docop && c) c.coverUnread = (c.coverUnread || 0) + 1;
    if (state.activeId === env.conversation_id) renderMessages();
    renderList();
    return;
  }
  if (!msg) {
    // A cover row from someone else: the server counted it unread. Mark it seen if the
    // conversation is open. Otherwise discount it and re-derive the count from the
    // server, since a refresh may have run between the row being stored and this event.
    const c = state.conversations.get(env.conversation_id);
    if (!mine && state.activeId === env.conversation_id && !document.hidden) markRead(env.conversation_id);
    else if (!mine && c) { c.coverUnread = (c.coverUnread || 0) + 1; refreshConversation(c.id).catch(() => {}); }
    return;
  }
  const c = state.conversations.get(env.conversation_id);
  if (!c) { loadConversations().catch(() => {}); return; }
  c.last_message = env;
  if (!mine) Cover.onActivity();

  if (!mine) {
    clearTyping(env.conversation_id);
    if (state.activeId === env.conversation_id && !document.hidden) markRead(env.conversation_id);
    else c.unread = (c.unread || 0) + 1;
  }
  if (state.activeId === env.conversation_id) renderMessages();
  renderList();
}

function onTyping({ conversation_id: id, user_id: userId }) {
  if (userId === me.id) return;
  clearTimeout(state.typing.get(id)?.timer);
  state.typing.set(id, { userId, timer: setTimeout(() => clearTyping(id), 4000) });
  renderList();
  if (state.activeId === id) { updatePeerStatus(); syncTypingRow(); }
}

function clearTyping(id) {
  if (!state.typing.has(id)) return;
  clearTimeout(state.typing.get(id).timer);
  state.typing.delete(id);
  renderList();
  if (state.activeId === id) { updatePeerStatus(); syncTypingRow(); }
}

function onRead({ conversation_id: id, user_id: userId, message_id: messageId }) {
  const c = state.conversations.get(id);
  if (!c) return;
  if (userId === me.id) {
    c.unread = 0;
    c.readUpTo = Math.max(c.readUpTo || 0, messageId);
    renderList();
    return;
  }
  const member = c.members.find((m) => m.id === userId);
  if (member) member.last_read = Math.max(member.last_read, messageId);
  if (state.activeId === id) renderMessages();
}

function refreshPresenceUI() {
  for (const el of document.querySelectorAll('.avatar[data-user-id]')) el.classList.toggle('online', state.online.has(Number(el.dataset.userId)));
  updatePeerStatus();
}

async function refreshPresence() {
  try {
    const { online } = await api('/api/presence');
    state.online = new Set(online);
    refreshPresenceUI();
  } catch { /* ignore */ }
}

function setConn(status) {
  if (location.hostname.endsWith('.onion')) document.getElementById('onion-badge').hidden = false;
  els.conn.className = `conn ${status}`;
  els.conn.title = status === 'live' ? 'Realtime: connected' : 'Realtime: reconnecting…';
}

function connect() {
  let downTimer = null;
  let outage = false;
  const url = document.querySelector('meta[name="stream-url"]')?.content || '/api/stream';
  const source = new EventSource(url, { withCredentials: true });

  source.addEventListener('open', () => {
    clearTimeout(downTimer);
    setConn('live');
    if (outage) { outage = false; resync(); }
    // Anything my other devices did for this one while the stream was not open yet
    // (a Welcome, a history blob) was published to a stream nobody was reading.
    catchUpDevices();
  });
  source.addEventListener('error', () => {
    clearTimeout(downTimer);
    downTimer = setTimeout(() => { setConn('down'); outage = true; }, 4000);
    if (source.readyState === EventSource.CLOSED) {
      setTimeout(() => api('/api/me').then(connect).catch(() => setTimeout(connect, 5000)), 2000);
    }
  });

  const on = (type, fn) => source.addEventListener(type, (e) => {
    try { fn(JSON.parse(e.data)); } catch (err) { console.error(type, err); }
  });
  on('message.created', ({ message }) => {
    // Sent from another tab of mine: keep this tab's counter ahead of it.
    const conv = state.conversations.get(message.conversation_id);
    if (conv && message.sender_id === me.id && message.epoch === conv.current_epoch) conv.next_counter = Math.max(conv.next_counter || 1, message.counter + 1);
    onMessage(message);
  });
  on('conversation.created', async ({ conversation_id: id }) => {
    // An MLS conversation arrives with a Welcome for this device; join before showing it.
    if (state.mls) await drainWelcomes().catch(() => []);
    await refreshConversation(id);
    retryUndecoded(id);
  });
  on('mls.welcome', async () => {
    if (!state.mls) return;
    const joined = await drainWelcomes().catch(() => []);
    for (const { conversation_id: id } of joined) {
      await refreshConversation(id);
      retryUndecoded(id);
    }
  });
  on('conversation.updated', ({ conversation_id: id }) => refreshConversation(id));
  on('device.added', ({ device }) => welcomeOwnDevice(device).catch((e) => console.warn('device sync', e)));
  // Another member has a new device: the audit finds it in the log and adds it (addMissingDevices).
  on('member.device', () => runAudit());
  on('device.revoked', ({ device }) => {
    if (device.device_id === Mls.deviceInfo()?.device_id) {
      Calls.endAll('This device was revoked, so the call ended.');
      Mls.forget();
      state.mls = false;
      toast('This device was revoked from another session. MLS conversations are closed here.');
    }
  });
  on('device.sync', ({ device }) => { if (device === Mls.deviceInfo()?.row) applySync().catch(() => {}); });
  on('conversation.left', ({ conversation_id: id }) => removeConversation(id));
  on('community.updated', () => loadCommunities().catch(() => {}));
  on('account.blob', ({ name }) => { if (name === 'folders') Folders.reload().catch(() => {}); });
  on('community.left', ({ community_id: id }) => {
    state.communities.delete(id);
    if (state.openCommunity === id) closeDrawer();
    renderList();
  });
  on('typing', onTyping);
  Calls.init({
    self: callSelf,
    async send(cid, call) {
      const c = state.conversations.get(cid);
      if (!c) throw new Error('That conversation is gone.');
      const { message } = await transmit(c, { id: C.hex(C.random(16)), call });
      return message.id;
    },
    async ice() {
      const { ice_servers: iceServers, relay } = await api('/api/calls/ice-servers');
      // With a TURN server and the setting on, peers see the relay's address, not ours.
      return { iceServers, ...(relay && Calls.relayOnly() ? { iceTransportPolicy: 'relay' } : {}) };
    },
    name(handle, cid) {
      const who = leafName(cid, handle);
      const id = who === me.username ? me.id : userIdByName(who);
      return id ? userName(id) : (who ?? 'Someone');
    },
    title: (cid) => { const c = state.conversations.get(cid); return c ? nameOf(c) : 'Call'; },
    direct: (cid) => state.conversations.get(cid)?.kind !== 'group',
    members: callMembers,
    changed: (cid) => { if (state.activeId === cid) renderMessages(); },
    toast,
  });
  on('read', onRead);
  on('presence', ({ user_id: userId, online }) => {
    if (online) state.online.add(userId); else state.online.delete(userId);
    refreshPresenceUI();
  });
}

async function catchUpDevices() {
  if (!state.mls) return;
  const joined = await drainWelcomes().catch(() => []);
  for (const { conversation_id: id } of joined) {
    await refreshConversation(id);
    retryUndecoded(id);
  }
  await applySync().catch(() => {});
}

async function resync() {
  await loadConversations().catch(() => {});
  loadCommunities().catch(() => {});
  const id = state.activeId;
  if (id === null) return;
  const t = thread(id);
  const lastId = t.messages.length ? t.messages[t.messages.length - 1].id : 0;
  try {
    const data = await api(`/api/conversations/${id}/messages?after=${lastId}&limit=200`);
    data.messages.forEach(addEnvelope);
    renderMessages();
    markRead(id);
  } catch { /* ignore */ }
}

/* -------------------------------------------------------------------------- */
/* Other members’ devices                                                     */
/* -------------------------------------------------------------------------- */

/**
 * Devices that members have registered and bound in the log, that are not revoked, and that
 * are not in this group's tree yet. A device's own account normally adds it, after asking
 * (welcomeOwnDevice), so our own account is skipped here. But someone signing in on a fresh
 * browser may have no other device left, and then nobody would. Every member's browser looks, waits a random 2 to 12 s so
 * one of them goes first, checks again, and adds what is still missing; the others' commits
 * lose the epoch race and are dropped. Only groups hosted on this server: a mirror of a
 * remote group accepts welcomes only for the committer's own devices.
 */
function missingDevices(c) {
  if (c.protocol !== 'mls' || c.origin_host || !state.mls || !Mls.haveGroup(c)) return [];
  if (!groupCurrent(c)) return [];
  const inTree = new Set((c.devices ?? []).map((d) => d.device_id));
  const out = [];
  for (const m of c.members) {
    // Our own new devices go through welcomeOwnDevice, which asks first (review #4).
    if (m.remote || m.id === me.id) continue;
    for (const b of state.trust.bound?.get(m.id) ?? []) {
      if (b.revoked === undefined && !inTree.has(b.deviceId) && b.deviceId !== Mls.deviceInfo()?.device_id) out.push({ username: m.username, deviceId: b.deviceId });
    }
  }
  return out;
}

const addingDevices = new Set();
async function addMissingDevices(c) {
  if (addingDevices.has(c.id) || !missingDevices(c).length) return;
  addingDevices.add(c.id);
  try {
    await new Promise((r) => setTimeout(r, 2000 + Math.random() * 10_000));
    const fresh = await api(`/api/conversations/${c.id}`).then((r) => r.conversation).catch(() => null);
    // Left or removed while waiting: putting the record back would undo that.
    if (!fresh || !state.conversations.has(c.id)) return;
    upsert(fresh);
    const missing = missingDevices(state.conversations.get(c.id));
    if (!missing.length) return;
    const { conversation } = await Mls.addDevices(state.conversations.get(c.id), [...new Set(missing.map((d) => d.username))], missing.map((d) => d.deviceId));
    if (!state.conversations.has(c.id)) return;
    upsert(conversation);
    renderList();
  } catch (e) {
    // 409: someone else's commit went first. Anything else (no key package yet, a device
    // that fails verification) is retried on the next audit.
    if (e.status !== 409) console.warn('adding a device of a member', e.message);
  } finally {
    addingDevices.delete(c.id);
  }
}

/* -------------------------------------------------------------------------- */
/* My other devices                                                            */
/* -------------------------------------------------------------------------- */

// A new device of mine registered. The tab that owns a ratchet adds it to every group
// it is in and hands over what it has read, sealed to our own account key. A device
// from another tab of this browser goes in directly; any other only once the user says
// it is theirs: a device added by someone else (internal review #4) must not be let into
// conversations silently. The answer holds for this tab.
const ownDeviceAnswers = new Map();
async function welcomeOwnDevice(device) {
  if (!state.mls || device.device_id === Mls.deviceInfo()?.device_id) return;
  const mlsGroups = [...state.conversations.values()].filter((c) => c.protocol === 'mls' && Mls.haveGroup(c));
  if (!mlsGroups.length) return;
  if (!ownDeviceAnswers.has(device.id)) {
    ownDeviceAnswers.set(device.id, Mls.isLocalDevice(device.device_id) || confirm(`A new device signed in to your account: "${device.label}" (${device.device_id.slice(0, 8)}).\n\nAdd it to your conversations and give it what this browser has read? Only say yes if you just signed in or opened AMS somewhere else. If not, revoke it in Settings and set a new password with your recovery code.`));
    // Yes here also answers the full-log scan's notice about the same device.
    if (ownDeviceAnswers.get(device.id)) { noteAddedHere(me.id, device.device_id); runAudit(); }
  }
  if (!ownDeviceAnswers.get(device.id)) return;
  for (const c of mlsGroups) {
    const fresh = await api(`/api/conversations/${c.id}`).then((r) => r.conversation).catch(() => null);
    if (!fresh || fresh.devices?.some((d) => d.id === device.id)) continue;
    if (fresh.group_id !== c.group_id) continue; // not the group pinned for it; upsert judges the record
    try {
      const { conversation } = await Mls.addOwnDevice(fresh, device.id);
      upsert(conversation);
      sealAfterCommit(conversation);
      const history = Mls.exportHistory(c.id);
      if (Object.keys(history).length) {
        const mine = Mls.deviceInfo();
        const to = { row: device.id, device_id: device.device_id };
        const blob = DeviceSync.seal({ from: { row: mine.row, device_id: mine.device_id }, to, conversationId: c.id, messages: history }, state.identity);
        await Mls.pushHistory(c, device.id, blob);
      }
    } catch (e) {
      if (e.status !== 409) throw e; // another tab of mine got there first
    }
  }
  renderList();
}

/* -------------------------------------------------------------------------- */
/* Backups                                                                     */
/* -------------------------------------------------------------------------- */

function backupBox() {
  const pick = h('input', { type: 'file', id: 'backup-file', accept: '.amsbackup,application/octet-stream', hidden: true });
  pick.addEventListener('change', async () => {
    const file = pick.files[0];
    pick.value = '';
    if (!file) return;
    try {
      const { restored, skipped } = await restoreBackup(file);
      toast(`Restored ${restored} message${restored === 1 ? '' : 's'}${skipped ? `; ${skipped} from chats you are no longer in, or that expired, were left out` : ''}.`, 'ok');
    } catch (e) { toast(e.message); }
  });
  return h('div', {},
    h('p', { class: 'fine' }, 'Messages in MLS groups are kept only on your devices. A backup file holds what this browser has read, sealed for your account with a post-quantum hybrid seal (ML-KEM-768 + X25519) and signed by it. If you lose every device, recover your account with a recovery code, then restore the file.'),
    h('div', { class: 'row-actions' },
      h('button', { class: 'btn btn-ghost', type: 'button', id: 'backup-download', onclick: async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true;
        try {
          const { blob, count } = await Backup.create(me, state.identity);
          const url = URL.createObjectURL(blob);
          const a = h('a', { href: url, download: `ams-backup-${me.username}-${new Date().toISOString().slice(0, 10)}.amsbackup` });
          document.body.append(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 60_000);
          toast(`Backup of ${count} message${count === 1 ? '' : 's'} saved.`, 'ok');
        } catch (err) { toast(err.message); } finally { btn.disabled = false; }
      } }, icon('download'), 'Download backup'),
      h('button', { class: 'btn btn-ghost', type: 'button', id: 'backup-restore', onclick: () => pick.click() }, icon('rotate'), 'Restore'),
      pick));
}

/**
 * Put a backup's messages back into this device's kept history. Only messages of MLS
 * conversations this account is still in are restored, and none that have expired.
 */
async function restoreBackup(file) {
  const data = await Backup.open(file, me, state.identity);
  const touched = new Set();
  let restored = 0;
  let skipped = 0;
  for (const [key, m] of Object.entries(data.messages)) {
    const id = Number(key);
    const c = state.conversations.get(m?.c);
    if (!Number.isInteger(id) || !c || c.protocol !== 'mls' || !m.p || typeof m.p !== 'object' || expired(m.p)) { skipped++; continue; }
    if (Mls.recall(id)) continue;
    Mls.remember(id, m.p, m.c, typeof m.s === 'string' ? m.s : null);
    restored++;
    touched.add(m.c);
  }
  for (const id of touched) retryUndecoded(id);
  return { restored, skipped };
}

// History another of my devices sealed for our account (post-quantum seal; X25519 only
// from older clients, while the server allows it) and signed with our identity key
// (device-sync.js). Blobs that fail the check, unsigned ones from older clients
// included, are dropped: the server could have made them. Entries this device already
// keeps are never replaced, and a blob id is applied once.
const SYNC_SEEN_MAX = 500;
const syncSeenKey = () => `ams.sync.seen.${me.id}`;
function syncSeen() {
  try { const v = JSON.parse(localStorage.getItem(syncSeenKey()) ?? '[]'); return Array.isArray(v) ? v : []; } catch { return []; }
}
async function applySync() {
  if (!state.mls) return;
  const mine = Mls.deviceInfo();
  if (!mine) return;
  const touched = new Set();
  const seen = syncSeen();
  const { items, classical } = await Mls.pullSync();
  for (const item of items) {
    try {
      // Runs before the conversation list loads at startup, so there is no record to
      // check here; the conversation id is covered by the signature.
      const opened = DeviceSync.open(item, { row: mine.row, device_id: mine.device_id }, state.identity, { classical });
      const added = DeviceSync.apply(opened, {
        recall: (id) => Mls.recall(id),
        remember: (id, p, cid, s) => Mls.remember(id, p, cid, s),
        expired,
        seenBefore: (id) => seen.includes(id),
        markSeen: (id) => { seen.push(id); },
      });
      if (added) touched.add(item.conversation_id);
    } catch (e) {
      console.warn(e?.legacy ? 'AMS: ignored an unsigned sync blob from an older client' : 'AMS: sync blob refused', e?.message ?? e);
    }
  }
  try { localStorage.setItem(syncSeenKey(), JSON.stringify(seen.slice(-SYNC_SEEN_MAX))); } catch { /* full: a replay still cannot overwrite */ }
  for (const id of touched) retryUndecoded(id);
}

/* -------------------------------------------------------------------------- */
/* Key transparency                                                            */
/* -------------------------------------------------------------------------- */

async function runAudit() {
  const ids = new Set([me.id]);
  for (const c of state.conversations.values()) {
    for (const m of c.members) if (!m.remote) ids.add(m.id);
    for (const d of c.device_ledger ?? []) ids.add(d.user_id);
  }
  let problems = [];
  try {
    await Promise.all([...state.conversations.values()].map((c) => loadRemoteProofs(c)));
    const result = await audit(window.sodium, api, [...ids]);
    problems = [...result.problems];
    for (const [id, list] of result.keys) state.trust.keys.set(id, list);

    const mine = state.trust.keys.get(me.id) ?? [];
    if (!mine.length) problems.push('Your own keys are missing from the transparency log.');
    for (const entry of mine) {
      if (entry.box !== C.b64(state.identity.boxPublic) || entry.sign !== C.b64(state.identity.signPublic)) {
        problems.push('The log contains keys for your account that you never registered!');
      }
    }
    // Devices bound to my account. This tab knows its own; anything else was added
    // from another browser or by someone holding my identity key.
    const myDevices = result.devices.get(me.id) ?? [];
    const thisDevice = Mls.deviceInfo();
    for (const d of myDevices) {
      if (thisDevice && d.deviceId === thisDevice.device_id && d.mlsSign !== thisDevice.mlsSign && !d.revoked) {
        problems.push('The log binds a different MLS key to this device than the one it holds!');
      }
    }
    state.trust.devices = myDevices.filter((d) => !d.revoked).length;
    for (const user of state.users.values()) {
      // Remote users are in their own server's log, which this server checks on lookup.
      if (user.id === me.id || user.remote) continue;
      const latest = state.trust.keys.get(user.id)?.at(-1);
      if (!latest || latest.box !== user.box_public || latest.sign !== user.sign_public) {
        problems.push(`${user.display_name}'s keys do not match the transparency log.`);
      }
    }
    state.trust = { ...state.trust, bound: result.devices };
    // Every leaf in a group this device is up to date with must be admitted now; this also
    // covers trees that arrived whole in a Welcome.
    for (const c of state.conversations.values()) {
      if (c.protocol !== 'mls' || !state.mls || !Mls.haveGroup(c) || !groupCurrent(c)) continue;
      const extra = Admission.unadmitted(Mls.membersOf(c), admissionOf(c).candidates, c.current_epoch);
      if (extra.length) problems.push(`${nameOf(c)}: the group holds devices the conversation does not list or the log does not vouch for (${extra.map((m) => m.identity).join(', ')}).`);
    }
    state.trust = { ok: problems.length === 0 && !state.trust.notices?.length, size: result.size, problems, witnesses: result.witnesses, witnessTotal: result.witnessTotal, keys: state.trust.keys, bound: result.devices, notices: state.trust.notices ?? [], scan: state.trust.scan };
    renderTrust();
    for (const id of state.refused.keys()) retryUndecoded(id);
    for (const c of state.conversations.values()) addMissingDevices(c);

    // The answer above holds only the entries the server chose to return. Read the whole
    // log, from where this browser last stopped, and check every entry naming this account.
    const scan = await selfAudit(api, result, me, { box: C.b64(state.identity.boxPublic), sign: C.b64(state.identity.signPublic) }, Mls.deviceInfo());
    problems.push(...scan.problems);
    state.trust = { ...state.trust, ok: problems.length === 0 && scan.notices.length === 0, problems, notices: scan.notices, scan };
    // A long log is read in bounded runs; pick up the rest shortly.
    if (scan.ok && !scan.complete) setTimeout(() => runAudit(), 30_000);
  } catch (e) {
    state.trust = { ...state.trust, ok: false, problems: [...problems, `Audit failed: ${e.message}`] };
  }
  renderTrust();
}

function renderTrust() {
  const t = state.trust;
  els.trustBar.className = `trust-bar ${t.ok === null ? '' : t.ok ? 'ok' : 'bad'}`;
  els.trustBar.querySelector('.trust-text').textContent = t.ok === null
    ? 'Checking key transparency…'
    : t.ok ? `Keys verified · log #${t.size}${t.witnessTotal ? ` · ${t.witnesses}/${t.witnessTotal} witness${t.witnessTotal === 1 ? '' : 'es'}` : ''}${t.scan && !t.scan.complete ? ` · full scan ${t.scan.scanned}/${t.scan.size}` : ''}` : `Transparency warning (${t.problems.length + (t.notices?.length ?? 0)})`;
}

/* -------------------------------------------------------------------------- */
/* Search, groups & modals                                                     */
/* -------------------------------------------------------------------------- */

/**
 * Find people without telling the server who you are looking for. Anyone you already
 * share a conversation with is matched locally by name. For a username you type in
 * full, the browser hashes it and asks for everyone in the first byte's bucket (one
 * of 256), then picks the match here. The server sees the bucket, never the name.
 */
const discoveryCache = new Map();
async function discoverByUsername(username) {
  const bucket = C.sha256(C.utf8(`ams:discover:v1:${username}`))[0];
  if (!discoveryCache.has(bucket)) {
    discoveryCache.set(bucket, api(`/api/users/discover?bucket=${bucket}`).then((r) => r.users));
    setTimeout(() => discoveryCache.delete(bucket), 30000);
  }
  const users = await discoveryCache.get(bucket).catch((e) => { discoveryCache.delete(bucket); throw e; });
  return users.find((u) => u.username === username) ?? null;
}

async function searchUsers(q) {
  const needle = q.trim().toLowerCase();
  const known = [...state.users.values()].filter((u) => u.id !== me.id
    && (!needle || u.username.includes(needle) || u.display_name.toLowerCase().includes(needle)));
  const handle = needle.replace(/^@/, '');
  if (/^[a-z0-9_]{3,24}$/.test(handle) && !known.some((u) => u.username === handle)) {
    const found = await discoverByUsername(handle);
    if (found) { state.users.set(found.id, found); known.unshift(found); }
  } else if (REMOTE_ADDRESS.test(handle) && !known.some((u) => u.id === handle)) {
    // Someone on another server, as the member list names them: the address is their id.
    const found = await lookupRemote(handle).catch(() => null);
    if (found?.devices.length) {
      const u = { id: found.address, username: found.address, display_name: found.user.display_name, box_public: found.user.box_public, sign_public: found.user.sign_public, remote: true };
      state.users.set(u.id, u);
      known.unshift(u);
    }
  }
  return known.sort((a, b) => a.display_name.localeCompare(b.display_name));
}

const userRow = (u, onclick, extra = null) => h('button', { class: 'row', type: 'button', onclick },
  avatar(u.username, u.display_name, 'sm', u.id, u.online),
  h('div', { class: 'row-main' }, h('span', { class: 'row-name' }, u.display_name), h('span', { class: 'row-sub' }, `@${u.username}`)),
  extra);

const REMOTE_ADDRESS = /^@?([a-z0-9_]{3,24})@([a-z0-9.-]+(?::\d{1,5})?)$/i;

/**
 * `name@host` asks our server to fetch that person from theirs and prove the answer
 * against the other transparency log.
 */
async function lookupRemote(address) {
  const { user, devices, log, host } = await api(`/api/federation/lookup?address=${encodeURIComponent(address)}`);
  return { user, devices, log, server: host, address };
}

function openRemoteUser({ user, devices, log, server, address }) {
  hideResults();
  openDrawer(`${user.display_name} · ${server}`, [
    h('div', { class: 'fp' },
      h('div', { class: 'fp-label' }, `Safety number · ${address}`),
      h('div', { class: 'fp-value', id: 'remote-fp' }, fpFormat(C.fingerprint(C.unb64(user.sign_public)))),
      h('div', { class: 'fp-hint' }, `Proven by ${server}'s transparency log, which this server pinned on first contact and checks for consistency with what it saw before.`)),
    h('div', { class: 'section-title' }, `Devices · ${devices.length}`),
    devices.length ? h('div', { class: 'members' }, ...devices.map((d) => h('div', { class: 'member' },
      h('span', { class: 'pillar-icon' }, icon('fingerprint')),
      h('div', { class: 'member-main' }, h('strong', {}, d.label || 'Device'), h('span', { class: 'mono' }, `MLS ${fpFormat(C.fingerprint(C.unb64(d.mls_signature_public))).slice(0, 19)}`)))))
      : h('p', { class: 'fine' }, 'No MLS device yet. They need to sign in once with a current browser.'),
    kv([
      ['Server', server],
      ['Log size', String(log.tree_size)],
      ['Log root', `${log.root_hash.slice(0, 16)}…`],
    ]),
    h('button', { class: 'btn btn-primary', type: 'button', id: 'remote-message', disabled: !devices.length || !state.mls, onclick: () => startRemote({ user, address }).catch((e) => toast(e.message)) },
      icon('send'), 'Message'),
    !devices.length ? h('p', { class: 'fine' }, `${user.display_name} has no device on ${server} yet. They need to sign in there once before you can write to them.`) : null,
    !state.mls ? h('p', { class: 'fine' }, 'This browser could not start MLS, which conversations across servers need.') : null,
    h('p', { class: 'fine' }, `The conversation is hosted here. ${server} keeps a copy for ${user.display_name} and relays only MLS ciphertext. Compare this safety number with them in person.`),
  ]);
}

async function startRemote({ user, address }) {
  const existing = [...state.conversations.values()].find((c) => c.kind === 'direct' && c.members.some((m) => m.id === address));
  closeDrawer();
  if (existing) return openConversation(existing.id);
  if (!state.mls) throw new Error('Conversations across servers need MLS, which this browser has not set up.');
  const { conversation } = await Mls.create('direct', [address], null);
  upsert(conversation);
  sealAfterCommit(conversation);
  renderList();
  await openConversation(conversation.id);
  toast(`Conversation started with ${user.display_name} on another server.`, 'ok');
}

/** Compose a poll: a question and 2 to 10 options, sent as one encrypted message. */
/* ----------------------------------------------------------------- Documents */

function openDocComposer() {
  const c = current();
  if (!c || postingLocked(c)) return;
  const title = h('input', { class: 'input', id: 'doc-title', placeholder: 'Document title, e.g. Trip plan', maxlength: '100' });
  const create = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'doc-create', disabled: true }, icon('file'), 'Create document');
  title.addEventListener('input', () => { create.disabled = !title.value.trim(); });
  create.addEventListener('click', async () => {
    create.disabled = true;
    const doc = { title: title.value.trim() };
    try {
      const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), text: doc.title, doc });
      addEnvelope(message);
      if (c.protocol === 'mls') retryUndecoded(c.id);
      closeModal();
      if (state.activeId === c.id) renderMessages({ scroll: 'bottom' });
      renderList();
    } catch (e) { create.disabled = false; toast(e.message); }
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

function openDoc(c, m) {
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
function flushDoc() {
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

function openPollComposer() {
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
    try {
      const { message } = await transmit(c, { v: 2, id: C.hex(C.random(8)), ts: Date.now(), text: poll.q, poll, ...(timerOf(c) ? { expires: Date.now() + timerOf(c) * 1000 } : {}) });
      addEnvelope(message);
      if (c.protocol === 'mls') retryUndecoded(c.id);
      closeModal();
      if (state.activeId === c.id) renderMessages({ scroll: 'bottom' });
      renderList();
    } catch (e) { create.disabled = false; toast(e.message); }
  });
  openModal('New poll', [
    h('p', { class: 'fine' }, 'The question, options and every vote are end-to-end encrypted. The server stores them as ordinary messages and cannot count them.'),
    q, list,
    h('label', { class: 'toggle-row' }, multi, h('div', { class: 'member-main' }, h('strong', {}, 'Allow several answers'))),
    create]);
}

/**
 * Messages this device can search, newest views first. MLS messages come from the kept
 * plaintext, which stays encrypted at rest and is decrypted entry by entry in memory; v3
 * messages from the threads already decrypted in this tab. Nothing here leaves the browser.
 */
function* searchable() {
  const textOf = (p) => [p?.text, pollOf(p)?.options.join(' '), docOf(p)?.title, ...(p?.att ?? []).map((a) => a?.name)].filter((x) => typeof x === 'string').join(' ');
  const seen = new Set();
  function* consider(id, cid, p, sender) {
    if (seen.has(id) || !state.conversations.has(cid) || !p || isControl(p) || isHidden(p) || p.del) return;
    if (heldBack(state.conversations.get(cid), { payload: p, sender_name: sender })) return;
    const t = state.threads.get(cid);
    const shown = t?.messages.find((x) => x.id === id);
    if (shown?.deleted || shown?.expired || expired(p)) return;
    const hay = textOf(shown?.payload ?? p);
    seen.add(id);
    if (hay.trim()) yield { id, cid, sender, hay };
  }
  for (const t of state.threads.values()) for (const m of t.messages) yield* consider(m.id, m.conversation_id, m.payload, m.sender_id === me.id ? me.username : (m.sender_name ?? null));
  if (state.mls) for (const k of Mls.kept()) yield* consider(k.id, k.c, k.p, k.s);
}

function searchMessages(q, limit = 30) {
  const needle = q.toLocaleLowerCase();
  const found = [];
  for (const m of searchable()) {
    const at = m.hay.toLocaleLowerCase().indexOf(needle);
    if (at !== -1) found.push({ ...m, at });
  }
  return found.sort((a, b) => b.id - a.id).slice(0, limit);
}

/** How many recent messages the meaning search reads. Each one is a model run the first time. */
const MEANING_SCOPE = 2000;

/**
 * Messages close in meaning to the query, from the on-device embedding model. Appended under
 * the exact matches; abandoned as soon as a newer query starts.
 */
async function relatedByMeaning(q, seq, exact) {
  const stale = () => seq !== state.searchSeq;
  const status = h('div', { class: 'empty-note', id: 'meaning-status' }, 'Loading the on-device model…');
  const label = h('div', { class: 'section-label', title: 'Ranked by a language model running in this browser. Neither the query nor your messages leave it.' }, icon('lock'), 'Related by meaning');
  els.results.append(label, status);
  const pool = [...searchable()].sort((a, b) => b.id - a.id).slice(0, MEANING_SCOPE);
  const byKey = new Map(pool.map((m) => [String(m.id), m]));
  let ranked;
  try {
    ranked = await Ai.rank(q, pool.map((m) => ({ key: String(m.id), text: m.hay })), {
      shouldStop: stale,
      onProgress: (done, total) => { if (!stale()) status.textContent = `Reading messages on this device… ${done} of ${total}`; },
    });
  } catch (e) {
    if (!stale()) status.textContent = e.message;
    return;
  }
  if (!ranked || stale()) return;
  const rows = ranked.filter((r) => !exact.has(Number(r.key))).slice(0, 10).map((r) => messageResultRow({ ...byKey.get(r.key), at: -1 }, q));
  status.replaceWith(...(rows.length ? rows : [h('div', { class: 'empty-note', id: 'meaning-status' }, 'Nothing else on this device is close in meaning.')]));
}

function messageResultRow(r, q) {
  const c = state.conversations.get(r.cid);
  // at < 0: matched by meaning, not by the typed text, so there is nothing to highlight.
  const at = Math.max(r.at, 0);
  const len = r.at < 0 ? 0 : q.length;
  const start = Math.max(0, at - 40);
  const before = (start ? '…' : '') + r.hay.slice(start, at);
  const hit = r.hay.slice(at, at + len);
  const after = r.hay.slice(at + len, at + len + (r.at < 0 ? 120 : 80));
  return h('button', { class: 'row msg-hit', type: 'button', onclick: async () => {
    hideResults(); els.search.value = '';
    await openConversation(r.cid);
    jumpTo(r.id);
  } }, h('div', { class: 'row-main' },
    h('span', { class: 'row-name' }, nameOf(c), r.sender ? h('small', {}, ` · ${r.sender === me.username ? 'you' : r.sender}`) : null),
    h('span', { class: 'row-preview' }, before, hit ? h('mark', {}, hit) : null, after)));
}

async function runSearch() {
  const q = els.search.value.trim();
  const seq = ++state.searchSeq;
  const remote = q.match(REMOTE_ADDRESS);
  if (remote) {
    els.results.replaceChildren(h('div', { class: 'section-label' }, 'On another server'), h('div', { class: 'empty-note' }, `Asking ${remote[2].toLowerCase()}…`));
    els.results.hidden = false;
    let found;
    try { found = await lookupRemote(`${remote[1]}@${remote[2]}`.toLowerCase()); } catch (e) {
      if (seq !== state.searchSeq) return;
      els.results.replaceChildren(h('div', { class: 'section-label' }, 'On another server'), h('div', { class: 'empty-note', id: 'remote-error' }, e.message));
      return;
    }
    if (seq !== state.searchSeq) return;
    els.results.replaceChildren(
      h('div', { class: 'section-label' }, 'On another server'),
      userRow({ ...found.user, username: found.address, id: 0, online: false }, () => openRemoteUser(found),
        h('span', { class: 'row-sub', title: 'Keys proven by that server\'s transparency log' }, icon('tree'))),
    );
    return;
  }
  let users;
  try { users = await searchUsers(q); } catch { return; }
  if (seq !== state.searchSeq || document.activeElement !== els.search) return;
  const rows = users.map((u) => userRow(u, () => { hideResults(); els.search.value = ''; startDirect(u).catch((e) => toast(e.message)); }));
  const hits = q.length >= 2 ? searchMessages(q) : [];
  els.results.replaceChildren(
    h('div', { class: 'section-label' }, q ? 'People' : 'People you know'),
    ...(rows.length ? rows : [h('div', { class: 'empty-note' }, q
      ? `No one matches “${q}”. Type a full @username to find someone new, or name@server for someone elsewhere; the server only sees a hash bucket.`
      : 'Nobody yet. Type a full @username to find someone.')]),
    ...(q.length >= 2 ? [h('div', { class: 'section-label', title: 'Searched in this browser over messages it has decrypted. The query is not sent anywhere.' }, icon('lock'), 'Messages on this device'),
      ...(hits.length ? hits.map((r) => messageResultRow(r, q)) : [h('div', { class: 'empty-note' }, 'No messages on this device match.')])] : []),
  );
  els.results.hidden = false;
  if (q.length >= 3 && Ai.enabled() && await Ai.available() && seq === state.searchSeq) relatedByMeaning(q, seq, new Set(hits.map((r) => r.id)));
}

function hideResults() {
  els.results.hidden = true;
  state.searchSeq++;
}

function openModal(title, body) {
  els.modalTitle.textContent = title;
  els.modalBody.replaceChildren(...body.filter((x) => x != null && x !== false));
  els.modal.hidden = false;
  els.modalBody.querySelector('input')?.focus();
}

const closeModal = () => { els.modal.hidden = true; };

/** A people picker with chips; resolves the chosen users via onDone. */
function peoplePicker({ exclude = [], cta, onDone, withTitle = false }) {
  const chosen = new Map();
  const title = withTitle ? h('input', { class: 'input', placeholder: 'Group name, e.g. Storm Chasers ⛈️', maxlength: '64' }) : null;
  const chips = h('div', { class: 'chips' });
  const query = h('input', { class: 'input', placeholder: 'Search people…', autocomplete: 'off' });
  const results = h('div', { class: 'picker-results' });
  const go = h('button', { class: 'btn btn-primary btn-block', type: 'button', disabled: true }, cta);

  const refresh = () => {
    chips.replaceChildren(...[...chosen.values()].map((u) => h('span', { class: 'chip' }, u.display_name,
      h('button', { type: 'button', 'aria-label': `Remove ${u.display_name}`, onclick: () => { chosen.delete(u.id); refresh(); } }, icon('x')))));
    go.disabled = chosen.size === 0 || (withTitle && !title.value.trim());
  };
  const search = debounce(async () => {
    const users = (await searchUsers(query.value.trim())).filter((u) => !exclude.includes(u.id));
    results.replaceChildren(...users.map((u) => userRow(u, () => { chosen.set(u.id, u); refresh(); query.value = ''; query.focus(); },
      chosen.has(u.id) ? icon('check') : null)));
  }, 150);
  query.addEventListener('input', search);
  title?.addEventListener('input', refresh);
  go.addEventListener('click', async () => {
    go.disabled = true;
    go.textContent = 'Drawing noise & sealing keys…';
    try { await onDone([...chosen.values()], title?.value.trim()); closeModal(); } catch (e) { toast(e.message); go.textContent = cta; refresh(); }
  });
  search();
  return [title, chips, query, results, go].filter(Boolean);
}

function openNewGroup() {
  openModal('New group', [
    h('p', { class: 'muted' }, 'One key is drawn from signed atmospheric noise, mixed in your browser and sealed separately to each member.'),
    ...peoplePicker({ cta: 'Create encrypted group', withTitle: true, onDone: (users, title) => createGroup(title, users) }),
  ]);
}

function openAddPeople(c) {
  openModal(`Add people to ${c.title}`, [
    h('p', { class: 'muted' }, 'Adding people starts a new key epoch: newcomers cannot read anything sent before they joined.'),
    ...peoplePicker({
      exclude: c.members.map((m) => m.id),
      cta: 'Add & rotate key',
      onDone: async (users) => { await rotate(c, users); toast(`Added ${users.length} ${users.length === 1 ? 'person' : 'people'} with a fresh key`, 'ok'); },
    }),
  ]);
}


/* -------------------------------------------------------------------------- */
/* Folders                                                                     */
/* -------------------------------------------------------------------------- */

// Built-in views, always there. Custom folders (sealed, synced) follow them.
const BUILTIN_FOLDERS = [
  ['all', 'All', () => true],
  ['unread', 'Unread', (c) => c.unread > 0],
  ['direct', 'Direct', (c) => c.kind === 'direct'],
  ['groups', 'Groups', (c) => c.kind === 'group' && !c.broadcast],
  ['channels', 'Channels', (c) => !!c.broadcast],
];

function folderTest(id) {
  const builtin = BUILTIN_FOLDERS.find(([b]) => b === id);
  if (builtin) return builtin[2];
  const custom = Folders.list().find((f) => `f:${f.id}` === id);
  return custom ? (c) => custom.cids.includes(c.id) : null;
}

// A saved folder that is not loaded yet, or was deleted, shows as All without being
// forgotten, so it comes back once the folders arrive.
const currentFolder = () => (folderTest(state.folder) ? state.folder : 'all');

function setFolder(id) {
  state.folder = id;
  try { localStorage.setItem(`ams.folder.${me.id}`, id); } catch { /* storage unavailable */ }
  renderList();
}

function renderFolderTabs(conversations) {
  const all = conversations.length > 0;
  els.folderTabs.hidden = !all;
  if (!all) return;
  const active = currentFolder();
  const tab = (id, label) => {
    const test = folderTest(id);
    const unread = conversations.filter(test).reduce((n, c) => n + (c.unread || 0), 0);
    return h('button', { class: `folder-tab${id === active ? ' active' : ''}`, type: 'button', role: 'tab', 'aria-selected': id === active ? 'true' : 'false', dataset: { folder: id }, onclick: () => setFolder(id) },
      label, unread && id !== 'unread' ? h('span', { class: 'folder-count' }, unread > 99 ? '99+' : String(unread)) : null);
  };
  els.folderTabs.replaceChildren(
    ...BUILTIN_FOLDERS.filter(([id]) => id !== 'channels' || conversations.some((c) => c.broadcast)).map(([id, label]) => tab(id, label)),
    ...Folders.list().map((f) => tab(`f:${f.id}`, f.name)),
    h('button', { class: 'folder-tab folder-edit', type: 'button', id: 'folders-edit', title: 'Edit folders', 'aria-label': 'Edit folders', onclick: openFolders }, icon('edit')));
}

/** The custom folders, each editable. Built-in views are not listed: they cannot change. */
function openFolders() {
  const rows = Folders.list().map((f) => h('div', { class: 'member', dataset: { folder: f.id } },
    h('div', { class: 'member-main' }, h('strong', {}, f.name), h('span', {}, `${f.cids.filter((id) => state.conversations.has(id)).length} conversations`)),
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => openFolderEditor(f) }, 'Edit'),
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: async () => {
      if (!confirm(`Delete the folder "${f.name}"? Its conversations stay where they are.`)) return;
      try { await Folders.update((list) => list.filter((x) => x.id !== f.id)); openFolders(); } catch (e) { toast(e.message); }
    } }, 'Delete')));
  openModal('Folders', [
    h('p', { class: 'fine' }, 'Folders are encrypted in this browser before they are saved, and follow you to your other devices. The server stores them without being able to read them.'),
    ...(rows.length ? rows : [h('p', { class: 'fine' }, 'No folders of your own yet.')]),
    Folders.list().length < Folders.MAX_FOLDERS
      ? h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'folder-new', onclick: () => openFolderEditor(null) }, icon('plus'), 'New folder')
      : null,
  ]);
}

function openFolderEditor(folder) {
  const name = h('input', { class: 'input', id: 'folder-name', placeholder: 'Folder name, e.g. Work', maxlength: String(Folders.MAX_NAME), value: folder?.name ?? '' });
  const chats = [...state.conversations.values()].sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
  const boxes = chats.map((c) => h('label', { class: 'check-row' },
    h('input', { type: 'checkbox', value: String(c.id), checked: !!folder?.cids.includes(c.id) }), ` ${nameOf(c)}`));
  const save = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'folder-save' }, folder ? 'Save folder' : 'Create folder');
  save.addEventListener('click', async () => {
    const title = name.value.trim().slice(0, Folders.MAX_NAME);
    if (!title) { name.focus(); return; }
    const cids = boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => Number(i.value));
    const id = folder?.id ?? Folders.newId();
    save.disabled = true;
    try {
      await Folders.update((list) => (list.some((f) => f.id === id)
        ? list.map((f) => (f.id === id ? { ...f, name: title, cids } : f))
        : [...list, { id, name: title, cids }]));
      closeModal();
      setFolder(`f:${id}`);
    } catch (e) { toast(e.message); save.disabled = false; }
  });
  openModal(folder ? `Edit ${folder.name}` : 'New folder', [name, h('div', { class: 'check-list' }, ...boxes), save]);
}

/* -------------------------------------------------------------------------- */
/* Communities and channels                                                    */
/* -------------------------------------------------------------------------- */
/* The server knows who belongs to a community and with which role. A channel  */
/* is an MLS group where only the owner and admins post. Posts are sealed, so  */
/* the server cannot tell who wrote one; every member's browser checks the     */
/* MLS credential of each post against the admin list and drops the rest.      */

// What anyone in a channel may still send: reactions, and votes on an admin's poll.
const CHANNEL_OPEN = (p) => !!(p && (p.react || p.vote));

function isChannelAdmin(c, username) {
  if (!c?.broadcast || username == null) return false;
  const ids = new Set(c.admins ?? []);
  return c.members.some((m) => !m.remote && m.username === username && ids.has(m.id));
}

/**
 * True for a channel post whose MLS sender is not an owner or admin of the community.
 * Checked when the post is first decrypted. A post that passes stays shown, so demoting
 * an admin later does not hide what they posted while they were one. A post that fails
 * is marked `channelHeld` and kept out of the thread (see heldBack).
 */
function refusedInChannel(c, msg) {
  if (!c?.broadcast || !msg?.payload || CHANNEL_OPEN(msg.payload)) return false;
  return !isChannelAdmin(c, msg.sender_name);
}

/**
 * A held post stays hidden while its sender is not an admin. Someone promoted and posting
 * at once can reach a browser before the new admin list does; such posts appear when it
 * arrives (releaseHeld) instead of being lost.
 */
const heldBack = (c, msg) => !!msg?.payload?.channelHeld && !isChannelAdmin(c, msg.sender_name);

function releaseHeld(conversationId) {
  const t = state.threads.get(conversationId);
  const c = state.conversations.get(conversationId);
  if (!t?.held.size || !c) return;
  for (const [id, env] of t.held) {
    if (heldBack(c, decode(env))) continue;
    t.held.delete(id);
    t.ids.delete(id);
    addEnvelope(env);
  }
}

const postingLocked = (c) => !!c?.broadcast && !isChannelAdmin(c, me.username);

/** Members read a channel; the composer is shut for them. */
function renderComposerLock(c) {
  const locked = postingLocked(c) || !!c.groupProblem;
  els.composer.classList.toggle('locked', locked);
  els.input.disabled = locked;
  els.input.placeholder = c.groupProblem ?? (locked ? 'Only the community\'s owner and admins post in this channel.' : 'Write an end-to-end encrypted message…');
  if (locked) els.send.disabled = true;
}

function communityTag(c) {
  const k = c.community_id ? state.communities.get(c.community_id) : null;
  return k ? h('span', { class: 'row-community' }, k.title) : null;
}

async function loadCommunities() {
  const { communities } = await api('/api/communities');
  state.communities = new Map(communities.map((k) => [k.id, k]));
  renderList();
  if (state.activeId !== null) renderHeader();
  if (state.openCommunity !== null) {
    if (state.communities.has(state.openCommunity)) openCommunity(state.openCommunity);
    else closeDrawer();
  } else if (communitiesShowing()) {
    const typed = els.drawerBody.querySelector('#community-title')?.value ?? '';
    openCommunities({ refresh: false });
    const input = els.drawerBody.querySelector('#community-title');
    if (input && typed) input.value = typed;
  }
}

const communitiesShowing = () => els.drawer.classList.contains('open') && els.drawerTitle.textContent === 'Communities';

const roleOf = (k, userId = me.id) => k.members.find((m) => m.id === userId)?.role ?? null;
const ROLE_LABEL = { owner: 'Owner', admin: 'Admin', member: 'Member' };

/** The list of my communities, and a way to start one. */
/** The list of communities. Opening it also fetches the current list, in case an event was missed. */
function openCommunities({ refresh = true } = {}) {
  if (refresh) loadCommunities().catch(() => {});
  const title = h('input', { class: 'input', id: 'community-title', placeholder: 'Community name, e.g. Hill Runners', maxlength: '64' });
  const go = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'community-create' }, icon('plus'), 'Create community');
  go.addEventListener('click', async () => {
    const name = title.value.trim();
    if (!name) { title.focus(); return; }
    go.disabled = true;
    try {
      const { community } = await api('/api/communities', { method: 'POST', body: { title: name } });
      state.communities.set(community.id, community);
      openCommunity(community.id);
    } catch (e) { toast(e.message); go.disabled = false; }
  });
  const rows = [...state.communities.values()].map((k) => h('button', { class: 'member community-row', type: 'button', dataset: { id: k.id }, onclick: () => openCommunity(k.id) },
    h('span', { class: 'pillar-icon small' }, icon('users')),
    h('div', { class: 'member-main' },
      h('strong', {}, k.title),
      h('span', {}, `${k.members.length} ${k.members.length === 1 ? 'member' : 'members'} · ${k.conversation_ids.length} ${k.conversation_ids.length === 1 ? 'conversation' : 'conversations'} · ${ROLE_LABEL[roleOf(k)] ?? ''}`))));
  openDrawer('Communities', [
    h('p', { class: 'fine' }, 'A community gathers people with its groups and channels. Everything inside stays end-to-end encrypted with MLS; the server keeps only who belongs and who may post in channels.'),
    ...(rows.length ? rows : [h('p', { class: 'muted' }, 'You are not in any community yet.')]),
    h('div', { class: 'actions' }, title, go),
  ]);
}

/** One community: its conversations, its members and what my role lets me do. */
function openCommunity(id) {
  const k = state.communities.get(id);
  if (!k) { openCommunities(); return; }
  const mine = roleOf(k);
  const admin = mine === 'owner' || mine === 'admin';
  const convRows = k.conversation_ids.map((cid) => {
    const c = state.conversations.get(cid);
    if (!c) return null;
    return h('button', { class: 'member', type: 'button', dataset: { cid }, onclick: () => { closeDrawer(); openConversation(cid); } },
      h('span', { class: 'pillar-icon small' }, icon(c.broadcast ? 'megaphone' : 'users')),
      h('div', { class: 'member-main' }, h('strong', {}, c.title), h('span', {}, `${c.broadcast ? 'Channel' : 'Group'} · ${c.members.length} members`)));
  }).filter(Boolean);
  const memberRow = (m) => {
    const act = (label, run, danger = false) => h('button', { class: `btn ${danger ? 'btn-danger' : 'btn-ghost'} btn-small`, type: 'button', onclick: async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      try { if (await run() === false) b.disabled = false; } catch (err) { toast(err.message); b.disabled = false; }
    } }, label);
    const isMe = m.id === me.id;
    const buttons = [];
    if (mine === 'owner' && m.role !== 'owner') {
      buttons.push(act(m.role === 'admin' ? 'Make member' : 'Make admin', () => setCommunityRole(k, m, m.role === 'admin' ? 'member' : 'admin')));
    }
    if (!isMe && m.role !== 'owner' && admin && (m.role === 'member' || mine === 'owner')) {
      buttons.push(act('Remove', async () => {
        if (!confirm(`Remove ${m.display_name} from ${k.title}? They leave all of its groups and channels.`)) return false;
        await api(`/api/communities/${k.id}/remove`, { method: 'POST', body: { username: m.username } });
      }, true));
    }
    return h('div', { class: 'member', dataset: { username: m.username } },
      avatar(m.username, m.display_name, 'sm', m.id, state.online.has(m.id)),
      h('div', { class: 'member-main' }, h('strong', {}, `${m.display_name}${isMe ? ' (you)' : ''}`), h('span', {}, `@${m.username} · ${ROLE_LABEL[m.role] ?? m.role}`)),
      ...buttons);
  };
  const actions = h('div', { class: 'actions' },
    admin ? h('button', { class: 'btn btn-ghost', type: 'button', id: 'community-new-channel', onclick: () => openNewCommunityConversation(k, true) }, icon('megaphone'), 'New channel') : null,
    admin ? h('button', { class: 'btn btn-ghost', type: 'button', id: 'community-new-group', onclick: () => openNewCommunityConversation(k, false) }, icon('users'), 'New group') : null,
    admin ? h('button', { class: 'btn btn-ghost', type: 'button', id: 'community-add', onclick: () => openAddToCommunity(k) }, icon('plus'), 'Add people') : null,
    mine !== 'owner' ? h('button', { class: 'btn btn-danger', type: 'button', id: 'community-leave', onclick: async () => {
      if (!confirm(`Leave ${k.title}? You leave all of its groups and channels.`)) return;
      try { await api(`/api/communities/${k.id}/remove`, { method: 'POST', body: { username: me.username } }); } catch (err) { toast(err.message); }
    } }, icon('door'), 'Leave community') : null);
  openDrawer(k.title, [
    h('p', { class: 'fine' }, `${ROLE_LABEL[mine] ?? ''} · ${k.members.length} ${k.members.length === 1 ? 'member' : 'members'}. Channels are read by everyone in them and written by the owner and admins; each member's browser enforces that against the MLS sender.`),
    h('h3', { class: 'drawer-sub' }, 'Groups and channels'),
    ...(convRows.length ? convRows : [h('p', { class: 'muted' }, admin ? 'No conversations yet. Start a channel for announcements, or a group.' : 'You are not in any of its conversations yet.')]),
    h('h3', { class: 'drawer-sub' }, 'Members'),
    ...k.members.map(memberRow),
    actions,
  ]);
  state.openCommunity = id;
}

async function setCommunityRole(k, m, role) {
  await api(`/api/communities/${k.id}/roles`, { method: 'POST', body: { username: m.username, role } });
}

/** Add people to the community, then to each of its channels this browser can commit to. */
function openAddToCommunity(k) {
  openModal(`Add people to ${k.title}`, [
    h('p', { class: 'muted' }, 'They join the community and its channels. Groups inside it stay as they are; add them there if you want.'),
    ...peoplePicker({
      exclude: k.members.map((m) => m.id),
      cta: 'Add to community',
      onDone: async (users) => {
        await vetRecipients(users);
        const { community } = await api(`/api/communities/${k.id}/members`, { method: 'POST', body: { usernames: users.map((u) => u.username) } });
        state.communities.set(community.id, community);
        let failed = 0;
        for (const cid of community.conversation_ids) {
          const c = state.conversations.get(cid);
          if (!c?.broadcast || c.protocol !== 'mls') continue;
          const fresh = users.filter((u) => !c.members.some((m) => m.id === u.id));
          if (!fresh.length) continue;
          try { await rotate(c, fresh); } catch (e) { failed++; console.warn('channel add failed', cid, e); }
        }
        toast(failed ? `Added to the community; ${failed} channel(s) could not be updated yet.` : `Added ${users.length} ${users.length === 1 ? 'person' : 'people'}`, failed ? undefined : 'ok');
        if (state.openCommunity === k.id || els.drawerTitle.textContent === k.title) openCommunity(k.id);
      },
    }),
  ]);
}

/** A channel takes every member of the community; a group takes the people picked. */
function openNewCommunityConversation(k, broadcast) {
  const title = h('input', { class: 'input', id: 'community-conv-title', placeholder: broadcast ? 'Channel name, e.g. Announcements' : 'Group name', maxlength: '64' });
  const others = k.members.filter((m) => m.id !== me.id);
  const boxes = others.map((m) => h('label', { class: 'check-row' }, h('input', { type: 'checkbox', value: m.username, checked: broadcast }), ` ${m.display_name} (@${m.username})`));
  const go = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'community-conv-create' }, icon(broadcast ? 'megaphone' : 'users'), broadcast ? 'Create channel' : 'Create group');
  go.addEventListener('click', async () => {
    const name = title.value.trim();
    const picked = boxes.filter((b) => b.querySelector('input').checked).map((b) => b.querySelector('input').value);
    if (!name) { title.focus(); return; }
    if (!picked.length) { toast('Pick at least one person.'); return; }
    if (!state.mls) { toast('Community conversations need MLS on this device.'); return; }
    go.disabled = true;
    try {
      const users = others.filter((m) => picked.includes(m.username));
      await vetRecipients(users);
      const { conversation } = await Mls.create('group', picked, name, { id: k.id, broadcast });
      upsert(conversation);
      sealAfterCommit(conversation);
      closeModal();
      closeDrawer();
      renderList();
      await openConversation(conversation.id);
      loadCommunities().catch(() => {});
    } catch (e) { toast(e.message); go.disabled = false; }
  });
  openModal(broadcast ? `New channel in ${k.title}` : `New group in ${k.title}`, [
    h('p', { class: 'muted' }, broadcast
      ? 'Everyone in the channel reads it; only the owner and admins post. People added to the community later join its channels.'
      : 'Everyone in the group can post. Only members of the community can be in it.'),
    title,
    others.length ? h('div', { class: 'check-list' }, ...boxes) : h('p', { class: 'muted' }, 'Add people to the community first.'),
    go,
  ]);
}

/* -------------------------------------------------------------------------- */
/* Drawers: key details, settings, entropy                                     */
/* -------------------------------------------------------------------------- */

function openDrawer(title, children) {
  state.openCommunity = null;
  els.drawerTitle.textContent = title;
  // Skip absent sections as h() does; replaceChildren would print them as "null".
  els.drawerBody.replaceChildren(...children.filter((x) => x != null && x !== false));
  // A fresh drawer starts at the top; a redraw of the open one keeps the reader's place.
  if (!els.drawer.classList.contains('open')) els.drawerBody.scrollTop = 0;
  els.drawer.classList.add('open');
  els.drawer.setAttribute('aria-hidden', 'false');
  els.scrim.hidden = false;
  els.drawerClose.focus();
}

function closeDrawer() {
  flushDoc();
  state.openCommunity = null;
  state.openThread = null;
  els.drawer.classList.remove('open');
  els.drawer.setAttribute('aria-hidden', 'true');
  els.scrim.hidden = true;
}

const step = (n, title, text) => h('div', { class: 'flow-step' }, h('span', { class: 'flow-num' }, String(n)), h('div', {}, h('strong', {}, title), h('span', {}, text)));
const kv = (pairs) => h('dl', { class: 'kv' }, ...pairs.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));

async function receiptFor(serial) {
  if (!state.receipts.has(serial)) {
    state.receipts.set(serial, (async () => {
      const { batch } = await api(`/api/ledger/${serial}`);
      return { batch, valid: await C.verifyRandomOrg(batch.random, batch.signature) };
    })());
  }
  return state.receipts.get(serial);
}

function memberRow(m) {
  if (m.remote) {
    const host = m.username.split('@')[1];
    return h('div', { class: 'member' },
      avatar(m.username, m.display_name, 'sm', null, false),
      h('div', { class: 'member-main' },
        h('strong', {}, `${m.display_name} · ${m.username}`),
        h('span', { class: 'safety' }, C.safetyNumber(C.unb64(m.sign_public), C.unb64(m.box_public))),
        !m.verified && m.verifyError ? h('span', { class: 'fine warn' }, m.verifyError) : null),
      h('span', { class: `log-badge ${m.verified ? 'ok' : 'bad'}`, title: m.verified ? `Keys proven against ${host}'s transparency log` : (m.verifyError ?? `Not yet checked against ${host}'s transparency log`) },
        icon(m.verified ? 'tree' : 'alert'), m.verified ? host : '!'));
  }
  const logged = state.trust.keys.get(m.id)?.at(-1);
  const inLog = logged && logged.box === m.box_public && logged.sign === m.sign_public;
  return h('div', { class: 'member' },
    avatar(m.username, m.display_name, 'sm', m.id, state.online.has(m.id)),
    h('div', { class: 'member-main' },
      h('strong', {}, m.id === me.id ? `${m.display_name} (you)` : m.display_name),
      h('span', { class: 'safety' }, C.safetyNumber(C.unb64(m.sign_public), C.unb64(m.box_public)))),
    h('span', { class: `log-badge ${inLog ? 'ok' : 'bad'}`, title: inLog ? `Keys are in the transparency log (entry #${logged.index})` : 'Keys not verified against the log' },
      icon(inLog ? 'tree' : 'alert'), inLog ? `#${logged.index}` : '!'));
}

/** Plain words for an MLS ciphersuite name. */
function describeSuite(name) {
  if (!name) return '';
  const kem = name.includes('MLKEM768X25519') ? 'hybrid ML-KEM-768 + X25519 (X-Wing)' : name.includes('DHKEMX25519') ? 'X25519 only, no post-quantum protection' : 'unknown';
  const aead = name.includes('AES256GCM') ? 'AES-256-GCM' : name.includes('AES128GCM') ? 'AES-128-GCM' : name.includes('CHACHA20') ? 'ChaCha20-Poly1305' : 'unknown';
  return `Key establishment is ${kem}, AEAD ${aead}, signatures Ed25519.`;
}

function openMlsDrawer(c, reaudited = false) {
  const inTree = state.mls && Mls.haveGroup(c);
  const leaves = inTree ? Mls.membersOf(c) : [];
  const stale = c.stale_devices ?? [];
  const mine = Mls.deviceInfo();
  const suite = inTree ? Mls.suiteOf(c) : null;
  const suiteState = suite ? Mls.suiteStatus(suite) : null;
  const policy = Mls.policyInfo();
  // The conversation the group is bound to inside MLS (null: made before bindings).
  let binding = null;
  try { binding = inTree ? Mls.bindingOf(c.group_id) : null; } catch { /* refused by checkGroupPin already */ }
  const canRebind = inTree && !binding && !c.origin_host;
  // Each leaf's signature key is compared with the device binding the transparency log
  // holds for that account. A leaf the log never saw means the server, or someone with
  // the account's identity key, slipped a device into the tree without logging it.
  const logged = (user, deviceId, signatureKey) => {
    if (!user || !state.trust.bound) return null;
    const bound = (state.trust.bound.get(user.id) ?? []).find((d) => d.deviceId === deviceId);
    if (!bound) return { ok: false, text: 'not in the transparency log' };
    if (bound.mlsSign !== signatureKey) return { ok: false, text: 'signature key differs from the log' };
    return { ok: true, text: `log #${bound.index}${bound.revoked != null ? ` · revoked at #${bound.revoked}` : ''}` };
  };
  const leafRow = (l) => {
    const [username, deviceId] = l.identity.split('/');
    const remote = c.members.find((m) => m.remote && m.devices?.includes(deviceId));
    const user = remote ?? [...state.users.values()].find((u) => !u.remote && u.username === username);
    const bad = stale.find((d) => d.device_id === deviceId);
    const isMe = mine && deviceId === mine.device_id;
    // A remote device was proven against its owner's own log when that server looked it up.
    const inLog = remote
      ? { ok: !!remote.verified, text: remote.verified ? `proven by ${remote.username.split('@')[1]}'s log` : 'not yet checked against its home log' }
      : logged(user, deviceId, l.signatureKey);
    const fp = C.hex(C.unb64(l.signatureKey)).slice(0, 16);
    return h('div', { class: `member${bad ? ' stale' : ''}${inLog && !inLog.ok ? ' unlogged' : ''}` },
      h('span', { class: 'pillar-icon small' }, icon(bad || (inLog && !inLog.ok) ? 'alert' : 'key')),
      h('div', { class: 'member-main' },
        h('strong', {}, `${user?.display_name ?? username}${isMe ? ' (this device)' : ''}`),
        h('span', {}, `leaf #${l.index} · device ${deviceId.slice(0, 8)} · ed25519 ${fp}…${bad ? (bad.reason === 'revoked' ? ' · revoked, waiting to be removed' : ' · owner left, waiting to be removed') : ''}`),
        inLog ? h('span', { class: `fine${inLog.ok ? '' : ' warn'}` }, inLog.ok ? `Transparency ${inLog.text}` : `Transparency: ${inLog.text}`) : null));
  };
  const actions = h('div', { class: 'actions' },
    h('button', {
      class: 'btn btn-ghost', type: 'button', disabled: !inTree,
      onclick: async (e) => {
        e.currentTarget.disabled = true;
        try { await rotate(c); toast(stale.length ? 'Stale devices removed; new epoch' : 'Fresh leaf keys; new epoch', 'ok'); openKeyDrawer(); } catch (err) { toast(err.message); }
      },
    }, icon('rotate'), stale.length ? 'Remove stale devices' : 'Rotate my keys'),
    inTree && (suiteState !== 'preferred' || canRebind) ? h('button', {
      class: 'btn btn-ghost', id: 'rekey-mls', type: 'button',
      onclick: async (e) => {
        if (!confirm('Re-key this conversation onto a fresh group on the preferred ciphersuite, bound to this conversation? Everyone gets a fresh group; one device per member must have signed in since.')) return;
        e.currentTarget.disabled = true;
        try { const conversation = await rekey(c); await refreshConversation(conversation.id); toast('Re-keyed onto a fresh group.', 'ok'); openKeyDrawer(); } catch (err) { toast(err.message); e.currentTarget.disabled = false; }
      },
    }, icon('shield'), suiteState !== 'preferred' ? 'Re-key to preferred suite' : 'Re-key to bind it') : null,
    c.kind === 'group' ? h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { closeDrawer(); openAddPeople(c); } }, icon('plus'), 'Add people') : null,
    c.kind === 'group' ? h('button', {
      class: 'btn btn-danger', type: 'button',
      onclick: async () => {
        if (!confirm(`Leave ${c.title}? The others will remove your devices from the tree.`)) return;
        try { await api(`/api/conversations/${c.id}/leave`, { method: 'POST', body: {} }); closeDrawer(); removeConversation(c.id); } catch (err) { toast(err.message); }
      },
    }, icon('door'), 'Leave group') : null);

  // A leaf the last audit did not know about is usually a device logged since that audit
  // ran. Audit once more before calling it unlogged; if it is still missing, it stays red.
  const leafRows = leaves.map(leafRow);
  if (!reaudited && leafRows.some((r) => r.classList.contains('unlogged'))) {
    runAudit().then(() => { if (els.drawer.classList.contains('open') && current()?.id === c.id) openMlsDrawer(c, true); });
  }

  openDrawer(c.kind === 'group' ? c.title : 'MLS group', [
    h('div', { class: 'fp' },
      h('div', { class: 'fp-label' }, `MLS group · epoch ${c.current_epoch}`),
      h('div', { class: 'fp-value' }, inTree ? C.hex(Mls.exportSecret(c, 'ams:fingerprint', 8)).replace(/(.{4})/g, '$1 ').trim() : 'not joined'),
      h('div', { class: 'fp-hint' }, 'Exported from the group epoch secret in your browser. Everyone in the same epoch sees the same value; the server never has it.'),
      h('div', { class: 'fp-hint' }, c.sealed
        ? `Sealed sender is on for this epoch: messages are posted with no session, and the server stores which group they belong to, not who wrote them. Delivery key ${inTree ? C.hex(C.blake2b(Mls.exportSecret(c, 'ams:sealed-sender:v1', 32), 8)) : '?'} (hash; compare with another member).`
        : 'Sealed sender turns on with the first message of this epoch, when a member registers its delivery key.')),
    h('div', { class: `source-card${suiteState && suiteState !== 'preferred' ? ' local' : ''}` },
      h('span', { class: 'pillar-icon' }, icon(suiteState === 'deprecated' || suiteState === 'unknown' ? 'alert' : 'shield')),
      h('div', {},
        h('strong', {}, suite ?? mine?.suite ?? 'MLS'),
        h('span', {}, `RFC 9420 via OpenMLS. ${describeSuite(suite ?? mine?.suite)} Every message is encrypted under a key used once.`),
        h('span', { class: `receipt-status${suiteState === 'preferred' ? ' ok-text' : suiteState ? ' bad-text' : ''}`, id: 'suite-status' },
          suiteState === 'preferred' ? `Preferred by this server's signed ciphersuite policy (version ${policy?.version ?? 0}).`
            : suiteState === 'allowed' ? 'Still allowed by the ciphersuite policy, but no longer preferred. Re-key to move.'
              : suiteState === 'deprecated' ? 'Deprecated by the ciphersuite policy. The next message re-keys the group onto the preferred suite.'
                : suiteState === 'unknown' ? 'Not in the ciphersuite policy. The next message re-keys the group onto the preferred suite.'
                  : 'Join the group to see which suite it runs on.'),
        policy?.problem ? h('span', { class: 'fine warn' }, policy.problem) : null,
        inTree ? h('span', { class: `fine${binding ? '' : ' warn'}`, id: 'group-binding' }, binding
          ? `Bound inside MLS to conversation ${binding.uid.slice(0, 8)}… on ${binding.host || 'this server'}: no device accepts this group under another conversation.`
          : `Not bound to this conversation inside MLS (made before bindings), so which conversation it shows under rests on this device's first sighting.${canRebind ? ' Re-key to bind it.' : ''}`) : null)),
    h('div', { class: 'section-title' }, `Devices in the tree · ${leaves.length}`),
    h('div', { class: 'members' }, ...(leaves.length ? leafRows : [h('span', { class: 'fine' }, 'This device has not joined the group.')])),
    stale.length ? h('p', { class: 'fine warn' }, `${stale.length} stale device${stale.length === 1 ? '' : 's'} must be removed before anyone can send.`) : null,
    h('div', { class: 'section-title' }, `Members · ${c.members.length}`),
    h('div', { class: 'members' }, ...c.members.map(memberRow)),
    h('p', { class: 'fine' }, 'Compare safety numbers in person or over a call to rule out a key swap. The badge shows where each key sits in the transparency log; device keys are logged there too.'),
    actions,
    h('div', { class: 'section-title' }, 'How this conversation is protected'),
    h('div', { class: 'flow' },
      step(1, 'Devices, not accounts', 'Each device has its own MLS signature key, bound to the account key and recorded in the transparency log.'),
      step(2, 'Hybrid key establishment', 'Joining uses an ML-KEM-768 + X25519 key package, so a recording of the traffic stays sealed even against a future quantum computer.'),
      step(3, 'A key per message', 'The sender ratchet derives a fresh AES-128-GCM key for every message and deletes it after use (forward secrecy).'),
      step(4, 'Commits heal', 'Adding, removing or rotating a leaf starts a new epoch that a past compromise cannot follow (post-compromise security).'),
      step(5, 'Stale leaves are blocked', 'A revoked device, or one whose owner left, blocks sending until a member commits its removal. The server only sees opaque MLS messages.')),
  ]);
}

function openKeyDrawer() {
  const c = current();
  if (!c) return;
  if (c.protocol === 'mls') return openMlsDrawer(c);
  const info = epochInfo(c);
  const key = epochKey(c, c.current_epoch);
  const noise = info?.source === NOISE;

  const receipt = h('div', { class: `source-card${noise ? '' : ' local'}` },
    h('span', { class: 'pillar-icon' }, icon(noise ? 'cloud' : 'cpu')),
    h('div', {},
      h('strong', {}, noise ? `Seeded by random.org batch #${info.entropy_serial}, chunk ${info.entropy_index}` : info?.source && info.source !== 'local' ? `Mixed with ${info.source} noise` : 'Seeded by local randomness'),
      h('span', { class: 'receipt-status' }, noise
        ? 'Checking random.org\'s signature in your browser…'
        : info?.source && info.source !== 'local'
          ? `${info.source} does not sign its output, so there is no receipt to check. Your browser\'s CSPRNG was mixed in as well.`
          : 'No outside provider was available when this key was made, so your browser\'s CSPRNG supplied all 256 bits.')));

  if (noise) {
    receiptFor(info.entropy_serial).then(({ batch, valid }) => {
      receipt.querySelector('.receipt-status').replaceChildren(
        h('span', { class: valid ? 'ok-text' : 'bad-text' }, icon(valid ? 'shield' : 'alert'), valid ? ' random.org RSA-4096 signature verified in your browser' : ' Signature INVALID'),
        h('br'), `Generated ${batch.completion_time} · `, h('a', { href: `/ledger#batch-${batch.serial}`, target: '_blank' }, 'view in the public ledger'));
    }).catch(() => { receipt.querySelector('.receipt-status').textContent = 'Could not fetch the receipt.'; });
  }

  const actions = h('div', { class: 'actions' },
    h('button', {
      class: 'btn btn-ghost', type: 'button',
      onclick: async (e) => {
        e.currentTarget.disabled = true;
        try { const { verified } = await rotate(c); toast(`Rotated to epoch ${current().current_epoch}${verified ? ' · noise verified' : ''}`, 'ok'); openKeyDrawer(); } catch (err) { toast(err.message); }
      },
    }, icon('rotate'), 'Rotate key now'),
    state.mls ? h('button', {
      class: 'btn btn-ghost', id: 'migrate-mls', type: 'button',
      onclick: async (e) => {
        if (!confirm('Move this conversation onto MLS? Everyone needs a device that has signed in since. Old messages stay readable; new ones get a fresh key each, hybrid post-quantum key exchange and sealed sender.')) return;
        e.currentTarget.disabled = true;
        try {
          const conversation = await rekey(c);
          await refreshConversation(conversation.id);
          toast('Moved onto MLS. New messages use the group ratchet.', 'ok');
          openKeyDrawer();
        } catch (err) { toast(err.message); e.currentTarget.disabled = false; }
      },
    }, icon('shield'), 'Upgrade to MLS') : null,
    c.kind === 'group' ? h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { closeDrawer(); openAddPeople(c); } }, icon('plus'), 'Add people') : null,
    c.kind === 'group' ? h('button', {
      class: 'btn btn-danger', type: 'button',
      onclick: async () => {
        if (!confirm(`Leave ${c.title}? The others will rotate to a key you never had.`)) return;
        try { await api(`/api/conversations/${c.id}/leave`, { method: 'POST', body: {} }); closeDrawer(); removeConversation(c.id); } catch (err) { toast(err.message); }
      },
    }, icon('door'), 'Leave group') : null);

  openDrawer(c.kind === 'group' ? c.title : 'Conversation key', [
    h('div', { class: 'fp' },
      h('div', { class: 'fp-label' }, `Key fingerprint · epoch ${c.current_epoch}`),
      h('div', { class: 'fp-value' }, key ? fpFormat(C.fingerprint(key)) : 'locked'),
      h('div', { class: 'fp-hint' }, 'Computed in your browser. Every member sees the same value; the server cannot, because it never has the key.')),
    receipt,
    h('div', { class: 'section-title' }, `Members · ${c.members.length}`),
    h('div', { class: 'members' }, ...c.members.map(memberRow)),
    h('p', { class: 'fine' }, 'Compare safety numbers in person or over a call to rule out a key swap. The badge shows each key\'s entry in the transparency log.'),
    actions,
    h('div', { class: 'section-title' }, 'How this conversation is protected'),
    h('div', { class: 'flow' },
      step(1, 'Draw signed noise', 'Your browser verified random.org\'s RSA signature on 32 bytes of atmospheric noise before using them.'),
      step(2, 'Mix with local randomness', 'BLAKE2b(noise ‖ 32 bytes from your CSPRNG). Even someone who knows the noise cannot know the key.'),
      step(3, 'Seal to each member', 'crypto_box_seal to every member\'s X25519 key, after checking it against the transparency log.'),
      step(4, 'Encrypt, pad & sign', 'XChaCha20-Poly1305 over a padded payload, signed with Ed25519. The server verifies the signature and stores ciphertext.'),
      step(5, 'Rotate', 'New epochs on schedule and whenever membership changes, so leavers and newcomers only see their own window.')),
    h('div', { class: 'section-title' }, 'Epochs you hold'),
    kv(c.keys.map((k) => [`Epoch ${k.epoch}`, `${k.source === NOISE ? `random.org #${k.entropy_serial}/${k.entropy_index}` : 'local'} · ${dateTimeFmt.format(new Date(`${k.created_at}Z`.replace(' ', 'T')))}`])),
  ]);
}

function aiToggle() {
  const box = h('input', { type: 'checkbox', id: 'ai-toggle', checked: Ai.enabled(), disabled: true, onchange: (e) => {
    Ai.setEnabled(e.target.checked);
    toast(e.target.checked ? 'On-device AI on. The model loads the first time you search.' : 'On-device AI off.', 'ok');
  } });
  const note = h('span', {}, 'Checking what this server offers…');
  Ai.available().then((features) => {
    box.disabled = !features?.embed;
    note.textContent = features?.embed
      ? 'Search also finds messages close in meaning to what you type. A small language model (about 50 MB, downloaded once from this server) runs in this browser, on the GPU when it can. Your messages, queries and the model\'s output never leave the device.'
      : 'This server has no on-device models installed. An operator adds them with bin/ams ai:fetch.';
  });
  return h('label', { class: 'toggle-row' }, box, h('div', { class: 'member-main' }, h('strong', {}, 'Search by meaning'), note));
}

async function openSettings() {
  const safety = C.safetyNumber(state.identity.signPublic, state.identity.boxPublic);
  const passkeyList = h('div', { class: 'members' }, h('span', { class: 'fine' }, 'Loading…'));
  const recoveryBox = h('div', { class: 'members' }, h('span', { class: 'fine' }, 'Loading…'));
  const deviceList = h('div', { class: 'members' }, h('span', { class: 'fine' }, 'Loading…'));
  const addPasskey = h('button', { class: 'btn btn-ghost btn-block', type: 'button', onclick: registerPasskey }, icon('passkey'), 'Add a passkey');
  if (!Passkeys.supported()) { addPasskey.disabled = true; addPasskey.lastChild.textContent = 'Passkeys are not supported in this browser'; }

  openDrawer('Settings', [
    h('div', { class: 'fp' },
      h('div', { class: 'fp-label' }, 'Your safety number'),
      h('div', { class: 'fp-value safety-big' }, safety),
      h('div', { class: 'fp-hint' }, 'Derived from your public keys. Friends can compare it with what they see for you.')),
    h('div', { class: 'section-title' }, 'Passkeys'),
    passkeyList,
    addPasskey,
    h('p', { class: 'fine' }, 'With the WebAuthn PRF extension, a passkey both signs you in and unlocks your end-to-end keys - no password needed.'),
    h('div', { class: 'section-title' }, 'Recovery'),
    recoveryBox,
    h('div', { class: 'section-title' }, 'Backup'),
    backupBox(),
    h('div', { class: 'section-title' }, 'Devices'),
    deviceList,
    h('p', { class: 'fine' }, 'Each device holds its own MLS signature key, bound to your account key and recorded in the transparency log. A device you do not recognise means someone holds your identity key: revoke it and change your password.'),
    h('div', { class: 'section-title' }, 'Key transparency'),
    h('div', { class: `source-card${state.trust.ok ? '' : ' local'}` },
      h('span', { class: 'pillar-icon' }, icon(state.trust.ok ? 'tree' : 'alert')),
      h('div', {},
        h('strong', {}, state.trust.ok ? `All keys verified · log size ${state.trust.size}` : state.trust.problems.length ? 'Problems found' : 'Changes to your account'),
        h('span', {}, state.trust.ok
          ? `The signed tree head is consistent with what this browser saw before, every key you encrypt to is in the log, and ${state.trust.scan?.complete ? 'every log entry naming you is one you expect' : `${state.trust.scan?.scanned ?? 0} of ${state.trust.size} entries have been checked for ones naming you`}.`
          : [...state.trust.problems, ...(state.trust.notices ?? [])].join(' ')))),
    (state.trust.notices?.length ?? 0) > 0 && !state.trust.problems.length
      ? h('div', { class: 'actions' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { acknowledgeNotices(me.id); runAudit().then(openSettings); } }, icon('check'), 'I made these changes'))
      : null,
    h('div', { class: 'actions' },
      h('a', { class: 'btn btn-ghost', href: '/transparency', target: '_blank' }, icon('tree'), 'Transparency log'),
      h('a', { class: 'btn btn-ghost', href: '/ledger', target: '_blank' }, icon('ledger'), 'Entropy ledger')),
    h('div', { class: 'section-title' }, 'Traffic'),
    h('label', { class: 'toggle-row' },
      h('input', { type: 'checkbox', id: 'cover-toggle', checked: Cover.enabled(), onchange: (e) => { Cover.setEnabled(e.target.checked); toast(e.target.checked ? 'Cover traffic on for this browser.' : 'Cover traffic off.', 'ok'); } }),
      h('div', { class: 'member-main' },
        h('strong', {}, 'Send cover traffic'),
        h('span', {}, 'This browser sends empty messages on a random schedule, and a few more after real ones. The server cannot tell them apart, so it learns less about when you talk. It still sees which conversations they land in, and every one is a stored row.'))),
    h('label', { class: 'toggle-row' },
      h('select', { id: 'relay-select', disabled: !Relay.relays().length, onchange: (e) => { Relay.choose(e.target.value || null); toast(e.target.value ? `Sealed posts now go through ${e.target.value}.` : 'Sealed posts go straight to the server.', 'ok'); } },
        h('option', { value: '' }, 'Directly to this server'),
        ...Relay.relays().map((u) => h('option', { value: u, selected: Relay.chosen() === u }, u))),
      h('div', { class: 'member-main' },
        h('strong', {}, 'Privacy relay for sealed posts'),
        h('span', {}, Relay.problem() ? Relay.problem()
          : Relay.relays().length ? 'Messages in MLS conversations are posted without a session. Through a relay the server does not see this browser\'s address either, and the relay sees neither the conversation nor the answer. The relay still sees your address and this server\'s.'
            : 'This server lists no relays. An operator adds them with RELAY_URLS.'))),
    h('label', { class: 'toggle-row' },
      h('input', { type: 'checkbox', id: 'call-relay-toggle', checked: Calls.relayOnly(), onchange: (e) => { Calls.setRelayOnly(e.target.checked); toast(e.target.checked ? 'Calls go through the relay when this server has one.' : 'Calls connect directly when they can.', 'ok'); } }),
      h('div', { class: 'member-main' },
        h('strong', {}, 'Hide my address in calls'),
        h('span', {}, 'Calls connect browser to browser, so the other side learns your IP address. With this on, media goes through this server\'s TURN relay instead, which sees only encrypted media. It has no effect if the server runs no relay.'))),
    h('div', { class: 'section-title' }, 'On-device AI'),
    aiToggle(),
    h('div', { class: 'section-title' }, 'Your public keys'),
    kv([['X25519', C.b64(state.identity.boxPublic)], ['Ed25519', C.b64(state.identity.signPublic)]]),
  ]);

  try {
    const { passkeys } = await api('/api/passkeys');
    renderPasskeys(passkeyList, passkeys);
  } catch (e) { passkeyList.replaceChildren(h('span', { class: 'fine' }, e.message)); }
  renderDevices(deviceList).catch((e) => deviceList.replaceChildren(h('span', { class: 'fine' }, e.message)));
  api('/api/account/recovery').then(({ recovery }) => renderRecovery(recoveryBox, recovery)).catch((e) => recoveryBox.replaceChildren(h('span', { class: 'fine' }, e.message)));
}

function renderRecovery(box, recovery) {
  const when = recovery.created_at ? dateTimeFmt.format(new Date(`${recovery.created_at}Z`.replace(' ', 'T'))) : null;
  box.replaceChildren(
    h('div', { class: 'member', id: 'recovery-status' },
      h('span', { class: 'pillar-icon small' }, icon('key')),
      h('div', { class: 'member-main' },
        h('strong', {}, recovery.enabled ? 'Recovery code set up' : 'No recovery code'),
        h('span', {}, recovery.enabled ? `Created ${when}. Anyone holding the code can reset your password and read your messages; keep it offline.` : 'Without one, a forgotten password means the messages are gone. The code wraps your keys here in the browser; the server cannot use it.')),
      recovery.enabled ? h('button', {
        class: 'icon-btn', type: 'button', title: 'Remove the recovery code', id: 'recovery-remove',
        onclick: async () => {
          if (!confirm('Remove the recovery code? A forgotten password can then not be reset.')) return;
          try { const { recovery: r } = await api('/api/account/recovery/delete', { method: 'POST', body: {} }); renderRecovery(box, r); toast('Recovery code removed.', 'ok'); } catch (e) { toast(e.message); }
        },
      }, icon('trash')) : null),
    h('button', { class: 'btn btn-ghost btn-block', type: 'button', id: 'recovery-create', onclick: () => createRecoveryCode(box) }, icon('key'), recovery.enabled ? 'Replace the recovery code' : 'Create a recovery code'),
  );
}

/** Make a code, wrap the identity under it, store the wrapped copy, and show the code exactly once. */
async function createRecoveryCode(box) {
  const code = C.newRecoveryCode();
  const rk = C.recoveryKeys(code);
  try {
    const { recovery } = await api('/api/account/recovery', {
      method: 'POST',
      body: {
        recovery_auth: C.b64(rk.auth),
        wrapped_identity: C.b64(C.sealIdentity(state.identity.boxSecret, state.identity.signSecret, rk.wrap, C.recoveryContext(me.username))),
      },
    });
    renderRecovery(box, recovery);
  } catch (e) { toast(e.message); return; }
  const text = C.formatRecoveryCode(code);
  openModal('Your recovery code', [
    h('p', { class: 'muted' }, 'Write it down and keep it away from this device. It is shown once; AMS keeps only an encrypted copy of your keys that this code opens.'),
    h('div', { class: 'fp' }, h('div', { class: 'fp-value', id: 'recovery-code' }, text)),
    h('div', { class: 'modal-actions' },
      h('button', { class: 'btn btn-ghost', type: 'button', onclick: async () => { try { await navigator.clipboard.writeText(text); toast('Copied. Paste it somewhere safe, then clear the clipboard.', 'ok'); } catch { toast('Copy failed; write it down instead.'); } } }, 'Copy'),
      h('button', { class: 'btn btn-primary', type: 'button', id: 'recovery-saved', onclick: closeModal }, 'I have written it down')),
  ]);
}

async function renderDevices(container) {
  const { devices } = await api('/api/devices');
  const mine = Mls.deviceInfo()?.device_id;
  if (!devices.length) { container.replaceChildren(h('span', { class: 'fine' }, state.mls ? 'No devices.' : 'MLS is unavailable in this browser.')); return; }
  container.replaceChildren(...devices.map((d) => {
    const current = d.device_id === mine;
    const seen = d.last_seen_at ? dateTimeFmt.format(new Date(`${d.last_seen_at}Z`.replace(' ', 'T'))) : 'never';
    return h('div', { class: 'member' },
      h('span', { class: 'pillar-icon small' }, icon('key')),
      h('div', { class: 'member-main' },
        h('strong', {}, d.label + (current ? ' (this one)' : '')),
        h('span', {}, `${d.device_id.slice(0, 8)} · last seen ${seen} · ${d.packages ?? 0} key packages`)),
      h('button', {
        class: 'icon-btn', type: 'button', title: current ? 'Revoke this device and leave its groups' : 'Revoke device',
        onclick: async () => {
          if (!confirm(current ? 'Revoke this device? You will drop out of every MLS conversation on this browser.' : `Revoke ${d.label}? It will no longer be able to send or join conversations.`)) return;
          try {
            await Mls.revoke(d.device_id);
            noteRevokedHere(me.id, d.device_id);
            if (current) state.mls = false;
            await renderDevices(container);
          } catch (err) { toast(err.message); }
        },
      }, icon('trash')));
  }));
}

function renderPasskeys(container, passkeys) {
  container.replaceChildren(...(passkeys.length ? passkeys.map((p) => h('div', { class: 'member' },
    h('span', { class: 'pillar-icon small' }, icon('passkey')),
    h('div', { class: 'member-main' }, h('strong', {}, p.label), h('span', {}, p.unlocks ? 'Signs in & unlocks keys (PRF)' : 'Sign-in only · password unlocks keys')),
    h('button', {
      class: 'icon-btn', type: 'button', title: 'Remove passkey',
      onclick: async () => { const r = await api(`/api/passkeys/${p.id}/delete`, { method: 'POST', body: {} }); renderPasskeys(container, r.passkeys); },
    }, icon('trash')))) : [h('span', { class: 'fine' }, 'No passkeys yet.')]));
}

async function registerPasskey() {
  try {
    const { options } = await api('/api/passkeys/options', { method: 'POST', body: {} });
    const { payload, prf } = await Passkeys.create(options);
    const wrapped = prf ? C.b64(C.sealIdentity(state.identity.boxSecret, state.identity.signSecret, C.prfWrapKey(prf), C.passkeyContext(me.username))) : null;
    const label = `${navigator.platform || 'Device'} · ${new Date().toLocaleDateString()}`;
    await api('/api/passkeys', { method: 'POST', body: { ...payload, label, wrapped_identity: wrapped } });
    toast(prf ? 'Passkey added: it can sign you in and unlock your keys' : 'Passkey added (sign-in only on this device)', 'ok');
    openSettings();
  } catch (e) {
    if (e.name !== 'NotAllowedError') toast(e.message);
  }
}

function openEntropyDrawer() {
  const s = state.entropy;
  const l = state.ledger;
  if (!s) return;
  const live = s.configured && !s.cooling_down && !s.last_error;
  openDrawer('Entropy source', [
    h('div', { class: `source-card${live ? '' : ' local'}` },
      h('span', { class: 'pillar-icon' }, icon(live ? 'cloud' : 'cpu')),
      h('div', {},
        h('strong', {}, live ? 'Signed atmospheric noise is flowing' : s.configured ? 'random.org is unavailable' : 'Local randomness only'),
        h('span', {}, live
          ? 'Each batch arrives signed by random.org. Your browser verifies the signature before mixing a chunk into a key.'
          : s.configured ? 'New keys use your browser\'s CSPRNG until random.org recovers.' : 'Set RANDOMORG_API_KEY to seed keys with signed atmospheric noise.'))),
    h('div', { class: 'section-title' }, 'Public ledger'),
    kv([
      ['Signed batches', number(l?.batches)],
      ['Keys seeded by noise', number(l?.keys_seeded)],
      ['Serial range', l?.first_serial == null ? '—' : `#${l.first_serial} – #${l.last_serial}`],
      ['Gaps in serials', number(l?.missing_serials)],
    ]),
    h('a', { class: 'btn btn-ghost btn-block', href: '/ledger', target: '_blank' }, icon('ledger'), 'Open the entropy ledger'),
    ...(s.providers?.length ? [
      h('div', { class: 'section-title' }, 'Providers'),
      kv(s.providers.map((p) => [
        `${p.name}${p.signed ? ' (signed)' : ' (unsigned)'}`,
        p.cooling_down ? `cooling down after ${p.failures} failure${p.failures === 1 ? '' : 's'}` : p.error ? `last error: ${p.error}` : p.ok_at ? 'healthy' : 'not tried yet',
      ])),
    ] : []),
    h('div', { class: 'section-title' }, 'Pool'),
    kv([
      ['Key seeds ready', number(s.pool_keys)],
      ['Keys from signed noise', number(s.keys_from_noise)],
      ...(s.keys_from_unsigned ? [['Keys from unsigned noise', number(s.keys_from_unsigned)]] : []),
      ['Keys from local randomness', number(s.keys_from_local)],
      ['random.org bits left today', number(s.bits_left)],
      ['random.org requests left', number(s.requests_left)],
      ['Last batch', s.last_serial ? `#${s.last_serial}` : s.last_provider ? `${s.last_provider} (unsigned)` : '—'],
      ...(s.last_error ? [['Last error', s.last_error]] : []),
    ]),
  ]);
}

async function refreshEntropy() {
  try {
    const { entropy, ledger } = await api('/api/entropy');
    state.entropy = entropy;
    state.ledger = ledger;
  } catch { return; }
  const s = state.entropy;
  const live = s.configured && !s.cooling_down && !s.last_error;
  els.pill.className = `entropy-pill ${live ? 'is-noise' : 'is-local'}`;
  els.pill.querySelector('.label').textContent = live ? `Noise · ${s.pool_keys}` : 'Local';
  const stat = (cls, value, label) => h('div', { class: `stat ${cls}` }, h('b', {}, value), h('span', {}, label));
  els.stats.replaceChildren(
    stat('teal', number(state.ledger.keys_seeded), 'keys born from signed noise'),
    stat('indigo', number(state.ledger.batches), 'random.org batches in the ledger'),
    stat('pink', state.trust.size ? `#${state.trust.size}` : '—', 'transparency log size'),
  );
}

/* -------------------------------------------------------------------------- */
/* Unlock & boot                                                               */
/* -------------------------------------------------------------------------- */

async function unlockFlow() {
  els.unlock.hidden = false;
  mountAllNoise(els.unlock);
  els.unlockPasskey.hidden = !Passkeys.supported();
  const fail = (msg) => { els.unlockError.querySelector('span').textContent = msg; els.unlockError.hidden = false; };

  return new Promise((resolve) => {
    els.unlockForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      els.unlockError.hidden = true;
      const button = els.unlockForm.querySelector('button[type="submit"]');
      button.disabled = true;
      button.textContent = 'Deriving keys…';
      await new Promise((r) => setTimeout(r, 30));
      try {
        const { vault } = await api('/api/me');
        let authKey = null;
        const identity = Vault.unlockWithPassword(me, vault, els.unlockForm.elements.password.value, (auth) => { authKey = auth; });
        // The password is right: prove it to the server as well, so this tab can register
        // its device without asking for it again. Unlocking does not depend on it.
        await Reauth.withAuthKey(authKey).catch(() => {});
        resolve(identity);
      } catch {
        fail('That password does not unlock your keys.');
      }
      button.disabled = false;
      button.textContent = 'Unlock';
    });
    els.unlockPasskey.addEventListener('click', async () => {
      try {
        const { options } = await api('/passkeys/login/options', { method: 'POST', body: {} });
        const { payload, prf } = await Passkeys.get(options);
        const result = await api('/passkeys/login', { method: 'POST', body: payload });
        setCsrf(result.csrf);
        if (result.user.id !== me.id) return fail('That passkey belongs to another account.');
        if (!prf || !result.wrapped_identity) return fail('This passkey can sign in but not unlock keys. Use your password.');
        const identity = C.openIdentity(C.unb64(result.wrapped_identity), C.prfWrapKey(prf), C.passkeyContext(me.username));
        Vault.save(me, identity);
        resolve(Vault.load(me.id));
      } catch (err) {
        if (err.name !== 'NotAllowedError') fail(err.message);
      }
    });
  });
}

function wire() {
  els.meAvatar.replaceChildren(avatar(me.username, me.display_name, 'sm'));
  els.composer.addEventListener('submit', (e) => { e.preventDefault(); send(); });
  // Send later: right-click Send (a long press, where the browser maps it to a context
  // menu), or Ctrl/Cmd+Shift+Enter in the composer.
  els.send.addEventListener('contextmenu', (e) => { e.preventDefault(); if (!els.send.disabled) openScheduler(); });
  els.input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.shiftKey && (e.ctrlKey || e.metaKey)) { e.preventDefault(); e.stopImmediatePropagation(); openScheduler(); } });
  els.send.title = 'Send. Right-click, or Ctrl+Shift+Enter, to send later.';
  els.input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); }
  });
  els.input.addEventListener('input', () => { autosize(); updateComposer(); sendTyping(); });
  els.attachBtn.addEventListener('click', () => els.fileInput.click());
  els.micBtn.addEventListener('click', toggleRecording);
  els.pollBtn.addEventListener('click', openPollComposer);
  els.docBtn.addEventListener('click', openDocComposer);
  els.callVoice.addEventListener('click', () => current() && Calls.start(current().id, false));
  els.callVideo.addEventListener('click', () => current() && Calls.start(current().id, true));
  els.timerBtn.addEventListener('click', () => { const c = current(); if (c) openTimerPicker(c); });
  setInterval(sweepExpired, 15000);
  els.fileInput.addEventListener('change', () => attachFile(els.fileInput.files[0]));
  els.thread.addEventListener('dragover', (e) => { e.preventDefault(); els.thread.classList.add('dropping'); });
  els.thread.addEventListener('dragleave', () => els.thread.classList.remove('dropping'));
  els.thread.addEventListener('drop', (e) => { e.preventDefault(); els.thread.classList.remove('dropping'); attachFile(e.dataTransfer.files[0]); });
  els.input.addEventListener('paste', (e) => {
    const file = [...(e.clipboardData?.files ?? [])][0];
    if (file) { e.preventDefault(); attachFile(file); }
  });

  els.messages.addEventListener('scroll', async () => {
    const id = state.activeId;
    if (id === null) return;
    const t = thread(id);
    if (els.messages.scrollTop < 80 && t.hasMore && !t.loading && t.messages.length) {
      await loadHistory(id, t.messages[0].id);
      if (state.activeId === id) renderMessages({ scroll: 'preserve' });
    }
  });

  els.search.addEventListener('input', debounce(runSearch, 150));
  els.search.addEventListener('focus', runSearch);
  els.search.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); els.results.querySelector('.row')?.click(); }
    else if (e.key === 'Escape') { els.search.value = ''; hideResults(); els.search.blur(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); els.results.querySelector('.row')?.focus(); }
  });
  els.results.addEventListener('keydown', (e) => {
    const rows = [...els.results.querySelectorAll('.row')];
    const i = rows.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' && i < rows.length - 1) { e.preventDefault(); rows[i + 1].focus(); }
    if (e.key === 'ArrowUp') { e.preventDefault(); (i > 0 ? rows[i - 1] : els.search).focus(); }
    if (e.key === 'Escape') hideResults();
  });
  document.addEventListener('pointerdown', (e) => { if (!e.target.closest('.search, .search-results')) hideResults(); });

  els.cipherToggle.addEventListener('click', () => setCipher(!state.cipher));
  els.keyChip.addEventListener('click', openKeyDrawer);
  els.pill.addEventListener('click', openEntropyDrawer);
  els.meButton.addEventListener('click', openSettings);
  els.trustBar.addEventListener('click', openSettings);
  els.newGroup.addEventListener('click', openNewGroup);
  els.communitiesBtn.addEventListener('click', openCommunities);
  els.drawerClose.addEventListener('click', closeDrawer);
  els.scrim.addEventListener('click', closeDrawer);
  els.modalClose.addEventListener('click', closeModal);
  els.modal.addEventListener('click', (e) => { if (e.target === els.modal) closeModal(); });
  els.back.addEventListener('click', closeThread);
  els.logout.addEventListener('submit', () => { startSignOut(); Vault.clear(); });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); els.search.focus(); }
    else if (e.altKey && e.key.toLowerCase() === 'c' && state.activeId !== null) { e.preventDefault(); setCipher(!state.cipher); }
    else if (e.key === 'Escape') { if (!els.modal.hidden) closeModal(); else if (els.drawer.classList.contains('open')) closeDrawer(); else if (state.replyTo || state.editing) clearComposerContext(); }
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden && state.activeId !== null) markRead(state.activeId); });
}

(async () => {
  await C.ready();
  mountAllNoise(els.empty);
  state.identity = Vault.load(me.id) ?? await unlockFlow();
  els.unlock.hidden = true;

  if (C.b64(state.identity.boxPublic) !== me.box_public || C.b64(state.identity.signPublic) !== me.sign_public) {
    toast('Warning: the server reports different public keys than the ones you unlocked.');
  }

  Reauth.install();
  wire();
  try { if (localStorage.getItem('ams.cipher') === '1') setCipher(true, false); } catch { /* ignore */ }
  Cover.start({ candidates: coverCandidates, transmit: coverTransmit });
  state.mls = await Mls.init(me, state.identity).catch((e) => { console.warn('MLS init failed', e); return false; });
  Scheduled.init(me, state.identity, sendScheduled);
  Transfers.init(me, state.identity);
  try { state.folder = localStorage.getItem(`ams.folder.${me.id}`) || 'all'; } catch { /* storage unavailable */ }
  Folders.init(state.identity, renderList).catch((e) => console.warn('folders unavailable', e));
  if (state.mls) await drainWelcomes().catch(() => []);
  if (state.mls) await applySync().catch(() => {});
  await Promise.all([loadConversations().catch((e) => toast(e.message)), loadCommunities().catch(() => {}), refreshEntropy(), refreshPresence()]);
  connect();
  runAudit().then(refreshEntropy);
  const match = location.hash.match(/^#c(\d+)$/);
  if (match && state.conversations.has(Number(match[1]))) openConversation(Number(match[1]));

  setInterval(refreshPresence, 20000);
  setInterval(refreshEntropy, 30000);
  setInterval(() => { if (state.activeId === null) renderList(); }, 60000);
})();
