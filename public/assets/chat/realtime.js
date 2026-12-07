// The event stream: incoming messages, typing, read receipts, presence, reconnects, and
// catching up on what my other devices sent while this one was away.
import * as C from '../crypto.js';
import * as Mls from '../mls.js';
import * as Cover from '../cover.js';
import * as Calls from '../calls.js';
import * as DeviceSync from '../device-sync.js';
import * as Folders from '../folders.js';
import { expired } from '../thread-model.js';
import { api } from '../api.js';
import { toast } from '../dom.js';
import { markRead, transmit } from './composer.js';
import { loadCommunities, loadConversations, refreshConversation, removeConversation, renderList } from './conversations.js';
import { closeDrawer } from './drawers.js';
import { addEnvelope, callMembers, callSelf, decode, drainWelcomes, leafName, retryUndecoded } from './envelopes.js';
import { runAudit, welcomeOwnDevice } from './membership.js';
import { els, me, nameOf, rendered, state, thread, userIdByName, userName } from './state.js';
import { renderMessages, syncTypingRow, updatePeerStatus } from './thread.js';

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
  if (msg?.control) { onControl(env, msg, mine); return; }
  if (!msg) { onCoverRow(env, mine); return; }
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

// A reaction, edit or deletion of a message already here: redraw, and let a reaction
// from someone else count as something new to see.
function onControl(env, msg, mine) {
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
}

// A cover row from someone else: the server counted it unread. Mark it seen if the
// conversation is open. Otherwise discount it and re-derive the count from the server,
// since a refresh may have run between the row being stored and this event.
function onCoverRow(env, mine) {
  const c = state.conversations.get(env.conversation_id);
  if (!mine && state.activeId === env.conversation_id && !document.hidden) markRead(env.conversation_id);
  else if (!mine && c) { c.coverUnread = (c.coverUnread || 0) + 1; refreshConversation(c.id).catch(() => {}); }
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

export async function refreshPresence() {
  try {
    const { online } = await api('/api/presence');
    state.online = new Set(online);
    refreshPresenceUI();
  } catch { /* polled again in 20 seconds */ }
}

function setConn(status) {
  if (location.hostname.endsWith('.onion')) document.getElementById('onion-badge').hidden = false;
  els.conn.className = `conn ${status}`;
  els.conn.title = status === 'live' ? 'Realtime: connected' : 'Realtime: reconnecting…';
}

export function connect() {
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
    await joinWelcomedGroups();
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

// Joins the groups whose Welcomes are waiting, then reads what was held back until the join.
async function joinWelcomedGroups() {
  const joined = await drainWelcomes().catch(() => []);
  for (const { conversation_id: id } of joined) {
    await refreshConversation(id);
    retryUndecoded(id);
  }
}

async function catchUpDevices() {
  if (!state.mls) return;
  await joinWelcomedGroups();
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
  } catch { /* offline again: the next reconnect resyncs */ }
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
export async function applySync() {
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
