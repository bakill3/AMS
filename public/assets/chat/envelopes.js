// Opening envelopes: epoch keys, Ed25519 and MLS sender checks, admission of MLS leaves,
// group pins, Welcomes, and folding conversation rows from the server into local state.
import * as C from '../crypto.js';
import * as Mls from '../mls.js';
import * as Admission from '../admission.js';
import * as Cover from '../cover.js';
import * as Calls from '../calls.js';
import * as GroupPins from '../group-pins.js';
import { isSignal, expired, isHidden } from '../thread-model.js';
import { api } from '../api.js';
import { toast } from '../dom.js';
import { heldBack, refreshConversation, refusedInChannel, renderList } from './conversations.js';
import { runAudit } from './membership.js';
import { absorb, applyTimer, dropMessage, indexMessage } from './payloads.js';
import { epochInfo, me, nameOf, state, thread, userIdByName } from './state.js';
import { renderMessages } from './thread.js';

export function epochKey(c, epoch) {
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
export const callSelf = () => `${me.username}/${Mls.deviceInfo()?.device_id}`;

// Devices that may take part in a call: leaves of the MLS tree this device holds, minus
// any the server reports as revoked or belonging to someone who left, which stay in the
// tree until a member commits their removal.
export function callMembers(cid) {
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
export function leafName(cid, credential) {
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
export function admissionOf(c) {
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
export const groupCurrent = (c) => Mls.epochOf(c) + groupBase(c) === c.current_epoch;
const admittedAt = (c, epoch) => Admission.leavesAt(admissionOf(c).candidates, epoch);

// The server allows each user 30 remote lookups a minute, and an audit loads every
// conversation at once, so a person met in several conversations is looked up once at a
// time, and a conversation refused for the rate tries again when the minute is over.
const lookupsInFlight = new Map();
const retryingAfterLimit = new Set();

function lookupRemoteProof(address) {
  let lookup = lookupsInFlight.get(address);
  if (!lookup) {
    lookup = api(`/api/federation/lookup?address=${encodeURIComponent(address)}`)
      .then(({ devices }) => { state.remoteProofs.set(address, { devices: devices ?? [], at: Date.now() }); })
      .finally(() => lookupsInFlight.delete(address));
    lookupsInFlight.set(address, lookup);
  }
  return lookup;
}

/** Look up remote members through this server, which checks their home server's log. */
export async function loadRemoteProofs(c, force = false) {
  let limited = false;
  await Promise.all(Admission.remoteMembers(c).map(async ({ address }) => {
    const known = state.remoteProofs.get(address);
    if (known && !force && Date.now() - known.at < 10 * 60_000) return;
    try {
      await lookupRemoteProof(address);
    } catch (e) {
      if (e?.status === 429) limited = true; // otherwise unreachable for now: its devices stay unadmitted
    }
  }));
  if (limited && !retryingAfterLimit.has(c.id)) {
    retryingAfterLimit.add(c.id);
    setTimeout(() => {
      retryingAfterLimit.delete(c.id);
      loadRemoteProofs(c).then(() => refreshConversation(c.id)).catch(() => {});
    }, 61_000);
  }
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
export function decode(env) {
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
  if (env.version === 4) return decodeMls(env, c, msg);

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

// An MLS envelope. Cached once settled; returned uncached when it may decode later (a
// Welcome or an earlier commit still on its way, or our own message before the POST reply).
function decodeMls(env, c, msg) {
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
  } else if (!processMls(env, c, msg)) {
    return msg;
  }
  state.decoded.set(env.id, msg);
  return msg;
}

// Runs an envelope through the group. Returns false when the result must not be cached.
function processMls(env, c, msg) {
  // A commit may add or replace only leaves admitted at the epoch it starts. The group
  // keeps no keys for past epochs, so an application message is read at the group's
  // current epoch, and only from a leaf admitted then.
  const message = env.kind === 'message';
  const now = Mls.epochOf(c) + groupBase(c);
  const out = Mls.process(c, env, message ? admittedAt(c, now) : admittedAt(c, env.epoch + 1));
  if (out.kind === 'refused' && out.problem && !message) { msg.status = 'rebound'; msg.reason = out.problem; return false; }
  if (out.kind === 'refused') {
    msg.status = message ? 'refused-sender' : 'refused';
    msg.reason = out.problem ?? `Not admitted: ${out.refused.map((l) => l.identity).join(', ')}`;
    reviewRefused(c);
    return false;
  }
  if (out.kind === 'ahead') {
    // From an epoch this device has not reached: an earlier commit is still missing or was
    // refused. Left uncached, so it is tried again once that commit is merged.
    msg.status = 'no-key';
    return false;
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
  return true;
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

export function addEnvelope(env) {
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
export function retryUndecoded(conversationId) {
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
export async function drainWelcomes() {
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
export function pinOwnGroup(conversationId, groupId, uid) {
  const mine = Mls.deviceInfo();
  if (!mine || !groupId) return;
  try {
    pinStore().setItem(groupPinsKey(), JSON.stringify(GroupPins.pin(loadPins(mine), conversationId, groupId, uid)));
  } catch { /* storage unavailable: judged as a migration on the next load */ }
}

export function upsert(c) {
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
