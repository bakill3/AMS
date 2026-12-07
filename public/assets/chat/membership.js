// Starting and changing conversations: fresh keys from signed noise, direct and group
// creation, rotation, adding other members' and my own new devices, and the transparency
// log audit that drives those additions.
import * as C from '../crypto.js';
import { audit, noteAddedHere, selfAudit } from '../transparency.js';
import * as Mls from '../mls.js';
import * as Admission from '../admission.js';
import * as DeviceSync from '../device-sync.js';
import { api } from '../api.js';
import { toast } from '../dom.js';
import { sealAfterCommit } from './composer.js';
import { renderList } from './conversations.js';
import { refreshEntropy } from './drawers.js';
import { admissionOf, groupCurrent, loadRemoteProofs, retryUndecoded, upsert } from './envelopes.js';
import { lookupRemote } from './people.js';
import { els, me, nameOf, state } from './state.js';
import { openConversation, renderHeader } from './thread.js';

async function freshKey() {
  const { draw } = await api('/api/entropy/draw', { method: 'POST', body: {} });
  const { key, verified } = await C.keyFromDraw(draw);
  return { key, draw, verified };
}

/** Make sure every recipient's keys are in the transparency log before sealing anything to them. */
export async function vetRecipients(users) {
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

export async function startDirect(user) {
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

export async function createGroup(title, users) {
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
export async function rotate(c, addUsers = []) {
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

// A new device of mine registered. The tab that owns a ratchet adds it to every group
// it is in and hands over what it has read, sealed to our own account key. A device
// from another tab of this browser goes in directly; any other only once the user says
// it is theirs: a device added by someone else (internal review #4) must not be let into
// conversations silently. The answer holds for this tab.
const ownDeviceAnswers = new Map();
export async function welcomeOwnDevice(device) {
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

function checkOwnKeys(problems) {
  const mine = state.trust.keys.get(me.id) ?? [];
  if (!mine.length) problems.push('Your own keys are missing from the transparency log.');
  for (const entry of mine) {
    if (entry.box !== C.b64(state.identity.boxPublic) || entry.sign !== C.b64(state.identity.signPublic)) {
      problems.push('The log contains keys for your account that you never registered!');
    }
  }
}

// Devices bound to my account. This tab knows its own; anything else was added
// from another browser or by someone holding my identity key.
function checkThisDevice(myDevices, problems) {
  const thisDevice = Mls.deviceInfo();
  for (const d of myDevices) {
    if (thisDevice && d.deviceId === thisDevice.device_id && d.mlsSign !== thisDevice.mlsSign && !d.revoked) {
      problems.push('The log binds a different MLS key to this device than the one it holds!');
    }
  }
}

function checkOtherUsers(problems) {
  for (const user of state.users.values()) {
    // Remote users are in their own server's log, which this server checks on lookup.
    if (user.id === me.id || user.remote) continue;
    const latest = state.trust.keys.get(user.id)?.at(-1);
    if (!latest || latest.box !== user.box_public || latest.sign !== user.sign_public) {
      problems.push(`${user.display_name}'s keys do not match the transparency log.`);
    }
  }
}

// Every leaf in a group this device is up to date with must be admitted now; this also
// covers trees that arrived whole in a Welcome.
function checkGroupLeaves(problems) {
  for (const c of state.conversations.values()) {
    if (c.protocol !== 'mls' || !state.mls || !Mls.haveGroup(c) || !groupCurrent(c)) continue;
    const extra = Admission.unadmitted(Mls.membersOf(c), admissionOf(c).candidates, c.current_epoch);
    if (extra.length) problems.push(`${nameOf(c)}: the group holds devices the conversation does not list or the log does not vouch for (${extra.map((m) => m.identity).join(', ')}).`);
  }
}

export async function runAudit() {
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

    checkOwnKeys(problems);
    const myDevices = result.devices.get(me.id) ?? [];
    checkThisDevice(myDevices, problems);
    state.trust.devices = myDevices.filter((d) => !d.revoked).length;
    checkOtherUsers(problems);
    state.trust = { ...state.trust, bound: result.devices };
    checkGroupLeaves(problems);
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
