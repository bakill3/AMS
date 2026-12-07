// Which MLS group a conversation runs on, pinned on this device.
//
// The group id comes from the server's conversation record. Without a pin the server
// could point a conversation at another group this device is in, so one group's
// messages would show (and replies go) under another conversation. So the first group
// this device holds for a conversation is pinned, in both directions, and every
// conversation record is checked against the pins:
//
// - a conversation pinned to group A whose record names group B is refused, unless the
//   move is a verified migration (below);
// - a group pinned to one conversation is refused for any other conversation, and stays
//   pinned to it after a migration, so an old group cannot be reattached elsewhere.
//
// Groups are also bound to their conversation inside MLS (core/src/mls.rs): the device
// that creates a conversation picks a random conversation uid, the server keeps it in
// the record, and the group's authenticated GroupContext carries the uid and the host
// of the conversation's server. A record and its group must agree on both:
//
// - a record with a uid needs a group bound to that uid and host; a group without a
//   binding, or bound to another conversation, is refused, also the first time;
// - a record without a uid (a conversation created before the binding existed) is
//   accepted only with a group that has no binding, and only if this device has not
//   seen a uid for that conversation before;
// - a uid (with the conversation's origin host, so that a peer server cannot claim the
//   uid of a conversation from another server) is pinned to the conversation it was
//   first seen with, like a group.
//
// A migration (re-keying onto a fresh group, mls.js migrate()) is accepted when this
// device holds both groups and the new group's creator (leaf 0) is a device of the old
// group, with the same credential and signature key, every person in the new group was
// already in the old one, and the new group is bound: to the old group's binding if it
// had one, otherwise to the uid the record now carries. Replies then reach nobody who
// was not already in the conversation, and the server alone cannot create such a
// group: it holds no member's signature key. The re-keying device pins its own new
// group directly.
//
// Limits: for conversations without a uid the first group seen is trusted on first
// use, and the conversation id and title are the server's labels (see SECURITY.md).

const VERSION = 1;

export function empty(deviceId) {
  return { v: VERSION, device: deviceId, byConv: {}, byGroup: {}, uidOf: {}, byUid: {} };
}

const isMap = (m) => m !== null && typeof m === 'object';

/** Parse stored pins. Pins made by another device state (a new registration) are dropped. */
export function parse(raw, deviceId) {
  try {
    const p = JSON.parse(raw ?? 'null');
    if (p && p.v === VERSION && p.device === deviceId && isMap(p.byConv) && isMap(p.byGroup)) {
      // Pins saved before conversation uids existed have no uid maps yet.
      return { ...p, uidOf: isMap(p.uidOf) ? p.uidOf : {}, byUid: isMap(p.byUid) ? p.byUid : {} };
    }
  } catch { /* unreadable: start over with no pins, as a new device does */ }
  return empty(deviceId);
}

/** `origin_host|uid` for a record with a uid (origin_host empty for this server), else null. */
export function uidKey(record) {
  const uid = record?.conversation_uid ?? null;
  return uid ? `${String(record.origin_host ?? '').toLowerCase()}|${uid}` : null;
}

/** Pin a conversation to a group and, if given, to its uidKey(). */
export function pin(pins, conversationId, groupId, key = null) {
  pins.byConv[String(conversationId)] = groupId;
  pins.byGroup[groupId] = Number(conversationId);
  if (key) {
    pins.uidOf[String(conversationId)] = key;
    pins.byUid[key] = Number(conversationId);
  }
  return pins;
}

const userOf = (identity) => {
  const s = String(identity ?? '');
  const slash = s.lastIndexOf('/');
  return slash > 0 ? s.slice(0, slash) : null;
};

const lower = (s) => String(s ?? '').toLowerCase();

/**
 * Does a group's binding ({uid, host} or null) fit the conversation record? `ownHost` is
 * this server's federation host ('' without federation). Returns null or the reason.
 * The host is the record's origin_host for a conversation that lives on another server;
 * for one on this server it is this server's host, or '' if the group was made before
 * the server had one.
 */
export function bindingProblem(binding, record, ownHost) {
  const uid = record?.conversation_uid ?? null;
  if (!uid) return binding ? 'the group is bound to a conversation, but the record names none' : null;
  if (!binding) return 'the record names a conversation uid, but the group carries no conversation binding';
  if (binding.uid !== uid) return `the group is bound to another conversation (${String(binding.uid).slice(0, 8)}…, not ${uid.slice(0, 8)}…)`;
  const origin = record.origin_host ? lower(record.origin_host) : null;
  const host = lower(binding.host);
  if (origin ? host === origin : host === lower(ownHost) || host === '') return null;
  return `the group is bound to a conversation on ${host || 'a server without federation'}, not on ${origin ?? (lower(ownHost) || 'this server')}`;
}

/**
 * Is `newGroup` a re-keying of `oldGroup`? `membersOf(groupId)` returns this device's
 * view of a group's leaves ([{index, identity, signatureKey}]) or null if it is not in it;
 * `bindingOf(groupId)` its binding or null.
 */
export function verifiedMigration(oldGroup, newGroup, membersOf, bindingOf = () => null) {
  const before = membersOf(oldGroup);
  const after = membersOf(newGroup);
  if (!before || !after || !after.length) return 'this device cannot see both groups';
  const creator = after.find((m) => m.index === 0);
  if (!creator || !before.some((m) => m.identity === creator.identity && m.signatureKey === creator.signatureKey)) {
    return 'the new group was not created by a device of the old one';
  }
  const people = new Set(before.map((m) => userOf(m.identity)));
  const outsider = after.map((m) => userOf(m.identity)).find((u) => u === null || !people.has(u));
  if (outsider !== undefined) return `the new group has someone the old one did not (${outsider ?? 'unnamed'})`;
  const was = bindingOf(oldGroup);
  const now = bindingOf(newGroup);
  if (!now) return 'the new group carries no conversation binding';
  if (was && (was.uid !== now.uid || lower(was.host) !== lower(now.host))) return 'the new group is bound to another conversation than the old one';
  return null;
}

const refuse = (problem) => ({ ok: false, problem: `${problem} This device refused it.` });

/**
 * Judge one conversation record: its id, the group it names, and `record` with its
 * conversation_uid and origin_host. `view.holds(groupId)` says whether this device is in
 * the group, `view.bindingOf(groupId)` reads the group's binding (and throws if it is
 * malformed), `view.host` is this server's federation host. Returns {ok: true, changed}
 * (changed: the pins were updated and need saving) or {ok: false, problem}. Records
 * naming a group this device is not in are left alone: nothing can be read or sent with
 * them, and they are judged once the Welcome arrives.
 */
export function judge(pins, conversationId, groupId, { holds, membersOf, bindingOf = () => null, host = '' }, record = {}) {
  if (!groupId || !holds(groupId)) return { ok: true, changed: false };
  const cid = Number(conversationId);
  const key = uidKey(record);
  const owner = pins.byGroup[groupId];
  if (owner !== undefined && owner !== cid) {
    return refuse(`The server named an MLS group that belongs to another conversation on this device (group ${groupId.slice(0, 8)}…).`);
  }
  let binding;
  try { binding = bindingOf(groupId); } catch { return refuse(`The MLS group ${groupId.slice(0, 8)}… has a conversation binding that cannot be read.`); }
  const unbound = bindingProblem(binding, record, host);
  if (unbound) return refuse(`The server put this conversation on an MLS group that does not belong to it: ${unbound}.`);
  if (key && pins.byUid[key] !== undefined && pins.byUid[key] !== cid) {
    return refuse('The server gave this conversation the uid of another conversation on this device.');
  }
  const pinnedKey = pins.uidOf[String(cid)];
  if (pinnedKey && pinnedKey !== key) {
    return refuse(`The server ${key ? 'changed' : 'dropped'} the conversation uid this device pinned for this conversation.`);
  }
  const pinned = pins.byConv[String(cid)];
  if (pinned === groupId) {
    if (!key || pinnedKey) return { ok: true, changed: false };
    pin(pins, cid, groupId, key);
    return { ok: true, changed: true };
  }
  if (pinned === undefined) {
    pin(pins, cid, groupId, key);
    return { ok: true, changed: true };
  }
  let why;
  try { why = verifiedMigration(pinned, groupId, membersOf, bindingOf); } catch { why = 'a conversation binding cannot be read'; }
  if (why) {
    return refuse(`The server moved this conversation to a different MLS group (${groupId.slice(0, 8)}…, pinned ${pinned.slice(0, 8)}…), and ${why}.`);
  }
  pin(pins, cid, groupId, key);
  return { ok: true, changed: true };
}
