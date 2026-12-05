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
// A migration (re-keying onto a fresh group, mls.js migrate()) is accepted when this
// device holds both groups and the new group's creator (leaf 0) is a device of the old
// group, with the same credential and signature key, and every person in the new
// group was already in the old one. Replies then reach nobody who was not already in
// the conversation, and the server alone cannot create such a group: it holds no
// member's signature key. The re-keying device pins its own new group directly.
//
// Limits: the first group seen for a conversation is trusted on first use, and the
// conversation id itself is the server's label (see SECURITY.md).

const VERSION = 1;

export function empty(deviceId) {
  return { v: VERSION, device: deviceId, byConv: {}, byGroup: {} };
}

/** Parse stored pins. Pins made by another device state (a new registration) are dropped. */
export function parse(raw, deviceId) {
  try {
    const p = JSON.parse(raw ?? 'null');
    if (p && p.v === VERSION && p.device === deviceId && typeof p.byConv === 'object' && typeof p.byGroup === 'object' && p.byConv && p.byGroup) return p;
  } catch { /* fall through */ }
  return empty(deviceId);
}

export function pin(pins, conversationId, groupId) {
  pins.byConv[String(conversationId)] = groupId;
  pins.byGroup[groupId] = Number(conversationId);
  return pins;
}

const userOf = (identity) => {
  const s = String(identity ?? '');
  const slash = s.lastIndexOf('/');
  return slash > 0 ? s.slice(0, slash) : null;
};

/**
 * Is `newGroup` a re-keying of `oldGroup`? `membersOf(groupId)` returns this device's
 * view of a group's leaves ([{index, identity, signatureKey}]) or null if it is not in it.
 */
export function verifiedMigration(oldGroup, newGroup, membersOf) {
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
  return null;
}

/**
 * Judge one conversation record. `holds(groupId)` says whether this device is in the
 * group. Returns {ok: true, changed} (changed: the pins were updated and need saving)
 * or {ok: false, problem}. Records naming a group this device is not in are left alone:
 * nothing can be read or sent with them, and they are judged once the Welcome arrives.
 */
export function judge(pins, conversationId, groupId, { holds, membersOf }) {
  if (!groupId || !holds(groupId)) return { ok: true, changed: false };
  const cid = Number(conversationId);
  const pinned = pins.byConv[String(cid)];
  const owner = pins.byGroup[groupId];
  if (owner !== undefined && owner !== cid) {
    return { ok: false, problem: `The server named an MLS group that belongs to another conversation on this device (group ${groupId.slice(0, 8)}…). This device refused it.` };
  }
  if (pinned === groupId) return { ok: true, changed: false };
  if (pinned === undefined) {
    pin(pins, cid, groupId);
    return { ok: true, changed: true };
  }
  const why = verifiedMigration(pinned, groupId, membersOf);
  if (why) {
    return { ok: false, problem: `The server moved this conversation to a different MLS group (${groupId.slice(0, 8)}…, pinned ${pinned.slice(0, 8)}…), and ${why}. This device refused it.` };
  }
  pin(pins, cid, groupId);
  return { ok: true, changed: true };
}
