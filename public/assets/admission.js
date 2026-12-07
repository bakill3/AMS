// Which MLS leaves may be in a conversation's tree, and when.
//
// OpenMLS checks that every leaf in a commit is signed by its own key, but any member can
// make such a leaf with any credential. Messages are attributed by the credential, so a
// member could add a leaf calling itself someone else's device, or quietly add a device
// that the conversation's member list never shows. Before a commit from another member is
// merged, the core compares each leaf it adds or replaces with the leaves admitted here
// for the epoch the commit starts, and refuses the commit if one is missing (internal
// review finding 2).
//
// Local devices come from the conversation's device ledger: every device the server
// recorded in the tree, with the epochs it was there for. A ledger row counts only if the
// transparency log binds the same MLS key to that device of that account, the account has
// exactly one logged identity key (which gives the username), and the owner's registration
// signature over the binding verifies under it. So the server's ledger can only narrow the
// set: a row it invents fails the log and signature checks, and a device it leaves out is
// refused.
//
// Devices of people on other servers come from looking each person up through this
// server, which checks their home server's log (the same check a federated key-package
// claim relies on). A device the conversation lists for a remote member is admitted at any
// epoch. A proven device it does not list is admitted only for commits that start an epoch
// before the current one, so catching up on history still works, while the current tree
// may hold only listed devices.
//
// Revoked devices are not excluded: the log does not say at which epoch a revocation
// happened, so refusing them would also refuse honest commits from before it. A revoked
// device left in the tree is reported by the server as stale, which blocks sending until a
// member commits its removal.
//
// The same candidates decide who a message is from (attribute below, internal review 2,
// finding 2). Device ids are chosen by clients and are unique only per account, so a
// device id alone names nobody: the sender leaf's whole credential and its signature key
// must match one candidate, and the candidate says whose device it is.

export const bindingStatement = (userId, deviceId, mlsPublic) => `ams:device:v1:${userId}:${deviceId}:${mlsPublic}`;

/**
 * Candidate leaves with the epochs they may be in the tree for: from <= epoch < until.
 *
 * @param {object} c  conversation record: device_ledger, current_epoch, and remote members
 *                    (either members with remote: true, or remote_members)
 * @param {{keys: Map<number, object[]>, devices: Map<number, object[]>}|null} log  verified audit() result
 * @param {Map<string, {devices: {device_id: string, mls_signature_public: string}[]}>} proofs  remote lookups by address
 * @param {(signatureB64: string, statement: string, keyB64: string) => boolean} verify  Ed25519 detached verification
 * @returns {{candidates: {identity: string, signatureKey: string, from: number, until: number, owner: string, userId: number|string, remote: boolean}[], skipped: string[]}}
 *   owner is the username of a local account or the address of a remote one; userId is the
 *   local account id, or the address for a remote one.
 */
export function candidates(c, log, proofs, verify) {
  const out = [];
  const skipped = [];
  for (const row of c.device_ledger ?? []) {
    const reason = ledgerProblem(row, log, verify);
    if (typeof reason === 'string') { skipped.push(reason); continue; }
    out.push({ ...reason, from: row.joined_epoch, until: row.removed_epoch ?? Infinity, userId: row.user_id, remote: false });
  }
  const current = Number(c.current_epoch ?? 0);
  for (const m of remoteMembers(c)) {
    const proven = proofs.get(m.address);
    if (!proven) { skipped.push(`${m.address} has not been looked up`); continue; }
    const name = m.address.split('@')[0];
    for (const d of proven.devices ?? []) {
      const until = m.devices.includes(d.device_id) ? Infinity : current;
      // Clients on other servers name themselves either way (see packageProblem in mls.js).
      const owner = { owner: m.address, userId: m.address, remote: true };
      out.push({ identity: `${name}/${d.device_id}`, signatureKey: d.mls_signature_public, from: -Infinity, until, ...owner });
      out.push({ identity: `${m.address}/${d.device_id}`, signatureKey: d.mls_signature_public, from: -Infinity, until, ...owner });
    }
  }
  return { candidates: out, skipped };
}

function ledgerProblem(row, log, verify) {
  const label = `device ${row.device_id} of account #${row.user_id}`;
  if (!log) return `${label}: the transparency log has not been checked`;
  const identities = log.keys.get(row.user_id) ?? [];
  if (identities.length !== 1) return `${label}: the account has ${identities.length} identity keys in the log`;
  const [identity] = identities;
  const username = String(identity.username ?? '');
  const bound = (log.devices.get(row.user_id) ?? []).find((b) => b.deviceId === row.device_id);
  if (!bound) return `${label}: not in the transparency log`;
  if (bound.username !== username) return `${label}: logged under another username`;
  if (bound.mlsSign !== row.mls_signature_public) return `${label}: its key is not the one the log binds`;
  let signed = false;
  try { signed = verify(row.registration_signature ?? '', bindingStatement(row.user_id, row.device_id, bound.mlsSign), identity.sign); } catch { signed = false; }
  if (!signed) return `${label}: not signed by the account's identity key`;
  return { identity: `${username}/${row.device_id}`, signatureKey: bound.mlsSign, owner: username };
}

/** The leaves admitted in the tree at a given epoch, as the core expects them. */
export function leavesAt(list, epoch) {
  return list.filter((l) => l.from <= epoch && epoch < l.until).map(({ identity, signatureKey }) => ({ identity, signatureKey }));
}

/**
 * Who sent a message, from its sender leaf as the core reports it ({identity, signatureKey}).
 * The leaf must equal a candidate admitted at `epoch` in both credential and key; the
 * credential of a remote device names the member (`name/device` or `address/device`),
 * so a device id that another member also uses matches only its own owner. If no
 * candidate matches, or candidates of two different people do (a server can log a copy of
 * someone's public key under another account), the sender is unknown: null, never a guess
 * from the username part of the credential.
 *
 * @returns {{name: string, userId: number|string, remote: boolean}|null}
 */
export function attribute(list, sender, epoch) {
  if (typeof sender?.identity !== 'string' || typeof sender?.signatureKey !== 'string') return null;
  const owners = new Map();
  for (const l of list) {
    if (l.identity !== sender.identity || l.signatureKey !== sender.signatureKey) continue;
    if (!(l.from <= epoch && epoch < l.until)) continue;
    owners.set(`${l.remote ? 'remote' : 'local'}:${l.userId}`, l);
  }
  if (owners.size !== 1) return null;
  const [l] = owners.values();
  return { name: l.owner, userId: l.userId, remote: l.remote };
}

/** Tree members (from membersOf) that are not admitted at the given epoch. */
export function unadmitted(members, list, epoch) {
  const ok = new Set(leavesAt(list, epoch).map((l) => `${l.identity}\n${l.signatureKey}`));
  return members.filter((m) => !ok.has(`${m.identity}\n${m.signatureKey}`));
}

/** Remote members as {address, devices}, from either shape the client holds. */
export function remoteMembers(c) {
  const raw = (c.members ?? []).some((m) => m.remote)
    ? c.members.filter((m) => m.remote).map((m) => ({ address: m.id, devices: m.devices }))
    : (c.remote_members ?? []).map((m) => ({ address: m.address, devices: m.devices }));
  return raw
    .filter((m) => typeof m.address === 'string' && m.address.includes('@'))
    .map((m) => ({ address: m.address.toLowerCase(), devices: Array.isArray(m.devices) ? m.devices : [] }));
}
