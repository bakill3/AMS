// Key-transparency verification (RFC 9162 Merkle proofs). Mirrors src/Transparency/MerkleTree.php.

const enc = new TextEncoder();

const fromHex = (h) => Uint8Array.from(h.match(/.{2}/g) ?? [], (b) => parseInt(b, 16));
export const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

async function sha256(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { buf.set(p, o); o += p.length; }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
}

export const leafHash = (payload) => sha256(new Uint8Array([0]), enc.encode(payload));
const nodeHash = (l, r) => sha256(new Uint8Array([1]), l, r);

/** RFC 9162 §2.1.3.2 */
export async function verifyInclusion(leaf, index, size, pathHex, rootHex) {
  if (index < 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of pathHex.map(fromHex)) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = await nodeHash(p, r);
      while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      r = await nodeHash(r, p);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && equal(r, fromHex(rootHex));
}

/** RFC 9162 §2.1.4.2 */
export async function verifyConsistency(first, second, firstRootHex, secondRootHex, proofHex) {
  if (first < 1 || first > second) return false;
  if (first === second) return proofHex.length === 0 && firstRootHex === secondRootHex;
  const proof = proofHex.map(fromHex);
  if ((first & (first - 1)) === 0) proof.unshift(fromHex(firstRootHex));
  if (proof.length === 0) return false;
  let fn = first - 1;
  let sn = second - 1;
  while ((fn & 1) === 1) { fn >>= 1; sn >>= 1; }
  let fr = proof[0];
  let sr = proof[0];
  for (const c of proof.slice(1)) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      fr = await nodeHash(c, fr);
      sr = await nodeHash(c, sr);
      while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else {
      sr = await nodeHash(sr, c);
    }
    fn >>= 1;
    sn >>= 1;
  }
  return sn === 0 && toHex(fr) === firstRootHex && toHex(sr) === secondRootHex;
}

/**
 * Audit the log for a set of users. Remembers the last verified tree head (and the log's
 * signing key, trust-on-first-use) in localStorage and demands proof that history only grew.
 *
 * @returns {Promise<{ok: boolean, size: number, problems: string[], witnesses: number, keys: Map<number, {box: string, sign: string, index: number}[]>}>}
 */
export async function audit(sodium, api, userIds) {
  const problems = [];
  let pinned = null;
  try { pinned = JSON.parse(localStorage.getItem('ams.transparency') || 'null'); } catch { /* storage unavailable */ }

  const q = new URLSearchParams({ users: [...new Set(userIds)].join(',') });
  if (pinned?.size) q.set('from', String(pinned.size));
  const { head, consistency, entries, witnesses = [], witness_keys: witnessKeys = [], own_devices: ownDevices = null } = await api(`/api/transparency/audit?${q}`);

  const logKey = sodium.from_base64(head.log_public_key, sodium.base64_variants.ORIGINAL);
  const signed = enc.encode(`ams:sth:v1:${head.tree_size}:${head.root_hash}:${head.timestamp}`);
  if (!sodium.crypto_sign_verify_detached(sodium.from_base64(head.signature, sodium.base64_variants.ORIGINAL), signed, logKey)) {
    problems.push('The log head signature is invalid.');
  }
  if (pinned?.logKey && pinned.logKey !== head.log_public_key) {
    problems.push('The transparency log signing key changed.');
  }
  if (pinned?.size) {
    if (head.tree_size < pinned.size) problems.push('The log shrank - history was rewritten.');
    else if (!(await verifyConsistency(pinned.size, head.tree_size, pinned.root, head.root_hash, consistency ?? []))) {
      problems.push('The log is not consistent with the version you saw before.');
    }
  }
  // Whether the head itself can anchor a full-log scan (selfAudit). Witness problems below
  // do not stop a scan: its stored state commits to the leaves, so a split view shows up later.
  const headTrusted = problems.length === 0;

  // Independent witnesses cosign heads they have checked against their own copy of the
  // log. A valid cosignature plus a consistency proof up to the current head means the
  // tree this client sees extends one an outsider has seen: a split view would need
  // the server to fork history after the witnessed size, and the proof forbids that.
  //
  // The set of witnesses is pinned the first time we see it and may only grow. A server
  // that wants to drop an inconvenient witness would have to do it before this client's
  // first visit. A majority of the pinned set must have cosigned a prefix of this head.
  const pinnedWitnesses = new Set([...(pinned?.witnesses ?? []), ...witnessKeys]);
  for (const k of pinned?.witnesses ?? []) {
    if (!witnessKeys.includes(k)) problems.push(`The deployment no longer lists witness ${k.slice(0, 12)}…`);
  }
  const seenBy = await witnessed(sodium, head, witnesses.filter((w) => pinnedWitnesses.has(w.public_key)), problems);
  const quorum = Math.floor(pinnedWitnesses.size / 2) + 1;
  if (pinnedWitnesses.size && seenBy < quorum) {
    problems.push(`Only ${seenBy} of ${pinnedWitnesses.size} witnesses have confirmed this log (need ${quorum}).`);
  }

  // Three kinds of entry share the log: `identity` binds an account to its X25519 and
  // Ed25519 keys; `device` binds one MLS signature key to the account and
  // `device-revoked` withdraws it. Keep them apart so a new device never looks like a
  // swapped identity. Any other type is a problem, never an identity key: a server could
  // otherwise log {type: "x", box_public: <its own key>} and have contacts encrypt to it
  // while the owner's audit, which looks only at identity entries, stays quiet (internal
  // review 2, finding 4).
  const keys = new Map();
  const devices = new Map();
  const indices = new Map();
  for (const [userId, list] of Object.entries(entries)) {
    const { verified, bound, seen } = await verifyEntries(userId, list, head, problems);
    indices.set(Number(userId), seen);
    keys.set(Number(userId), verified);
    devices.set(Number(userId), bound);
  }

  if (problems.length === 0) {
    try {
      localStorage.setItem('ams.transparency', JSON.stringify({ size: head.tree_size, root: head.root_hash, logKey: head.log_public_key, witnesses: [...pinnedWitnesses] }));
    } catch { /* storage unavailable */ }
  }

  return { ok: problems.length === 0, size: head.tree_size, problems, witnesses: seenBy, witnessTotal: pinnedWitnesses.size, keys, devices, head, headTrusted, indices, ownDevices };
}

// One user's entries, each proven included in the head. An entry logged under another
// user is skipped; a bad proof or an unknown type is a problem.
async function verifyEntries(userId, list, head, problems) {
  const verified = [];
  const bound = [];
  const seen = new Set();
  for (const entry of list) {
    if (!await verifyInclusion(await leafHash(entry.payload), entry.index, head.tree_size, entry.proof, head.root_hash)) {
      problems.push(`An inclusion proof for user #${userId} is invalid.`);
      continue;
    }
    const p = JSON.parse(entry.payload);
    if (p.user_id !== Number(userId)) continue;
    seen.add(entry.index);
    if (p.type === 'device') bound.push({ deviceId: p.device_id, mlsSign: p.mls_signature_public, username: p.username, index: entry.index });
    else if (p.type === 'device-revoked') { for (const b of bound) if (b.deviceId === p.device_id) b.revoked = entry.index; }
    else if (p.type === 'identity') verified.push({ box: p.box_public, sign: p.sign_public, username: p.username, index: entry.index });
    else problems.push(`Log entry #${entry.index} for user #${userId} has an unknown type (${unknownType(p.type)}).`);
  }
  return { verified, bound, seen };
}

async function witnessed(sodium, head, witnesses, problems) {
  let count = 0;
  for (const w of witnesses) {
    const key = sodium.from_base64(w.public_key, sodium.base64_variants.ORIGINAL);
    const sig = sodium.from_base64(w.signature, sodium.base64_variants.ORIGINAL);
    if (!sodium.crypto_sign_verify_detached(sig, enc.encode(`ams:witness:v1:${w.tree_size}:${w.root_hash}`), key)) {
      problems.push('A witness cosignature is invalid.');
      continue;
    }
    const extends_ = w.tree_size === head.tree_size
      ? w.root_hash === head.root_hash
      : await verifyConsistency(w.tree_size, head.tree_size, w.root_hash, head.root_hash, w.consistency ?? []);
    if (!extends_) {
      problems.push('The log head does not extend what an independent witness saw: possible split view.');
      continue;
    }
    count++;
  }
  return count;
}

// ---------------------------------------------------------------------------
// Full-log self-audit (internal review #3).
//
// audit() checks the entries the server returns for each user, but the server chooses
// which entries those are: it could leave a device binding or a revocation out of the
// owner's answer while showing it to everyone else. Here the browser reads every leaf
// from where it last stopped up to the audited head, rebuilds the tree from them with a
// compact range (the roots of the perfect subtrees covering [0, size), the incremental
// form of the RFC 9162 tree hash that Trillian and CT monitors use), and requires the
// rebuilt root to equal the signed head; when it stops early, it requires an RFC 9162
// consistency proof from the rebuilt root to the head instead. Dropping, adding,
// reordering or editing a leaf changes the root. Every leaf that names this account is
// then checked against what the browser knows.

/** Leaves per request. The server caps a page at 500. */
export const SCAN_PAGE = 500;
/** Pages per run: at most 20,000 leaves; a longer backlog resumes on the next run. */
export const SCAN_MAX_PAGES = 40;

class ScanError extends Error {}

const scanKey = (userId) => `ams.transparency.scan.${userId}`;
const short = (id) => String(id ?? '?').slice(0, 8);

/** Add a leaf hash to the compact range of a tree of `size` leaves. */
export async function compactAppend(frontier, size, leaf) {
  const f = [...frontier, leaf];
  for (let s = size; s % 2 === 1; s = Math.floor(s / 2)) {
    const right = f.pop();
    const left = f.pop();
    f.push(await nodeHash(left, right));
  }
  return f;
}

/** The RFC 9162 root of the tree a compact range covers. */
export async function compactRoot(frontier) {
  if (frontier.length === 0) return sha256();
  let r = frontier[frontier.length - 1];
  for (let i = frontier.length - 2; i >= 0; i--) r = await nodeHash(frontier[i], r);
  return r;
}

function loadScan(userId) {
  try {
    const s = JSON.parse(localStorage.getItem(scanKey(userId)) || 'null');
    if (s && s.v === 1 && Number.isInteger(s.size) && Array.isArray(s.frontier) && Array.isArray(s.mine)) {
      return { revokedHere: [], addedHere: [], identityAt: null, caughtUp: false, pending: [], acked: 0, ...s };
    }
  } catch { /* storage unavailable or unreadable: start over */ }
  return { v: 1, size: 0, frontier: [], caughtUp: false, identityAt: null, mine: [], revokedHere: [], addedHere: [], pending: [], acked: 0 };
}

function saveScan(userId, s) {
  try { localStorage.setItem(scanKey(userId), JSON.stringify(s)); } catch { /* storage unavailable */ }
}

/** Remember that this browser revoked a device, so the scan does not report it as news. */
export function noteRevokedHere(userId, deviceId) {
  const s = loadScan(userId);
  if (!s.revokedHere.includes(deviceId)) s.revokedHere.push(deviceId);
  saveScan(userId, s);
}

/** The person said in this browser that a new device of theirs is theirs (review #4's prompt). */
export function noteAddedHere(userId, deviceId) {
  const s = loadScan(userId);
  if (!s.addedHere.includes(deviceId)) s.addedHere.push(deviceId);
  saveScan(userId, s);
}

/**
 * Read leaves [from.size, target) and prove them against `head`. Calls onLeaf for each
 * leaf as it is read; the caller must not trust what it collected unless this returns.
 */
async function readLeaves(api, from, head, page, maxPages, onLeaf) {
  let frontier = from.frontier.map(fromHex);
  let size = from.size;
  const target = Math.min(head.tree_size, size + page * maxPages);
  let consistency = [];
  while (size < target) {
    const end = Math.min(size + page, target);
    const q = new URLSearchParams({ start: String(size), end: String(end) });
    const last = end === target && target < head.tree_size;
    if (last) q.set('tree_size', String(head.tree_size));
    let reply;
    try {
      reply = await api(`/api/transparency/leaves?${q}`);
    } catch (e) {
      throw new ScanError(`The full-log scan could not finish: ${e.message}`);
    }
    const entries = Array.isArray(reply?.entries) ? reply.entries : [];
    if (entries.length !== end - size) {
      throw new ScanError(`The server returned ${entries.length} log entries for #${size}-#${end - 1} instead of ${end - size}.`);
    }
    entries.forEach((e, i) => {
      if (e?.index !== size + i || typeof e.payload !== 'string') throw new ScanError(`Log entry #${size + i} is missing or out of order.`);
    });
    for (const e of entries) {
      frontier = await compactAppend(frontier, size, await leafHash(e.payload));
      size++;
      onLeaf(e.index, e.payload);
    }
    if (last) consistency = Array.isArray(reply.consistency) ? reply.consistency : [];
  }
  if (size > 0) {
    const root = toHex(await compactRoot(frontier));
    const ok = size === head.tree_size
      ? root === head.root_hash
      : await verifyConsistency(size, head.tree_size, root, head.root_hash, consistency);
    if (!ok) throw new ScanError('The log entries the server returned do not match the signed log head.');
  }
  return { size, frontier: frontier.map(toHex) };
}

const compact = (index, p) => ({
  index, user: p.user_id, type: p.type, device: p.device_id, key: p.mls_signature_public, box: p.box_public, sign: p.sign_public,
});

const unknownType = (t) => JSON.stringify(t)?.slice(0, 40) ?? String(t);

function describe(e) {
  if (e.type === 'identity') return 'identity key';
  if (e.type === 'device') return `device ${short(e.device)} added`;
  if (e.type === 'device-revoked') return `device ${short(e.device)} revoked`;
  return `unknown type ${unknownType(e.type)}`;
}

/** Problems in everything the scans so far found about this account. */
function judge(s, me, identity, device, audited, head) {
  const out = [];
  const answered = audited.indices?.get(me.id);
  const devices = new Map();
  for (const e of s.mine) {
    if (e.user !== me.id) {
      // Only my username matched. Before I registered it could have been someone else's.
      if (s.identityAt !== null && e.index > s.identityAt) out.push(`Log entry #${e.index} binds your username to another account (#${e.user}).`);
      continue;
    }
    if (answered && e.index < head.tree_size && !answered.has(e.index)) {
      out.push(`The server left log entry #${e.index} (${describe(e)}) out of your audit.`);
    }
    if (e.type === 'identity' && (e.box !== identity.box || e.sign !== identity.sign)) {
      out.push(`Log entry #${e.index} binds identity keys you never registered to your account.`);
    } else if (e.type === 'device') {
      const known = devices.get(e.device);
      if (known && known.key !== e.key) out.push(`Log entry #${e.index} binds device ${short(e.device)} to a different key than entry #${known.index}.`);
      if (!known) devices.set(e.device, { index: e.index, key: e.key, revoked: null });
      if (device && e.device === device.device_id && e.key !== device.mlsSign) {
        out.push(`Log entry #${e.index} binds a different key to this device than the one it holds.`);
      }
    } else if (e.type === 'device-revoked') {
      const d = devices.get(e.device);
      if (d && d.revoked === null) d.revoked = e.index;
    } else if (e.type !== 'identity') {
      out.push(`Log entry #${e.index} names your account with an unknown type (${unknownType(e.type)}).`);
    }
  }
  // Device state needs the whole log: a partial scan has not seen later revocations yet.
  if (s.size === head.tree_size && Array.isArray(audited.ownDevices)) {
    const listed = new Set(audited.ownDevices);
    for (const [id, d] of devices) {
      if (d.revoked === null && !listed.has(id)) {
        out.push(`Device ${short(id)} is bound to your account in the log (#${d.index}) but the server does not list it among your devices.`);
      } else if (d.revoked !== null && listed.has(id)) {
        out.push(`Log entry #${d.revoked} revokes device ${short(id)}, but the server still lists it as active.`);
      }
    }
  }
  return out;
}

/**
 * Changes to this account made elsewhere, worded for the user. They stay until the user
 * acknowledges them. This browser's own device and its own revocations are not news; both
 * are checked when shown, since the device may be set up only after the scan ran.
 */
function news(pending, device, revokedHere, addedHere) {
  const out = [];
  for (const e of pending) {
    if (e.type === 'device' && e.device !== device?.device_id && !addedHere.includes(e.device)) {
      out.push(`Device ${short(e.device)} was added to your account (log #${e.index}). If that was not you, revoke it and change your password.`);
    } else if (e.type === 'device-revoked' && !revokedHere.includes(e.device)) {
      out.push(`Device ${short(e.device)} was revoked (log #${e.index}), not from this browser.`);
    }
  }
  return out;
}

/** The user has seen the changes reported so far. */
export function acknowledgeNotices(userId) {
  const s = loadScan(userId);
  s.pending = [];
  s.acked = s.size;
  saveScan(userId, s);
}

async function scanOnce(api, audited, me, identity, device, page, maxPages) {
  const { head } = audited;
  const watched = audited.indices ?? new Map();
  const name = String(me.username).toLowerCase();
  const s = loadScan(me.id);
  const problems = [];

  if (!audited.headTrusted) {
    // Proving leaves against a head that failed its own checks would store a poisoned state.
    problems.push('The full-log scan did not run because the log head failed verification.');
  } else if (head.tree_size < s.size) {
    problems.push(`The log shrank below the ${s.size} entries this browser already checked: history was rewritten.`);
  } else {
    const fresh = [];
    const others = [];
    try {
      const next = await readLeaves(api, s, head, page, maxPages, (index, payload) => {
        let p;
        try { p = JSON.parse(payload); } catch { return; }
        if (p === null || typeof p !== 'object') return;
        if (p.user_id === me.id || String(p.username ?? '').toLowerCase() === name) fresh.push(compact(index, p));
        else if (watched.has(p.user_id)) others.push(compact(index, p));
      });
      const wasCaughtUp = s.caughtUp;
      s.size = next.size;
      s.frontier = next.frontier;
      s.caughtUp = s.caughtUp || next.size === head.tree_size;
      for (const e of fresh) {
        s.mine.push(e);
        if (s.identityAt === null && e.type === 'identity' && e.user === me.id) s.identityAt = e.index;
        // The first full scan is a baseline; after that, device changes are news.
        if (wasCaughtUp && e.user === me.id && (e.type === 'device' || e.type === 'device-revoked')) s.pending.push(e);
      }
      // noteRevokedHere, noteAddedHere or acknowledgeNotices may have run while the leaves were loading.
      const latest = loadScan(me.id);
      s.revokedHere = [...new Set([...latest.revokedHere, ...s.revokedHere])];
      s.addedHere = [...new Set([...latest.addedHere, ...s.addedHere])];
      s.acked = Math.max(s.acked, latest.acked);
      s.pending = s.pending.filter((e) => e.index >= s.acked);
      saveScan(me.id, s);
      // Other people this browser audited: only the leaves read in this run are checked.
      for (const e of others) {
        if (!watched.get(e.user).has(e.index)) problems.push(`The server left log entry #${e.index} (${describe(e)}) out of user #${e.user}'s audit.`);
      }
    } catch (e) {
      if (!(e instanceof ScanError)) throw e;
      problems.push(e.message);
    }
  }
  problems.push(...judge(s, me, identity, device, audited, head));
  const latest = loadScan(me.id);
  const notices = news(s.pending, device, latest.revokedHere, latest.addedHere);
  return { ok: problems.length === 0, problems, notices, scanned: s.size, size: head.tree_size, complete: s.size === head.tree_size };
}

let inFlight = null;

/**
 * Scan the whole log, incrementally, for entries about `me` (internal review #3).
 *
 * @param api        fetch helper returning parsed JSON
 * @param audited    the result of audit() for a set of users including me.id
 * @param me         {id, username}
 * @param identity   {box, sign}: base64 identity public keys this browser holds
 * @param device     {device_id, mlsSign} for this browser's MLS device, or null
 * @param opts       {page, maxPages}: bound the work per run (defaults SCAN_PAGE, SCAN_MAX_PAGES)
 * @returns {Promise<{ok: boolean, problems: string[], notices: string[], scanned: number, size: number, complete: boolean}>}
 */
export function selfAudit(api, audited, me, identity, device, { page = SCAN_PAGE, maxPages = SCAN_MAX_PAGES } = {}) {
  // One scan at a time: overlapping runs would race on the stored state.
  inFlight ??= scanOnce(api, audited, me, identity, device, page, maxPages).finally(() => { inFlight = null; });
  return inFlight;
}
