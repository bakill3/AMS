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
  const { head, consistency, entries, witnesses = [], witness_keys: witnessKeys = [] } = await api(`/api/transparency/audit?${q}`);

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

  // Two kinds of entry share the log: `identity` binds an account to its X25519 and
  // Ed25519 keys; `device` binds one MLS signature key to the account. Keep them apart
  // so a new device never looks like a swapped identity.
  const keys = new Map();
  const devices = new Map();
  for (const [userId, list] of Object.entries(entries)) {
    const verified = [];
    const bound = [];
    for (const entry of list) {
      if (await verifyInclusion(await leafHash(entry.payload), entry.index, head.tree_size, entry.proof, head.root_hash)) {
        const p = JSON.parse(entry.payload);
        if (p.user_id !== Number(userId)) continue;
        if (p.type === 'device') bound.push({ deviceId: p.device_id, mlsSign: p.mls_signature_public, username: p.username, index: entry.index });
        else if (p.type === 'device-revoked') { for (const b of bound) if (b.deviceId === p.device_id) b.revoked = entry.index; }
        else verified.push({ box: p.box_public, sign: p.sign_public, username: p.username, index: entry.index });
      } else {
        problems.push(`An inclusion proof for user #${userId} is invalid.`);
      }
    }
    keys.set(Number(userId), verified);
    devices.set(Number(userId), bound);
  }

  if (problems.length === 0) {
    try {
      localStorage.setItem('ams.transparency', JSON.stringify({ size: head.tree_size, root: head.root_hash, logKey: head.log_public_key, witnesses: [...pinnedWitnesses] }));
    } catch { /* storage unavailable */ }
  }

  return { ok: problems.length === 0, size: head.tree_size, problems, witnesses: seenBy, witnessTotal: pinnedWitnesses.size, keys, devices };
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
