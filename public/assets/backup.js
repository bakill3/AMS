// Encrypted backups of message history, as a file the user keeps.
//
// MLS history lives only on the devices that read it (and in the history they hand to
// new devices of the same account). A backup lets someone who loses every device get it
// back: they recover the account with a recovery code, then restore the file.
//
// File layout, version 2 (written by every current client):
//   "AMS-BACKUP-2\n" ‖ PqSeal.seal(identity, backup, signature₆₄ ‖ gzip(json))
//   signature = Ed25519("ams:backup:v2:" ‖ gzip(json)), json.v = 2
// PqSeal is HPKE with the X-Wing KEM (ML-KEM-768 + X25519), see pq-seal.js. The key pair
// is derived from the account identity secret, which "recover the account" restores, so
// the restore flow is unchanged.
//
// Version 1 (still restorable):
//   "AMS-BACKUP-1\n" ‖ crypto_box_seal(signature₆₄ ‖ gzip(json), account box key)
//   signature over "ams:backup:v1:" ‖ gzip(json), json.v = 1
//
// The seal hides the contents. Neither seal says who made the file, so the gzip bytes
// are also signed (Ed25519) with the account's signing key under a label that names the
// version, and a restore refuses anything not signed by this account: nobody can hand
// the user a forged history to import. No downgrade: the first line picks exactly one
// way to open the file, and the label in the signature and the version in the JSON must
// match it, so a version 2 file cannot be rewrapped as version 1 or the other way round.

import * as C from './crypto.js';
import * as Mls from './mls.js';
import * as PqSeal from './pq-seal.js';

const FORMATS = [
  { v: 2, magic: C.utf8('AMS-BACKUP-2\n'), domain: C.utf8('ams:backup:v2:') },
  { v: 1, magic: C.utf8('AMS-BACKUP-1\n'), domain: C.utf8('ams:backup:v1:') },
];
const CURRENT = FORMATS[0];
// A backup is restored into localStorage, so it can never usefully be larger than this.
const MAX_PLAIN = 256 * 1024 * 1024;

const pipe = async (bytes, stream) => new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer());
const startsWith = (bytes, prefix) => bytes.length > prefix.length && prefix.every((b, i) => bytes[i] === b);

/** Gunzip, refusing to inflate past MAX_PLAIN rather than running out of memory. */
async function gunzip(bytes) {
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_PLAIN) { await reader.cancel(); throw new Error('This backup is too large to restore in a browser.'); }
    parts.push(value);
  }
  return C.concat(...parts);
}

/**
 * Seal a backup of `messages` ({id: {c, p, s}}) as file bytes. Throws if the
 * post-quantum seal is unavailable; there is no classical fallback.
 */
export async function pack(messages, me, identity, host = location.host) {
  const json = C.utf8(JSON.stringify({ v: CURRENT.v, user: me.username, server: host, created: Date.now(), messages }));
  const packed = await pipe(json, new CompressionStream('gzip'));
  const signature = C.signDetached(C.concat(CURRENT.domain, packed), identity.signSecret);
  return C.concat(CURRENT.magic, PqSeal.seal(identity, PqSeal.PURPOSE.backup, C.concat(signature, packed)));
}

/** Build the backup file. Resolves to {blob, count}. */
export async function create(me, identity) {
  const messages = {};
  let count = 0;
  for (const k of Mls.kept()) {
    if (k.c == null) continue; // entries from before history sync do not say where they belong
    messages[k.id] = { c: k.c, p: k.p, s: k.s };
    count++;
  }
  const bytes = await pack(messages, me, identity);
  return { blob: new Blob([bytes], { type: 'application/octet-stream' }), count };
}

/** Open and check backup file bytes. Resolves to its contents or throws a readable error. */
export async function unpack(bytes, me, identity) {
  const format = FORMATS.find((f) => startsWith(bytes, f.magic));
  if (!format) throw new Error('That is not an AMS backup file, or it was made by a newer version of AMS.');
  const body = bytes.slice(format.magic.length);
  if (format.v === 2 && !PqSeal.labelledHybrid(body)) throw new Error('This backup says it is post-quantum sealed but is not. Nothing was restored.');
  let inner;
  try {
    inner = format.v === 2
      ? PqSeal.open(identity, PqSeal.PURPOSE.backup, body)
      : C.openKey(body, identity.boxPublic, identity.boxSecret);
  } catch (e) {
    if (format.v === 2 && !PqSeal.ready()) throw e;
    throw new Error('This backup is for another account, or the file is damaged.');
  }
  const signature = inner.slice(0, 64);
  const packed = inner.slice(64);
  if (inner.length <= 64 || !C.verifyDetached(signature, C.concat(format.domain, packed), identity.signPublic)) {
    throw new Error('This backup was not made by your account. Nothing was restored.');
  }
  const json = await gunzip(packed);
  const data = JSON.parse(new TextDecoder().decode(json));
  if (data?.v !== format.v || data.user !== me.username || typeof data.messages !== 'object' || data.messages === null) {
    throw new Error('This backup is for another account.');
  }
  return data;
}

/** Open and check a backup file. Resolves to its contents or throws a readable error. */
export async function open(file, me, identity) {
  return unpack(new Uint8Array(await file.arrayBuffer()), me, identity);
}
