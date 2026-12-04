// Encrypted backups of message history, as a file the user keeps.
//
// MLS history lives only on the devices that read it (and in the history they hand to
// new devices of the same account). A backup lets someone who loses every device get it
// back: they recover the account with a recovery code, then restore the file.
//
// File layout: "AMS-BACKUP-1\n" ‖ crypto_box_seal(signature₆₄ ‖ gzip(json), account box key)
//
// The seal hides the contents from anyone without the account key. A sealed box does
// not say who made it, so the gzip bytes are also signed (Ed25519) with the account's
// signing key under a domain label, and a restore refuses anything not signed by this
// account: nobody can hand the user a forged history to import.

import * as C from './crypto.js';
import * as Mls from './mls.js';

const MAGIC = C.utf8('AMS-BACKUP-1\n');
const DOMAIN = C.utf8('ams:backup:v1:');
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

/** Build the backup file. Resolves to {blob, count}. */
export async function create(me, identity) {
  const messages = {};
  let count = 0;
  for (const k of Mls.kept()) {
    if (k.c == null) continue; // entries from before history sync do not say where they belong
    messages[k.id] = { c: k.c, p: k.p, s: k.s };
    count++;
  }
  const json = C.utf8(JSON.stringify({ v: 1, user: me.username, server: location.host, created: Date.now(), messages }));
  const packed = await pipe(json, new CompressionStream('gzip'));
  const signature = C.signDetached(C.concat(DOMAIN, packed), identity.signSecret);
  const sealed = C.sealKey(C.concat(signature, packed), identity.boxPublic);
  return { blob: new Blob([MAGIC, sealed], { type: 'application/octet-stream' }), count };
}

/** Open and check a backup file. Resolves to its contents or throws a readable error. */
export async function open(file, me, identity) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!startsWith(bytes, MAGIC)) throw new Error('That is not an AMS backup file.');
  let inner;
  try {
    inner = C.openKey(bytes.slice(MAGIC.length), identity.boxPublic, identity.boxSecret);
  } catch {
    throw new Error('This backup is for another account, or the file is damaged.');
  }
  const signature = inner.slice(0, 64);
  const packed = inner.slice(64);
  if (inner.length <= 64 || !C.verifyDetached(signature, C.concat(DOMAIN, packed), identity.signPublic)) {
    throw new Error('This backup was not made by your account. Nothing was restored.');
  }
  const json = await gunzip(packed);
  const data = JSON.parse(new TextDecoder().decode(json));
  if (data?.v !== 1 || data.user !== me.username || typeof data.messages !== 'object' || data.messages === null) {
    throw new Error('This backup is for another account.');
  }
  return data;
}
