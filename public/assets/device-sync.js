// Device sync: the MLS history one of an account's devices has read, handed to another
// device of the same account when it joins (MLS keys are used once, so a new device
// cannot decrypt the old messages itself).
//
// Blob layout (base64): crypto_box_seal(signature₆₄ ‖ json, account box key)
//   signature = Ed25519(DOMAIN ‖ json) under the account identity signing key
//   json      = {v: 2, id, from: {row, device_id}, to: {row, device_id},
//                conversation_id, created, messages: {messageId: {p, s}}}
//
// A sealed box hides the contents but does not say who made it: anyone holding the
// account's public box key, the server included, can seal one. So the JSON is signed
// the way backups are (backup.js), and the signature covers every field, including the
// recipient device and a random id, so a blob cannot be replayed to another device,
// moved to another conversation or reapplied. Applying is insert-only: an entry the
// device already keeps is never replaced.
//
// Blobs written before signing (v1: the bare sealed JSON) cannot be told apart from a
// forgery and are refused.

import * as C from './crypto.js';

const DOMAIN = C.utf8('ams:device-sync:v2:');
const VERSION = 2;

export class SyncRefused extends Error {
  constructor(message, legacy = false) {
    super(message);
    this.name = 'SyncRefused';
    this.legacy = legacy;
  }
}

const legacyLayout = (inner) => {
  try { return typeof JSON.parse(new TextDecoder().decode(inner))?.conversation_id === 'number'; } catch { return false; }
};
const sameDevice = (a, b) => !!a && !!b && a.row === b.row && a.device_id === b.device_id;

/**
 * Seal and sign one conversation's kept history for another device of this account.
 * `from` and `to` are {row, device_id}. Returns the blob as base64.
 */
export function seal({ from, to, conversationId, messages }, identity) {
  const json = C.utf8(JSON.stringify({
    v: VERSION,
    id: C.hex(C.random(16)),
    from: { row: from.row, device_id: from.device_id },
    to: { row: to.row, device_id: to.device_id },
    conversation_id: conversationId,
    created: Date.now(),
    messages,
  }));
  const signature = C.signDetached(C.concat(DOMAIN, json), identity.signSecret);
  return C.b64(C.sealKey(C.concat(signature, json), identity.boxPublic));
}

/**
 * Open a blob as the server handed it over ({from_device, conversation_id, blob}) on
 * the device `me` ({row, device_id}). Returns {id, conversationId, messages} or throws
 * SyncRefused. `identity` is this account's own key pair; its signing key is the one
 * the transparency log holds for the account (the audit checks that).
 */
export function open(item, me, identity) {
  let inner;
  try {
    inner = C.openKey(C.unb64(item.blob), identity.boxPublic, identity.boxSecret);
  } catch {
    throw new SyncRefused('not sealed to this account');
  }
  const signature = inner.slice(0, 64);
  const json = inner.slice(64);
  if (inner.length <= 64 || !C.verifyDetached(signature, C.concat(DOMAIN, json), identity.signPublic)) {
    // Checked only after the signature fails: a real signature can begin with '{' too.
    if (legacyLayout(inner)) throw new SyncRefused('unsigned sync blob from an older client', true);
    throw new SyncRefused('not signed by this account');
  }
  let data;
  try { data = JSON.parse(new TextDecoder().decode(json)); } catch { throw new SyncRefused('malformed'); }
  if (data?.v !== VERSION || typeof data.id !== 'string' || !/^[0-9a-f]{32}$/.test(data.id)) throw new SyncRefused('malformed');
  if (!sameDevice(data.to, me)) throw new SyncRefused('addressed to another device');
  if (data.conversation_id !== item.conversation_id) throw new SyncRefused('for another conversation');
  if (data.from?.row !== item.from_device) throw new SyncRefused('the server names a different sending device');
  if (typeof data.messages !== 'object' || data.messages === null || Array.isArray(data.messages)) throw new SyncRefused('malformed');
  return { id: data.id, conversationId: data.conversation_id, messages: data.messages };
}

/**
 * Put an opened blob's messages into the kept store, insert-only. `store` provides
 * recall(id), remember(id, payload, conversationId, sender), expired(payload),
 * seenBefore(blobId) and markSeen(blobId). Returns how many entries were added.
 */
export function apply(opened, store) {
  if (store.seenBefore(opened.id)) return 0;
  let added = 0;
  for (const [key, rec] of Object.entries(opened.messages)) {
    const id = Number(key);
    if (!Number.isSafeInteger(id) || id <= 0 || String(id) !== key) continue;
    if (!rec || typeof rec !== 'object' || !rec.p || typeof rec.p !== 'object') continue;
    if (store.expired(rec.p)) continue;
    if (store.recall(id)) continue;
    store.remember(id, rec.p, opened.conversationId, typeof rec.s === 'string' ? rec.s : null);
    added++;
  }
  store.markSeen(opened.id);
  return added;
}
