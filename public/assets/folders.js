// Chat folders, sealed in the browser and kept for the account on the server.
//
// Telegram keeps folder definitions on its servers in the clear, which tells the server
// how each user files their chats. Here the list is encrypted under a key derived from
// the unlocked identity before it leaves the browser, padded to 256-byte blocks, and
// stored with a version so two devices editing at once merge instead of overwriting.

import * as C from './crypto.js';
import { api } from './api.js';

const AD = C.utf8('ams:folders:v1');
const PAD = 256;
export const MAX_FOLDERS = 20;
export const MAX_NAME = 32;

let key = null;
let version = 0;
let folders = [];
let onChange = () => {};

/** Unlock for this account and load the folders. `changed()` runs after each update. */
export async function init(identity, changed) {
  key = C.blake2b(C.concat(C.utf8('ams:folders:v1:'), identity.signSecret), 32);
  onChange = changed;
  await reload();
}

/** Custom folders, in the user's order: {id, name, cids: [conversation id]}. */
export const list = () => folders;

/** Fetch the current list, e.g. after another device changed it. */
export async function reload() {
  const r = await api('/api/account/blobs/folders');
  version = r.version;
  folders = r.blob ? open(r.blob) : [];
  onChange();
}

function open(b64) {
  try {
    const bytes = C.unb64(b64);
    const plain = C.aeadDecrypt(bytes.slice(C.NONCE_BYTES), AD, bytes.slice(0, C.NONCE_BYTES), key);
    const parsed = JSON.parse(new TextDecoder().decode(plain));
    return Array.isArray(parsed) ? parsed.filter(valid).slice(0, MAX_FOLDERS) : [];
  } catch (e) {
    // Not ours, or damaged: show none rather than guess. Saving would replace it.
    console.warn('folders could not be opened', e);
    return [];
  }
}

const valid = (f) => f && typeof f.id === 'string' && typeof f.name === 'string' && Array.isArray(f.cids);

function seal(list) {
  const json = C.utf8(JSON.stringify(list));
  // nonce + plaintext + tag must fill whole blocks; JSON ignores the trailing spaces.
  const overhead = C.NONCE_BYTES + 16;
  const size = Math.ceil((json.length + overhead) / PAD) * PAD - overhead;
  const padded = new Uint8Array(size).fill(0x20);
  padded.set(json);
  const nonce = C.random(C.NONCE_BYTES);
  return C.b64(C.concat(nonce, C.aeadEncrypt(padded, AD, nonce, key)));
}

/**
 * Change the list. `edit(list)` returns the new list; if another device saved first, the
 * latest list is loaded and `edit` runs again on it, so neither change is lost.
 */
export async function update(edit) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const next = edit(folders.map((f) => ({ ...f, cids: [...f.cids] })));
    if (next.length > MAX_FOLDERS) throw new Error(`At most ${MAX_FOLDERS} folders.`);
    try {
      const r = await api('/api/account/blobs/folders', { method: 'POST', body: { version, blob: seal(next) } });
      version = r.version;
      folders = next;
      onChange();
      return;
    } catch (e) {
      if (e.status !== 409) throw e;
      await reload();
    }
  }
  throw new Error('Folders kept changing on another device. Try again.');
}

export const newId = () => C.hex(C.random(6));
