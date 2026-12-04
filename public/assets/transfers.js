// Large file transfers: sealed 1 MiB chunks, uploaded and downloaded with retries, and
// resumable after a reload or a lost connection.
//
// The per-file key is random and travels inside the MLS message, as for small files.
// Each chunk is sealed on its own (see C.sealChunk). The server stores chunks as they
// arrive and reports which ones it has, so an interrupted upload sends only the rest.
// To resume after a reload, this browser keeps a record of each unfinished upload
// (conversation, file id, key, name, size), sealed under a key derived from the
// identity. The file itself is not kept: the user picks it again, and it must match
// the name, size and modification time recorded.

import * as C from './crypto.js';
import { api, apiBytes, ApiError } from './api.js';

export const CHUNK = 1024 * 1024;
export const MAX_BYTES = 2048 * CHUNK;
const PARALLEL = 3;
const TRIES = 5;
const AD = C.utf8('ams:uploads:v1');
let key = null;
let storageKey = null;

export function init(me, identity) {
  key = C.blake2b(C.concat(C.utf8('ams:uploads:v1:'), identity.signSecret), 32);
  storageKey = `ams.uploads.${me.id}`;
}

/* ------------------------------------------------------------ pending uploads */

/** Unfinished uploads recorded in this browser: {id, cid, k, name, type, size, modified, chunks}. */
export function pending() {
  if (!key) return [];
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return [];
    const bytes = C.unb64(raw);
    const list = JSON.parse(new TextDecoder().decode(C.aeadDecrypt(bytes.slice(C.NONCE_BYTES), AD, bytes.slice(0, C.NONCE_BYTES), key)));
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function savePending(list) {
  if (!key) return;
  if (!list.length) { localStorage.removeItem(storageKey); return; }
  const nonce = C.random(C.NONCE_BYTES);
  localStorage.setItem(storageKey, C.b64(C.concat(nonce, C.aeadEncrypt(C.utf8(JSON.stringify(list)), AD, nonce, key))));
}

export function forget(id) {
  savePending(pending().filter((p) => p.id !== id));
}

/* ------------------------------------------------------------------- helpers */

const transient = (e) => !(e instanceof ApiError) || e.status === 429 || e.status >= 500;
const sleep = (ms, signal) => new Promise((resolve, reject) => {
  const t = setTimeout(resolve, ms);
  signal?.addEventListener('abort', () => { clearTimeout(t); reject(new DOMException('Cancelled', 'AbortError')); }, { once: true });
});

/** Run `fn` until it succeeds, backing off on network errors, 429 and 5xx. */
async function retry(fn, signal) {
  for (let attempt = 1; ; attempt++) {
    signal?.throwIfAborted();
    try {
      return await fn();
    } catch (e) {
      if (signal?.aborted || !transient(e) || attempt >= TRIES) throw e;
      await sleep(Math.min(16000, 500 * 2 ** attempt), signal);
    }
  }
}

/* -------------------------------------------------------------------- upload */

/**
 * Upload `file` to MLS conversation `cid` (new, or resuming `record`). Resolves to the
 * attachment descriptor that goes inside the message.
 */
export async function upload(cid, file, { record = null, onProgress = () => {}, signal } = {}) {
  if (file.size > MAX_BYTES) throw new Error('Files are limited to 2 GB.');
  const chunks = Math.max(1, Math.ceil(file.size / CHUNK));
  const rec = record ?? {
    id: C.hex(C.random(16)), cid, k: C.b64(C.random(32)),
    name: (file.name || 'file').slice(0, 120), type: file.type || 'application/octet-stream',
    size: file.size, modified: file.lastModified, chunks,
  };
  if (record && (record.size !== file.size || record.modified !== file.lastModified || record.chunks !== chunks)) {
    throw new Error(`That is not the same file. Pick ${record.name} (${record.size} bytes).`);
  }
  const fileKey = C.unb64(rec.k);
  if (!record) savePending([...pending(), rec]);

  let status;
  try {
    status = await retry(() => api(`/api/conversations/${rec.cid}/uploads`, { method: 'POST', body: { id: rec.id, chunks } }), signal);
  } catch (e) {
    // Refused outright (too many pending, not an MLS conversation): nothing to resume.
    if (!record && !transient(e) && !signal?.aborted) forget(rec.id);
    throw e;
  }
  const have = new Set(status.received);
  const todo = [...Array(chunks).keys()].filter((i) => !have.has(i));
  let done = have.size;
  onProgress(done / chunks);

  const worker = async () => {
    while (todo.length) {
      const i = todo.shift();
      const plain = new Uint8Array(await file.slice(i * CHUNK, Math.min(file.size, (i + 1) * CHUNK)).arrayBuffer());
      const sealed = C.sealChunk(plain, fileKey, rec.cid, rec.id, i, chunks);
      await retry(() => api(`/api/uploads/${rec.id}/chunks/${i}`, { method: 'POST', raw: sealed }), signal);
      onProgress(++done / chunks);
    }
  };
  await Promise.all(Array.from({ length: Math.min(PARALLEL, todo.length) }, worker));
  await retry(() => api(`/api/uploads/${rec.id}/complete`, { method: 'POST', body: {} }), signal);
  forget(rec.id);
  return { id: rec.id, name: rec.name, type: rec.type, size: rec.size, chunks, k: rec.k };
}

/* ------------------------------------------------------------------ download */

/**
 * Fetch and open every chunk of a large attachment, in order, with retries. Each chunk
 * becomes its own Blob straight away, so the browser can keep big files out of memory.
 */
export async function download(cid, att, fileKey, { onProgress = () => {}, signal } = {}) {
  const count = att.chunks;
  const parts = new Array(count);
  let next = 0;
  let done = 0;
  const worker = async () => {
    while (next < count) {
      const i = next++;
      const sealed = await retry(() => apiBytes(`/api/attachments/${att.id}/chunks/${i}`), signal);
      let plain;
      try {
        plain = C.openChunk(sealed, fileKey, cid, att.id, i, count);
      } catch {
        throw new Error('This file was altered or damaged; it does not decrypt.');
      }
      parts[i] = new Blob([plain]);
      onProgress(++done / count);
    }
  };
  await Promise.all(Array.from({ length: Math.min(PARALLEL, count) }, worker));
  return new Blob(parts, { type: att.type });
}
