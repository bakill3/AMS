// Privacy relay: send a sealed-sender post through a server somebody else runs.
//
// The whole request (path, body, and a fresh public key for the answer) is sealed to the
// home server's relay key, which the server signs with its transparency log key, and
// posted to the relay with nothing but the home server's origin. The relay forwards the
// blob and returns the server's answer, itself sealed to the fresh key. The home server
// sees the relay's address; the relay sees ours and nothing about the group. Only sealed
// posts travel this way: everything else carries a session anyway.

import * as C from './crypto.js';
import { api, ApiError } from './api.js';

const KEY = 'ams.relay';
let gate = null;   // {publicKey: Uint8Array, relays: string[], problem?: string}

export const relays = () => gate?.relays ?? [];
export const problem = () => gate?.problem ?? null;
export const chosen = () => { try { return localStorage.getItem(KEY) || null; } catch { return null; } };
export const enabled = () => gate?.publicKey !== undefined && relays().includes(chosen());
export function choose(url) {
  try { url ? localStorage.setItem(KEY, url) : localStorage.removeItem(KEY); } catch { /* storage unavailable */ }
}

/** Fetch the gate key once per session and check it against the pinned log key. */
export async function init() {
  let r;
  try { ({ relay: r } = await api('/api/relay/key')); } catch { gate = { relays: [], problem: 'The relay key could not be fetched.' }; return; }
  let pinnedLog = null;
  try { pinnedLog = JSON.parse(localStorage.getItem('ams.transparency') || 'null')?.logKey ?? null; } catch { /* storage unavailable */ }
  const relaysListed = Array.isArray(r.relays) ? r.relays.filter((u) => typeof u === 'string') : [];
  if (pinnedLog && pinnedLog !== r.log_public_key) { gate = { relays: relaysListed, problem: 'The relay key is signed by a key other than the pinned transparency log key.' }; return; }
  let valid = false;
  try { valid = C.verifyDetached(C.unb64(r.signature), C.concat(C.utf8('ams:relay-key:v1:'), C.unb64(r.public_key)), C.unb64(r.log_public_key)); } catch { valid = false; }
  if (!valid) { gate = { relays: relaysListed, problem: 'The relay key signature is invalid.' }; return; }
  gate = { publicKey: C.unb64(r.public_key), relays: relaysListed };
}

/** POST `body` to `path` on the home server through the chosen relay. Resolves like api(). */
export async function post(path, body) {
  const relay = chosen();
  if (!enabled()) throw new ApiError('No relay is configured.', 0);
  const reply = C.boxKeypair();
  const sealed = C.b64(C.sealKey(C.utf8(JSON.stringify({ path, body, reply_key: C.b64(reply.publicKey) })), gate.publicKey));
  const res = await fetch(`${relay}/`, {
    method: 'POST', credentials: 'omit', mode: 'cors',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ target: location.origin, sealed }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || typeof data.sealed !== 'string') throw new ApiError(data.error || `The relay failed (${res.status}).`, res.status);
  let answer;
  try { answer = JSON.parse(new TextDecoder().decode(C.openKey(C.unb64(data.sealed), reply.publicKey, reply.privateKey))); } catch { throw new ApiError('The relay returned an answer this browser cannot open.', 502); }
  if (answer.status >= 400) throw new ApiError(answer.body?.error || `Request failed (${answer.status})`, answer.status);
  return answer.body;
}
