// Encrypted calls over WebRTC.
//
// Media runs peer to peer over DTLS-SRTP, which every browser already implements; a
// TURN server, when one is configured, relays ciphertext only. What WebRTC leaves open
// is the signalling: whoever carries the offers can swap the DTLS fingerprints and sit
// in the middle. Here every offer and answer is an MLS application message, so the
// fingerprint a browser checks was authenticated by the group, and the server only sees
// sealed messages of the usual padded sizes.
//
// Group calls are a mesh: each pair of devices has its own connection. Whoever joined
// first (lower server message id) sends the offer, so two devices never offer to each
// other at once. ICE is gathered in full before an offer or answer goes out, which costs
// a second or two but keeps signalling to one message each way.

import { h, icon } from './dom.js';

export const MAX_PEERS = 7; // eight devices in one call
// A signal is acted on only if the time its sender wrote inside it is this close to
// ours. The server cannot change that time, so it cannot hold a ring back and deliver
// it later, and devices whose clocks are further apart than this cannot call.
const FRESH_MS = 120_000;
const GATHER_MS = 4000;
const MAX_SDP = 60_000;
const RING_MS = 45_000; // unanswered rings stop after this
const OPS = new Set(['ring', 'join', 'offer', 'answer', 'leave', 'decline']);

let hooks = null;
let active = null;
let incoming = null;
const seen = new Set();
const live = new Map(); // call id -> set of device handles in it

/**
 * hooks: {
 *   send(conversationId, call) -> Promise<message id>,
 *   self() -> this device's MLS credential "username/device",
 *   ice() -> Promise<RTCConfiguration>,
 *   name(handle, conversationId) -> display name,
 *   title(conversationId) -> conversation name,
 *   direct(conversationId) -> true for a one-to-one conversation,
 *   changed(conversationId) -> a call in that conversation started or ended (redraw rows),
 *   members(conversationId) -> Set of MLS credentials of devices that may be in a call
 *     (leaves of the current tree, minus devices revoked or no longer members),
 *   toast(text, kind?)
 * }
 */
// Every signal carries the sender's clock; MLS authenticates it with the rest.
const signal = (cid, call) => hooks.send(cid, { ...call, at: Date.now() });

export function init(h0) {
  hooks = h0;
  addEventListener('pagehide', () => { if (active) leave(false); });
}

export const current = () => active;
// A call counts as going on while someone is in it and the last signal about it is
// recent; devices that crash or lose the network never send 'leave', so a call nobody
// has signalled about for a while is treated as over.
const LIVE_MS = 10 * 60_000;
export const isLive = (id) => {
  const entry = live.get(id);
  return !!entry && entry.who.size > 0 && Date.now() - entry.at < LIVE_MS && active?.id !== id;
};
// Calls through the TURN relay only, so the other side never learns this browser's address.
export const relayOnly = () => localStorage.getItem('ams.callRelayOnly') === '1';
export const setRelayOnly = (on) => (on ? localStorage.setItem('ams.callRelayOnly', '1') : localStorage.removeItem('ams.callRelayOnly'));
export const supported = () => typeof RTCPeerConnection !== 'undefined' && !!navigator.mediaDevices?.getUserMedia;
const userOf = (handle) => String(handle).split('/')[0];
const randomId = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');

function track(id, op, from, at = Date.now()) {
  if (!live.has(id)) live.set(id, { who: new Set(), at: 0 });
  const entry = live.get(id);
  entry.at = Math.max(entry.at, at);
  const before = isLive(id);
  if (op === 'ring' || op === 'join') entry.who.add(from);
  if (op === 'leave') entry.who.delete(from);
  if (isLive(id) !== before) changedIn.add(id);
}

// Calls whose live state changed since the app last redrew; flushed after each signal.
const changedIn = new Set();
function flushChanged(cid) {
  if (!changedIn.size) return;
  changedIn.clear();
  hooks.changed?.(cid);
}

/**
 * Feed a decrypted call payload. `from` is the sender's MLS credential (this device's
 * own for what it sent), or null when unknown, as for history kept from before a reload
 * or a message the server delivers again: only a fresh MLS decryption names a sender.
 */
export function receive(conversationId, msg, from) {
  const call = msg.payload?.call;
  if (!hooks || !call || !from || seen.has(msg.id)) return;
  seen.add(msg.id);
  if (typeof call.id !== 'string' || !/^[0-9a-f]{32}$/.test(call.id) || !OPS.has(call.op)) return;
  const own = from === hooks.self();
  // MLS proves which leaf sent this. Only fresh signals from current members count, both
  // for answering and for whether a call shows as going on; a leaf that is about to be
  // removed (its device was revoked, or its owner left) is no longer someone to talk to.
  if (!own && !(typeof call.at === 'number' && Math.abs(Date.now() - call.at) < FRESH_MS)) return;
  if (!own && !hooks.members(conversationId).has(from)) return;
  track(call.id, call.op, from, call.at);
  flushChanged(conversationId);
  if (own) return;
  const mineElsewhere = userOf(from) === userOf(hooks.self());
  const forMe = call.to === hooks.self();

  switch (call.op) {
    case 'ring':
      if (mineElsewhere || active || incoming) return;
      incoming = { id: call.id, cid: conversationId, from, video: call.video === true };
      setTimeout(() => {
        if (incoming?.id !== call.id) return;
        incoming = null;
        render();
        hooks.toast(`Missed call from ${hooks.name(from, conversationId)}`);
      }, RING_MS);
      render();
      return;
    case 'join':
      if (incoming?.id === call.id && mineElsewhere) { incoming = null; hooks.toast('Answered on another device'); render(); }
      if (active?.id !== call.id) return;
      if (active.joinSeq === null) active.pendingJoins.push({ from, seq: msg.id });
      else if (active.joinSeq < msg.id) offerTo(from);
      return;
    case 'offer':
      if (forMe && active?.id === call.id && typeof call.sdp === 'string' && call.sdp.length < MAX_SDP) answer(from, call.sdp);
      return;
    case 'answer': {
      const p = forMe && active?.id === call.id ? active.peers.get(from) : null;
      if (p && p.pc.signalingState === 'have-local-offer' && typeof call.sdp === 'string' && call.sdp.length < MAX_SDP) {
        p.pc.setRemoteDescription({ type: 'answer', sdp: call.sdp }).catch((e) => drop(from, `Could not connect: ${e.message}`));
      }
      return;
    }
    case 'leave':
      if (incoming?.id === call.id && incoming.from === from) { incoming = null; hooks.toast(`Missed call from ${hooks.name(from, conversationId)}`); render(); }
      if (active?.id === call.id) {
        drop(from);
        if (active.hadPeer && active.peers.size === 0) endAndLeave('Call ended');
      }
      return;
    case 'decline':
      if (incoming?.id === call.id && mineElsewhere) { incoming = null; render(); }
      if (!forMe || active?.id !== call.id) return;
      // In a group one person declining leaves the call ringing for the others.
      if (hooks.direct(conversationId) && active.peers.size === 0) end(`${hooks.name(from, conversationId)} declined`);
      else hooks.toast(`${hooks.name(from, conversationId)} declined`);
  }
}

/**
 * Re-check a call against the conversation after its membership changed. Each pair of
 * devices has its own DTLS keys, so closing a removed device's connection is enough:
 * it never held the keys of the connections between the others.
 */
export function reconcile(cid) {
  if (incoming?.cid === cid && !hooks.members(cid).has(incoming.from)) { incoming = null; render(); }
  if (active?.cid !== cid) return;
  const members = hooks.members(cid);
  if (!members.has(hooks.self())) return end('You are no longer in this conversation, so the call ended.');
  for (const handle of [...active.peers.keys()]) {
    if (!members.has(handle)) drop(handle, `${hooks.name(handle, cid)} was removed from the call`);
  }
  // No leave signal here: the membership change that ended the call reaches every
  // device, and posting into a group that still has a stale leaf would race the commit
  // that removes it.
  if (active.hadPeer && active.peers.size === 0) { live.delete(active.id); end('Call ended'); }
}

/** End everything at once, for example when this device is revoked. */
export function endAll(message) {
  incoming = null;
  if (active) end(message); else render();
}

async function media(video) {
  try {
    return await navigator.mediaDevices.getUserMedia({ audio: true, video });
  } catch (e) {
    if (!video) throw e;
    hooks.toast('Camera unavailable; joining with audio only.');
    return navigator.mediaDevices.getUserMedia({ audio: true, video: false });
  }
}

function blank(id, cid, video) {
  return { id, cid, video, joinSeq: null, pendingJoins: [], local: null, screen: null, peers: new Map(), hadPeer: false, muted: false, startedAt: Date.now(), el: null };
}

export async function start(cid, video) {
  if (active) return hooks.toast('You are already in a call.');
  const id = randomId();
  active = blank(id, cid, video);
  try {
    active.local = await media(video);
    render();
    const seq = await signal(cid, { id, op: 'ring', video });
    joined(seq);
    active.noAnswer = setTimeout(() => {
      if (active?.id === id && !active.hadPeer && active.peers.size === 0) { leave(true); hooks.toast('No answer'); }
    }, RING_MS);
  } catch (e) {
    end();
    hooks.toast(e.name === 'NotAllowedError' ? 'Microphone access was refused.' : e.message);
  }
}

export async function accept() {
  if (!incoming || active) return;
  const { id, cid, video } = incoming;
  incoming = null;
  return enter(id, cid, video);
}

/** Join a call that is still going, from its row in the conversation. */
export function join(cid, id, video) {
  if (active) return hooks.toast('You are already in a call.');
  if (incoming?.id === id) incoming = null;
  return enter(id, cid, video);
}

async function enter(id, cid, video) {
  active = blank(id, cid, video);
  try {
    active.local = await media(video);
    render();
    const seq = await signal(cid, { id, op: 'join' });
    joined(seq);
  } catch (e) {
    end();
    hooks.toast(e.name === 'NotAllowedError' ? 'Microphone access was refused.' : e.message);
  }
}

export function decline() {
  if (!incoming) return;
  const { id, cid, from } = incoming;
  incoming = null;
  render();
  signal(cid, { id, op: 'decline', to: from }).catch(() => {}); // unanswered, the ring stops after RING_MS
}

// Our join has a server id now: offer to anyone who joined after us while it was in flight.
function joined(seq) {
  if (!active) return;
  active.joinSeq = seq;
  for (const j of active.pendingJoins.splice(0)) if (j.seq > seq) offerTo(j.from);
}

function leave(notify = true) {
  if (!active) return;
  const { id, cid } = active;
  // Whoever hangs up last ends the call for this device's view too; the others' joins are
  // only known from their signals, and a device the call ended on never sends a leave.
  if (notify && active.peers.size === 0) live.delete(id);
  end();
  if (notify) signal(cid, { id, op: 'leave' }).catch(() => {}); // a call nobody signals about ends after LIVE_MS
}
export const hangUp = () => leave(true);

// The call ended under us (everyone else left): say so, so nobody's view keeps it open.
function endAndLeave(message) {
  if (!active) return;
  const { id, cid } = active;
  end(message);
  signal(cid, { id, op: 'leave' }).catch(() => {});
}

function end(message) {
  if (!active) return;
  clearTimeout(active.noAnswer);
  // Our own leave is never fed back through receive(); record it here.
  live.get(active.id)?.who.delete(hooks.self());
  const cid = active.cid;
  queueMicrotask(() => hooks.changed?.(cid));
  for (const handle of [...active.peers.keys()]) drop(handle);
  for (const s of [active.local, active.screen]) s?.getTracks().forEach((t) => t.stop());
  active = null;
  render();
  if (message) hooks.toast(message);
}

function drop(handle, why) {
  const p = active?.peers.get(handle);
  if (!p) return;
  p.pc.close();
  active.peers.delete(handle);
  render();
  if (why) hooks.toast(why);
}

function gathered(pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, GATHER_MS);
    pc.addEventListener('icegatheringstatechange', () => {
      if (pc.iceGatheringState === 'complete') { clearTimeout(timer); resolve(); }
    });
  });
}

const outgoingVideo = () => active.screen?.getVideoTracks()[0] ?? active.local?.getVideoTracks()[0] ?? null;

// Point the audio and video senders at our current tracks. Both transceivers exist from
// the start, so muting, the camera and screen sharing never need a new offer.
function attach(p) {
  const [audio, video] = p.pc.getTransceivers();
  audio.direction = 'sendrecv';
  video.direction = 'sendrecv';
  audio.sender.replaceTrack(active.local?.getAudioTracks()[0] ?? null);
  video.sender.replaceTrack(outgoingVideo());
}

async function peer(handle) {
  if (active.peers.has(handle)) drop(handle);
  if (active.peers.size >= MAX_PEERS) throw new Error('This call is full.');
  const pc = new RTCPeerConnection(await hooks.ice());
  const stream = new MediaStream();
  const el = h('video', { autoplay: true, playsinline: true });
  el.srcObject = stream;
  const p = { handle, pc, stream, el, state: 'connecting' };
  pc.addEventListener('track', (e) => {
    stream.addTrack(e.track);
    // Camera and screen changes show up as the track muting and unmuting.
    e.track.addEventListener('mute', render);
    e.track.addEventListener('unmute', render);
    render();
  });
  pc.addEventListener('connectionstatechange', () => {
    p.state = pc.connectionState;
    if (p.state === 'connected' && active) { active.hadPeer = true; route(p); }
    if (p.state === 'failed') drop(handle, `Lost the connection to ${hooks.name(handle, active?.cid)}`);
    else render();
  });
  active.peers.set(handle, p);
  render();
  return p;
}

// Whether the connection runs through the TURN relay, read from the selected candidate
// pair, so the user can see that the relay-only setting took effect.
async function route(p) {
  try {
    const stats = await p.pc.getStats();
    let pair = null;
    stats.forEach((s) => { if (s.type === 'transport' && s.selectedCandidatePairId) pair = stats.get(s.selectedCandidatePairId); });
    if (!pair) stats.forEach((s) => { if (s.type === 'candidate-pair' && s.nominated && s.state === 'succeeded') pair = s; });
    p.relayed = pair ? stats.get(pair.localCandidateId)?.candidateType === 'relay' : false;
    render();
  } catch { /* stats are informational */ }
}

async function offerTo(handle) {
  const call = active;
  try {
    const p = await peer(handle);
    p.pc.addTransceiver('audio');
    p.pc.addTransceiver('video');
    attach(p);
    await p.pc.setLocalDescription();
    await gathered(p.pc);
    if (active !== call) return;
    await signal(call.cid, { id: call.id, op: 'offer', to: handle, sdp: p.pc.localDescription.sdp });
  } catch (e) {
    drop(handle, `Could not call ${hooks.name(handle, call.cid)}: ${e.message}`);
  }
}

async function answer(handle, sdp) {
  const call = active;
  try {
    const p = await peer(handle);
    await p.pc.setRemoteDescription({ type: 'offer', sdp });
    if (p.pc.getTransceivers().length < 2) throw new Error('offer without audio and video');
    attach(p);
    await p.pc.setLocalDescription();
    await gathered(p.pc);
    if (active !== call) return;
    await signal(call.cid, { id: call.id, op: 'answer', to: handle, sdp: p.pc.localDescription.sdp });
  } catch (e) {
    drop(handle, `Could not answer ${hooks.name(handle, call.cid)}: ${e.message}`);
  }
}

function retarget() {
  for (const p of active.peers.values()) attach(p);
  render();
}

export function toggleMute() {
  if (!active?.local) return;
  active.muted = !active.muted;
  active.local.getAudioTracks().forEach((t) => { t.enabled = !active.muted; });
  render();
}

export async function toggleCamera() {
  if (!active?.local) return;
  const cam = active.local.getVideoTracks()[0];
  if (cam) {
    cam.stop();
    active.local.removeTrack(cam);
  } else {
    try {
      const s = await navigator.mediaDevices.getUserMedia({ video: true });
      active.local.addTrack(s.getVideoTracks()[0]);
    } catch {
      return hooks.toast('Camera unavailable.');
    }
  }
  retarget();
}

export async function toggleScreen() {
  if (!active) return;
  if (active.screen) {
    active.screen.getTracks().forEach((t) => t.stop());
    active.screen = null;
    return retarget();
  }
  if (!navigator.mediaDevices?.getDisplayMedia) return hooks.toast('This browser cannot share the screen.');
  try {
    active.screen = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
  } catch {
    return;
  }
  // The browser's own "stop sharing" button ends the track; fall back to the camera.
  active.screen.getVideoTracks()[0].addEventListener('ended', () => { if (active?.screen) { active.screen = null; retarget(); } });
  retarget();
}

/* -------------------------------------------------------------------------- */
/* UI                                                                         */
/* -------------------------------------------------------------------------- */

let ticker = null;
const STATE_LABEL = { new: 'connecting', connecting: 'connecting', connected: 'connected', disconnected: 'reconnecting', failed: 'failed', closed: 'ended' };

function controls() {
  const btn = (label, name, on, handler, extra = '') => h('button', { class: `call-btn ${extra} ${on ? 'on' : ''}`.trim(), type: 'button', title: label, 'aria-label': label, 'aria-pressed': on ? 'true' : 'false', onclick: handler }, icon(name));
  return h('div', { class: 'call-controls' },
    btn(active.muted ? 'Unmute' : 'Mute', 'mic', active.muted, toggleMute),
    btn('Camera', 'video', !!active.local?.getVideoTracks()[0], toggleCamera),
    btn('Share screen', 'screen', !!active.screen, toggleScreen),
    btn('Hang up', 'phone', false, hangUp, 'hangup'));
}

function tile(el, label, state, muted) {
  el.muted = muted;
  // A remote video track exists from the start and stays muted until frames arrive.
  const hasVideo = !!el.srcObject?.getVideoTracks().some((t) => t.readyState === 'live' && !t.muted);
  el.hidden = !hasVideo;
  return h('figure', { class: `call-tile ${hasVideo ? '' : 'audio-only'}`.trim(), dataset: { state } },
    el, hasVideo ? null : h('span', { class: 'call-initial', 'aria-hidden': 'true' }, String(label).trim().charAt(0).toUpperCase() || '?'),
    h('figcaption', {}, label, h('small', {}, state)));
}

function render() {
  let panel = document.getElementById('call-panel');
  let banner = document.getElementById('call-incoming');
  if (incoming) {
    if (!banner) { banner = h('div', { id: 'call-incoming', class: 'call-incoming', role: 'alertdialog', 'aria-live': 'assertive' }); document.body.append(banner); }
    banner.replaceChildren(
      h('span', { class: 'call-pulse' }, icon(incoming.video ? 'video' : 'phone')),
      h('div', { class: 'call-who' }, h('strong', {}, hooks.name(incoming.from, incoming.cid)), h('small', {}, `${incoming.video ? 'Video' : 'Voice'} call · ${hooks.title(incoming.cid)} · end-to-end encrypted`)),
      h('button', { class: 'btn btn-primary', type: 'button', onclick: accept }, 'Accept'),
      h('button', { class: 'btn btn-ghost', type: 'button', onclick: decline }, 'Decline'));
  } else banner?.remove();

  if (!active) { panel?.remove(); clearInterval(ticker); ticker = null; return; }
  if (!panel) { panel = h('section', { id: 'call-panel', class: 'call-panel', 'aria-label': 'Call' }); document.body.append(panel); }
  if (!active.el) { active.el = h('video', { autoplay: true, playsinline: true, class: 'self' }); }
  if (active.el.srcObject !== active.local) active.el.srcObject = active.local;
  const tiles = [tile(active.el, 'You', active.screen ? 'sharing screen' : active.muted ? 'muted' : 'you', true)];
  for (const p of active.peers.values()) tiles.push(tile(p.el, hooks.name(p.handle, active.cid), `${STATE_LABEL[p.state] ?? p.state}${p.state === 'connected' && p.relayed ? ' · via relay' : ''}`, false));
  const status = h('span', { class: 'call-status' });
  panel.replaceChildren(
    h('header', {}, h('strong', {}, hooks.title(active.cid)), status, h('small', { class: 'call-e2ee', title: 'Media is DTLS-SRTP between browsers; the keys were exchanged inside MLS messages.' }, icon('lock'), 'end-to-end encrypted')),
    h('div', { class: `call-grid n${Math.min(tiles.length, 4)}` }, tiles),
    controls());
  const tick = () => {
    const s = Math.floor((Date.now() - active.startedAt) / 1000);
    status.textContent = active.peers.size ? `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}` : 'calling…';
  };
  tick();
  clearInterval(ticker);
  ticker = setInterval(() => { if (active) tick(); }, 1000);
}
