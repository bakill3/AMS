// The composer: replies and edits, sending and transmitting (sealed or MLS), attachments,
// resumable uploads, voice recording, read receipts and typing.
import * as C from '../crypto.js';
import * as Mls from '../mls.js';
import * as Cover from '../cover.js';
import * as Transfers from '../transfers.js';
import * as GroupPins from '../group-pins.js';
import { isHidden } from '../thread-model.js';
import { api } from '../api.js';
import { h, icon, toast, bytes } from '../dom.js';
import { postingLocked, refreshConversation, renderList } from './conversations.js';
import { addEnvelope, decode, drainWelcomes, epochKey, pinOwnGroup, retryUndecoded, upsert } from './envelopes.js';
import { rotate } from './membership.js';
import { timerOf } from './payloads.js';
import { AUDIO_TYPES, IMAGE_TYPES, MAX_CHARS, MAX_FILE, MAX_VOICE_SECONDS, current, els, me, nameOf, rendered, senderName, state, thread } from './state.js';
import { clock, renderHeader, renderMessages } from './thread.js';

let tempSeq = 0;

export function startReply(m) {
  if (typeof m.payload?.id !== 'string') return;
  state.editing = null;
  state.replyTo = m;
  renderComposerContext();
  els.input.focus();
}

export function startEdit(m) {
  if (typeof m.payload?.id !== 'string') return;
  state.replyTo = null;
  state.editing = m;
  clearAttachment();
  els.input.value = m.payload.text ?? '';
  autosize();
  updateComposer();
  renderComposerContext();
  els.input.focus();
  els.input.setSelectionRange(els.input.value.length, els.input.value.length);
}

export function clearComposerContext() {
  if (state.editing) { els.input.value = ''; autosize(); updateComposer(); }
  state.replyTo = null;
  state.editing = null;
  renderComposerContext();
}

/** The chip above the composer that says what the next message does: reply to, or edit. */
export function renderComposerContext() {
  const existing = els.tray.querySelector('.tray-chip.context');
  existing?.remove();
  const m = state.replyTo ?? state.editing;
  if (!m) { if (!els.tray.children.length) els.tray.hidden = true; return; }
  const who = m.sender_id === me.id ? 'yourself' : senderName(m);
  const excerpt = (m.payload?.text || (m.payload?.att?.[0] ? `📎 ${m.payload.att[0].name}` : '')).replace(/\s+/g, ' ').slice(0, 90);
  els.tray.hidden = false;
  els.tray.prepend(h('span', { class: 'tray-chip context', id: 'composer-context' },
    icon(state.editing ? 'edit' : 'reply'),
    h('span', {}, h('strong', {}, state.editing ? 'Editing' : `Replying to ${who}`), excerpt ? ` · ${excerpt}` : ''),
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Cancel', onclick: clearComposerContext }, icon('x'))));
}

/** Keep the open conversation's unsent text (not an edit in progress) for when it is opened again. */
export function saveDraft() {
  if (state.activeId === null || state.editing) return;
  if (els.input.value) state.drafts.set(state.activeId, els.input.value);
  else state.drafts.delete(state.activeId);
}

/** Put a conversation's unsent text, or nothing, in the composer. */
export function restoreDraft(id) {
  els.input.value = state.drafts.get(id) ?? '';
  state.drafts.delete(id);
  autosize();
  updateComposer();
}

export function autosize() {
  els.input.style.height = 'auto';
  els.input.style.height = `${Math.min(els.input.scrollHeight, 180)}px`;
}

export function updateComposer() {
  const len = els.input.value.trim().length;
  els.send.disabled = (len === 0 && !state.attachment) || len > MAX_CHARS;
  const show = els.input.value.length > MAX_CHARS - 500;
  els.counter.hidden = !show;
  if (show) {
    els.counter.textContent = `${els.input.value.length} / ${MAX_CHARS}`;
    els.counter.classList.toggle('over', els.input.value.length > MAX_CHARS);
  }
}

/** Rotate first if the server requires it (someone left) or the key is due for renewal. */
async function ensureFreshEpoch(c) {
  if (!c.rotation_required && !c.rotation_due) return c;
  const { conversation } = await rotate(c);
  toast(c.protocol === 'mls' ? 'Removed stale devices from the group 🔁' : c.rotation_required ? 'Someone left: rotated to a key they never had 🔁' : 'Key rotated on schedule 🔁', 'ok');
  return conversation;
}

// Make sure this epoch has a delivery key on the server. Every member derives the same
// one from the group, so whoever gets here first registers it and the rest just see
// `sealed` on the conversation. A 409 means the epoch moved under us; the caller refreshes.
async function ensureSealed(c) {
  if (c.sealed) return c;
  await Mls.registerDeliveryKey(c);
  c.sealed = true;
  return c;
}

// After our own commit, register the new epoch's delivery key at once. The commit already
// told the server who made it, so this tells it nothing new, and the epoch's first sealed
// post then needs no session-carrying request right before it (internal review #6).
export function sealAfterCommit(conversation) {
  if (conversation?.protocol !== 'mls' || conversation.sealed) return;
  Promise.resolve().then(() => Mls.registerDeliveryKey(conversation)).then(() => {
    const c = state.conversations.get(conversation.id);
    if (c && c.current_epoch === conversation.current_epoch) c.sealed = true;
  }).catch(() => {}); // the first sealed post registers it (ensureSealed)
}

export async function send() {
  let c = current();
  const text = els.input.value.trim();
  const att = state.attachment;
  if (!c || (!text && !att) || text.length > MAX_CHARS || postingLocked(c)) return;

  els.input.value = '';
  autosize();
  clearAttachment();
  updateComposer();
  state.lastTypingSent = 0;

  const editing = state.editing;
  const replyTo = state.replyTo;
  state.editing = null;
  state.replyTo = null;
  renderComposerContext();
  if (editing && text === (editing.payload.text ?? '')) return;

  // An edit changes the text only; attachments stay as they were sent.
  const payload = { v: 2, id: C.hex(C.random(8)), ts: Date.now(), text, ...(att && !editing ? { att: [att] } : {}) };
  if (editing) payload.edit = { of: editing.payload.id };
  else if (timerOf(c)) payload.expires = Date.now() + timerOf(c) * 1000;
  if (replyTo) {
    // The excerpt lets the reply render even where the original is not loaded.
    const who = replyTo.sender_id === me.id ? 'You' : senderName(replyTo);
    payload.reply = { id: replyTo.payload.id, who, text: (replyTo.payload.text || (replyTo.payload.att?.[0] ? `📎 ${replyTo.payload.att[0].name}` : '')).slice(0, 140) };
  }
  const t = thread(c.id);
  const temp = editing ? null : { id: `tmp-${++tempSeq}`, conversation_id: c.id, sender_id: me.id, payload, status: 'ok', created_at: new Date().toISOString(), pending: true };
  if (temp) t.pending.push(temp);
  renderMessages({ scroll: editing ? 'auto' : 'bottom' });

  try {
    const { message } = await transmit(c, payload);
    t.pending = t.pending.filter((p) => p !== temp);
    const msg = addEnvelope(message) ?? decode(message);
    const conv = state.conversations.get(c.id);
    if (conv && msg) conv.last_message = message;
    if (c.protocol === 'mls') {
      retryUndecoded(c.id);
      // The server cannot mark our own sealed row read: it does not know we sent it. A
      // signed-in "read up to N" milliseconds after row N would tell it, so the marker
      // waits a random 3 to 20 s, like a recipient opening the message, and then reads
      // up to our own row, whether or not the conversation is still open. Until then the
      // server counts the row as unread for us, so upsert() leaves it out of the badge
      // for as long as no read marker has passed it.
      if (conv) (conv.ownSealed ??= new Set()).add(message.id);
      setTimeout(() => markOwnRead(c.id, message.id), 3000 + Math.random() * 17000);
    }
    Cover.onActivity();
  } catch (e) {
    t.pending = t.pending.filter((p) => p !== temp);
    // The text goes back to its own conversation, never into another one opened while the
    // send was in flight, and is not lost if something new was typed meanwhile.
    if (state.activeId === c.id) {
      els.input.value = els.input.value ? `${text}
${els.input.value}` : text;
      if (att) setAttachment(att);
      autosize();
      updateComposer();
    } else {
      const draft = state.drafts.get(c.id);
      state.drafts.set(c.id, draft ? `${text}
${draft}` : text);
      if (att) state.readyAttachments.set(c.id, att);
    }
    toast(e.message);
  }
  if (state.activeId === c.id) renderMessages({ scroll: 'bottom' });
  renderList();
}

/**
 * Move a conversation onto a fresh MLS group on the ciphersuite the deployment
 * prefers now. Used to upgrade a v3 conversation and to re-key an MLS group whose
 * suite the policy has deprecated.
 */
export async function rekey(c) {
  const { conversation, made_group: made, made_uid: uid } = await Mls.migrate(c);
  pinOwnGroup(c.id, made, GroupPins.uidKey({ conversation_uid: uid, origin_host: c.origin_host }));
  upsert(conversation);
  const checked = state.conversations.get(conversation.id);
  if (checked.groupProblem) throw new Error(checked.groupProblem);
  await ensureSealed(checked).catch(() => {}); // retried by transmit before the first sealed post
  return checked;
}

/**
 * Encrypt and post one payload on whichever protocol the conversation runs. This is
 * the whole network side of sending; cover traffic uses it too, so a cover message
 * is built, padded, sealed and stored exactly like a real one.
 *
 * 409: the group moved on. 403 on a sealed post: this tab sealed under a stale view of
 * the conversation (a device that loaded it just before the commit that added it).
 * Either way, reload the conversation and its pending commits, then post the same
 * payload once more. Every kind of payload gets this (messages, edits, reactions, pins,
 * votes, deletions, call signals), so none is lost to another member's commit.
 */
export async function transmit(c, payload) {
  try {
    return await transmitOnce(c, payload);
  } catch (e) {
    if (!(e.status === 409 || (e.status === 403 && c.protocol === 'mls'))) throw e;
    await refreshConversation(c.id);
    return transmitOnce(state.conversations.get(c.id) ?? c, payload);
  }
}

async function transmitOnce(c, payload) {
  if (c.protocol === 'mls') {
    if (c.groupProblem) throw new Error(c.groupProblem);
    // A device just added to the group can see the conversation (and history synced from
    // another of its owner's devices) before it has processed its Welcome. Pick the
    // Welcome up now rather than refuse the message.
    if (state.mls && !Mls.haveGroup(c)) {
      // Whoever drains a Welcome owns the follow-up: the realtime handler will find
      // nothing left, so refresh here, or the header keeps showing "no group".
      for (const { conversation_id: id } of await drainWelcomes().catch(() => [])) {
        refreshConversation(id).then(() => retryUndecoded(id)).catch(() => {});
      }
      if (state.activeId === c.id) renderHeader();
    }
    if (!state.mls || !Mls.haveGroup(c)) throw new Error('This device has not been added to the group yet. Another member has to add it first.');
    if (Mls.needsRekey(c)) c = await rekey(c);
    c = await ensureFreshEpoch(c);
    c = await ensureSealed(c);
    const { message: blob, tag } = Mls.seal(c, payload);
    const kept = { p: payload, s: me.username };
    state.sentMls.set(tag, kept);
    // A 403 means no key the server holds for this epoch is ours: another member
    // registered a wrong one first. Add ours and post the same ciphertext once more.
    const { message } = await Mls.postSealed(c, blob, tag).catch(async (e) => {
      if (e?.status !== 403) throw e;
      await Mls.registerDeliveryKey(c);
      return Mls.postSealed(c, blob, tag);
    });
    state.sentMls.set(message.id, kept);
    Mls.remember(message.id, payload, c.id, me.username);
    rendered.add(message.id);
    return { message, c };
  }
  c = await ensureFreshEpoch(c);
  const key = epochKey(c, c.current_epoch);
  if (!key) throw new Error('You do not hold the current key for this conversation.');
  const counter = c.next_counter || 1;
  const sealed = C.encryptMessage(payload, key, c.id, c.current_epoch, me.id, counter, state.identity.signSecret);
  const { message } = await api(`/api/conversations/${c.id}/messages`, {
    method: 'POST',
    body: { epoch: c.current_epoch, counter, nonce: C.b64(sealed.nonce), ciphertext: C.b64(sealed.ciphertext), signature: C.b64(sealed.signature) },
  });
  rendered.add(message.id);
  const conv = state.conversations.get(c.id);
  if (conv) conv.next_counter = counter + 1;
  return { message, c };
}

// Conversations this device can send cover traffic in right now.
// Skipped while one needs a rotation or a re-key: a cover message must never be the
// thing that commits to a group, or the commit would give it away and change the group.
export function coverCandidates() {
  return [...state.conversations.values()].filter((c) => !c.rotation_required && !c.rotation_due && (c.protocol === 'mls'
    ? state.mls && Mls.haveGroup(c) && !Mls.needsRekey(c) && !postingLocked(c)
    : !!epochKey(c, c.current_epoch)));
}

export async function coverTransmit(c, payload) {
  const { message } = await transmit(c, payload);
  // Keep our own row out of the thread but count it as seen, like any cover row.
  addEnvelope(message);
}

// Strip codec parameters: `audio/webm;codecs=opus` is stored and matched as `audio/webm`.
export const mediaType = (type) => {
  const base = String(type || '').split(';')[0].trim().toLowerCase();
  return IMAGE_TYPES.includes(base) || AUDIO_TYPES.includes(base) ? base : 'application/octet-stream';
};

/**
 * Encrypt a file and upload the ciphertext. v3 conversations use the epoch key every
 * member already holds. MLS conversations have no shared epoch key outside the group
 * state, so each file gets a fresh random key that travels inside the MLS-encrypted
 * message (`k`), the way Signal handles attachments.
 */
async function uploadFile(file, extra = {}) {
  let c = current();
  c = await ensureFreshEpoch(c);
  if (c.protocol === 'mls' && file.size > Transfers.CHUNK) return { ...(await uploadLarge(c, file)), epoch: c.current_epoch, ...extra };
  const fileId = C.hex(C.random(16));
  const fileKey = c.protocol === 'mls' ? C.random(32) : epochKey(c, c.current_epoch);
  if (!fileKey) throw new Error('No key for this conversation yet.');
  const plain = new Uint8Array(await file.arrayBuffer());
  const blob = C.encryptFile(plain, fileKey, c.id, c.current_epoch, fileId);
  await api(`/api/conversations/${c.id}/attachments/${fileId}`, { method: 'POST', raw: blob });
  const type = mediaType(file.type);
  if (type !== 'application/octet-stream') state.objectUrls.set(fileId, URL.createObjectURL(new Blob([plain], { type })));
  return { id: fileId, name: (file.name || 'file').slice(0, 120), type, size: file.size, epoch: c.current_epoch, ...(c.protocol === 'mls' ? { k: C.b64(fileKey) } : {}), ...extra };
}

export async function attachFile(file) {
  const c = current();
  if (!c || !file) return;
  if (c.protocol === 'mls' ? file.size > Transfers.MAX_BYTES : file.size > MAX_FILE) return toast(c.protocol === 'mls' ? 'Files are limited to 2 GB.' : 'Files are limited to 10 MB in this conversation.');
  els.tray.hidden = false;
  els.tray.replaceChildren(h('span', { class: 'tray-chip busy' }, icon('lock'), `Encrypting ${file.name}…`));
  try {
    attachTo(c, await uploadFile(file));
  } catch (e) {
    if (current()?.id === c.id) clearAttachment();
    toast(e.message);
  }
}

/**
 * An attachment belongs to the conversation it was encrypted for. If the user moved on
 * while it uploaded, keep it for that conversation instead of the one now open.
 */
function attachTo(c, att) {
  if (current()?.id === c.id) { setAttachment(att); return; }
  state.readyAttachments.set(c.id, att);
  toast(`${att.name} is uploaded. Open ${nameOf(c)} to send it.`, 'ok');
}

/**
 * A large file: sealed chunk by chunk, with progress and Cancel in the tray. If the
 * page closes or the connection drops for good, the upload is offered again later.
 */
async function uploadLarge(c, file, record = null) {
  const abort = new AbortController();
  const bar = h('span', { class: 'tray-progress' }, h('span', { class: 'tray-progress-fill' }));
  if (current()?.id !== c.id) throw new Error('Open the conversation to upload to it.');
  const label = h('span', {}, `Encrypting and uploading ${file.name || 'file'}…`);
  els.tray.hidden = false;
  els.tray.replaceChildren(h('span', { class: 'tray-chip busy', id: 'upload-progress' }, icon('lock'), label, bar,
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Cancel upload', onclick: () => abort.abort() }, icon('x'))));
  try {
    return await Transfers.upload(c.id, file, {
      record,
      signal: abort.signal,
      onProgress: (p) => { bar.firstChild.style.width = `${Math.round(p * 100)}%`; label.textContent = `Uploading ${file.name || 'file'} · ${Math.round(p * 100)}%`; },
    });
  } catch (e) {
    if (abort.signal.aborted) throw new Error('Upload cancelled. You can resume it from this conversation.');
    throw new Error(`${e.message} The upload can be resumed from this conversation.`);
  }
}

/** Uploads this browser started in the conversation and did not finish. */
function renderPendingUploads(c) {
  if (!c || state.attachment || recorder.rec) return;
  const ready = state.readyAttachments.get(c.id);
  if (ready) { state.readyAttachments.delete(c.id); setAttachment(ready); return; }
  const items = Transfers.pending().filter((p) => p.cid === c.id);
  if (!items.length) return;
  els.tray.hidden = false;
  els.tray.replaceChildren(...items.map((p) => h('span', { class: 'tray-chip', dataset: { upload: p.id } }, icon('paperclip'),
    `Unfinished upload: ${p.name} · ${bytes(p.size)}`,
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => resumeUpload(c, p) }, 'Resume'),
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Discard upload', onclick: () => { Transfers.forget(p.id); clearAttachment(); renderPendingUploads(c); } }, icon('x')))));
}

/** The file is not kept between visits, so the user picks it again. */
function resumeUpload(c, record) {
  const input = h('input', { type: 'file', hidden: true });
  input.addEventListener('change', async () => {
    const file = input.files[0];
    input.remove();
    if (!file) return;
    try {
      attachTo(c, { ...(await uploadLarge(c, file, record)), epoch: c.current_epoch });
    } catch (e) {
      if (current()?.id === c.id) { clearAttachment(); renderPendingUploads(c); }
      toast(e.message);
    }
  });
  document.body.append(input);
  input.click();
}

function setAttachment(att) {
  state.attachment = att;
  els.tray.hidden = false;
  els.tray.replaceChildren(h('span', { class: 'tray-chip' }, icon('paperclip'), `${att.name} · ${bytes(att.size)} · encrypted`,
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Remove attachment', onclick: clearAttachment }, icon('x'))));
  renderComposerContext();
  updateComposer();
}

/* Voice messages: recorded with MediaRecorder, then sent like any encrypted file. */
const recorder = { rec: null, stream: null, timer: null, started: 0, cancelled: false };

function recorderType() {
  if (typeof MediaRecorder === 'undefined') return null;
  return ['audio/webm;codecs=opus', 'audio/ogg;codecs=opus', 'audio/mp4'].find((t) => MediaRecorder.isTypeSupported(t)) ?? '';
}

export async function toggleRecording() {
  if (recorder.rec) return stopRecording(false);
  const c = current();
  if (!c) return;
  const type = recorderType();
  if (type === null || !navigator.mediaDevices?.getUserMedia) return toast('This browser cannot record audio.');
  try {
    recorder.stream = await navigator.mediaDevices.getUserMedia({ audio: true });
  } catch {
    return toast('Microphone access was refused.');
  }
  const chunks = [];
  const rec = new MediaRecorder(recorder.stream, type ? { mimeType: type } : {});
  recorder.rec = rec;
  recorder.cancelled = false;
  recorder.started = Date.now();
  rec.addEventListener('dataavailable', (e) => { if (e.data.size) chunks.push(e.data); });
  rec.addEventListener('stop', async () => {
    const seconds = Math.round((Date.now() - recorder.started) / 1000);
    recorder.stream?.getTracks().forEach((t) => t.stop());
    clearInterval(recorder.timer);
    Object.assign(recorder, { rec: null, stream: null, timer: null });
    els.micBtn.classList.remove('recording');
    els.micBtn.setAttribute('aria-pressed', 'false');
    if (recorder.cancelled || !chunks.length) return clearAttachment();
    const blob = new Blob(chunks, { type: rec.mimeType || type || 'audio/webm' });
    if (blob.size > MAX_FILE) { clearAttachment(); return toast('That recording is over 10 MB.'); }
    els.tray.replaceChildren(h('span', { class: 'tray-chip busy' }, icon('lock'), 'Encrypting voice message…'));
    try {
      const ext = mediaType(blob.type) === 'audio/mp4' ? 'm4a' : mediaType(blob.type) === 'audio/ogg' ? 'ogg' : 'webm';
      setAttachment(await uploadFile(new File([blob], `voice-message.${ext}`, { type: blob.type }), { dur: seconds }));
    } catch (e) {
      clearAttachment();
      toast(e.message);
    }
  });
  rec.start(1000);
  els.micBtn.classList.add('recording');
  els.micBtn.setAttribute('aria-pressed', 'true');
  const label = h('span', {}, 'Recording 0:00');
  els.tray.hidden = false;
  els.tray.replaceChildren(h('span', { class: 'tray-chip recording' }, icon('mic'), label,
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Stop and attach', title: 'Stop', onclick: () => stopRecording(false) }, icon('check')),
    h('button', { class: 'tray-x', type: 'button', 'aria-label': 'Discard recording', title: 'Discard', onclick: () => stopRecording(true) }, icon('x'))));
  recorder.timer = setInterval(() => {
    const s = (Date.now() - recorder.started) / 1000;
    label.textContent = `Recording ${clock(s)}`;
    if (s >= MAX_VOICE_SECONDS) stopRecording(false);
  }, 250);
}

function stopRecording(cancel) {
  if (!recorder.rec) return;
  // Stopping twice (the time limit and a click together) must not undo a discard.
  recorder.cancelled ||= cancel;
  if (recorder.rec.state !== 'inactive') recorder.rec.stop();
}

export function clearAttachment() {
  // Leaving a conversation mid-recording discards it rather than sending it to the next one.
  if (recorder.rec) stopRecording(true);
  state.attachment = null;
  els.tray.hidden = true;
  els.tray.replaceChildren();
  els.fileInput.value = '';
  renderComposerContext();
  updateComposer();
  renderPendingUploads(current());
}

// The delayed marker for our own sealed post (see send). It never moves past rows from
// others that arrived since: those stay unread until the user opens the conversation.
async function markOwnRead(id, ownId) {
  const c = state.conversations.get(id);
  if (!c || (c.readUpTo || 0) >= ownId) return;
  const t = thread(id);
  if (t.messages.some((m) => m.id > ownId && m.sender_id !== me.id && !m.control && !isHidden(m.payload))) return;
  c.readUpTo = ownId;
  try { await api(`/api/conversations/${id}/read`, { method: 'POST', body: { message_id: ownId } }); } catch { /* the next read marker covers it */ }
}

export async function markRead(id) {
  const c = state.conversations.get(id);
  const t = thread(id);
  if (!c || document.hidden || state.activeId !== id || !t.messages.length) return;
  // Up to the newest row seen, cover rows included, so the server's unread count
  // does not pile up on messages the user was never meant to see.
  const lastId = Math.max(t.messages[t.messages.length - 1].id, t.seenUpTo || 0);
  if (c.readUpTo >= lastId) return;
  c.readUpTo = lastId;
  c.coverUnread = 0;
  if (c.unread) { c.unread = 0; renderList(); }
  try { await api(`/api/conversations/${id}/read`, { method: 'POST', body: { message_id: lastId } }); } catch { /* the next read marker covers it */ }
}

export function sendTyping() {
  const id = state.activeId;
  if (id === null || !els.input.value.trim()) return;
  const now = Date.now();
  if (now - state.lastTypingSent < 2500) return;
  state.lastTypingSent = now;
  api(`/api/conversations/${id}/typing`, { method: 'POST', body: {} }).catch(() => {});
}
