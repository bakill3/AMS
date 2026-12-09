// Shared client state: the signed-in user, the page's elements, per-conversation state and
// the small lookups every other chat module uses. Imports nothing from the other chat modules,
// so it is evaluated first and safe to read at load time.
import * as Model from '../thread-model.js';
import { $, avatar } from '../dom.js';

export const root = $('#app');
export const me = JSON.parse(root.dataset.me);
export const NOISE = 'random.org';
export const MAX_CHARS = 4000;
export const MAX_FILE = 10 * 1024 * 1024;
export const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/avif'];
export const AUDIO_TYPES = ['audio/webm', 'audio/ogg', 'audio/mp4'];
export const MAX_VOICE_SECONDS = 300;

export const state = {
  identity: null,
  conversations: new Map(),
  // Uploads that finished after the user moved to another conversation, by conversation.
  readyAttachments: new Map(),
  // Unsent text by conversation, so it stays with the conversation it was written for.
  drafts: new Map(),
  communities: new Map(),
  folder: 'all',
  openCommunity: null,
  threads: new Map(),
  activeId: null,
  cipher: false,
  online: new Set(),
  typing: new Map(),
  entropy: null,
  ledger: null,
  lastTypingSent: 0,
  searchSeq: 0,
  trust: { ok: null, size: 0, problems: [], keys: new Map() },
  // People on other servers, as their home server's log proved them on lookup: address -> {devices, at}.
  remoteProofs: new Map(),
  // Conversations holding a commit that was refused (see admission.js), with when they were last refreshed for it.
  refused: new Map(),
  keyCache: new Map(),
  users: new Map(),
  decoded: new Map(),
  sequence: new Map(),
  receipts: new Map(),
  attachment: null,
  objectUrls: new Map(),
  mls: false,
  sentMls: new Map(),
};
export const rendered = new Set();

export const els = Object.fromEntries(Object.entries({
  list: '#conversation-list', search: '#search', results: '#search-results', empty: '#empty-state', stats: '#entropy-stats',
  thread: '#thread', messages: '#messages', composer: '#composer', input: '#composer-input', counter: '#counter', send: '#send-btn',
  peerAvatar: '#peer-avatar', peerName: '#peer-name', peerStatus: '#peer-status', keyChip: '#key-chip', cipherToggle: '#cipher-toggle',
  cipherBanner: '#cipher-banner', back: '#back-btn', drawer: '#drawer', drawerTitle: '#drawer-title', drawerBody: '#drawer-body',
  drawerClose: '#drawer-close', folderTabs: '#folder-tabs', communitiesBtn: '#communities-btn', scrim: '#scrim', pill: '#entropy-pill', conn: '#conn-status', meAvatar: '#me-avatar', meButton: '#me-button',
  newGroup: '#new-group', trustBar: '#trust-bar', attachBtn: '#attach-btn', pollBtn: '#poll-btn', docBtn: '#doc-btn', pinBar: '#pin-bar', scheduledBar: '#scheduled-bar', micBtn: '#mic-btn', callVoice: '#call-voice', callVideo: '#call-video', fileInput: '#file-input', tray: '#attach-tray', timerBtn: '#timer-btn',
  modal: '#modal', modalTitle: '#modal-title', modalBody: '#modal-body', modalClose: '#modal-close',
  unlock: '#unlock', unlockForm: '#unlock-form', unlockError: '#unlock-error', unlockPasskey: '#unlock-passkey', logout: '#logout-form',
}).map(([k, sel]) => [k, $(sel)]));

export const current = () => state.conversations.get(state.activeId);
export const peerOf = (c) => c.members.find((m) => m.id !== me.id) ?? c.members[0];
export const nameOf = (c) => (c.kind === 'group' ? c.title : peerOf(c)?.display_name ?? 'Conversation');
export const convAvatar = (c, size = '') => (c.kind === 'group'
  ? avatar(c.title, c.title, size, null, false, true)
  : avatar(peerOf(c).username, peerOf(c).display_name, size, peerOf(c).id, state.online.has(peerOf(c).id)));
export const epochInfo = (c, epoch = c.current_epoch) => c.keys.find((k) => k.epoch === epoch);
export const userName = (id) => (id === me.id ? 'You' : state.users.get(id)?.display_name ?? `User #${id}`);
// Sealed MLS envelopes carry no sender id; the name comes from the credential inside.
export const senderName = (m) => (m.sender_id != null ? userName(m.sender_id) : (m.sender_name ?? 'Former member'));
export const sameSender = (a, b) => (a.sender_id ?? a.sender_name) === (b.sender_id ?? b.sender_name);
export const userIdByName = (username) => [...state.users.values()].find((u) => u.username === username)?.id ?? null;
export function thread(id) {
  if (!state.threads.has(id)) state.threads.set(id, Model.newThread());
  return state.threads.get(id);
}

export function openModal(title, body) {
  els.modalTitle.textContent = title;
  els.modalBody.replaceChildren(...body.filter((x) => x != null && x !== false));
  els.modal.hidden = false;
  els.modalBody.querySelector('input')?.focus();
}

export const closeModal = () => { els.modal.hidden = true; };
