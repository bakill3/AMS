// The conversation list: previews, loading and refreshing conversations, folders, and
// communities with their channels.
import * as Mls from '../mls.js';
import * as Cover from '../cover.js';
import * as Calls from '../calls.js';
import * as Scheduled from '../scheduled.js';
import * as Folders from '../folders.js';
import { pollOf, docOf, expired, timerLabel, isControl } from '../thread-model.js';
import { api } from '../api.js';
import { h, icon, shortTime, toast, avatar } from '../dom.js';
import { sealAfterCommit } from './composer.js';
import { closeDrawer, openDrawer } from './drawers.js';
import { addEnvelope, decode, retryUndecoded, upsert } from './envelopes.js';
import { rotate, runAudit, vetRecipients } from './membership.js';
import { mentionsMe } from './payloads.js';
import { peoplePicker } from './people.js';
import { AUDIO_TYPES, NOISE, closeModal, convAvatar, els, epochInfo, me, nameOf, openModal, senderName, state } from './state.js';
import { closeThread, openConversation, renderHeader, renderMessages } from './thread.js';

export const activity = (c) => Date.parse(c.last_message?.created_at ?? c.created_at);

function previewText(c) {
  if (state.typing.has(c.id)) return 'typing…';
  if (!c.last_message) return c.kind === 'group' ? `${c.members.length} members · say hi 👋` : 'New conversation · say hi 👋';
  const msg = decode(c.last_message);
  const who = msg.sender_id === me.id ? 'You: ' : c.kind === 'group' ? `${senderName(msg).split(' ')[0]}: ` : '';
  if (msg.status === 'handshake') return c.protocol === 'mls' ? '🔐 Group keys updated' : '';
  // A message this device has no key for (sent before it joined) is not suspect; the
  // thread says the same. Every other failure is a warning.
  if (msg.status === 'no-key') return '🔒 Not readable on this device';
  if (msg.status !== 'ok') return '⚠ Unverified message';
  if (heldBack(c, msg)) return '📣 Channel';
  if (Cover.isCover(msg.payload)) return '🕶 Cover traffic';
  if (msg.payload.call) return `${who}📞 ${msg.payload.call.video ? 'Video' : 'Voice'} call`;
  if (pollOf(msg.payload)) return `${who}📊 ${pollOf(msg.payload).q}`;
  if (docOf(msg.payload)) return `${who}📝 ${docOf(msg.payload).title}`;
  if (expired(msg.payload)) return '⏳ Message disappeared';
  if (msg.payload.timer) return `${msg.sender_id === me.id ? 'You' : senderName(msg).split(' ')[0]} ${msg.payload.timer.seconds ? `set messages to disappear after ${timerLabel(msg.payload.timer.seconds)}` : 'turned disappearing messages off'}`;
  if (isControl(msg.payload)) {
    const actor = msg.sender_id === me.id ? 'You' : senderName(msg).split(' ')[0];
    const p = msg.payload;
    const did = p.react ? (p.react.on === false ? 'removed a reaction' : `reacted ${p.react.emoji}`)
      : p.edit ? 'edited a message'
      : p.pin ? (p.pin.on === false ? 'unpinned a message' : 'pinned a message')
      : p.vote ? 'voted in a poll'
      : p.docop ? 'edited a document'
      : 'deleted a message';
    return `${actor} ${did}`;
  }
  const att = msg.payload.att?.[0];
  const at = msg.sender_id !== me.id && mentionsMe(msg.payload) ? '@ ' : '';
  return at + who + (msg.payload.text?.replace(/\s+/g, ' ') || (att ? (AUDIO_TYPES.includes(att.type) ? '🎤 Voice message' : `📎 ${att.name}`) : ''));
}

export function renderList() {
  const everything = [...state.conversations.values()].sort((a, b) => activity(b) - activity(a));
  renderFolderTabs(everything);
  const conversations = everything.filter(folderTest(currentFolder()));
  if (!everything.length) {
    els.list.replaceChildren(h('div', { class: 'list-empty' }, h('strong', {}, 'No conversations yet'), 'Search for someone above, or start a group.'));
    updateTitle();
    return;
  }
  if (!conversations.length) {
    els.list.replaceChildren(h('div', { class: 'list-empty' }, h('strong', {}, currentFolder() === 'unread' ? 'All caught up' : 'Nothing in this folder'), currentFolder().startsWith('f:') ? 'Edit the folder to add conversations.' : ''));
    updateTitle();
    return;
  }
  els.list.replaceChildren(...conversations.map((c) => {
    const source = epochInfo(c)?.source;
    return h('button', { class: `row${c.id === state.activeId ? ' active' : ''}${c.unread ? ' unread' : ''}`, type: 'button', 'data-id': c.id, onclick: () => openConversation(c.id) },
      convAvatar(c),
      h('div', { class: 'row-main' },
        h('div', { class: 'row-top' },
          h('span', { class: 'row-name' }, c.broadcast ? icon('megaphone') : null, nameOf(c)),
          communityTag(c),
          h('span', { class: 'row-time' }, shortTime(c.last_message?.created_at ?? c.created_at))),
        h('div', { class: 'row-bottom' },
          h('span', { class: `row-preview${state.typing.has(c.id) ? ' typing' : ''}` }, previewText(c)),
          h('span', { class: `row-source${source === NOISE ? ' noise' : ''}`, title: source === NOISE ? 'Key seeded by signed atmospheric noise' : 'Key from local randomness' }, icon(source === NOISE ? 'cloud' : 'cpu')),
          c.unread ? h('span', { class: 'badge' }, c.unread > 99 ? '99+' : String(c.unread)) : null)));
  }));
  updateTitle();
}

function updateTitle() {
  const unread = [...state.conversations.values()].reduce((sum, c) => sum + (c.unread || 0), 0);
  document.title = unread ? `(${unread}) AMS` : 'AMS';
}

export async function loadConversations() {
  const { conversations } = await api('/api/conversations');
  for (const c of conversations) upsert(c);
  renderList();
}

export async function refreshConversation(id) {
  try {
    const { conversation } = await api(`/api/conversations/${id}`);
    upsert(conversation);
    retryUndecoded(id);
    releaseHeld(id);
    if (state.activeId === id) { renderHeader(); renderMessages(); }
    renderList();
    Calls.reconcile(id);
    runAudit();
  } catch (e) {
    if (e.status === 404) removeConversation(id);
  }
}

export function removeConversation(id) {
  state.conversations.delete(id);
  Scheduled.forgetConversation(id);
  Calls.reconcile(id);
  if (state.activeId === id) closeThread();
  renderList();
}

// Built-in views, always there. Custom folders (sealed, synced) follow them.
const BUILTIN_FOLDERS = [
  ['all', 'All', () => true],
  ['unread', 'Unread', (c) => c.unread > 0],
  ['direct', 'Direct', (c) => c.kind === 'direct'],
  ['groups', 'Groups', (c) => c.kind === 'group' && !c.broadcast],
  ['channels', 'Channels', (c) => !!c.broadcast],
];

function folderTest(id) {
  const builtin = BUILTIN_FOLDERS.find(([b]) => b === id);
  if (builtin) return builtin[2];
  const custom = Folders.list().find((f) => `f:${f.id}` === id);
  return custom ? (c) => custom.cids.includes(c.id) : null;
}

// A saved folder that is not loaded yet, or was deleted, shows as All without being
// forgotten, so it comes back once the folders arrive.
const currentFolder = () => (folderTest(state.folder) ? state.folder : 'all');

function setFolder(id) {
  state.folder = id;
  try { localStorage.setItem(`ams.folder.${me.id}`, id); } catch { /* storage unavailable */ }
  renderList();
}

function renderFolderTabs(conversations) {
  const all = conversations.length > 0;
  els.folderTabs.hidden = !all;
  if (!all) return;
  const active = currentFolder();
  const tab = (id, label) => {
    const test = folderTest(id);
    const unread = conversations.filter(test).reduce((n, c) => n + (c.unread || 0), 0);
    return h('button', { class: `folder-tab${id === active ? ' active' : ''}`, type: 'button', role: 'tab', 'aria-selected': id === active ? 'true' : 'false', dataset: { folder: id }, onclick: () => setFolder(id) },
      label, unread && id !== 'unread' ? h('span', { class: 'folder-count' }, unread > 99 ? '99+' : String(unread)) : null);
  };
  els.folderTabs.replaceChildren(
    ...BUILTIN_FOLDERS.filter(([id]) => id !== 'channels' || conversations.some((c) => c.broadcast)).map(([id, label]) => tab(id, label)),
    ...Folders.list().map((f) => tab(`f:${f.id}`, f.name)),
    h('button', { class: 'folder-tab folder-edit', type: 'button', id: 'folders-edit', title: 'Edit folders', 'aria-label': 'Edit folders', onclick: openFolders }, icon('edit')));
}

/** The custom folders, each editable. Built-in views are not listed: they cannot change. */
function openFolders() {
  const rows = Folders.list().map((f) => h('div', { class: 'member', dataset: { folder: f.id } },
    h('div', { class: 'member-main' }, h('strong', {}, f.name), h('span', {}, `${f.cids.filter((id) => state.conversations.has(id)).length} conversations`)),
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: () => openFolderEditor(f) }, 'Edit'),
    h('button', { class: 'btn btn-ghost btn-small', type: 'button', onclick: async () => {
      if (!confirm(`Delete the folder "${f.name}"? Its conversations stay where they are.`)) return;
      try { await Folders.update((list) => list.filter((x) => x.id !== f.id)); openFolders(); } catch (e) { toast(e.message); }
    } }, 'Delete')));
  openModal('Folders', [
    h('p', { class: 'fine' }, 'Folders are encrypted in this browser before they are saved, and follow you to your other devices. The server stores them without being able to read them.'),
    ...(rows.length ? rows : [h('p', { class: 'fine' }, 'No folders of your own yet.')]),
    Folders.list().length < Folders.MAX_FOLDERS
      ? h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'folder-new', onclick: () => openFolderEditor(null) }, icon('plus'), 'New folder')
      : null,
  ]);
}

function openFolderEditor(folder) {
  const name = h('input', { class: 'input', id: 'folder-name', placeholder: 'Folder name, e.g. Work', maxlength: String(Folders.MAX_NAME), value: folder?.name ?? '' });
  const chats = [...state.conversations.values()].sort((a, b) => nameOf(a).localeCompare(nameOf(b)));
  const boxes = chats.map((c) => h('label', { class: 'check-row' },
    h('input', { type: 'checkbox', value: String(c.id), checked: !!folder?.cids.includes(c.id) }), ` ${nameOf(c)}`));
  const save = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'folder-save' }, folder ? 'Save folder' : 'Create folder');
  save.addEventListener('click', async () => {
    const title = name.value.trim().slice(0, Folders.MAX_NAME);
    if (!title) { name.focus(); return; }
    const cids = boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => Number(i.value));
    const id = folder?.id ?? Folders.newId();
    save.disabled = true;
    try {
      await Folders.update((list) => (list.some((f) => f.id === id)
        ? list.map((f) => (f.id === id ? { ...f, name: title, cids } : f))
        : [...list, { id, name: title, cids }]));
      closeModal();
      setFolder(`f:${id}`);
    } catch (e) { toast(e.message); save.disabled = false; }
  });
  openModal(folder ? `Edit ${folder.name}` : 'New folder', [name, h('div', { class: 'check-list' }, ...boxes), save]);
}

// Communities and channels. The server knows who belongs to a community and with which
// role. A channel is an MLS group where only the owner and admins post. Posts are sealed,
// so the server cannot tell who wrote one; every member's browser checks the MLS
// credential of each post against the admin list and drops the rest.

// What anyone in a channel may still send: reactions, and votes on an admin's poll.
export const CHANNEL_OPEN = (p) => !!(p && (p.react || p.vote));

function isChannelAdmin(c, username) {
  if (!c?.broadcast || username == null) return false;
  const ids = new Set(c.admins ?? []);
  return c.members.some((m) => !m.remote && m.username === username && ids.has(m.id));
}

/**
 * True for a channel post whose MLS sender is not an owner or admin of the community.
 * Checked when the post is first decrypted. A post that passes stays shown, so demoting
 * an admin later does not hide what they posted while they were one. A post that fails
 * is marked `channelHeld` and kept out of the thread (see heldBack).
 */
export function refusedInChannel(c, msg) {
  if (!c?.broadcast || !msg?.payload || CHANNEL_OPEN(msg.payload)) return false;
  return !isChannelAdmin(c, msg.sender_name);
}

/**
 * A held post stays hidden while its sender is not an admin. Someone promoted and posting
 * at once can reach a browser before the new admin list does; such posts appear when it
 * arrives (releaseHeld) instead of being lost.
 */
export const heldBack = (c, msg) => !!msg?.payload?.channelHeld && !isChannelAdmin(c, msg.sender_name);

function releaseHeld(conversationId) {
  const t = state.threads.get(conversationId);
  const c = state.conversations.get(conversationId);
  if (!t?.held.size || !c) return;
  for (const [id, env] of t.held) {
    if (heldBack(c, decode(env))) continue;
    t.held.delete(id);
    t.ids.delete(id);
    addEnvelope(env);
  }
}

export const postingLocked = (c) => !!c?.broadcast && !isChannelAdmin(c, me.username);

/** Members read a channel; the composer is shut for them. */
export function renderComposerLock(c) {
  const locked = postingLocked(c) || !!c.groupProblem;
  els.composer.classList.toggle('locked', locked);
  els.input.disabled = locked;
  els.input.placeholder = c.groupProblem ?? (locked ? 'Only the community\'s owner and admins post in this channel.' : 'Write an end-to-end encrypted message…');
  if (locked) els.send.disabled = true;
}

function communityTag(c) {
  const k = c.community_id ? state.communities.get(c.community_id) : null;
  return k ? h('span', { class: 'row-community' }, k.title) : null;
}

export async function loadCommunities() {
  const { communities } = await api('/api/communities');
  state.communities = new Map(communities.map((k) => [k.id, k]));
  renderList();
  if (state.activeId !== null) renderHeader();
  if (state.openCommunity !== null) {
    if (state.communities.has(state.openCommunity)) openCommunity(state.openCommunity);
    else closeDrawer();
  } else if (communitiesShowing()) {
    const typed = els.drawerBody.querySelector('#community-title')?.value ?? '';
    openCommunities({ refresh: false });
    const input = els.drawerBody.querySelector('#community-title');
    if (input && typed) input.value = typed;
  }
}

const communitiesShowing = () => els.drawer.classList.contains('open') && els.drawerTitle.textContent === 'Communities';

const roleOf = (k, userId = me.id) => k.members.find((m) => m.id === userId)?.role ?? null;
const ROLE_LABEL = { owner: 'Owner', admin: 'Admin', member: 'Member' };

/** The list of my communities, and a way to start one. */
/** The list of communities. Opening it also fetches the current list, in case an event was missed. */
export function openCommunities({ refresh = true } = {}) {
  if (refresh) loadCommunities().catch(() => {});
  const title = h('input', { class: 'input', id: 'community-title', placeholder: 'Community name, e.g. Hill Runners', maxlength: '64' });
  const go = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'community-create' }, icon('plus'), 'Create community');
  go.addEventListener('click', async () => {
    const name = title.value.trim();
    if (!name) { title.focus(); return; }
    go.disabled = true;
    try {
      const { community } = await api('/api/communities', { method: 'POST', body: { title: name } });
      state.communities.set(community.id, community);
      openCommunity(community.id);
    } catch (e) { toast(e.message); go.disabled = false; }
  });
  const rows = [...state.communities.values()].map((k) => h('button', { class: 'member community-row', type: 'button', dataset: { id: k.id }, onclick: () => openCommunity(k.id) },
    h('span', { class: 'pillar-icon small' }, icon('users')),
    h('div', { class: 'member-main' },
      h('strong', {}, k.title),
      h('span', {}, `${k.members.length} ${k.members.length === 1 ? 'member' : 'members'} · ${k.conversation_ids.length} ${k.conversation_ids.length === 1 ? 'conversation' : 'conversations'} · ${ROLE_LABEL[roleOf(k)] ?? ''}`))));
  openDrawer('Communities', [
    h('p', { class: 'fine' }, 'A community gathers people with its groups and channels. Everything inside stays end-to-end encrypted with MLS; the server keeps only who belongs and who may post in channels.'),
    ...(rows.length ? rows : [h('p', { class: 'muted' }, 'You are not in any community yet.')]),
    h('div', { class: 'actions' }, title, go),
  ]);
}

/** One community: its conversations, its members and what my role lets me do. */
function openCommunity(id) {
  const k = state.communities.get(id);
  if (!k) { openCommunities(); return; }
  const mine = roleOf(k);
  const admin = mine === 'owner' || mine === 'admin';
  const convRows = k.conversation_ids.map((cid) => {
    const c = state.conversations.get(cid);
    if (!c) return null;
    return h('button', { class: 'member', type: 'button', dataset: { cid }, onclick: () => { closeDrawer(); openConversation(cid); } },
      h('span', { class: 'pillar-icon small' }, icon(c.broadcast ? 'megaphone' : 'users')),
      h('div', { class: 'member-main' }, h('strong', {}, c.title), h('span', {}, `${c.broadcast ? 'Channel' : 'Group'} · ${c.members.length} members`)));
  }).filter(Boolean);
  const memberRow = (m) => {
    const act = (label, run, danger = false) => h('button', { class: `btn ${danger ? 'btn-danger' : 'btn-ghost'} btn-small`, type: 'button', onclick: async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      try { if (await run() === false) b.disabled = false; } catch (err) { toast(err.message); b.disabled = false; }
    } }, label);
    const isMe = m.id === me.id;
    const buttons = [];
    if (mine === 'owner' && m.role !== 'owner') {
      buttons.push(act(m.role === 'admin' ? 'Make member' : 'Make admin', () => setCommunityRole(k, m, m.role === 'admin' ? 'member' : 'admin')));
    }
    if (!isMe && m.role !== 'owner' && admin && (m.role === 'member' || mine === 'owner')) {
      buttons.push(act('Remove', async () => {
        if (!confirm(`Remove ${m.display_name} from ${k.title}? They leave all of its groups and channels.`)) return false;
        await api(`/api/communities/${k.id}/remove`, { method: 'POST', body: { username: m.username } });
      }, true));
    }
    return h('div', { class: 'member', dataset: { username: m.username } },
      avatar(m.username, m.display_name, 'sm', m.id, state.online.has(m.id)),
      h('div', { class: 'member-main' }, h('strong', {}, `${m.display_name}${isMe ? ' (you)' : ''}`), h('span', {}, `@${m.username} · ${ROLE_LABEL[m.role] ?? m.role}`)),
      ...buttons);
  };
  const actions = h('div', { class: 'actions' },
    admin ? h('button', { class: 'btn btn-ghost', type: 'button', id: 'community-new-channel', onclick: () => openNewCommunityConversation(k, true) }, icon('megaphone'), 'New channel') : null,
    admin ? h('button', { class: 'btn btn-ghost', type: 'button', id: 'community-new-group', onclick: () => openNewCommunityConversation(k, false) }, icon('users'), 'New group') : null,
    admin ? h('button', { class: 'btn btn-ghost', type: 'button', id: 'community-add', onclick: () => openAddToCommunity(k) }, icon('plus'), 'Add people') : null,
    mine !== 'owner' ? h('button', { class: 'btn btn-danger', type: 'button', id: 'community-leave', onclick: async () => {
      if (!confirm(`Leave ${k.title}? You leave all of its groups and channels.`)) return;
      try { await api(`/api/communities/${k.id}/remove`, { method: 'POST', body: { username: me.username } }); } catch (err) { toast(err.message); }
    } }, icon('door'), 'Leave community') : null);
  openDrawer(k.title, [
    h('p', { class: 'fine' }, `${ROLE_LABEL[mine] ?? ''} · ${k.members.length} ${k.members.length === 1 ? 'member' : 'members'}. Channels are read by everyone in them and written by the owner and admins; each member's browser enforces that against the MLS sender.`),
    h('h3', { class: 'drawer-sub' }, 'Groups and channels'),
    ...(convRows.length ? convRows : [h('p', { class: 'muted' }, admin ? 'No conversations yet. Start a channel for announcements, or a group.' : 'You are not in any of its conversations yet.')]),
    h('h3', { class: 'drawer-sub' }, 'Members'),
    ...k.members.map(memberRow),
    actions,
  ]);
  state.openCommunity = id;
}

async function setCommunityRole(k, m, role) {
  await api(`/api/communities/${k.id}/roles`, { method: 'POST', body: { username: m.username, role } });
}

/** Add people to the community, then to each of its channels this browser can commit to. */
function openAddToCommunity(k) {
  openModal(`Add people to ${k.title}`, [
    h('p', { class: 'muted' }, 'They join the community and its channels. Groups inside it stay as they are; add them there if you want.'),
    ...peoplePicker({
      exclude: k.members.map((m) => m.id),
      cta: 'Add to community',
      onDone: async (users) => {
        await vetRecipients(users);
        const { community } = await api(`/api/communities/${k.id}/members`, { method: 'POST', body: { usernames: users.map((u) => u.username) } });
        state.communities.set(community.id, community);
        let failed = 0;
        for (const cid of community.conversation_ids) {
          const c = state.conversations.get(cid);
          if (!c?.broadcast || c.protocol !== 'mls') continue;
          const fresh = users.filter((u) => !c.members.some((m) => m.id === u.id));
          if (!fresh.length) continue;
          try { await rotate(c, fresh); } catch (e) { failed++; console.warn('channel add failed', cid, e); }
        }
        toast(failed ? `Added to the community; ${failed} channel(s) could not be updated yet.` : `Added ${users.length} ${users.length === 1 ? 'person' : 'people'}`, failed ? undefined : 'ok');
        if (state.openCommunity === k.id || els.drawerTitle.textContent === k.title) openCommunity(k.id);
      },
    }),
  ]);
}

/** A channel takes every member of the community; a group takes the people picked. */
function openNewCommunityConversation(k, broadcast) {
  const title = h('input', { class: 'input', id: 'community-conv-title', placeholder: broadcast ? 'Channel name, e.g. Announcements' : 'Group name', maxlength: '64' });
  const others = k.members.filter((m) => m.id !== me.id);
  const boxes = others.map((m) => h('label', { class: 'check-row' }, h('input', { type: 'checkbox', value: m.username, checked: broadcast }), ` ${m.display_name} (@${m.username})`));
  const go = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'community-conv-create' }, icon(broadcast ? 'megaphone' : 'users'), broadcast ? 'Create channel' : 'Create group');
  go.addEventListener('click', async () => {
    const name = title.value.trim();
    const picked = boxes.filter((b) => b.querySelector('input').checked).map((b) => b.querySelector('input').value);
    if (!name) { title.focus(); return; }
    if (!picked.length) { toast('Pick at least one person.'); return; }
    if (!state.mls) { toast('Community conversations need MLS on this device.'); return; }
    go.disabled = true;
    try {
      const users = others.filter((m) => picked.includes(m.username));
      await vetRecipients(users);
      const { conversation } = await Mls.create('group', picked, name, { id: k.id, broadcast });
      upsert(conversation);
      sealAfterCommit(conversation);
      closeModal();
      closeDrawer();
      renderList();
      await openConversation(conversation.id);
      loadCommunities().catch(() => {});
    } catch (e) { toast(e.message); go.disabled = false; }
  });
  openModal(broadcast ? `New channel in ${k.title}` : `New group in ${k.title}`, [
    h('p', { class: 'muted' }, broadcast
      ? 'Everyone in the channel reads it; only the owner and admins post. People added to the community later join its channels.'
      : 'Everyone in the group can post. Only members of the community can be in it.'),
    title,
    others.length ? h('div', { class: 'check-list' }, ...boxes) : h('p', { class: 'muted' }, 'Add people to the community first.'),
    go,
  ]);
}
