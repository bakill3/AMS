// Finding people and messages: the user directory, addresses on other servers, message
// search (by words and by meaning), and the people picker for new groups.
import * as C from '../crypto.js';
import * as Mls from '../mls.js';
import { pollOf, docOf, isControl, isHidden, expired } from '../thread-model.js';
import * as Ai from '../ai.js';
import { api } from '../api.js';
import { h, avatar, fpFormat, icon, toast, debounce } from '../dom.js';
import { sealAfterCommit } from './composer.js';
import { heldBack, renderList } from './conversations.js';
import { closeDrawer, kv, openDrawer } from './drawers.js';
import { upsert } from './envelopes.js';
import { createGroup, rotate, startDirect } from './membership.js';
import { closeModal, els, me, nameOf, openModal, state } from './state.js';
import { jumpTo, openConversation } from './thread.js';

/**
 * Find people without telling the server who you are looking for. Anyone you already
 * share a conversation with is matched locally by name. For a username you type in
 * full, the browser hashes it and asks for everyone in the first byte's bucket (one
 * of 256), then picks the match here. The server sees the bucket, never the name.
 */
const discoveryCache = new Map();
async function discoverByUsername(username) {
  const bucket = C.sha256(C.utf8(`ams:discover:v1:${username}`))[0];
  if (!discoveryCache.has(bucket)) {
    discoveryCache.set(bucket, api(`/api/users/discover?bucket=${bucket}`).then((r) => r.users));
    setTimeout(() => discoveryCache.delete(bucket), 30000);
  }
  const users = await discoveryCache.get(bucket).catch((e) => { discoveryCache.delete(bucket); throw e; });
  return users.find((u) => u.username === username) ?? null;
}

async function searchUsers(q) {
  const needle = q.trim().toLowerCase();
  const known = [...state.users.values()].filter((u) => u.id !== me.id
    && (!needle || u.username.includes(needle) || u.display_name.toLowerCase().includes(needle)));
  const handle = needle.replace(/^@/, '');
  if (/^[a-z0-9_]{3,24}$/.test(handle) && !known.some((u) => u.username === handle)) {
    const found = await discoverByUsername(handle);
    if (found) { state.users.set(found.id, found); known.unshift(found); }
  } else if (REMOTE_ADDRESS.test(handle) && !known.some((u) => u.id === handle)) {
    // Someone on another server, as the member list names them: the address is their id.
    const found = await lookupRemote(handle).catch(() => null);
    if (found?.devices.length) {
      const u = { id: found.address, username: found.address, display_name: found.user.display_name, box_public: found.user.box_public, sign_public: found.user.sign_public, remote: true };
      state.users.set(u.id, u);
      known.unshift(u);
    }
  }
  return known.sort((a, b) => a.display_name.localeCompare(b.display_name));
}

const userRow = (u, onclick, extra = null) => h('button', { class: 'row', type: 'button', onclick },
  avatar(u.username, u.display_name, 'sm', u.id, u.online),
  h('div', { class: 'row-main' }, h('span', { class: 'row-name' }, u.display_name), h('span', { class: 'row-sub' }, `@${u.username}`)),
  extra);

const REMOTE_ADDRESS = /^@?([a-z0-9_]{3,24})@([a-z0-9.-]+(?::\d{1,5})?)$/i;

/**
 * `name@host` asks our server to fetch that person from theirs and prove the answer
 * against the other transparency log.
 */
export async function lookupRemote(address) {
  const { user, devices, log, host } = await api(`/api/federation/lookup?address=${encodeURIComponent(address)}`);
  return { user, devices, log, server: host, address };
}

function openRemoteUser({ user, devices, log, server, address }) {
  hideResults();
  openDrawer(`${user.display_name} · ${server}`, [
    h('div', { class: 'fp' },
      h('div', { class: 'fp-label' }, `Safety number · ${address}`),
      h('div', { class: 'fp-value', id: 'remote-fp' }, fpFormat(C.fingerprint(C.unb64(user.sign_public)))),
      h('div', { class: 'fp-hint' }, `Proven by ${server}'s transparency log, which this server pinned on first contact and checks for consistency with what it saw before.`)),
    h('div', { class: 'section-title' }, `Devices · ${devices.length}`),
    devices.length ? h('div', { class: 'members' }, ...devices.map((d) => h('div', { class: 'member' },
      h('span', { class: 'pillar-icon' }, icon('fingerprint')),
      h('div', { class: 'member-main' }, h('strong', {}, d.label || 'Device'), h('span', { class: 'mono' }, `MLS ${fpFormat(C.fingerprint(C.unb64(d.mls_signature_public))).slice(0, 19)}`)))))
      : h('p', { class: 'fine' }, 'No MLS device yet. They need to sign in once with a current browser.'),
    kv([
      ['Server', server],
      ['Log size', String(log.tree_size)],
      ['Log root', `${log.root_hash.slice(0, 16)}…`],
    ]),
    h('button', { class: 'btn btn-primary', type: 'button', id: 'remote-message', disabled: !devices.length || !state.mls, onclick: () => startRemote({ user, address }).catch((e) => toast(e.message)) },
      icon('send'), 'Message'),
    !devices.length ? h('p', { class: 'fine' }, `${user.display_name} has no device on ${server} yet. They need to sign in there once before you can write to them.`) : null,
    !state.mls ? h('p', { class: 'fine' }, 'This browser could not start MLS, which conversations across servers need.') : null,
    h('p', { class: 'fine' }, `The conversation is hosted here. ${server} keeps a copy for ${user.display_name} and relays only MLS ciphertext. Compare this safety number with them in person.`),
  ]);
}

async function startRemote({ user, address }) {
  const existing = [...state.conversations.values()].find((c) => c.kind === 'direct' && c.members.some((m) => m.id === address));
  closeDrawer();
  if (existing) return openConversation(existing.id);
  if (!state.mls) throw new Error('Conversations across servers need MLS, which this browser has not set up.');
  const { conversation } = await Mls.create('direct', [address], null);
  upsert(conversation);
  sealAfterCommit(conversation);
  renderList();
  await openConversation(conversation.id);
  toast(`Conversation started with ${user.display_name} on another server.`, 'ok');
}

/**
 * Messages this device can search, newest views first. MLS messages come from the kept
 * plaintext, which stays encrypted at rest and is decrypted entry by entry in memory; v3
 * messages from the threads already decrypted in this tab. Nothing here leaves the browser.
 */
function* searchable() {
  const textOf = (p) => [p?.text, pollOf(p)?.options.join(' '), docOf(p)?.title, ...(p?.att ?? []).map((a) => a?.name)].filter((x) => typeof x === 'string').join(' ');
  const seen = new Set();
  function* consider(id, cid, p, sender) {
    if (seen.has(id) || !state.conversations.has(cid) || !p || isControl(p) || isHidden(p) || p.del) return;
    if (heldBack(state.conversations.get(cid), { payload: p, sender_name: sender })) return;
    const t = state.threads.get(cid);
    const shown = t?.messages.find((x) => x.id === id);
    if (shown?.deleted || shown?.expired || expired(p)) return;
    const hay = textOf(shown?.payload ?? p);
    seen.add(id);
    if (hay.trim()) yield { id, cid, sender, hay };
  }
  for (const t of state.threads.values()) for (const m of t.messages) yield* consider(m.id, m.conversation_id, m.payload, m.sender_id === me.id ? me.username : (m.sender_name ?? null));
  if (state.mls) for (const k of Mls.kept()) yield* consider(k.id, k.c, k.p, k.s);
}

function searchMessages(q, limit = 30) {
  const needle = q.toLocaleLowerCase();
  const found = [];
  for (const m of searchable()) {
    const at = m.hay.toLocaleLowerCase().indexOf(needle);
    if (at !== -1) found.push({ ...m, at });
  }
  return found.sort((a, b) => b.id - a.id).slice(0, limit);
}

/** How many recent messages the meaning search reads. Each one is a model run the first time. */
const MEANING_SCOPE = 2000;

/**
 * Messages close in meaning to the query, from the on-device embedding model. Appended under
 * the exact matches; abandoned as soon as a newer query starts.
 */
async function relatedByMeaning(q, seq, exact) {
  const stale = () => seq !== state.searchSeq;
  const status = h('div', { class: 'empty-note', id: 'meaning-status' }, 'Loading the on-device model…');
  const label = h('div', { class: 'section-label', title: 'Ranked by a language model running in this browser. Neither the query nor your messages leave it.' }, icon('lock'), 'Related by meaning');
  els.results.append(label, status);
  const pool = [...searchable()].sort((a, b) => b.id - a.id).slice(0, MEANING_SCOPE);
  const byKey = new Map(pool.map((m) => [String(m.id), m]));
  let ranked;
  try {
    ranked = await Ai.rank(q, pool.map((m) => ({ key: String(m.id), text: m.hay })), {
      shouldStop: stale,
      onProgress: (done, total) => { if (!stale()) status.textContent = `Reading messages on this device… ${done} of ${total}`; },
    });
  } catch (e) {
    if (!stale()) status.textContent = e.message;
    return;
  }
  if (!ranked || stale()) return;
  const rows = ranked.filter((r) => !exact.has(Number(r.key))).slice(0, 10).map((r) => messageResultRow({ ...byKey.get(r.key), at: -1 }, q));
  status.replaceWith(...(rows.length ? rows : [h('div', { class: 'empty-note', id: 'meaning-status' }, 'Nothing else on this device is close in meaning.')]));
}

function messageResultRow(r, q) {
  const c = state.conversations.get(r.cid);
  // at < 0: matched by meaning, not by the typed text, so there is nothing to highlight.
  const at = Math.max(r.at, 0);
  const len = r.at < 0 ? 0 : q.length;
  const start = Math.max(0, at - 40);
  const before = (start ? '…' : '') + r.hay.slice(start, at);
  const hit = r.hay.slice(at, at + len);
  const after = r.hay.slice(at + len, at + len + (r.at < 0 ? 120 : 80));
  return h('button', { class: 'row msg-hit', type: 'button', onclick: async () => {
    hideResults(); els.search.value = '';
    await openConversation(r.cid);
    jumpTo(r.id);
  } }, h('div', { class: 'row-main' },
    h('span', { class: 'row-name' }, nameOf(c), r.sender ? h('small', {}, ` · ${r.sender === me.username ? 'you' : r.sender}`) : null),
    h('span', { class: 'row-preview' }, before, hit ? h('mark', {}, hit) : null, after)));
}

export async function runSearch() {
  const q = els.search.value.trim();
  const seq = ++state.searchSeq;
  const remote = q.match(REMOTE_ADDRESS);
  if (remote) {
    els.results.replaceChildren(h('div', { class: 'section-label' }, 'On another server'), h('div', { class: 'empty-note' }, `Asking ${remote[2].toLowerCase()}…`));
    els.results.hidden = false;
    let found;
    try { found = await lookupRemote(`${remote[1]}@${remote[2]}`.toLowerCase()); } catch (e) {
      if (seq !== state.searchSeq) return;
      els.results.replaceChildren(h('div', { class: 'section-label' }, 'On another server'), h('div', { class: 'empty-note', id: 'remote-error' }, e.message));
      return;
    }
    if (seq !== state.searchSeq) return;
    els.results.replaceChildren(
      h('div', { class: 'section-label' }, 'On another server'),
      userRow({ ...found.user, username: found.address, id: 0, online: false }, () => openRemoteUser(found),
        h('span', { class: 'row-sub', title: 'Keys proven by that server\'s transparency log' }, icon('tree'))),
    );
    return;
  }
  let users;
  try { users = await searchUsers(q); } catch { return; }
  if (seq !== state.searchSeq || document.activeElement !== els.search) return;
  const rows = users.map((u) => userRow(u, () => { hideResults(); els.search.value = ''; startDirect(u).catch((e) => toast(e.message)); }));
  const hits = q.length >= 2 ? searchMessages(q) : [];
  els.results.replaceChildren(
    h('div', { class: 'section-label' }, q ? 'People' : 'People you know'),
    ...(rows.length ? rows : [h('div', { class: 'empty-note' }, q
      ? `No one matches “${q}”. Type a full @username to find someone new, or name@server for someone elsewhere; the server only sees a hash bucket.`
      : 'Nobody yet. Type a full @username to find someone.')]),
    ...(q.length >= 2 ? [h('div', { class: 'section-label', title: 'Searched in this browser over messages it has decrypted. The query is not sent anywhere.' }, icon('lock'), 'Messages on this device'),
      ...(hits.length ? hits.map((r) => messageResultRow(r, q)) : [h('div', { class: 'empty-note' }, 'No messages on this device match.')])] : []),
  );
  els.results.hidden = false;
  if (q.length >= 3 && Ai.enabled() && await Ai.available() && seq === state.searchSeq) relatedByMeaning(q, seq, new Set(hits.map((r) => r.id)));
}

export function hideResults() {
  els.results.hidden = true;
  state.searchSeq++;
}

/** A people picker with chips; resolves the chosen users via onDone. */
export function peoplePicker({ exclude = [], cta, onDone, withTitle = false }) {
  const chosen = new Map();
  const title = withTitle ? h('input', { class: 'input', placeholder: 'Group name, e.g. Storm Chasers ⛈️', maxlength: '64' }) : null;
  const chips = h('div', { class: 'chips' });
  const query = h('input', { class: 'input', placeholder: 'Search people…', autocomplete: 'off' });
  const results = h('div', { class: 'picker-results' });
  const go = h('button', { class: 'btn btn-primary btn-block', type: 'button', disabled: true }, cta);

  const refresh = () => {
    chips.replaceChildren(...[...chosen.values()].map((u) => h('span', { class: 'chip' }, u.display_name,
      h('button', { type: 'button', 'aria-label': `Remove ${u.display_name}`, onclick: () => { chosen.delete(u.id); refresh(); } }, icon('x')))));
    go.disabled = chosen.size === 0 || (withTitle && !title.value.trim());
  };
  const search = debounce(async () => {
    const users = (await searchUsers(query.value.trim())).filter((u) => !exclude.includes(u.id));
    results.replaceChildren(...users.map((u) => userRow(u, () => { chosen.set(u.id, u); refresh(); query.value = ''; query.focus(); },
      chosen.has(u.id) ? icon('check') : null)));
  }, 150);
  query.addEventListener('input', search);
  title?.addEventListener('input', refresh);
  go.addEventListener('click', async () => {
    go.disabled = true;
    go.textContent = 'Drawing noise & sealing keys…';
    try { await onDone([...chosen.values()], title?.value.trim()); closeModal(); } catch (e) { toast(e.message); go.textContent = cta; refresh(); }
  });
  search();
  return [title, chips, query, results, go].filter(Boolean);
}

export function openNewGroup() {
  openModal('New group', [
    h('p', { class: 'muted' }, 'One key is drawn from signed atmospheric noise, mixed in your browser and sealed separately to each member.'),
    ...peoplePicker({ cta: 'Create encrypted group', withTitle: true, onDone: (users, title) => createGroup(title, users) }),
  ]);
}

export function openAddPeople(c) {
  openModal(`Add people to ${c.title}`, [
    h('p', { class: 'muted' }, 'Adding people starts a new key epoch: newcomers cannot read anything sent before they joined.'),
    ...peoplePicker({
      exclude: c.members.map((m) => m.id),
      cta: 'Add & rotate key',
      onDone: async (users) => { await rotate(c, users); toast(`Added ${users.length} ${users.length === 1 ? 'person' : 'people'} with a fresh key`, 'ok'); },
    }),
  ]);
}
