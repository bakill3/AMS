// The side drawer and the drawers about keys: member rows, the MLS and key details of a
// conversation, and the entropy drawer.
import * as C from '../crypto.js';
import * as Mls from '../mls.js';
import { api } from '../api.js';
import { h, avatar, icon, toast, fpFormat, dateTimeFmt, number } from '../dom.js';
import { rekey } from './composer.js';
import { refreshConversation, removeConversation } from './conversations.js';
import { epochKey } from './envelopes.js';
import { rotate, runAudit } from './membership.js';
import { flushDoc } from './payloads.js';
import { openAddPeople } from './people.js';
import { NOISE, current, els, epochInfo, me, state } from './state.js';

export function openDrawer(title, children) {
  state.openCommunity = null;
  els.drawerTitle.textContent = title;
  // Skip absent sections as h() does; replaceChildren would print them as "null".
  els.drawerBody.replaceChildren(...children.filter((x) => x != null && x !== false));
  // A fresh drawer starts at the top; a redraw of the open one keeps the reader's place.
  if (!els.drawer.classList.contains('open')) els.drawerBody.scrollTop = 0;
  els.drawer.classList.add('open');
  els.drawer.setAttribute('aria-hidden', 'false');
  els.scrim.hidden = false;
  els.drawerClose.focus();
}

export function closeDrawer() {
  flushDoc();
  state.openCommunity = null;
  state.openThread = null;
  els.drawer.classList.remove('open');
  els.drawer.setAttribute('aria-hidden', 'true');
  els.scrim.hidden = true;
}

const step = (n, title, text) => h('div', { class: 'flow-step' }, h('span', { class: 'flow-num' }, String(n)), h('div', {}, h('strong', {}, title), h('span', {}, text)));
export const kv = (pairs) => h('dl', { class: 'kv' }, ...pairs.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));

async function receiptFor(serial) {
  if (!state.receipts.has(serial)) {
    state.receipts.set(serial, (async () => {
      const { batch } = await api(`/api/ledger/${serial}`);
      return { batch, valid: await C.verifyRandomOrg(batch.random, batch.signature) };
    })());
  }
  return state.receipts.get(serial);
}

export function memberRow(m) {
  if (m.remote) {
    const host = m.username.split('@')[1];
    return h('div', { class: 'member' },
      avatar(m.username, m.display_name, 'sm', null, false),
      h('div', { class: 'member-main' },
        h('strong', {}, `${m.display_name} · ${m.username}`),
        h('span', { class: 'safety' }, C.safetyNumber(C.unb64(m.sign_public), C.unb64(m.box_public))),
        !m.verified && m.verifyError ? h('span', { class: 'fine warn' }, m.verifyError) : null),
      h('span', { class: `log-badge ${m.verified ? 'ok' : 'bad'}`, title: m.verified ? `Keys proven against ${host}'s transparency log` : (m.verifyError ?? `Not yet checked against ${host}'s transparency log`) },
        icon(m.verified ? 'tree' : 'alert'), m.verified ? host : '!'));
  }
  const logged = state.trust.keys.get(m.id)?.at(-1);
  const inLog = logged && logged.box === m.box_public && logged.sign === m.sign_public;
  return h('div', { class: 'member' },
    avatar(m.username, m.display_name, 'sm', m.id, state.online.has(m.id)),
    h('div', { class: 'member-main' },
      h('strong', {}, m.id === me.id ? `${m.display_name} (you)` : m.display_name),
      h('span', { class: 'safety' }, C.safetyNumber(C.unb64(m.sign_public), C.unb64(m.box_public)))),
    h('span', { class: `log-badge ${inLog ? 'ok' : 'bad'}`, title: inLog ? `Keys are in the transparency log (entry #${logged.index})` : 'Keys not verified against the log' },
      icon(inLog ? 'tree' : 'alert'), inLog ? `#${logged.index}` : '!'));
}

/** Plain words for an MLS ciphersuite name. */
function describeSuite(name) {
  if (!name) return '';
  const kem = name.includes('MLKEM768X25519') ? 'hybrid ML-KEM-768 + X25519 (X-Wing)' : name.includes('DHKEMX25519') ? 'X25519 only, no post-quantum protection' : 'unknown';
  const aead = name.includes('AES256GCM') ? 'AES-256-GCM' : name.includes('AES128GCM') ? 'AES-128-GCM' : name.includes('CHACHA20') ? 'ChaCha20-Poly1305' : 'unknown';
  return `Key establishment is ${kem}, AEAD ${aead}, signatures Ed25519.`;
}

// Add people and Leave group, for groups only. `afterLeave` says what leaving does to the key.
function groupActions(c, afterLeave) {
  if (c.kind !== 'group') return [null, null];
  return [
    h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { closeDrawer(); openAddPeople(c); } }, icon('plus'), 'Add people'),
    h('button', {
      class: 'btn btn-danger', type: 'button',
      onclick: async () => {
        if (!confirm(`Leave ${c.title}? ${afterLeave}`)) return;
        try { await api(`/api/conversations/${c.id}/leave`, { method: 'POST', body: {} }); closeDrawer(); removeConversation(c.id); } catch (err) { toast(err.message); }
      },
    }, icon('door'), 'Leave group'),
  ];
}

export function openMlsDrawer(c, reaudited = false) {
  const inTree = state.mls && Mls.haveGroup(c);
  const leaves = inTree ? Mls.membersOf(c) : [];
  const stale = c.stale_devices ?? [];
  const mine = Mls.deviceInfo();
  const suite = inTree ? Mls.suiteOf(c) : null;
  const suiteState = suite ? Mls.suiteStatus(suite) : null;
  const policy = Mls.policyInfo();
  // The conversation the group is bound to inside MLS (null: made before bindings).
  let binding = null;
  try { binding = inTree ? Mls.bindingOf(c.group_id) : null; } catch { /* refused by checkGroupPin already */ }
  const canRebind = inTree && !binding && !c.origin_host;
  // Each leaf's signature key is compared with the device binding the transparency log
  // holds for that account. A leaf the log never saw means the server, or someone with
  // the account's identity key, slipped a device into the tree without logging it.
  const logged = (user, deviceId, signatureKey) => {
    if (!user || !state.trust.bound) return null;
    const bound = (state.trust.bound.get(user.id) ?? []).find((d) => d.deviceId === deviceId);
    if (!bound) return { ok: false, text: 'not in the transparency log' };
    if (bound.mlsSign !== signatureKey) return { ok: false, text: 'signature key differs from the log' };
    return { ok: true, text: `log #${bound.index}${bound.revoked != null ? ` · revoked at #${bound.revoked}` : ''}` };
  };
  const leafRow = (l) => {
    const [username, deviceId] = l.identity.split('/');
    const remote = c.members.find((m) => m.remote && m.devices?.includes(deviceId));
    const user = remote ?? [...state.users.values()].find((u) => !u.remote && u.username === username);
    const bad = stale.find((d) => d.device_id === deviceId);
    const isMe = mine && deviceId === mine.device_id;
    // A remote device was proven against its owner's own log when that server looked it up.
    const inLog = remote
      ? { ok: !!remote.verified, text: remote.verified ? `proven by ${remote.username.split('@')[1]}'s log` : 'not yet checked against its home log' }
      : logged(user, deviceId, l.signatureKey);
    const fp = C.hex(C.unb64(l.signatureKey)).slice(0, 16);
    return h('div', { class: `member${bad ? ' stale' : ''}${inLog && !inLog.ok ? ' unlogged' : ''}` },
      h('span', { class: 'pillar-icon small' }, icon(bad || (inLog && !inLog.ok) ? 'alert' : 'key')),
      h('div', { class: 'member-main' },
        h('strong', {}, `${user?.display_name ?? username}${isMe ? ' (this device)' : ''}`),
        h('span', {}, `leaf #${l.index} · device ${deviceId.slice(0, 8)} · ed25519 ${fp}…${bad ? (bad.reason === 'revoked' ? ' · revoked, waiting to be removed' : ' · owner left, waiting to be removed') : ''}`),
        inLog ? h('span', { class: `fine${inLog.ok ? '' : ' warn'}` }, inLog.ok ? `Transparency ${inLog.text}` : `Transparency: ${inLog.text}`) : null));
  };
  const actions = h('div', { class: 'actions' },
    h('button', {
      class: 'btn btn-ghost', type: 'button', disabled: !inTree,
      onclick: async (e) => {
        e.currentTarget.disabled = true;
        try { await rotate(c); toast(stale.length ? 'Stale devices removed; new epoch' : 'Fresh leaf keys; new epoch', 'ok'); openKeyDrawer(); } catch (err) { toast(err.message); }
      },
    }, icon('rotate'), stale.length ? 'Remove stale devices' : 'Rotate my keys'),
    inTree && (suiteState !== 'preferred' || canRebind) ? h('button', {
      class: 'btn btn-ghost', id: 'rekey-mls', type: 'button',
      onclick: async (e) => {
        if (!confirm('Re-key this conversation onto a fresh group on the preferred ciphersuite, bound to this conversation? Everyone gets a fresh group; one device per member must have signed in since.')) return;
        e.currentTarget.disabled = true;
        try { const conversation = await rekey(c); await refreshConversation(conversation.id); toast('Re-keyed onto a fresh group.', 'ok'); openKeyDrawer(); } catch (err) { toast(err.message); e.currentTarget.disabled = false; }
      },
    }, icon('shield'), suiteState !== 'preferred' ? 'Re-key to preferred suite' : 'Re-key to bind it') : null,
    ...groupActions(c, 'The others will remove your devices from the tree.'));

  // A leaf the last audit did not know about is usually a device logged since that audit
  // ran. Audit once more before calling it unlogged; if it is still missing, it stays red.
  const leafRows = leaves.map(leafRow);
  if (!reaudited && leafRows.some((r) => r.classList.contains('unlogged'))) {
    runAudit().then(() => { if (els.drawer.classList.contains('open') && current()?.id === c.id) openMlsDrawer(c, true); });
  }

  openDrawer(c.kind === 'group' ? c.title : 'MLS group', [
    h('div', { class: 'fp' },
      h('div', { class: 'fp-label' }, `MLS group · epoch ${c.current_epoch}`),
      h('div', { class: 'fp-value' }, inTree ? C.hex(Mls.exportSecret(c, 'ams:fingerprint', 8)).replace(/(.{4})/g, '$1 ').trim() : 'not joined'),
      h('div', { class: 'fp-hint' }, 'Exported from the group epoch secret in your browser. Everyone in the same epoch sees the same value; the server never has it.'),
      h('div', { class: 'fp-hint' }, c.sealed
        ? `Sealed sender is on for this epoch: messages are posted with no session, and the server stores which group they belong to, not who wrote them. Delivery key ${inTree ? C.hex(C.blake2b(Mls.exportSecret(c, 'ams:sealed-sender:v1', 32), 8)) : '?'} (hash; compare with another member).`
        : 'Sealed sender turns on with the first message of this epoch, when a member registers its delivery key.')),
    h('div', { class: `source-card${suiteState && suiteState !== 'preferred' ? ' local' : ''}` },
      h('span', { class: 'pillar-icon' }, icon(suiteState === 'deprecated' || suiteState === 'unknown' ? 'alert' : 'shield')),
      h('div', {},
        h('strong', {}, suite ?? mine?.suite ?? 'MLS'),
        h('span', {}, `RFC 9420 via OpenMLS. ${describeSuite(suite ?? mine?.suite)} Every message is encrypted under a key used once.`),
        h('span', { class: `receipt-status${suiteState === 'preferred' ? ' ok-text' : suiteState ? ' bad-text' : ''}`, id: 'suite-status' },
          suiteState === 'preferred' ? `Preferred by this server's signed ciphersuite policy (version ${policy?.version ?? 0}).`
            : suiteState === 'allowed' ? 'Still allowed by the ciphersuite policy, but no longer preferred. Re-key to move.'
              : suiteState === 'deprecated' ? 'Deprecated by the ciphersuite policy. The next message re-keys the group onto the preferred suite.'
                : suiteState === 'unknown' ? 'Not in the ciphersuite policy. The next message re-keys the group onto the preferred suite.'
                  : 'Join the group to see which suite it runs on.'),
        policy?.problem ? h('span', { class: 'fine warn' }, policy.problem) : null,
        inTree ? h('span', { class: `fine${binding ? '' : ' warn'}`, id: 'group-binding' }, binding
          ? `Bound inside MLS to conversation ${binding.uid.slice(0, 8)}… on ${binding.host || 'this server'}: no device accepts this group under another conversation.`
          : `Not bound to this conversation inside MLS (made before bindings), so which conversation it shows under rests on this device's first sighting.${canRebind ? ' Re-key to bind it.' : ''}`) : null)),
    h('div', { class: 'section-title' }, `Devices in the tree · ${leaves.length}`),
    h('div', { class: 'members' }, ...(leaves.length ? leafRows : [h('span', { class: 'fine' }, 'This device has not joined the group.')])),
    stale.length ? h('p', { class: 'fine warn' }, `${stale.length} stale device${stale.length === 1 ? '' : 's'} must be removed before anyone can send.`) : null,
    h('div', { class: 'section-title' }, `Members · ${c.members.length}`),
    h('div', { class: 'members' }, ...c.members.map(memberRow)),
    h('p', { class: 'fine' }, 'Compare safety numbers in person or over a call to rule out a key swap. The badge shows where each key sits in the transparency log; device keys are logged there too.'),
    actions,
    h('div', { class: 'section-title' }, 'How this conversation is protected'),
    h('div', { class: 'flow' },
      step(1, 'Devices, not accounts', 'Each device has its own MLS signature key, bound to the account key and recorded in the transparency log.'),
      step(2, 'Hybrid key establishment', 'Joining uses an ML-KEM-768 + X25519 key package, so a recording of the traffic stays sealed even against a future quantum computer.'),
      step(3, 'A key per message', 'The sender ratchet derives a fresh AES-128-GCM key for every message and deletes it after use (forward secrecy).'),
      step(4, 'Commits heal', 'Adding, removing or rotating a leaf starts a new epoch that a past compromise cannot follow (post-compromise security).'),
      step(5, 'Stale leaves are blocked', 'A revoked device, or one whose owner left, blocks sending until a member commits its removal. The server only sees opaque MLS messages.')),
  ]);
}

export function openKeyDrawer() {
  const c = current();
  if (!c) return;
  if (c.protocol === 'mls') return openMlsDrawer(c);
  const info = epochInfo(c);
  const key = epochKey(c, c.current_epoch);
  const noise = info?.source === NOISE;

  const receipt = h('div', { class: `source-card${noise ? '' : ' local'}` },
    h('span', { class: 'pillar-icon' }, icon(noise ? 'cloud' : 'cpu')),
    h('div', {},
      h('strong', {}, noise ? `Seeded by random.org batch #${info.entropy_serial}, chunk ${info.entropy_index}` : info?.source && info.source !== 'local' ? `Mixed with ${info.source} noise` : 'Seeded by local randomness'),
      h('span', { class: 'receipt-status' }, noise
        ? 'Checking random.org\'s signature in your browser…'
        : info?.source && info.source !== 'local'
          ? `${info.source} does not sign its output, so there is no receipt to check. Your browser\'s CSPRNG was mixed in as well.`
          : 'No outside provider was available when this key was made, so your browser\'s CSPRNG supplied all 256 bits.')));

  if (noise) {
    receiptFor(info.entropy_serial).then(({ batch, valid }) => {
      receipt.querySelector('.receipt-status').replaceChildren(
        h('span', { class: valid ? 'ok-text' : 'bad-text' }, icon(valid ? 'shield' : 'alert'), valid ? ' random.org RSA-4096 signature verified in your browser' : ' Signature INVALID'),
        h('br'), `Generated ${batch.completion_time} · `, h('a', { href: `/ledger#batch-${batch.serial}`, target: '_blank' }, 'view in the public ledger'));
    }).catch(() => { receipt.querySelector('.receipt-status').textContent = 'Could not fetch the receipt.'; });
  }

  const actions = h('div', { class: 'actions' },
    h('button', {
      class: 'btn btn-ghost', type: 'button',
      onclick: async (e) => {
        e.currentTarget.disabled = true;
        try { const { verified } = await rotate(c); toast(`Rotated to epoch ${current().current_epoch}${verified ? ' · noise verified' : ''}`, 'ok'); openKeyDrawer(); } catch (err) { toast(err.message); }
      },
    }, icon('rotate'), 'Rotate key now'),
    state.mls ? h('button', {
      class: 'btn btn-ghost', id: 'migrate-mls', type: 'button',
      onclick: async (e) => {
        if (!confirm('Move this conversation onto MLS? Everyone needs a device that has signed in since. Old messages stay readable; new ones get a fresh key each, hybrid post-quantum key exchange and sealed sender.')) return;
        e.currentTarget.disabled = true;
        try {
          const conversation = await rekey(c);
          await refreshConversation(conversation.id);
          toast('Moved onto MLS. New messages use the group ratchet.', 'ok');
          openKeyDrawer();
        } catch (err) { toast(err.message); e.currentTarget.disabled = false; }
      },
    }, icon('shield'), 'Upgrade to MLS') : null,
    ...groupActions(c, 'The others will rotate to a key you never had.'));

  openDrawer(c.kind === 'group' ? c.title : 'Conversation key', [
    h('div', { class: 'fp' },
      h('div', { class: 'fp-label' }, `Key fingerprint · epoch ${c.current_epoch}`),
      h('div', { class: 'fp-value' }, key ? fpFormat(C.fingerprint(key)) : 'locked'),
      h('div', { class: 'fp-hint' }, 'Computed in your browser. Every member sees the same value; the server cannot, because it never has the key.')),
    receipt,
    h('div', { class: 'section-title' }, `Members · ${c.members.length}`),
    h('div', { class: 'members' }, ...c.members.map(memberRow)),
    h('p', { class: 'fine' }, 'Compare safety numbers in person or over a call to rule out a key swap. The badge shows each key\'s entry in the transparency log.'),
    actions,
    h('div', { class: 'section-title' }, 'How this conversation is protected'),
    h('div', { class: 'flow' },
      step(1, 'Draw signed noise', 'Your browser verified random.org\'s RSA signature on 32 bytes of atmospheric noise before using them.'),
      step(2, 'Mix with local randomness', 'BLAKE2b(noise ‖ 32 bytes from your CSPRNG). Even someone who knows the noise cannot know the key.'),
      step(3, 'Seal to each member', 'crypto_box_seal to every member\'s X25519 key, after checking it against the transparency log.'),
      step(4, 'Encrypt, pad & sign', 'XChaCha20-Poly1305 over a padded payload, signed with Ed25519. The server verifies the signature and stores ciphertext.'),
      step(5, 'Rotate', 'New epochs on schedule and whenever membership changes, so leavers and newcomers only see their own window.')),
    h('div', { class: 'section-title' }, 'Epochs you hold'),
    kv(c.keys.map((k) => [`Epoch ${k.epoch}`, `${k.source === NOISE ? `random.org #${k.entropy_serial}/${k.entropy_index}` : 'local'} · ${dateTimeFmt.format(new Date(`${k.created_at}Z`.replace(' ', 'T')))}`])),
  ]);
}

export function openEntropyDrawer() {
  const s = state.entropy;
  const l = state.ledger;
  if (!s) return;
  const live = s.configured && !s.cooling_down && !s.last_error;
  openDrawer('Entropy source', [
    h('div', { class: `source-card${live ? '' : ' local'}` },
      h('span', { class: 'pillar-icon' }, icon(live ? 'cloud' : 'cpu')),
      h('div', {},
        h('strong', {}, live ? 'Signed atmospheric noise is flowing' : s.configured ? 'random.org is unavailable' : 'Local randomness only'),
        h('span', {}, live
          ? 'Each batch arrives signed by random.org. Your browser verifies the signature before mixing a chunk into a key.'
          : s.configured ? 'New keys use your browser\'s CSPRNG until random.org recovers.' : 'Set RANDOMORG_API_KEY to seed keys with signed atmospheric noise.'))),
    h('div', { class: 'section-title' }, 'Public ledger'),
    kv([
      ['Signed batches', number(l?.batches)],
      ['Keys seeded by noise', number(l?.keys_seeded)],
      ['Serial range', l?.first_serial == null ? '—' : `#${l.first_serial} – #${l.last_serial}`],
      ['Gaps in serials', number(l?.missing_serials)],
    ]),
    h('a', { class: 'btn btn-ghost btn-block', href: '/ledger', target: '_blank' }, icon('ledger'), 'Open the entropy ledger'),
    ...(s.providers?.length ? [
      h('div', { class: 'section-title' }, 'Providers'),
      kv(s.providers.map((p) => [
        `${p.name}${p.signed ? ' (signed)' : ' (unsigned)'}`,
        p.cooling_down ? `cooling down after ${p.failures} failure${p.failures === 1 ? '' : 's'}` : p.error ? `last error: ${p.error}` : p.ok_at ? 'healthy' : 'not tried yet',
      ])),
    ] : []),
    h('div', { class: 'section-title' }, 'Pool'),
    kv([
      ['Key seeds ready', number(s.pool_keys)],
      ['Keys from signed noise', number(s.keys_from_noise)],
      ...(s.keys_from_unsigned ? [['Keys from unsigned noise', number(s.keys_from_unsigned)]] : []),
      ['Keys from local randomness', number(s.keys_from_local)],
      ['random.org bits left today', number(s.bits_left)],
      ['random.org requests left', number(s.requests_left)],
      ['Last batch', s.last_serial ? `#${s.last_serial}` : s.last_provider ? `${s.last_provider} (unsigned)` : '—'],
      ...(s.last_error ? [['Last error', s.last_error]] : []),
    ]),
  ]);
}

export async function refreshEntropy() {
  try {
    const { entropy, ledger } = await api('/api/entropy');
    state.entropy = entropy;
    state.ledger = ledger;
  } catch { return; }
  const s = state.entropy;
  const live = s.configured && !s.cooling_down && !s.last_error;
  els.pill.className = `entropy-pill ${live ? 'is-noise' : 'is-local'}`;
  els.pill.querySelector('.label').textContent = live ? `Noise · ${s.pool_keys}` : 'Local';
  const stat = (cls, value, label) => h('div', { class: `stat ${cls}` }, h('b', {}, value), h('span', {}, label));
  els.stats.replaceChildren(
    stat('teal', number(state.ledger.keys_seeded), 'keys born from signed noise'),
    stat('indigo', number(state.ledger.batches), 'random.org batches in the ledger'),
    stat('pink', state.trust.size ? `#${state.trust.size}` : '—', 'transparency log size'),
  );
}
