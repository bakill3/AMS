// The settings drawer: safety number, passkeys, recovery codes, backups, devices, the
// transparency status, traffic and call privacy, and on-device AI.
import * as C from '../crypto.js';
import * as Passkeys from '../passkeys.js';
import { acknowledgeNotices, noteRevokedHere } from '../transparency.js';
import * as Mls from '../mls.js';
import * as Cover from '../cover.js';
import * as Relay from '../relay.js';
import * as Calls from '../calls.js';
import * as Backup from '../backup.js';
import { expired } from '../thread-model.js';
import * as Ai from '../ai.js';
import { api } from '../api.js';
import { h, toast, icon, dateTimeFmt } from '../dom.js';
import { kv, openDrawer } from './drawers.js';
import { retryUndecoded } from './envelopes.js';
import { runAudit } from './membership.js';
import { closeModal, me, openModal, state } from './state.js';

function backupBox() {
  const pick = h('input', { type: 'file', id: 'backup-file', accept: '.amsbackup,application/octet-stream', hidden: true });
  pick.addEventListener('change', async () => {
    const file = pick.files[0];
    pick.value = '';
    if (!file) return;
    try {
      const { restored, skipped } = await restoreBackup(file);
      toast(`Restored ${restored} message${restored === 1 ? '' : 's'}${skipped ? `; ${skipped} from chats you are no longer in, or that expired, were left out` : ''}.`, 'ok');
    } catch (e) { toast(e.message); }
  });
  return h('div', {},
    h('p', { class: 'fine' }, 'Messages in MLS groups are kept only on your devices. A backup file holds what this browser has read, sealed for your account with a post-quantum hybrid seal (ML-KEM-768 + X25519) and signed by it. If you lose every device, recover your account with a recovery code, then restore the file.'),
    h('div', { class: 'row-actions' },
      h('button', { class: 'btn btn-ghost', type: 'button', id: 'backup-download', onclick: async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true;
        try {
          const { blob, count } = await Backup.create(me, state.identity);
          const url = URL.createObjectURL(blob);
          const a = h('a', { href: url, download: `ams-backup-${me.username}-${new Date().toISOString().slice(0, 10)}.amsbackup` });
          document.body.append(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 60_000);
          toast(`Backup of ${count} message${count === 1 ? '' : 's'} saved.`, 'ok');
        } catch (err) { toast(err.message); } finally { btn.disabled = false; }
      } }, icon('download'), 'Download backup'),
      h('button', { class: 'btn btn-ghost', type: 'button', id: 'backup-restore', onclick: () => pick.click() }, icon('rotate'), 'Restore'),
      pick));
}

/**
 * Put a backup's messages back into this device's kept history. Only messages of MLS
 * conversations this account is still in are restored, and none that have expired.
 */
async function restoreBackup(file) {
  const data = await Backup.open(file, me, state.identity);
  const touched = new Set();
  let restored = 0;
  let skipped = 0;
  for (const [key, m] of Object.entries(data.messages)) {
    const id = Number(key);
    const c = state.conversations.get(m?.c);
    if (!Number.isInteger(id) || !c || c.protocol !== 'mls' || !m.p || typeof m.p !== 'object' || expired(m.p)) { skipped++; continue; }
    if (Mls.recall(id)) continue;
    Mls.remember(id, m.p, m.c, typeof m.s === 'string' ? m.s : null);
    restored++;
    touched.add(m.c);
  }
  for (const id of touched) retryUndecoded(id);
  return { restored, skipped };
}

function aiToggle() {
  const box = h('input', { type: 'checkbox', id: 'ai-toggle', checked: Ai.enabled(), disabled: true, onchange: (e) => {
    Ai.setEnabled(e.target.checked);
    toast(e.target.checked ? 'On-device AI on. The model loads the first time you search.' : 'On-device AI off.', 'ok');
  } });
  const note = h('span', {}, 'Checking what this server offers…');
  Ai.available().then((features) => {
    box.disabled = !features?.embed;
    note.textContent = features?.embed
      ? 'Search also finds messages close in meaning to what you type. A small language model (about 50 MB, downloaded once from this server) runs in this browser, on the GPU when it can. Your messages, queries and the model\'s output never leave the device.'
      : 'This server has no on-device models installed. An operator adds them with bin/ams ai:fetch.';
  });
  return h('label', { class: 'toggle-row' }, box, h('div', { class: 'member-main' }, h('strong', {}, 'Search by meaning'), note));
}

export async function openSettings() {
  const safety = C.safetyNumber(state.identity.signPublic, state.identity.boxPublic);
  const passkeyList = h('div', { class: 'members' }, h('span', { class: 'fine' }, 'Loading…'));
  const recoveryBox = h('div', { class: 'members' }, h('span', { class: 'fine' }, 'Loading…'));
  const deviceList = h('div', { class: 'members' }, h('span', { class: 'fine' }, 'Loading…'));
  const addPasskey = h('button', { class: 'btn btn-ghost btn-block', type: 'button', onclick: registerPasskey }, icon('passkey'), 'Add a passkey');
  if (!Passkeys.supported()) { addPasskey.disabled = true; addPasskey.lastChild.textContent = 'Passkeys are not supported in this browser'; }

  openDrawer('Settings', [
    h('div', { class: 'fp' },
      h('div', { class: 'fp-label' }, 'Your safety number'),
      h('div', { class: 'fp-value safety-big' }, safety),
      h('div', { class: 'fp-hint' }, 'Derived from your public keys. Friends can compare it with what they see for you.')),
    h('div', { class: 'section-title' }, 'Passkeys'),
    passkeyList,
    addPasskey,
    h('p', { class: 'fine' }, 'With the WebAuthn PRF extension, a passkey both signs you in and unlocks your end-to-end keys - no password needed.'),
    h('div', { class: 'section-title' }, 'Recovery'),
    recoveryBox,
    h('div', { class: 'section-title' }, 'Backup'),
    backupBox(),
    h('div', { class: 'section-title' }, 'Devices'),
    deviceList,
    h('p', { class: 'fine' }, 'Each device holds its own MLS signature key, bound to your account key and recorded in the transparency log. A device you do not recognise means someone holds your identity key: revoke it and change your password.'),
    h('div', { class: 'section-title' }, 'Key transparency'),
    h('div', { class: `source-card${state.trust.ok ? '' : ' local'}` },
      h('span', { class: 'pillar-icon' }, icon(state.trust.ok ? 'tree' : 'alert')),
      h('div', {},
        h('strong', {}, state.trust.ok ? `All keys verified · log size ${state.trust.size}` : state.trust.problems.length ? 'Problems found' : 'Changes to your account'),
        h('span', {}, state.trust.ok
          ? `The signed tree head is consistent with what this browser saw before, every key you encrypt to is in the log, and ${state.trust.scan?.complete ? 'every log entry naming you is one you expect' : `${state.trust.scan?.scanned ?? 0} of ${state.trust.size} entries have been checked for ones naming you`}.`
          : [...state.trust.problems, ...(state.trust.notices ?? [])].join(' ')))),
    (state.trust.notices?.length ?? 0) > 0 && !state.trust.problems.length
      ? h('div', { class: 'actions' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => { acknowledgeNotices(me.id); runAudit().then(openSettings); } }, icon('check'), 'I made these changes'))
      : null,
    h('div', { class: 'actions' },
      h('a', { class: 'btn btn-ghost', href: '/transparency', target: '_blank' }, icon('tree'), 'Transparency log'),
      h('a', { class: 'btn btn-ghost', href: '/ledger', target: '_blank' }, icon('ledger'), 'Entropy ledger')),
    h('div', { class: 'section-title' }, 'Traffic'),
    h('label', { class: 'toggle-row' },
      h('input', { type: 'checkbox', id: 'cover-toggle', checked: Cover.enabled(), onchange: (e) => { Cover.setEnabled(e.target.checked); toast(e.target.checked ? 'Cover traffic on for this browser.' : 'Cover traffic off.', 'ok'); } }),
      h('div', { class: 'member-main' },
        h('strong', {}, 'Send cover traffic'),
        h('span', {}, 'This browser sends empty messages on a random schedule, and a few more after real ones. The server cannot tell them apart, so it learns less about when you talk. It still sees which conversations they land in, and every one is a stored row.'))),
    h('label', { class: 'toggle-row' },
      h('select', { id: 'relay-select', disabled: !Relay.relays().length, onchange: (e) => { Relay.choose(e.target.value || null); toast(e.target.value ? `Sealed posts now go through ${e.target.value}.` : 'Sealed posts go straight to the server.', 'ok'); } },
        h('option', { value: '' }, 'Directly to this server'),
        ...Relay.relays().map((u) => h('option', { value: u, selected: Relay.chosen() === u }, u))),
      h('div', { class: 'member-main' },
        h('strong', {}, 'Privacy relay for sealed posts'),
        h('span', {}, Relay.problem() ? Relay.problem()
          : Relay.relays().length ? 'Messages in MLS conversations are posted without a session. Through a relay the server does not see this browser\'s address either, and the relay sees neither the conversation nor the answer. The relay still sees your address and this server\'s.'
            : 'This server lists no relays. An operator adds them with RELAY_URLS.'))),
    h('label', { class: 'toggle-row' },
      h('input', { type: 'checkbox', id: 'call-relay-toggle', checked: Calls.relayOnly(), onchange: (e) => { Calls.setRelayOnly(e.target.checked); toast(e.target.checked ? 'Calls go through the relay when this server has one.' : 'Calls connect directly when they can.', 'ok'); } }),
      h('div', { class: 'member-main' },
        h('strong', {}, 'Hide my address in calls'),
        h('span', {}, 'Calls connect browser to browser, so the other side learns your IP address. With this on, media goes through this server\'s TURN relay instead, which sees only encrypted media. It has no effect if the server runs no relay.'))),
    h('div', { class: 'section-title' }, 'On-device AI'),
    aiToggle(),
    h('div', { class: 'section-title' }, 'Your public keys'),
    kv([['X25519', C.b64(state.identity.boxPublic)], ['Ed25519', C.b64(state.identity.signPublic)]]),
  ]);

  try {
    const { passkeys } = await api('/api/passkeys');
    renderPasskeys(passkeyList, passkeys);
  } catch (e) { passkeyList.replaceChildren(h('span', { class: 'fine' }, e.message)); }
  renderDevices(deviceList).catch((e) => deviceList.replaceChildren(h('span', { class: 'fine' }, e.message)));
  api('/api/account/recovery').then(({ recovery }) => renderRecovery(recoveryBox, recovery)).catch((e) => recoveryBox.replaceChildren(h('span', { class: 'fine' }, e.message)));
}

function renderRecovery(box, recovery) {
  const when = recovery.created_at ? dateTimeFmt.format(new Date(`${recovery.created_at}Z`.replace(' ', 'T'))) : null;
  box.replaceChildren(
    h('div', { class: 'member', id: 'recovery-status' },
      h('span', { class: 'pillar-icon small' }, icon('key')),
      h('div', { class: 'member-main' },
        h('strong', {}, recovery.enabled ? 'Recovery code set up' : 'No recovery code'),
        h('span', {}, recovery.enabled ? `Created ${when}. Anyone holding the code can reset your password and read your messages; keep it offline.` : 'Without one, a forgotten password means the messages are gone. The code wraps your keys here in the browser; the server cannot use it.')),
      recovery.enabled ? h('button', {
        class: 'icon-btn', type: 'button', title: 'Remove the recovery code', id: 'recovery-remove',
        onclick: async () => {
          if (!confirm('Remove the recovery code? A forgotten password can then not be reset.')) return;
          try { const { recovery: r } = await api('/api/account/recovery/delete', { method: 'POST', body: {} }); renderRecovery(box, r); toast('Recovery code removed.', 'ok'); } catch (e) { toast(e.message); }
        },
      }, icon('trash')) : null),
    h('button', { class: 'btn btn-ghost btn-block', type: 'button', id: 'recovery-create', onclick: () => createRecoveryCode(box) }, icon('key'), recovery.enabled ? 'Replace the recovery code' : 'Create a recovery code'),
  );
}

/** Make a code, wrap the identity under it, store the wrapped copy, and show the code exactly once. */
async function createRecoveryCode(box) {
  const code = C.newRecoveryCode();
  const rk = C.recoveryKeys(code);
  try {
    const { recovery } = await api('/api/account/recovery', {
      method: 'POST',
      body: {
        recovery_auth: C.b64(rk.auth),
        wrapped_identity: C.b64(C.sealIdentity(state.identity.boxSecret, state.identity.signSecret, rk.wrap, C.recoveryContext(me.username))),
      },
    });
    renderRecovery(box, recovery);
  } catch (e) { toast(e.message); return; }
  const text = C.formatRecoveryCode(code);
  openModal('Your recovery code', [
    h('p', { class: 'muted' }, 'Write it down and keep it away from this device. It is shown once; AMS keeps only an encrypted copy of your keys that this code opens.'),
    h('div', { class: 'fp' }, h('div', { class: 'fp-value', id: 'recovery-code' }, text)),
    h('div', { class: 'modal-actions' },
      h('button', { class: 'btn btn-ghost', type: 'button', onclick: async () => { try { await navigator.clipboard.writeText(text); toast('Copied. Paste it somewhere safe, then clear the clipboard.', 'ok'); } catch { toast('Copy failed; write it down instead.'); } } }, 'Copy'),
      h('button', { class: 'btn btn-primary', type: 'button', id: 'recovery-saved', onclick: closeModal }, 'I have written it down')),
  ]);
}

async function renderDevices(container) {
  const { devices } = await api('/api/devices');
  const mine = Mls.deviceInfo()?.device_id;
  if (!devices.length) { container.replaceChildren(h('span', { class: 'fine' }, state.mls ? 'No devices.' : 'MLS is unavailable in this browser.')); return; }
  container.replaceChildren(...devices.map((d) => {
    const current = d.device_id === mine;
    const seen = d.last_seen_at ? dateTimeFmt.format(new Date(`${d.last_seen_at}Z`.replace(' ', 'T'))) : 'never';
    return h('div', { class: 'member' },
      h('span', { class: 'pillar-icon small' }, icon('key')),
      h('div', { class: 'member-main' },
        h('strong', {}, d.label + (current ? ' (this one)' : '')),
        h('span', {}, `${d.device_id.slice(0, 8)} · last seen ${seen} · ${d.packages ?? 0} key packages`)),
      h('button', {
        class: 'icon-btn', type: 'button', title: current ? 'Revoke this device and leave its groups' : 'Revoke device',
        onclick: async () => {
          if (!confirm(current ? 'Revoke this device? You will drop out of every MLS conversation on this browser.' : `Revoke ${d.label}? It will no longer be able to send or join conversations.`)) return;
          try {
            await Mls.revoke(d.device_id);
            noteRevokedHere(me.id, d.device_id);
            if (current) state.mls = false;
            await renderDevices(container);
          } catch (err) { toast(err.message); }
        },
      }, icon('trash')));
  }));
}

function renderPasskeys(container, passkeys) {
  container.replaceChildren(...(passkeys.length ? passkeys.map((p) => h('div', { class: 'member' },
    h('span', { class: 'pillar-icon small' }, icon('passkey')),
    h('div', { class: 'member-main' }, h('strong', {}, p.label), h('span', {}, p.unlocks ? 'Signs in & unlocks keys (PRF)' : 'Sign-in only · password unlocks keys')),
    h('button', {
      class: 'icon-btn', type: 'button', title: 'Remove passkey',
      onclick: async () => { const r = await api(`/api/passkeys/${p.id}/delete`, { method: 'POST', body: {} }); renderPasskeys(container, r.passkeys); },
    }, icon('trash')))) : [h('span', { class: 'fine' }, 'No passkeys yet.')]));
}

async function registerPasskey() {
  try {
    const { options } = await api('/api/passkeys/options', { method: 'POST', body: {} });
    const { payload, prf } = await Passkeys.create(options);
    const wrapped = prf ? C.b64(C.sealIdentity(state.identity.boxSecret, state.identity.signSecret, C.prfWrapKey(prf), C.passkeyContext(me.username))) : null;
    const label = `${navigator.platform || 'Device'} · ${new Date().toLocaleDateString()}`;
    await api('/api/passkeys', { method: 'POST', body: { ...payload, label, wrapped_identity: wrapped } });
    toast(prf ? 'Passkey added: it can sign you in and unlock your keys' : 'Passkey added (sign-in only on this device)', 'ok');
    openSettings();
  } catch (e) {
    if (e.name !== 'NotAllowedError') toast(e.message);
  }
}
