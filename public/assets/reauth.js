// Confirming it is you before account changes (internal review #4).
//
// Adding a device, a passkey or a recovery code, or revoking a device, needs the password
// or a passkey proved on this session within the last few minutes; signing in counts.
// The server answers such a request with 403 and `reauth: true`. api.js then calls the
// handler installed here, which asks for the password or a passkey, proves it to
// /api/reauth and lets api.js send the request once more. As at sign-in, only the
// Argon2id-derived auth key leaves the tab, never the password.

import * as C from './crypto.js';
import * as Passkeys from './passkeys.js';
import { api, onReauth } from './api.js';
import { h } from './dom.js';

let open = null;

export function install() {
  // Several requests refused at once share one prompt.
  onReauth(() => (open ??= prompt().finally(() => { open = null; })));
}

/** Prove the password with an auth key derived elsewhere, e.g. while unlocking the keys. */
export function withAuthKey(authKey) {
  return api('/api/reauth', { method: 'POST', body: { auth_key: C.b64(authKey) }, reauth: false });
}

function prompt() {
  return new Promise((resolve, reject) => {
    const password = h('input', { type: 'password', name: 'password', autocomplete: 'current-password', required: true });
    const error = h('div', { class: 'alert', hidden: true }, h('span'));
    const confirm = h('button', { class: 'btn btn-primary btn-block', type: 'submit' }, 'Confirm');
    const passkey = Passkeys.supported() ? h('button', { class: 'btn btn-ghost btn-block', type: 'button' }, 'Use a passkey') : null;
    const cancel = h('button', { class: 'btn btn-ghost btn-block', type: 'button' }, 'Cancel');
    const form = h('form', { class: 'modal-body' },
      h('p', { class: 'muted' }, 'Adding or removing a device, a passkey or a recovery code changes who can get into your account. Enter your password, or use a passkey, to confirm it is you.'),
      h('label', { class: 'field' }, h('span', {}, 'Password'), password),
      error, confirm, passkey, cancel);
    const wrap = h('div', { class: 'modal-wrap reauth', id: 'reauth' },
      h('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'reauth-title' },
        h('header', {}, h('h2', { id: 'reauth-title' }, 'Confirm it is you')), form));

    const busy = (on) => { for (const b of [confirm, passkey, cancel]) if (b) b.disabled = on; };
    const done = (err) => { wrap.remove(); if (err) reject(err); else resolve(); };
    const fail = (message) => { error.hidden = false; error.firstChild.textContent = message; busy(false); };

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      busy(true);
      try {
        const { vault } = await api('/api/me');
        const { auth } = C.deriveKeys(password.value, C.unb64(vault.kdf.salt), vault.kdf.ops, vault.kdf.mem);
        await withAuthKey(auth);
        done();
      } catch (err) {
        fail(err.message);
      }
    });
    passkey?.addEventListener('click', async () => {
      busy(true);
      try {
        const { options } = await api('/passkeys/login/options', { method: 'POST', body: {} });
        const { payload } = await Passkeys.get(options);
        await api('/api/reauth', { method: 'POST', body: payload, reauth: false });
        done();
      } catch (err) {
        fail(err.name === 'NotAllowedError' ? 'The passkey prompt was closed.' : err.message);
      }
    });
    cancel.addEventListener('click', () => done(new Error('Cancelled.')));
    wrap.addEventListener('keydown', (e) => { if (e.key === 'Escape') done(new Error('Cancelled.')); });

    document.body.append(wrap);
    password.focus();
  });
}
