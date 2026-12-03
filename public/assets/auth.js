// Sign-up and sign-in, zero-knowledge style: the password is stretched with Argon2id
// right here; only a derived auth key is sent, and the unlock key never leaves the tab.
import { mountAllNoise } from './noise.js';
import * as C from './crypto.js';
import * as Vault from './vault.js';
import * as Passkeys from './passkeys.js';
import { api, setCsrf } from './api.js';

mountAllNoise();

const form = document.getElementById('auth-form');
const mode = form.dataset.mode;
const submit = document.getElementById('auth-submit');
const progress = document.getElementById('auth-progress');
const progressText = document.getElementById('auth-progress-text');
const errorBox = document.getElementById('auth-error');

if (new URLSearchParams(location.search).has('signed_out')) Vault.clear();

const show = (message) => {
  errorBox.querySelector('span').textContent = message;
  errorBox.hidden = false;
};

function busy(on, text = 'Deriving keys with Argon2id…') {
  submit.disabled = on;
  progress.hidden = !on;
  progressText.textContent = text;
}

/** Let the browser paint the progress state before the (deliberately slow) KDF runs. */
const paint = () => new Promise((r) => requestAnimationFrame(() => setTimeout(r, 30)));

async function login(username, password) {
  busy(true, 'Fetching your key-derivation parameters…');
  const params = await api(`/api/auth/params?username=${encodeURIComponent(username)}`);
  busy(true, 'Deriving keys with Argon2id (64 MiB)…');
  await paint();
  const keys = C.deriveKeys(password, C.unb64(params.salt), params.ops, params.mem);

  busy(true, 'Proving it is you…');
  const result = await api('/login', { method: 'POST', body: { username, auth_key: C.b64(keys.auth) }, redirectOn401: false });
  setCsrf(result.csrf);

  busy(true, 'Unlocking your private keys…');
  const identity = C.openIdentity(C.unb64(result.vault.identity_ciphertext), keys.unlock, C.identityContext(result.user.username));
  Vault.save(result.user, identity);
}

async function register(username, displayName, password) {
  if (password.length < 10) throw new Error('Use a password with at least 10 characters.');
  busy(true, 'Generating your X25519 and Ed25519 key pairs…');
  await paint();
  const salt = C.random(16);
  const identity = C.newIdentity();

  busy(true, 'Deriving keys with Argon2id (64 MiB)…');
  await paint();
  const keys = C.deriveKeys(password, salt);

  busy(true, 'Encrypting your private keys…');
  const result = await api('/register', {
    method: 'POST',
    redirectOn401: false,
    body: {
      username,
      display_name: displayName,
      auth_key: C.b64(keys.auth),
      kdf_salt: C.b64(salt),
      kdf_ops: C.KDF_OPS,
      kdf_mem: C.KDF_MEM,
      box_public: C.b64(identity.boxPublic),
      sign_public: C.b64(identity.signPublic),
      identity_ciphertext: C.b64(C.sealIdentity(identity.boxSecret, identity.signSecret, keys.unlock, C.identityContext(username.toLowerCase()))),
    },
  });
  setCsrf(result.csrf);
  Vault.save(result.user, identity);
}

/**
 * Recovery: prove the code, open the identity it wraps, seal it again under a new
 * password. The server swaps the password-derived credentials and nothing else.
 */
async function recover(username, codeText, password) {
  if (password.length < 10) throw new Error('Use a new password with at least 10 characters.');
  const code = C.parseRecoveryCode(codeText);
  const rk = C.recoveryKeys(code);
  busy(true, 'Proving your recovery code…');
  const { wrapped_identity: wrapped } = await api('/recover/start', { method: 'POST', body: { username, recovery_auth: C.b64(rk.auth) }, redirectOn401: false });
  busy(true, 'Unwrapping your private keys…');
  const identity = C.openIdentity(C.unb64(wrapped), rk.wrap, C.recoveryContext(username));
  busy(true, 'Deriving keys for the new password with Argon2id (64 MiB)…');
  await paint();
  const salt = C.random(16);
  const keys = C.deriveKeys(password, salt);
  busy(true, 'Sealing your keys under the new password…');
  const result = await api('/recover/finish', {
    method: 'POST',
    redirectOn401: false,
    body: {
      username,
      recovery_auth: C.b64(rk.auth),
      auth_key: C.b64(keys.auth),
      kdf_salt: C.b64(salt),
      kdf_ops: C.KDF_OPS,
      kdf_mem: C.KDF_MEM,
      identity_ciphertext: C.b64(C.sealIdentity(identity.boxSecret, identity.signSecret, keys.unlock, C.identityContext(username))),
    },
  });
  setCsrf(result.csrf);
  Vault.save(result.user, identity);
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  errorBox.hidden = true;
  const username = form.elements.username.value.trim().toLowerCase();
  const password = form.elements.password.value;
  if (!username || !password) return show(mode === 'recover' ? 'Enter your username, recovery code and a new password.' : 'Enter your username and password.');

  try {
    await C.ready();
    if (mode === 'login') await login(username, password);
    else if (mode === 'recover') await recover(username, form.elements.recovery_code.value, password);
    else await register(username, form.elements.display_name?.value.trim() ?? '', password);
    busy(true, 'Done. Opening AMS…');
    location.href = '/chat';
  } catch (e) {
    busy(false);
    show(e.message === 'wrong secret key for the given ciphertext' ? 'Unable to unlock your keys.' : e.message);
  }
});

document.getElementById('passkey-login')?.addEventListener('click', async () => {
  errorBox.hidden = true;
  if (!Passkeys.supported()) return show('This browser does not support passkeys.');
  try {
    await C.ready();
    const { options } = await api('/passkeys/login/options', { method: 'POST', body: {} });
    const { payload, prf } = await Passkeys.get(options);
    busy(true, 'Verifying your passkey…');
    const result = await api('/passkeys/login', { method: 'POST', body: payload, redirectOn401: false });
    setCsrf(result.csrf);

    if (prf && result.wrapped_identity) {
      busy(true, 'Unlocking your keys with the passkey…');
      const identity = C.openIdentity(C.unb64(result.wrapped_identity), C.prfWrapKey(prf), C.passkeyContext(result.user.username));
      Vault.save(result.user, identity);
    }
    // Without PRF support the chat page asks for the password once to unlock the keys.
    location.href = '/chat';
  } catch (e) {
    busy(false);
    if (e.name !== 'NotAllowedError') show(e.message);
  }
});

document.querySelectorAll('[data-demo]').forEach((button) => {
  button.addEventListener('click', () => {
    form.elements.username.value = button.dataset.demo;
    form.elements.password.value = 'atmospheric';
    submit.focus();
  });
});
