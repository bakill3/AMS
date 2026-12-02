// WebAuthn helpers. Passkeys sign you in; with the PRF extension they also produce a
// secret that unlocks your end-to-end keys, so no password is needed.

const PRF_SALT = new TextEncoder().encode('ams-prf-salt-v2-'.padEnd(32, '*'));

export const supported = () => typeof window.PublicKeyCredential === 'function';

export const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

function decodeOptions(publicKey) {
  const o = structuredClone(publicKey);
  o.challenge = unb64url(o.challenge);
  if (o.user?.id) o.user.id = unb64url(o.user.id);
  for (const list of [o.excludeCredentials, o.allowCredentials]) {
    for (const c of list ?? []) c.id = unb64url(c.id);
  }
  return o;
}

const prfResult = (credential) => {
  const first = credential.getClientExtensionResults?.().prf?.results?.first;
  return first ? new Uint8Array(first) : null;
};

/** Create a passkey. Returns the attestation plus the PRF output when the authenticator supports it. */
export async function create(options) {
  const publicKey = decodeOptions(options.publicKey);
  publicKey.extensions = { ...(publicKey.extensions || {}), prf: { eval: { first: PRF_SALT } } };
  const credential = await navigator.credentials.create({ publicKey });
  let prf = prfResult(credential);

  // Some authenticators only report PRF support at creation; evaluate it with a local get().
  if (!prf && credential.getClientExtensionResults?.().prf?.enabled) {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ type: 'public-key', id: credential.rawId }],
        userVerification: 'required',
        extensions: { prf: { eval: { first: PRF_SALT } } },
      },
    });
    prf = prfResult(assertion);
  }

  return {
    payload: {
      client_data_json: b64url(credential.response.clientDataJSON),
      attestation_object: b64url(credential.response.attestationObject),
    },
    prf,
  };
}

/** Sign in with a discoverable passkey. */
export async function get(options) {
  const publicKey = decodeOptions(options.publicKey);
  publicKey.extensions = { ...(publicKey.extensions || {}), prf: { eval: { first: PRF_SALT } } };
  const credential = await navigator.credentials.get({ publicKey });
  return {
    payload: {
      credential_id: b64url(credential.rawId),
      client_data_json: b64url(credential.response.clientDataJSON),
      authenticator_data: b64url(credential.response.authenticatorData),
      signature: b64url(credential.response.signature),
    },
    prf: prfResult(credential),
  };
}
