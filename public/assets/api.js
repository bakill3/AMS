// Tiny fetch wrapper: JSON in/out, CSRF header, friendly errors.

let csrf = document.querySelector('meta[name="csrf-token"]')?.content ?? '';

export const setCsrf = (token) => { if (token) csrf = token; };

export class ApiError extends Error {
  constructor(message, status, reauth = false) {
    super(message);
    this.status = status;
    this.reauth = reauth;
  }
}

// Account changes answer 403 with `reauth: true` when the password or a passkey has not
// been proved on this session recently (see reauth.js). The handler asks for one; the
// request is then sent once more.
let reauthHandler = null;
export const onReauth = (handler) => { reauthHandler = handler; };

// `anonymous` sends no cookie and no CSRF token: for routes that must not learn who we are.
// Set once the sign-out form is submitted: requests still in flight then get 401s, and
// redirecting on those would abort the sign-out navigation itself.
let signingOut = false;
export const startSignOut = () => { signingOut = true; };

export async function api(path, { method = 'GET', body, raw, redirectOn401 = true, anonymous = false, reauth = true } = {}) {
  const headers = anonymous ? { Accept: 'application/json' } : { Accept: 'application/json', 'X-CSRF-Token': csrf };
  let payload;
  if (raw !== undefined) {
    headers['Content-Type'] = 'application/octet-stream';
    payload = raw;
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }

  const res = await fetch(path, { method, credentials: anonymous ? 'omit' : 'same-origin', headers, body: payload });
  if (res.status === 401 && redirectOn401 && !anonymous) {
    if (!signingOut) location.href = '/login';
    throw new ApiError('Signed out', 401);
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 403 && data.reauth === true && reauth && reauthHandler) {
    try {
      await reauthHandler();
    } catch {
      throw new ApiError(data.error || 'Confirm your password or passkey to make this change.', 403, true);
    }
    return api(path, { method, body, raw, redirectOn401, anonymous, reauth: false });
  }
  if (!res.ok) throw new ApiError(data.error || `Request failed (${res.status})`, res.status, data.reauth === true);
  return data;
}

export async function apiBytes(path) {
  const res = await fetch(path, { credentials: 'same-origin' });
  if (!res.ok) throw new ApiError(`Download failed (${res.status})`, res.status);
  return new Uint8Array(await res.arrayBuffer());
}
