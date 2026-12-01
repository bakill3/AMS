// Tiny fetch wrapper: JSON in/out, CSRF header, friendly errors.

let csrf = document.querySelector('meta[name="csrf-token"]')?.content ?? '';

export const setCsrf = (token) => { if (token) csrf = token; };

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

export async function api(path, { method = 'GET', body, raw, redirectOn401 = true } = {}) {
  const headers = { Accept: 'application/json', 'X-CSRF-Token': csrf };
  let payload;
  if (raw !== undefined) {
    headers['Content-Type'] = 'application/octet-stream';
    payload = raw;
  } else if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }

  const res = await fetch(path, { method, credentials: 'same-origin', headers, body: payload });
  if (res.status === 401 && redirectOn401) {
    location.href = '/login';
    throw new ApiError('Signed out', 401);
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(data.error || `Request failed (${res.status})`, res.status);
  return data;
}

export async function apiBytes(path) {
  const res = await fetch(path, { credentials: 'same-origin' });
  if (!res.ok) throw new ApiError(`Download failed (${res.status})`, res.status);
  return new Uint8Array(await res.arrayBuffer());
}
