// The unlocked identity lives only in this tab's sessionStorage: closing the tab forgets it,
// signing out wipes it, and the server never sees it.
import * as C from './crypto.js';

const KEY = 'ams.identity';

export function save(user, identity) {
  sessionStorage.setItem(KEY, JSON.stringify({
    userId: user.id,
    username: user.username,
    boxPublic: C.b64(identity.boxPublic ?? C.unb64(user.box_public)),
    boxSecret: C.b64(identity.boxSecret),
    signPublic: C.b64(identity.signPublic ?? C.unb64(user.sign_public)),
    signSecret: C.b64(identity.signSecret),
  }));
}

export function load(expectedUserId) {
  try {
    const v = JSON.parse(sessionStorage.getItem(KEY) || 'null');
    if (!v || v.userId !== expectedUserId) return null;
    return {
      userId: v.userId,
      username: v.username,
      boxPublic: C.unb64(v.boxPublic),
      boxSecret: C.unb64(v.boxSecret),
      signPublic: C.unb64(v.signPublic),
      signSecret: C.unb64(v.signSecret),
    };
  } catch {
    return null;
  }
}

export function clear() {
  try { sessionStorage.removeItem(KEY); } catch { /* storage access denied: nothing was stored either */ }
}

/**
 * Re-derive the unlock key from the password and open the encrypted identity.
 * `onAuthKey` gets the auth key derived alongside, for proving the password to the server.
 */
export function unlockWithPassword(user, vault, password, onAuthKey = null) {
  const salt = C.unb64(vault.kdf.salt);
  const { auth, unlock } = C.deriveKeys(password, salt, vault.kdf.ops, vault.kdf.mem);
  const identity = C.openIdentity(C.unb64(vault.identity_ciphertext), unlock, C.identityContext(user.username));
  save(user, identity);
  onAuthKey?.(auth);
  return load(user.id);
}
