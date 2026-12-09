// MLS (RFC 9420) for the browser, on top of the ams-core wasm module.
//
// One MlsClient per device. Its state (signature key, key packages, every group's
// ratchet tree and secrets) lives inside the wasm heap and is snapshotted after
// every operation that changes it, encrypted with a key derived from the unlocked
// identity. The first tab for an account owns the browser's device and keeps the
// snapshot in localStorage, so the device survives closing the tab. A second tab
// opened at the same time cannot share a ratchet, so it becomes a throwaway device
// that lives only as long as that tab.
import * as C from './crypto.js';
import * as Relay from './relay.js';
import { api } from './api.js';
import { audit } from './transparency.js';
import * as PqSeal from './pq-seal.js';

const MIN_KEY_PACKAGES = 10;
// Bumped when published key packages must be replaced: 2 added the conversation binding
// extension to the leaf capabilities, which bound groups require of every member.
const KEY_PACKAGE_FORMAT = 2;

let core = null;
let client = null;
let device = null;      // {device_id, row, label, mlsSign, suite}
let wrapKey = null;     // 32 bytes, derived from the identity
let store = null;       // localStorage for the owning tab, sessionStorage otherwise
let keys = null;        // {snapshot, device} storage keys, per account
let policy = null;      // {allowed, preferred, deprecated, version, problem?} as last verified
const POLICY_KEY = 'ams.mls.policy';
const SEALS_KEY = 'ams.mls.classical-seals';

export const available = () => client !== null;
export const deviceInfo = () => device;
export const policyInfo = () => policy;
export const deviceStore = () => store; // where this tab keeps its device state

async function loadCore() {
  if (core) return core;
  const mod = await import('./core/ams_core.js');
  // The page pins the wasm hash next to the import map that pins the JavaScript; fetch
  // refuses bytes that do not match it.
  const pinned = document.querySelector('meta[name="core-wasm-integrity"]')?.content;
  if (!pinned?.startsWith('sha384-')) throw new Error('This page does not pin the MLS core, so it was not loaded.');
  await mod.default({ module_or_path: fetch(new URL('./core/ams_core_bg.wasm', import.meta.url), { integrity: pinned }) });
  core = mod;
  PqSeal.use(core);
  return core;
}

/**
 * The weakest suites this browser will use, whatever a policy says. Both combine
 * ML-KEM-768 with X25519. The server signs the policy with a key it holds, so the
 * signature and version checks below cannot stop it from publishing a newer policy
 * that goes back to classical key exchange; this floor does.
 */
const MINIMUM_SUITES = new Set([
  'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
  'MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519',
]);
const meetsFloor = (p) => Array.isArray(p?.allowed) && p.allowed.every((s) => MINIMUM_SUITES.has(s));

/**
 * Which ciphersuites this deployment allows. The server publishes the policy signed
 * with its transparency log key, which the audit pins (trust on first use), and a
 * version that may only grow, so neither the server nor anyone in front of it can
 * hand this browser an older policy once it has seen a newer one. A policy that fails
 * any check, including the floor above, is ignored in favour of the last good one, or
 * of the build's own default, which is the strongest suite it knows.
 */
async function loadPolicy() {
  let cached = null;
  try { cached = JSON.parse(localStorage.getItem(POLICY_KEY) || 'null'); } catch { /* storage unavailable */ }
  if (cached && !meetsFloor(cached)) cached = null;
  const fallback = (problem) => {
    policy = cached ? { ...cached, problem } : { allowed: [core.ciphersuiteName()], preferred: core.ciphersuiteName(), deprecated: [], version: 0, problem };
  };
  let p;
  try { ({ policy: p } = await api('/api/mls/policy')); } catch { return fallback('The ciphersuite policy could not be fetched; using the last one seen.'); }
  let pinnedLog = null;
  try { pinnedLog = JSON.parse(localStorage.getItem('ams.transparency') || 'null')?.logKey ?? null; } catch { /* storage unavailable */ }
  if (pinnedLog && pinnedLog !== p.log_public_key) return fallback('The ciphersuite policy is signed by a key other than the pinned transparency log key.');
  const body = { allowed: p.allowed, preferred: p.preferred, deprecated: p.deprecated, version: p.version };
  const signed = C.utf8(`ams:mls-policy:v1:${JSON.stringify(body)}`);
  let valid = false;
  try { valid = C.verifyDetached(C.unb64(p.signature), signed, C.unb64(p.log_public_key)); } catch { valid = false; }
  if (!valid) return fallback('The ciphersuite policy signature is invalid.');
  if (!Array.isArray(body.allowed) || !body.allowed.length || body.allowed[0] !== body.preferred) return fallback('The ciphersuite policy is malformed.');
  if (!meetsFloor(body)) return fallback('The ciphersuite policy allows a suite weaker than hybrid ML-KEM-768 + X25519, the minimum this browser accepts.');
  if (cached && body.version < cached.version) return fallback(`The server offered policy version ${body.version}, older than the ${cached.version} already seen.`);
  policy = body;
  try { localStorage.setItem(POLICY_KEY, JSON.stringify(body)); } catch { /* storage unavailable */ }
}

/** The suite new groups and key packages use: the policy's preference, if this build has it. */
function suite() {
  const supported = core.supportedCiphersuites();
  return (policy?.allowed ?? []).find((s) => supported.includes(s)) ?? core.ciphersuiteName();
}
const allowed = (s) => (policy ? policy.allowed.includes(s) : s === core.ciphersuiteName());

/** 'preferred' | 'allowed' | 'deprecated' | 'unknown' for one suite name. */
export function suiteStatus(s) {
  if (!policy) return s === core.ciphersuiteName() ? 'preferred' : 'unknown';
  if (s === suite()) return 'preferred';
  if (policy.allowed.includes(s)) return 'allowed';
  if (policy.deprecated.includes(s)) return 'deprecated';
  return 'unknown';
}
export const suiteOf = (c) => { try { return client.groupCiphersuite(c.group_id); } catch { return null; } };
/** A group on a suite the policy no longer allows is re-keyed onto the preferred one before the next send. */
export const needsRekey = (c) => { const s = suiteOf(c); return s !== null && !allowed(s); };

function snapshotKey(identity) {
  // Domain-separated from everything else the identity signs or seals.
  return C.blake2b(C.concat(C.utf8('ams:mls-snapshot:v1:'), identity.signSecret), 32);
}

// Only one tab may drive a device: two copies of the same ratchet would diverge.
// Web Locks are released when the tab closes. On a reload the page being replaced can
// still hold the lock for a moment, so wait for it briefly: a tab that gave up at once
// would register a second device, which needs a fresh password. Only a tab still waiting
// after OWNERSHIP_WAIT_MS shares the account with another open tab. Without the API, or if
// it fails for any other reason, assume ownership.
const OWNERSHIP_WAIT_MS = 2000;
export async function claimOwnership(userId, waitMs = OWNERSHIP_WAIT_MS) {
  if (!navigator.locks) return true;
  return new Promise((resolve) => {
    navigator.locks.request(`ams.mls.${userId}`, { signal: AbortSignal.timeout(waitMs) }, () => {
      resolve(true);
      return new Promise(() => {}); // held until the tab closes
    }).catch((e) => resolve(e?.name !== 'TimeoutError'));
  });
}

// Devices registered by other tabs of this browser. A new device of my own is added to
// my groups without asking only if it is one of these; any other needs the user to say
// it is theirs, because someone holding a session and my identity key could register
// one (internal review #4). Only pages of this origin in this browser can post here.
let sameBrowser = null;
const localDevices = new Set();
function listenSameBrowser(userId) {
  if (sameBrowser || typeof BroadcastChannel !== 'function') return;
  sameBrowser = new BroadcastChannel(`ams.mls.${userId}.devices`);
  sameBrowser.onmessage = (e) => { if (typeof e.data === 'string' && /^[0-9a-f]{32}$/.test(e.data)) localDevices.add(e.data); };
}
export const isLocalDevice = (deviceId) => localDevices.has(deviceId);

function persist() {
  if (!client || !wrapKey) return;
  const bytes = client.snapshot();
  const nonce = C.random(C.NONCE_BYTES);
  const sealed = C.aeadEncrypt(bytes, C.utf8('ams:mls-snapshot'), nonce, wrapKey);
  try {
    store.setItem(keys.snapshot, C.b64(C.concat(nonce, sealed)));
    store.setItem(keys.device, JSON.stringify(device));
  } catch { /* storage full or disabled: next load re-registers */ }
}

function restore() {
  try {
    const blob = store.getItem(keys.snapshot);
    const dev = store.getItem(keys.device);
    if (!blob || !dev) return false;
    const raw = C.unb64(blob);
    const plain = C.aeadDecrypt(raw.slice(C.NONCE_BYTES), C.utf8('ams:mls-snapshot'), raw.slice(0, C.NONCE_BYTES), wrapKey);
    client = core.MlsClient.fromSnapshot(plain);
    device = JSON.parse(dev);
    return true;
  } catch {
    return false;
  }
}

/**
 * Boot the MLS layer for this tab: restore the device if the snapshot is intact,
 * otherwise create a new device, bind it to the account with the identity key,
 * and publish key packages. Returns false if the wasm module cannot load.
 */
export async function init(me, identity) {
  try { await loadCore(); } catch (e) { console.warn('ams-core failed to load; MLS conversations are unavailable', e); return false; }
  await Promise.all([loadPolicy(), Relay.init()]);
  if (policy.problem) console.warn(policy.problem);
  if (Relay.problem()) console.warn(Relay.problem());
  wrapKey = snapshotKey(identity);
  keys = { snapshot: `ams.mls.${me.id}`, device: `ams.mls.${me.id}.device` };
  store = (await claimOwnership(me.id)) ? localStorage : sessionStorage;
  listenSameBrowser(me.id);
  if (restore()) {
    // The server may have revoked us while we were away.
    const mine = await api('/api/devices').catch(() => null);
    if (mine && mine.devices.some((d) => d.device_id === device.device_id)) {
      // Registering it again ties this session to the device, so it may ack the device's
      // Welcomes and take its history. The server keeps the label as it was.
      const binding = C.utf8(`ams:device:v1:${me.id}:${device.device_id}:${device.mlsSign}`);
      await api('/api/devices', { method: 'POST', reauth: false, body: { device_id: device.device_id, label: device.label, mls_signature_public: device.mlsSign, registration_signature: C.b64(C.signDetached(binding, identity.signSecret)) } }).catch(() => {}); // retried on the next load
      if (device.suite !== suite() || device.packages !== KEY_PACKAGE_FORMAT) {
        // Packages published under the old suite, or without the binding extension, would
        // make adds fail; replace them. Only a successful replacement marks the device
        // current, so a failed one is tried again on the next load.
        const replaced = await topUpKeyPackages(true).then(() => true, () => false);
        if (replaced) {
          device.suite = suite();
          device.packages = KEY_PACKAGE_FORMAT;
          persist();
        }
      } else {
        await topUpKeyPackages().catch(() => {}); // topped up again on the next load
      }
      return true;
    }
    client = null; device = null;
  }

  const deviceId = C.hex(C.random(16));
  client = new core.MlsClient(`${me.username}/${deviceId}`);
  const mlsPublic = client.signaturePublicKey();
  const binding = C.utf8(`ams:device:v1:${me.id}:${deviceId}:${mlsPublic}`);
  const signature = C.b64(C.signDetached(binding, identity.signSecret));
  const label = `${navigator.platform || 'Browser'} · ${new Date().toLocaleDateString()}${store === sessionStorage ? ' · extra tab' : ''}`;
  const { device: registered } = await api('/api/devices', {
    method: 'POST',
    body: { device_id: deviceId, label, mls_signature_public: mlsPublic, registration_signature: signature },
  });
  device = { device_id: deviceId, row: registered.id, label, mlsSign: mlsPublic, suite: suite(), packages: KEY_PACKAGE_FORMAT, me: me.username };
  // Tell the other tabs of this browser before the server announces the device, so they
  // add it to their groups without asking (see isLocalDevice).
  sameBrowser?.postMessage(deviceId);
  await topUpKeyPackages();
  persist();
  return true;
}

export async function topUpKeyPackages(replace = false) {
  const mine = await api('/api/devices');
  const have = replace ? 0 : (mine.devices.find((d) => d.device_id === device.device_id)?.packages ?? 0);
  if (have >= MIN_KEY_PACKAGES) return;
  const packages = [];
  for (let i = have; i < MIN_KEY_PACKAGES * 2; i++) packages.push(client.keyPackageFor(suite()));
  await api(`/api/devices/${device.device_id}/key-packages`, { method: 'POST', body: { key_packages: packages, replace } });
  persist();
}

/** Claim one key package per device of each user. Returns [{id, user_id, device_id, key_package}] for devices that had one. */
// A device that has not signed in since the policy changed still has old packages on
// the server. It joins once it comes back and republishes. A package must match the
// group it is added to (MLS has one suite per group) and still be allowed.
const usable = (d, target = suite()) => {
  if (!d.key_package) return false;
  try { const s = client.keyPackageCiphersuite(d.key_package); return s === target && allowed(s); } catch { return false; }
};

// Every claimed key package is checked here before its device can enter a group.
// Returns {accepted, rejected: [{device, reason}]}.
//
// Local devices: the package's own signature (checked by OpenMLS) names an identity and a
// signature key. Both must match a device binding that (1) carries a registration
// signature from an identity key the transparency log binds to that account, and (2) is
// itself in the log, proven by inclusion and consistency proofs, and not revoked.
//
// Remote devices: the binding was proven against the person's own server's log by this
// server during the federated claim; the browser checks the package against that binding.
// The people a claim was for. Names with an @ are people on other servers; only those
// may come back as remote devices.
function wantedFrom(usernames) {
  const local = new Set();
  const remote = new Set();
  // Like the server, an address on this server means the local account.
  const here = `@${location.host.toLowerCase()}`;
  for (const raw of usernames) {
    const n = String(raw).trim().toLowerCase();
    if (!n.includes('@')) local.add(n);
    else if (n.endsWith(here)) local.add(n.slice(0, -here.length));
    else remote.add(n);
  }
  return { local, remote };
}

async function verified(reply, devices, wanted, forBound = true) {
  const users = new Map((reply.users ?? []).map((u) => [u.id, u]));
  const localIds = [...new Set(devices.filter((d) => !d.remote).map((d) => d.user_id))];
  let log = null;
  if (localIds.length) {
    log = await audit(window.sodium, api, localIds);
    if (!log.ok) throw new Error(`The transparency log could not be verified, so no one was added: ${log.problems[0]}`);
  }
  const accepted = [];
  const rejected = [];
  for (const d of devices) {
    const reason = packageProblem(d, users, log, wanted, forBound);
    if (reason) rejected.push({ device: d, reason }); else accepted.push(d);
  }
  return { accepted, rejected };
}

function packageProblem(d, users, log, wanted, forBound) {
  // The server chooses which rows a claim returns, so a device for anyone not asked for
  // is refused, and "remote" counts only for an address that was asked for.
  if (d.remote) {
    if (!wanted.remote.has(String(d.address ?? '').toLowerCase())) return 'the server offered a device for someone who was not asked for';
  } else if (!users.has(d.user_id)) {
    return 'the server did not say whose device it is';
  }
  let info;
  try { info = client.keyPackageInfo(d.key_package); } catch { return 'its key package is malformed or badly signed'; }
  if (info.signatureKey !== d.mls_signature_public) return 'its key package is signed by a key other than the device\'s';
  // A bound group needs every leaf to support the binding extension. A package without it
  // comes from an app that predates the binding (or is one the server kept from before).
  if (forBound && !info.binds) return 'its app predates conversation bindings, so it cannot join this conversation until it runs a current version';
  if (d.remote) {
    const name = String(d.address ?? '').split('@')[0];
    return info.identity === `${name}/${d.device_id}` || info.identity === `${d.address}/${d.device_id}` ? null : 'its key package names a different device';
  }
  // An account's identity key is logged once, at registration, with its username. The
  // username therefore comes from the log, not from the server's reply, and an account
  // showing more than one identity key is refused outright.
  const identities = log.keys.get(d.user_id) ?? [];
  if (identities.length !== 1) return identities.length ? 'its account has more than one identity key in the transparency log' : 'its account is not in the transparency log';
  const [identity] = identities;
  const username = String(identity.username ?? '');
  if (!wanted.local.has(username.toLowerCase())) return 'the server offered a device for someone who was not asked for';
  if (users.get(d.user_id).username !== username) return 'the server named the account differently from the transparency log';
  if (info.identity !== `${username}/${d.device_id}`) return 'its key package names a different device';
  const bound = (log.devices.get(d.user_id) ?? []).find((b) => b.deviceId === d.device_id);
  if (!bound) return 'its device is not in the transparency log';
  if (bound.revoked != null) return 'its device was revoked';
  if (bound.username !== username) return 'its device is logged under a different account';
  if (bound.mlsSign !== info.signatureKey) return 'its signature key differs from the one in the transparency log';
  const statement = C.utf8(`ams:device:v1:${d.user_id}:${d.device_id}:${d.mls_signature_public}`);
  let signed = false;
  try { signed = C.verifyDetached(C.unb64(d.registration_signature ?? ''), statement, C.unb64(identity.sign)); } catch { signed = false; }
  return signed ? null : 'its device binding is not signed by the account\'s logged identity key';
}

async function claim(usernames, target = suite(), forBound = true) {
  const reply = await api('/api/mls/key-packages/claim', { method: 'POST', body: { usernames } });
  const { accepted, rejected } = await verified(reply, reply.devices.filter((d) => usable(d, target)), wantedFrom(usernames), forBound);
  if (rejected.length) console.warn('AMS: refused key packages', rejected.map((r) => `${r.device.device_id}: ${r.reason}`));
  // A person whose every offered package failed is not quietly left out of the group.
  const refusedOutright = rejected.find((r) => !accepted.some((a) => a.user_id === r.device.user_id));
  if (refusedOutright) throw new Error(`No device could be added for ${refusedOutright.device.address ?? refusedOutright.device.user_id}: ${refusedOutright.reason}.`);
  if (!accepted.length) {
    throw new Error(rejected.length ? `No device could be added: ${rejected[0].reason}.` : 'None of those people have an MLS-capable device online yet.');
  }
  return accepted;
}

const groupIdFor = () => C.hex(C.random(16));
const conversationUid = () => C.hex(C.random(16));

/** This server's federation host as the page states it ('' without federation). */
export const ownHost = () => String(document.getElementById('app')?.dataset.host ?? '').toLowerCase();

/** The conversation a group is bound to ({uid, host}), or null for a group without a binding. Throws if malformed. */
export const bindingOf = (groupId) => client.groupBinding(groupId) ?? null;
const isBound = (groupId) => { try { return bindingOf(groupId) !== null; } catch { return true; } };

/**
 * Start an MLS conversation. Server allocates the conversation; we build the group.
 * `community` ({id, broadcast}) files it under a community, as a group or a channel.
 */
export async function create(kind, usernames, title, community = null) {
  const packages = await claim(usernames);
  const groupId = groupIdFor();
  // A new conversation is always bound, never created without a binding when some device
  // cannot take one: the server could replay old key packages to force that.
  const uid = conversationUid();
  client.createBoundGroup(groupId, suite(), uid, ownHost());
  const { commit, welcome } = client.addMembers(groupId, packages.map((p) => p.key_package));
  const welcomeTo = packages.map((p) => p.id);
  try {
    const result = await api('/api/mls/conversations', {
      method: 'POST',
      body: { device_id: device.device_id, kind, usernames, title, group_id: groupId, conversation_uid: uid, commit, welcome, welcome_to: welcomeTo,
        ...(community ? { community_id: community.id, broadcast: community.broadcast === true } : {}) },
    });
    client.mergePendingCommit(groupId);
    persist();
    return result;
  } catch (e) {
    client.clearPendingCommit(groupId);
    throw e;
  }
}

/**
 * Move a conversation onto a fresh MLS group: add every other device of every member
 * (our own other devices included) and hand the server the founding commit. For a v3
 * conversation this is the upgrade; the server keeps the v3 epochs so the old history
 * still decrypts with the old keys. For an MLS conversation it is a re-key onto the
 * preferred ciphersuite; the old group's messages stay readable from local state.
 */
export async function migrate(c) {
  const usernames = c.members.map((m) => m.username);
  const reply = await api('/api/mls/key-packages/claim', { method: 'POST', body: { usernames } });
  const { accepted: packages, rejected } = await verified(reply, reply.devices.filter((d) => usable(d) && d.device_id !== device.device_id), wantedFrom(usernames), true);
  if (rejected.length) console.warn('AMS: refused key packages', rejected.map((r) => `${r.device.device_id}: ${r.reason}`));
  const missing = c.members.filter((m) => m.username !== device.me && !packages.some((p) => p.user_id === m.id)).map((m) => m.username);
  if (missing.length) throw new Error(`No MLS device yet for ${missing.join(', ')}. They need to sign in once with a current browser first.`);
  // The new group carries the old group's binding. A conversation without one (created
  // before bindings, or still on v3) keeps the uid its record has, or gets a new one,
  // which the server stores with the migration.
  const old = c.group_id && haveGroup(c) ? bindingOf(c.group_id) : null;
  const binding = old ?? { uid: c.conversation_uid ?? conversationUid(), host: ownHost() };
  const groupId = groupIdFor();
  client.createBoundGroup(groupId, suite(), binding.uid, binding.host);
  try {
    const { commit, welcome } = client.addMembers(groupId, packages.map((p) => p.key_package));
    const result = await api(`/api/mls/conversations/${c.id}/migrate`, {
      method: 'POST',
      body: { device_id: device.device_id, epoch: c.current_epoch, group_id: groupId, conversation_uid: binding.uid, commit, welcome, welcome_to: packages.map((p) => p.id) },
    });
    client.mergePendingCommit(groupId);
    persist();
    return { ...result, made_group: groupId, made_uid: binding.uid }; // the caller pins it to the conversation
  } catch (e) {
    try { client.clearPendingCommit(groupId); } catch { /* nothing pending */ }
    throw e;
  }
}

/**
 * Add and/or remove people. Removing uses the leaf index of each of their devices.
 * `removeDevices` drops single leaves ({id, device_id, username}, as the server lists
 * stale devices) without touching the person's membership.
 */
export async function commitMembership(c, { add = [], remove = [], removeDevices = [] } = {}) {
  const groupId = c.group_id;
  let commit; let welcome = null; let packages = [];
  if (add.length) {
    packages = await claim(add, client.groupCiphersuite(groupId), isBound(groupId));
    ({ commit, welcome } = client.addMembers(groupId, packages.map((p) => p.key_package)));
  }
  if (remove.length || removeDevices.length) {
    if (commit) throw new Error('Add and remove in separate steps.');
    const members = client.members(groupId);
    const leaves = members.filter((m) => remove.some((u) => m.identity.startsWith(`${u}/`))
      || removeDevices.some((d) => m.identity === `${d.username}/${d.device_id}`)).map((m) => m.index);
    if (!leaves.length) throw new Error('None of those devices are in the group.');
    ({ commit } = client.removeMembers(groupId, leaves));
  }
  if (!commit) {
    ({ commit } = client.selfUpdate(groupId));
  }
  try {
    const result = await api(`/api/mls/conversations/${c.id}/commits`, {
      method: 'POST',
      body: { device_id: device.device_id, epoch: c.current_epoch, commit, welcome, welcome_to: welcome ? packages.map((p) => p.id) : null, add_usernames: add, remove_usernames: remove, remove_devices: removeDevices.map((d) => d.id) },
    });
    client.mergePendingCommit(groupId);
    persist();
    return result;
  } catch (e) {
    client.clearPendingCommit(groupId);
    throw e;
  }
}

/** Bring another device of my own into a group I am in. `row` is its server id. */
export const addOwnDevice = (c, row) => addDevices(c, [device.me], [row]);

/**
 * Add devices of people who are already members: my own new device, or a member's device
 * that registered when none of their other devices was online to add it (a returning user
 * on a fresh browser). Only the listed device rows are claimed, and each must pass the same
 * checks as any claimed package: logged under the named account and bound by its only
 * identity key. Rows already in the tree are skipped by the caller.
 */
export async function addDevices(c, usernames, rows) {
  const reply = await api('/api/mls/key-packages/claim', { method: 'POST', body: { usernames } });
  const groupId = c.group_id;
  // A device is named by its row id or its device id (a hex string), so the two never collide.
  const candidate = reply.devices.filter((d) => (rows.includes(d.id) || rows.includes(d.device_id)) && usable(d, client.groupCiphersuite(groupId)));
  if (!candidate.length) throw new Error('That device has no key package for this group\'s ciphersuite yet.');
  const { accepted, rejected } = await verified(reply, candidate, wantedFrom(usernames), isBound(groupId));
  if (!accepted.length) throw new Error(`That device was not added: ${rejected[0]?.reason ?? 'its key package could not be verified'}.`);
  const { commit, welcome } = client.addMembers(groupId, accepted.map((d) => d.key_package));
  try {
    const result = await api(`/api/mls/conversations/${c.id}/commits`, {
      method: 'POST',
      body: { device_id: device.device_id, epoch: c.current_epoch, commit, welcome, welcome_to: accepted.map((d) => d.id), add_usernames: [], remove_usernames: [] },
    });
    client.mergePendingCommit(groupId);
    persist();
    return result;
  } catch (e) {
    client.clearPendingCommit(groupId);
    throw e;
  }
}

/** Hand sealed history for one conversation to another of my devices. */
export async function pushHistory(c, toRow, sealedB64) {
  await api(`/api/devices/${device.device_id}/sync`, { method: 'POST', body: { to_device: toRow, conversation_id: c.id, blob: sealedB64 } });
}

/**
 * Sealed history blobs waiting for this device (each comes once), and whether blobs
 * sealed with X25519 only may still be read. That follows the server's CLASSICAL_SEALS
 * and only ever tightens: once this browser has seen "refuse" it keeps refusing, the way
 * it never goes back to an older ciphersuite policy. Resolves to {items, classical}.
 */
export async function pullSync() {
  if (!client) return { items: [], classical: false };
  const { sync, classical_seals: seals } = await api(`/api/devices/${device.device_id}/sync/take`, { method: 'POST', body: {} });
  let refused = false;
  try {
    if (seals !== 'allow') localStorage.setItem(SEALS_KEY, 'refuse');
    refused = localStorage.getItem(SEALS_KEY) === 'refuse';
  } catch { refused = seals !== 'allow'; }
  return { items: sync, classical: seals === 'allow' && !refused };
}

/** Every plaintext this device kept for a conversation, keyed by message id. */
export function exportHistory(conversationId) {
  const out = {};
  if (!store) return out;
  const prefix = `${keys.snapshot}.m.`;
  for (const k of Object.keys(store)) {
    if (!k.startsWith(prefix)) continue;
    const kept = recallRaw(k.slice(prefix.length));
    if (kept && kept.c === conversationId) out[k.slice(prefix.length)] = { p: kept.p, s: kept.s ?? null };
  }
  return out;
}

// Sealed sender. Every member can export the same 32 bytes from the epoch secret; the
// first to reach an epoch registers them as its delivery key. A message is then posted
// with no session and an HMAC tag under that key, so the server can check the poster is
// in the group without learning which member it is. The key is an exporter output: it
// says nothing about message keys, and the server could not decrypt anything with it.
const DELIVERY_LABEL = 'ams:sealed-sender:v1';
const deliveryKey = (c) => client.exportSecret(c.group_id, DELIVERY_LABEL, 32);

// A commit registers the new epoch's key in the background (sealAfterCommit) and the next
// send registers it again before posting. The server lets an account add one key per
// epoch and stores it only after forwarding it to the origin, so a second request that
// lands in that window is refused as a different key. Calls for the same key share one
// request instead.
const registering = new Map();

export function registerDeliveryKey(c) {
  const key = C.b64(deliveryKey(c));
  const id = `${c.id}:${c.current_epoch}:${key}`;
  if (!registering.has(id)) {
    registering.set(id, api(`/api/mls/conversations/${c.id}/delivery-key`, {
      method: 'POST',
      body: { epoch: c.current_epoch, key },
    }).finally(() => registering.delete(id)));
  }
  return registering.get(id);
}

/** Encrypt for the group and tag it for delivery. Returns {message, tag}; nothing is sent yet. */
export function seal(c, payload) {
  // Padded to the same size buckets as v3, so a reaction, a short text and cover
  // traffic all leave the group as ciphertexts of the same length.
  const message = client.encrypt(c.group_id, C.pad(C.utf8(JSON.stringify(payload))));
  // The sender ratchet moved. Save before the network, or a tab closed mid-request
  // would come back and reuse a generation the others have already burned.
  persist();
  const tag = C.b64(C.auth(C.utf8(`ams:sealed:v1:${c.id}:${c.current_epoch}:${message}`), deliveryKey(c)));
  return { message, tag };
}

/** Post a sealed message without cookie or CSRF token. */
export function postSealed(c, message, tag) {
  const path = `/api/mls/conversations/${c.id}/sealed`;
  const body = { epoch: c.current_epoch, message, tag };
  if (Relay.enabled()) return Relay.post(path, body);
  return api(path, { method: 'POST', body, anonymous: true });
}

/**
 * Feed an incoming MLS envelope through the group. Returns
 *   {kind: 'message', payload, sender: {identity, signatureKey}} for application data,
 *   {kind: 'commit'|'proposal'|'own'|'own-commit'} for handshake traffic,
 *   {kind: 'refused', refused} for a commit that would add or replace a leaf not in
 *     `admitted` (see admission.js), or an application message whose sender leaf is not
 *     in it; nothing is merged or spent and the group is unchanged,
 *   {kind: 'refused', problem} for a commit that would change the group's conversation
 *     binding; likewise not merged,
 *   {kind: 'error', error} when the group rejects it.
 */
export function process(c, env, admitted = []) {
  if (!client || !c.group_id) return { kind: 'error', error: 'no group state' };
  try {
    const out = client.process(c.group_id, env.ciphertext, admitted);
    if (out.kind === 'refused') return { kind: 'refused', refused: out.refused ?? [], problem: out.problem ?? null };
    persist();
    if (out.kind === 'message' && out.plaintext) {
      // Messages from before padding end in the JSON's closing brace, not in 0x80 0x00….
      const plain = out.plaintext[out.plaintext.length - 1] === 0x7d ? out.plaintext : C.unpad(out.plaintext);
      const sender = out.sender && out.sender_key ? { identity: out.sender, signatureKey: out.sender_key } : null;
      return { kind: 'message', payload: JSON.parse(new TextDecoder().decode(plain)), sender };
    }
    return { kind: out.kind };
  } catch (e) {
    return { kind: 'error', error: String(e) };
  }
}

/**
 * Pull and apply pending Welcomes. Returns {joined, refused}: the groups joined, and the
 * Welcomes not joined because their tree holds a leaf the conversation does not admit
 * (internal review 2, finding 1) or because that could not be worked out yet.
 * `admission(welcomes)` resolves to a function that takes one of the Welcomes and returns
 * a function from the group's epoch to the leaves admitted then (see admission.js), null
 * if the conversation is gone, or undefined if it cannot tell yet. A Welcome that is
 * refused or postponed stores no group and is not acknowledged, so the next drain tries it
 * again with the same key package.
 */
let draining = null;
let rerun = null;
let admissionOf = async () => () => undefined;
export function drainWelcomes(admission) {
  if (admission) admissionOf = admission;
  // Two triggers can fire together (the stream opening and an mls.welcome event);
  // a welcome fetched twice fails the second time because its key package is spent.
  if (!draining) {
    draining = drainOnce().finally(() => { draining = null; });
    return draining;
  }
  // A drain is already running, but it may have fetched the list before the Welcome
  // this caller was told about was stored. Run once more after it, shared by everyone
  // who asks in the meantime; otherwise that Welcome waits for some unrelated trigger.
  rerun ??= draining.catch(() => null).then(() => { rerun = null; return drainWelcomes(); });
  return rerun;
}

async function drainOnce() {
  if (!client) return { joined: [], refused: [] };
  const { welcomes } = await api(`/api/devices/${device.device_id}/welcomes`);
  const joined = [];
  const refused = [];
  const admitted = welcomes.length ? await admissionOf(welcomes) : null;
  for (const w of welcomes) {
    const admittedAt = admitted(w);
    if (admittedAt === undefined) {
      refused.push({ conversation_id: w.conversation_id, group_id: null, refused: [], problem: 'the conversation could not be loaded' });
      continue;
    }
    try {
      if (!admittedAt) throw new Error('the conversation is gone');
      const out = client.joinFromWelcome(w.welcome, admittedAt);
      if (out.refused.length) {
        refused.push({ conversation_id: w.conversation_id, group_id: out.groupId, refused: out.refused, problem: null });
        continue;
      }
      joined.push({ conversation_id: w.conversation_id, group_id: out.groupId, record: { conversation_uid: w.conversation_uid ?? null, origin_host: w.origin_host ?? null } });
      persist(); // joining spent the key package; the ack must not outrun the save
    } catch (e) {
      console.warn('welcome rejected', w.conversation_id, e);
    }
    // Acknowledge joined Welcomes, and ones that failed: those will fail again.
    await api(`/api/devices/${device.device_id}/welcomes/${w.conversation_id}/ack`, { method: 'POST', body: {} }).catch(() => {});
  }
  return { joined, refused };
}

export const epochOf = (c) => (client && c.group_id ? Number(client.epoch(c.group_id)) : null);
export const exportSecret = (c, label, length) => client.exportSecret(c.group_id, label, length);
export const membersOf = (c) => (client && c.group_id ? client.members(c.group_id) : []);
export const haveGroup = (c) => { try { return epochOf(c) !== null; } catch { return false; } };
// MLS deletes a message key once it has been used, so a message can be decrypted
// exactly once. The plaintext is kept here, encrypted under the identity-derived
// key, so history is still readable after a reload. Attachments are references, so
// entries stay small. Cleared when the device is revoked. The sender (a username, read
// from the MLS credential) is kept too: sealed envelopes do not name one.
export function remember(messageId, payload, conversationId = null, sender = null) {
  if (!wrapKey || !store) return;
  try {
    const nonce = C.random(C.NONCE_BYTES);
    const sealed = C.aeadEncrypt(C.utf8(JSON.stringify({ c: conversationId, p: payload, s: sender })), C.utf8(`ams:mls-plain:${messageId}`), nonce, wrapKey);
    store.setItem(`${keys.snapshot}.m.${messageId}`, C.b64(C.concat(nonce, sealed)));
  } catch { /* storage full: history for this message is lost on reload */ }
}

/** `{p: payload, s: sender username or null}`, or null when this device never opened it. */
export function recall(messageId) {
  const kept = recallRaw(messageId);
  return kept ? { p: kept.p, s: kept.s ?? null } : null;
}

function recallRaw(messageId) {
  if (!wrapKey || !store) return null;
  try {
    const raw = store.getItem(`${keys.snapshot}.m.${messageId}`);
    if (!raw) return null;
    const bytes = C.unb64(raw);
    const parsed = JSON.parse(new TextDecoder().decode(C.aeadDecrypt(bytes.slice(C.NONCE_BYTES), C.utf8(`ams:mls-plain:${messageId}`), bytes.slice(0, C.NONCE_BYTES), wrapKey)));
    // Entries written before history sync existed hold the bare payload.
    return parsed && typeof parsed === 'object' && 'p' in parsed && 'c' in parsed ? parsed : { c: null, p: parsed };
  } catch {
    return null;
  }
}

/**
 * Every message this device kept, decrypted one at a time in memory. Search runs over
 * this; nothing decrypted is written back, so there is no plaintext index at rest.
 * Yields {id, c: conversation id, p: payload, s: sender}.
 */
export function* kept() {
  if (!wrapKey || !store) return;
  const prefix = `${keys.snapshot}.m.`;
  for (let i = 0; i < store.length; i++) {
    const k = store.key(i);
    if (!k?.startsWith(prefix)) continue;
    const id = Number(k.slice(prefix.length));
    const entry = Number.isInteger(id) ? recallRaw(id) : null;
    if (entry) yield { id, c: entry.c, p: entry.p, s: entry.s ?? null };
  }
}

/** Drop the kept plaintext of one message, e.g. when it disappears. */
export function forgetMessage(messageId) {
  if (!store || !keys) return;
  try { store.removeItem(`${keys.snapshot}.m.${messageId}`); } catch { /* storage access denied: nothing was kept either */ }
}

/** Drop this device's local state (after the server revoked it). */
export function forget() {
  if (store && keys) forgetAll();
  client = null; device = null;
}

function forgetAll() {
  try {
    for (const k of Object.keys(store)) if (k.startsWith(keys.snapshot)) store.removeItem(k);
  } catch { /* storage access denied: nothing was kept either */ }
}

/** Revoke a device on the server. Revoking this one also wipes its local state. */
export async function revoke(deviceId) {
  await api(`/api/devices/${deviceId}/revoke`, { method: 'POST', body: {} });
  if (device && deviceId === device.device_id) {
    forgetAll();
    client = null; device = null;
  }
}
