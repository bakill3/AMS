# Internal adversarial review, December 2026

**This is an internal review, not an independent audit.** It was done by the project
with AI assistance, reading the code on the branch that became `main` in December 2026.
Nobody outside the project has reviewed AMS. Treat the absence of a finding here as
"not found by us", nothing more.

## Scope and method

Areas: authentication and sessions, cryptographic state (MLS, the v3 protocol, browser
storage), federation, backups and device sync, device revocation, and metadata
protection. Attackers considered: a malicious or compromised server, a malicious
federated peer, a malicious group member, a thief with a device or a database dump,
and a network attacker.

Each finding was traced through the code end to end. Findings that could not be tied
to code were dropped; those that were traced but not executed are marked "not run".
Already documented limitations (the server serves the JavaScript, remote device
bindings are checked by the home server, group metadata is visible to the server, no
post-quantum signatures) are not repeated unless the docs understated them.

## Findings

Status is as of this document's commit. "Fixed" means a change on the branch that adds
this document, with a test where one is noted.

| # | Finding | Severity | Attacker | Status |
|---|---------|----------|----------|--------|
| 1 | The key-package check did not tie claimed devices to the people asked for | Critical | Server | Fixed |
| 2 | A group member can add leaves with any credential | High | Member | Open |
| 3 | The server chooses which log entries each user sees | High | Server | Partly fixed |
| 4 | A session plus the identity key survives device revocation and recovery | High | Thief | Fixed |
| 5 | Device-sync blobs are not signed | High | Server | Fixed |
| 6 | The sender's own read marker revealed the author of a sealed post | Medium | Server | Fixed |
| 7 | The server decides which MLS group a conversation uses | Medium | Server | Partly fixed |
| 8 | A peer could mark third-party devices revoked everywhere | Medium | Peer | Fixed |
| 9 | Forged sealed posts could use up a group's rate limit | Medium | Anyone | Fixed |
| 10 | Key-package claims are not rate limited | Low | Account, peer | Open |
| 11 | First-contact peer lookups fetch any host | Low | Anyone | Open |
| 12 | Any member account can claim an epoch's delivery key first | Low | Member | Open |
| 13 | Rate limits trust the leftmost `X-Forwarded-For` entry | Low | Anyone | Open (not affected with the bundled proxy) |

### 1. Claimed devices were not tied to the people asked for (fixed)

`claim()` accepted every device in the server's reply that passed the package checks.
It did not check that the device belonged to someone who was asked for, it took the
username from the server's reply rather than the log, and a device marked `remote`
skipped the log checks entirely. Combined with the automatic addition of one's own new
devices, a malicious server could put its own leaf into every group a user is in
without any action from them.

Fix (`public/assets/mls.js`): a remote device is accepted only for an address that was
asked for; a local device's username comes from its transparency log entry and must be
one that was asked for; the account must have exactly one logged identity key, and
only that key may sign the device binding; the device entry must be logged under the
same username. Browser test: a claim for one person that also returns another
person's logged device, as theirs and relabelled as remote, adds no one.

### 2. A member can add leaves with any credential (open, not run)

`MlsClient::process` merges any valid commit without looking at the leaves it adds,
and the client attributes messages by the credential string. A member can add a leaf
whose credential names another user, post as them, and keep the leaf after being
removed (removal matches the member's own username). The server cannot see inside
commits. The right fix is to check every added leaf against the transparency log
before merging, as `packageProblem` does for packages; it needs a core API that lists
a staged commit's added leaves.

### 3. The server chooses which log entries a user sees (partly fixed)

Witnesses prove the log is append-only, not that a user was shown all entries about
them. The server can leave a second identity key or a revocation out of the owner's
self-audit while showing it to others. Partly fixed: identity keys are logged once per
account, so the key-package check now refuses any account with more than one logged
identity key. Open: a user does not scan the full log for entries about themselves,
so an omitted `device-revoked` entry is not detected.

### 4. Sessions outlive device revocation and recovery (fixed)

Sessions were per account and lasted seven days. Revoking a device did not end
sessions, account recovery did not end them, and recovery, passkey and device changes
needed only a session. With a session and the identity key from an unlocked tab, a
thief could register new devices, which the owner's open tabs added to their groups.

Fix: every signed-in session now has a server-side record in Redis
(`src/Auth/SessionRegistry.php`). The PHP session holds the user id and a random token;
a request whose token has no record is signed out, and the realtime server checks the
record when a stream opens and on every heartbeat.

- A session is bound to each device it registers or uses. Revoking a device ends the
  sessions bound to it, and also those bound to no device, because a copied cookie
  need not touch any device endpoint. The session doing the revoking stays.
- Recovery ends every session of the account, then signs in the recovering browser.
  Signing in again ends the browser's previous session, and signing out ends the
  record, so copies of the cookie stop working too. There is no password change
  endpoint; recovery is the only way to change the password.
- Adding a device other than the one the browser already has, revoking a device,
  setting or removing the recovery code, and adding or removing a passkey need the
  password or a passkey proved on this session in the last five minutes. Signing in
  counts, so the first device right after sign-in needs nothing more, and unlocking a
  new tab with the password proves it too. Otherwise the client asks
  (`public/assets/reauth.js`) and sends the auth key or a passkey assertion to
  `POST /api/reauth`, which has the sign-in throttles.
- Client side, an open tab adds a new device of the same account to its groups
  without asking only if another tab of the same browser registered it. Any other new
  device needs the user to confirm it is theirs.

Tests: `tests/Integration/SessionBindingTest.php` (revocation, recovery, sign-out,
re-authentication and its throttle); `tests/browser/mls.mjs` now confirms the prompt
before a second device is added and answers the password prompt when revoking.

Left as is: a session that has not used any device yet (a tab still locked, or one
where MLS cannot load) ends whenever any device of the account is revoked. A thief who
holds the password itself is not stopped by any of this. Devices registered by "extra
tab" sessions stay listed until revoked, and revoking one from another browser signs
out the browser that used it.

### 5. Device-sync blobs are not signed (fixed)

Sync blobs are sealed boxes, which do not authenticate the sender, and applying one
overwrites kept plaintext. The server can show invented text under any member's name
on a user's other devices, or block a commit from being processed (a kept entry for a
commit's row makes the client treat it as already handled). Backups are signed for
exactly this reason; sync blobs should be too, and should never overwrite an entry
that is already stored.

Fix (`public/assets/device-sync.js`, `app.js`): the JSON inside the sealed box is
signed with the account's Ed25519 identity key under `"ams:device-sync:v2:"`, like
backups, and names a random blob id, the sending and receiving device (row and device
id) and the conversation. The receiver applies a blob only if the signature verifies
under its own account key, it is the addressed device, and the server's conversation
id and sending device match the signed ones. Applying is insert-only, skips expired
entries and applies a blob id once. Unsigned blobs from older clients cannot be told
apart from forgeries and are ignored (logged to the console); a device that joined
during the upgrade can get that history from a backup file. Unit tests
(`tests/js/device-sync.test.mjs`): unsigned, signed by another key, readdressed,
altered and replayed blobs are refused, and a kept entry is never replaced. Browser
test (`tests/browser/mls.mjs`): an unsigned blob and one signed by another key, both
rewriting a message the second device keeps, change nothing.

### 6. Own read marker revealed the author (fixed)

Right after posting sealed row N, the client marked "read up to N" with its session.
It now waits a random 3 to 20 seconds. Still open: typing notices and the first
delivery-key registration of an epoch carry the session (SECURITY.md says so).

### 7. The server binds conversations to groups (partly fixed)

The MLS group id comes from the server's conversation record, and nothing pins it
locally. The server could show one group's messages in another conversation and route
replies to the wrong group. Fix: pin the conversation-to-group mapping when a group is
created or joined.

Fix (`public/assets/group-pins.js`, `app.js`): each device pins, in both directions,
the first group it holds for a conversation: when a Welcome delivered for that
conversation is joined, when this device re-keys it, or the first time a record names
a group the device holds. Every conversation record is checked. A record that names a
group pinned to another conversation, or moves a pinned conversation to another group,
is refused: the client drops the group id, locks the composer with the reason and
shows a toast. A move is accepted only as a re-keying (`migrate`): this device holds
both groups, the new group's creator leaf has the credential and signature key of a
leaf in the old group, and nobody in the new group was missing from the old one. The
server cannot make such a group, since it holds no member's signature key. Pins are
kept next to the MLS snapshot and ignored once the device is re-registered.
Unit tests (`tests/js/group-pins.test.mjs`) and a browser test where the server
points a channel at another group of the same member.

Still open: the first pin is trust on first use, so a server could deliver a Welcome
under the wrong conversation id the first time. Closing that needs the binding inside
MLS, which needs a core change (not made here, since `core/src/mls.rs` is being changed
for finding 2):

- `create_group_with` would set a group context extension at creation, e.g.
  `Extension::Unknown(0xff0a, UnknownExtension(bytes))` with
  `bytes = "ams:group-binding:v1:" ‖ origin_host ‖ ":" ‖ conversation_uid`, through
  `MlsGroupCreateConfig::builder().with_group_context_extensions(..)`, and list that
  extension type in the required capabilities. Key packages would have to advertise it
  in their leaf capabilities, so `key_package` changes too and old packages are
  replaced.
- The wasm API would expose the group's extensions (`MlsGroup::extensions()`) after
  `join_from_welcome`, so the joiner checks the binding against the conversation
  before pinning. Group context extensions are part of the authenticated GroupContext
  and change only through a proposal every member sees.
- The conversation id is allocated by the server in the same request that carries the
  founding Commit, so the creator cannot know it in advance. The binding would use a
  client-chosen `conversation_uid` (16 random bytes) that the server stores and returns
  in the record, plus the origin host for federated conversations.

### 8. Peers could revoke third-party devices everywhere (fixed)

At a mirror, a revocation report from an origin updated every conversation containing
the device. It now applies only to conversations that origin hosts. Integration test
added.

### 9. Forged sealed posts used up a group's limit (fixed)

The per-group limit was charged before the delivery tag was checked. It is now charged
only after the tag verifies; unauthenticated posts still pay a per-address limit first.
Integration test added.

### 10 to 13 (open, low)

- **10.** Key-package claims have no rate limit, locally or over federation, so
  packages can be drained until a device tops them up.
- **11.** An unauthenticated federation request makes the server fetch
  `https://<claimed host>/.well-known/ams` before checking the signature; private and
  loopback hosts are allowed. Mitigated by fixed path, GET only, TLS and no redirects.
- **12.** Any member account can register an epoch's delivery key first, blocking
  sealed sending for that epoch.
- **13.** The client address is the leftmost `X-Forwarded-For` entry. The bundled Caddy
  overwrites the header, so the Docker setup is not affected.

### Informational

Peers can fetch any user's device labels without a rate limit. The development
`docker-compose.yml` enables plain-HTTP federation, so first-contact key pinning there
can be intercepted.

### Not confirmed

Federation signatures do not name the receiving server, so a request could be replayed
to a third server within five minutes; no handler was found where that causes harm.
Browser storage write failures are ignored, so a full quota could restore an older MLS
snapshot after reload; the reuse guard should turn that into decryption failures.

## Checked and found sound

CSRF tokens and cookie attributes; session fixation and logout; login, registration
and recovery throttling and the KDF floor; the ciphersuite floor and policy version
pinning; server-side revocation (atomic, blocks sending until removal); commit
ordering by epoch compare-and-swap; federation request signing, nonce replay cache,
peer key pinning, signed heads with consistency and inclusion proofs, TLS without
redirects; backups (sealed, signed, never overwrite); the relay (sealed paths only,
replies sealed to a per-request key); no logging of content, addresses or senders
beyond errors.
