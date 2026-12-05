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
| 2 | A group member can add leaves with any credential | High | Member | Fixed |
| 3 | The server chooses which log entries each user sees | High | Server | Partly fixed |
| 4 | A session plus the identity key survives device revocation and recovery | High | Thief | Open |
| 5 | Device-sync blobs are not signed | High | Server | Open |
| 6 | The sender's own read marker revealed the author of a sealed post | Medium | Server | Fixed |
| 7 | The server decides which MLS group a conversation uses | Medium | Server | Open |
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

### 2. A member could add leaves with any credential (fixed)

`MlsClient::process` merged any valid commit without looking at the leaves it adds,
and the client attributes messages by the credential string. A member could add a leaf
whose credential names another user, post as them, and keep the leaf after being
removed (removal matches the member's own username). The server cannot see inside
commits.

Fix: `process` (core/src/mls.rs) now takes the leaves the caller admits. It lists every
leaf a staged commit would add or put in place of an existing one (Add and Update
proposals and the committer's update path) and refuses the commit if any is not
admitted. A refused commit leaves the group exactly as it was: the provider store is
rolled back, because OpenMLS deletes handshake secrets while staging. Standalone
proposals are no longer stored, since a member's next commit would otherwise include
an Add proposal nobody checked.

The browser decides what to admit in `public/assets/admission.js`. A local leaf must be a
device the server lists for the conversation at that epoch (the new `device_ledger`),
bound in the transparency log to the account's only identity key, with a valid binding
signature, under the username the log gives that key. A remote leaf must be a device the
person's home server proved against its own log on lookup. Messages from epochs after a
refused commit wait. The client refetches the ledger, log and remote lookups at most
every 15 seconds and retries, so a commit that arrives before its log entry is not lost.
Each audit also checks every leaf of every current group, which covers trees received
whole in a Welcome.

Tests: `core/tests/sessions.rs` (a member adds an impostor leaf: refused, store
unchanged, merged once admitted; an unadmitted update path is refused),
`mls::tests::standalone_proposals_are_not_kept`, and `tests/js/admission.test.mjs`
(forged binding, two identity keys, username taken from the log, epoch ranges, remote
proofs, stale ledger rows).

Related availability bug found while testing this (not part of the original review):
a new device was added to existing groups only by another device of the same account.
Someone signing in again on a browser that kept nothing, with no other device online,
was never added and saw every later message as "Encrypted to an epoch you were not part
of". Every member's browser now adds a member's device that is bound in the log, not
revoked and missing from the tree, after a random 2 to 12 s wait and a fresh check,
using the same claim checks as any other added device (`addMissingDevices` in app.js,
`addDevices` in mls.js). This covers groups hosted on the member's server; a mirror of a
remote group still accepts welcomes only for the committer's own devices. Registering a
device needs a recent password or passkey proof (finding 4), so a stolen session alone
cannot create one for others to add. `tests/browser/returning-user.mjs` fails on the old
code and passes on the new.

Limits: admission follows what the server lists and the log binds. A server can still
add a device it registered for an account it controls, as it always could; the log
makes that visible to the owner, not impossible. A member can remove leaves, as MLS
allows any member to.

### 3. The server chooses which log entries a user sees (partly fixed)

Witnesses prove the log is append-only, not that a user was shown all entries about
them. The server can leave a second identity key or a revocation out of the owner's
self-audit while showing it to others. Partly fixed: identity keys are logged once per
account, so the key-package check now refuses any account with more than one logged
identity key. Open: a user does not scan the full log for entries about themselves,
so an omitted `device-revoked` entry is not detected.

### 4. Sessions outlive device revocation and recovery (open)

Sessions are per account and last seven days. Revoking a device does not end sessions,
account recovery does not end them, and recovery, passkey and device changes need only
a session. With a session and the identity key from an unlocked tab, a thief can
register new devices, which the owner's open tabs add to their groups. SECURITY.md is
corrected to say this. Fix needed: sessions bound to devices and ended on revocation
and recovery, and re-authentication for account changes.

### 5. Device-sync blobs are not signed (open)

Sync blobs are sealed boxes, which do not authenticate the sender, and applying one
overwrites kept plaintext. The server can show invented text under any member's name
on a user's other devices, or block a commit from being processed. Backups are signed
for exactly this reason; sync blobs should be too, and should never overwrite an entry
that is already stored.

### 6. Own read marker revealed the author (fixed)

Right after posting sealed row N, the client marked "read up to N" with its session.
It now waits a random 3 to 20 seconds. Still open: typing notices and the first
delivery-key registration of an epoch carry the session (SECURITY.md says so).

### 7. The server binds conversations to groups (open)

The MLS group id comes from the server's conversation record, and nothing pins it
locally. The server could show one group's messages in another conversation and route
replies to the wrong group. Fix: pin the conversation-to-group mapping when a group is
created or joined.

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
