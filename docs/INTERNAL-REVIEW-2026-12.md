# Internal adversarial review, December 2026

**This is an internal review, not an independent audit.** It was done by the project
with AI assistance, reading the code on the branch that became `main` in December 2026.
Nobody outside the project has reviewed AMS. Treat the absence of a finding here as
"not found by us", nothing more.

File paths in the fixes point to where that code lives now: the MLS core has since been split
into modules under `core/src/mls/`, and most of `public/assets/app.js` moved to `public/assets/chat/`.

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
| 3 | The server chooses which log entries each user sees | High | Server | Fixed (detected) |
| 4 | A session plus the identity key survives device revocation and recovery | High | Thief | Fixed |
| 5 | Device-sync blobs are not signed | High | Server | Fixed |
| 6 | The sender's own read marker revealed the author of a sealed post | Medium | Server | Fixed |
| 7 | The server decides which MLS group a conversation uses | Medium | Server | Fixed for new groups |
| 8 | A peer could mark third-party devices revoked everywhere | Medium | Peer | Fixed |
| 9 | Forged sealed posts could use up a group's rate limit | Medium | Anyone | Fixed |
| 10 | Key-package claims were not rate limited | Low | Account, peer | Fixed |
| 11 | First-contact peer lookups fetched any host | Low | Anyone | Fixed |
| 12 | Any member account could claim an epoch's delivery key first | Low | Member | Fixed |
| 13 | Rate limits trusted the leftmost `X-Forwarded-For` entry | Low | Anyone | Fixed |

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

Fix: `process` (`core/src/mls/processing.rs`) now takes the leaves the caller admits. It lists every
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
using the same claim checks as any other added device (`addMissingDevices` in `chat/membership.js`,
`addDevices` in mls.js). This covers groups hosted on the member's server; a mirror of a
remote group still accepts welcomes only for the committer's own devices. Registering a
device needs a recent password or passkey proof (finding 4), so a stolen session alone
cannot create one for others to add. Other members do not ask the owner, so the prompt an
owner's own tab shows for a device it did not register (finding 4) holds only where no
other member is online; the owner's own tabs still ask, and `missingDevices` skips the
owner's account for that reason. `tests/browser/returning-user.mjs` fails on the old
code and passes on the new.

Limits: admission follows what the server lists and the log binds. A server can still
add a device it registered for an account it controls, as it always could; the log
makes that visible to the owner, not impossible. A member can remove leaves, as MLS
allows any member to.

### 3. The server chooses which log entries a user sees (fixed, detected after the fact)

Witnesses prove the log is append-only, not that a user was shown all entries about
them. The server could leave a second identity key or a revocation out of the owner's
self-audit while showing it to others, or bind an extra device and hide it from the
owner. Identity keys are logged once per account, so the key-package check refuses
any account with more than one logged identity key.

Fix (`public/assets/transparency.js` `selfAudit`, `GET /api/transparency/leaves`): the
browser reads every leaf from where it last stopped up to the signed head it audited,
rebuilds the Merkle root from them (compact range, RFC 9162 tree hash) and requires it
to equal the head's root, or a consistency proof from its rebuilt root to the head when
a run stops early. It then checks every entry naming its account: unknown identity
keys, a different key for a device, entries the per-user audit left out, devices the
log shows active that the server's device list omits (and the reverse), and, after the
first complete scan, devices added or revoked elsewhere, which stay in the trust bar
until the user acknowledges them. State is kept per account so scans are incremental;
a run reads at most 20,000 leaves (40 pages of 500) and resumes 30 seconds later. The
endpoint is read-only, signed in, rate limited to 120 requests a minute per account,
and returns only what the public log at `/api/transparency/entries` already shows.

Tests: `tests/js/self-audit.test.mjs` (an omitted revocation, a hidden extra device, a
missing, extra, reordered or edited leaf, a page from another log, a wrong root, a
revocation this browser did not make, incremental and resumed scans);
`tests/Integration/TransparencyLeavesTest.php` (the leaves rebuild the signed root and
include every entry about the user, consistency proof for a short scan, bounds, rate
limit).

What is left: detection is after the fact, so a hidden device can act until the
owner's next audit. The first scan in a browser trusts what came before it, as the
log key pin does. Each browser scans its own account fully but checks other people's
entries only in the leaves it reads after they enter its audit, so their omissions are
caught by their own browsers. Without witnesses the server can still show a different
log to everyone, consistent with itself.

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

Fix (`public/assets/device-sync.js`, `chat/realtime.js`): the JSON inside the sealed box is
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
It now waits a random 3 to 20 seconds.

Two other session-carrying requests sat next to sealed posts.

- The delivery key of an epoch was registered by whoever sent first, right before the
  post. Moving the registration to the sealed path is not safe: a key is checked by
  nothing but membership, so an unauthenticated registration would let anyone fill the
  epoch's candidates (finding 12). Instead the member who makes a commit now registers
  the new epoch's key right after it (`sealAfterCommit` in `public/assets/chat/composer.js`). The
  commit already names its author to the server, so this tells it nothing new. The
  sender still registers before posting when the committer's registration did not
  arrive (closed tab, failed request, a commit made by an older client) or when a wrong
  key was registered first; then that registration still links the sender to the post.
- Typing notices are sent with the session and relayed to members with the user id.
  Not fixed: members need to know who is typing, so a sealed version would have to be
  an MLS message the server relays without storing, which does not exist yet. A
  notice followed within seconds by a sealed post still points at its author.
  SECURITY.md says so.

### 7. The server binds conversations to groups (fixed for new groups)

The MLS group id comes from the server's conversation record, and nothing pins it
locally. The server could show one group's messages in another conversation and route
replies to the wrong group. Fix: pin the conversation-to-group mapping when a group is
created or joined.

Fix (`public/assets/group-pins.js`, `chat/envelopes.js`): each device pins, in both directions,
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

Binding inside MLS (`core/src/mls/binding.rs`, `mls.js`, `group-pins.js`, the server's
`conversation_uid`): the conversation id is allocated by the server in the request that
carries the founding Commit, so the creating device picks a random 16-byte
`conversation_uid` instead and creates the group with a group context extension of
type `0xff0a` (private-use range) holding `0x01 ‖ uid ‖ origin_host`, plus a
RequiredCapabilities extension that lists `0xff0a`. `origin_host` is the `AMS_HOST` of
the conversation's server, empty without federation. The server stores the uid (32
lowercase hex characters, validated, unique among local conversations, not secret),
returns it in conversation records and with each pending Welcome, and passes it to
federated peers in the conversation announcement. A device checks the group's binding
against the record before pinning or using it, also when it joins from a Welcome: a
record with a uid needs a group bound to that uid and host, and a group bound to
another conversation is refused with a toast and a locked composer, as for a pin
conflict. A migration carries the old group's binding into the new group (also on a
ciphersuite move), the server refuses a migration that would give a conversation
another uid, and the pin check for a migration requires the new group to be bound to
the same conversation.

Checked against OpenMLS 0.9.2, the proposed design needed three changes. A leaf must
list every non-default group context extension in its capabilities, or OpenMLS refuses
to add it or let it join (`WelcomeError::UnsupportedExtensions`); key packages now list
`0xff0a`, devices replace their published packages once, and the claimer drops a package
without it when adding to a bound group, with a message saying the device's app is too
old. Second, OpenMLS accepts a GroupContextExtensions proposal from any member, and it
replaces the whole list, so a member could drop or rewrite the binding; the core now
refuses any commit after which the binding differs from the current one, before it is
merged. Third, the binding is read from the joined group's GroupContext
(`MlsGroup::extensions()`), and its format is checked strictly.

Downgrade. A binding-capable device always creates bound groups and never falls back to
an unbound one, even when some invitee's packages lack the extension, since the server
could replay old packages to force that. The server's remaining lever is to show a
device an unbound group under a record without a uid: a record without a uid accepts
only an unbound group, a bound group under it is refused (the server cannot strip a
binding by dropping the uid), and a uid once pinned for a conversation cannot be dropped
or changed, nor given to a second conversation. What remains trust on first use is the
first sighting of an unbound group: the server can deliver the Welcome of an unbound
group the device has not joined yet (one made before this change, or by a client of an
older federated server, whose announcements carry no uid) under the record of another
conversation without a uid, and hide the real one. There is no server-independent way
to tell a legitimately old record from a relabelled one, so a server "legacy" marker
would not help, and none is used. Conversations already pinned on a device are not
affected, and a local unbound conversation can be bound by re-keying it from the
inspector. A bound group's uid is only as meaningful as the record that carries it: the
server can still give a bound group's uid to a record with another numeric id and title
and hide the original, which amounts to renaming the conversation.

Tests: `core/tests/binding.rs` and unit tests in `core/src/mls/tests.rs` (binding present
after create and join, a Welcome for a group bound to another conversation, migration
keeps the binding, a commit that changes the binding is refused, packages without the
extension fit only unbound groups), `tests/js/group-pins.test.mjs`, PHPUnit
(`ConversationUidTest`, `MlsMigrationTest`, `FederatedConversationTest`), and a browser
test where the server delivers a group's Welcome under another conversation on first
contact.

### 8. Peers could revoke third-party devices everywhere (fixed)

At a mirror, a revocation report from an origin updated every conversation containing
the device. It now applies only to conversations that origin hosts. Integration test
added.

### 9. Forged sealed posts used up a group's limit (fixed)

The [second review](INTERNAL-REVIEW-2-2026-12.md) found this fix incomplete (its finding 5).

The per-group limit was charged before the delivery tag was checked. It is now charged
only after the tag verifies; unauthenticated posts still pay a per-address limit first.
Integration test added.

### 10. Key-package claims were not rate limited (fixed)

A claim takes one package from every device of each person it names, and a device
tops its pool up (to 20 when it falls under 10) only while one of its tabs is open.
Nothing limited claims, locally or from peers, so one account or one peer server could
empty everyone's pools and keep them out of new groups until they came back online.

Fix (`src/Mls/KeyPackageThrottle.php`): per hour, an account may claim one person 20
times (a full pool) and name 500 people in total; a peer server may claim one local
person 40 times and name 2,000 people in total. The limits belong to the claimant, so
they cannot be used to lock a person out of anyone else's groups. Claiming one's own
devices is not limited, because open tabs do it once per group when the account adds a
device. A refused claim takes nothing. Integration tests cover both servers.
This bounds draining; it does not stop many accounts or many peers from working
together, and there is still no last-resort package.

### 11. First-contact peer lookups fetched any host (fixed)

An unauthenticated federation request made the server fetch
`https://<claimed host>/.well-known/ams` before it could check the signature, and private
and loopback hosts were allowed. Mitigated by fixed path, GET only, TLS and no redirects.

Fix (`src/Federation/PeerAddress.php`, `src/Federation/CurlTransport.php`,
`src/Federation/Federation.php`): every federation request resolves the host first and
refuses it if any address it resolves to is loopback, private, carrier-grade NAT,
link-local, unique-local, multicast, unspecified or otherwise reserved, for IPv4 and
IPv6, including IPv4-mapped, NAT64 and 6to4 forms. curl then connects to the checked
addresses (`CURLOPT_RESOLVE`), so a name cannot pass the check and rebind; certificates
are still verified against the name. Only http and https, no redirects, no proxy.
Loopback, private and unique-local peers are allowed only with
`FEDERATION_ALLOW_PRIVATE`, which defaults to the development switch
`FEDERATION_ALLOW_HTTP`; link-local (cloud metadata), multicast and unspecified are
refused even then. Document fetches are limited to 20 per host per 10 minutes whoever
asks, and requests naming a host that is not yet pinned to 30 per client address per 10
minutes. Unit tests for the classifier and the transport (including a real request to a
local server under the development flag); integration tests for refusal and both limits.
Trade-off: a peer whose name resolves to both a public and an internal address is
refused, since the attacker could control which one is used.

### 12. Any member account could claim an epoch's delivery key first (fixed)

The [second review](INTERNAL-REVIEW-2-2026-12.md) found the per-account limit racy (its finding 8).

The first registration of an epoch's delivery key won and any different key was
refused, so a member account (or a peer server, for a federated conversation) could
register random bytes and every sealed post of that epoch failed its tag check.

Options considered. The server cannot check a key against the group without seeing
inside MLS. Binding registration to the committer moves the problem to a malicious
committer, needs the key before the commit is merged in the browser, and leaves an
epoch without sealed sending when the committer goes offline. Signing the key with an
MLS credential would need a core API and would tell the server which member registered.

Fix (`src/Mls/DeliveryService.php`, `src/Repository/ConversationRepository.php`,
`src/Federation/FederatedConversations.php`, `database/schema.sql`): an epoch holds up to
four candidate keys, and a sealed tag is accepted under any of them. Each account may
add one new candidate per epoch and each peer server two; registering a key already
held costs nothing, so honest members, who all derive the same bytes, use one slot
between them. The browser (`public/assets/chat/composer.js`) registers its own key and retries
once when a sealed post is refused with 403, which is what a wrong first key causes.
Integration tests cover a bogus first key locally and through a mirror.

Trade-offs: blocking an epoch now needs four member accounts, or two peer servers, in
the group acting together. A wrong candidate lets whoever holds it post tagged
ciphertext into that epoch, which any member could already do with the real key;
browsers drop what does not decrypt. Each candidate costs one more HMAC per sealed
post. The retry is a session-carrying registration right before a post, which links
that account to it as the first registration of an epoch does (finding 6); it happens
only when a wrong key is present.

### 13. Rate limits trusted the leftmost `X-Forwarded-For` entry (fixed)

With `TRUST_PROXY=true` the client address was the leftmost `X-Forwarded-For` entry,
which the client writes itself unless the proxy replaces the header, so every per-address
limit could be dodged by sending a new address each time. The bundled Caddy replaces the
header, so the Docker setup was not affected.

Fix (`src/Http/Request.php`, `src/Support/IpAddress.php`): `TRUST_PROXY` is gone.
Forwarded headers are believed only when the connection comes from an address in
`TRUSTED_PROXIES` (a list of addresses and CIDR blocks), and the header is read from the
right: the client is the first entry that is not a trusted proxy. An entry that is not an
address stops the walk. `X-Forwarded-Proto` follows the same rule. Unset, nothing is
believed and `REMOTE_ADDR` is used. `docker-compose.yml` sets the private ranges its Caddy
connects from. Unit tests cover spoofed, chained, IPv6 and malformed entries.

### Informational

Peers could fetch any user's device labels without a rate limit. Fixed: user lookups
are limited to 120 a minute per peer, misses included (integration test). Labels are
still served to peers, which show them to their users next to a person's devices.

The development `docker-compose.yml` enables plain-HTTP federation, so first-contact
key pinning there can be intercepted. It now says so next to the setting, and that the
setting must be off for any deployment that federates with real servers.

### Not confirmed

Federation signatures do not name the receiving server, so a request could be replayed
to a third server within five minutes; no handler was found where that causes harm.
The second review found one (its finding 7), and signatures now name the receiver.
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
