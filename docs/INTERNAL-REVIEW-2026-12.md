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
| 4 | A session plus the identity key survives device revocation and recovery | High | Thief | Open |
| 5 | Device-sync blobs are not signed | High | Server | Open |
| 6 | The sender's own read marker revealed the author of a sealed post | Medium | Server | Fixed |
| 7 | The server decides which MLS group a conversation uses | Medium | Server | Open |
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
It now waits a random 3 to 20 seconds.

Two other session-carrying requests sat next to sealed posts.

- The delivery key of an epoch was registered by whoever sent first, right before the
  post. Moving the registration to the sealed path is not safe: a key is checked by
  nothing but membership, so an unauthenticated registration would let anyone fill the
  epoch's candidates (finding 12). Instead the member who makes a commit now registers
  the new epoch's key right after it (`sealAfterCommit` in `public/assets/app.js`). The
  commit already names its author to the server, so this tells it nothing new. The
  sender still registers before posting when the committer's registration did not
  arrive (closed tab, failed request, a commit made by an older client) or when a wrong
  key was registered first; then that registration still links the sender to the post.
- Typing notices are sent with the session and relayed to members with the user id.
  Not fixed: members need to know who is typing, so a sealed version would have to be
  an MLS message the server relays without storing, which does not exist yet. A
  notice followed within seconds by a sealed post still points at its author.
  SECURITY.md says so.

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

An unauthenticated federation request makes the server fetch
`https://<claimed host>/.well-known/ams` before it can check the signature, and private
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
between them. The browser (`public/assets/app.js`) registers its own key and retries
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
