# Second internal adversarial review, December 2026

**This is an internal review, not an independent audit.** It was done by the project
with AI assistance, on `main` at `41621ac`, after the fixes from the
[first review](INTERNAL-REVIEW-2026-12.md) had landed. Nobody outside the project has
reviewed AMS. Treat the absence of a finding here as "not found by us", nothing more.

File paths in the fixes point to where that code lives now: the MLS core has since been split
into modules under `core/src/mls/`, and most of `public/assets/app.js` moved to `public/assets/chat/`.

## Scope and method

The review went back over the areas of the first one and the code added since: the MLS
core and the Welcome path, the post-quantum seal for device sync and backups, suite
policy, transparency entry types, local HTTP endpoints and federation. It also rechecked
each fix from the first review.

Findings were traced through the code. Where a finding says "proof by test", a script or
test reproduced it against the unmodified code; "by reading" means it was traced but not
executed. Every fix below has a regression test that failed before the fix.

## Findings

| # | Finding | Severity | Attacker | Status |
|---|---------|----------|----------|--------|
| 1 | A Welcome's tree was never checked against admission | High | Group creator, server | Fixed |
| 2 | Senders were named by device id alone | High | Member | Fixed |
| 3 | Remote lookups proved inclusion, not completeness | Medium | Peer | Fixed, split views open |
| 4 | Log entries of unknown type counted as identity keys for contacts | Medium | Server | Fixed |
| 5 | Old delivery keys and replays still charged a group's sealed limit | Medium | Removed member | Fixed |
| 6 | Sign-in limits could be dodged with username spellings and IPv6 | Medium | Anyone | Fixed |
| 7 | A co-mirror could replay a third server's update and strip its Welcomes | Medium | Peer | Fixed |
| 8 | Concurrent requests could fill an epoch's delivery-key slots | Low | Member | Fixed |
| 9 | Peer answers had no size cap and were delivered inside user requests | Low | Peer | Fixed |
| 10 | No limit on messages a peer forwards to the origin | Low | Peer | Fixed, exposure documented |
| 11 | A GET request deleted pending device-sync data | Low | Malicious site | Fixed |
| 12 | A stolen session could rename devices and drain other devices' Welcomes | Low | Session thief | Fixed |

Findings 5 and 8 show that the first review's fixes 9 and 12 were incomplete.

### 1. A Welcome's tree was never checked against admission (fixed)

The first review's finding 2 made every leaf a commit adds pass the admission check.
A device joining from a Welcome, though, took the whole tree as given. Whoever created
the group could put in a leaf with the credential `alice/<alice's device id>` and their
own signature key, and every member would decrypt that leaf's messages and show them as
Alice's. The periodic audit noticed the leaf and printed a line in the trust bar, but
neither refused the group nor marked the messages. Proof by test: a joiner accepted a
tree holding an unadmitted `alice/a1` leaf and decrypted a message from it.

Fix (`core/src/mls/admission.rs`, `public/assets/mls.js`, `public/assets/chat/envelopes.js`):
`join_from_welcome` stages the Welcome and asks the caller which leaves are admitted at
the group's epoch. Any leaf other than the joiner's own that is not admitted refuses the
join, and the store is restored, so nothing is kept and the key package survives. The
browser fetches the conversation record and remote lookups first, leaves a refused
Welcome unacknowledged, and retries after refreshing them. `process()` also refuses an
application message whose sender leaf (credential and key) is not admitted at the
current epoch. Checking leaves on entry does not make that redundant: groups joined
before the fix may hold unchecked leaves, and a leaf can stop being admitted later.

Tests: `core/tests/admission.rs`, and a browser step where the server hides a device
from the ledger and the Welcome stays unjoined until the true record returns.

### 2. Senders were named by device id alone (fixed)

The browser named an MLS sender by finding the first remote member whose devices
included the credential's device id, ignoring the name part, and otherwise resolved the
name part against local users. Device ids are chosen by clients and unique only per
user, so a local member could register a device id belonging to a remote member and
appear as them, with every leaf involved properly admitted. Broadcast channels trusted
the same name, so a member could post as an admin. Proof by test against the real
admission module.

Fix (`public/assets/admission.js`, `public/assets/chat/envelopes.js`, `core/src/mls/processing.rs`): the core
reports the sender's signature key with its credential, and `Admission.attribute` names
a sender only when exactly one admitted candidate matches both. There is no fallback to
a local username, and channels use this verified name; a post attributed to nobody is
dropped. Messages already saved in a browser keep the name they were stored with.

Tests: `tests/js/admission.test.mjs` (collision and fallback cases).

### 3. Remote lookups proved inclusion, not completeness (fixed, split views open)

A remote lookup replayed whatever entries the peer served, in the order served, so a
home server could leave out a later revocation or newer key, or put a revocation before
the binding it revokes. A loose `switch` also took `"type": true` as an identity entry.
Proof by test.

Fix (`src/Federation/Federation.php`, `src/Transparency/MerkleTree.php`): entries must be
in strictly ascending order with exactly one of the three known types. The asking server
reads every leaf of the peer's log up to its signed head through a new signed endpoint
(`GET /api/federation/log`), rebuilds the root and requires it to match. It counts the
entries about each user and refuses an answer that does not contain exactly those.
A long backlog is read over several lookups, 20 pages of 500 leaves at most per lookup.

Still open: a peer that shows different servers different logs is not detected. The
peer's own witnesses are served, but the peer names them, so checking them proves
nothing unless the asking server trusts witness keys for that peer, which is not built.

### 4. Log entries of unknown type counted as identity keys (fixed)

The browser's audit treated any entry that was not a device binding or revocation as an
identity key, while the owner's self-audit only flagged entries of type `identity`. A
server could log an entry of another type with a key of its choosing; contacts sealed
v3 messages to that key and the owner's audit stayed silent. In MLS the second identity
made the person unreachable rather than impersonated. By reading.

Fix (`public/assets/transparency.js`, `src/Federation/Federation.php`): only `identity`,
`device` and `device-revoked` are accepted; any other type is reported as a problem in
the audit and the full-log scan, and refuses a remote lookup.

### 5. Old delivery keys and replays still charged the sealed limit (fixed)

The first review moved the per-group charge after the tag check, but the tag was checked
under the keys of whichever epoch the client named, and the past-epoch and replay checks
came after the charge. A removed member keeping an old key, or anyone holding a copy of
an old sealed post, could keep the group at its limit. Proof by test.

Fix (`src/Mls/DeliveryService.php`): a past epoch is refused first, only the current
epoch's keys are consulted, and rotation and duplicate tags are checked before the
charge. Each epoch advance deletes the previous epochs' keys.

### 6. Sign-in limits could be dodged (fixed)

The account limit was keyed on the lowercased input, while the database collation
matches `alicé` or a fullwidth `ａlice` to `alice`, so each spelling had fresh limits.
Per-address limits used the full IPv6 address. Proof by test for the throttle; the
collation behaviour is documented MariaDB behaviour.

Fix (`src/Auth/AccountService.php`, `src/Support/IpAddress.php`, `src/Http/Request.php`):
anything outside the registration rule (`[a-z0-9_]{3,24}` after trimming and
lowercasing) is refused before lookup or throttling, and every per-address limit groups
IPv6 addresses by /64.

### 7. A co-mirror could replay a third server's update (fixed)

Server-to-server signatures did not name the receiver, and the origin of a group sends
each mirror the same body apart from the Welcomes. A peer with a member in the group
could pass its own copy on to another mirror before the origin's arrived; that mirror
then applied the wrong Welcomes and treated the real update as already seen. By reading.
The first review had noted the missing receiver but found no harmful handler.

Fix: the signed message now includes the receiving host, which the receiver checks
against its own name. Old signatures are refused; there were no deployed peers to stay
compatible with.

### 8. Concurrent requests could fill the delivery-key slots (fixed)

The per-account limit on delivery-key candidates was checked, the key stored, and the
limit counted afterwards, so parallel requests from one account could take all four
slots of an epoch. The per-peer limit had the same pattern.

Fix (`src/Support/RateLimiter.php`): a slot is reserved atomically before the key is
stored and given back if storing fails.

### 9. Peer answers had no size cap (fixed)

Peer answers were read whole into memory for up to eight seconds, and outbox delivery
ran inside local users' requests. Fix (`src/Federation/CurlTransport.php`,
`src/Federation/OutboxDelivery.php`): answers are capped at 4 MiB whether or not the
peer announces a length, and delivery from a user request stops starting new sends after
1.5 seconds and releases what it claimed.

### 10. No limit on forwarded messages (fixed, exposure documented)

The origin fanned out every message a peer forwarded, with no limit. It now accepts at
most 300 per 10 seconds from each peer per conversation. Mirrors hold each epoch's
delivery keys, so a mirror server can still post sealed rows members cannot decrypt; the
protocol documentation said it could not, and now says it can.

### 11. A GET request deleted device-sync data (fixed)

`GET /api/devices/{device}/sync` handed out and deleted the pending blobs, outside the
CSRF check, so another site could make a signed-in browser throw away history meant for
a new device. Taking history is now a POST behind the CSRF check.

### 12. A stolen session could act for other devices (fixed)

Re-registering an existing device needed no recent sign-in and could change its label,
and any session of the account could acknowledge another device's Welcomes or take its
sync blobs. A session now acts for a device only after registering or naming it with a
password or passkey proved in the last five minutes; otherwise the browser asks for the
password. Re-registering without that proof keeps the stored label.

### Informational

The PHP event stream fallback checked the session only when it connected, so a revoked
session kept receiving events for up to 25 seconds. It now rechecks at each heartbeat.

## Documentation corrected

SECURITY.md rows that overstated protection were rewritten in the fixes above: a member
adding a device under someone else's name, a channel member posting as admin, the stale
MLS rows for forged messages and former members, another server lying about its users'
keys, a server hiding log entries, and online password guessing. PROTOCOL.md section 9
no longer claims that a replayed request is refused everywhere or that a mirror cannot
inject messages.

## Checked and found sound

The first review's fixes 4, 8, 10, 11 and 13 held. Membership is checked on every route
taking a conversation id, and removed members and revoked devices get 404. Commit epochs
are compared and swapped under a row lock. Federation request signing, the clock window,
the nonce cache and key pinning held, as did scoping of events, forwards and revocations
to the origin. In the MLS core, adds, updates and update paths are all admission-checked
and the store is rolled back on refusal; no input-reachable panics were found in
`mls.rs` (since split into `core/src/mls/`), `pq_seal.rs` or `wasm.rs`. The post-quantum seal binds its purpose into the HPKE
info, checks lengths before indexing and has no classical fallback when sealing. Backup
and sync-blob downgrade attempts are refused, and the suite policy cannot be rolled back.
