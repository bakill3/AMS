# Progress log

Newest first. Each entry says what was built, how it was verified, and what it
did not do. ROADMAP.md has the status of every roadmap item.

## 2026-12-03: v3 conversations move onto MLS

**Built.** A v3 conversation can be upgraded in place. The browser builds a
fresh MLS group with every device of every member, posts the founding commit to
`POST /api/mls/conversations/{id}/migrate`, and the server flips the protocol,
records how many epochs were v3 and opens the next epoch for the group. The v3
epochs and their sealed keys stay, so the history keeps decrypting; the client
accepts a v3 envelope in an MLS conversation only for those epochs. The server
refuses the move while any member has no device (they would lose the
conversation) and refuses v3 sends and rotations afterwards. A button in the v3
key panel does it.

**Verified.** `tests/Integration/MlsMigrationTest.php` (two tests: the full move
with two v3 epochs of history, the refusals for a missing device, a stale epoch,
a second migration, v3 traffic after the move, and an outsider). The v3 browser
scenario has a new step: Alice upgrades her chat with Bob, both still read the
old history without a downgrade flag, Bob joins through his Welcome and
messages in both directions go over MLS, and a hand-made v3 send is refused
with 422. Locally: PHPUnit 76 tests, PHPStan clean, both browser scenarios.

**Found on the way.** A member who received the founding commit before the
conversation refresh refused it as a downgrade and cached that verdict. Fixed
by publishing `conversation.updated` first and by judging refused rows again
when a conversation changes protocol.

**Not done.** Old rows are not re-encrypted, so the pre-migration history keeps
its v3 properties and the sender names already stored on it. A member's device
that is offline during the move gets its Welcome when it comes back, like any
other add; a device that has never signed in blocks the move.

## 2026-12-03: SBOM in CI

**Built.** A `sbom` job runs Syft over the repository and publishes a CycloneDX
JSON bill of materials as a workflow artifact. It covers Composer, Cargo and
the browser-test npm packages (that lock file is generated in the job, since
it is not committed). The job fails if the document lists fewer than fifty
components, which would mean a lock file was not picked up.

**Not done.** Nothing signs the SBOM or a release. The committed wasm module
is not checked against the Rust source: rebuilding it locally gave identical
JavaScript glue but a wasm binary that differs from the committed one by a few
hundred bytes, so a byte comparison in CI would fail until the toolchain is
pinned and the build made reproducible.

## 2026-12-03: Crypto inspector upgrade

**Built.** The group inspector now checks every leaf against the transparency
log: the leaf's Ed25519 signature key must match the device binding the log
holds for that account, and a leaf with no binding, or a different key, is
flagged in red. The cipher view used to assume a v3 envelope and would show
garbage for MLS rows; it now shows the row as the server stores it (no sender,
the sealed tag) and the credential that decrypted it. Sealed epochs show a hash
of the delivery key so two members can compare.

**Verified.** The MLS browser scenario waits for the log cross-check on every
leaf and fails if any leaf is unlogged. 17 steps pass locally.

## 2026-12-03: Tor hidden service

**Built.** A `tor` compose profile runs Tor next to Caddy and publishes the
whole front door as a v3 onion service, keys in a named volume. With
`ONION_ADDRESS` set, every clear-web response carries `Onion-Location`, which
Tor Browser turns into an offer to switch. The chat footer shows an onion badge
when the page came in over the onion origin. `docs/TOR.md` explains what this
changes (the poster's network address is no longer visible to the server) and
what it does not (timing, and passkeys stay bound to the host they were made on).

**Verified.** Unit test for the header logic: clear-web host gets the onion URL
for the same path, onion host gets nothing, blank or non-onion values get
nothing. PHPStan clean. The compose file validates with the profile. The tor
container itself was not started in this session, since Docker Desktop was not
running on the development machine; the torrc follows the standard v3 service
configuration and nothing else in the stack changes.

**Not done.** No relay independent of Tor, and no traffic shaping.

## 2026-12-03: A second entropy provider, failover and health

**Built.** `FailoverSource` tries the configured providers in order, puts a
provider that failed on a cooldown so one outage does not slow every refill,
and keeps per-provider health in Redis for the entropy inspector. The ANU
Quantum Numbers API is the second provider. It does not sign its responses,
so its bytes are queued raw, mixed into a key together with the browser's own
randomness, never written to the public ledger, and the key is labelled as
mixed but unverified rather than verified. The inspector lists each provider
with its state and counts keys from signed, unsigned and local randomness
separately.

**Verified.** Unit tests for the failover order, the cooldown, the health
rows, and ANU payload checks with a scripted transport. PHPStan level 8 clean.
No live ANU key was used; the ANU path is tested against the documented
response shape only, and the roadmap marks it as such.

**Not done.** No hardware RNG provider. The random.org key in `.env` is
still whatever the operator set; the live path was not exercised in this
session.

## 2026-12-03: One Welcome per commit, not one per device

**Built.** The client used to post the same MLS Welcome once for every device it
added. A post-quantum Welcome is large, and the demo accounts on the local
database had collected dozens of devices from past browser runs, so creating a
group became a request of several megabytes and the web server refused it. The
create and commit endpoints now take the Welcome once plus the list of device
rows it is for; the server fans it out. CI never saw the failure because it
starts from an empty database.

**Verified.** Both browser scenarios pass locally again against the accumulated
development database. PHPUnit and PHPStan unchanged.

## 2026-12-03: Private contact discovery

**Built.** The server-side name search is gone. The search box matches people
you already share a conversation with in the browser, and for a full username
it hashes `ams:discover:v1:<name>` and asks for everyone in the first byte's
bucket (one of 256), then picks the match locally. The bucket is a stored
generated column on `users`, so the lookup is an index read, and the answer
carries no presence so the caller cannot see which bystanders are online.
Buckets are cached in the tab for thirty seconds.

**Verified.** PHPUnit 68 tests, with a new one checking that the database, PHP
and the hash agree on the bucket, that the caller is excluded, that everyone
returned is in the requested bucket and that another bucket does not contain
the target. PHPStan level 8 clean. The MLS browser scenario gained a step that
records every request to the users API while Alice looks up Carol and fails if
any URL is not a bucket query or contains the name. Both browser scenarios pass.

**Not done.** k-anonymity is only as good as k. With the demo's handful of
users, a bucket usually holds one name and the server can guess. Private set
intersection would fix that and is not built.

## 2026-12-03: Sealed sender for MLS groups

**Built.** An application message in an MLS group is now posted with no session
at all: no cookie, no CSRF token, no device id. The row the server stores has a
null sender and device, so the server knows which group got a message and when,
not who wrote it. Membership is proved with an HMAC over the blob under a
32-byte key every member exports from the group epoch (RFC 9420 exporter, label
`ams:sealed-sender:v1`); the first sender in an epoch registers it through an
authenticated endpoint, a differing value is refused, and the key dies with the
epoch. The tag is unique per conversation, so a captured blob cannot be posted
twice. Recipients take the sender from the MLS credential, which the group
already authenticates, and the UI shows the name from that; someone who has left
keeps their name but has no account to click. Own messages are matched by tag,
so a stream event arriving before the POST reply still renders as sent.
Commits keep their session because the server maintains the device ledger from
them. The inspector drawer says whether the current epoch is sealed.

**Verified.** PHPUnit 67 tests / 2,586 assertions on `ams_test`, with a new
test covering key registration (first wins, conflict refused, outsider 404,
wrong epoch 409), tag checks (random tag, tag over another blob, tag for another
group, epoch without a key), replay refusal and the loss of the key at the next
commit. PHPStan level 8 clean. The MLS browser scenario gained a step that reads
the stored rows back (no sender, no device, tag present), checks that Bob still
sees Alice's name, and replays a blob and posts a bad tag without a cookie
(409 and 403). All 16 steps pass; the v3 scenario still passes.

**Not done.** The poster's IP address still reaches the server, so a group
whose members sit on different networks leaks the sender that way; a relay or
Tor is the fix and is on the roadmap. v3 conversations still name their sender.
The sealed endpoint is rate limited per group and per address, which is coarser
than per user; a flood from inside a group is throttled, not attributed.

## 2026-12-03: Witness gossip and client quorum

**Built.** Witnesses now cross-check each other: on every pass a witness reads the
other witnesses' cosignatures from the head endpoint, verifies each one with the
peer's own key, recomputes its root at the peer's size and stops with an alarm if
the roots differ. The head and audit endpoints list the trusted witness keys; the
client pins that set next to the log key, reports a pinned witness that
disappears, and demands a majority of pinned witnesses with a valid cosignature
and a consistency proof to the current head before the trust bar says the keys
are verified. The bar reads `K/N witnesses`; the public transparency page lists
every trusted witness, cosigned or not, and the quorum it would take.

**Verified.** PHPUnit 66 tests / 2,560 assertions on `ams_test`, including a
new test where two witnesses confirm each other through the log, an unsigned
claim is ignored, and a correctly signed claim for a different root raises the
alarm. PHPStan level 8 clean. Both browser scenarios pass locally (15 and 16
steps) against a server with one configured witness that had just cosigned the
live head.

**Not done.** With a single witness the quorum is one, so this only means
something once a second party runs `bin/ams transparency:witness` against the
deployment. Gossip goes through the server; a witness-to-witness channel that
the server cannot withhold is not built.

## 2026-12-03: Protocol pinning, cryptographic revocation, device sync

**Built.** A conversation is pinned to its protocol: the server refuses v3
envelopes in MLS conversations and MLS envelopes in v3 ones, refuses to create
a v3 conversation when every participant has an MLS device, and the client
refuses to decode an envelope of the wrong version (`downgrade` status). The
server keeps a ledger of which devices sit in each MLS group
(`conversation_devices`); revoking a device, or leaving a group, marks every
group it is in as needing a commit, sends are refused until a member removes
the leaf, and the next sender does that on its own. Revocations are logged in
the transparency log and a revoked id can never be re-registered. A new device
of an account is added to every group by the owner's open session, which then
seals the plaintexts it has opened to the account's X25519 key and routes them
through the server (`device_sync`); the new device opens them with its identity
key. Epoch advance, welcomes and the commit row now land in one transaction.
The key drawer for MLS conversations shows the ciphersuite, the epoch, a
fingerprint exported from the epoch secret, every leaf in the tree and which
ones are stale. CI fixes: `composer audit --locked` (the job had no vendor
directory), and the v3 browser scenario tolerates an empty entropy ledger and a
database where Dave is already a member.

**Investigated.** Post-quantum authentication: `docs/PQ-AUTH.md`. The six
RustSEC ignores were each traced with `cargo tree -i`; the reasons in
`core/.cargo/audit.toml` now say which build reaches each crate and why the
only fix (openmls 0.10 release candidates) is a migration of the PQ suite
rather than an update.

**Verified.** PHPUnit 65 tests / 2,555 assertions on a separate `ams_test`
database (13 of them are the new `AdversarialTest`: forged bindings, replayed
and skipped counters, concurrent and stale commits, revoked devices on every
endpoint, downgrade in both directions, claim races, bad cosignatures).
PHPStan level 8 clean. Rust 6/6. Both browser scenarios green locally: the
MLS one now runs 15 steps including a second device of Alice joining and
reading history, its revocation blocking Bob until his client commits the leaf
out, and an injected v3 envelope refused with 422.

**Not done.** A device added while no other session of the account is open
starts from the epoch it joins; there is no server-side encrypted backup. The
CI run for this push has not been observed yet. Olm pairwise sessions stay
unwired; ROADMAP.md records why two-member MLS groups were kept.

## 2026-12-02: Browser scenarios and advisories in CI

**Built.** The two Playwright scripts moved into `tests/browser/` with the
server URL and browser binary taken from the environment, and a CI job runs
them against the Docker stack and uploads the screenshots. A second job runs
`composer audit`, `cargo audit` and `npm audit`.

**Verified.** Both scripts pass from the repo location against the local
server (16 and 10 steps). composer and npm report nothing. cargo audit found
six advisories in the lockfile; after reading the dependency tree for each,
all six are ignored in `core/.cargo/audit.toml` with the reason written next
to the id. Three of them are crates that are in the lockfile but not in our
build (sqlite storage, libcrux KEM and DRBG), one is crypto-bigint behind
P-256 suites we never select, one is the AVX-512 bug in curve25519-dalek 4,
which wasm cannot reach. The sixth is an unmaintained proc-macro crate with
no fix. The CI run itself has not happened yet; the jobs were written here
and checked locally only.

## 2026-12-02: Hybrid post-quantum MLS

**Built.** The core switched its MLS ciphersuite to
`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`: HPKE with the X-Wing KEM
(ML-KEM-768 and X25519 combined), as specified in draft-ietf-mls-pq-ciphersuites
and implemented by OpenMLS's RustCrypto provider behind the
`draft-ietf-mls-pq-ciphersuites` feature. No crypto was written for this; the
change is a constant, a feature flag and the handling of the transition. The
core now reports its suite and can read the suite of a KeyPackage. A device
that comes back after the change republishes its key packages (the server
discards the old unclaimed ones); when claiming packages, the client skips
any from the old suite so an add never fails on a stale device. Groups
created earlier keep the classical suite; OpenMLS stores it with the group.

**Verified.** Rust tests assert the suite of new groups and key packages; the
MLS browser scenario (three tabs, group, both directions, reopen) passes on
the new suite; PHPUnit 52 / 2,440; PHPStan clean. The wasm module grew from
3.4 to 3.7 MB.

**Not done.** Signatures and credentials are still Ed25519, so a quantum
adversary could impersonate but not read. The v3 epoch keys are sealed with
X25519 only. The draft ciphersuite number may change before the RFC; a group
made now would then need migrating.

## 2026-12-02: Transparency witnesses

**Built.** A witness is a process that holds its own copy of every leaf hash of
the log. Each round it fetches the signed head and the entries it has not seen,
checks every entry against its leaf hash, recomputes the root and compares. A
match gets an Ed25519 cosignature over `ams:witness:v1:{size}:{root}`, posted
to `/api/transparency/cosign`. The server only stores cosignatures from keys in
`TRANSPARENCY_WITNESSES`, and only after checking the root is real and the
signature verifies. `/api/transparency/head` and the audit endpoint return the
newest cosignature per witness with a consistency proof to the current head;
the browser verifies both and counts the witnesses in the trust bar. A root that
does not extend the witness's prefix, a shrinking log or a changed log key makes
the witness exit with an alarm instead of cosigning.

**Verified.** 4 integration tests (cosign and proof round trip, state file
round trip, untrusted and false cosignatures refused, alarm on split view and on
a shrinking log). Run against the local server: the witness cosigned size 516,
the log then grew to 523 through the browser scenario, and Bob's client verified
the proof from 516 to 523 and showed "1 witness". PHPUnit 52 tests / 2,440
assertions, PHPStan level 8, both browser scenarios green.

**Not done.** Witnesses do not talk to each other, so a server could show
different views to different witnesses as long as each is self-consistent;
clients would notice only if they compare witness sets. Nobody runs a witness
for this project; the command exists so someone can.

## 2026-12-02: MLS conversations in the app, devices in the log

**Built.** Three tables (`devices`, `device_key_packages`, `mls_welcomes`),
a delivery service and nine endpoints. A device is registered with an MLS
signature key signed by the account's Ed25519 key, and that binding goes into
the transparency log as a `device` entry. The browser (`mls.js`) publishes
key packages, claims one per device of each recipient, builds the group in the
wasm module, and posts the commit plus Welcomes. The server stores MLS messages
as opaque blobs (`version=4`, kind message/commit/proposal), orders commits
by epoch and fans out Welcomes to the invited devices. The group state lives in
sessionStorage, encrypted under a key derived from the identity. New chats try
MLS first and fall back to v3 when a recipient has no device.

**Verified.** 4 integration tests on the delivery service (binding signature,
membership commits, ordering, revoked device rejected); PHPUnit 48 tests / 2,426
assertions; PHPStan level 8; 13/13 smoke checks; two Playwright scenarios run
against the real app with Chrome: the v3 flow (17 steps) and an MLS flow where
three tabs register devices, Alice creates a group, Bob and Carol join from the
Welcome, messages decrypt both ways, the server holds ciphertext only and all
three agree on the epoch.

**Not done.** No device list or revoke button in the UI. Direct chats use a
two-member MLS group rather than pairwise Olm. Closing the tab forgets the
device, so a returning user is a new device and cannot read earlier MLS
messages. Key packages do not expire.

## 2026-12-02: Rust core with Olm, Megolm and MLS

**Built.** `core/` is a Rust crate, `ams-core`, that wraps two reviewed
libraries: vodozemac 0.12 (Olm, the Double Ratchet used by Matrix, plus Megolm
sender keys) and OpenMLS 0.9 (RFC 9420). The wrapper adds no protocol logic. It
chooses which primitive to use for what, encrypts snapshots for local storage,
and exposes the same API natively and through wasm-bindgen. The compiled module
is checked in under `public/assets/core/`.

**Verified.** `cargo test`: 6 tests. They check an Olm round trip with
out-of-order delivery and replay rejection; that a stolen session snapshot
cannot decrypt earlier messages (forward secrecy) nor later ones after the
honest side ratchets (post-compromise security); Ed25519 signing; Megolm
fan-out where a late joiner cannot read earlier indices; the full MLS lifecycle
(create, add, message both ways, replay refused, second add by a non-creator,
remove, self-update changes exported secrets, snapshot and restore); and that a
non-member's forged commit is refused. A Node script exercised every exported
wasm class end to end.

**Not done.** The PHP app still speaks protocol v3 (epoch keys sealed with
`crypto_box_seal`). Nothing in the browser calls the wasm module yet. The wasm
binary is 3.4 MB because OpenMLS's rust-crypto backend compiles every
ciphersuite; trimming it is on the list.

**Decision: no interim hash ratchet.** A symmetric hash ratchet inside the v3
epoch model would have given per-message forward secrecy quickly, but it would
be a custom construction and would be replaced by Olm within the same roadmap.
Olm is the ratchet; the work goes into wiring it in, not into a stopgap.

## 2026-12-02: Protocol v3, signed counters

**Built.** Each message carries the sender's position in the epoch, bound into
the AEAD associated data and the Ed25519 signature. The server accepts only the
next counter (409 otherwise); a unique key on (conversation, epoch, sender,
counter) makes that race-proof. Recipients flag a repeated counter as a replay
and a jump as "N missing". Old v2 envelopes still open. `bin/ams migrate`
backfills counters on an existing database.

**Verified.** 44 PHPUnit tests / 2,387 assertions, PHPStan level 8, 13/13 HTTP
smoke checks, schema upgrade tested on a v2-shaped table.

**Not done.** Counters detect a dropped message; they cannot prevent one.

## Environment notes

- No random.org API key is present. The app runs with local-only keys and an
  empty ledger. Signature verification of random.org receipts is tested with
  fixtures in `tests/Unit/Entropy`; live-provider validation is outstanding.
- Docker is unavailable on the development machine (WSL broken). The PHP suite
  runs against portable MariaDB 11.4 and Redis 7 binaries. CI runs the Docker
  stack.
- Rust 1.100 with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli`
  0.2.130.
