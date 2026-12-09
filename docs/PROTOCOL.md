# AMS protocol

This document specifies what AMS clients and the server exchange. The reference
implementations are [`src/Crypto/Protocol.php`](../src/Crypto/Protocol.php) (PHP, used for
verification, seeding and tests) and [`public/assets/crypto.js`](../public/assets/crypto.js)
(browser). Both are built on libsodium and are byte-for-byte compatible.

Notation: `‖` is concatenation, strings are UTF-8, `b64` is standard base64.

## 1. Accounts (zero-knowledge)

On registration the browser:

1. Draws a 16-byte `salt` and stretches the password:
   `out = Argon2id13(password, salt, ops = 2, mem = 64 MiB, len = 64)`.
2. Splits `out` into `auth_key = out[0..32]` and `unlock_key = out[32..64]`.
3. Generates an X25519 key pair (`crypto_box_keypair`) and an Ed25519 key pair (`crypto_sign_keypair`).
4. Encrypts the secret keys:
   `identity = nonce₂₄ ‖ XChaCha20-Poly1305(box_sk ‖ sign_sk, ad = "ams:identity:v2:{username}", unlock_key)`.
5. Sends `username, auth_key, salt, ops, mem, box_pk, sign_pk, identity`.

The server stores `Argon2id(b64(auth_key))`, the public keys and the encrypted identity.
It never receives the password or `unlock_key`, so it cannot open the identity.

Login: `GET /api/auth/params?username=` returns `salt, ops, mem`. For unknown usernames the
server returns a stable decoy salt (`BLAKE2b(master, "decoy-salt:" ‖ username)`), so the
endpoint does not reveal which accounts exist. The browser derives `auth_key`, posts it
to `POST /login`, receives the encrypted identity and opens it locally with
`unlock_key`. A username that registration could not have produced (once trimmed and
lowercased, anything but 3 to 24 ASCII letters, digits and underscores) gets the
wrong-password answer before it is looked up or counted. Wrong passwords are counted per account and address, per
address and per account; an IPv6 address counts as its /64 ([SECURITY.md](../SECURITY.md)
has the limits).

The unlocked identity lives only in the tab's `sessionStorage`.

**Recovery.** A user may create a recovery code: 32 random bytes shown once as 16 groups
of 4 hex characters. The browser derives

```
recovery_auth = BLAKE2b-256("ams:recovery-auth:v1:" ‖ code)
recovery_wrap = BLAKE2b-256("ams:recovery-wrap:v1:" ‖ code)
wrapped       = nonce₂₄ ‖ XChaCha20-Poly1305(box_sk ‖ sign_sk, ad = "ams:recovery:v1:{username}", recovery_wrap)
```

and stores `SHA-256(recovery_auth)` and `wrapped` on the server (`POST /api/account/recovery`,
one per account; posting again replaces it, `/api/account/recovery/delete` removes it). To
recover, the browser posts `username, recovery_auth` to `/recover/start` and receives
`wrapped`; unknown users, accounts without a code and wrong codes get the same answer.
The browser opens the identity, derives keys for a new password as at registration, and
posts them with `recovery_auth` again to `/recover/finish`, which replaces `auth_hash`,
the KDF parameters and `identity`, ends every session of the account and signs this
browser in. The two
endpoints share a limit of 10 requests per 5 minutes per address. The public keys, the
log entries, every device and every passkey are untouched, so the safety number does not
change and no conversation is re-keyed. The server never holds the code
or `recovery_wrap`; whoever holds the code holds the account.

### Finding people

There is no server-side name search. People you already share a conversation with are
matched in the browser. To find someone new you type their full username; the browser
computes

```
bucket = SHA-256("ams:discover:v1:" ‖ username)[0]          (one of 256)
```

and asks `GET /api/users/discover?bucket=N`. The server answers with every account in
that bucket (public keys and names, up to 200) and the browser picks the match. The
server learns that someone in the bucket was looked up, not which one, and nothing at
all about typos or names that do not exist. The bucket is a stored generated column,
so the lookup is an index read.

This is k-anonymity, and k depends on how many accounts the deployment has: with a
few hundred users most buckets hold one or two names, and the protection is thin. It
removes the free-text query, which is what leaked most. A private set intersection
protocol would do better and is not built.

### Passkeys

WebAuthn credentials are discoverable and require user verification. When the
authenticator supports the PRF extension, the browser evaluates PRF on a fixed salt and
stores a second copy of the identity:
`identity_pk = nonce ‖ XChaCha20-Poly1305(box_sk ‖ sign_sk, ad = "ams:identity-passkey:v2:{username}", BLAKE2b-256(prf, key = "ams:prf-wrap:v2"))`.
Signing in with that passkey both authenticates and unlocks the keys.

## 2. Entropy: signed atmospheric noise

The server fetches batches from random.org's Signed API:

```json
{ "method": "generateSignedBlobs",
  "params": { "n": 1, "size": 8192, "format": "base64",
              "userData": { "app": "AMS", "purpose": "conversation key seeds", "chunk_bytes": 32 } } }
```

Each response carries a `random` object (data, `serialNumber`, `completionTime`, the
`userData` commitment, ...) and `signature` = RSA-4096 PKCS#1 v1.5 over SHA-512 of the
`random` object serialised as JSON without escaped slashes (identical to
`JSON.stringify` output). Every batch is stored verbatim in the public ledger
(`GET /api/ledger`, `/ledger`). Its 1024 bytes are split into 32 chunks of 32 bytes,
queued in Redis and handed out exactly once.

A **draw** (`POST /api/entropy/draw`) returns `{draw_id, source, serial, index, random, signature}`.
The browser **must**:

1. Verify `signature` over `random` with random.org's pinned public key
   (certificate SHA-256 `A2:F2:16:42:…:B7:20:33:51`, from `https://api.random.org/server.crt`).
2. Check `random.method == "generateSignedBlobs"`, `random.userData.app == "AMS"` and `random.serialNumber == serial`.
3. Take `noise = base64decode(random.data[0])[32·index .. 32·index + 32]`.

If random.org is unavailable the draw has `source = "local"` and no noise.

**Other providers.** A deployment may configure the ANU Quantum Numbers API as a
second provider. The server tries providers in order (signed first) and rests a failed
one for a few minutes. ANU does not sign, so its bytes are handed to the browser raw
(`verifiable: false`), mixed into the key with local randomness, and never enter the
ledger. The epoch records `anu-qrng` as its source and the client labels the key as
mixed but not verified. Verification claims are made only for random.org batches.

## 3. Conversation keys and epochs

```
key = BLAKE2b-256("ams:key-mix:v2\0" ‖ noise ‖ random_bytes(32))
```

The 32 local bytes never leave the creator's browser, so knowing the noise (it is
public) reveals nothing about the key. The key is sealed separately to every member:
`sealed = crypto_box_seal(key, member.box_pk)` (X25519 + XSalsa20-Poly1305).

Before sealing, the client verifies each recipient's keys against the transparency log
(§6) and refuses to encrypt to keys that are not in it.

A key is valid for one **epoch**. A new epoch (`POST /api/conversations/{id}/epochs`) is
started:

- when someone joins: newcomers only receive the new key, so they cannot read history;
- when someone leaves: the server sets `rotation_required` and rejects new messages until
  a remaining member rotates to a key the leaver never had;
- on schedule (every 500 messages or 7 days by default) and on demand.

The server checks that a rotation seals the key to *exactly* the current members and
records the draw (serial, chunk) that seeded the epoch.

## 4. Messages

```
payload    = JSON {v: 2, id, ts, text, att?: [{id, name, type, size, epoch}]}
padded     = payload ‖ 0x80 ‖ 0x00…   (ISO/IEC 7816-4, to 256 / 1024 / 4096 / 16384 / 65536 bytes)
counter    = 1, 2, 3… per (conversation, epoch, sender)
ad         = "ams:msg:v3:{conversation_id}:{epoch}:{sender_id}:{counter}"
ciphertext = XChaCha20-Poly1305(padded, ad, nonce₂₄, key)
signature  = Ed25519.sign(sender.sign_sk, "ams:sig:v3:{conversation_id}:{epoch}:{sender_id}:{counter}:" ‖ nonce ‖ ciphertext)
```

`id` is 8 random bytes in hex chosen by the sender; it is how other payloads refer to
this one. A payload may also carry one of:

```
reply: {id, who, text}      quotes payload `id`; `who` and a 140-char excerpt let the
                            reply render where the original is not loaded
react: {to, emoji, on}      adds (on: true) or removes (on: false) one of six emoji on
                            payload `to`; the newest row per (emoji, sender) wins
edit:  {of}                 with `text`: replaces the text of payload `of`
del:   {of}                 removes the text and attachments of payload `of`
timer: {seconds}            from now, this sender's messages disappear after `seconds`
                            (0 turns it off); shown as a notice, applied by everyone
expires: <unix ms>          this message is dropped by every device at that time
fwd:   {who}                this text was forwarded; `who` names its original sender
poll:  {q, options, multi}  with `text` = q: a poll of 2 to 10 distinct options
vote:  {of, choices}        the sender's ballot on poll `of` (option indexes; empty
                            takes the vote back); the newest ballot per sender wins
pin:   {of, on}             pins (on: true) or unpins payload `of` for everyone; the
                            newest change wins
```

A device drops an expired message from its thread, its decode cache and the plaintext
it kept for MLS history, and never shows one whose time already passed when it
arrived. The ciphertext row stays on the server. In an MLS conversation the message
key that opened it was deleted on first use, so the row cannot be opened again by any
device; in a v3 conversation a member who still holds the epoch key could. `@name`
tokens that match a member are rendered as mentions; nothing about them leaves the
payload.

`react`, `edit`, `del`, `vote` and `pin` payloads are control payloads: a client applies them to the
message they name and never shows them as messages. An edit or deletion is honoured only
when its sender is the sender of the original, as established by the signature (v3) or
the credential or sealed-sender tag (MLS); a reaction, vote or pin is honoured from any
member. A ballot with an index out of range, a repeated index, or several choices on a
single-answer poll is ignored, so a member can neither stuff a poll nor vote twice; the
tally is computed by each device from the ballots it decrypted. The
server stores each as one more padded row and cannot tell a reaction from a message.
Deleting cannot reach a copy another device already decrypted, and the attachment's
ciphertext stays on the server until the conversation is deleted.

**Threads** are a view over replies, not a new payload: a message that replies to
nothing is a root, and every reply whose chain of `reply.id` leads back to it belongs to
its thread (the chain is followed at most 64 steps). Replying in the thread panel quotes
the newest message in the thread, so older clients see ordinary quoted replies.

**Scheduled messages** never reach the server early. The browser keeps them in a queue
encrypted under a key derived from the identity (domain `ams:scheduled:v1:`), and the
tab sends each one as an ordinary message when its time comes; a Web Lock keeps two tabs
from sending the same item. The cost is that nothing is sent while every tab of the
account is closed: a message due then goes out the next time a tab is open.

**Search** runs in the browser over messages this device has decrypted: the threads open
in the tab and the plaintext kept for MLS history (§8), which stays encrypted at rest and
is decrypted entry by entry in memory while searching. The query is never sent. Typing a
single word in the same box still runs contact discovery for that word, which sends one
of 256 hash buckets ("Finding people", §1), never the word itself.

The server verifies the signature against the sender's registered Ed25519 key and
rejects anything else, then stores and relays `{version, counter, nonce, ciphertext,
signature}`. Recipients verify the signature again before decrypting. The associated
data and the signed prefix bind every message to its conversation, epoch and sender,
so it cannot be replayed elsewhere or re-attributed.

The counter is the sender's position within the epoch. The server accepts a message
only if its counter is exactly one more than the sender's last one in that epoch
(`409` otherwise), and a unique key on `(conversation, epoch, sender, counter)` makes
that hold even when two tabs race. Because the counter sits inside the associated data
and the signed bytes, the server cannot change it. A recipient that sees the same
counter twice is looking at a replay; one that sees a jump knows a message was
withheld. Both are shown with a warning rather than hidden.

Envelopes written before the counter existed are stored as `version = 2` and still
verify and decrypt with the old `ams:msg:v2` / `ams:sig:v2` strings. A v2 envelope
cannot pass as v3 or the other way round, since the version is part of the string.

## 5. Attachments

```
blob = nonce₂₄ ‖ XChaCha20-Poly1305(file, ad = "ams:file:v2:{conversation_id}:{epoch}:{file_id}", key)
```

`file_id` is 16 random bytes (hex), chosen by the client. The server stores the blob and
only serves it to conversation members. File names and types travel inside the
encrypted message payload.

In a v3 conversation `key` is the epoch key. An MLS conversation has no epoch key
outside the group state, so the sender draws a fresh 32-byte key per file and puts it in
the attachment entry of the payload as `k` (base64). The payload is an MLS application
message, so only current members read the key and the group authenticates it. A
recipient uses `k` only in an MLS conversation; files sent before a conversation moved to
MLS carry none and still open with their v3 epoch key.

```
att: [{ id, name, type, size, epoch, k?, dur? }]
```

Voice messages are attachments of type `audio/webm`, `audio/ogg` or `audio/mp4`,
recorded in the browser with `MediaRecorder`, with `dur` (seconds, at most 300) for
display. They are encrypted and stored exactly like any other file.

**Large files** (MLS conversations, over 1 MiB, up to 2 GiB) are split into 1 MiB
chunks, and each chunk is sealed on its own under the file's key `k`:

```
chunk_i = nonce₂₄ ‖ XChaCha20-Poly1305(part_i, ad = "ams:file-chunk:v1:{conversation_id}:{file_id}:{i}/{n}", k)
```

Because the index and the chunk count are in the associated data, the server cannot
swap, reorder, drop or truncate chunks: any change makes a chunk fail to open. The
upload is resumable. The client registers the file and its chunk count
(`POST /api/conversations/{id}/uploads`), sends the chunks in any order
(`POST /api/uploads/{file_id}/chunks/{i}`), and asks the server to mark it complete. A
chunk is accepted only if it is full size, or, for the last chunk, no larger than full
size. Nothing is served to members until every chunk has arrived. To resume, the client
registers the same file again; the server answers with the chunks it already holds, and
only the missing ones are sent. The browser keeps `k`, the file id and the chunk count
in localStorage, encrypted under a key derived from the identity, but not the file. To
resume, the user picks the file again; it must match the recorded size and modification
time, and the same key re-seals the missing chunks. An
account may have three unfinished uploads at once. One left unfinished for a day is
deleted. The attachment entry carries `chunks: n`, and recipients fetch
`/api/attachments/{file_id}/chunks/{i}` and open each chunk as it arrives.

The server learns the file's size to within 1 MiB, as it learns any attachment's size,
and it learns when each chunk arrived.

## 6. Key transparency

Every key binding is appended to a Merkle log (RFC 9162):

```
payload   = JSON {v: 1, type: "identity", user_id, username, box_public, sign_public, logged_at}
leaf      = SHA-256(0x00 ‖ payload)
node      = SHA-256(0x01 ‖ left ‖ right)
tree head = {tree_size, root_hash, timestamp, signature = Ed25519(log_sk, "ams:sth:v1:{size}:{root}:{timestamp}")}
```

The log has three entry types: `identity` (above), `device` and `device-revoked`
(§8). Clients and servers compare the type strictly and treat an entry of any other type
as a problem: the browser's audit reports it and never reads it as an identity key, and a
server checking another server's log refuses the lookup.

`GET /api/transparency/audit?from=N&users=…` returns, in one consistent snapshot, the
signed head, a consistency proof from size `N`, and inclusion proofs for the requested
users. Clients:

1. verify the head signature and pin the log key on first use;
2. remember the last verified `(size, root)` and require a valid consistency proof to any
   newer head, so the log can only grow;
3. verify inclusion of every key they encrypt to;
4. check every log entry for their *own* account matches their keys, which detects a
   server that tries to register a key on their behalf;
5. scan the whole log for entries about themselves (below), because the server chooses
   which entries step 4 sees.

**Full-log self-audit.** The audit response lists the entries the server says belong to
each user, so a server could leave a device binding or a revocation out of the owner's
answer while showing it to everyone else. The browser therefore also reads every leaf,
in index order, with `GET /api/transparency/leaves?start=A&end=B[&tree_size=N]` (signed
in, at most 500 leaves per request, 120 requests a minute per account). It keeps a
compact range of the tree (the roots of the perfect subtrees covering `[0, size)`, the
incremental form of the RFC 9162 tree hash used by Certificate Transparency monitors)
and, when it reaches the signed head, requires the root it rebuilt to equal the head's
root. A run that stops early asks for `tree_size` on its last page and checks the
returned RFC 9162 consistency proof from its rebuilt root to the head. Leaving out,
adding, reordering or editing a leaf changes the root, so the scan fails instead of
passing silently.

Every leaf whose `user_id` is the user's, or whose `username` is theirs, is kept and
checked: an identity key other than the one the browser holds, a device key that
changes for the same device id, a different key for this browser's device, a logged
entry that the per-user audit left out, a device that the log shows active but the
server's device list (`own_devices` in the audit response) omits, a device the log
revoked that the server still lists, and an entry of an unknown type. After the first
complete scan, new device and
revocation entries made elsewhere are shown in the trust bar until the user
acknowledges them; revocations made from this browser are recorded and not reported.

The scan state (scanned size, compact range, entries about the user, pending notices)
is kept per account in `localStorage`, so each run reads only new leaves. A run reads
at most 40 pages (20,000 leaves) and resumes 30 seconds later; device checks that
need the whole log wait until the scan has caught up. The first scan in a browser is a
baseline: it does not report devices added before it, which the device list in
settings shows. The leaf endpoint returns nothing beyond the public log.

The full log is public (`GET /api/transparency/entries`, `/transparency`) for external
monitors.

**Witnesses.** `bin/ams transparency:witness <url>` is such a monitor. It keeps every
leaf hash it has seen, checks each new signed head against its own recomputed root, and
on a match posts

```
cosignature = Ed25519(witness_sk, "ams:witness:v1:{size}:{root}")
```

to `POST /api/transparency/cosign`. The server accepts cosignatures only from the keys
listed in `TRANSPARENCY_WITNESSES`, and only for roots it can reproduce at that size.
The head endpoints return the newest cosignature from each witness together with a
consistency proof from the witnessed size to the current head. A client that verifies
the cosignature and the proof knows that the tree it was shown extends one an outside
party has also seen: to split the view, the server would have to fork history after
the witnessed size, and the proof forbids exactly that. A witness that sees a root
that does not extend its own prefix, a shrinking log or a different log key stops and
reports instead of cosigning.

**Gossip.** The head endpoint is also the gossip channel. Each witness reads the other
witnesses' cosignatures from it, verifies each signature with the peer's key (so the
server cannot forge a claim, only relay or withhold one), and recomputes its own root at
the peer's tree size. A different root there is a split view and the witness stops and
reports it, the same as for its own contradiction. A peer that is ahead is compared on
the next pass. The server can still withhold a peer's cosignature from one witness, but
it cannot show two witnesses two consistent histories without one of them noticing the
moment the other's cosignature appears.

**Quorum.** The head and audit endpoints list the public keys the deployment trusts
(`witness_keys`). A client pins that set alongside the log key on first use and the set
may only grow: a pinned key that disappears is reported. Of the pinned witnesses, a
majority (floor(n/2)+1) must have a valid cosignature on a prefix of the current head,
verified as above, before the client treats keys from the log as confirmed.

## 7. Realtime events

Each user has a Redis Stream `ams:events:{user}`. Events: `message.created` (the full
ciphertext envelope), `conversation.created/updated/left` (ids only), `typing`, `read`,
`presence`. The async server tails `ams:live:*` and replays from `Last-Event-ID`; every
SSE frame (including heartbeats) carries the cursor id, so reconnects resume without gaps.

## 8. Devices and MLS conversations (envelope version 4)

Sections 3 and 4 describe the epoch-key protocol (envelope versions 2 and 3). Since
December 2026 a conversation can instead run on MLS (RFC 9420), using OpenMLS through
the `ams-core` wasm module in [`core/`](../core). The server treats MLS traffic as
opaque bytes; the only protocol it enforces is ordering and membership.

**Devices.** An account can have several devices, each with its own MLS signature key.
Registering one sends the server:

```
device_id              16 random bytes, hex
mls_signature_public   Ed25519, base64
registration_signature Ed25519(account sign key, "ams:device:v1:" ‖ user_id ‖ ":" ‖ device_id ‖ ":" ‖ mls_signature_public)
```

The server verifies the signature against the account key in the transparency log and
appends a `type: "device"` entry to the log (§6) with the same fields. The owner's
client audits those entries: it checks that the binding for its own device carries its
own key, and lists every live binding in Settings. A device the owner does not
recognise there means the identity key is in someone else's hands; the client does not
decide that by itself. A revoked device gets 403 on every MLS endpoint. Revoking
appends a `type: "device-revoked"` entry, so the owner's audit knows which bindings
are dead, and the id can never be registered again: the binding signature is public,
so replaying it must not revive the device.

**Ciphersuite policy.** The wasm core knows three suites:
`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (hybrid, the build default),
`MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` and
`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. Which of them a deployment uses is a
server decision, published at `GET /api/mls/policy` as
`{allowed, preferred, deprecated, version, signature, log_public_key}` where
`preferred` is the first entry of `allowed`. The signature is Ed25519 by the
transparency log key over `"ams:mls-policy:v1:" ‖ JSON({allowed, preferred,
deprecated, version})` with the keys in that order. The operator sets the lists with
`MLS_CIPHERSUITES` and `MLS_CIPHERSUITES_DEPRECATED` and bumps `MLS_POLICY_VERSION`
whenever they change.

The browser fetches the policy once per session, after loading the core. It refuses a
policy signed by a key other than the log key its audit pinned, one whose signature
does not verify, and one whose version is lower than the version stored in
`localStorage` from an earlier visit; in each case it keeps the last good policy, or
the build default if it has none. A refused policy is shown in the MLS inspector. So a
server, or anyone in front of it, cannot roll a browser back to a policy older than one
it has seen. The server holds the log key, so the version check alone would not stop it
from signing a newer, weaker policy. Browsers therefore also apply a fixed floor: a
policy is refused if it allows any suite other than the two hybrid ones
(`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` and
`MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`). The same check discards a stored
policy that falls below the floor, and a group found on a weaker suite is re-keyed onto
the preferred one before the next send. The server can still choose between the two
hybrid suites. The server applies the same floor to its own configuration: a
non-hybrid suite in `MLS_CIPHERSUITES` is a configuration error (it may still be
listed as deprecated).

**Key packages.** Each device publishes MLS KeyPackages on the preferred suite, 20 at
a time, topped up when fewer than 10 remain. A device that finds the preferred suite
changed since its last visit replaces every package it has on the server. An unclaimed
package older than `KEY_PACKAGE_TTL_DAYS` (30 by default) is never handed out again and
is deleted the next time its device publishes; the device does not count it and tops up,
so the private half of a stale package is not kept waiting in a browser for months. Claiming a
package for a user consumes one per device of that user; the claimer ignores a package
whose suite is not allowed or does not match the group it is adding to (an MLS group
has one suite for its whole life). Before adding anyone the claimer audits the
transparency log for the claimed users (signed head, consistency with the pinned head,
witness quorum, inclusion proofs) and refuses the whole add if the audit fails. Each
package is then validated by OpenMLS, and its credential identity and leaf signature
key must match a device binding that is in the log, is not revoked, and carries a
`registration_signature` made by an identity key the log binds to the same account.
A package that fails any of these is dropped and its device is not added. For devices
on other servers, the claiming server has already checked the binding against that
server's log (§9); the browser checks the package against the binding it returns.
The MLS inspector still runs its own comparison for every leaf.

Every package lists the conversation binding extension (`0xff0a`, below) in its leaf
capabilities, since OpenMLS refuses to add a leaf, or to let it join, if it does not
list every non-default group context extension of the group. A device whose stored
packages predate this (format 2 of the client's package bookkeeping) replaces all of
them on its next visit. When the group being added to is bound, the claimer also drops
a package that does not list the extension, with the reason "its app predates
conversation bindings", so a person whose devices all run older software cannot be
added to a bound group until one of them signs in with a current version; the add
fails with that message rather than with an OpenMLS error. Unbound groups accept
packages with or without it.

**Re-keying.** A group on a suite the policy no longer allows is moved, by whichever
member sends next, onto a fresh group on the preferred suite through the same request
that upgrades a v3 conversation (below): a new group id, a founding commit, and a Welcome
for every other device. Devices without a package on the new suite are dropped from the
member list until they sign in again, and any Welcome they had not fetched for the old
group is deleted. The old group's messages stay readable from the local MLS state. A
member can also trigger the move from the inspector while the suite is still allowed
but no longer preferred.

**Groups.** The creator builds the group locally, adds one leaf per claimed package,
and posts the Commit and the Welcome in one request together with the member list.
The server allocates the conversation, records `protocol = "mls"` and
`key_source = "mls:" ‖ group_id` for epoch 1, stores the founding Commit in epoch 0,
and queues the Welcome for each invited device. Direct conversations are two-member
groups.

**Conversation binding.** The conversation id is allocated by the server in the same
request that carries the founding Commit, so the creator cannot bind the group to it.
Instead the creator picks a random `conversation_uid` (16 bytes, sent as 32 lowercase
hex characters) and creates the group with two group context extensions:
RequiredCapabilities listing extension type `0xff0a`, and extension `0xff0a` itself
(private-use range, RFC 9420 §17.3) with the data

```
0x01 ‖ conversation_uid (16 bytes) ‖ origin_host (UTF-8, lowercase, may be empty)
```

where `origin_host` is the `AMS_HOST` of the server the conversation lives on, empty
on a server without federation. The GroupContext is an input to every epoch's key
schedule, so all members agree on it, and only a GroupContextExtensions proposal can
change it. OpenMLS accepts such a proposal from any member; the core refuses any
commit after which the binding differs from the current one (missing, altered or
added) and reports it as `refused`, so the device stays on its epoch. The server
stores the uid with the conversation (`conversations.conversation_uid`, unique among
local conversations, validated as 32 lowercase hex characters, not secret) and returns
it in conversation records and with each pending Welcome, together with the record's
`origin_host`. A device checks a group against the record it is shown under
(group pins, below) before pinning or using it.

**Envelopes.** An MLS envelope has `version = 4`, `kind` of `message`, `commit` or
`proposal`, the sender's `device_id`, and `ciphertext` holding one serialised
`MlsMessage` (PrivateMessage) whose application data is the JSON payload of §4 padded
to the same 256 / 1024 / 4096 / 16384 / 65536 byte buckets. `nonce` and `signature` are null: authentication is
inside the MLS message. The server does not verify anything about the content.

**Ordering.** A Commit must name the conversation's current epoch; it advances the
epoch by one and loses with 409 otherwise. Two members that commit at once race, and
the loser discards its pending commit and starts again from the winner's epoch. The
epoch advance, the welcomes and the commit row are written in one database
transaction, so a crash in the middle leaves no half-applied commit. Application
messages must name the current epoch too. History is filtered by the epochs a member
belonged to, as for v3.

**One protocol per conversation.** A conversation keeps the protocol it was created
with until a member moves it onto MLS (below). The server refuses a v3 envelope in an
MLS conversation and an MLS envelope in a v3 one (422), and refuses to *create* a v3 conversation when every participant has a
registered device (409), so a server cannot talk a client down to the weaker protocol
by claiming the others lack MLS. Clients apply the same rule when decoding: an
envelope of the wrong version is shown as refused, never decrypted.

An operator retires v3 with `V3_CONVERSATIONS`: `no-new` refuses every new v3
conversation (409), `read-only` also refuses v3 messages and rotations (403). History
stays readable and the upgrade below keeps working under both. The plan is in
[POST-QUANTUM.md](POST-QUANTUM.md).

**Devices in the tree.** The server cannot read the ratchet tree, so it keeps its own
ledger of which devices were welcomed into a group and which a commit removed
(`conversation_devices`). When a device is revoked, or its owner leaves, every group
it still sits in is marked `rotation_required` and the server refuses application
messages until a member commits the leaf's removal; the next sender does that
automatically. The leaf's key material is absent from the new epoch, so the revoked
device cannot read what follows even if it kept its snapshot.

**Admitted leaves.** OpenMLS checks that each leaf is signed by its own key, not that
its credential belongs to whoever it names, so the browser decides which leaves may be
in a tree (`public/assets/admission.js`). A local device is admitted for the epochs the
ledger lists it, if the transparency log binds the same MLS key to that device of an
account with exactly one identity key and the binding signature verifies under it. A
device of someone on another server is admitted if their home server's log proves it
(looked up through this server); one the conversation does not list for them only for
epochs before the current one. The core refuses, and leaves the group as it was:

- a commit that would add or replace a leaf not admitted at the epoch it starts;
- a Welcome whose tree holds any leaf other than the joiner's own that is not admitted
  at the epoch it starts at. Nothing is stored and the Welcome is not acknowledged, so
  the browser can try it again once it has fetched the ledger, the log and remote
  lookups again;
- an application message whose sender leaf is not admitted at the current epoch. Its
  message key is kept, so it can be read once the leaf is admitted.

**My other devices.** When a device publishes its first key packages the server tells
the owner's other sessions (`device.added`). Each session that holds a group asks the
owner to confirm that the device is theirs, unless another tab of the same browser
registered it, then adds the new device with a normal Add commit and hands over the
plaintexts it has opened in that group through `POST /api/devices/{device}/sync`:

```
blob = pq_seal(purpose 1, sig₆₄ ‖ json)
sig  = Ed25519("ams:device-sync:v3:" ‖ json, account signing key)
json = {v: 3, id: 16 random bytes in hex, from: {row, device_id}, to: {row, device_id},
        conversation_id, created, messages: {message_id: {p: payload, s: sender}}}
```

`pq_seal` is the account's own post-quantum seal (`core/src/pq_seal.rs`, wrapped by
`pq-seal.js`): HPKE (RFC 9180) base mode with the X-Wing KEM
(draft-connolly-cfrg-xwing-kem-06, ML-KEM-768 + X25519, KEM id 0x647A), HKDF-SHA256 and
ChaCha20-Poly1305, as implemented by `openmls_rust_crypto` 0.6 / `hpke-rs` 0.7:

```
pq_seal(purpose, m) = "AMS-PQ" ‖ 0x01 ‖ purpose ‖ enc₁₁₂₀ ‖ HPKE.Seal(pk, info, "", m)
info = "ams:pq-seal:" ‖ the 8 header bytes
(pk, sk) = DeriveKeyPair(BLAKE2b-256("ams:pq-seal:v1:" ‖ identity sign secret))
```

Every device of the account derives the same key pair from the identity secret it
unwrapped at sign-in, so the public key is never sent or published and needs no
binding: only holders of the account identity secret can seal to it or open it. The
purpose byte (1 history, 2 backup) and the version are in `info`, so a blob cannot be
reused as the other kind or relabelled.

A seal alone does not say who made it, so the JSON is signed the way backups are. The
server routes the blob and deletes it once the recipient takes it (`POST
/api/devices/{device}/sync/take`, a POST that carries the CSRF token, from a session
acting for that device); it cannot open it. A session acts for a device only if it
registered or used the device within five minutes of proving the password or a passkey
(signing in counts, and registering a new device always needs such a proof); any other
session must re-authenticate first.
The receiving device opens it and applies it only if the signature verifies under the
account's own signing key (the key the transparency audit compares with the log), `to`
names this device, and `conversation_id` and `from.row` match what the server says it
is delivering. Applying is insert-only: a message the device already keeps is never
replaced, expired entries are skipped and a blob `id` is applied once.

Older clients wrote version 2: `crypto_box_seal(sig₆₄ ‖ json, account X25519 key)` with
the label `ams:device-sync:v2:` and `v: 2`. A blob that starts with the `AMS-PQ` header
is opened only with `pq_seal` and must hold a v3 body under the v3 label; a blob
without the header is read only while classical blobs are allowed and must hold a v2
body under the v2 label. Whether they are allowed is the server's `CLASSICAL_SEALS`
(`allow` by default), returned as `classical_seals` by `POST
/api/devices/{device}/sync/take`; with `refuse` the server answers 422 to a history blob
without the header and drops queued ones instead of handing them out, and a browser
that has seen `refuse` keeps refusing. Blobs from before signing (the bare sealed JSON)
cannot be told apart from forgeries and are ignored. A device fetches pending Welcomes
and sync blobs as soon as its event stream opens, so nothing published before it
connected is lost.

**Group pins.** The group id in a conversation record comes from the server. Each
device pins the first group it holds for a conversation, in both directions, in the
storage that holds its MLS snapshot: when it creates the group, when it joins it from
a Welcome delivered for that conversation, or the first time it sees the record. A
record that names a group pinned to another conversation, or moves a pinned
conversation to another group, is refused: the client drops the group id, locks the
composer and says why. The only accepted move is a re-keying (`migrate`, below): this
device holds both groups, the new group's first leaf (its creator) has the credential
and signature key of a leaf in the old group, every person with a leaf in the new
group had one in the old group, and the new group is bound (to the old group's binding
if the old group had one). A re-keying the device only sees after its creator's leaf
was removed is refused (fails closed).

Before pinning, and on every record, the group's binding must fit the record:

- a record with a `conversation_uid` needs a group bound to that uid, with
  `origin_host` equal to the record's `origin_host` for a conversation on another
  server, or to this server's host (or empty) for a local one. A group without a
  binding, or bound to another conversation, is refused, also on first contact. When
  the mismatch is found on a Welcome, the group is joined but not pinned, so it can
  still be used under the record it is bound to;
- a record without a uid is accepted only with a group that has no binding, and only if
  this device has not pinned a uid for that conversation. A bound group under a record
  without a uid is refused, so the server cannot strip the binding by dropping the uid;
- `origin_host|uid` is pinned to the conversation it was first seen with: one uid is
  never accepted for two conversations, and a pinned uid cannot be changed or dropped.

Unbound groups are those made before the binding existed, and new ones made by clients
of federated servers that run older software (their announcements carry no uid). For
them the first pin is still trust on first use: the server can label a record as one
without a uid, and a device that joins such a group from a Welcome takes the server's
word for which conversation it belongs to. A device that already holds the group has it
pinned to its conversation, so this is limited to the first sighting. A bound group's
conversation uid is also only as meaningful as the record that carries it: the server
can still show a group under another numeric id and title if it gives that record the
group's uid and hides the original record from the device, which amounts to renaming
the conversation, something the server can do anyway. A local unbound conversation is
bound by re-keying it (the inspector offers this); the new group takes the uid the
server stores with the migration.

**Backups.** A user can download the history a browser has opened as a file:

```
file = "AMS-BACKUP-2\n" ‖ pq_seal(purpose 2, sig₆₄ ‖ gzip(json))
sig  = Ed25519("ams:backup:v2:" ‖ gzip(json), account signing key)
```

`json` holds `v: 2`, the username and, per message id, the conversation, payload and
sender. The seal keeps the file unreadable without the account identity secret, also to
someone who can break X25519. A seal does not authenticate its sender, so restore also
checks the signature: a file not signed by this account is refused, and nobody can
plant forged history. Files written before this format (`"AMS-BACKUP-1\n" ‖
crypto_box_seal(sig₆₄ ‖ gzip(json), account X25519 key)`, label `ams:backup:v1:`,
`v: 1`) still restore. The first line selects the only way the file is opened: a
version 2 line over a body without the `AMS-PQ` header is refused, and the signature
label and `v` must match the line. Restoring puts the messages back into the kept
history (under the device's own snapshot key) for MLS conversations the account is
still in, skipping messages that have expired. The file never goes to the server.
Because the account identity survives account recovery, a user who loses every device
recovers the account with a recovery code and restores the file. Backups do not include
scheduled messages, which stay in the browser that queued them.

**Sealed sender.** An application message in an MLS group is posted without a
session: no cookie, no CSRF token, no `device_id`. The row the server stores has
`sender_id` and `device_id` null, so the server knows which group a message belongs
to and when it arrived, and nothing about who in the group wrote it. Recipients learn
the sender from the leaf that sent the MLS message, which the group's own signature
check authenticates: a browser reads the message only if that leaf, its credential
(`username/device_id` or `address/device_id`) together with its signature key, is
admitted at the current epoch (see admitted leaves above), and
attributes it to the person whose admitted device it is. Device ids are chosen by
clients and unique only per account, so the credential's name and device id alone
decide nothing; a leaf that matches no admitted device, or devices of two different
people, is shown without a sender.

What stops an outsider from posting into a group is a per-epoch delivery key that
only members can derive:

```
delivery_key = MLS-Exporter("ams:sealed-sender:v1", "", 32)       (RFC 9420 §8.5)
tag          = HMAC-SHA-256(delivery_key, "ams:sealed:v1:" ‖ conversation_id ‖ ":" ‖ epoch ‖ ":" ‖ message)
```

The member who made a commit registers the new epoch's key right after it, through
`POST /api/mls/conversations/{id}/delivery-key` (authenticated, so only a member can).
The commit already told the server who made it, so this links that member to nothing
new. If it did not happen (the tab closed first), the first member to send in the epoch
registers the key with their session just before posting.
Every member derives the same bytes, but the server cannot tell them from a wrong value,
so an epoch holds up to four candidate keys: each account may add one new candidate
per epoch and each peer server two, and registering a key already held is free. The
slot is reserved atomically before the key is stored and given back if storing fails,
so concurrent requests cannot exceed these numbers. A sealed post carries `epoch`, `message` and `tag`. A post for an earlier epoch is refused
with 409 whatever its tag; otherwise the server recomputes the tag under each candidate
of the current epoch and refuses a post that matches none (403), or a later epoch or one
with no key yet (404). When the group moves to a new epoch the earlier epochs' keys are
deleted. The tag is unique per conversation, so the same blob cannot be delivered twice
(409). Rate limits for the sealed endpoint are per address before anything
is checked, and per group only once the post would be stored, so a removed member
replaying old posts cannot spend the group's limit.

A sealed post refused with 403 is first retried once after registering the client's
own key, in case another member registered a wrong one first.

A client that gets 409, or 403 on a sealed post, reloads the conversation and any pending
commits and seals again once. The 403 case covers a device that loaded the conversation
just before the commit that added it: its record names the previous epoch while its
group state is already at the new one, so its first tag was computed for an epoch the
server is no longer on.

**Privacy relay.** A sealed post still reaches the server from the sender's address.
A browser that does not want that chooses a relay the server lists (`RELAY_URLS`,
offered in Settings and added to the page's `connect-src`). The server publishes an
X25519 gate key at `GET /api/relay/key`, signed with the transparency log key over
`"ams:relay-key:v1:" ‖ public_key`; the browser checks it against the pinned log key.
It then seals `{path, body, reply_key}` to that key with `crypto_box_seal`, where
`reply_key` is a fresh X25519 key for this one request, and posts `{target, sealed}` to
the relay with no cookies. The relay forwards `{sealed}` to `target/api/relay/inbox`
with nothing identifying the browser. The server opens the box, accepts only
`/api/mls/conversations/{id}/sealed` paths, applies the same checks as a direct sealed
post, and answers `{status, body}` sealed to `reply_key`, always with HTTP 200 towards
the relay. The relay learns who talks to which server and when; the server learns which
group and loses the address. Both halves run by one party learn what the server alone
would. The relay is a single file, `relay/index.php`, that forwards only to the origins
in its `RELAY_TARGETS`.

The delivery key proves membership of one epoch and nothing more: it is not a message
key, it changes with every commit, and a member who leaves cannot derive the next one.
Commits and proposals are still posted with a session, because the server has to
update its device ledger from them. Timing, message size (padded) and the group itself
remain visible to the server; see §9.

**Client state.** The browser keeps one MLS client per device inside the wasm heap.
Its snapshot, and the plaintext of every message it has opened (MLS deletes a message
key after use), are stored in `localStorage` sealed with XChaCha20-Poly1305 under
`BLAKE2b("ams:mls-snapshot:v1:" ‖ account sign secret)`. The snapshot is written after
every operation that changes the ratchet (join, send, process, commit merge) and
before the next network step, so a tab closed at any moment resumes from a state the
group agrees with. A Web Lock makes the first
tab the device's owner; a second tab for the same account registers a throwaway
device for its own lifetime, since two copies of a ratchet would diverge.

**Moving a v3 conversation onto MLS.** Any member with a device can upgrade a
v3 conversation from the key panel. The browser claims a key package for every
device of every member (its own account's other devices included), builds a
fresh group, adds them all and posts the founding commit:

```
POST /api/mls/conversations/{id}/migrate
  device_id, epoch (the current v3 epoch), group_id, conversation_uid, commit, welcome, welcome_to
```

The server refuses with 409 unless the conversation is v3, the epoch is current
and every member owns at least one device in `welcome_to`; a member without a
device would otherwise lose the conversation. A malformed `conversation_uid` is refused with
422, as is one that differs from the uid the conversation already has; a conversation
without one (from before the binding) takes the uid sent, unless another conversation
has it (409). The same endpoint re-keys an MLS conversation (above). It then flips `protocol` to `mls`,
records `v3_epochs = epoch` and opens epoch `epoch + 1` with `key_source
"mls:<group_id>"`. The commit is stored under the last v3 epoch, like a founding
commit under epoch 0, so members learn the group from their Welcome and skip it.
Events go out in the order `conversation.updated`, `message.created`,
`mls.welcome`, so a client that sees the commit before the protocol change does
not take it for a downgrade; a client that does see it first judges the row
again once the conversation refreshes.

History is kept, not re-encrypted. The v3 epochs `1..v3_epochs` stay in
`conversation_epochs` with their sealed keys, so every member can still open the
old messages; the client allows a v3 envelope in an MLS conversation only when
its epoch is at or below `v3_epochs`. The server refuses v3 sends and rotations
from then on (422). MLS epochs continue the numbering, so `Mls.epochOf(c)` is
offset by `v3_epochs` when the client compares the group's epoch with a row's.
The old history keeps the v3 properties (no per-message forward secrecy, no
sealed sender, no post-quantum protection) and the sender names stored on those
rows stay stored.

**Cover traffic.** A browser with the setting on (`Settings → Traffic`, stored
per browser) sends messages whose payload is `{v: 2, id, ts, cover: true}`,
occasionally with a `fill` field so one in ten lands in the next padding
bucket. They go through the same padding, encryption and posting as a real
message (sealed sender in MLS conversations, a signed v3 envelope otherwise)
into a conversation chosen at random among those the device can send in, on
two schedules: a Poisson process with a mean interval of five minutes, and one
or two extra messages within twenty seconds of real activity, half the time.
Recipients decrypt them, drop them before display, and still mark them read,
so the server's unread count settles. A tab in the background runs timers at
most once a minute, which flattens the distribution; the server still sees
which conversation a row belongs to; and every cover message is a stored row.
This hides when you talk, not with whom.

## 9. Federation: verified identities across servers

A server takes part in federation once `AMS_HOST` names its public host. Its identity
is its transparency log key, the same Ed25519 key that signs tree heads (§6).

**Server document.** `GET /.well-known/ams` returns
`{v, host, log_public_key, witness_keys, ciphersuites, endpoints, signature}` where `signature` is
by the log key over `"ams:server-doc:v1:" ‖ JSON(body without signature, keys sorted)`.
A server fetching another's document for the first time checks the signature, checks
that `host` is the host it asked, and pins the key in `federation_peers`. A later
document with a different key is refused until an operator clears the pin, the same
rule a witness applies to a log. `witness_keys` lists the base64 keys of the server's
log witnesses (`TRANSPARENCY_WITNESSES`, at most 64). The fetching server pins that
list too, and like a client (section 6) lets it only grow: a document that drops a
pinned witness is refused until an operator clears the pin. Documents without the
field are read as listing no witnesses.

**Server-to-server requests** carry `AMS-Server`, `AMS-Timestamp` (Unix seconds),
`AMS-Nonce` (16 random bytes, hex) and `AMS-Signature`: the caller's log key over
`"ams:s2s:v2:" ‖ sender host ‖ "\n" ‖ receiver host ‖ "\n" ‖ METHOD ‖ "\n" ‖
path-and-query ‖ "\n" ‖ timestamp ‖ "\n" ‖ nonce ‖ "\n" ‖ SHA-256(body)`. The receiver
fetches and pins the caller's document if it has not already, verifies the signature
with its own `AMS_HOST` as the receiver host, allows 300 s of clock skew, and accepts
each nonce once per caller. Naming the receiver matters because an origin sends every
mirror nearly the same body: without it, one mirror could replay its copy to another
mirror before the origin's own copy arrived (internal review 2, finding 7). v1
signatures, which did not name the receiver, are not accepted; there is no transition
window, since no deployed servers depend on the old form.

**Looking a user up.** A signed-in user may ask their own server about `name@host`
(`GET /api/federation/lookup?address=`). The server asks the peer
`GET /api/federation/users/{name}?since={n}`, where `n` is the size of the peer's log
the last time this server verified it. The peer answers with the user's keys and
active devices, its signed head, every log entry for that user with an inclusion proof,
and a consistency proof from `n`. The asking server verifies the head under the pinned
key, refuses a head smaller than `n`, verifies the consistency proof and every
inclusion proof, and requires the entries in strictly ascending index order. It
replays them (only the types `identity`, `device` and `device-revoked`, compared
exactly; any other type refuses the answer) and requires that the keys and the device
set the peer claims are exactly what its log vouches for.

A verified answer is kept for 30 seconds and given to other users of the same server who
ask about the same address and already share a conversation with that person, so the
members of one group cost the peer one lookup between them. Anyone else is always answered
by the peer: a cached answer comes back faster, and its speed would tell them that someone
here had just looked the person up. Only lookups that reach the peer count against a
user's 30 a minute. Any refused lookup of a host drops every answer cached for it, so a
changed key or a failed witness check is not hidden by an older answer. A revocation can
therefore reach a browser up to 30 seconds later than without the cache (browsers keep
answers for up to 10 minutes themselves). Adding someone's devices to a group always asks
the peer afresh.

Inclusion proofs show that the served entries are in the log, not that they are all the
entries about the user: a peer could leave out a later revocation or a newer identity
key. So before accepting an answer the asking server reads the peer's log itself,
`GET /api/federation/log?start=&end=[&tree_size=]` (signed like every other request;
at most 500 leaves a page, 600 pages a minute per asking server), from the leaf where it
last stopped up to the new head. It rebuilds the tree from the leaves with a compact
range (the same construction as the browser's self-audit in section 6) and requires its
root to equal the head's root; when it stops short of the head, the page carries a
consistency proof from where it stopped. Only then does it count, per username, how
many leaves name that user and which was last, and store the counts with the compact
range in `federation_peers` and `federation_remote_users`. An answer must contain
exactly that many entries, ending at that index (internal review 2, finding 3). A lookup
reads at most 10,000 new leaves; a peer with a longer backlog is refused until later
lookups have caught up.

**Witnesses.** The counts describe the log the peer showed this server; witnesses are
what ties that log to the one others see. Each answer carries `witnesses`: the newest
cosignature from each of the peer's witnesses (`public_key`, `tree_size`, `root_hash`,
`signature`) with a consistency proof from the witnessed size to the answer's head,
the same data `/api/transparency/head` serves. The asking server holds the peer to two
sets of witnesses: those pinned from its server document, and those its own operator
lists for that host in `FEDERATION_PEER_WITNESSES` (`host=key,key;host=key`). For each
nonempty set, a majority (floor(n/2)+1) must have a cosignature that verifies under the
witness key, on a size no larger than the head, with a root the head extends (equal at
the same size, otherwise by the consistency proof). A cosignature from a held witness
that fails any of these refuses the whole answer, since it means the peer's log does not
extend what that witness saw. Cosignatures from other keys are ignored.

What this does not cover. The pinned set is trust on first use: a peer that is already
malicious at first contact can name witnesses it controls. Only operator-configured
witnesses are independent of the peer. The peer also chooses which cosignature to relay
and the message carries no time, so a peer can keep relaying an older cosignature; a
fork made after the newest witnessed size it relays is not caught. A peer with no
witnesses, and no operator-configured ones, is not checked for split views at all. The
asking server remembers the head, so the peer's log can only ever extend what it showed
before, and the client gets the peer's tree size and root with every answer.

What a peer learns from a lookup: which server asked, about whom, and when. Reading the
log reveals nothing more, since the log is public.

**Conversations across servers.** An MLS conversation may include `name@host` members.
The server of whoever creates it is its *origin*: it orders commits and application
messages for the group exactly as it does for a local group. Every other server with a
member keeps a *mirror*, a conversation row that points back at the origin
(`origin_host`, `origin_id`). Servers only move opaque MLS messages, Welcomes and
commits; keys stay in the browsers. All traffic below is signed server-to-server
traffic as described above.

- *Adding a remote member.* The creator's browser asks its own server to claim key
  packages for `name@host`. The server looks the user up (verified against their log)
  and posts `POST /api/federation/key-packages {usernames}` to their server, which
  claims one package per device. Only devices the remote log vouches for, with the
  signature key it vouches for, reach the browser, keyed `name@host/device_id`. The
  browser builds the group and addresses each Welcome to that key.
- *Announcing.* The origin stores the conversation and the remote members with the keys
  it verified, then queues `POST /api/federation/conversations` for each member's
  server with the group id, the conversation uid if the creator bound the group, the
  member list (addresses and public keys), the first commit and the Welcomes for that
  server's devices. A malformed uid is refused; an announcement without one (an older
  origin) creates a mirror without a uid. The mirror creates its row, stores
  the Welcomes for its own devices and announces the conversation to them. It records
  the other members unverified and checks their keys against their own logs when a
  local member opens the conversation, at most once a minute per member. A member
  whose log holds other keys than the origin announced, or whose server cannot be
  reached, stays unverified with the reason; the browser shows it next to the member.
- *Sending from a mirror.* A member's message goes to their own server, which forwards
  it to the origin (`POST /api/federation/conversations/{origin_id}/messages`) and waits
  for the answer. The origin checks the epoch and the rotation flag as for a local post,
  stores the row with the sender's address, publishes it to its own members and queues
  it for every other mirror. The forwarding server stores the row under the id the
  origin assigned, so a retry is never stored twice. If the origin is unreachable, the
  send fails; nothing is queued in the member's name.
- *Sealed sender.* A delivery key registered on any server is relayed to the origin and
  from there to every mirror. A sealed post to a mirror is forwarded without a sender,
  with its tag; the origin verifies the tag under the same delivery key before storing
  the row, so a server that holds no delivery key for the epoch cannot post into the
  group. Every mirror does hold the raw delivery keys, though (it must, to check its own
  members' tags), so a mirror can compute valid tags and post sealed rows itself. Such
  rows are MLS ciphertext that no member can decrypt unless the mirror also holds a
  leaf, so the effect is noise and load, not forged messages. The origin accepts at most
  300 forwarded messages per 10 s from each peer server per conversation, the same
  budget the group has for sealed posts from its own server's clients, and each peer's
  budget is separate, so a misbehaving mirror cannot use up the others' or the local
  members' share (internal review 2, finding 10).
- *Commits.* Only members on the origin may add or remove people. Members elsewhere may
  commit a self-update, add their own devices, and drop leaves that their own server or
  the leaf's home server reported revoked. The origin advances the epoch, stores the
  commit and queues it to every mirror with the new epoch, the membership change and
  any Welcomes; a mirror applies a commit only if it is at the epoch the commit starts
  from.
- *Revocation.* When a device is revoked, its server tells the origin of every
  conversation the device sits in, and the origin tells every mirror. Each side flags
  the conversation, and sending is refused until a commit drops the leaf, as for a
  local revoked device.
- *Delivery.* Origin-to-mirror traffic leaves through a queue (`federation_outbox`) that
  `php bin/ams federation:deliver --every=N` works through. Rows are ordered per
  destination and conversation: a failed delivery holds back the ones after it in that
  conversation, and is retried with a growing delay (at most five minutes between tries)
  for up to seven days, while other conversations to the same server keep moving. A row
  still failing after seven days is dropped and logged. `php bin/ams federation:status` shows what waits for each peer and
  for how long, for monitoring. The worker survives a restart of the database or Redis and
  connects again on its next pass. Until 2026-12 the limit was 40
  tries, about 2.3 hours, so a longer outage lost what was queued. Several workers may share a queue; each claims a row with a
  short lease before sending it, so no row goes out twice at once. A request also tries
  to deliver right away, but starts no new send after 1.5 s and hands what is left back
  to the worker, so a slow peer delays a user's request by at most that plus one
  transport timeout (8 s). Every peer answer is read into memory and capped at 4 MiB,
  announced or not. A mirror answers a repeated delivery idempotently, by the
  origin's message id, the signed-request nonce refuses a replayed request outright, and
  a request signed for one server does not verify at any other.

What a server learns about a conversation it mirrors or hosts: which servers and
addresses are in it, when each row was posted, and its size, padded to the buckets of
§8. It does not learn the content, and for sealed posts the origin does not learn who
on the forwarding server sent it. The origin is a single point of ordering and failure
for the group: if it is down, members elsewhere can read what they already have but
cannot send.

## 10. Calls

Voice and video calls, screen sharing and group calls run on WebRTC, which every
browser implements: media is DTLS-SRTP between browsers, and a TURN relay, when one is
configured, forwards ciphertext only. WebRTC leaves the signalling channel to the
application, and whoever controls it can swap the DTLS fingerprints in the offer and
answer and sit in the middle. AMS carries every signal as an MLS application message in
the conversation, so the fingerprint each browser checks was encrypted to the group and
authenticated by it. Calls are only offered in MLS conversations.

```
call: { id, op: "ring" | "join" | "offer" | "answer" | "leave" | "decline", at, video?, to?, sdp? }
```

- `id` is 16 random bytes (hex) chosen by the caller. `to` names one device by its MLS
  credential (`username/device`); offers, answers and declines are meant for that device
  only, and the sender is the credential MLS reports for the message, not anything the
  payload claims.
- A device acts on a signal only when it has just decrypted it with MLS. A message the
  server delivers a second time is read from the local history cache, which records no
  MLS sender, so it is ignored; MLS itself refuses to decrypt the same ciphertext twice.
- `at` is the sender's clock in milliseconds. A signal more than two minutes away from
  the receiver's clock is ignored, so the server cannot hold a ring back and deliver it
  later. Devices whose clocks differ by more than that cannot call each other.
- The sender must be a leaf of the receiver's current tree and must not be a device the
  server reports as revoked or as belonging to someone who left (such leaves stay in the
  tree until a member commits their removal).
- The caller posts `ring`. A device that answers posts `join`. Among devices in a call,
  the one whose `ring` or `join` has the lower server message id sends the offer, so two
  devices never offer to each other at once. Group calls are a mesh of pairwise
  connections, at most eight devices.
- ICE candidates are gathered before the offer or answer is sent, so each side sends one
  signal. Both sides open an audio and a video transceiver from the start; muting,
  turning the camera on or off and screen sharing replace tracks and never renegotiate.
- Signals are stored like any message (padded, sealed sender) and hidden from the
  thread; only the `ring` shows, as a call row. An unanswered ring stops after 45
  seconds.
- Whenever the conversation changes (a commit, a device revocation, someone leaving),
  each device re-checks the call: it closes the connection to any device that is no
  longer a member and ends the call if it is no longer one itself. A device that is
  revoked ends its call at once. Each pair of devices has its own DTLS keys, so a removed
  device never held the keys of the connections between the others.
- Calls with members on other servers work the same way: the signals are MLS messages
  that the conversation's origin orders and forwards (§9). Only media setup crosses the
  servers; the media itself goes between the browsers or through a relay.
- `GET /api/calls/ice-servers` returns STUN servers and, if a TURN secret is configured,
  credentials in the TURN REST form coturn implements (`username = expiry:user_id`,
  `credential = base64(HMAC-SHA1(secret, username))`, one hour). The browser can be told
  to use the relay only, which hides each side's address from the other; each
  connection shows whether it actually runs through the relay.

Limits: the server sees that a call happened (message timing and count), and without a
relay the peers learn each other's IP addresses. Media keys are DTLS keys negotiated per
connection, not derived from the MLS epoch; a removed device is cut off by closing its
connections, which relies on the remaining devices running the check above. A mesh
sends each stream once per peer, which limits group calls to a handful of devices.

## 11. Communities, channels, folders and documents

A community groups people and the conversations they share. The server stores who
belongs and with which role (`owner`, `admin`, `member`), and which conversations are
filed under the community (`conversations.community_id`). Each conversation is still
an ordinary MLS group (§8), and its messages are end-to-end encrypted like any other.

Rules the server enforces:

- Only the owner and admins create a conversation in a community, and only as a group
  whose members all belong to the community.
- In a community conversation, a commit that adds or removes people must come from an
  owner or admin, and everyone added must already belong to the community. Dropping
  stale devices (§8) stays open to every member, so a group never gets stuck with a
  dead leaf.
- Adding people to a community is a server-side list change. They join a conversation
  only when an admin's browser commits them into its MLS group, using the same key
  packages and transparency checks as adding someone to any group.
- Removing someone, or someone leaving, takes them out of every conversation of the
  community at once. Their devices then count as stale, and the next member to send
  commits them out of each group.
- The owner cannot be removed and does not leave. Only the owner changes roles and
  removes admins.

A **channel** is a community conversation with `broadcast` set: only the owner and
admins post, and everyone else reads. Posts in MLS conversations are sealed (§8), so
the server does not know who wrote them and cannot enforce this. Every browser does
instead. The conversation lists the community's admins, and a browser drops any
channel post whose MLS sender is not one of them. The sender is the person whose
admitted device matches the leaf that signed the message, credential and signature key
both (§8), which the server does not control; a post attributed to nobody is dropped. Control payloads (reactions, read state) and call signals are not posts and
are not filtered; calls are not offered in channels. The composer is disabled for
members who cannot post, but the rule holds even when a member bypasses their own UI.
The test suite forges such a post from a member's browser and checks that the other
members drop it.

What the server learns: community names, member lists and roles, and which
conversations belong to which community. It does not learn conversation content, and
in a channel it does not learn which admin posted.

### Folders

Built-in views (All, Unread, Direct, Groups, Channels) are computed in the browser.
Custom folders are a JSON list `[{id, name, cids}]` that the browser encrypts with
XChaCha20-Poly1305 under `BLAKE2b("ams:folders:v1:" ‖ identity signing secret)`,
with associated data `ams:folders:v1`. The plaintext is padded with spaces so that
nonce, ciphertext and tag fill whole 256-byte blocks. The server stores the result as
an account blob (`GET`/`POST /api/account/blobs/folders`) with a version number. A
write names the version it replaces. If another device saved first, the server
answers 409, and the browser reloads, applies its change again and retries. After
each write the server tells the account's other sessions (`account.blob`) to reload.

What the server learns: that the account has folders, roughly how large the list is
(to 256 bytes), and when it changes. It does not learn folder names or which
conversations are in them. Any device holding the identity key can read the list,
including one that has since been revoked, as with every key derived from the identity.

### Shared documents

A document is a message with `{doc: {title}}`. Edits are control messages
`{docop: {of: <document id>, ops: [...]}}`, encrypted like any other message and
applied by each member's browser. They are never shown as messages. The text is a
replicated growable array (RGA, Roh et al. 2011; `public/assets/crdt.js`):

- Every character has an id `[counter, site]`. The counter is a Lamport clock, and
  `site` is a random 48-bit id for one editing session (one per tab).
- `{t: "i", id, after, s}` inserts `s` after the character `after` (or at the start).
  Character k gets id `[counter + k, site]`. Concurrent inserts at the same place are
  ordered by id, higher counter first, then higher site, so every replica places them
  the same way.
- `{t: "d", ids: [[counter, site, n], ...]}` deletes runs of characters. Deleted
  characters stay as tombstones, so later inserts can still anchor on them.
- An operation whose anchor has not arrived yet is held until it does. Applying an
  operation twice changes nothing.

Replicas that have applied the same operations hold the same text, in whatever order
the operations arrived. `tests/js/crdt.test.mjs` checks this with randomised
three-replica sessions. The browser turns textarea changes into operations by their
common prefix and suffix. It sends them in batches of at most 2000 characters, so
each message stays well inside the largest padding bucket. Remote edits keep the
cursor next to the same characters.

Any member may edit; in a channel only those who may post. The server stores one
message per batch of edits, so it learns when someone is editing and roughly how much.
It never learns the title or the text. The full history of operations stays in the
conversation, so a document costs more storage than its text. There is no compaction yet.

## 12. On-device AI

Search can also rank messages by meaning. It is off until the user turns it on in
settings, and it is offered only when the server has the models installed.

- **What runs.** all-MiniLM-L6-v2 (Apache-2.0, 8-bit quantised, 384 dimensions)
  through Transformers.js and ONNX Runtime Web, in a dedicated worker. WebGPU is used
  when the browser hands out an adapter; otherwise WebAssembly on one thread.
- **Where it comes from.** `bin/ams ai:fetch` downloads the npm tarballs and model
  files pinned in `ai/manifest.json`, checks each against its SHA-256 and installs
  them under `public/ai/`. A file that does not match is deleted and the command fails.
  `ready.json` is written last, and only then do clients offer the feature. The worker
  disables remote models and points the runtime at those paths, so the browser never
  contacts a CDN or model hub. The browser test checks that no request leaves the server
  while the model loads and runs. The Docker image installs them at build time
  (`--build-arg AI_MODELS=0` leaves them out).
- **What the server learns.** That this browser downloaded the model files. Never the
  query, the messages or the results.
- **What is kept.** Nothing. Vectors live in memory for the tab, keyed by message id
  and a hash of the text, and are recomputed after a reload. The meaning search reads
  the most recent 2000 messages this device can search (the same set as text search)
  and shows up to ten that score at least 0.3 by cosine similarity and were not
  already exact matches.

## 13. Known limitations

- **Per-message forward secrecy only in MLS conversations.** v3 conversations rotate
  keys per epoch, and an identity key compromise exposes the epoch keys sealed to it.
  New conversations use MLS when every participant has a device with key packages;
  older ones stay on v3 until a member moves them onto MLS from the key panel (§8).
- **Post-quantum only for key establishment, and only in MLS, history sync and
  backups.** New MLS groups use the hybrid X-Wing KEM (ML-KEM-768 + X25519) from
  draft-ietf-mls-pq-ciphersuites, through OpenMLS; history-sync blobs and new backup
  files use HPKE with X-Wing to a key derived from the identity secret (§8).
  Signatures are still Ed25519, v3 conversations seal epoch keys with X25519
  only, history-sync blobs and backup files made before the post-quantum seal (and
  v2 blobs older clients still send while `CLASSICAL_SEALS=allow`) are sealed to the
  account X25519 key ([POST-QUANTUM.md](POST-QUANTUM.md)), and a group stays on its
  suite until a member re-keys it (§8). The draft's ciphersuite number may change
  before it is an RFC. Post-quantum *authentication*
  (ML-DSA credentials) is deliberately not attempted yet; [PQ-AUTH.md](PQ-AUTH.md)
  records what the standards and libraries offer today and why we wait.
- **A device is a browser profile.** Clearing site data loses the device. History
  reaches a new device only from a session of the same account that is open when it
  registers. If none is, another member who shares a group can add the device, and it
  starts from the epoch it joined unless the user restores a backup file.
- **v3 counters detect, they do not prevent.** A server that drops a message can still
  do so; the recipient only learns that it happened. A server cannot forge a counter
  because it sits inside the signature.
- **Web delivery.** The server serves the JavaScript that does the cryptography. The page
  pins every module (import map integrity and `Integrity-Policy`) and the wasm core by
  hash, which protects against tampering between the server and the browser, not
  against a malicious server. [CLIENT-INTEGRITY.md](CLIENT-INTEGRITY.md) covers what
  that does and does not stop, and the options for going further.
- **The ciphersuite floor ships with the code.** Browsers refuse any policy that allows
  a suite weaker than hybrid ML-KEM-768 + X25519, but the floor is part of the
  JavaScript the server serves, so a server that serves modified code can remove it
  (see "Web delivery" above).
- **Remote device bindings are proven by your server, not your browser.** A device on
  another server is added if its key package matches the binding your server proved
  against that server's log. A malicious home server could vouch for a device the
  remote log never listed; the inspector shows the remote proof status.
- **Remote split views need witnesses.** Your server reads another server's whole log,
  so an answer cannot leave out an entry. A server that shows different peers different
  logs is caught only by witnesses: the ones it names itself (trust on first use) or the
  ones your operator configures for it, and not for a fork newer than the cosignature it
  chooses to relay (§9).
- **Offline password guessing.** A database copy lets an attacker test passwords
  against the stored hash at Argon2id cost (64 MiB, 2 passes per guess). Long
  passphrases or passkeys are the defence.
- **Metadata.** The server sees who is in which group, when each group receives a
  message, and which account posts commits. In MLS groups it no longer sees who wrote
  an application message (sealed sender, §8), though it can still guess from timing
  and from the IP address of the poster when members are on different networks. The
  address leak closes for visitors who use the onion address (docs/TOR.md); timing
  does not. Padding hides message length, not timing. v3 conversations name their
  sender.
- **Log monitoring.** Witnesses cross-check each other through the server, which can
  withhold a cosignature from a witness but not forge one. Witnesses are optional
  (`TRANSPARENCY_WITNESSES` is empty by default) and nobody runs a public witness for
  this project yet, so a deployment has only the witnesses its operator sets up.
- **Not audited.** Nobody outside the project has reviewed any of this.
