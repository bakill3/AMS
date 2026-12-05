# Post-quantum resilience: status and plan

December 2026. This is the overall picture: what in AMS resists a quantum attacker
today, what does not, what can be fixed now with established libraries, and what has
to wait. The signature side is covered in more depth in [PQ-AUTH.md](PQ-AUTH.md);
this document does not repeat its library survey.

## The two threats

**Harvest now, decrypt later.** Someone records ciphertext today and decrypts it once
a cryptographically relevant quantum computer exists. This applies to everything whose
confidentiality rests on X25519, RSA or any other discrete-log or factoring problem,
and it applies today: the recording has already happened by the time the computer
arrives. This is the urgent part.

**Forgery.** A quantum attacker can forge Ed25519, ECDSA, RSA and BLS signatures. For
most signatures that only matters while the attacker has the computer, at the moment
of the attack: a signature checked today cannot be forged retroactively. The exception
is a signed artifact that someone will verify *later*: transparency log heads, witness
cosignatures, backup files, release signatures. A future attacker could forge a new
one that verifies against today's public key.

## Status

| Area | Today | Status |
|---|---|---|
| MLS group key establishment | X-Wing (ML-KEM-768 + X25519), OpenMLS 0.9.2 | Done |
| MLS ciphersuite floor in the browser | Refuses any policy allowing a non-hybrid suite | Done (before this change) |
| MLS ciphersuite floor on the server | Refuses a non-hybrid suite in `MLS_CIPHERSUITES` (configuration error) | Done (this change) |
| New v3 conversations when everyone has a device | Refused (409) | Done (before this change) |
| Upgrading a v3 conversation to MLS in place | Manual, from the key panel | Done (before this change) |
| Retiring v3: `V3_CONVERSATIONS=no-new` / `read-only` | Operator switch, default `allow` | Done (this change) |
| Counting what still uses v3 (`php bin/ams protocol:stats`) | CLI | Done (this change) |
| Transparency log Merkle proofs | SHA-256 hashes | Not affected by known quantum attacks |
| Identity wrapping (password, recovery code, passkey PRF) | Symmetric (Argon2id / BLAKE2b, AEAD) | Not affected beyond Grover; no action |
| History handed to a new device of the same account | `crypto_box_seal` to the account X25519 key, via the server | Gap. Deferred, plan below |
| Backup files | `crypto_box_seal` to the account X25519 key | Gap. Deferred, plan below |
| v3 conversations | X25519 sealed epoch keys | Being retired, plan below |
| Call media (WebRTC DTLS-SRTP) | Whatever the browser negotiates; usually classical | Deferred, depends on browsers |
| TLS to the server and between servers | Whatever the TLS terminator negotiates | Operator configuration, implementable now |
| Privacy relay envelope | `crypto_box_seal` to the relay gate X25519 key | Low priority (metadata only) |
| MLS credentials and device bindings | Ed25519 | Deferred (PQ-AUTH.md) |
| Transparency log heads, witness cosignatures | Ed25519 | Deferred, highest priority among signatures |
| Federation request and document signatures | Ed25519 | Deferred, low urgency |
| Backup signature | Ed25519 | Deferred, fix together with the backup format |
| Release signing | Sigstore (upstream) | Upstream, nothing to do in this repo |
| Signed randomness | random.org RSA-4096 | No PQ work needed, see below |
| Olm / Megolm in `core/src/olm.rs` | Classical, compiled into the wasm core, no JavaScript caller | Implementable now: remove |

## 1. What is already post-quantum

New MLS groups run `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` through
`openmls` 0.9.2 and `openmls_rust_crypto` 0.6.0 with the
`draft-ietf-mls-pq-ciphersuites` feature (the KEM is the `x-wing` 0.1.1 crate over
`ml-kem` 0.3.4, per `core/Cargo.lock`). Every epoch secret, and so every message key,
depends on an X-Wing encapsulation. The code point is OpenMLS's provisional 0x004F;
the draft ([draft-ietf-mls-pq-ciphersuites-08](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/),
18 November 2026, IETF Last Call ended 2026-12-03, on the 2026-12-17 IESG telechat)
requests 0x0010. OpenMLS 0.10.0 (2026-11-23) changed the PQ KEM encodings to follow
draft-ietf-hpke-pq and cannot interoperate with 0.9.x groups, so the upgrade to
registered code points will be a group re-key, which the policy mechanism below
already supports.

The browser refuses a signed ciphersuite policy that allows anything but the two
hybrid suites (`MINIMUM_SUITES` in `public/assets/mls.js`) and re-keys a group found
on a weaker suite. As of this change the server refuses the same configuration
(`SuitePolicy::HYBRID_SUITES`): an operator who lists
`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` in `MLS_CIPHERSUITES` gets a
configuration error (the policy endpoint and federation fail with it until fixed)
instead of a published policy that every browser ignores. A classical suite may still be
listed in `MLS_CIPHERSUITES_DEPRECATED`, which tells clients to move groups off it. A
unit test keeps the PHP and JavaScript lists identical.

Exporter secrets taken from the MLS group (sealed-sender delivery key, fingerprints)
inherit the hybrid protection. Call signalling travels as MLS application messages,
so the DTLS fingerprints a browser checks are protected by the group.

## 2. Confidentiality gaps (harvest now, decrypt later)

These matter more than anything on the signature side, because the exposure is
happening now.

### 2.1 History sync to a new device

When a device of mine registers, an open session adds it to each MLS group and then
hands over the plaintexts it has read, sealed with `crypto_box_seal` to the account's
X25519 key, through `POST /api/devices/{device}/sync` (`welcomeOwnDevice` in
`public/assets/app.js`, PROTOCOL.md "My other devices"). The account box public key
is public (it is in the transparency log), and the server stores the blob until the
new device fetches it. A server operator, or anyone who copies the database or the
blob in transit, can keep it and open it with a quantum computer later. That would
expose MLS history that the hybrid suite otherwise protects.

Fix options, in order of preference:

1. Carry the history inside MLS. The new device is already a member of the group by
   the time the history is sent, but sending it as a group message would show it to
   every member, including people who joined after those messages. Send it instead
   in a group that contains only the account's own devices ("self group"), created
   with the same hybrid suite and the same device bindings. No new primitive, no new
   key type in the log. It needs core and `mls.js` work and a self-group lifecycle
   (devices added and revoked), so it is a design change, not a patch.
2. Seal with X-Wing instead of X25519. libsodium 1.0.22 (April 2026) has
   `crypto_kem_*` with X-Wing as the default, but the vendored libsodium.js build in
   `public/assets/vendor` exposes no `crypto_kem_*` function, and an X-Wing seal
   would also need a new per-account KEM public key in the transparency log plus a
   symmetric layer on top of the KEM output. HPKE with X-Wing is available in the
   core through `hpke-rs` 0.7, but OpenMLS 0.10 just changed those KEM encodings
   (draft-ietf-hpke-pq), so its wire format is still moving.

Status: deferred. Not implementable safely as a small change; option 1 is the
recommended design. Until then, PROTOCOL.md and SECURITY.md should say that history
sync is protected by X25519 only.

### 2.2 Backup files

`public/assets/backup.js` writes `"AMS-BACKUP-1\n" || crypto_box_seal(sig || gzip(json),
account X25519 key)`. A backup is a long-lived file the user keeps, often in cloud
storage. Anyone who gets a copy can open it with a quantum computer later, since the
recipient key is public.

Fix: a version 2 backup format encrypted with XChaCha20-Poly1305 under a symmetric
key. The simplest choice is a key derived from the account's secret identity key with
`crypto_kdf_derive_from_key` and a backup label: the identity key is itself only ever
stored under symmetric wraps (password via Argon2id, recovery code, passkey PRF), so
the existing "recover the account, then restore the file" flow keeps working and no
X25519 step remains. A user-chosen passphrase (`crypto_pwhash`) is the alternative.
Symmetric encryption with a 256-bit key is not practically affected by known quantum
attacks. Version 1 files stay restorable. The
Ed25519 signature inside the backup (it proves the file was made by this account)
can stay as it is for now; see section 3.

Status: deferred to a separate change (new file format and UI). Implementable with
libsodium today; nothing in it needs a new primitive.

### 2.3 Legacy v3 conversations

v3 seals each epoch key to every member with `crypto_box_seal` (X25519). The sealed
keys and the ciphertext are stored on the server. Section 5 is the migration plan.
Note that upgrading a conversation to MLS protects what follows, not what came
before: the old epochs, their sealed keys and their ciphertext stay on the server and
stay exposed to someone who copied them.

### 2.4 Call media

`public/assets/calls.js` runs media over WebRTC DTLS-SRTP. The SRTP keys come from
the DTLS handshake's key exchange, which is classical unless the browser negotiates a
hybrid group. Status as found in December 2026:

- RFC 10024 (August 2026, Proposed Standard) defines X25519MLKEM768 for TLS 1.3.
  WebRTC needs DTLS 1.3 to use it.
- A dimpl issue ([algesten/dimpl#188](https://github.com/algesten/dimpl/issues/188),
  opened 2026-10-18) records Chrome 155 and Edge 155 offering X25519MLKEM768 first in
  their DTLS 1.3 ClientHello. Other reports say libwebrtc keeps it behind the
  `WebRTC-EnableDtlsPqc` field trial. I could not settle which is the default.
- Mozilla's enterprise policy documentation for `PostQuantumKeyAgreementEnabled`
  ([firefox-admin-docs](https://firefox-admin-docs.mozilla.org/reference/policies/postquantumkeyagreementenabled/))
  states that the hybrid key agreement covers WebRTC as well as TLS and HTTP/3.
- No browser supports ML-DSA in WebRTC certificates, and none is needed here: the
  fingerprints are authenticated by MLS.

The route that does not depend on the browser's DTLS is end-to-end media encryption
with SFrame ([RFC 9605](https://www.rfc-editor.org/rfc/rfc9605), which describes key
management from MLS exporter secrets), applied through the WebRTC Encoded Transform
API, with keys exported from the conversation's MLS group so that call media would
inherit the hybrid suite. The Rust `sframe` crate (1.x on crates.io, implements RFC
9605) could run in the wasm core. Chrome's intent to ship the standard Encoded
Transform API (`RTCRtpScriptTransform`) is from August 2025; Firefox has shipped it
since 117. This is a media pipeline change and needs testing across browsers.

Status: deferred. Until then, call media is post-quantum only when both browsers
negotiate a hybrid DTLS group.

### 2.5 Transport (TLS)

TLS protects metadata (who talks to the server, sizes, timing, session cookies),
not message content, which is already end-to-end encrypted. Hybrid key exchange is
cheap to turn on:

- Browsers offer X25519MLKEM768 by default: Chrome since 131 (Google,
  [A new path for Kyber on the web](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html)),
  Firefox desktop since 132, Safari on iOS / macOS 26
  ([Apple](https://support.apple.com/en-gb/122756)).
- Go 1.24 enables X25519MLKEM768 by default in `crypto/tls`, and Caddy 2.10 and later
  (built with Go 1.24) puts it first. The bundled `docker/Caddyfile` runs Caddy 2.8 on
  plain `:80` with `auto_https off`, so TLS is terminated by whatever the operator
  puts in front. That terminator should negotiate X25519MLKEM768: Caddy 2.10 or
  later, or nginx / Apache built against OpenSSL 3.5 or later, whose default
  keyshares are X25519MLKEM768 and X25519
  ([OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes),
  3.5.0 released 2025-04-08). Use 3.5.6 or later because of CVE-2026-2673 (group
  selection with the `DEFAULT` keyword).
- Federation and the randomness providers use PHP's curl
  (`src/Federation/CurlTransport.php`, `src/Entropy/CurlTransport.php`). With
  libcurl built against OpenSSL 3.5 or later, X25519MLKEM768 is offered without code
  changes. Check the image with `php -r 'echo OPENSSL_VERSION_TEXT;'` and `curl -V`.
  Forcing a group list with `CURLOPT_SSL_EC_CURVES` would break against older
  OpenSSL, so it is better left to the library default.
- Tor onion services (docs/TOR.md) use classical keys; there is nothing to configure.

Status: operator configuration, implementable now, no code change.

### 2.6 Privacy relay

`public/assets/relay.js` seals the request path and a reply key to the relay gate's
X25519 key. The body inside is an MLS ciphertext already, so a future decryption
reveals which endpoint was called through the relay, not message content. Low
priority; it would follow whichever KEM the history sync ends up using.

## 3. Signatures, per component

No signature here can be harvested and forged later in the way ciphertext can be
decrypted later: forging needs the quantum computer at the time of use. What changes
the urgency is how long a signed thing stays trusted after it is made.

Common facts for all rows (details and citations in [PQ-AUTH.md](PQ-AUTH.md)):

- Standard: ML-DSA, FIPS 204 (August 2024). For MLS, the three ML-DSA suites in
  draft-ietf-mls-pq-ciphersuites-08 (pure ML-DSA, no hybrid signature suite). For
  X.509, composite ML-DSA + Ed25519 in RFC 10073 (November 2026); for JOSE/COSE,
  draft-ietf-jose-pq-composite-sigs (working group draft). There is no composite
  scheme for MLS, and defining one would be inventing a protocol.
- Libraries: RustCrypto `ml-dsa` 0.1.2 (already in `core/Cargo.lock` through
  `openmls_rust_crypto`, compiles to wasm, pre-1.0 and by its own statement never
  independently audited, one verification CVE fixed in 2026); `libcrux-ml-dsa`
  0.0.12 (partly formally verified, pre-0.1, not used by OpenMLS for signatures).
- PHP has no ML-DSA: libsodium 1.0.22 added KEMs, not signatures, and ext-sodium
  follows libsodium. The available PHP bindings (ext-pqcrypto, liboqs-php) are
  untagged or marked not for production. OpenSSL 3.5 implements ML-DSA, but PHP's
  openssl extension has no ML-DSA signing API yet. The realistic server path is FFI
  to the native `ams-core` build, so browser and server share one implementation.
- Browsers: Chrome runs an origin trial of ML-DSA and ML-KEM in WebCrypto from
  Chrome 151 to 154 (intent posted 2026-06-17, flag `webcrypto-pqc`), based on the
  WICG "Modern Algorithms in the Web Cryptography API" draft. It is not available by
  default in any browser I could confirm, so the wasm core is the only browser path.
- Migration pattern for everything outside MLS: dual signatures. Add an ML-DSA
  signature next to the Ed25519 one under a separate domain label, verify both when
  present, then require both, and only later consider dropping Ed25519. Every
  verifier must check each signature it accepts on its own; no combined construction
  is needed or wanted.

| Component | Lifetime of trust | Urgency | Path | Implementable now? |
|---|---|---|---|---|
| MLS credentials and leaf signatures | One session; each message is verified on receipt | Low | Move groups to an ML-DSA MLS suite once registered code points ship in OpenMLS; a re-key moves each group | No: provisional code points, unaudited `ml-dsa`, no hybrid suite, OpenMLS 0.10 migration first |
| Device bindings (identity key signs device key) | Verified when a device is added; kept in the log | Low to medium | Dual-sign new bindings with an ML-DSA identity key published in the log | No: needs a PQ identity key in the log and a server verifier (FFI) |
| Transparency log heads | Long: a client that pins a head trusts the history behind it | Highest among signatures | Dual-sign heads (Ed25519 + ML-DSA-44). C2SP updated its tlog signature spec to allow ML-DSA, and TrustFabric's staging witnesses return ML-DSA-44 cosignatures ([transparency.dev blog](https://blog.transparency.dev/trustfabric-and-post-quantum)) | No: server-side signing needs the FFI path to `ams-core` and an audited `ml-dsa` |
| Witness cosignatures | As log heads | Highest among signatures | Same as log heads; follow C2SP tlog-cosignature if AMS moves to that format | No, same reason |
| Federation documents and request signatures | Seconds to minutes; checked on receipt, over TLS | Low | Dual signatures once both servers have the FFI verifier | No |
| Backup signature (proves the file came from this account) | As long as the file is kept | Medium | Fix with the backup v2 format (section 2.2); an ML-DSA signature needs the account PQ key above | No |
| Release signing (Sigstore, `.github/workflows/release.yml`) | As long as a release is verified | Upstream | Sigstore added ML-DSA to its protobuf specs; Fulcio, Rekor and the public instance wait for vetted ML-DSA in Go's `crypto` ([Sigstore blog](https://blog.sigstore.dev/post-quantum-2025/)) | Nothing to do here until upstream ships |

Why log heads come first among signatures: the Merkle tree, inclusion proofs and
consistency proofs are SHA-256 and stay sound. What a future attacker could forge is
a head signature (and, with more work, every witness cosignature). A browser that
already pinned a head would still detect a rewritten history through the consistency
proof, so the exposure is to clients with no pinned state and to anyone checking old
heads later. Signing volume is low (one head per append), so ML-DSA's size and speed
cost almost nothing here, unlike per-message MLS signatures. Once a server-side ML-DSA
path exists, this is the first place to use it.

Hash-based signatures (SLH-DSA, FIPS 205; or stateful LMS/XMSS) are a natural fit for
low-volume log signing, but RustCrypto `slh-dsa` 0.1.0 carries the same "never
independently audited" statement, and stateful schemes need careful state handling on
the server. ML-DSA follows what C2SP and Sigstore chose.

## 4. Signed randomness (random.org)

What the noise does today: for v3 conversation keys only, the browser computes
`key = BLAKE2b-256("ams:key-mix:v2\0" || noise || 32 local random bytes)`. The noise is
published in the ledger, so it was never secret; the key's secrecy rests entirely on
the 32 local bytes. The random.org RSA-4096 signature (PKCS#1 v1.5, SHA-512) proves
provenance: that the bytes came from random.org and were handed out once. MLS keys do
not use the noise at all; OpenMLS draws from the browser CSPRNG.

What a quantum attacker gains: the ability to forge random.org signatures, so a ledger
entry could claim to be random.org noise when it is not. Key secrecy is unaffected, because the local bytes are mixed in and the noise is
public anyway. For the same reason the noise is not much of a backstop for a broken
local CSPRNG: every batch is in the public ledger, so an attacker who could predict
the local bytes would only have to try the chunks of the published batches.

Alternatives that keep "publicly verifiable external randomness":

- drand quicknet (League of Entropy): a threshold BLS beacon, scheme
  `bls-unchained-g1-rfc9380`, a round every 3 seconds, chain hash
  `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971` (from
  `https://api.drand.sh/<hash>/info`, fetched 2026-12-05). Its strength is that no
  single operator can bias or predict a round. BLS on BLS12-381 is not post-quantum,
  and I found no announced PQ migration.
- NIST Randomness Beacon 2.0: one pulse of 512 bits per minute. The live pulse on
  2026-12-05 reports `cipherSuite 0` with a 512-byte (RSA-4096) signature, so it is not
  post-quantum either.
- Combining several beacons (for example random.org, drand and NIST) makes the input
  harder for any one provider to bias. It does not make the key stronger, since the
  noise is public.

Recommendation: no post-quantum work here. None of the beacons offers PQ signatures,
and none needs to, because the noise contributes provenance, not secrecy. Keep
random.org for v3 while v3 exists. When v3 is retired, the signed noise no longer
feeds any key; keep the ledger as a transparency feature if wanted, and describe it as
such. Wiring external randomness into OpenMLS's key generation would mean replacing
its RNG and is not worth the risk.

## 5. Retiring v3

### What still uses v3

- Conversations created before MLS existed.
- Conversations created while some participant had no registered device. The server
  refuses a new v3 conversation only when *every* participant has a device
  (`ChatService::refuseDowngrade`); otherwise the browser falls back to v3
  (`startDirect` and `createGroup` in `public/assets/app.js`), and it goes straight
  to v3 when the browser could not start the MLS core.
- A device is registered by the browser at sign-in, so the people who keep v3 alive
  are accounts that have not signed in since MLS shipped, or that only use a browser
  where the wasm core fails to load.
- Federated conversations are MLS only.
- `core/src/olm.rs` (vodozemac 0.12 Olm and Megolm) is compiled into the wasm core and
  exported, but nothing in `public/assets` calls it. It is classical and unused; it
  is not part of v3 either.

`php bin/ams protocol:stats` (this change) reports, from the database: the number of
v3 conversations, how many are ready to move (every member has an active device, which
the upgrade requires), how many are waiting, how many distinct members of v3
conversations have no device, and how many MLS conversations still carry v3 history.

### The switch (this change)

`V3_CONVERSATIONS` in `.env`:

| Value | New v3 conversation | v3 message or rotation | v3 history | Upgrade to MLS |
|---|---|---|---|---|
| `allow` (default, unchanged behaviour) | Only if someone has no device | Accepted | Readable | Allowed |
| `no-new` | Refused (409) | Accepted | Readable | Allowed |
| `read-only` | Refused (409) | Refused (403) | Readable | Allowed |

An unknown value is a configuration error, not a silent fallback to `allow`. Looking
up an existing direct conversation still works under every value. The upgrade path
(`POST /api/mls/conversations/{id}/migrate`) is separate code and keeps working, so a
read-only conversation moves to MLS as soon as every member has a device. Read-only
uses 403 because the client retries a 409 on send after reloading the conversation,
which cannot help here. Covered by `tests/Integration/LegacyProtocolTest.php` and
`tests/Unit/Chat/LegacyProtocolTest.php`.

Cost of `no-new`: someone with a device cannot start a conversation with someone who
has none; the error asks them to have that person sign in once. That is the trade:
every new conversation gets hybrid key establishment.

### Plan

1. Now: deploy this change, run `protocol:stats`, and set `V3_CONVERSATIONS=no-new`
   on deployments that can accept the cost above. Nothing else changes.
2. Next release, client side (implementable now, not done here because it touches
   the `app.js` and `mls.js` code another change is editing): when a v3 conversation
   is opened and every member has a device, offer the existing in-place upgrade
   prominently instead of only in the key panel, or run it automatically for the first
   member who opens it. The server already refuses the upgrade unless every member is
   covered, and handles races (409 on epoch mismatch).
3. Make `no-new` the default after a release with notice.
4. Switch to `read-only` once `protocol:stats` shows few conversations ready but not
   moved. Waiting conversations stay readable and move when their last member signs
   in.
5. Remove the v3 write paths (`ChatService::create`, `send` and `rotate` for v3, the
   browser's v3 sealing in `startDirect`, `createGroup` and `rotate`, the entropy draw
   for keys) in a later release. Keep the v3 *read* path (opening sealed epoch keys,
   verifying and decrypting old envelopes) for as long as history is kept.
6. The old v3 history stays on the server under X25519-sealed keys, and that exposure
   cannot be undone by the server, which has no keys. Two options, both deferred and
   both needing a design: let members re-encrypt their readable v3 history into the
   MLS-protected local store and then delete the sealed epoch keys and ciphertext of
   upgraded conversations from the server; or leave it and document it. Deleting
   server-side history loses it for any device that has not opened it, so this needs
   an explicit user action.

Removing the v3 protocol does not remove X25519 sealing from AMS: history sync and
backups also use the account X25519 key (section 2). Those have to be fixed on their
own.

## 6. Recommended order

1. Operators: terminate TLS with X25519MLKEM768 (section 2.5). Configuration only.
2. Deploy this change; measure with `protocol:stats`; set `V3_CONVERSATIONS=no-new`.
3. History sync and backups off X25519 (sections 2.1, 2.2). These are live
   harvest-now-decrypt-later exposures of MLS history. Backups: symmetric v2 format
   with libsodium. History sync: a self group in MLS, or a symmetric key derived from
   the account identity secret (every device of the account holds it), using libsodium
   only. Either needs browser tests run against the full stack.
4. Client nudge or automatic upgrade of v3 conversations (section 5, step 2), then
   `no-new` by default, then `read-only`.
5. Remove the unused Olm/Megolm exports from the wasm core (smaller attack surface and
   binary; needs the wasm rebuild CI already does).
6. Upgrade to OpenMLS 0.10.x and, once draft-ietf-mls-pq-ciphersuites is an RFC with
   registered code points in an OpenMLS release, re-key groups onto the registered
   hybrid suite through the existing policy mechanism.
7. SFrame for call media with keys from the MLS exporter (section 2.4).
8. Server-side ML-DSA through FFI to `ams-core`, first for dual-signed log heads and
   witness cosignatures, then device bindings and backups, when `ml-dsa` reaches 1.0
   or an independent audit.
9. ML-DSA MLS credentials: only with registered code points and a reviewed
   implementation; PQ-AUTH.md lists the conditions.

## 7. Sources

Checked between 2026-12-04 and 2026-12-05 unless dated otherwise.

- draft-ietf-mls-pq-ciphersuites-08 and its datatracker status:
  https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/
- OpenMLS changelog (0.9.0 2026-08-25, 0.10.0 2026-11-23):
  https://github.com/openmls/openmls/blob/main/CHANGELOG.md
- Crate versions in use: `core/Cargo.lock` (openmls 0.9.2, openmls_rust_crypto 0.6.0,
  openmls_traits 0.6.0, x-wing 0.1.1, ml-kem 0.3.4, ml-dsa 0.1.2, hpke-rs 0.7.0,
  libcrux-ml-kem 0.0.10, vodozemac 0.12.0)
- RustCrypto ml-dsa: https://docs.rs/ml-dsa/ ; CVE-2026-24850:
  https://nvd.nist.gov/vuln/detail/CVE-2026-24850
- libsodium 1.0.22 release and key encapsulation docs:
  https://github.com/jedisct1/libsodium/releases ,
  https://doc.libsodium.org/doc/public-key_cryptography/key_encapsulation
- RFC 10073 (composite ML-DSA), RFC 9955 (hybrid signature terminology),
  draft-ietf-jose-pq-composite-sigs: see PQ-AUTH.md section 5
- Chrome WebCrypto PQC intent to experiment (2026-06-17):
  https://groups.google.com/a/chromium.org/g/blink-dev/c/TF8y175J3YU ;
  WICG draft: https://wicg.github.io/webcrypto-modern-algos
- RFC 10024 (hybrid ML-KEM key agreement for TLS 1.3, August 2026):
  https://datatracker.ietf.org/doc/rfc10024/
- OpenSSL 3.5 release notes: https://openssl-library.org/news/openssl-3.5-notes ;
  CVE-2026-2673: https://bugzilla.redhat.com/show_bug.cgi?id=2447327
- Go `crypto/tls` defaults: https://go.dev/src/crypto/tls/defaults.go ; Caddy PR adding
  X25519MLKEM768: https://github.com/caddyserver/caddy/pull/6542
- Chrome ML-KEM in TLS: https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html ;
  Apple: https://support.apple.com/en-gb/122756 ; Firefox policy:
  https://firefox-admin-docs.mozilla.org/reference/policies/postquantumkeyagreementenabled/
- WebRTC: https://github.com/w3c/webrtc-extensions/issues/207 ,
  https://github.com/algesten/dimpl/issues/188 ; SFrame RFC 9605:
  https://www.rfc-editor.org/rfc/rfc9605 ; sframe crate: https://docs.rs/sframe/ ;
  Encoded Transform intent to ship:
  https://groups.google.com/a/chromium.org/g/blink-dev/c/QeosFeu-d8A
- Transparency logs and ML-DSA: https://blog.transparency.dev/trustfabric-and-post-quantum ;
  C2SP tlog-cosignature: https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md
- Sigstore: https://blog.sigstore.dev/post-quantum-2025/
- drand quicknet: https://drand.love/blog/2023/10/16/quicknet-is-live and the `/info`
  endpoint above
- NIST Randomness Beacon 2.0: https://csrc.nist.gov/projects/interoperable-randomness-beacons/beacon-20
  and https://beacon.nist.gov/beacon/2.0/pulse/last
