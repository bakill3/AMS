# Roadmap

Where AMS stands and where it is going. **Done** means the feature is in the
code, wired into the app and covered by tests that run in CI. Nothing here has
been independently audited.

## Done

- MLS (RFC 9420) direct and group conversations on the hybrid post-quantum
  ciphersuite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (OpenMLS 0.9,
  compiled to WebAssembly from `core/`).
- Ciphersuite policy: the server publishes which suites are allowed, preferred
  and deprecated, signed with the transparency log key and versioned; browsers
  pin the version, publish key packages on the preferred suite and re-key a
  group on a deprecated suite before the next message. Three suites compiled
  in (hybrid AES-128, hybrid AES-256, classical X25519).
- Sealed sender for MLS conversations: application messages are posted without
  a session and stored with no sender.
- Device identities with cryptographic revocation; a new device is added to
  every group by an open session and receives its opened history.
- Migration of older v3 conversations to MLS in place, keeping the history
  readable.
- Key transparency: RFC 9162 Merkle log, signed tree heads, client-side proof
  verification, independent witnesses with gossip and a client quorum, device
  bindings in the log, an inspector that checks every MLS leaf against the log.
- Auditable entropy: signed random.org batches in a public ledger with gap
  detection, browser verification, provider failover with health tracking, the
  ANU QRNG as an unsigned second provider.
- Private contact discovery by hash bucket.
- Tor hidden service profile with `Onion-Location`.
- Replies with quotes, six-emoji reactions, edits, deletions, forwarding,
  mentions and disappearing messages, all inside the encrypted payload so the
  server stores indistinguishable rows.
- Account recovery with an offline code that wraps the identity in the browser;
  the server stores a hash and a ciphertext it cannot open.
- Federated identity: `/.well-known/ams` server document signed by the log key,
  signed server-to-server requests with pinned keys, and `name@host` lookups
  verified against the remote transparency log (head, inclusion and
  consistency proofs) before a client sees them.
- Conversations across servers: the creator's server orders the MLS group, other
  servers mirror it and forward their members' posts, key packages are claimed
  through the member's server and checked against their log, and an ordered,
  retrying outbox carries commits, messages, Welcomes, delivery keys and device
  revocations between servers.
- Privacy relay for sealed-sender posts: a one-file relay anyone can run,
  requests and answers sealed with libsodium boxes, the server's gate key signed
  by the transparency log, relays allow-listed in the page's CSP.
- Large files up to 2 GiB in MLS conversations: sealed 1 MiB chunks bound to their
  position, uploads that resume after a reload or a dropped connection, and
  downloads decrypted chunk by chunk.
- Encrypted backup files of MLS history, sealed with HPKE and the X-Wing hybrid KEM to
  a key derived from the account identity and signed by it, restorable after account
  recovery on a new device. History handed to a new device uses the same seal.
- Shared documents: plain text edited by several members at once, merged with an
  RGA CRDT in each browser, every edit an end-to-end encrypted message.
- Chat folders: built-in views plus custom folders, encrypted in the browser and
  synced across the account's devices with compare-and-set versions.
- Communities and channels: a community groups people and conversations, and
  in a channel only the owner and admins post. Posts are sealed, so every
  member's browser checks the MLS sender against the admin list itself.
- Zero-knowledge accounts, passkeys with WebAuthn PRF, encrypted attachments,
  fixed-size padding, cover traffic (opt in, per browser).
- CI: PHPUnit on PHP 8.2 to 8.4, PHPStan level 8, Rust tests, rustfmt and
  clippy on a pinned toolchain, 60 seconds of fuzzing per target, JavaScript
  property and differential tests, Docker smoke test, four Playwright suites
  against two federated servers, dependency advisories, CycloneDX SBOM
  ([docs/TESTING.md](docs/TESTING.md)).
- Key packages checked before a device is added: the package must match a
  logged, unrevoked device binding signed by the account's identity key.
- A ciphersuite floor in the client: no policy may allow a suite weaker than
  hybrid ML-KEM-768 + X25519.
- Reproducible wasm: `core/build-wasm.sh` runs in a digest-pinned container,
  and CI fails if the committed module differs from a fresh build.
- Signed releases: tagged builds carry a cosign keyless signature over their
  checksums and SLSA build provenance; the latest is `v0.2.1-experimental`
  ([docs/RELEASES.md](docs/RELEASES.md)).

## In progress

- Traffic shaping: cover traffic exists; adaptive padding across message
  kinds and receipt timing are not done.

## Planned

- Post-quantum signatures once OpenMLS ships registered code points
  ([docs/PQ-AUTH.md](docs/PQ-AUTH.md)); a policy pushed to clients mid-session,
  where today they pick it up at the next sign-in.
- Device sync without an open session.
- Anonymous delivery queues; relaying of fetches as well as posts.
- Moving a conversation's hosting server, membership changes from any server,
  and identity portability.
- More on-device AI: summaries, translation, transcription and writing help, on the
  same pinned, self-hosted runtime as search by meaning (PROTOCOL.md §12).
- Production engineering: horizontal scaling, object storage for attachments,
  backpressure, long fuzzing campaigns, a written threat model.
- Independent entropy-ledger witnesses; verified entropy as a supplementary
  source for MLS groups (they currently use the browser CSPRNG only).

## Not planned for now

Native mobile and desktop clients. The web client is the product until the
items above are done.
