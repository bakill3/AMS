# Roadmap

What AMS is meant to become, item by item, and where each item stands. The
status column is the honest one: **done** means it exists in the code, is wired
into the app and has tests that ran. **core** means the primitive exists in the
Rust crate with tests but the app does not use it yet. **partial**, **planned**
and **blocked** mean what they say. PROGRESS.md has the running log.

## 1. Cryptographic protocol

| Item | Status | Where |
|---|---|---|
| Per-message keys, forward secrecy, post-compromise security (Double Ratchet) | core | `core/src/olm.rs` (vodozemac Olm) |
| Asynchronous session setup from prekeys (X3DH-style triple DH) | core, not wired | vodozemac Olm is in the crate. Direct chats use a two-member MLS group on purpose: it gives the same asynchronous setup from key packages, the same per-message forward secrecy and post-compromise security, plus multi-device, hybrid post-quantum key establishment and the device ledger for free, all through one code path. Olm would add a second ratchet to persist, sync and audit, and would be classical-only. It stays available for a future Matrix bridge. |
| Prekey distribution, replenishment, expiry | partial | MLS key packages: 20 published per device, topped up below 10, one consumed per claim. No expiry yet. |
| MLS (RFC 9420) groups | done | `core/src/mls.rs` (OpenMLS 0.9), `public/assets/mls.js`, `src/Mls/DeliveryService.php`. New direct and group chats use MLS when every participant has a device with key packages; otherwise v3. |
| Group membership changes with cryptographic removal | done | add and remove commit through the MLS delivery service; the server orders commits by epoch and refuses stale ones |
| Hybrid post-quantum key establishment (ML-KEM) | done for MLS | New groups use `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (X-Wing: ML-KEM-768 + X25519) from draft-ietf-mls-pq-ciphersuites, as implemented by the OpenMLS RustCrypto provider. Signatures stay Ed25519, so authentication is not PQ. Groups made before keep the classical suite. v3 conversations have no PQ at all. |
| Replay protection within a conversation and epoch | done | signed counter (envelope v3); Olm and MLS refuse replays natively |
| Downgrade protection / authenticated version negotiation | done | a conversation is pinned to the protocol it was created with: the server refuses mixed envelopes (422) and v3 creation when everyone has an MLS device (409); the client refuses to decode an envelope of the wrong version. The v3 envelope version sits inside the signature; MLS authenticates its own framing. |
| Migration of v3 conversations to hybrid MLS | done | `POST /api/mls/conversations/{id}/migrate` and an "Upgrade to MLS" button in the v3 key panel. The old epochs stay readable with the keys members already hold; new messages take the group ratchet, hybrid PQ key exchange and sealed sender. The server refuses unless every member has an MLS device, and refuses v3 traffic afterwards. Old rows keep their v3 properties. PROTOCOL.md §8. |
| Out-of-order delivery | done | MLS secret tree in production; Olm skipped-key store in the core |
| Deniable authentication | core | Olm messages are MAC'd, not signed (deniable); current v3 envelopes are Ed25519-signed (not deniable) |
| Device-specific identities, multi-device, revocation | done | each browser profile is a device with its own MLS signature key, bound to the account key and logged in the transparency log (bindings and revocations). Revocation is cryptographic: the server tracks which devices sit in each group, blocks sending until a member commits the leaf out, and the next sender does that automatically. A new device is added to every group by the owner's open session and receives that session's opened history sealed to the account key. Not done: history for a device added while no other session is open. |
| Adversarial tests (forged devices, replay, concurrent commits, revoked devices, downgrade, claim races, bad cosignatures) | done | `tests/Integration/AdversarialTest.php`, 13 tests against the service layer; the browser scenario covers revocation, history transfer and an injected v3 envelope |
| Post-quantum authentication (ML-DSA credentials) | investigated, not started | [docs/PQ-AUTH.md](docs/PQ-AUTH.md): the MLS draft has pure ML-DSA suites but no hybrid, OpenMLS ships them on provisional code points it has already changed once, no audited wasm-capable crate exists, and PHP has no verifier. Wait for registered code points and OpenMLS 0.10 stable. |
| Domain separation, protocol versioning | done | every AAD, signature and KDF has a labelled prefix |

## 2. Rust core

| Item | Status |
|---|---|
| Crate with Olm, Megolm, MLS wrappers | done |
| WebAssembly build for the browser | done (`public/assets/core`) |
| FFI for Flutter, native for Tauri | planned |
| Entropy conditioning, key transparency verification in Rust | planned (currently JS and PHP) |
| Zeroisation | partial (vodozemac zeroises its own state; our wrapper holds no secrets) |

## 3. Entropy engine

| Item | Status |
|---|---|
| Signed random.org batches, browser-verified | done |
| Public ledger with gap detection | done |
| Local CSPRNG always mixed in | done |
| Other providers (quantum RNG, hardware), failover, health | done for ANU QRNG | `src/Entropy/FailoverSource.php` tries providers in order with a per-provider cooldown and keeps health in Redis; the entropy inspector shows it. `AnuQrngSource` adds the ANU Quantum Numbers API. ANU does not sign, so its bytes are mixed in, never enter the ledger, and the key is labelled unverified. No hardware provider. |
| Independent ledger witnesses | planned (the transparency log has them, the entropy ledger does not) |
| Verified entropy as a supplementary source for MLS groups | planned. MLS groups currently draw randomness from the browser CSPRNG through OpenMLS only; the signed noise seeds v3 keys. |
| Live-provider validation | **outstanding**: no API key in this environment; verification is tested with fixtures only |

## 4. Key transparency

| Item | Status |
|---|---|
| RFC 9162 Merkle log, signed tree head, inclusion and consistency proofs | done |
| Client TOFU of the log key, own-entry audit | done |
| Crypto inspector cross-checks the MLS tree with the log | done | Every leaf in the group inspector shows its Ed25519 key and whether the transparency log binds that key to that device for that account; a leaf the log never saw is flagged. The cipher view shows MLS rows as the server holds them (no sender, sealed tag) and the credential that decrypted them; members can compare a hash of the epoch's delivery key. |
| Independent witnesses, gossip, client quorum | done | `src/Transparency/Witness.php`, `bin/ams transparency:witness`. Witnesses cosign heads they checked against their own copy and cross-check every other witness's signed claim against their own leaves, so a server that keeps one consistent history per witness is caught by the witnesses themselves. Clients pin the witness set on first use, alarm if a witness is dropped, and require a majority of pinned witnesses to have cosigned a prefix of the head. Nobody runs a public witness for this project yet. |
| Device registration in the log | done (`type: device` entries; the audit keeps them apart from identity entries) |

## 5. Metadata resistance

| Item | Status | Notes |
|---|---|---|
| Sealed sender | done for MLS groups | Application messages are posted with no session; the stored row has no sender or device. Membership is proved with an HMAC under a per-epoch key exported from the group, so an outsider cannot post and a departed member loses the key at the next commit. Recipients attribute from the MLS credential. Commits still carry a session, because the server has to keep its device ledger. |
| Hide the poster's network address | done over Tor | A sealed post still comes from the sender's IP on the clear web. Over the onion address the server sees a Tor circuit instead. |
| Private contact discovery | done (k-anonymity) | No name search on the server. The browser hashes the full username and asks for one of 256 buckets, then matches locally; people you already talk to are matched in the browser. Weak at small scale, since buckets hold few names; honest about that in PROTOCOL.md §1. |
| Tor / relay transport | done (hidden service) | `docker compose --profile tor up` publishes Caddy as a v3 onion service (`docker/torrc`); `ONION_ADDRESS` adds an `Onion-Location` header and the footer shows a badge on the onion origin. No separate relay; see `docs/TOR.md` for what Tor does and does not change (passkeys are per host, timing is untouched). |
| Traffic shaping against timing analysis | planned | |

## 6. Federation, 7. Mesh, 8. Native apps, 9. Local AI, 10. Calls, 11. Communities, 12. Plugins

Planned. None started. These need the device-identity and ratchet work first.

## 13. Messaging features

| Item | Status |
|---|---|
| Direct and group chats, attachments, padding, epochs | done |
| Replies, edits, reactions, forwarding, mentions, pins, search, disappearing messages | planned |

## 14. Backend

| Item | Status |
|---|---|
| PHP app, ReactPHP realtime server, Redis streams, MariaDB, Caddy | done |
| Horizontal scaling, S3 attachments, outbox, Kubernetes | planned |

## 15. Security hardening, 16. Testing, 17. Supply chain

| Item | Status |
|---|---|
| PHPUnit (52 tests), PHPStan level 8, HTTP smoke test, CI on PHP 8.2 to 8.4 | done |
| Browser scenarios (Playwright): v3 flow and MLS flow with three tabs | done (`tests/browser/`, CI job `browser`) |
| Rust tests (6, covering ratchet properties) | done |
| Rust and wasm build in CI | done |
| Dependency advisories (`cargo audit`, `composer audit`, `npm audit`) | done, CI job `audit`. `core/.cargo/audit.toml` lists six ignored RustSEC advisories, each checked with `cargo tree -i` on both targets: four are lockfile-only (optional OpenMLS providers never compiled), crypto-bigint is compiled but only reached by the P-curve suites this crate never selects, curve25519-dalek 4.1.3 is compiled but its buggy AVX-512 path is gated behind a nightly cfg. All six are fixed only in the openmls 0.10 release candidates, which change key derivation for the PQ suite; taking that is a migration, not an update. |
| SBOM | done, CI job `sbom`. Syft writes a CycloneDX bill of materials over `composer.lock`, `core/Cargo.lock` and the browser-test lock file on every run and keeps it as an artifact; the job fails if it finds suspiciously few components. |
| Signed releases, reproducible builds | planned. The wasm module is committed as a build output and nothing checks that it matches `core/`. A rebuild on 2026-12-03 (rustc 1.100.0, wasm-bindgen 0.2.130) reproduced the JavaScript glue byte for byte but produced a wasm binary 257 bytes smaller than the committed one, so the build is not yet reproducible and a CI comparison would only fail. Pinning the toolchain in `core/rust-toolchain.toml` is the first step. |
| Fuzzing, property tests, formal models | planned |
| Independent audit | not done. AMS has not been audited. |
