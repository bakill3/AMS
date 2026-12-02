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
| Asynchronous session setup from prekeys (X3DH-style triple DH) | core | vodozemac Olm. Direct chats currently use a two-member MLS group instead; a pairwise Olm path is still open. |
| Prekey distribution, replenishment, expiry | partial | MLS key packages: 20 published per device, topped up below 10, one consumed per claim. No expiry yet. |
| MLS (RFC 9420) groups | done | `core/src/mls.rs` (OpenMLS 0.9), `public/assets/mls.js`, `src/Mls/DeliveryService.php`. New direct and group chats use MLS when every participant has a device with key packages; otherwise v3. |
| Group membership changes with cryptographic removal | done | add and remove commit through the MLS delivery service; the server orders commits by epoch and refuses stale ones |
| Hybrid post-quantum key establishment (ML-KEM) | done for MLS | New groups use `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (X-Wing: ML-KEM-768 + X25519) from draft-ietf-mls-pq-ciphersuites, as implemented by the OpenMLS RustCrypto provider. Signatures stay Ed25519, so authentication is not PQ. Groups made before keep the classical suite. v3 conversations have no PQ at all. |
| Replay protection within a conversation and epoch | done | signed counter (envelope v3); Olm and MLS refuse replays natively |
| Downgrade protection / authenticated version negotiation | partial | envelope version is inside the signature; no negotiation between clients yet |
| Out-of-order delivery | done | MLS secret tree in production; Olm skipped-key store in the core |
| Deniable authentication | core | Olm messages are MAC'd, not signed (deniable); current v3 envelopes are Ed25519-signed (not deniable) |
| Device-specific identities, multi-device, revocation | partial | each browser tab is a device with its own MLS signature key, bound to the account key and logged in the transparency log; server-side revocation exists (403 on use). No device list UI, no device-to-device history transfer. |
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
| Other providers (quantum RNG, hardware), failover, health | planned |
| Independent ledger witnesses | planned |
| Live-provider validation | **outstanding**: no API key in this environment; verification is tested with fixtures only |

## 4. Key transparency

| Item | Status |
|---|---|
| RFC 9162 Merkle log, signed tree head, inclusion and consistency proofs | done |
| Client TOFU of the log key, own-entry audit | done |
| Independent witnesses, split-view detection | done | `src/Transparency/Witness.php`, `bin/ams transparency:witness`. Witnesses cosign heads they checked against their own copy; clients require a consistency proof from the witnessed size. No gossip between witnesses yet, and no public witness runs for this project. |
| Device registration in the log | done (`type: device` entries; the audit keeps them apart from identity entries) |

## 5. Metadata resistance

All planned. Sealed sender is the first candidate once device identities exist.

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
| Dependency advisories (`cargo audit`, `composer audit`, `npm audit`) | done, CI job `audit`. `core/.cargo/audit.toml` lists six ignored RustSEC advisories with the reason for each: three are lockfile-only crates our build never compiles, one is crypto-bigint behind the P-256 suites we do not use, one is curve25519-dalek 4 (AVX-512 backend bug, unreachable from wasm) pending an openmls_rust_crypto bump. |
| SBOM, signed releases | planned |
| Fuzzing, property tests, formal models | planned |
| Independent audit | not done. AMS has not been audited. |
