<div align="center">

<img src="public/assets/logo.svg" width="84" height="84" alt="AMS logo">

# AMS

Open-source, self-hosted encrypted messaging with hybrid post-quantum MLS, sealed sender, verifiable key transparency, auditable entropy and Tor support. Built with Rust, WebAssembly and PHP.

[![CI](https://github.com/bakill3/AMS/actions/workflows/ci.yml/badge.svg)](https://github.com/bakill3/AMS/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-OpenMLS%20%E2%86%92%20wasm-dea584?logo=rust&logoColor=white)
![PHP](https://img.shields.io/badge/PHP-8.2%20to%208.4-777BB4?logo=php&logoColor=white)
[![License: MIT](https://img.shields.io/badge/license-MIT-e879f9)](LICENSE.md)

<img src="docs/hero.png" alt="AMS on desktop and mobile" width="100%">

</div>

AMS is a chat server and web client you run yourself. Messages are encrypted in the browser with MLS (RFC 9420) using a hybrid post-quantum ciphersuite, the server stores ciphertext with no sender on the row, and every public key and every batch of randomness behind a key sits in a public, verifiable log. The cryptography runs in a Rust crate compiled to WebAssembly; the server is PHP with a ReactPHP realtime process, MariaDB and Redis, behind Caddy.

It is a one-person project and it has not been independently audited. The [security model](#security-model) below says what it protects against and what it does not.

## Where it came from

I started AMS in 2024 with one idea: use random.org's atmospheric noise (radio static from receivers tuned between stations) to generate encryption keys for a chat app. That first version never really worked, and the "encryption" was a character shift.

Version 2 was a rewrite around the same idea, done properly. random.org's Signed API signs every batch of noise, the browser verifies that signature before mixing the noise into a key, and a public ledger keeps every batch so anyone can check where the randomness came from. End-to-end encryption, a transparency log for keys and a server that only ever handles ciphertext grew around that. The current version adds MLS groups, device identities, sealed sender and the Rust core. The signed noise still seeds the keys of v3 conversations and the public ledger still records every batch; MLS groups take their randomness from the browser through OpenMLS, and feeding them verified entropy as a supplementary source is on the roadmap.

## What it does

**Implemented and tested**

- **Hybrid post-quantum MLS.** New conversations, direct and group, are MLS groups using `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` from the MLS working group's post-quantum draft (X-Wing: ML-KEM-768 plus X25519), as implemented by OpenMLS 0.9 and compiled to wasm from [core/](core/). Every message has its own key from the group ratchet. Signatures stay Ed25519, so authentication is not post-quantum ([docs/PQ-AUTH.md](docs/PQ-AUTH.md) explains why).
- **Sealed sender.** In MLS conversations the browser posts messages without a session. The stored row has no sender and no device; membership is proved with a tag under a per-epoch key exported from the group, so an outsider cannot post and a removed member loses the key at the next commit. Recipients attribute messages from the MLS credential.
- **Device identities and cryptographic revocation.** Each browser profile is a device with its own signature key, bound to the account key and recorded in the transparency log. Revoking a device blocks sending in every group it sat in until a member commits the leaf out, which the next sender does automatically.
- **Multi-device sync.** A new device is added to every group by one of the owner's open sessions and receives that session's opened history sealed to the account key. Not covered yet: a device added while no other session of the account is open.
- **Key transparency with witnesses.** Every identity key and device binding goes into an RFC 9162 Merkle log with a signed tree head. The browser verifies inclusion and consistency proofs, checks that every entry under its own name is a key it created, and pins the log key on first use. Independent witnesses cosign heads they checked against their own copy and cross-check each other's claims. Clients pin the witness set and require a majority to have cosigned a prefix of the head. Nobody outside the project runs a witness yet.
- **Crypto inspector.** The group inspector shows each leaf's Ed25519 key and whether the transparency log binds that key to that device for that account. The cipher view shows what the server holds for each message.
- **Auditable entropy with provider failover.** random.org's signed batches are stored verbatim in a public ledger with serial-gap detection and verified in the browser against random.org's pinned key. Providers are tried in order with a per-provider cooldown and health tracked in Redis; the ANU Quantum Numbers API is a second provider. ANU does not sign, so its bytes are mixed in but never enter the ledger. Browser randomness is always mixed in; no provider output is ever used alone.
- **Private contact discovery.** The server has no name search. The browser hashes the username and asks for one of 256 buckets, then matches locally.
- **Tor.** A compose profile publishes the stack as a v3 onion service, the server sends `Onion-Location` on the clear web, and the client shows a badge on the onion origin ([docs/TOR.md](docs/TOR.md)).
- **Zero-knowledge accounts.** Argon2id in the browser derives a login key and a vault key; the password never reaches the server. Passkeys sign in and, with the WebAuthn PRF extension, unlock the keys without the password.
- **The rest of a chat app.** Realtime delivery over Server-Sent Events from a ReactPHP process on one Redis subscription, with resumable stream IDs. Attachments encrypted in the browser before upload. Fixed-size padding. Subresource Integrity on every script, a CSP with no inline scripts, no third-party requests.

**Older protocol, still supported**

Conversations created before MLS, or with someone who has no device yet, use the v3 design: one XChaCha20-Poly1305 key per epoch, seeded from signed noise and rotated whenever someone joins or leaves. A conversation is pinned to its protocol; the server refuses mixed envelopes and the client refuses to decode an envelope of the wrong version. v3 has no post-quantum protection, no per-message forward secrecy and no sealed sender. Migration of v3 conversations to MLS is the next item in [ROADMAP.md](ROADMAP.md).

**Planned, not started**

Traffic shaping against timing analysis, a relay independent of Tor, federation between servers, encrypted account recovery, replies and reactions and the other messaging features, calls, on-device AI, reproducible wasm builds and signed releases. The full list with the honest status of each item is in [ROADMAP.md](ROADMAP.md), and [PROGRESS.md](PROGRESS.md) is the running log.

## Architecture

```mermaid
flowchart LR
    subgraph Browser
        UI[app.js]
        MLS[mls.js]
        CORE[ams-core wasm<br/>OpenMLS · vodozemac]
        TL[transparency.js]
        UI --> MLS --> CORE
        UI --> TL
    end
    subgraph Server
        CADDY[Caddy]
        PHP[PHP app<br/>delivery · ledger · log]
        RT[ReactPHP SSE]
        DB[(MariaDB)]
        REDIS[(Redis)]
        CADDY --> PHP
        CADDY --> RT
        PHP --> DB
        PHP --> REDIS
        RT --> REDIS
    end
    Browser -- ciphertext, commits, Welcomes --> CADDY
    PHP -- signed batches --> RNG[random.org / ANU]
    W[Witnesses] -- cosigned heads --> PHP
    TOR[Tor hidden service] --> CADDY
```

The server never holds a key that decrypts a message. It orders MLS commits by epoch, stores Welcomes for the devices they are addressed to, keeps the device ledger, runs the transparency log and the entropy ledger, and relays events. The browser does everything else.

### Sending a message in an MLS conversation

```mermaid
sequenceDiagram
    autonumber
    participant A as Alice's browser
    participant S as AMS server
    participant B as Bob's browser
    A->>A: encrypt with the group ratchet (per-message key)
    A->>A: tag = HMAC(delivery key for this epoch, ciphertext)
    A->>S: POST without a session: ciphertext + tag
    S->>S: check the tag, store the row with no sender
    S-->>B: event over SSE
    B->>B: decrypt, attribute from the MLS credential
    B->>S: audit: is Alice's leaf bound to her device in the transparency log?
```

The byte-level protocol, including the v3 envelope, the entropy ledger and the transparency log, is in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Quick start

```bash
git clone https://github.com/bakill3/AMS.git && cd AMS
docker compose up -d --build
```

Open http://localhost:8080 and sign in as `alice`, `bob`, `carol` or `dave` with the password `atmospheric`. Open a private window as someone else to chat with yourself.

Without a random.org key the server uses browser randomness only. To seed keys with signed noise, get a free [random.org API key](https://api.random.org/dashboard) with Signed API access, copy `.env.example` to `.env`, set `RANDOMORG_API_KEY` and restart. `ANU_QRNG_API_KEY` adds the second provider. For the onion service, run `docker compose --profile tor up -d` and follow [docs/TOR.md](docs/TOR.md).

<details>
<summary>Configuration</summary>

| Variable | Default | Description |
|---|---|---|
| `RANDOMORG_API_KEY` | (empty) | random.org key with Signed API access; enables signed noise and the ledger |
| `ANU_QRNG_API_KEY` | (empty) | ANU Quantum Numbers key; a second, unsigned provider used when random.org is down or absent |
| `APP_KEY` | auto | Server secret (signs the transparency log, derives decoy salts). Protects no messages |
| `TRANSPARENCY_WITNESSES` | (empty) | Public keys of the witnesses clients should require |
| `ENTROPY_REFILL_BYTES` | `1024` | Noise per provider request |
| `ROTATE_EVERY_MESSAGES` / `ROTATE_EVERY_SECONDS` | `500` / `604800` | Scheduled v3 key rotation |
| `WEBAUTHN_RP_ID` | request host | Passkey relying-party ID |
| `SEED_DEMO` | `true` | Demo users alice / bob / carol / dave |
| `ONION_ADDRESS` | (empty) | Onion address from the `tor` profile; adds an `Onion-Location` header |
| `AMS_PORT` | `8080` | Published port |

</details>

## Public pages

<table>
<tr>
<td width="50%"><img src="docs/screenshots/ledger.jpg" alt="The entropy ledger"></td>
<td width="50%"><img src="docs/screenshots/transparency.jpg" alt="The key transparency log"></td>
</tr>
<tr>
<td align="center"><sub>/ledger lists every signed batch and verifies each signature in your browser.</sub></td>
<td align="center"><sub>/transparency lists every key and device binding and recomputes the Merkle root in your browser.</sub></td>
</tr>
</table>

Neither page needs an account. A batch can also be checked offline:

```bash
curl -s https://api.random.org/server.crt | openssl x509 -pubkey -noout > randomorg.pub
# save a batch's "random" JSON and base64-decoded signature from /api/ledger, then:
openssl dgst -sha512 -verify randomorg.pub -signature sig.bin random.json
```

## Security model

| Threat | Status |
|---|---|
| Server operator reading messages | Protected. The server only has ciphertext. |
| Database dump or stolen backup | Protected. Ciphertext, sealed Welcomes, password-encrypted identities. |
| Forged or replayed messages | Protected. MLS authenticates its own framing and refuses replays; v3 envelopes carry a signed counter. |
| Server swapping in a fake key or device | Detectable. Transparency log with witnesses, device bindings, safety numbers, and the inspector flags an unlogged leaf. |
| Weak or dishonest randomness provider | Protected for v3 keys. Signed batches are verified, unsigned ones never enter the ledger, and browser randomness is always mixed in. MLS keys come from the browser CSPRNG only. |
| Recorded traffic read by a future quantum computer | Protected for MLS conversations (ML-KEM-768 + X25519 key establishment). Not for v3. Authentication is classical in both. |
| Past messages after a stolen key | Protected in MLS (per-message keys). Not in v3. |
| Server learning who wrote a message | Protected in MLS (sealed sender). Not in v3. The poster's IP is visible on the clear web; over Tor it is not. |
| Server learning who you look up | Partly. One of 256 hash buckets, not the name. Thin on a small deployment. |
| Server learning who talks to whom and when | Not protected. Membership and timing are visible; traffic shaping is planned. |
| Compromised browser, or a server shipping malicious JavaScript | Not protected. SRI and a strict CSP limit injection, but the server still serves the code that does the cryptography. |
| Independent audit | None. |

[SECURITY.md](SECURITY.md) has the longer version and how to report a problem.

## Project layout

```
core/                     Rust crate (ams-core): OpenMLS and vodozemac behind one API, built to wasm
public/assets/            Browser client (ES modules, no build step)
  mls.js                  Devices, key packages, Welcomes, sealed sender and group state on top of core/
  crypto.js               v3 protocol, Argon2id, entropy verification
  transparency.js         RFC 9162 proof verification, witness quorum
  app.js · auth.js        Chat UI · sign-in · passkeys.js · vault.js
src/
  Mls/DeliveryService.php Devices, key packages, commit ordering, Welcome and sealed delivery
  Chat/ChatService.php    v3 relay: membership, epochs, signature checks
  Transparency/           Merkle tree, signed log, witnesses
  Entropy/                Providers, failover, pool, public ledger
  Auth/ · Realtime/       Zero-knowledge accounts and passkeys · Redis Streams and the SSE server
  Http/ · Controllers/    Framework-free kernel, router, CSRF, sessions
docker/                   Apache, Caddy, PHP, Tor configuration
tests/                    PHPUnit (unit, integration, adversarial) · Playwright browser scenarios · HTTP smoke test
```

## Development

```bash
docker compose --profile test run --rm test                    # PHPUnit against MariaDB and Redis
vendor/bin/phpstan analyse                                     # static analysis, level 8
cd core && cargo test                                          # ratchet and group properties
cd tests/browser && npm install && npx playwright install chromium
AMS_URL=http://localhost:8080 npm test                         # v3 and MLS browser scenarios
```

CI runs PHPUnit on PHP 8.2 to 8.4, PHPStan, the Rust tests and wasm build on a pinned toolchain, the Docker smoke test, both browser scenarios against the full stack, dependency advisories for Composer, Cargo and npm, and publishes a CycloneDX software bill of materials on every run. The browser scenarios cover registration, realtime delivery, attachments, group rotation, passkeys, device revocation, history transfer to a new device, sealed sender, contact discovery, the inspector's log check and a rejected downgrade.

The wasm module in `public/assets/core` is committed as a build output. A rebuild with the pinned toolchain reproduces the JavaScript glue byte for byte but not yet the wasm binary, so nothing verifies that the distributed module matches the source. That is tracked in the roadmap.

## License

MIT © Gabriel Brandão. See [LICENSE.md](LICENSE.md).

<sub>Randomness from <a href="https://www.random.org/">random.org</a> and the <a href="https://quantumnumbers.anu.edu.au/">ANU QRNG</a>. Cryptography from <a href="https://github.com/openmls/openmls">OpenMLS</a>, <a href="https://github.com/matrix-org/vodozemac">vodozemac</a>, <a href="https://doc.libsodium.org/">libsodium</a> and <a href="https://github.com/jedisct1/libsodium.js">libsodium.js</a>. Merkle proofs follow <a href="https://www.rfc-editor.org/rfc/rfc9162">RFC 9162</a>.</sub>
