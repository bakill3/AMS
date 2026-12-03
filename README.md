<div align="center">

<img src="public/assets/logo.svg" width="84" height="84" alt="AMS logo">

# AMS: Atmospheric Messaging System

End-to-end encrypted chat where every conversation key is seeded with atmospheric noise from random.org, and your browser checks random.org's signature on that noise before using it.

[![CI](https://github.com/bakill3/AMS/actions/workflows/ci.yml/badge.svg)](https://github.com/bakill3/AMS/actions/workflows/ci.yml)
![PHP](https://img.shields.io/badge/PHP-8.2%20%7C%208.3%20%7C%208.4-777BB4?logo=php&logoColor=white)
![PHPStan](https://img.shields.io/badge/PHPStan-level%208-2a9d8f)
![libsodium](https://img.shields.io/badge/crypto-libsodium-0ea5e9)
[![License: MIT](https://img.shields.io/badge/license-MIT-e879f9)](LICENSE.md)

<img src="docs/hero.png" alt="AMS on desktop and mobile" width="100%">

</div>

## Why I built this

I started AMS in 2024 with one idea: use random.org's atmospheric noise (radio static from receivers tuned between stations) to generate encryption keys for a chat app. That first version never really worked, and the "encryption" was a character shift.

Version 2 is a rewrite. The noise idea is still the core, but I wanted it to mean something, so random.org's Signed API now signs every batch and the browser verifies that signature before mixing the noise into a key. Anyone can check where the randomness came from. Everything else is built around that: end-to-end encryption, a public log of every key, and a server that only ever handles ciphertext.

## Demo

Two browsers side by side. Bob types, Alice sees the typing indicator and gets the message. Both switch to Cipher view, which shows what the server stores. Then Alice opens the key panel and her browser verifies random.org's RSA-4096 signature on the noise behind their key.

<p align="center"><img src="docs/demo.gif" alt="Live demo: end-to-end encrypted chat, cipher view and a verified random.org receipt" width="100%"></p>

## How it works

The browser stretches your password with Argon2id into two keys: one to log in, and one to unlock your private keys. The password itself never reaches the server. Your X25519 and Ed25519 key pairs are generated in the browser and stored on the server only in encrypted form.

Each message is padded to a fixed size bucket, encrypted with XChaCha20-Poly1305 and signed with Ed25519 before it leaves the browser. The server checks the signature, stores the ciphertext and passes it on. It never has a key that could decrypt it.

The server fetches noise in batches from random.org's Signed API. Each batch comes with a serial number, a note saying it is for AMS key seeds, and an RSA-4096 signature, and it is stored unchanged in a [public ledger](#the-public-ledger). Serial numbers increase by one per request, so a batch that was fetched but hidden would leave a gap.

Every public key also goes into an append-only Merkle log, following RFC 9162 (the Certificate Transparency design). Before encrypting to someone, the browser checks that their key is in the log. It also checks that the log only grew since its last visit, and that every entry under your own name is a key you created. A key quietly swapped in by the server would fail those checks.

Live updates go through an async ReactPHP server that keeps the Server-Sent Event connections open on a single Redis subscription, so an idle connection doesn't tie up a PHP process. Every event carries a stream ID, so a client that reconnects picks up exactly where it stopped. Caddy sends `/api/stream` to that server and everything else to Apache. I haven't load-tested it yet, so I can't give you a connection count.

New conversations run on MLS (RFC 9420) when everyone has a device for it: each browser profile registers a device with its own signature key, bound to your account key and recorded in the transparency log, and the group ratchet gives every message its own key. New groups use the hybrid post-quantum ciphersuite from the MLS working group draft, ML-KEM-768 combined with X25519, so recorded traffic stays unreadable even to a future quantum computer. Signatures are still Ed25519. The MLS implementation is OpenMLS, compiled to WebAssembly from a small Rust crate in `core/` that also wraps vodozemac's Double Ratchet for later use. Conversations created before that, or with someone who has no device yet, use the older design: one key per epoch, rotated whenever someone joins or leaves and on a schedule. Files and images are encrypted in the browser before upload. A passkey can sign you in and, in browsers that support the WebAuthn PRF extension, unlock your keys without the password. Every script tag has a Subresource Integrity hash, the CSP allows no inline scripts, and the app makes no third-party requests.

## Quick start

```bash
git clone https://github.com/bakill3/AMS.git && cd AMS
docker compose up -d --build
```

Open http://localhost:8080 and sign in as `alice`, `bob`, `carol` or `dave` with the password `atmospheric`. Open a private window as someone else to chat with yourself.

Without a random.org key, browsers use their own randomness only. To seed keys with signed noise, get a free [random.org API key](https://api.random.org/dashboard) with Signed API access:

```bash
cp .env.example .env   # set RANDOMORG_API_KEY=...
docker compose up -d
```

> Upgrading from v1? The schema changed with end-to-end encryption. Run `docker compose down -v` once (this deletes v1 data).

## Creating a conversation key

```mermaid
sequenceDiagram
    autonumber
    participant R as random.org
    participant S as AMS server
    participant A as Alice's browser
    participant B as Bob's browser
    S->>R: generateSignedBlobs (userData: "AMS conversation key seeds")
    R-->>S: noise + serial #N + RSA-4096 signature
    Note over S: stored verbatim in the public ledger
    A->>S: draw entropy
    S-->>A: signed batch #N + chunk index
    A->>A: verify random.org signature (pinned key)
    A->>A: key = BLAKE2b(noise ‖ 32 local random bytes)
    A->>S: audit transparency log: is Bob's key really Bob's?
    A->>S: key sealed to Alice, key sealed to Bob
    B->>B: open sealed key with private X25519 key
    A->>B: padded · XChaCha20-Poly1305 · Ed25519-signed messages
```

The noise is public, since it sits in the ledger. Alice's browser mixes it with 32 random bytes that never leave her device, so neither the server nor random.org can work out the key, but anyone can confirm that signed noise went into it.

The byte-level details are in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## The public ledger

<table>
<tr>
<td width="50%"><img src="docs/screenshots/ledger.jpg" alt="The entropy ledger"></td>
<td width="50%"><img src="docs/screenshots/transparency.jpg" alt="The key transparency log"></td>
</tr>
<tr>
<td align="center"><sub>/ledger lists every signed random.org batch and verifies each signature in your browser. Filled squares are seeds already used.</sub></td>
<td align="center"><sub>/transparency lists every public key and recomputes the Merkle root in your browser.</sub></td>
</tr>
</table>

Neither page needs an account. You can also check a batch offline:

```bash
curl -s https://api.random.org/server.crt | openssl x509 -pubkey -noout > randomorg.pub
# save a batch's "random" JSON and base64-decoded signature from /api/ledger, then:
openssl dgst -sha512 -verify randomorg.pub -signature sig.bin random.json
```

## Screenshots

**Cipher view.** What the server stores for each message: a nonce, padded XChaCha20-Poly1305 ciphertext and an Ed25519 signature. No key, nothing to read.

![Cipher view](docs/screenshots/cipher-view.png)

**Key panel.** The conversation key fingerprint, the random.org receipt checked in the browser, safety numbers and each member's transparency-log entry.

![Conversation key panel](docs/screenshots/key-drawer.png)

**Group key rotation.** Adding Dave moved the group to key epoch 2, so he cannot read anything sent before.

![Group chat with key rotation](docs/screenshots/group.png)

**Settings.** Safety number, passkeys, devices and transparency status.

![Settings with passkeys and safety number](docs/screenshots/settings.png)

**Attachments.** An image encrypted in the browser before upload.

![Chat with an encrypted image](docs/screenshots/chat.png)

**Public pages.** The transparency log viewer recomputes the Merkle root, and the entropy ledger verifies random.org signatures.

![Transparency log](docs/screenshots/transparency.jpg)

![Entropy ledger](docs/screenshots/ledger.jpg)

**Sign-in and unlock.** Argon2id runs in the browser. A new tab asks for the password or a passkey to decrypt the keys locally.

![Sign in](docs/screenshots/login.jpg)

![Unlock your keys](docs/screenshots/unlock.jpg)

**Mobile.**

<p>
  <img src="docs/screenshots/mobile.png" alt="AMS on mobile" width="32%">
  <img src="docs/screenshots/mobile-cipher.png" alt="Cipher view on mobile" width="32%">
</p>

## Security model

| Threat | Protected? |
|---|---|
| The server operator reading your messages | ✅ It only has ciphertext |
| Database dump or stolen backup | ✅ Ciphertext, sealed keys, password-encrypted identities |
| Forged or replayed messages | ✅ Ed25519 signatures + associated data, checked by server and recipients. Each message carries a signed counter, so a replayed or dropped message is noticed |
| Server swapping in a fake public key | ✅ Detectable via key transparency and safety numbers |
| Weak or lying randomness source | ✅ Signature-checked, then mixed with local randomness |
| Ex-members reading new messages / newcomers reading old | ✅ Key epochs rotate on every membership change |
| A compromised device, or a server shipping malicious JavaScript | ❌ Inherent to web apps; a signed desktop client is on the roadmap |
| Past messages after a stolen identity key | ✅ in MLS conversations (per-message keys from the group ratchet) · ❌ in older v3 conversations |
| Someone with your identity key quietly adding a device | ✅ Device bindings are in the transparency log; your client checks they are all yours |

| The server learning who wrote a message | ✅ in MLS conversations (sealed sender: the stored row has no sender) · ❌ in older v3 conversations, and the poster's IP address is still visible |
| The server learning who you look up | ✅ partly: the browser sends one of 256 hash buckets, not the name. Thin protection on a small deployment |

AMS is not as secure as Signal, which has native apps and years of independent audits. AMS hasn't been audited at all. Where it does something Signal doesn't is that you can check where the randomness behind your keys came from. More in [SECURITY.md](SECURITY.md).

## What you could use it for

I mostly built it to learn applied cryptography properly. It's about 7,000 lines of PHP and JavaScript, small enough to read end to end, and it covers password-based key derivation, sealed boxes, authenticated encryption, signatures, Merkle proofs, key rotation and WebAuthn PRF, with tests for each.

Beyond that:

- a self-hosted chat for a team or family that doesn't want a third party able to read anything
- groups that may later need to show how their keys were made, using the signed batches and the public ledger as the record
- a starting point for the ledger pattern itself (signed batches, a stated purpose, serial-gap checks, verification in the browser), which applies wherever randomness has to be provable, such as raffles or sampling
- a base for experiments such as adding MLS or sealed sender, or pointing an outside monitor at the transparency log

## Project layout

```
core/                     Rust crate (ams-core): OpenMLS and vodozemac behind one API, built to wasm
public/assets/            Browser client (vanilla ES modules, no build step)
  crypto.js               The v3 protocol: Argon2id, X25519, XChaCha20-Poly1305, Ed25519, random.org verification
  mls.js                  Devices, key packages, Welcomes and group state on top of core/ (public/assets/core)
  transparency.js         RFC 9162 inclusion & consistency proof verification
  app.js · auth.js        Chat UI · zero-knowledge sign-in/up · passkeys.js · vault.js
src/
  Crypto/Protocol.php     PHP reference implementation of the v3 protocol
  Mls/DeliveryService.php Devices, key packages, commit ordering and Welcome delivery; never sees plaintext
  Entropy/                Signed random.org client · Redis noise pool · public ledger
  Transparency/           Merkle tree (RFC 9162) · signed append-only key log
  Chat/ChatService.php    The relay: membership, epochs, signature checks, never plaintext
  Auth/                   Zero-knowledge accounts · WebAuthn passkeys
  Realtime/               Redis Streams event bus · async ReactPHP SSE server
  Http/ · Controllers/    Tiny framework-free kernel, router, CSRF, sessions
docker/                   Apache · Caddy · PHP config · entrypoint
tests/                    Unit · integration (real MariaDB + Redis) · e2e protocol smoke test
```

In Docker, Caddy sits in front of Apache with PHP 8.3 (the app) and the ReactPHP server (live updates), with MariaDB and Redis behind them.

## Development and tests

```bash
docker compose --profile test run --rm test                    # PHPUnit: unit + integration
docker compose exec web php tests/e2e/smoke.php http://proxy   # protocol-level end-to-end test
vendor/bin/phpstan analyse                                     # static analysis, level 8
cd core && cargo test                                          # ratchet properties against vodozemac and OpenMLS
```

The PHPUnit suite has 48 tests and 2,426 assertions. Most of those assertions come from checking Merkle inclusion and consistency proofs for every tree size up to 33. The rest try to break the server: forged signatures, messages replayed into another conversation, epoch or counter slot, keys sealed to the wrong members, sending on a stale key after someone left, fetching another conversation's attachments, and MLS commits for the wrong epoch or from a revoked device. The Rust tests check what the wrappers promise: a stolen session snapshot cannot read earlier messages, the honest side's next ratchet step locks a thief out again, replays are refused, and a non-member's commit is rejected.

`tests/e2e/smoke.php` is a small client that speaks the real protocol over HTTP. It registers two users, opens a conversation, sends a signed message, confirms a forged one is rejected, and replays the event stream. CI runs PHPUnit on PHP 8.2 to 8.4, PHPStan at level 8, and the smoke test against the full Docker stack. `tests/browser/` drives the app in a real browser with Playwright: the epoch-key flow (registration, realtime delivery, attachments, group rotation, passkeys with a virtual authenticator, the public audit pages) and an MLS flow where three tabs register devices, form a group, message each other, one of them closes and reopens the tab, a second device of the same account joins and receives history, that device is revoked and committed out of the tree, and a v3 envelope injected into the group is refused. CI runs both against the Docker stack and keeps the screenshots as an artifact, and publishes a CycloneDX software bill of materials for the PHP, Rust and browser-test dependencies on every run. Locally:

```bash
cd tests/browser && npm install && npx playwright install chromium
AMS_URL=http://localhost:8080 npm test
```

<details>
<summary>Configuration</summary>

| Variable | Default | Description |
|---|---|---|
| `RANDOMORG_API_KEY` | (empty) | random.org key with Signed API access; enables signed noise and the ledger |
| `ANU_QRNG_API_KEY` | (empty) | ANU Quantum Numbers key; a second provider, unsigned, used when random.org is down or absent |
| `APP_KEY` | auto | Server secret (signs the transparency log, derives decoy salts). Protects no messages |
| `ENTROPY_REFILL_BYTES` | `1024` | Noise per random.org request (32 key seeds) |
| `ROTATE_EVERY_MESSAGES` / `ROTATE_EVERY_SECONDS` | `500` / `604800` | Scheduled key rotation |
| `WEBAUTHN_RP_ID` | request host | Passkey relying-party ID |
| `SEED_DEMO` | `true` | Demo users alice / bob / carol / dave |
| `STREAM_SECONDS`, `STREAM_RETRY_MS` | `25`, `2000` | Fallback PHP SSE stream (when not using the realtime server) |
| `AMS_PORT` | `8080` | Published port |
| `ONION_ADDRESS` | (empty) | Onion address from the `tor` compose profile; adds an `Onion-Location` header ([docs/TOR.md](docs/TOR.md)) |

</details>

## Next

- move the older v3 conversations onto MLS
- history for a device added while no other session of the account is open
- a signed desktop client (Tauri), so the server can't change the code that does the cryptography
- someone outside the project running a transparency witness
- traffic shaping, so timing says less about who is talking (the network address is already hidden for visitors on the onion address)
- reproducible builds
- a real load test of the realtime server

## License

MIT © Gabriel Brandão. See [LICENSE.md](LICENSE.md).

<sub>Randomness from <a href="https://www.random.org/">random.org</a>. Cryptography from <a href="https://doc.libsodium.org/">libsodium</a>, <a href="https://github.com/jedisct1/libsodium.js">libsodium.js</a>, <a href="https://github.com/openmls/openmls">OpenMLS</a> and <a href="https://github.com/matrix-org/vodozemac">vodozemac</a>. Merkle proofs follow <a href="https://www.rfc-editor.org/rfc/rfc9162">RFC 9162</a>.</sub>
