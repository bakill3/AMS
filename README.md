<p align="center">
  <img src="docs/brand/hero.svg" alt="AMS. Privacy you can verify." width="100%">
</p>

<p align="center">
  <a href="https://github.com/bakill3/AMS/actions/workflows/ci.yml"><img src="https://github.com/bakill3/AMS/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-2dd4bf" alt="MIT license"></a>
  <a href="https://github.com/bakill3/AMS/releases/tag/v0.2.1-experimental"><img src="https://img.shields.io/badge/release-v0.2.1--experimental-818cf8" alt="Release v0.2.1-experimental"></a>
  <img src="https://img.shields.io/badge/status-unaudited-f59e0b" alt="Not independently audited">
</p>

<p align="center">
  <b>AMS is a self-hosted, open-source messenger built so you can check its security claims yourself.</b><br>
  It started in 2024 as an experiment in seeding encryption keys with atmospheric radio noise.<br>
  Today conversations run on hybrid post-quantum MLS, and every device key sits in a public log your browser verifies.
</p>

<p align="center"><sub>Experimental and not independently audited: don't rely on it for sensitive conversations yet. Latest: <a href="https://github.com/bakill3/AMS/releases/tag/v0.2.1-experimental">v0.2.1-experimental</a>.</sub></p>

<p align="center"><img src="docs/demo.gif" alt="Demo: an MLS conversation, the cipher view, the key inspector, a contact on another server, a shared document and search by meaning" width="100%"></p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#where-it-started">Where it started</a> ·
  <a href="#what-is-implemented">What is implemented</a> ·
  <a href="#mls-and-the-legacy-v3-protocol">MLS and v3</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="docs/PROTOCOL.md">Protocol</a> ·
  <a href="ROADMAP.md">Roadmap</a>
</p>

<img src="docs/brand/divider.svg" width="100%" alt="">

## Where it started

In April 2024 I wanted to try one idea: generate the keys for a chat app from random.org's atmospheric noise, the static a radio picks up between stations. That first version never really worked, and its "encryption" was a character shift.

The rewrite did it properly. random.org's Signed API signs every batch of noise. The browser checks that signature, mixes the noise with 32 bytes of its own randomness and derives the conversation key from both. Every batch stays in a public [ledger](#screenshots), so anyone can see where the noise came from and that nobody altered it. The ledger cannot prove the noise was unpredictable, and it doesn't have to: the local bytes never leave the browser, so the published noise reveals nothing about any key.

Signed noise still seeds the keys of legacy v3 conversations. MLS groups, the default today, take their randomness from the browser through OpenMLS.

<img src="docs/brand/divider.svg" width="100%" alt="">

## What is implemented

Everything listed here is in the code and covered by tests that run in CI, with one gap: CI has no random.org key, so the browser's check of real random.org signatures only runs on a server that has one. [ROADMAP.md](ROADMAP.md) lists what is not built yet.

<table>
  <tr>
    <td width="33%"><img src="docs/brand/card-pq.svg" alt="Hybrid post-quantum MLS" width="100%"></td>
    <td width="33%"><img src="docs/brand/card-sealed.svg" alt="Sealed sender" width="100%"></td>
    <td width="33%"><img src="docs/brand/card-log.svg" alt="Key transparency, witnessed" width="100%"></td>
  </tr>
  <tr>
    <td width="33%"><img src="docs/brand/card-devices.svg" alt="Devices you can revoke" width="100%"></td>
    <td width="33%"><img src="docs/brand/card-entropy.svg" alt="Entropy with a receipt" width="100%"></td>
    <td width="33%"><img src="docs/brand/card-tor.svg" alt="Tor built in" width="100%"></td>
  </tr>
</table>

- **Hybrid post-quantum groups.** MLS (RFC 9420) through OpenMLS compiled to WebAssembly. Key exchange combines ML-KEM-768 with X25519, and every message gets a fresh key. Signatures are still Ed25519, so authentication is classical ([docs/PQ-AUTH.md](docs/PQ-AUTH.md) explains why).
- **Sealed sender, in MLS conversations.** Messages are posted without a session and stored with no sender. The server still sees which group a message belongs to and when it arrived, and on the clear web it sees the poster's IP address unless the post goes through a privacy relay or Tor.
- **Key transparency.** Every key and device binding goes into an RFC 9162 Merkle log. Browsers check inclusion and consistency proofs and, when the server lists witnesses, require a majority of them to have cosigned the head.
- **Federation.** People on different servers can share a conversation; each server's log vouches for its own users.
- **Everyday features, encrypted.** Attachments up to 2 GB, voice messages, calls and screen sharing, shared documents, polls, scheduled messages, folders and search, including search by meaning with a model that runs on the device.

<details>
<summary><b>How each part works</b></summary>

**Accounts and devices.** The password never leaves the browser: Argon2id derives a login key and a vault key there. The server stores a hash of the login key and keys it cannot decrypt, but a stolen database still lets someone guess a weak password offline. Passkeys with the WebAuthn PRF extension unlock the keys without the password. A new device is added to every group by one of the owner's open sessions, once the owner confirms it there (a device registered by another tab of the same browser needs no confirmation), and receives the history that session has opened, sealed with hybrid X-Wing (ML-KEM-768 + X25519). Other members' browsers also add any logged device of the owner that is missing from a group they share, so someone who signs in on a fresh browser with no other session open still gets in, without the old history. Contact discovery sends a hash bucket, not the name.

**Files and backups.** Attachments and voice messages are encrypted before upload; in MLS groups each file gets its own key, carried inside the MLS message. Large files, up to 2 GB, go up in sealed chunks that resume after a dropped connection. Message history can be saved as a backup file, signed with the account key, sealed with hybrid X-Wing to a key derived from the account identity, and restored after account recovery.

**Metadata.** Payloads are padded to fixed sizes, and an opt-in setting sends cover traffic the server cannot tell from real messages. Folders are encrypted in the browser before they sync, so the server cannot see how chats are filed.

**Search, polls and scheduling.** Threads, polls, pinned messages, scheduled messages and search all stay inside the encryption. Scheduled messages wait in the browser, encrypted, instead of on the server. Votes are encrypted messages that each device tallies itself. Search runs in the browser over what it has decrypted, and it can also match by meaning with a small language model that runs in the browser on WebGPU or WebAssembly. The AMS server hosts the model files and checks them against pinned SHA-256 hashes when it installs them; the query and the messages stay on the device.

**Shared documents.** Everyone in a conversation can edit the same text at once. Each edit is an encrypted message and the browsers merge them with a CRDT, so the server never sees the text.

**Communities and calls.** Communities group people and conversations. In a channel only admins post, and since posts are sealed, each member's browser enforces that rule against the MLS credential instead of trusting the server. Voice and video calls, screen sharing and group calls of up to eight devices run on WebRTC, with the offers and answers sent as MLS messages so the server cannot sit in the middle.

**Through a relay.** A sealed post can travel through a privacy relay somebody else runs ([relay/](relay/)). The request is sealed to a server key signed by the transparency log, the answer is sealed to a one-time key the browser put inside, so the relay reads nothing and the server never sees the browser's address. Chosen per browser in Settings.

**Across servers.** A server with `AMS_HOST` set publishes a signed server document and answers signed requests from other servers. Looking up `name@other.server` fetches that user's keys and devices together with the other log's head, inclusion proofs and a consistency proof; the asking server pins the other log's key on first contact and refuses anything the log does not vouch for. It also reads the other log's leaves itself and refuses an answer that leaves out an entry about the user. A server that shows different logs to different peers is not detected yet. Requests between servers are signed and name the receiving server. An MLS conversation can include people on other servers: the creator's server orders the group, the other servers keep a mirror and forward their members' posts, and a queue delivers commits and messages in order with retries. Only members on the hosting server can add or remove people, and the hosting server has to be up for anyone to send.

**If the password is lost.** A recovery code, created in Settings and shown once, wraps the keys in the browser. Proving it sets a new password and ends every other session; the keys, devices, passkeys and safety number stay the same. The server holds a hash and a ciphertext it cannot open.

**Which suite.** The server signs a versioned list of allowed, preferred and deprecated MLS ciphersuites with its log key. Browsers refuse a version older than one they have seen, publish key packages on the preferred suite, and re-key a group on a deprecated suite before the next message. The server holds that key, so browsers also apply a fixed floor: they refuse any policy that allows a suite weaker than hybrid ML-KEM-768 + X25519. The inspector shows which suite each group uses. Three suites are compiled in; the hybrid ML-KEM-768 + X25519 one with AES-128-GCM is the default.

</details>

**Not implemented.** Checking a remote device's log proof in the browser instead of on your own server, checking another server's log witnesses, moving a conversation to another hosting server, on-device summaries, translation and transcription. AMS has not been independently audited.

## MLS and the legacy v3 protocol

New conversations use MLS. The older v3 design remains for conversations created before MLS and for people who have no device registered yet.

| | MLS (default) | v3 (legacy) |
|---|---|---|
| Key exchange | Hybrid ML-KEM-768 + X25519 | X25519 only |
| Forward secrecy | Per message: each key is used once | Per epoch: the key changes when someone joins or leaves, and every 500 messages or 7 days |
| Sender on the stored row | None (sealed sender) | Stored |
| Key randomness | Browser CSPRNG, through OpenMLS | Signed atmospheric noise mixed with browser randomness |
| Recipient keys and the log | Checked before a device is added; unlogged or unsigned devices are refused | Checked before encrypting; unlogged keys are refused |
| Signatures | Ed25519 | Ed25519 |

A conversation is pinned to its protocol, and both sides refuse mixed envelopes. A v3 conversation can be upgraded in place from its key panel once every member has a device; old messages stay readable and keep their v3 properties.

<img src="docs/brand/divider.svg" width="100%" alt="">

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/chat-group.jpg" alt="An MLS group conversation"></td>
    <td width="50%"><img src="docs/screenshots/cipher-view.jpg" alt="Cipher view"></td>
  </tr>
  <tr>
    <td><sub><b>MLS group.</b> Three people in one hybrid post-quantum group. The bar at the bottom left shows the keys checked against the transparency log and its witness.</sub></td>
    <td><sub><b>Cipher view.</b> What the server holds for each message: an MLS PrivateMessage, padded, stored with no sender.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/mls-inspector.jpg" alt="The MLS inspector"></td>
    <td width="50%"><img src="docs/screenshots/federation.jpg" alt="A contact on another server"></td>
  </tr>
  <tr>
    <td><sub><b>Inspector.</b> The epoch fingerprint, the ciphersuite and the signed policy that allows it, every device leaf with its log entry, and safety numbers.</sub></td>
    <td><sub><b>Across servers.</b> Jonas has his account on another server. His device key is proven by that server's own transparency log.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/document.jpg" alt="A shared document"></td>
    <td width="50%"><img src="docs/screenshots/search-meaning.jpg" alt="Search by meaning"></td>
  </tr>
  <tr>
    <td><sub><b>Shared document.</b> Each edit is an encrypted message, and the browsers merge them with a CRDT.</sub></td>
    <td><sub><b>Search by meaning.</b> "what time does his trip end" finds "My train back gets in at 9:40 on Friday". The model runs in the browser.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/transparency.jpg" alt="The key transparency log"></td>
    <td width="50%"><img src="docs/screenshots/ledger.jpg" alt="The entropy ledger"></td>
  </tr>
  <tr>
    <td><sub><b>/transparency.</b> Every key and device binding; the Merkle root is recomputed in your browser.</sub></td>
    <td><sub><b>/ledger.</b> Every signed batch of noise; each signature is verified in your browser.</sub></td>
  </tr>
</table>

<p align="center">
  <img src="docs/screenshots/mobile.png" alt="AMS on mobile" width="30%">
  <img src="docs/screenshots/mobile-cipher.png" alt="Cipher view on mobile" width="30%">
</p>

<sub>Captured from a local install with demo accounts. The ledger screenshot comes from an earlier install that had a random.org key. Neither public page needs an account.</sub>


<img src="docs/brand/divider.svg" width="100%" alt="">

## Quick start

```bash
git clone https://github.com/bakill3/AMS.git && cd AMS
docker compose up -d --build
```

Open http://localhost:8080 and sign in as `alice`, `bob`, `carol` or `dave` with the password `atmospheric`. Open a private window as someone else to chat with yourself.

Without a random.org key the server uses browser randomness only. To seed keys with signed noise, get a free [random.org API key](https://api.random.org/dashboard) with Signed API access, copy `.env.example` to `.env`, set `RANDOMORG_API_KEY` and restart. `ANU_QRNG_API_KEY` adds the second provider. For the onion service run `docker compose --profile tor up -d` and follow [docs/TOR.md](docs/TOR.md).

<details>
<summary><b>Configuration</b></summary>
<br>

| Variable | Default | Description |
|---|---|---|
| `RANDOMORG_API_KEY` | (empty) | random.org key with Signed API access; enables signed noise and the ledger |
| `ANU_QRNG_API_KEY` | (empty) | ANU Quantum Numbers key; a second, unsigned provider used when random.org is down or absent |
| `APP_KEY` | auto | Server secret (signs the transparency log, derives decoy salts). Protects no messages |
| `TRANSPARENCY_WITNESSES` | (empty) | Public keys of the witnesses clients should require |
| `ENTROPY_REFILL_BYTES` | `1024` | Noise per provider request |
| `ROTATE_EVERY_MESSAGES` / `ROTATE_EVERY_SECONDS` | `500` / `604800` | Scheduled v3 key rotation |
| `V3_CONVERSATIONS` | `allow` | `no-new` refuses new v3 conversations, `read-only` also refuses v3 messages; see [docs/POST-QUANTUM.md](docs/POST-QUANTUM.md) |
| `CLASSICAL_SEALS` | `allow` | `refuse` stops delivering history-sync blobs sealed with X25519 only (older clients); see [docs/POST-QUANTUM.md](docs/POST-QUANTUM.md) |
| `WEBAUTHN_RP_ID` | request host | Passkey relying-party ID |
| `SEED_DEMO` | `true` | Demo users alice / bob / carol / dave |
| `ONION_ADDRESS` | (empty) | Onion address from the `tor` profile; adds an `Onion-Location` header |
| `ICE_STUN_URLS` | (empty) | STUN servers for calls, comma-separated |
| `ICE_TURN_URLS` / `ICE_TURN_SECRET` | (empty) | TURN relay for calls and its coturn `static-auth-secret`; the `turn` profile runs coturn |
| `AMS_PORT` | `8080` | Published port |

</details>

<img src="docs/brand/divider.svg" width="100%" alt="">

## Architecture

<p align="center"><img src="docs/brand/architecture.svg" alt="AMS architecture: the browser holds the keys, the server sees only ciphertext" width="100%"></p>

The server orders MLS commits by epoch, stores Welcomes for the devices they are addressed to, keeps the device ledger, runs the transparency log and the entropy ledger, and relays events. The browser does everything else.

<p align="center"><img src="docs/brand/sealed-sender.svg" alt="Sending a sealed message in an MLS conversation" width="100%"></p>

The byte-level protocol, including the v3 envelope, the entropy ledger and the transparency log, is in [docs/PROTOCOL.md](docs/PROTOCOL.md).

<details>
<summary><b>Project layout</b></summary>

```
core/                     Rust crate (ams-core): OpenMLS behind one API, built to wasm (vodozemac is compiled in, unused by the client)
public/assets/            Browser client (ES modules, no build step)
  mls.js                  Devices, key packages, Welcomes, sealed sender and group state on top of core/
  crypto.js               v3 protocol, Argon2id, entropy verification
  transparency.js         RFC 9162 proof verification, witness quorum
  app.js · chat/          Chat entry (unlock, wiring, boot) · chat UI modules
  auth.js                 Sign-in · passkeys.js · vault.js
src/
  Mls/DeliveryService.php Devices, key packages, commit ordering, Welcome and sealed delivery
  Chat/ChatService.php    v3 relay: membership, epochs, signature checks
  Transparency/           Merkle tree, signed log, witnesses
  Entropy/                Providers, failover, pool, public ledger
  Auth/ · Realtime/       Zero-knowledge accounts and passkeys · Redis Streams and the SSE server
  Http/ · Controllers/    Framework-free kernel, router, CSRF, sessions
docker/                   Apache, Caddy, PHP, Tor configuration
tests/                    PHPUnit (unit, integration, adversarial) · Node tests of the browser modules · Playwright browser scenarios · HTTP smoke test
```

</details>

<img src="docs/brand/divider.svg" width="100%" alt="">

## Security model

| Threat | Status |
|---|---|
| Server operator reading messages | Protected. The server only has ciphertext. |
| Database dump or stolen backup | Protected, if the password is strong. The dump holds ciphertext, sealed Welcomes and password-encrypted identities, but a weak password can be guessed offline from the stored hash. |
| Forged or replayed messages | Protected. MLS authenticates its own framing and refuses replays; v3 envelopes carry a signed counter. |
| Server swapping in a fake key or device | Protected for local accounts: a device joins a group only if its key package matches a logged, unrevoked binding signed by the account's identity key. For people on other servers, your server checks their log for you, but a server that shows different logs to different peers is not caught. Safety numbers remain the out-of-band check. |
| Weak or dishonest randomness provider | Protected for v3 keys. Signed batches are verified, unsigned ones never enter the ledger, browser randomness is always mixed in. MLS keys come from the browser CSPRNG. |
| Recorded traffic read by a future quantum computer | Protected for MLS conversations (ML-KEM-768 + X25519), and for history handed to a new device and backup files made by current clients. Not for v3, or for history blobs and backups sealed by older clients. Authentication is classical everywhere. |
| Server pushing a weaker MLS ciphersuite | Protected. Browsers refuse an older signed policy and any policy that allows a suite weaker than hybrid ML-KEM-768 + X25519. A server serving modified JavaScript could remove that check. |
| Past messages after a stolen key | Protected in MLS (per-message keys). Not in v3. |
| Server learning who wrote a message | Protected in MLS (sealed sender). Not in v3. The poster's IP is visible on the clear web unless the post goes through a privacy relay or Tor. Typing notices still carry the session, and so does an epoch's delivery-key registration when the member who made the commit did not register it. |
| Server learning who you look up | Partly. One of 256 hash buckets, not the name. Thin on a small deployment. |
| Server learning who talks to whom and when | Partly. Membership is visible. Timing is blurred only when cover traffic is on. |
| Compromised browser, or a server shipping malicious JavaScript | Not protected. The page pins every module and the wasm core by hash, so a CDN or proxy cannot swap them, but the server still serves the page and the code that does the cryptography. `bin/verify-client.mjs` compares what a server serves with a release ([docs/CLIENT-INTEGRITY.md](docs/CLIENT-INTEGRITY.md)). |
| Independent audit | None. Two internal reviews are recorded in [docs/INTERNAL-REVIEW-2026-12.md](docs/INTERNAL-REVIEW-2026-12.md) and [docs/INTERNAL-REVIEW-2-2026-12.md](docs/INTERNAL-REVIEW-2-2026-12.md), with their open findings; neither is an audit. |

[SECURITY.md](SECURITY.md) has the longer version and how to report a problem.

## Development

```bash
docker compose --profile test run --rm test                    # PHPUnit against MariaDB and Redis
vendor/bin/phpstan analyse                                     # static analysis, level 8
cd core && cargo test                                          # ratchet and group properties
cd tests/browser && npm install && npx playwright install chromium
docker compose --profile peer up -d                            # a second server for the federation scenario
AMS_URL=http://localhost:8080 AMS_PEER=peer npm test           # v3, MLS, returning-user and federation browser scenarios
```

CI runs PHPUnit on PHP 8.2 to 8.4, PHPStan, the Rust tests, the fuzz targets for a minute each, the JavaScript tests, the Docker smoke test, the four browser scenarios against the full stack and a second server, dependency advisories for Composer, Cargo and npm, and publishes a CycloneDX software bill of materials on every run. The browser scenarios cover registration, realtime delivery, attachments and voice messages in MLS groups, a group call that checks no SDP leaves the browser unencrypted, group rotation, passkeys, device revocation, history transfer to a new device, sealed sender, contact discovery, the inspector's log check, a rejected downgrade, the v3 to MLS migration, cover traffic, a returning user whose new device another member adds, and a conversation with someone whose account is on another server. [docs/TESTING.md](docs/TESTING.md) describes the property tests and fuzzing.

The wasm module in `public/assets/core` is committed as a build output. CI rebuilds it from `core/` with `core/build-wasm.sh` in a digest-pinned container and fails if the wasm binary or its JavaScript glue differs from the committed files; the release workflow repeats the check before publishing ([docs/RELEASES.md](docs/RELEASES.md)).

The artwork in `docs/brand/` is drawn by `docs/brand/generate.js`.

## License

MIT © Gabriel Brandão. See [LICENSE.md](LICENSE.md).

<sub>Randomness from <a href="https://www.random.org/">random.org</a> and the <a href="https://quantumnumbers.anu.edu.au/">ANU QRNG</a>. Cryptography from <a href="https://github.com/openmls/openmls">OpenMLS</a>, <a href="https://github.com/matrix-org/vodozemac">vodozemac</a>, <a href="https://doc.libsodium.org/">libsodium</a> and <a href="https://github.com/jedisct1/libsodium.js">libsodium.js</a>. Merkle proofs follow <a href="https://www.rfc-editor.org/rfc/rfc9162">RFC 9162</a>.</sub>
