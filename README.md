<p align="center">
  <img src="docs/brand/hero.svg" alt="AMS. Privacy you can verify." width="100%">
</p>

<p align="center">
  <a href="https://github.com/bakill3/AMS/actions/workflows/ci.yml"><img src="https://github.com/bakill3/AMS/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-2dd4bf" alt="MIT license"></a>
  <a href="docs/PROTOCOL.md"><img src="https://img.shields.io/badge/protocol-documented-60a5fa" alt="Protocol documentation"></a>
</p>

<p align="center">
  <b>AMS is an open-source, self-hosted messenger where the cryptography is checkable, not promised.</b><br>
  Messages are encrypted in the browser with hybrid post-quantum MLS. The server stores ciphertext with no sender on the row.<br>
  Every public key and every batch of randomness sits in a public log your browser verifies.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-is-implemented">What is implemented</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="docs/PROTOCOL.md">Protocol</a> ·
  <a href="ROADMAP.md">Roadmap</a>
</p>

<img src="docs/brand/divider.svg" width="100%" alt="">

## What is implemented

Everything on these cards exists in the code, is wired into the app and has tests that ran in CI. [ROADMAP.md](ROADMAP.md) keeps the honest status of every item, including the ones that are not here.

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

**In more detail**

- **Hybrid post-quantum MLS.** New conversations, direct and group, are MLS (RFC 9420) groups on `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` from the MLS working group's post-quantum draft, as implemented by OpenMLS 0.9 and compiled to wasm from [core/](core/). Signatures stay Ed25519, so authentication is classical ([docs/PQ-AUTH.md](docs/PQ-AUTH.md) says why).
- **Sealed sender.** The browser posts MLS messages without a session. Membership is proved with a tag under a per-epoch key exported from the group, so an outsider cannot post and a removed member loses the key at the next commit. Recipients attribute messages from the MLS credential.
- **Device identities, revocation and multi-device sync.** Each browser profile is a device with its own signature key, bound to the account key in the transparency log. Revoking a device blocks sending in every group it sat in until a member commits the leaf out, which the next sender does automatically. A new device is added to every group by one of the owner's open sessions and receives that session's opened history, sealed to the account key.
- **Key transparency with witnesses.** Identity keys and device bindings go into an RFC 9162 Merkle log with a signed tree head. The browser verifies inclusion and consistency proofs, checks every entry under its own name, and pins the log key. Witnesses cosign heads they checked against their own copy and cross-check each other; clients pin the witness set and require a majority. The group inspector shows whether the log binds each leaf's key to its device.
- **Auditable entropy with failover.** random.org's signed batches are stored verbatim in a public ledger with serial-gap detection and verified in the browser against random.org's pinned key. Providers are tried in order with per-provider cooldown and health in Redis; the ANU Quantum Numbers API is the second provider. ANU does not sign, so its bytes are mixed in but never ledgered. Browser randomness is always mixed in.
- **Private contact discovery.** No name search on the server. The browser hashes the username, asks for one of 256 buckets and matches locally.
- **Tor.** A compose profile publishes the stack as a v3 onion service, the server sends `Onion-Location` on the clear web, and the client shows a badge on the onion origin ([docs/TOR.md](docs/TOR.md)).
- **Zero-knowledge accounts.** Argon2id in the browser derives a login key and a vault key; the password never reaches the server. Passkeys sign in and, with the WebAuthn PRF extension, unlock the keys without the password.
- **The rest of a chat app.** Realtime delivery over Server-Sent Events from a ReactPHP process. Attachments encrypted in the browser before upload. Fixed-size padding. Subresource Integrity on every script, a CSP with no inline scripts, no third-party requests.

**The older protocol, still supported.** Conversations created before MLS, or with someone who has no device yet, use the v3 design: one key per epoch, seeded from signed noise and rotated whenever someone joins or leaves. A conversation is pinned to its protocol, and both sides refuse mixed envelopes. v3 has no post-quantum protection, no per-message forward secrecy and no sealed sender. A v3 conversation can be upgraded in place from its key panel once every member has a device; the old messages stay readable and keep their v3 properties.

**Not implemented.** Traffic shaping against timing analysis, a relay independent of Tor, federation, encrypted account recovery, replies and reactions and the other messaging features, calls, on-device AI, reproducible wasm builds and signed releases. AMS has not been independently audited.

<img src="docs/brand/divider.svg" width="100%" alt="">

## See it

<p align="center"><img src="docs/demo.gif" alt="Live demo: end-to-end encrypted chat, the cipher view and a verified random.org receipt" width="100%"></p>

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/cipher-view.png" alt="Cipher view"></td>
    <td width="50%"><img src="docs/screenshots/key-drawer.png" alt="Conversation key panel"></td>
  </tr>
  <tr>
    <td><sub><b>Cipher view.</b> What the server stores for a v3 message: nonce, padded ciphertext, signature. For MLS rows it also shows the sealed tag and no sender.</sub></td>
    <td><sub><b>Key panel.</b> The key fingerprint, the random.org receipt checked in the browser, safety numbers and each member's transparency-log entry.</sub></td>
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

<sub>These screenshots predate the MLS inspector and sealed sender; they will be refreshed with the release. Neither public page needs an account.</sub>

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
| `WEBAUTHN_RP_ID` | request host | Passkey relying-party ID |
| `SEED_DEMO` | `true` | Demo users alice / bob / carol / dave |
| `ONION_ADDRESS` | (empty) | Onion address from the `tor` profile; adds an `Onion-Location` header |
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

</details>

<img src="docs/brand/divider.svg" width="100%" alt="">

## Security model

| Threat | Status |
|---|---|
| Server operator reading messages | Protected. The server only has ciphertext. |
| Database dump or stolen backup | Protected. Ciphertext, sealed Welcomes, password-encrypted identities. |
| Forged or replayed messages | Protected. MLS authenticates its own framing and refuses replays; v3 envelopes carry a signed counter. |
| Server swapping in a fake key or device | Detectable. Transparency log with witnesses, device bindings, safety numbers; the inspector flags an unlogged leaf. |
| Weak or dishonest randomness provider | Protected for v3 keys. Signed batches are verified, unsigned ones never enter the ledger, browser randomness is always mixed in. MLS keys come from the browser CSPRNG. |
| Recorded traffic read by a future quantum computer | Protected for MLS conversations (ML-KEM-768 + X25519). Not for v3. Authentication is classical in both. |
| Past messages after a stolen key | Protected in MLS (per-message keys). Not in v3. |
| Server learning who wrote a message | Protected in MLS (sealed sender). Not in v3. The poster's IP is visible on the clear web; over Tor it is not. |
| Server learning who you look up | Partly. One of 256 hash buckets, not the name. Thin on a small deployment. |
| Server learning who talks to whom and when | Not protected. Membership and timing are visible; traffic shaping is planned. |
| Compromised browser, or a server shipping malicious JavaScript | Not protected. SRI and a strict CSP limit injection, but the server still serves the code that does the cryptography. |
| Independent audit | None. |

[SECURITY.md](SECURITY.md) has the longer version and how to report a problem.

## Where it came from

I started AMS in 2024 with one idea: use random.org's atmospheric noise (radio static from receivers tuned between stations) to generate encryption keys for a chat app. That first version never really worked, and the "encryption" was a character shift.

Version 2 was a rewrite around the same idea, done properly. random.org's Signed API signs every batch of noise, the browser verifies that signature before mixing the noise into a key, and a public ledger keeps every batch so anyone can check where the randomness came from. End-to-end encryption, a transparency log for keys and a server that only ever handles ciphertext grew around that. The current version adds MLS groups, device identities, sealed sender and the Rust core. The signed noise still seeds v3 keys and the ledger still records every batch; MLS groups draw their randomness from the browser through OpenMLS, and feeding them verified entropy as a supplementary source is on the roadmap.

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

The artwork in `docs/brand/` is generated; the noise in it is a seeded random walk, not real atmospheric noise.

## License

MIT © Gabriel Brandão. See [LICENSE.md](LICENSE.md).

<sub>Randomness from <a href="https://www.random.org/">random.org</a> and the <a href="https://quantumnumbers.anu.edu.au/">ANU QRNG</a>. Cryptography from <a href="https://github.com/openmls/openmls">OpenMLS</a>, <a href="https://github.com/matrix-org/vodozemac">vodozemac</a>, <a href="https://doc.libsodium.org/">libsodium</a> and <a href="https://github.com/jedisct1/libsodium.js">libsodium.js</a>. Merkle proofs follow <a href="https://www.rfc-editor.org/rfc/rfc9162">RFC 9162</a>.</sub>
