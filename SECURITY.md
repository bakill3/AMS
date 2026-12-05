# Security

AMS is an open-source project I build to learn and experiment with applied cryptography.
It has tests, but nobody has independently audited it. Don't rely on it where someone's
safety depends on it; use [Signal](https://signal.org) for that.

## What AMS protects against

| Threat | Protected? | How |
|---|---|---|
| The server operator reading messages | ✅ | Messages are encrypted and signed in the browser. The server stores ciphertext only. |
| A database dump or stolen backup | ✅ | Only ciphertext, sealed keys and password-encrypted identities. |
| A stolen password hash | ⚠️ weak passwords | The server never sees the password; it stores an Argon2id hash of a key the browser derives with Argon2id (64 MiB, 2 passes). Whoever has the database can still guess passwords offline at that cost, so a weak password falls. The browser refuses to derive with settings below that floor, so a server cannot ask for a cheaper derivation at sign-in. |
| Online password guessing | ⚠️ slowed | Wrong passwords are limited per account and address (10 in 15 minutes), per address (50) and per account (100), and every guess costs the client an Argon2id derivation. Correct sign-ins are not counted, so people sharing an address do not lock each other out. Anyone can exhaust the per-account limit and lock the owner out for 15 minutes; passkeys are not affected. |
| A forgotten password | ✅ (opt-in) | A recovery code created in the browser wraps the keys; the server stores only a hash of a derived key and the wrapped copy. Whoever holds the code holds the account. Recovering ends every session the account had. |
| Forged messages, or messages moved between chats | ✅ v3 / ⚠️ MLS | Ed25519 signatures plus associated data bind each message to conversation, epoch and sender. The server and every recipient verify them. In MLS the server chooses which group a conversation uses and nothing pins it in the browser, so it could show one group's messages in another conversation ([internal review](docs/INTERNAL-REVIEW-2026-12.md) #7). |
| Replayed, dropped or reordered messages | ✅ (detected) | A per-sender counter inside the signed data. The server refuses a counter that is not the next one; recipients flag a repeat or a gap. |
| A malicious server swapping in its own public key | ✅ | Identity keys and device bindings sit in an append-only, signed Merkle log that clients audit. In v3, clients encrypt only to keys in that log. In MLS, before adding a device the browser checks that its key package is signed by the key in a logged, unrevoked device binding, and that the binding is signed by the account's logged identity key; otherwise the device is not added. For people on other servers that proof is checked by your own server against their server's log, not in your browser. Safety numbers allow out-of-band checks. |
| A server showing one user a different log than everyone else | ✅ (with a witness) | Independent witnesses cosign heads they verified themselves; clients require a consistency proof from the witnessed size to the head they are shown. |
| A compromised or lying randomness source | ✅ | random.org noise is signature-checked in the browser, then mixed with local CSPRNG bytes; the key is never weaker than the stronger source. |
| Former members reading new messages, newcomers reading old ones | ✅ v3 / ⚠️ MLS | Every membership change starts a new key epoch. In MLS a member can add extra leaves under any name in a commit, which the browser does not yet check against the log; such a leaf survives the member's removal (internal review #2). |
| Traffic analysis of message length | ✅ (partial) | Payloads are padded to fixed size buckets. |
| A compromised device or browser | ❌ | Unlocked keys are in memory and `sessionStorage` of that tab. MLS state is in `localStorage`, sealed under a key derived from the unlocked identity. Once the owner revokes the device from another session, the next commit removes its leaf and it cannot read anything sent after that. Revoking a device also ends the sessions that used it, and those that never used a device; account recovery ends every session of the account. Adding a device, a passkey or a recovery code, or revoking a device, needs the password or a passkey from the last five minutes, so a stolen session cookie alone cannot add a way in (internal review #4). Someone who has the password itself is not stopped by this. |
| A server talking clients down to the weaker v3 protocol | ✅ | A conversation keeps its protocol; the server refuses mixed envelopes and refuses to create v3 conversations between people who all have MLS devices. Clients refuse to decode an envelope of the wrong version. |
| The server learning a sealed post's network address | ✅ (opt-in) | Posts can go through a privacy relay that sees only a sealed box and the target server. Timing and size are still visible to both. |
| A server offering a weaker MLS ciphersuite | ✅ | The ciphersuite policy is signed with the transparency log key and versioned. A browser refuses an older version, a policy signed by any other key, and any policy that allows a suite weaker than hybrid ML-KEM-768 + X25519; a group found on a weaker suite is re-keyed before the next send. The floor is in the JavaScript the server serves, so it does not hold against a server that serves modified code. |
| A malicious server serving modified JavaScript | ❌ | A limit of every web-based E2E app. The page pins every module and the wasm core by hash (import map integrity, `Integrity-Policy`, a strict CSP), which stops tampering between the server and the browser but not by the server. `bin/verify-client.mjs` checks a live server against a release. See [docs/CLIENT-INTEGRITY.md](docs/CLIENT-INTEGRITY.md). |
| Past messages after an identity key is stolen | ✅ MLS / ❌ v3 | MLS conversations get per-message forward secrecy and post-compromise security from the group ratchet (OpenMLS). Older v3 conversations have per-epoch keys only. |
| Someone with your identity key adding a device | ⚠️ (detectable if the server is honest) | Every device binding and revocation is logged in the transparency log, and a revoked id cannot be re-registered with its old signature. Your client checks that the log binds this device's key correctly and lists every live device in Settings; spotting one you did not add is up to you. Your self-audit shows only the log entries the server returns about you; a malicious server can leave entries out (internal review #3). Adding a device needs a recent password or passkey as well as the identity key, and your open tabs add a new device to your groups only if another tab of the same browser registered it or you confirm it is yours (#4). |
| Someone recording traffic today to decrypt with a quantum computer later | ✅ MLS / ❌ v3 | New MLS groups establish keys with ML-KEM-768 + X25519 (X-Wing). v3 conversations use X25519 only. History handed to a new device of the same account and backup files are sealed to the account X25519 key, so they are not protected yet ([docs/POST-QUANTUM.md](docs/POST-QUANTUM.md)). Signatures remain Ed25519, so a quantum adversary could still forge, just not read. |
| The server learning who wrote a message | ✅ MLS / ❌ v3 | Sealed sender: MLS messages are posted without a session and stored with no sender. The poster's IP is still visible on the clear web; over the Tor profile it is not. Typing notices and the first delivery-key registration of each epoch still carry your session, so a watching server can often link them to your posts (internal review #6). |
| Another server lying about one of its users' keys | ✅ | A remote lookup is accepted only when the remote transparency log, under a key pinned on first contact, proves the keys and devices; the log must also extend what this server saw before. |
| The server learning who you look up | ✅ (partial) | Contact discovery sends one of 256 hash buckets, not the name. Thin on a small deployment. |
| Someone in the middle of a call | ✅ (MLS conversations) | Calls are WebRTC (DTLS-SRTP). The offers and answers that carry the DTLS fingerprints are MLS messages, so the server cannot swap them. A TURN relay, if configured, forwards ciphertext. |
| A replayed, delayed or forged call signal | ✅ | Signals count only when MLS just decrypted them, from a current, non-revoked member, and carry the sender's clock inside the encrypted payload: anything over two minutes off is ignored. |
| A removed member or revoked device staying in a call | ✅ | Every device closes its connection to a device that leaves the group or is revoked, and a revoked device ends its own call. |
| A call partner learning your IP address | ⚠️ opt-in | Calls connect browser to browser. The "Hide my address in calls" setting forces the server's TURN relay, if it runs one. |
| The server reading scheduled messages early | ✅ | They wait in the browser, encrypted under a key derived from the identity, and are sent only when due. A message is not sent while no tab of the account is open. |
| A channel member posting as if they were an admin | ✅ | Channel posts are sealed, so the server cannot check who wrote them. Every browser drops a post whose MLS credential does not belong to an owner or admin of the community. |
| A forged backup planting fake history | ✅ | Backup files are signed with the account's Ed25519 key inside the sealed box; restore refuses a file this account did not sign. |
| The server tampering with a large file | ✅ | Each 1 MiB chunk is sealed with its index and the chunk count in the associated data; a swapped, reordered, dropped or truncated chunk fails to open. |
| The server reading shared documents | ✅ | The title and every edit travel as encrypted messages; members' browsers merge the edits with a CRDT. The server sees when edits happen and roughly how large they are. |
| A forged device-sync blob planting history on a user's other devices | ✅ | Sync blobs are signed with the account's Ed25519 key inside the sealed box, name the receiving device and conversation, and are applied insert-only: a device never replaces a message it already keeps. Unsigned blobs from older clients are ignored. |
| The server pointing a conversation at another MLS group | ⚠️ | Each device pins the group it first holds for a conversation and refuses a record that reuses a group pinned elsewhere or moves the conversation, except a re-keying made by a device of the old group. The first pin is trust on first use: the group id is not yet bound to the conversation inside MLS, so the server could still mislabel a group the first time a device sees it. |
| The server reading how a user files their chats | ✅ | Folders are encrypted in the browser under a key derived from the identity and padded to 256-byte blocks; the server stores an opaque blob and a version. |
| Search by meaning sending messages to an AI service | ✅ | The model runs in a browser worker from files the AMS server hosts, checked against the SHA-256 hashes in `ai/manifest.json` when they are installed; remote model loading is disabled. The server sees only that the model files were downloaded. |
| A swapped model or runtime on the server | ⚠️ | `bin/ams ai:fetch` refuses files that do not match the manifest, but the browser does not re-check the hashes, so whoever controls the server can serve a different model, as it can serve different app code. |
| Metadata (who talks to whom, when) | ❌ | Membership is visible to the server. Timing is blurred only when a user turns on cover traffic. |

The full construction is specified in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## How AMS compares

AMS does **not** claim to be as secure as Signal. Signal has signed native apps and
years of formal analysis. AMS gets its group ratchet from a reviewed library (OpenMLS)
instead of writing its own, but the glue around it is new and unaudited. AMS goes further in one narrow area: the randomness behind
every key is **auditable**, with random.org signatures you can verify in your browser
and a public ledger with gap-free serial numbers.

## Reporting a vulnerability

Please open a private security advisory on GitHub
(**Security → Report a vulnerability**) rather than a public issue. Include steps to
reproduce. You will get a response as soon as possible.
