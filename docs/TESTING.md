# Testing

CI runs every layer below on each push and pull request.

| Layer | Where | What it covers |
| --- | --- | --- |
| PHP unit and integration | `tests/Unit`, `tests/Integration` | Server logic against MariaDB and Redis |
| Rust example tests | `core/tests/sessions.rs`, `admission.rs`, `binding.rs`; unit tests in `core/src/mls/tests.rs` and `core/src/pq_seal.rs` | Olm, Megolm and MLS flows with fixed inputs, Welcome and sender admission, the conversation binding extension |
| Rust property tests | `core/tests/properties.rs`, `pq_seal.rs` | The same code with generated and damaged inputs, and the post-quantum seal |
| Fuzzing | `core/fuzz` | Every parser in the core that reads bytes from a server, from storage or from a backup file |
| JavaScript | `tests/js` | CRDT convergence, Merkle proofs, envelopes, PHP/JavaScript agreement, leaf admission, group pins, the log self-audit, device sync, backups and the thread model |
| Docker smoke test | `tests/e2e/smoke.php` | Protocol-level requests through the proxy of the full Docker stack |
| Browser scenarios | `tests/browser` | Full flows in Chromium against a running server and a second, federated one |

CI also runs PHPStan at level 8, `cargo fmt --check` and `cargo clippy --all-targets -- -D
warnings` on the core, `node --check` on `public/assets/*.js`, a byte-for-byte rebuild of
the committed wasm ([RELEASES.md](RELEASES.md)), and `bin/verify-client.mjs` against the
Docker stack ([CLIENT-INTEGRITY.md](CLIENT-INTEGRITY.md)).

## Browser scenarios

`npm test` in `tests/browser` runs four suites in turn: `epoch-keys.mjs` (v3 epoch keys,
passkeys, recovery), `mls.mjs` (MLS groups, channels, calls, devices and the attacks a
server could try), `returning-user.mjs` and `federation.mjs`. They share `harness.mjs`:
step reporting, browser sessions and the common moves (sign in, open a conversation, send,
wait for a message). Each step ends as one PASS, FAIL or SKIP line. A step that needs setup
from an earlier step says so and fails at once when that setup failed; in `mls.mjs` the
`made` record and `need()` name those dependencies.

Environment: `AMS_URL` is the server under test, `AMS_PEER_URL` the second server and
`AMS_PEER` its federation host. `AMS_CHROME` picks a Chrome binary, `AMS_SHOTS` the
screenshot directory and `AMS_CPU_THROTTLE=4` slows every tab like a busy runner.
`AMS_DIAG=1` (always on under GitHub Actions) prints each tab's JS heap, wasm memory and
open stream connections after every step; a crashed tab reports the step, those figures and
its last console lines, and the browser log is printed.

Two steps skip on a stack that cannot run them. The relay call needs a TURN server;
`AMS_TURN=1`, which CI sets, makes its absence a failure. Search by meaning needs the model
files from `bin/ams ai:fetch`; under GitHub Actions or with `AMS_AI=1` their absence is a
failure.

Two `php -S` servers (one worker each) cannot answer each other's first federation lookup:
the asked server fetches the asker's `/.well-known/ams` while the asker is still blocked on
the lookup, so both wait for the 8 s timeout. `introduceServers()` in `harness.mjs` makes
the two servers pin each other first, so the federated steps run locally too. The Docker
image runs Apache with several workers and does not need it.

## Property tests

A property test states something that must hold for every input and lets a generator
look for a counterexample. When it finds one it shrinks it to the smallest failing input
and prints it.

**Rust** (`proptest`). Each property damages real protocol output (a byte flipped,
inserted or removed, or the input cut short) and checks that the core rejects it without
panicking:

- Olm and Megolm messages round-trip, and damaged ones fail to decrypt.
- Ed25519 signatures verify only for the exact message they signed.
- An intact Olm session pickle restores; a damaged one does not.
- MLS key packages: damaged ones are refused by `keyPackageInfo`, and an intact one
  reports the identity and signature key it was signed with. Damaged welcomes are refused.
- MLS application messages and commits: damaged ones are rejected, and the real one still
  applies afterwards, so a rejected input does not corrupt group state.
- MLS snapshots round-trip with the group still usable. Arbitrary text and bytes given
  to any MLS, Olm or Megolm parser, or to snapshot restore, return an error without a
  panic.

```sh
cd core
cargo test --test properties                       # 256, 48 or 24 cases per property
PROPTEST_CASES=5000 cargo test --release --test properties
```

The garbage-input properties run 256 cases, the damaged-output ones 48 and the snapshot
round trip 24; `PROPTEST_CASES` overrides all three. `core/tests/pq_seal.rs` runs 24
cases per property: a sealed object round-trips, and a wrong key, wrong purpose, changed
byte, truncation, extension or unknown version is refused, and so is a body without the
hybrid header or one with the header in front of anything but a real seal. A fixed sealed object in `core/tests/pq_seal_vector.hex` must keep opening.

A failing case is written to `core/tests/properties.proptest-regressions`. Commit that
file: proptest runs those cases first on every later run.

**JavaScript** (`fast-check`). `tests/js/properties.test.mjs` runs the browser modules
in Node with the vendored libsodium:

- Merkle inclusion and consistency proofs from a reference RFC 9162 tree verify, and
  any altered proof, root, index or size fails.
- Padding round-trips and every length lands in the documented bucket.
- A v3 envelope opens only under its exact conversation, epoch, sender and counter, and
  any altered nonce, ciphertext or signature is refused.
- Sealed identities, file chunks and recovery codes round-trip and reject the wrong key
  or context.

**Differential** (`tests/js/differential.test.mjs`). `crypto.js` and `transparency.js`
are meant to match `src/Crypto/Protocol.php` and `src/Transparency/MerkleTree.php` byte
for byte. The test generates cases, runs them through PHP (`tests/js/php-oracle.php`)
and requires each side to accept the other's output: Merkle proofs built in PHP verify in
JavaScript, both verifiers agree on altered proofs, padding is identical, and envelopes
sealed on either side open on the other.

```sh
cd tests/js && npm ci && cd ../..
AMS_PHP=php node --test tests/js/*.test.mjs
FC_RUNS=3000 node --test tests/js/*.test.mjs       # more cases
FC_SEED=123 node --test tests/js/properties.test.mjs   # replay a failure
```

Without PHP the differential tests are skipped and reported as skipped. CI sets
`AMS_REQUIRE_PHP=1`, so there a missing PHP is a failure.

## Fuzzing

`core/fuzz` holds five [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets.
They need a nightly toolchain and run on Linux or macOS.

| Target | Input |
| --- | --- |
| `key_package` | Key packages and welcomes, as the server hands them out |
| `mls_message` | Application messages, commits and proposals for a member of a live group |
| `olm_message` | Olm pre-key and normal messages, Megolm messages |
| `stored_state` | MLS snapshots and Olm/Megolm pickles read back from storage |
| `pq_seal` | Sealed history blobs and backup files |

```sh
cargo install cargo-fuzz
cd core/fuzz
cargo +nightly fuzz run mls_message -- -max_total_time=600
```

CI runs each target for 60 seconds per push. That catches regressions in the parsers;
it is not a substitute for long campaigns, which have not been run. A crash is uploaded
as the `fuzz-artifacts` artifact; reproduce it with `cargo fuzz run <target> <file>`.

## What these tests do not show

They check that the code rejects malformed and altered input and that the PHP and
JavaScript implementations agree. They do not show that the protocol design is sound,
that the dependencies (OpenMLS, vodozemac, libsodium) are correct, or that a malicious
server cannot misbehave in ways that produce well-formed input. None of this is an
independent audit.
