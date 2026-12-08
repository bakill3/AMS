# Code quality pass, December 2026

This report compares the repository before and after a maintainability pass done in December 2026. The pass was carried out by the project with AI assistance. It is an internal engineering report: it is not an audit, and it does not change the project's status. AMS is still experimental and unaudited.

- Before: `f2de828` (tag `v0.2.1-experimental`).
- After: `c9daabe` on `integrate/final`, which passed CI run [47955878619](https://github.com/bakill3/AMS/actions/runs/47955878619) with 13 of 13 jobs green, plus one client fix described under "Known open items".

The aim was code that is easier to read and change, with the same behaviour. Cryptography, wire formats, the database schema and public routes were not changed. No test was removed or weakened.

## What changed

| Commit | Change |
|---|---|
| `ace776a` | Composer description and keywords; `.desloppify/` ignored. |
| `c7dfc3f` | `core/src/mls.rs` (846 lines) split into `core/src/mls/{binding,admission,processing,store,tests}.rs`. rustfmt applied, clippy warnings fixed, unused `openmls_memory_storage` dropped. CI now runs `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`. The wasm was rebuilt in the pinned container. |
| `90b2759` | `receiveForward`, `receiveEvent`, `applyCommit` and the MLS commit path split into named steps. Epoch-advancing writes go through `transaction()`, which rolls back on any error. |
| `c9153c0` | `public/assets/app.js` cut from 4,009 to 188 lines; the rest moved into 11 modules under `public/assets/chat/`. A failed key package replacement is now retried instead of being recorded as done. |
| `a6aa5b7` | README and docs checked against the code; stale paths and seven factual errors fixed. |
| `5d9cbd6` | The remaining high-complexity PHP functions split into verified steps, with 18 new tests. |
| `860d241`, `df543a7`, `c9daabe` | Browser suites share one harness; steps that depend on earlier setup fail fast and say which; waits wait on real state; CI prints step timings and per-tab memory. |

The PHP changes in `90b2759` and `5d9cbd6` touch federation and delivery trust boundaries. For each function, a separate read-only review listed the checks in their original order and compared them with the new code. It looked at check strength, order relative to network fetches, database writes and events, exception types, status codes and messages, use of verified rather than raw values, and transaction scope. It found no difference in any of the 16 functions.

## Measurements

Each "after" figure was measured on `c9daabe` or on `df543a7`, whose source differs only in one test helper. Every command ran the same way on both commits.

### Complexity (lizard 1.17.31, first-party code, generated wasm and vendored files excluded)

| | Before | After |
|---|---|---|
| PHP functions | 683 | 735 |
| PHP average cyclomatic complexity | 4.29 | 4.01 |
| PHP functions above 15 | 30 | 26 |
| PHP functions above 25 | 13 | 1 |
| PHP functions longer than 80 lines | 6 | 1 |
| JS average complexity | 2.55 | 2.52 |
| JS functions above 25 | 4 | 1 |
| Rust functions above 15 | 1 | 1 |

The largest functions before and after:

| Function | Before (complexity / lines) | After |
|---|---|---|
| `Federation::lookup` | 90 / 101 | 20 / 43 |
| `FederatedConversations::receiveForward` | 63 / 121 | 12 / 18 |
| `FederatedConversations::applyCommit` | 56 / 86 | 20 / 48 |
| `decode` in `app.js` | 50 / 78 | 20 / 39 (`chat/envelopes.js`) |
| `DeliveryService::commit` | 48 / 137 | 7 / 34 |
| `RandomOrgSource::fetch` | 27 / 52 | 3 / 8 |

The most complex functions left are `applyControl` in `thread-model.js` (31), `FederatedConversations::parseAnnouncement` (27) and `ChatService::present` (25). The last two are flat lists of shape checks or field mappings. Splitting them would scatter one response shape across helpers, so they were left alone.

### Duplication (jscpd 5.4.3, minimum 50 tokens)

| | Before | After |
|---|---|---|
| Total | 2.62% (935 of 35,711 lines, 117 clones) | 2.03% (752 of 37,124 lines, 95 clones) |
| PHP | 3.32% | 2.75% |
| JavaScript | 1.58% | 0.74% |
| Rust | 3.13% | 3.23% |
| `tests/browser` alone | 3.65% | 0.74% |

### Size (non-blank lines)

| | Before | After |
|---|---|---|
| PHP source | 11,442 | 11,949 |
| JS source | 7,593 | 7,744 |
| Rust source | 1,546 | 1,683 |
| PHP tests | 5,425 | 5,549 |
| JS and browser tests | 3,808 | 4,172 |

The code grew by about 4%. Reducing line count was not a goal; the growth comes from named helpers, their docblocks and the new tests.

### Tests and coverage

| | Before | After |
|---|---|---|
| PHPUnit | 250 tests, 74.78% of lines | 268 tests, 75.91% of lines |
| JS unit and property tests | 117 tests, 59.83% of lines | 118 tests, 60.04% of lines |
| Rust | 54 tests | 54 tests |
| Browser suites, locally | 2 failures in `mls.mjs` | 0 failures |

The two local browser failures had causes outside the product. Two single-threaded `php -S` servers deadlock on first federated contact, because each must fetch the other's key before answering; CI runs Apache with several workers. The "search by meaning" step needs model files that a fresh checkout does not have. Locally, the suite now works around the first and skips the second with a reason. Under GitHub Actions both still fail the step if anything goes wrong.

### Static analysis

| | Before | After |
|---|---|---|
| PHPStan level 8 | clean | clean |
| clippy | 3 warnings | 0 with `-D warnings`, enforced in CI |
| rustfmt | not enforced | enforced in CI |
| cargo-machete | 2 flagged | 0 |
| composer-unused | clean | clean |
| Semgrep (`p/php`, `p/javascript`, `p/rust`, `p/secrets`, `p/security-audit`) | 1 result | 1 result |

The one Semgrep result is the `cli-server` check in `public/index.php`, which only runs under PHP's built-in development server.

Desloppify 1.0 scores went slightly down: PHP 82.4 to 81.8, JavaScript 69.5 to 68.2, Rust 88.3 to 84.8. The drop comes from its "orphaned file" and "untested file" detectors counting each new module. They cannot follow the browser's ES module imports or the wasm boundary, so every file split adds findings. Its two "hardcoded secret" findings are the documented demo password in `database/seed.php` and the `credentials: 'same-origin'` fetch option.

### Benchmarks

`cargo run --release --locked --example bench` was run twice on each commit, alternating, on one machine (AMD Ryzen 5 8400F, 16 GB, Windows 11).

- Operations that take more than 1 ms are within 3% of each before and after. For example, creating a group of 128 took 98.5 ms before and 98.1 ms after, and a sender's update commit in a group of 128 took 14.1 and 14.3 ms.
- Sub-millisecond operations moved between -14% and +20% in both directions, with a median of 0%. With two runs each, that is run-to-run noise at this scale.

No change in speed was expected, since no cryptographic code changed. [BENCHMARKS.md](BENCHMARKS.md) has the full benchmark method and the server load tests, which were not rerun.

## Release and reproducibility

The `v0.2.1-experimental` release was verified again on 8 December 2026:

- `sha256sum -c SHA256SUMS` passes for the wasm, the SBOM and the source archive.
- `cosign verify-blob` (cosign 3.1.6) accepts the keyless signature on `SHA256SUMS`, issued to `release.yml` at that tag.
- `cosign verify-blob-attestation --type slsaprovenance1` accepts the SLSA provenance of all three files.

The wasm committed after this pass (`dc02c787…`) differs from the released one (`d5afdf0b…`), because the core refactor rebuilt it. CI's reproducible-wasm job rebuilds it from `core/` in the digest-pinned container and gets the same bytes. The next release will carry it.

## Tools

| Tool | Version | Used for |
|---|---|---|
| lizard | 1.17.31 | complexity and function length |
| jscpd | 5.4.3 | duplication |
| Semgrep | 1.188.0, registry rules | static security rules |
| Desloppify | 1.0 | code-health detectors (its clippy, ESLint and PHPStan integrations reported their tools unavailable, so those were run directly) |
| PHPStan, PHPUnit with pcov | from `composer.lock` | static analysis, tests and coverage |
| clippy, rustfmt, cargo-machete, cargo test | Rust 1.100 | Rust lint, format, unused dependencies, tests |
| composer-unused | 0.9.6 | unused PHP dependencies |
| cosign | 3.1.6 | release verification |

Written guidance was used as principles rather than run as tools: Addy Osmani's agent skills (code simplification), Anthropic's code-simplifier plugin, Superpowers, and Humanizer for docs and comments. Each was read at a pinned commit before use.

## Known open items

- **Intermittent browser timeouts in CI.** The integrated tree failed four CI runs, each on a different step. Two causes were found and fixed. The forward check picked whichever conversation the picker listed first, which changed between runs (`df543a7`). Once it forwarded into a fixed group, the timeout showed a product race: right after a rotation, the client registered the same delivery key twice, and the server refused the second as a different key while the first was still being forwarded to the origin. `Mls.registerDeliveryKey` now shares one request per conversation, epoch and key, and the sealed-sender step checks it. The other two failures, a second device waiting for history and the community drawer opening, passed on rerun and have no known cause. In a green run every tab ended under 12 MB of JS heap and 8 MB of wasm memory, with one live-update stream each, so memory growth and connection leaks are ruled out. Earlier "tab crashed" failures have not recurred since `860d241`, which closes browser contexts a suite no longer needs, but their cause was never confirmed.
- **Possible stall after a reload.** `claimOwnership` in `mls.js` takes the device Web Lock only if it is free. If the previous page still holds it during a reload, the tab registers a new device. That needs a recent password proof, so the tab can wait on a password prompt. Not reproduced.
- **Shared documents (fixed after this report was first written).** The CRDT in `crdt.js` checked only an insert's first character id, so a member who forged an insert overlapping existing ids left characters that no delete could reach. It now refuses any insert whose ids are already present, holds at most 1,000 ops waiting for a missing anchor, and `apply()` reports a change only when the text changed. Four unit tests cover this.
- **A backup step timeout.** One local run of `mls.mjs` timed out in "a backup restores history this browser lost"; the rerun passed. No cause is known.
- **Not rerun:** server load tests, long fuzzing campaigns and the Docker image build (Docker was not available on the machine used).
