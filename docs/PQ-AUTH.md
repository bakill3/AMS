# Post-quantum authentication: where things stand

Investigation only, December 2026. Nothing here is implemented. The question is
whether AMS should move its signatures (MLS leaf and message signatures, the
account identity key, device bindings, the transparency log, the legacy envelope
v3) from Ed25519 to ML-DSA or a hybrid, and if so when.

Current state for reference: MLS groups run on OpenMLS 0.9.2 with the
`draft-ietf-mls-pq-ciphersuites` feature and the suite
`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (X-Wing hybrid KEM, Ed25519
signatures). Account identity keys are libsodium Ed25519, device MLS signature
keys are Ed25519 bound to the account key with an Ed25519 signature, the
transparency log head and witness cosignatures are Ed25519, and envelope v3
signs with Ed25519. Confidentiality is already hybrid post-quantum.
Authentication is classical everywhere.

## 1. What the MLS PQ draft defines for signatures

The latest revision is
[draft-ietf-mls-pq-ciphersuites-08](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-08.html)
(Mahy, Barnes, 18 November 2026). The
[datatracker page](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/)
shows it submitted to the IESG as Proposed Standard, in IETF Last Call ending
2026-12-03, on the 2026-12-17 IESG telechat agenda, with IANA review still
needed. So the code points are requested, not registered.

It defines eleven suites. Eight pair an ML-KEM or hybrid KEM with Ed25519 or
ECDSA; the draft says plainly that these "provide authenticity against
classical attacks only". Three use ML-DSA (FIPS 204):

| Requested value | Name | Signature |
|---|---|---|
| 0x0020 | MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44 | ML-DSA-44 |
| 0x0021 | MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65 | ML-DSA-65 |
| 0x0022 | MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87 | ML-DSA-87 |

Only 0x0020 keeps a hybrid KEM (X-Wing); 0x0021 and 0x0022 are pure ML-KEM.
The signature is pure ML-DSA (Algorithms 2 and 3 of FIPS 204, context string
empty; domain separation comes from the MLS SignContent label), not
HashML-DSA. The public key is the raw `pkEncode` output, not an
SubjectPublicKeyInfo. There are no hybrid signature suites (no Ed25519 plus
ML-DSA) in the draft, and the SignatureScheme values come from
[draft-ietf-tls-mldsa-06](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/)
(mldsa44 0x0904, mldsa65 0x0905, mldsa87 0x0906; Informational, in the RFC
Editor queue).

OpenMLS support, checked against the crate sources in the local cargo registry
and the upstream
[CHANGELOG](https://github.com/openmls/openmls/blob/main/CHANGELOG.md):

OpenMLS 0.9.0 (2026-08-25) added ML-DSA and the additional PQ suites behind the
`draft-ietf-mls-pq-ciphersuites` feature. `openmls_traits` 0.6.0 defines
`SignatureScheme::MLDSA44/65/87` with the TLS values above, and the ML-DSA
ciphersuites exist in the enum, but with provisional code points that do not
match the draft: 0x0052 for the MLDSA44 suite, 0x0051 for MLDSA65, 0x0907 for
MLDSA87, plus a leftover `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` at
0x0906. The suite AMS uses today is also provisional (0x004F in OpenMLS, 0x0010
in the draft).

`openmls_rust_crypto` 0.6.0 implements sign, verify and key generation for all
three ML-DSA levels through the RustCrypto `ml-dsa` crate (`src/provider.rs`,
signing keys kept as the 32-byte seed), and `supports()` accepts the four
ML-DSA suites. `openmls_libcrux_crypto` 0.4.0 has no ML-DSA code at all.

OpenMLS 0.10.0 (2026-11-23) is a breaking release for every PQ suite: the KEMs
now follow `draft-ietf-hpke-pq`, `DeriveKeyPair` changed, and "groups using any
ML-KEM or X-Wing ciphersuite cannot interoperate with OpenMLS 0.9.x or
earlier". The changelog states the ciphersuite code points are unchanged, so
they are still provisional there too. A later PR
([#2339](https://github.com/openmls/openmls/pull/2339)) keeps ML-DSA out of
other schemes' stack frames because ML-DSA-87 needs more than 100 KiB of stack.
That AMS upgrade to 0.10 is a migration on its own, independent of signatures.

## 2. Rust implementations of ML-DSA and SLH-DSA

RustCrypto [`ml-dsa`](https://docs.rs/ml-dsa/) 0.1.2, Apache-2.0 OR MIT,
`#![no_std]`, implements FIPS 204 final. The docs say "the implementation
contained in this crate has never been independently audited". It had a
verification bug,
[CVE-2026-24850](https://nvd.nist.gov/vuln/detail/CVE-2026-24850) (duplicate
hint indices accepted, fixed in 0.1.0-rc.4), and a zeroization issue
([#1471](https://github.com/RustCrypto/signatures/issues/1471), closed October
2026). It is already in this project's dependency graph: `cargo tree --target
wasm32-unknown-unknown -i ml-dsa` resolves it through `openmls_rust_crypto`,
and CI builds the wasm target, so it compiles to wasm32-unknown-unknown today.
It is the crate OpenMLS uses, so it is the only realistic choice for the MLS
layer unless OpenMLS changes provider.

RustCrypto [`slh-dsa`](https://docs.rs/slh-dsa/) 0.1.0, same licence, FIPS 205,
same "never been independently audited" statement, and it notes heavy stack
use. SLH-DSA signatures are far larger (7.8 KiB at the smallest level) and are
not in any MLS draft, so it is not a candidate for per-message signing.

[`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) 0.0.12 (Cryspen),
Apache-2.0. Parts of the arithmetic are formally verified with hax and F*
according to the crate listing, but it is pre-0.1, its docs list only
x86_64 as a tested platform, there is no independent audit, and earlier
versions had reported bugs (environment-dependent output in 0.0.3, a dead
verifier norm check). OpenMLS does not use it for signatures.

`pqcrypto-mldsa` is bindings to PQClean C code. RustSec
[RUSTSEC-2026-0166](https://rustsec.org/advisories/RUSTSEC-2026-0166.html)
marks it unmaintained because PQClean is being archived, and recommends
`ml-dsa`. C bindings also complicate the wasm build. Not a candidate.

Summary: there is no audited, 1.0, wasm-capable ML-DSA crate in Rust yet.
`ml-dsa` is the maintained and standard-conformant option, but it is pre-1.0
and unaudited by its own statement.

## 3. The PHP side

PHP has no ML-DSA. libsodium 1.0.22 (April 2026,
[releases](https://github.com/jedisct1/libsodium/releases)) added ML-KEM-768
and X-Wing under `crypto_kem_*`, and nothing for signatures; the maintainer has
said there is no reason to rush into PQ signatures, especially ML-DSA
([discussion](https://github.com/jedisct1/libsodium/discussions/1494)).
sodium_compat has nothing released
([#210](https://github.com/paragonie/sodium_compat/issues/210)).

What exists: [paragonie/ext-pqcrypto](https://github.com/paragonie/ext-pqcrypto),
a PHP extension written in Rust on RustCrypto (ISC licence, nightly Rust, no
tagged release, no audit statement);
[liboqs-php](https://github.com/mir-evgenii/liboqs-php), an FFI wrapper over
liboqs, whose own README says "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS
LIBRARY IN A PRODUCTION ENVIRONMENT"; and a phpseclib
[proposal](https://github.com/phpseclib/phpseclib/issues/2185) to route ML-DSA
through ext/openssl on PHP 8.4 with OpenSSL 3.5, not implemented.

The realistic option for AMS is to verify with the same code that signs: build
`ams-core` natively (it is already an `rlib` and `cdylib`) and call a verify
function from PHP through FFI or a small local helper. That keeps one ML-DSA
implementation across browser and server, which matters more than the FFI
cost. The server verifies four things today: the device binding
(`DeliveryService::bindingMessage`), envelope v3 messages
(`Protocol::verifySignature`), the log head and witness cosignatures
(`TransparencyLog`, `Witness`). Each would need the FFI path, and the log and
witness would also need to sign through it.

## 4. Sizes and what they mean here

From FIPS 204 (figures as tabulated in
[draft-connolly-cfrg-ml-dsa-security-considerations](https://www.ietf.org/archive/id/draft-connolly-cfrg-ml-dsa-security-considerations-02.html)):

| Scheme | Public key | Signature | Signing key (seed form) |
|---|---|---|---|
| Ed25519 | 32 | 64 | 32 |
| ML-DSA-44 | 1312 | 2420 | 32 |
| ML-DSA-65 | 1952 | 3309 | 32 |
| ML-DSA-87 | 2592 | 4627 | 32 |

MLS signs every message (RFC 9420 FramedContentAuthData inside each
PrivateMessage), so the per-message cost is the signature difference: about
2.4 KB extra per application message with ML-DSA-44, 3.2 KB with ML-DSA-65, on
top of the ciphertext. A text message today is a few hundred bytes; it would
become several kilobytes. Commits carry two signatures (the commit and the
new leaf node in the update path). A Welcome carries a ratchet tree with one
leaf per member, each holding a signature public key and a leaf signature:
96 bytes per member now, 3732 bytes per member with ML-DSA-44.

A KeyPackage holds one signature public key and two signatures (leaf node and
key package). The signature-related part grows from 160 bytes to 6152 bytes
(ML-DSA-44) or 8570 bytes (ML-DSA-65). The `key_packages.key_package` column is
MEDIUMBLOB and copes; the cost is bandwidth and the server-side pool.

The transparency log stores a 32-byte `leaf_hash` plus a JSON payload, so the
tree itself is unaffected, but the device entry payload grows from a 44-char
base64 key to about 1750 chars (ML-DSA-44). The schema has hard-coded sizes
that would have to change: `users.sign_public BINARY(32)`,
`devices.mls_signature_public BINARY(32)`, `devices.registration_signature
BINARY(64)`, `messages.signature BINARY(64)`,
`transparency_cosignatures.signature BINARY(64)`, plus the
`SODIUM_CRYPTO_SIGN_BYTES` length checks in `TransparencyLog` and
`DeliveryService`.

In the browser, ML-DSA-44 verification cost is small, but OpenMLS reports over
100 KiB of stack for ML-DSA-87; wasm stack size would need checking before
anything above level 44 is considered.

## 5. Hybrid signatures and deployments

[RFC 10073](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)
(November 2026, Proposed Standard) defines composite ML-DSA for X.509,
including `id-MLDSA44-Ed25519-SHA512` and `id-MLDSA65-Ed25519-SHA512`. The
message is pre-hashed and prefixed with "CompositeAlgorithmSignatures2025" and
a per-combination label; both component signatures must verify. It is a PKI
construction with ASN.1 encodings, not an MLS SignatureScheme, and the RFC
itself says composite ML-DSA is not recommended where EUF-CMA has not been
shown acceptable. [RFC 9955](https://www.rfc-editor.org/rfc/rfc9955.html)
(Informational, July 2026) classifies hybrid signature goals such as
non-separability and "intentionally does not propose concrete hybrid signature
combiners". [draft-ietf-jose-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/)
brings composites to JOSE and COSE and is still a working-group draft. I found
no hybrid signature work item in the TLS or MLS working groups; the MLS PQ
draft has pure ML-DSA suites only. Using composite signatures inside MLS would
mean a private SignatureScheme code point, which is exactly the kind of
invention this project should not do.

Deployments: Signal's PQXDH spec states it "still relies on the hardness of
the discrete log problem for mutual authentication"
([spec](https://signal.org/docs/specifications/pqxdh/)), and
[SPQR](https://signal.org/blog/spqr/) adds a post-quantum ratchet, not
signatures. Apple's PQ3 signs every message with ECDSA P-256 and says these
mechanisms "can't be attacked retroactively with future quantum computers"
([Apple Security Research](https://security.apple.com/blog/imessage-pq3/)).
Matrix Olm and Megolm remain classical; vodozemac has an open hazmat API
[PR #442](https://github.com/matrix-org/vodozemac/pull/442) for an external
X25519 plus ML-KEM handshake, and I found no accepted MSC. No mainstream
messenger has shipped post-quantum authentication.

## 6. Recommendation

Do now: nothing to the cryptography. Write down the threat model (an
impersonation attack needs a quantum computer at the time of the conversation,
while confidentiality is already hybrid), and remove the places that assume
32-byte keys and 64-byte signatures so a later change is a schema migration
and a constant, not a hunt: the BINARY(32)/BINARY(64) columns above, the
`SODIUM_CRYPTO_SIGN_*` length checks, and the base64 handling in the
transparency payload. Keep `group_ciphersuite` and `key_package_ciphersuite`
as the agility hooks they already are. An experimental build on OpenMLS's
MLDSA44 suite would be useful for measuring wasm size, message size and
Welcome size, but it should not ship.

Wait for: the MLS PQ draft to become an RFC with registered code points
(telechat 2026-12-17) and an OpenMLS release that uses them; the OpenMLS 0.10
KEM migration, which breaks interop with every existing AMS group regardless
of signatures; `ml-dsa` reaching 1.0 or an independent audit; and a
verification path on the server that is not a nightly-Rust extension or a
library that forbids production use. If the MLS working group adopts a hybrid
signature suite, that would be the suite to move to.

The honest reason: switching today would replace an audited, 15-year-old
Ed25519 stack with a pre-1.0 unaudited ML-DSA implementation, with no hybrid
fallback in the MLS suite, on provisional code points that OpenMLS has already
changed once, against a threat that cannot be exploited retroactively. The
confidentiality side was worth doing early because "harvest now, decrypt later"
is real. The authentication side is not in that situation yet, and every major
messenger has reached the same conclusion so far.
