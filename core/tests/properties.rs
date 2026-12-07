//! Property tests for everything in the core that parses input from the network or
//! from storage. Three kinds of property:
//!
//! 1. Garbage in never panics. The release build uses `panic = "abort"`, so a panic
//!    in the browser would take down the whole module, which a server or peer could
//!    use to stop a client from working.
//! 2. Any change to a signed or authenticated object (one byte flipped, truncated,
//!    extended) is rejected. A change to the epoch an MLS message carries in the clear
//!    may instead read as a message from another epoch, which decrypts nothing.
//! 3. A rejected forgery leaves state usable: the genuine message still decrypts.
//!
//! The case count defaults to a level CI can afford; set PROPTEST_CASES for a
//! longer run, for example `PROPTEST_CASES=5000 cargo test --release --test properties`.

use ams_core::mls::MlsClient;
use ams_core::olm::{verify_ed25519, InboundGroup, OlmAccount, OlmCiphertext, OlmSession, OutboundGroupSession};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use proptest::prelude::*;

const PICKLE_KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

fn cases(default: u32) -> ProptestConfig {
    let n = std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    ProptestConfig { cases: n, ..ProptestConfig::default() }
}

/// One way to damage an encoded object: flip bits in one byte, cut the end off, or
/// append bytes.
#[derive(Debug, Clone)]
enum Damage {
    Flip { at: prop::sample::Index, mask: u8 },
    Truncate { keep: prop::sample::Index },
    Extend { extra: Vec<u8> },
}

fn damage() -> impl Strategy<Value = Damage> {
    prop_oneof![
        4 => (any::<prop::sample::Index>(), 1u8..=255).prop_map(|(at, mask)| Damage::Flip { at, mask }),
        1 => any::<prop::sample::Index>().prop_map(|keep| Damage::Truncate { keep }),
        1 => prop::collection::vec(any::<u8>(), 1..16).prop_map(|extra| Damage::Extend { extra }),
    ]
}

fn apply(bytes: &[u8], d: &Damage) -> Vec<u8> {
    let mut out = bytes.to_vec();
    match d {
        // Empty input has nothing to flip or cut, so the damage becomes one added byte.
        Damage::Flip { mask, .. } if out.is_empty() => out.push(*mask),
        Damage::Truncate { .. } if out.is_empty() => out.push(0),
        Damage::Flip { at, mask } => {
            let i = at.index(out.len());
            out[i] ^= mask;
        }
        Damage::Truncate { keep } => out.truncate(keep.index(out.len())),
        Damage::Extend { extra } => out.extend_from_slice(extra),
    }
    out
}

/// Damage the bytes behind a base64 string and re-encode, so the change reaches the
/// parser instead of failing at the base64 layer. vodozemac writes unpadded base64 and
/// OpenMLS output here is padded; the damaged copy keeps the input's style.
fn damaged_b64(encoded: &str, d: &Damage) -> String {
    let engine = if encoded.ends_with('=') || encoded.len().is_multiple_of(4) { &STANDARD } else { &STANDARD_NO_PAD };
    engine.encode(apply(&engine.decode(encoded).expect("valid base64"), d))
}

fn arbitrary_b64() -> impl Strategy<Value = String> {
    prop::collection::vec(any::<u8>(), 0..512).prop_map(|b| STANDARD.encode(b))
}

/// alice and bob in a fresh MLS group, bob joined from the welcome.
fn mls_pair(gid: &str) -> (MlsClient, MlsClient) {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    alice.create_group(gid).unwrap();
    let add = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();
    (alice, bob)
}

fn olm_pair() -> (OlmSession, OlmSession) {
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    bob.generate_one_time_keys(1);
    let otk = bob.one_time_keys().into_values().next().unwrap();
    bob.mark_keys_as_published();
    let mut a = alice.create_outbound_session(&bob.identity_keys().curve25519, &otk).unwrap();
    let first = a.encrypt(b"hello").unwrap();
    let (mut b, _) = bob.create_inbound_session(&alice.identity_keys().curve25519, &first.body).unwrap();
    // Finish the handshake so later messages are normal ratchet messages. On a session
    // that already exists, a pre-key message is decrypted from its inner message alone,
    // and its outer setup fields are not checked again.
    a.decrypt(&b.encrypt(b"hi").unwrap()).unwrap();
    (a, b)
}

// 1. Garbage never panics. Each parser gets random strings, random base64 and random bytes.

proptest! {
    #![proptest_config(cases(256))]

    #[test]
    fn mls_parsers_survive_garbage(text in ".{0,256}", b64 in arbitrary_b64()) {
        let client = MlsClient::new("fuzz/x").unwrap();
        client.create_group("g").unwrap();
        for input in [&text, &b64] {
            let _ = client.key_package_info(input);
            let _ = client.key_package_ciphersuite(input);
            let _ = client.join_from_welcome(input, |_| Ok(Vec::new()));
            let _ = client.process("g", input, &[]);
            let _ = client.add_members("g", std::slice::from_ref(input));
        }
    }

    #[test]
    fn mls_snapshot_restore_survives_garbage(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        let _ = MlsClient::from_snapshot(&bytes);
    }

    #[test]
    fn olm_parsers_survive_garbage(text in ".{0,256}", b64 in arbitrary_b64(), kind in 0usize..4) {
        let (_, mut b) = olm_pair();
        let mut account = OlmAccount::new();
        let id = OlmAccount::new().identity_keys().curve25519;
        for input in [&text, &b64] {
            let _ = OlmAccount::from_pickle(input, PICKLE_KEY);
            let _ = OlmSession::from_pickle(input, PICKLE_KEY);
            let _ = OutboundGroupSession::from_pickle(input, PICKLE_KEY);
            let _ = InboundGroup::from_pickle(input, PICKLE_KEY);
            let _ = InboundGroup::new(input);
            let _ = account.create_inbound_session(&id, input);
            let _ = account.create_inbound_session(input, input);
            let _ = account.create_outbound_session(input, input);
            let _ = b.decrypt(&OlmCiphertext { kind, body: input.clone() });
            prop_assert!(!verify_ed25519(input, input.as_bytes(), input));
        }
    }

    #[test]
    fn megolm_decrypt_survives_garbage(text in ".{0,256}", b64 in arbitrary_b64()) {
        let out = OutboundGroupSession::new();
        let mut inbound = InboundGroup::new(&out.session_key()).unwrap();
        prop_assert!(inbound.decrypt(&text).is_err());
        prop_assert!(inbound.decrypt(&b64).is_err());
    }
}

// 2 and 3. Damaged signed or authenticated objects are rejected, and the genuine object
// still works afterwards. These build real groups and sessions, so fewer cases.

/// Not accepted: an error, or (when the damage lands on the epoch, which MLS sends in the
/// clear) a report that the message is from another epoch, with nothing decrypted and no
/// sender. The callers check that the group is unchanged.
fn not_accepted(out: ams_core::Result<ams_core::mls::Processed>) -> bool {
    match out {
        Err(_) => true,
        Ok(p) => matches!(p.kind.as_str(), "ahead" | "past") && p.plaintext.is_none() && p.sender.is_none() && p.refused.is_empty(),
    }
}

proptest! {
    #![proptest_config(cases(48))]

    #[test]
    fn damaged_key_packages_are_rejected(d in damage()) {
        let alice = MlsClient::new("alice/a").unwrap();
        let bob = MlsClient::new("bob/b").unwrap();
        let kp = bob.key_package().unwrap();
        prop_assert!(alice.key_package_info(&damaged_b64(&kp, &d)).is_err(), "accepted a key package damaged by {d:?}");
        let info = alice.key_package_info(&kp).unwrap();
        prop_assert_eq!(info.identity, "bob/b");
        prop_assert_eq!(info.signature_key, bob.signature_public_key());
    }

    #[test]
    fn damaged_application_messages_are_rejected_and_the_real_one_still_decrypts(
        plaintext in prop::collection::vec(any::<u8>(), 0..2048),
        d in damage(),
    ) {
        let (alice, bob) = mls_pair("g");
        let ct = alice.encrypt("g", &plaintext).unwrap();
        prop_assert!(not_accepted(bob.process("g", &damaged_b64(&ct, &d), &[alice.leaf()])), "accepted a message damaged by {d:?}");
        let got = bob.process("g", &ct, &[alice.leaf()]).unwrap();
        prop_assert_eq!(got.kind, "message");
        prop_assert_eq!(got.sender.as_deref(), Some("alice/a"));
        prop_assert_eq!(got.plaintext.unwrap(), plaintext);
    }

    #[test]
    fn damaged_commits_are_rejected_and_the_real_one_still_applies(d in damage()) {
        let (alice, bob) = mls_pair("g");
        let commit = alice.self_update("g").unwrap().commit;
        alice.merge_pending_commit("g").unwrap();
        let before = bob.epoch("g").unwrap();
        prop_assert!(not_accepted(bob.process("g", &damaged_b64(&commit, &d), &[alice.leaf()])), "accepted a commit damaged by {d:?}");
        prop_assert_eq!(bob.epoch("g").unwrap(), before);
        prop_assert_eq!(bob.process("g", &commit, &[alice.leaf()]).unwrap().kind, "commit");
        prop_assert_eq!(bob.epoch("g").unwrap(), alice.epoch("g").unwrap());
    }

    #[test]
    fn damaged_welcomes_are_rejected(d in damage()) {
        let alice = MlsClient::new("alice/a").unwrap();
        let bob = MlsClient::new("bob/b").unwrap();
        alice.create_group("g").unwrap();
        let welcome = alice.add_members("g", &[bob.key_package().unwrap()]).unwrap().welcome.unwrap();
        prop_assert!(bob.join_from_welcome(&damaged_b64(&welcome, &d), |_| Ok(vec![alice.leaf()])).is_err(), "accepted a welcome damaged by {d:?}");
    }

    #[test]
    fn olm_round_trips_and_rejects_damage(
        plaintext in prop::collection::vec(any::<u8>(), 0..2048),
        d in damage(),
    ) {
        let (mut a, mut b) = olm_pair();
        let msg = a.encrypt(&plaintext).unwrap();
        prop_assert_eq!(msg.kind, 1);
        let forged = OlmCiphertext { kind: msg.kind, body: damaged_b64(&msg.body, &d) };
        prop_assert!(b.decrypt(&forged).is_err(), "accepted an Olm message damaged by {d:?}");
        prop_assert_eq!(b.decrypt(&msg).unwrap(), plaintext);
    }

    #[test]
    fn megolm_round_trips_and_rejects_damage(
        plaintext in prop::collection::vec(any::<u8>(), 0..2048),
        d in damage(),
    ) {
        let mut out = OutboundGroupSession::new();
        let mut inbound = InboundGroup::new(&out.session_key()).unwrap();
        let ct = out.encrypt(&plaintext);
        prop_assert!(inbound.decrypt(&damaged_b64(&ct, &d)).is_err(), "accepted a Megolm message damaged by {d:?}");
        let got = inbound.decrypt(&ct).unwrap();
        prop_assert_eq!(got.plaintext, plaintext);
        prop_assert_eq!(got.index, 0);
    }

    #[test]
    fn damaged_pickles_do_not_restore(d in damage()) {
        let (a, _) = olm_pair();
        let pickled = a.pickle(PICKLE_KEY).unwrap();
        prop_assert!(OlmSession::from_pickle(&damaged_b64(&pickled, &d), PICKLE_KEY).is_err(), "restored a pickle damaged by {d:?}");
        prop_assert!(OlmSession::from_pickle(&pickled, PICKLE_KEY).is_ok());
    }

    #[test]
    fn signatures_bind_the_exact_message(message in prop::collection::vec(any::<u8>(), 0..512), d in damage()) {
        let account = OlmAccount::new();
        let key = account.identity_keys().ed25519;
        let sig = account.sign(&message);
        prop_assert!(verify_ed25519(&key, &message, &sig));
        let altered = apply(&message, &d);
        if altered != message {
            prop_assert!(!verify_ed25519(&key, &altered, &sig));
        }
        prop_assert!(!verify_ed25519(&key, &message, &damaged_b64(&sig, &d)));
    }
}

/// Flip bits in one byte of a base64 message and re-encode it.
fn flip_b64(b64: &str, at: usize, mask: u8) -> String {
    let mut bytes = STANDARD_NO_PAD.decode(b64).unwrap();
    bytes[at] ^= mask;
    STANDARD_NO_PAD.encode(bytes)
}

// The cases behind olm_round_trips_and_rejects_damage failing now and then in CI.
// vodozemac checks the MAC over a re-encoding of the parsed fields, so turning the
// tag of a field that holds zero into an unknown tag decoded to the same message and
// was accepted. The core now refuses non-canonical encodings.
#[test]
fn rewriting_a_zero_field_into_an_unknown_one_is_rejected() {
    // Olm normal message: version, then the ratchet key (tag 0x0A, length 0x20, 32
    // bytes), then the chain index tag 0x10 at byte 35. The first message after the
    // handshake opens a new chain, so its index is 0. 0x10 ^ 0x20 = 0x30 is field 6.
    let (mut a, mut b) = olm_pair();
    let msg = a.encrypt(&[0u8; 64]).unwrap();
    assert_eq!(STANDARD_NO_PAD.decode(&msg.body).unwrap()[35], 0x10);
    let forged = OlmCiphertext { kind: msg.kind, body: flip_b64(&msg.body, 35, 0x20) };
    assert!(b.decrypt(&forged).is_err());
    assert_eq!(b.decrypt(&msg).unwrap(), vec![0u8; 64]);

    // Megolm: version, then the message index tag 0x08 at byte 1; the first message
    // has index 0. 0x08 ^ 0x10 = 0x18 is field 3.
    let mut out = OutboundGroupSession::new();
    let mut inbound = InboundGroup::new(&out.session_key()).unwrap();
    let ct = out.encrypt(b"hello");
    assert_eq!(STANDARD_NO_PAD.decode(&ct).unwrap()[1], 0x08);
    assert!(inbound.decrypt(&flip_b64(&ct, 1, 0x10)).is_err());
    assert_eq!(inbound.decrypt(&ct).unwrap().plaintext, b"hello");
}

// MLS state survives a snapshot: a restored client keeps decrypting where it left off.
proptest! {
    #![proptest_config(cases(24))]

    #[test]
    fn mls_snapshot_round_trip_keeps_the_group(messages in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 1..6)) {
        let (alice, bob) = mls_pair("g");
        let restored = MlsClient::from_snapshot(&bob.snapshot().unwrap()).unwrap();
        prop_assert_eq!(restored.epoch("g").unwrap(), alice.epoch("g").unwrap());
        for m in &messages {
            let ct = alice.encrypt("g", m).unwrap();
            prop_assert_eq!(restored.process("g", &ct, &[alice.leaf()]).unwrap().plaintext.unwrap(), m.clone());
        }
    }
}
