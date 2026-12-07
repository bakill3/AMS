//! The hybrid seal used for device history and backups (`ams_core::pq_seal`).
//!
//! Properties: what is sealed opens with the same key material and purpose; any other
//! key, purpose, version or any changed byte is refused; an object without the header
//! (the classical `crypto_box_seal` layout) is refused rather than read some other way.
//! A fixed object sealed by this build must keep opening, so a dependency upgrade that
//! changes the X-Wing or HPKE encodings fails here instead of stranding backups.

use ams_core::pq_seal::{self, Purpose, ENC_BYTES, HEADER_BYTES, MAGIC, TAG_BYTES, VERSION_XWING_HPKE};
use proptest::prelude::*;

fn ikm() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>()
}

fn purpose() -> impl Strategy<Value = Purpose> {
    prop_oneof![Just(Purpose::DeviceHistory), Just(Purpose::Backup)]
}

fn other(p: Purpose) -> Purpose {
    match p {
        Purpose::DeviceHistory => Purpose::Backup,
        Purpose::Backup => Purpose::DeviceHistory,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn round_trip(k in ikm(), p in purpose(), msg in prop::collection::vec(any::<u8>(), 0..2048)) {
        let pk = pq_seal::public_key(&k).unwrap();
        let sealed = pq_seal::seal(&pk, p, &msg).unwrap();
        prop_assert_eq!(sealed.len(), HEADER_BYTES + ENC_BYTES + msg.len() + TAG_BYTES);
        prop_assert_eq!(pq_seal::version_of(&sealed), Some(VERSION_XWING_HPKE));
        prop_assert_eq!(pq_seal::open(&k, p, &sealed).unwrap(), msg);
    }

    #[test]
    fn two_seals_of_the_same_message_differ(k in ikm(), msg in prop::collection::vec(any::<u8>(), 0..64)) {
        let pk = pq_seal::public_key(&k).unwrap();
        prop_assert_ne!(pq_seal::seal(&pk, Purpose::Backup, &msg).unwrap(), pq_seal::seal(&pk, Purpose::Backup, &msg).unwrap());
    }

    #[test]
    fn wrong_key_is_refused(k in ikm(), j in ikm(), p in purpose(), msg in prop::collection::vec(any::<u8>(), 0..256)) {
        prop_assume!(k != j);
        let sealed = pq_seal::seal(&pq_seal::public_key(&k).unwrap(), p, &msg).unwrap();
        prop_assert!(pq_seal::open(&j, p, &sealed).is_err());
    }

    #[test]
    fn wrong_purpose_is_refused(k in ikm(), p in purpose(), msg in prop::collection::vec(any::<u8>(), 0..256)) {
        let sealed = pq_seal::seal(&pq_seal::public_key(&k).unwrap(), p, &msg).unwrap();
        prop_assert!(pq_seal::open(&k, other(p), &sealed).is_err());
        // Relabelling the purpose byte does not help either: it is bound into the HPKE info.
        let mut relabelled = sealed.clone();
        relabelled[7] = other(p) as u8;
        prop_assert!(pq_seal::open(&k, other(p), &relabelled).is_err());
    }

    #[test]
    fn any_changed_byte_is_refused(k in ikm(), p in purpose(), msg in prop::collection::vec(any::<u8>(), 0..256), pos in any::<prop::sample::Index>(), flip in 1u8..=255) {
        let sealed = pq_seal::seal(&pq_seal::public_key(&k).unwrap(), p, &msg).unwrap();
        let mut bad = sealed.clone();
        let i = pos.index(bad.len());
        bad[i] ^= flip;
        prop_assert!(pq_seal::open(&k, p, &bad).is_err(), "byte {} changed and it still opened", i);
    }

    #[test]
    fn truncation_or_extension_is_refused(k in ikm(), p in purpose(), msg in prop::collection::vec(any::<u8>(), 0..256), cut in any::<prop::sample::Index>(), extra in prop::collection::vec(any::<u8>(), 1..32)) {
        let sealed = pq_seal::seal(&pq_seal::public_key(&k).unwrap(), p, &msg).unwrap();
        let short = &sealed[..cut.index(sealed.len())];
        prop_assert!(pq_seal::open(&k, p, short).is_err());
        let mut long = sealed.clone();
        long.extend_from_slice(&extra);
        prop_assert!(pq_seal::open(&k, p, &long).is_err());
    }

    #[test]
    fn other_versions_are_refused(k in ikm(), p in purpose(), v in any::<u8>()) {
        prop_assume!(v != VERSION_XWING_HPKE);
        let mut sealed = pq_seal::seal(&pq_seal::public_key(&k).unwrap(), p, b"history").unwrap();
        sealed[6] = v;
        prop_assert_eq!(pq_seal::version_of(&sealed), Some(v));
        prop_assert!(pq_seal::open(&k, p, &sealed).is_err());
    }

    /// A classical object (no header) is never opened as hybrid, and one that claims the
    /// hybrid header but carries a classical body (or anything else) does not open.
    #[test]
    fn no_downgrade(k in ikm(), p in purpose(), body in prop::collection::vec(any::<u8>(), 0..2048)) {
        prop_assume!(body.len() < 6 || body[..6] != MAGIC[..]);
        prop_assert_eq!(pq_seal::version_of(&body), None);
        prop_assert!(pq_seal::open(&k, p, &body).is_err());
        let mut labelled = MAGIC.to_vec();
        labelled.push(VERSION_XWING_HPKE);
        labelled.push(p as u8);
        labelled.extend_from_slice(&body);
        prop_assert!(pq_seal::open(&k, p, &labelled).is_err());
    }
}

/// Sealed once by this build (ikm = 32 × 0x2a, purpose Backup, plaintext below). If an
/// upgrade of openmls_rust_crypto / hpke-rs / x-wing changes the key derivation or the
/// encodings, this stops opening, and every stored backup with it.
#[test]
fn a_stored_object_keeps_opening() {
    let sealed = hex(include_str!("pq_seal_vector.hex").trim());
    assert_eq!(pq_seal::open(&[0x2a; 32], Purpose::Backup, &sealed).unwrap(), b"ams pq-seal v1 fixed vector");
}

#[test]
fn derived_public_key_is_stable() {
    let pk = pq_seal::public_key(&[0x2a; 32]).unwrap();
    assert_eq!(pk.len(), pq_seal::PUBLIC_KEY_BYTES);
    let expected = hex(include_str!("pq_seal_public.hex").trim());
    assert_eq!(pk, expected);
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
