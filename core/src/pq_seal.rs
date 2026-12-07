//! Hybrid post-quantum sealing of objects an account keeps for itself: the history one
//! device hands to another device of the same account, and backup files.
//!
//! Construction: HPKE (RFC 9180) in base mode with
//!
//! - KEM: X-Wing (draft-connolly-cfrg-xwing-kem-06; ML-KEM-768 combined with X25519),
//!   HPKE KEM id 0x647A,
//! - KDF: HKDF-SHA256 (0x0001),
//! - AEAD: ChaCha20-Poly1305 (0x0003).
//!
//! The implementation is the one OpenMLS already uses for the MLS hybrid ciphersuite:
//! `openmls_rust_crypto` 0.6.0 over `hpke-rs` 0.7.0, `hpke-rs-rust-crypto` 0.7.0 and the
//! RustCrypto `x-wing` 0.1.1 / `ml-kem` 0.3.4 crates. Nothing here is new cryptography;
//! this module only fixes the parameters and a versioned wire format.
//!
//! The recipient key pair comes from HPKE `DeriveKeyPair(ikm)` (for X-Wing,
//! `GenerateKeyPairDerand(SHAKE256(ikm, 32))`). The caller passes 32 bytes of key
//! material derived from a secret the account already holds, so the public key never
//! has to be published or authenticated: whoever seals is a device of the same account
//! and derives the same public key from its own copy of the secret.
//!
//! Wire format, version 1:
//!
//! ```text
//! "AMS-PQ" ‖ version (0x01) ‖ purpose (1 byte) ‖ enc (1120 bytes) ‖ ciphertext (≥ 16 bytes)
//! ```
//!
//! The eight header bytes are part of the HPKE `info`, so changing the version or the
//! purpose byte makes the object fail to open. A reader asks for one purpose and one
//! version; there is no fallback from a hybrid object to anything else.

use openmls_rust_crypto::RustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType, HpkeKemType};

use crate::{Error, Result};

/// First bytes of every sealed object. A classical `crypto_box_seal` blob starts with a
/// random X25519 public key, so it carries this prefix only by a 2^-48 accident, and
/// then still fails to open.
pub const MAGIC: &[u8; 6] = b"AMS-PQ";
/// Version 1: HPKE base mode, X-Wing (draft 06), HKDF-SHA256, ChaCha20-Poly1305.
pub const VERSION_XWING_HPKE: u8 = 1;
pub const HEADER_BYTES: usize = 8;
/// X-Wing encapsulation key: ML-KEM-768 public key (1184) ‖ X25519 public key (32).
pub const PUBLIC_KEY_BYTES: usize = 1216;
/// X-Wing ciphertext: ML-KEM-768 ciphertext (1088) ‖ X25519 ephemeral key (32).
pub const ENC_BYTES: usize = 1120;
pub const TAG_BYTES: usize = 16;
pub const IKM_BYTES: usize = 32;

const INFO_LABEL: &[u8] = b"ams:pq-seal:";
const CONFIG: HpkeConfig = HpkeConfig(HpkeKemType::XWingKemDraft6, HpkeKdfType::HkdfSha256, HpkeAeadType::ChaCha20Poly1305);

/// What a sealed object is for. A history blob cannot be read as a backup or the other
/// way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    DeviceHistory = 1,
    Backup = 2,
}

impl Purpose {
    pub fn from_u8(b: u8) -> Result<Purpose> {
        match b {
            1 => Ok(Purpose::DeviceHistory),
            2 => Ok(Purpose::Backup),
            _ => Err(Error::Seal(format!("unknown purpose {b}"))),
        }
    }
}

fn header(purpose: Purpose) -> [u8; HEADER_BYTES] {
    let mut h = [0u8; HEADER_BYTES];
    h[..6].copy_from_slice(MAGIC);
    h[6] = VERSION_XWING_HPKE;
    h[7] = purpose as u8;
    h
}

fn info(header: &[u8]) -> Vec<u8> {
    [INFO_LABEL, header].concat()
}

fn check_ikm(ikm: &[u8]) -> Result<()> {
    if ikm.len() != IKM_BYTES {
        return Err(Error::Seal(format!("key material must be {IKM_BYTES} bytes")));
    }
    Ok(())
}

/// The version byte of a sealed object, or `None` if it does not carry the magic
/// prefix (a classical object, or not one of ours). Says nothing about whether the
/// object opens.
pub fn version_of(sealed: &[u8]) -> Option<u8> {
    (sealed.len() >= HEADER_BYTES && sealed[..6] == MAGIC[..]).then(|| sealed[6])
}

/// The X-Wing public key derived from `ikm` (32 bytes).
pub fn public_key(ikm: &[u8]) -> Result<Vec<u8>> {
    check_ikm(ikm)?;
    let pair = RustCrypto::default()
        .derive_hpke_keypair(CONFIG, ikm)
        .map_err(|e| Error::Seal(format!("key derivation failed: {e:?}")))?;
    Ok(pair.public)
}

/// Seal `plaintext` to an X-Wing public key for one purpose.
pub fn seal(public_key: &[u8], purpose: Purpose, plaintext: &[u8]) -> Result<Vec<u8>> {
    if public_key.len() != PUBLIC_KEY_BYTES {
        return Err(Error::Seal(format!("public key must be {PUBLIC_KEY_BYTES} bytes")));
    }
    let header = header(purpose);
    let out = RustCrypto::default()
        .hpke_seal(CONFIG, public_key, &info(&header), &[], plaintext)
        .map_err(|e| Error::Seal(format!("seal failed: {e:?}")))?;
    let enc = out.kem_output.as_slice();
    if enc.len() != ENC_BYTES {
        return Err(Error::Seal("unexpected encapsulation length".into()));
    }
    let ct = out.ciphertext.as_slice();
    let mut sealed = Vec::with_capacity(HEADER_BYTES + ENC_BYTES + ct.len());
    sealed.extend_from_slice(&header);
    sealed.extend_from_slice(enc);
    sealed.extend_from_slice(ct);
    Ok(sealed)
}

/// Open a version 1 object sealed for `purpose` with the key pair derived from `ikm`.
/// Refuses anything else: no magic, another version, another purpose, a short object,
/// or one that does not authenticate under this key.
pub fn open(ikm: &[u8], purpose: Purpose, sealed: &[u8]) -> Result<Vec<u8>> {
    check_ikm(ikm)?;
    match version_of(sealed) {
        None => return Err(Error::Seal("not a post-quantum sealed object".into())),
        Some(VERSION_XWING_HPKE) => {}
        Some(v) => return Err(Error::Seal(format!("unknown seal version {v}"))),
    }
    if sealed[7] != purpose as u8 {
        return Err(Error::Seal("sealed for another purpose".into()));
    }
    if sealed.len() < HEADER_BYTES + ENC_BYTES + TAG_BYTES {
        return Err(Error::Seal("truncated".into()));
    }
    let (head, rest) = sealed.split_at(HEADER_BYTES);
    let (enc, ct) = rest.split_at(ENC_BYTES);
    let crypto = RustCrypto::default();
    let pair = crypto
        .derive_hpke_keypair(CONFIG, ikm)
        .map_err(|e| Error::Seal(format!("key derivation failed: {e:?}")))?;
    let input = HpkeCiphertext { kem_output: enc.to_vec().into(), ciphertext: ct.to_vec().into() };
    crypto
        .hpke_open(CONFIG, &input, &pair.private, &info(head), &[])
        .map_err(|_| Error::Seal("does not open with this key".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IKM: [u8; 32] = [7u8; 32];

    #[test]
    fn round_trip_and_layout() {
        let pk = public_key(&IKM).unwrap();
        assert_eq!(pk.len(), PUBLIC_KEY_BYTES);
        let sealed = seal(&pk, Purpose::Backup, b"hello").unwrap();
        assert_eq!(&sealed[..6], MAGIC);
        assert_eq!(sealed[6], VERSION_XWING_HPKE);
        assert_eq!(sealed[7], Purpose::Backup as u8);
        assert_eq!(sealed.len(), HEADER_BYTES + ENC_BYTES + 5 + TAG_BYTES);
        assert_eq!(open(&IKM, Purpose::Backup, &sealed).unwrap(), b"hello");
    }

    #[test]
    fn derivation_is_deterministic_and_key_specific() {
        assert_eq!(public_key(&IKM).unwrap(), public_key(&IKM).unwrap());
        assert_ne!(public_key(&IKM).unwrap(), public_key(&[8u8; 32]).unwrap());
    }

    #[test]
    fn bad_lengths_are_refused() {
        assert!(public_key(&[0u8; 31]).is_err());
        assert!(seal(&[0u8; 32], Purpose::Backup, b"x").is_err());
        assert!(open(&[0u8; 16], Purpose::Backup, &[0u8; 2000]).is_err());
    }
}
