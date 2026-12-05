//! Pairwise sessions (Olm) and group sessions (Megolm).
//!
//! Olm is vodozemac's Double Ratchet. A session starts from a triple
//! Diffie-Hellman between the sender's identity key, the recipient's identity key
//! and one of the recipient's single-use one-time keys, then ratchets per message.
//! Megolm is a sender-key scheme: each group member runs its own outbound ratchet
//! and hands the session key to the others over Olm.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vodozemac::megolm::{
    GroupSession, GroupSessionPickle, InboundGroupSession, InboundGroupSessionPickle,
    MegolmMessage, SessionConfig as MegolmConfig, SessionKey,
};
use vodozemac::olm::{
    Account, AccountPickle, Message, OlmMessage, PreKeyMessage, Session,
    SessionConfig as OlmConfig, SessionPickle,
};
use vodozemac::{Curve25519PublicKey, Ed25519PublicKey, Ed25519Signature};

fn pickle_key(key: &[u8]) -> Result<[u8; 32]> {
    key.try_into().map_err(|_| Error::Input("pickle key must be 32 bytes".into()))
}

fn curve(b64: &str) -> Result<Curve25519PublicKey> {
    Curve25519PublicKey::from_base64(b64).map_err(|e| Error::Input(format!("curve25519 key: {e}")))
}

fn olm_err<E: std::fmt::Display>(e: E) -> Error {
    Error::Olm(e.to_string())
}

/// Refuse a message that is not byte-for-byte the encoding of what it decoded to.
///
/// vodozemac checks the MAC (and Megolm's signature) over a re-encoding of the parsed
/// protobuf fields, not over the bytes received. Protobuf decoding skips unknown
/// fields and reads a missing field as zero, so a bit flip that turns a field's tag
/// into an unknown one, where that field held zero (chain index 0, message index 0),
/// decodes to the same message and is accepted. The plaintext is unchanged, but the
/// same message then has many encodings. vodozemac encodes canonically and its base64
/// (standard alphabet, no padding, strict trailing bits) has one form per byte string,
/// so comparing the re-encoded base64 to the input compares the bytes.
fn canonical<T>(input: &str, message: T, encode: impl Fn(&T) -> String) -> Result<T> {
    if encode(&message) == input {
        Ok(message)
    } else {
        Err(Error::Input("message is not canonically encoded".into()))
    }
}

/// One device's long-term Olm identity plus its pool of one-time keys.
pub struct OlmAccount {
    inner: Account,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityKeys {
    pub curve25519: String,
    pub ed25519: String,
}

/// `kind` 0 is a pre-key message (carries session setup), 1 a normal ratchet message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OlmCiphertext {
    pub kind: usize,
    pub body: String,
}

impl OlmCiphertext {
    fn parse(&self) -> Result<OlmMessage> {
        Ok(match self.kind {
            0 => OlmMessage::PreKey(canonical(&self.body, PreKeyMessage::from_base64(&self.body).map_err(olm_err)?, PreKeyMessage::to_base64)?),
            1 => OlmMessage::Normal(canonical(&self.body, Message::from_base64(&self.body).map_err(olm_err)?, Message::to_base64)?),
            _ => return Err(Error::Input("message kind must be 0 or 1".into())),
        })
    }

    fn from(message: OlmMessage) -> Self {
        match message {
            OlmMessage::PreKey(m) => OlmCiphertext { kind: 0, body: m.to_base64() },
            OlmMessage::Normal(m) => OlmCiphertext { kind: 1, body: m.to_base64() },
        }
    }
}

impl Default for OlmAccount {
    fn default() -> Self {
        Self::new()
    }
}

impl OlmAccount {
    pub fn new() -> OlmAccount {
        OlmAccount { inner: Account::new() }
    }

    /// Public keys as unpadded base64: curve25519 for key agreement, ed25519 for signing.
    pub fn identity_keys(&self) -> IdentityKeys {
        IdentityKeys {
            curve25519: self.inner.curve25519_key().to_base64(),
            ed25519: self.inner.ed25519_key().to_base64(),
        }
    }

    /// Ed25519 signature (base64) for signing the keys we upload.
    pub fn sign(&self, message: &[u8]) -> String {
        self.inner.sign(message).to_base64()
    }

    pub fn max_one_time_keys(&self) -> usize {
        self.inner.max_number_of_one_time_keys()
    }

    pub fn generate_one_time_keys(&mut self, count: usize) {
        self.inner.generate_one_time_keys(count);
    }

    /// Unpublished one-time keys, key id to curve25519 public key.
    pub fn one_time_keys(&self) -> BTreeMap<String, String> {
        self.inner
            .one_time_keys()
            .into_iter()
            .map(|(id, key)| (id.to_base64(), key.to_base64()))
            .collect()
    }

    pub fn mark_keys_as_published(&mut self) {
        self.inner.mark_keys_as_published();
    }

    /// Start a session with a device whose identity key and one one-time key we
    /// fetched from the server. The first message carries the pre-key material.
    pub fn create_outbound_session(&self, their_identity_key: &str, their_one_time_key: &str) -> Result<OlmSession> {
        let session = self
            .inner
            .create_outbound_session(OlmConfig::version_1(), curve(their_identity_key)?, curve(their_one_time_key)?)
            .map_err(olm_err)?;
        Ok(OlmSession { inner: session })
    }

    /// Accept a pre-key message. Consumes the matching one-time key and returns
    /// the new session with the decrypted first message.
    pub fn create_inbound_session(&mut self, their_identity_key: &str, prekey_message: &str) -> Result<(OlmSession, Vec<u8>)> {
        let prekey = PreKeyMessage::from_base64(prekey_message).map_err(|e| Error::Input(format!("prekey message: {e}")))?;
        let prekey = canonical(prekey_message, prekey, PreKeyMessage::to_base64)?;
        let result = self
            .inner
            .create_inbound_session(OlmConfig::version_1(), curve(their_identity_key)?, &prekey)
            .map_err(olm_err)?;
        Ok((OlmSession { inner: result.session }, result.plaintext))
    }

    /// Encrypted, authenticated snapshot for local storage.
    pub fn pickle(&self, key: &[u8]) -> Result<String> {
        Ok(self.inner.pickle().encrypt(&pickle_key(key)?))
    }

    pub fn from_pickle(pickle: &str, key: &[u8]) -> Result<OlmAccount> {
        let p = AccountPickle::from_encrypted(pickle, &pickle_key(key)?).map_err(olm_err)?;
        Ok(OlmAccount { inner: Account::from_pickle(p) })
    }
}

pub struct OlmSession {
    inner: Session,
}

impl OlmSession {
    pub fn session_id(&self) -> String {
        self.inner.session_id()
    }

    /// Every call advances the sending ratchet.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<OlmCiphertext> {
        Ok(OlmCiphertext::from(self.inner.encrypt(plaintext).map_err(olm_err)?))
    }

    pub fn decrypt(&mut self, message: &OlmCiphertext) -> Result<Vec<u8>> {
        self.inner.decrypt(&message.parse()?).map_err(olm_err)
    }

    /// True once the other side has answered, so both ratchets have turned.
    pub fn has_received_message(&self) -> bool {
        self.inner.has_received_message()
    }

    pub fn pickle(&self, key: &[u8]) -> Result<String> {
        Ok(self.inner.pickle().encrypt(&pickle_key(key)?))
    }

    pub fn from_pickle(pickle: &str, key: &[u8]) -> Result<OlmSession> {
        let p = SessionPickle::from_encrypted(pickle, &pickle_key(key)?).map_err(olm_err)?;
        Ok(OlmSession { inner: Session::from_pickle(p) })
    }
}

/// Verify an Ed25519 signature made by `OlmAccount::sign`.
pub fn verify_ed25519(public_key: &str, message: &[u8], signature: &str) -> bool {
    let Ok(key) = Ed25519PublicKey::from_base64(public_key) else { return false };
    let Ok(sig) = Ed25519Signature::from_base64(signature) else { return false };
    key.verify(message, &sig).is_ok()
}

/// Our own outbound Megolm ratchet for one group.
pub struct OutboundGroupSession {
    inner: GroupSession,
}

impl Default for OutboundGroupSession {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundGroupSession {
    pub fn new() -> OutboundGroupSession {
        OutboundGroupSession { inner: GroupSession::new(MegolmConfig::version_1()) }
    }

    pub fn session_id(&self) -> String {
        self.inner.session_id()
    }

    /// The current ratchet state, sent to each member over their Olm session.
    /// Whoever receives it can decrypt from this index on, never before.
    pub fn session_key(&self) -> String {
        self.inner.session_key().to_base64()
    }

    pub fn message_index(&self) -> u32 {
        self.inner.message_index()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> String {
        self.inner.encrypt(plaintext).to_base64()
    }

    pub fn pickle(&self, key: &[u8]) -> Result<String> {
        Ok(self.inner.pickle().encrypt(&pickle_key(key)?))
    }

    pub fn from_pickle(pickle: &str, key: &[u8]) -> Result<OutboundGroupSession> {
        let p = GroupSessionPickle::from_encrypted(pickle, &pickle_key(key)?).map_err(olm_err)?;
        Ok(OutboundGroupSession { inner: GroupSession::from_pickle(p) })
    }
}

pub struct InboundGroup {
    inner: InboundGroupSession,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupPlaintext {
    #[serde(with = "serde_bytes")]
    pub plaintext: Vec<u8>,
    /// Position in the sender's ratchet; the caller uses it to spot replays.
    pub index: u32,
}

impl InboundGroup {
    pub fn new(session_key: &str) -> Result<InboundGroup> {
        let key = SessionKey::from_base64(session_key).map_err(|e| Error::Input(e.to_string()))?;
        Ok(InboundGroup { inner: InboundGroupSession::new(&key, MegolmConfig::version_1()) })
    }

    pub fn session_id(&self) -> String {
        self.inner.session_id()
    }

    pub fn first_known_index(&self) -> u32 {
        self.inner.first_known_index()
    }

    pub fn decrypt(&mut self, message: &str) -> Result<GroupPlaintext> {
        let msg = MegolmMessage::from_base64(message).map_err(|e| Error::Input(e.to_string()))?;
        let msg = canonical(message, msg, MegolmMessage::to_base64)?;
        let out = self.inner.decrypt(&msg).map_err(olm_err)?;
        Ok(GroupPlaintext { plaintext: out.plaintext, index: out.message_index })
    }

    pub fn pickle(&self, key: &[u8]) -> Result<String> {
        Ok(self.inner.pickle().encrypt(&pickle_key(key)?))
    }

    pub fn from_pickle(pickle: &str, key: &[u8]) -> Result<InboundGroup> {
        let p = InboundGroupSessionPickle::from_encrypted(pickle, &pickle_key(key)?).map_err(olm_err)?;
        Ok(InboundGroup { inner: InboundGroupSession::from_pickle(p) })
    }
}
