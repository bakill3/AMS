//! JavaScript bindings. Each wrapper owns one Rust object and hands JS plain
//! values (strings, byte arrays, small objects) so the browser never touches
//! ratchet state directly.

use crate::{mls, olm, pq_seal, Error};
use serde::Serialize;
use wasm_bindgen::prelude::*;

type JsResult<T> = Result<T, JsValue>;

impl From<Error> for JsValue {
    fn from(e: Error) -> JsValue {
        JsValue::from_str(&e.to_string())
    }
}

#[wasm_bindgen]
extern "C" {
    /// A JavaScript function `(epoch: number) => Leaf[]`.
    #[wasm_bindgen(typescript_type = "(epoch: number) => Array<{identity: string, signatureKey: string}>")]
    pub type AdmittedAt;

    #[wasm_bindgen(method, catch)]
    fn call(this: &AdmittedAt, context: &JsValue, epoch: f64) -> Result<JsValue, JsValue>;
}

fn js<T: Serialize>(v: &T) -> JsResult<JsValue> {
    // Plain objects rather than Map, and Uint8Array for byte vectors.
    v.serialize(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true)).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn version() -> String {
    crate::VERSION.to_string()
}

#[wasm_bindgen(js_name = ciphersuiteName)]
pub fn ciphersuite_name() -> String {
    crate::mls::CIPHERSUITE_NAME.to_string()
}

/// Ciphersuites this build can create groups for, most preferred first.
#[wasm_bindgen(js_name = supportedCiphersuites)]
pub fn supported_ciphersuites() -> Vec<String> {
    crate::mls::SUPPORTED_CIPHERSUITES.iter().map(|(n, _)| n.to_string()).collect()
}

#[wasm_bindgen(js_name = verifyEd25519)]
pub fn verify_ed25519(public_key: &str, message: &[u8], signature: &str) -> bool {
    olm::verify_ed25519(public_key, message, signature)
}

/// X-Wing public key for 32 bytes of key material (see `pq_seal`).
#[wasm_bindgen(js_name = pqPublicKey)]
pub fn pq_public_key(ikm: &[u8]) -> JsResult<Vec<u8>> {
    Ok(pq_seal::public_key(ikm)?)
}

/// HPKE (X-Wing, HKDF-SHA256, ChaCha20-Poly1305) seal for one purpose (1 history, 2 backup).
#[wasm_bindgen(js_name = pqSeal)]
pub fn pq_seal_to(public_key: &[u8], purpose: u8, plaintext: &[u8]) -> JsResult<Vec<u8>> {
    Ok(pq_seal::seal(public_key, pq_seal::Purpose::from_u8(purpose)?, plaintext)?)
}

/// Open a version 1 object for `purpose` with the key pair derived from `ikm`; throws otherwise.
#[wasm_bindgen(js_name = pqOpen)]
pub fn pq_open(ikm: &[u8], purpose: u8, sealed: &[u8]) -> JsResult<Vec<u8>> {
    Ok(pq_seal::open(ikm, pq_seal::Purpose::from_u8(purpose)?, sealed)?)
}

/// The seal version an object claims (0 when it carries no post-quantum header).
#[wasm_bindgen(js_name = pqVersion)]
pub fn pq_version(sealed: &[u8]) -> u8 {
    pq_seal::version_of(sealed).unwrap_or(0)
}

#[wasm_bindgen]
pub struct OlmAccount(olm::OlmAccount);

#[wasm_bindgen]
impl OlmAccount {
    #[wasm_bindgen(constructor)]
    pub fn new() -> OlmAccount {
        OlmAccount(olm::OlmAccount::new())
    }

    #[wasm_bindgen(js_name = identityKeys)]
    pub fn identity_keys(&self) -> JsResult<JsValue> {
        js(&self.0.identity_keys())
    }

    pub fn sign(&self, message: &[u8]) -> String {
        self.0.sign(message)
    }

    #[wasm_bindgen(js_name = maxOneTimeKeys)]
    pub fn max_one_time_keys(&self) -> usize {
        self.0.max_one_time_keys()
    }

    #[wasm_bindgen(js_name = generateOneTimeKeys)]
    pub fn generate_one_time_keys(&mut self, count: usize) {
        self.0.generate_one_time_keys(count)
    }

    #[wasm_bindgen(js_name = oneTimeKeys)]
    pub fn one_time_keys(&self) -> JsResult<JsValue> {
        js(&self.0.one_time_keys())
    }

    #[wasm_bindgen(js_name = markKeysAsPublished)]
    pub fn mark_keys_as_published(&mut self) {
        self.0.mark_keys_as_published()
    }

    #[wasm_bindgen(js_name = createOutboundSession)]
    pub fn create_outbound_session(&self, their_identity_key: &str, their_one_time_key: &str) -> JsResult<OlmSession> {
        Ok(OlmSession(self.0.create_outbound_session(their_identity_key, their_one_time_key)?))
    }

    /// Returns a result holding the decrypted first message and a session handle; take the session once.
    #[wasm_bindgen(js_name = createInboundSession)]
    pub fn create_inbound_session(&mut self, their_identity_key: &str, prekey_message: &str) -> JsResult<InboundResult> {
        let (session, plaintext) = self.0.create_inbound_session(their_identity_key, prekey_message)?;
        Ok(InboundResult { session: Some(OlmSession(session)), plaintext })
    }

    pub fn pickle(&self, key: &[u8]) -> JsResult<String> {
        Ok(self.0.pickle(key)?)
    }

    #[wasm_bindgen(js_name = fromPickle)]
    pub fn from_pickle(pickle: &str, key: &[u8]) -> JsResult<OlmAccount> {
        Ok(OlmAccount(olm::OlmAccount::from_pickle(pickle, key)?))
    }
}

impl Default for OlmAccount {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
pub struct InboundResult {
    session: Option<OlmSession>,
    plaintext: Vec<u8>,
}

#[wasm_bindgen]
impl InboundResult {
    pub fn plaintext(&self) -> Vec<u8> {
        self.plaintext.clone()
    }

    pub fn session(&mut self) -> JsResult<OlmSession> {
        self.session.take().ok_or_else(|| JsValue::from_str("session already taken"))
    }
}

#[wasm_bindgen]
pub struct OlmSession(olm::OlmSession);

#[wasm_bindgen]
impl OlmSession {
    #[wasm_bindgen(js_name = sessionId)]
    pub fn session_id(&self) -> String {
        self.0.session_id()
    }

    /// Returns an object with kind (0 pre-key, 1 normal) and body (base64).
    pub fn encrypt(&mut self, plaintext: &[u8]) -> JsResult<JsValue> {
        js(&self.0.encrypt(plaintext)?)
    }

    pub fn decrypt(&mut self, kind: usize, body: &str) -> JsResult<Vec<u8>> {
        Ok(self.0.decrypt(&olm::OlmCiphertext { kind, body: body.to_string() })?)
    }

    #[wasm_bindgen(js_name = hasReceivedMessage)]
    pub fn has_received_message(&self) -> bool {
        self.0.has_received_message()
    }

    pub fn pickle(&self, key: &[u8]) -> JsResult<String> {
        Ok(self.0.pickle(key)?)
    }

    #[wasm_bindgen(js_name = fromPickle)]
    pub fn from_pickle(pickle: &str, key: &[u8]) -> JsResult<OlmSession> {
        Ok(OlmSession(olm::OlmSession::from_pickle(pickle, key)?))
    }
}

#[wasm_bindgen]
pub struct OutboundGroupSession(olm::OutboundGroupSession);

#[wasm_bindgen]
impl OutboundGroupSession {
    #[wasm_bindgen(constructor)]
    pub fn new() -> OutboundGroupSession {
        OutboundGroupSession(olm::OutboundGroupSession::new())
    }

    #[wasm_bindgen(js_name = sessionId)]
    pub fn session_id(&self) -> String {
        self.0.session_id()
    }

    #[wasm_bindgen(js_name = sessionKey)]
    pub fn session_key(&self) -> String {
        self.0.session_key()
    }

    #[wasm_bindgen(js_name = messageIndex)]
    pub fn message_index(&self) -> u32 {
        self.0.message_index()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> String {
        self.0.encrypt(plaintext)
    }

    pub fn pickle(&self, key: &[u8]) -> JsResult<String> {
        Ok(self.0.pickle(key)?)
    }

    #[wasm_bindgen(js_name = fromPickle)]
    pub fn from_pickle(pickle: &str, key: &[u8]) -> JsResult<OutboundGroupSession> {
        Ok(OutboundGroupSession(olm::OutboundGroupSession::from_pickle(pickle, key)?))
    }
}

impl Default for OutboundGroupSession {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
pub struct InboundGroup(olm::InboundGroup);

#[wasm_bindgen]
impl InboundGroup {
    #[wasm_bindgen(constructor)]
    pub fn new(session_key: &str) -> JsResult<InboundGroup> {
        Ok(InboundGroup(olm::InboundGroup::new(session_key)?))
    }

    #[wasm_bindgen(js_name = sessionId)]
    pub fn session_id(&self) -> String {
        self.0.session_id()
    }

    #[wasm_bindgen(js_name = firstKnownIndex)]
    pub fn first_known_index(&self) -> u32 {
        self.0.first_known_index()
    }

    /// Returns an object with plaintext (bytes) and index (ratchet position).
    pub fn decrypt(&mut self, message: &str) -> JsResult<JsValue> {
        js(&self.0.decrypt(message)?)
    }

    pub fn pickle(&self, key: &[u8]) -> JsResult<String> {
        Ok(self.0.pickle(key)?)
    }

    #[wasm_bindgen(js_name = fromPickle)]
    pub fn from_pickle(pickle: &str, key: &[u8]) -> JsResult<InboundGroup> {
        Ok(InboundGroup(olm::InboundGroup::from_pickle(pickle, key)?))
    }
}

#[wasm_bindgen]
pub struct MlsClient(mls::MlsClient);

#[wasm_bindgen]
impl MlsClient {
    #[wasm_bindgen(constructor)]
    pub fn new(identity: &str) -> JsResult<MlsClient> {
        Ok(MlsClient(mls::MlsClient::new(identity)?))
    }

    #[wasm_bindgen(js_name = signaturePublicKey)]
    pub fn signature_public_key(&self) -> String {
        self.0.signature_public_key()
    }

    #[wasm_bindgen(js_name = keyPackage)]
    pub fn key_package(&self) -> JsResult<String> {
        Ok(self.0.key_package()?)
    }

    #[wasm_bindgen(js_name = keyPackageFor)]
    pub fn key_package_for(&self, suite: &str) -> JsResult<String> {
        Ok(self.0.key_package_for(crate::mls::ciphersuite_by_name(suite)?)?)
    }

    #[wasm_bindgen(js_name = createGroupWith)]
    pub fn create_group_with(&self, group_id: &str, suite: &str) -> JsResult<()> {
        Ok(self.0.create_group_with(group_id, crate::mls::ciphersuite_by_name(suite)?)?)
    }

    #[wasm_bindgen(js_name = createGroup)]
    pub fn create_group(&self, group_id: &str) -> JsResult<()> {
        Ok(self.0.create_group(group_id)?)
    }

    /// A group bound to a conversation: `uid` is 32 lowercase hex characters, `host` the
    /// conversation's server ("" for a server without federation).
    #[wasm_bindgen(js_name = createBoundGroup)]
    pub fn create_bound_group(&self, group_id: &str, suite: &str, uid: &str, host: &str) -> JsResult<()> {
        let binding = crate::mls::Binding::new(uid, host)?;
        Ok(self.0.create_bound_group(group_id, crate::mls::ciphersuite_by_name(suite)?, &binding)?)
    }

    /// `{uid, host}` for a bound group, null for one made without a binding. Throws if
    /// the binding is malformed.
    #[wasm_bindgen(js_name = groupBinding)]
    pub fn group_binding(&self, group_id: &str) -> JsResult<JsValue> {
        js(&self.0.group_binding(group_id)?)
    }

    /// Returns an object with commit and welcome (both base64 MLS messages).
    #[wasm_bindgen(js_name = keyPackageCiphersuite)]
    pub fn key_package_ciphersuite(&self, key_package: &str) -> JsResult<String> {
        Ok(self.0.key_package_ciphersuite(key_package)?)
    }

    /// `{ciphersuite, identity, signatureKey}` of a key package, after checking its signature.
    #[wasm_bindgen(js_name = keyPackageInfo)]
    pub fn key_package_info(&self, key_package: &str) -> JsResult<JsValue> {
        js(&self.0.key_package_info(key_package)?)
    }

    #[wasm_bindgen(js_name = addMembers)]
    pub fn add_members(&self, group_id: &str, key_packages: Vec<String>) -> JsResult<JsValue> {
        js(&self.0.add_members(group_id, &key_packages)?)
    }

    #[wasm_bindgen(js_name = removeMembers)]
    pub fn remove_members(&self, group_id: &str, leaf_indexes: Vec<u32>) -> JsResult<JsValue> {
        js(&self.0.remove_members(group_id, &leaf_indexes)?)
    }

    #[wasm_bindgen(js_name = selfUpdate)]
    pub fn self_update(&self, group_id: &str) -> JsResult<JsValue> {
        js(&self.0.self_update(group_id)?)
    }

    #[wasm_bindgen(js_name = mergePendingCommit)]
    pub fn merge_pending_commit(&self, group_id: &str) -> JsResult<()> {
        Ok(self.0.merge_pending_commit(group_id)?)
    }

    #[wasm_bindgen(js_name = clearPendingCommit)]
    pub fn clear_pending_commit(&self, group_id: &str) -> JsResult<()> {
        Ok(self.0.clear_pending_commit(group_id)?)
    }

    /// `admittedAt(epoch)` returns the array of {identity, signatureKey} the conversation
    /// admits at the group's epoch; it may throw. Returns {groupId, epoch, refused}: the
    /// group is stored only if `refused` is empty (see `mls::MlsClient::join_from_welcome`).
    #[wasm_bindgen(js_name = joinFromWelcome)]
    pub fn join_from_welcome(&self, welcome: &str, admitted_at: &AdmittedAt) -> JsResult<JsValue> {
        let joined = self.0.join_from_welcome(welcome, |epoch| {
            let leaves = admitted_at
                .call(&JsValue::NULL, epoch as f64)
                .map_err(|e| Error::Input(format!("admitted leaves: {}", e.as_string().unwrap_or_else(|| format!("{e:?}")))))?;
            serde_wasm_bindgen::from_value(leaves).map_err(|e| Error::Input(format!("admitted leaves: {e}")))
        })?;
        js(&joined)
    }

    pub fn encrypt(&self, group_id: &str, plaintext: &[u8]) -> JsResult<String> {
        Ok(self.0.encrypt(group_id, plaintext)?)
    }

    /// Returns an object with kind (message, commit, proposal, own, own-commit, refused), plaintext,
    /// sender and sender_key when it is a message, and for refused the leaves that were not admitted.
    /// `admitted` is an array of {identity, signatureKey}: the only leaves a commit may add
    /// or replace, and the only leaves an application message is read from. Anything else
    /// is refused and leaves the group as it was.
    pub fn process(&self, group_id: &str, message: &str, admitted: JsValue) -> JsResult<JsValue> {
        let admitted: Vec<mls::Leaf> =
            serde_wasm_bindgen::from_value(admitted).map_err(|e| JsValue::from_str(&format!("admitted leaves: {e}")))?;
        js(&self.0.process(group_id, message, &admitted)?)
    }

    pub fn epoch(&self, group_id: &str) -> JsResult<u64> {
        Ok(self.0.epoch(group_id)?)
    }

    #[wasm_bindgen(js_name = groupCiphersuite)]
    pub fn group_ciphersuite(&self, group_id: &str) -> JsResult<String> {
        Ok(self.0.group_ciphersuite(group_id)?)
    }

    pub fn members(&self, group_id: &str) -> JsResult<JsValue> {
        js(&self.0.members(group_id)?)
    }

    #[wasm_bindgen(js_name = exportSecret)]
    pub fn export_secret(&self, group_id: &str, label: &str, length: usize) -> JsResult<Vec<u8>> {
        Ok(self.0.export_secret(group_id, label, length)?)
    }

    pub fn snapshot(&self) -> JsResult<Vec<u8>> {
        Ok(self.0.snapshot()?)
    }

    #[wasm_bindgen(js_name = fromSnapshot)]
    pub fn from_snapshot(bytes: &[u8]) -> JsResult<MlsClient> {
        Ok(MlsClient(mls::MlsClient::from_snapshot(bytes)?))
    }
}
