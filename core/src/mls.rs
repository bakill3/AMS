//! MLS (RFC 9420) groups via OpenMLS.
//!
//! One `MlsClient` is one device. It owns the OpenMLS provider (crypto + key
//! store), a basic credential bound to the device's signing key, and every group
//! that device is in. State persists as a JSON snapshot of the key store, which the
//! caller encrypts before writing it anywhere.

use crate::{Error, Result};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

// Hybrid post-quantum key establishment: ML-KEM-768 combined with X25519 (the X-Wing
// construction from draft-ietf-mls-pq-ciphersuites), AES-128-GCM, SHA-256, Ed25519
// signatures. Groups created before this keep the ciphersuite they were made with;
// OpenMLS carries it in the group state.
const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

/// Name of the ciphersuite new groups and key packages use, so a client can tell
/// whether the key packages it published earlier are still the right kind.
pub const CIPHERSUITE_NAME: &str = "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519";

/// Every ciphersuite this build can create groups and key packages for, in the
/// crate's order of preference. All use Ed25519 signatures, so one device signer
/// serves them all; which ones a deployment actually allows is the server's policy.
pub const SUPPORTED_CIPHERSUITES: [(&str, Ciphersuite); 3] = [
    (CIPHERSUITE_NAME, Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519),
    ("MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519", Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519),
    ("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519),
];

/// Group context extension that binds a group to the conversation it was made for. The
/// type is from the private-use range (RFC 9420, section 17.3). The extension data is
/// `0x01 || conversation_uid (16 bytes) || origin_host`, where the uid is chosen at
/// random by the device that creates the conversation and `origin_host` is the lowercase
/// federation host of the server the conversation lives on (empty if that server has
/// none). The GroupContext is authenticated by every epoch's key schedule, so all
/// members agree on it, and only a GroupContextExtensions proposal could change it.
pub const BINDING_EXTENSION: u16 = 0xff0a;
const BINDING_VERSION: u8 = 1;

/// The conversation a group is bound to: `uid` as 32 lowercase hex characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub uid: String,
    pub host: String,
}

impl Binding {
    pub fn new(uid: &str, host: &str) -> Result<Binding> {
        let valid_uid = uid.len() == 32 && uid.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !valid_uid {
            return Err(Error::Input("conversation uid must be 32 lowercase hex characters".into()));
        }
        let host = host.to_ascii_lowercase();
        let valid_host = host.len() <= 253 && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.:[]".contains(&b));
        if !valid_host {
            return Err(Error::Input("origin host has characters a host name cannot have".into()));
        }
        Ok(Binding { uid: uid.to_owned(), host })
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![BINDING_VERSION];
        out.extend((0..16).map(|i| u8::from_str_radix(&self.uid[2 * i..2 * i + 2], 16).unwrap_or(0)));
        out.extend_from_slice(self.host.as_bytes());
        out
    }

    fn decode(data: &[u8]) -> Result<Binding> {
        let bad = || Error::Mls("the group's conversation binding is malformed".into());
        if data.len() < 17 || data[0] != BINDING_VERSION {
            return Err(bad());
        }
        let uid: String = data[1..17].iter().map(|b| format!("{b:02x}")).collect();
        let host = std::str::from_utf8(&data[17..]).map_err(|_| bad())?;
        Binding::new(&uid, host).map_err(|_| bad())
    }

    fn extension(&self) -> Extension {
        Extension::Unknown(BINDING_EXTENSION, UnknownExtension(self.encode()))
    }
}

/// The raw binding extension data in a set of group context extensions, if any.
fn binding_data(extensions: &Extensions<GroupContext>) -> Option<&[u8]> {
    extensions.iter().find_map(|e| match e {
        Extension::Unknown(t, UnknownExtension(data)) if *t == BINDING_EXTENSION => Some(data.as_slice()),
        _ => None,
    })
}

/// Leaf capabilities for this device: OpenMLS's defaults plus the binding extension. A
/// leaf must list every non-default group context extension, or OpenMLS refuses to add
/// it to (or let it join) a group that has one.
fn capabilities() -> Capabilities {
    Capabilities::new(None, None, Some(&[ExtensionType::Unknown(BINDING_EXTENSION)]), None, None)
}

pub fn ciphersuite_by_name(name: &str) -> Result<Ciphersuite> {
    SUPPORTED_CIPHERSUITES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, c)| *c)
        .ok_or_else(|| Error::Input(format!("unsupported ciphersuite {name}")))
}

fn mls<E: std::fmt::Debug>(e: E) -> Error {
    Error::Mls(format!("{e:?}"))
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::prelude::BASE64_STANDARD.encode(bytes)
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    base64::prelude::BASE64_STANDARD.decode(s).map_err(|e| Error::Input(format!("base64: {e}")))
}

/// The message is from an epoch this device holds no keys for: it joined later, or has
/// deleted them. Failures to decrypt or verify with keys it does hold are not included.
fn no_keys_for_epoch<E>(e: &ProcessMessageError<E>) -> bool {
    use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
    matches!(
        e,
        ProcessMessageError::ValidationError(
            ValidationError::WrongEpoch
                | ValidationError::NoPastEpochData
                | ValidationError::UnableToDecrypt(MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInThePast))
        )
    )
}

fn leaf_of(node: &LeafNode) -> Leaf {
    Leaf {
        identity: BasicCredential::try_from(node.credential().clone())
            .map(|c| String::from_utf8_lossy(c.identity()).into_owned())
            .unwrap_or_default(),
        signature_key: b64(node.signature_key().as_slice()),
    }
}

/// Every leaf a staged commit would add to the tree or put in place of an existing one.
fn new_leaves(staged: &StagedCommit) -> Vec<Leaf> {
    let mut out: Vec<Leaf> = staged.add_proposals().map(|p| leaf_of(p.add_proposal().key_package().leaf_node())).collect();
    out.extend(staged.update_proposals().map(|p| leaf_of(p.update_proposal().leaf_node())));
    out.extend(staged.update_path_leaf_node().map(leaf_of));
    out
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(50, 2000))
        .build()
}

fn create_config(suite: Ciphersuite, binding: Option<&Binding>) -> Result<MlsGroupCreateConfig> {
    let builder = MlsGroupCreateConfig::builder()
        .ciphersuite(suite)
        .capabilities(capabilities())
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(50, 2000));
    let Some(binding) = binding else { return Ok(builder.build()) };
    // Listed in the required capabilities too, so every member must support it, as RFC
    // 9420 (section 11.1) expects of a group context extension.
    let required = RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(BINDING_EXTENSION)], &[], &[]);
    let extensions = Extensions::from_vec(vec![Extension::RequiredCapabilities(required), binding.extension()]).map_err(mls)?;
    Ok(builder.with_group_context_extensions(extensions).build())
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    identity: Vec<u8>,
    signer: Vec<u8>,
    store: HashMap<String, String>,
}

pub struct MlsClient {
    provider: OpenMlsRustCrypto,
    identity: Vec<u8>,
    signer: SignatureKeyPair,
    /// Groups already read from the key store, by group id. Reading one parses its
    /// whole ratchet tree and secret tree, which grows with the group and used to be
    /// most of the cost of every encrypt and decrypt. The key store stays the source
    /// of truth: OpenMLS writes each change (a ratchet step, a deleted secret, a new
    /// epoch) to it before the call returns, so `snapshot()` sees exactly what it saw
    /// before this cache existed. See `Checkout` for how errors are handled. Nothing
    /// else replaces a group in the store: OpenMLS refuses to create or join a group
    /// under an id the store already holds (`GroupAlreadyExists`).
    groups: Mutex<HashMap<Vec<u8>, MlsGroup>>,
}

/// One call's hold on a cached group. It keeps the cache locked for the length of
/// the call, so two calls never work on two copies of the same group. `keep()` marks
/// the call as successful; if the guard is dropped without it (the call returned
/// early with an error) the group is evicted, and the next call reads it again from
/// the key store, which is how every call worked before the cache: whatever OpenMLS
/// changed in memory before failing is never reused. Hold at most one at a time.
struct Checkout<'a> {
    cache: MutexGuard<'a, HashMap<Vec<u8>, MlsGroup>>,
    key: Vec<u8>,
    keep: bool,
}

impl Checkout<'_> {
    fn keep(&mut self) {
        self.keep = true;
    }
}

impl std::ops::Deref for Checkout<'_> {
    type Target = MlsGroup;
    fn deref(&self) -> &MlsGroup {
        self.cache.get(&self.key).expect("a checked-out group stays cached until the guard drops")
    }
}

impl std::ops::DerefMut for Checkout<'_> {
    fn deref_mut(&mut self) -> &mut MlsGroup {
        self.cache.get_mut(&self.key).expect("a checked-out group stays cached until the guard drops")
    }
}

impl Drop for Checkout<'_> {
    fn drop(&mut self) {
        if !self.keep {
            self.cache.remove(&self.key);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitOut {
    /// The commit, TLS-serialised and base64, for every current member.
    pub commit: String,
    /// Welcome for the newly added members, if any.
    pub welcome: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Processed {
    /// "message", "commit", "proposal", "own" (our own message echoed back),
    /// "own-commit", or "refused" (a commit that would put a leaf in the tree that the
    /// caller did not admit; the group is left exactly as it was), "ahead" (from an epoch
    /// of this group that this device has not reached yet) or "past" (an application
    /// message from an earlier epoch whose keys this device never had or has deleted). The
    /// last two change nothing.
    pub kind: String,
    pub sender: Option<String>,
    /// For "message": the sender leaf's signature key, which together with `sender` (its
    /// credential) is what the caller attributes the message by.
    pub sender_key: Option<String>,
    #[serde(with = "serde_bytes")]
    pub plaintext: Option<Vec<u8>>,
    pub epoch: u64,
    /// For "refused": the leaves that were not admitted.
    pub refused: Vec<Leaf>,
    /// For "refused" for another reason than unadmitted leaves: what was wrong.
    pub problem: Option<String>,
}

/// A leaf that a commit adds to the tree or replaces, as `identity` (the basic
/// credential) and its Ed25519 signature key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Leaf {
    pub identity: String,
    pub signature_key: String,
}

/// The outcome of `join_from_welcome`. With `refused` empty the group is stored; otherwise
/// nothing is, and `refused` lists the leaves of the Welcome's tree that were not admitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Joined {
    pub group_id: String,
    pub epoch: u64,
    pub refused: Vec<Leaf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub index: u32,
    pub identity: String,
    pub signature_key: String,
}

/// What a KeyPackage claims, read after OpenMLS has checked its signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyPackageInfo {
    pub ciphersuite: String,
    pub identity: String,
    pub signature_key: String,
    /// Whether its leaf lists the conversation binding extension, which a bound group
    /// requires of every member.
    pub binds: bool,
}

impl MlsClient {
    /// `identity` is whatever the application uses to name this device, for
    /// example `"alice/laptop"`; it ends up inside the basic credential.
    pub fn new(identity: &str) -> Result<MlsClient> {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(mls)?;
        signer.store(provider.storage()).map_err(mls)?;
        Ok(MlsClient { provider, identity: identity.as_bytes().to_vec(), signer, groups: Mutex::default() })
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: self.signer.public().into(),
        }
    }

    pub fn signature_public_key(&self) -> String {
        b64(self.signer.public())
    }

    /// This device's own leaf, as other members would see it in the tree.
    pub fn leaf(&self) -> Leaf {
        Leaf { identity: String::from_utf8_lossy(&self.identity).into_owned(), signature_key: self.signature_public_key() }
    }

    /// A fresh KeyPackage for the server to hand to whoever wants to add us.
    /// Single use: OpenMLS consumes the private half when the Welcome arrives.
    pub fn key_package(&self) -> Result<String> {
        self.key_package_for(CIPHERSUITE)
    }

    pub fn key_package_for(&self, suite: Ciphersuite) -> Result<String> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .build(suite, &self.provider, &self.signer, self.credential())
            .map_err(mls)?;
        let out: MlsMessageOut = bundle.key_package().clone().into();
        Ok(b64(&out.tls_serialize_detached().map_err(mls)?))
    }

    /// A group without a conversation binding, as clients made them before the binding
    /// existed. Kept for tests of how such groups are still handled; the application
    /// creates bound groups with `create_bound_group`.
    pub fn create_group(&self, group_id: &str) -> Result<()> {
        self.create_group_with(group_id, CIPHERSUITE)
    }

    pub fn create_group_with(&self, group_id: &str, suite: Ciphersuite) -> Result<()> {
        self.new_group(group_id, suite, None)
    }

    /// A group whose GroupContext binds it to the conversation `binding` names. Every
    /// member added to it must list the binding extension in its leaf capabilities.
    pub fn create_bound_group(&self, group_id: &str, suite: Ciphersuite, binding: &Binding) -> Result<()> {
        self.new_group(group_id, suite, Some(binding))
    }

    fn new_group(&self, group_id: &str, suite: Ciphersuite, binding: Option<&Binding>) -> Result<()> {
        MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &create_config(suite, binding)?,
            GroupId::from_slice(group_id.as_bytes()),
            self.credential(),
        )
        .map_err(mls)?;
        Ok(())
    }

    /// The conversation a group is bound to, or None for a group made without a binding.
    /// A binding that cannot be read is an error, never None.
    pub fn group_binding(&self, group_id: &str) -> Result<Option<Binding>> {
        let mut group = self.group(group_id)?;
        group.keep();
        binding_data(group.extensions()).map(Binding::decode).transpose()
    }

    /// The group from the cache, or read from the key store on first use (or after a
    /// failed call). Call `keep()` on the result once the operation has succeeded.
    fn group(&self, group_id: &str) -> Result<Checkout<'_>> {
        let key = group_id.as_bytes().to_vec();
        let mut cache = self.groups.lock().map_err(|_| Error::Mls("group cache poisoned".into()))?;
        if !cache.contains_key(&key) {
            let group = MlsGroup::load(self.provider.storage(), &GroupId::from_slice(&key))
                .map_err(mls)?
                .ok_or_else(|| Error::Input(format!("not in group {group_id}")))?;
            cache.insert(key.clone(), group);
        }
        Ok(Checkout { cache, key, keep: false })
    }

    /// Which ciphersuite a serialised KeyPackage was made for. Packages published
    /// before a suite change are still on the server; the caller skips those.
    pub fn key_package_ciphersuite(&self, key_package: &str) -> Result<String> {
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(key_package)?).map_err(mls)?;
        let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else { return Err(Error::Input("not a key package".into())) };
        let kp = kp.validate(self.provider.crypto(), ProtocolVersion::Mls10).map_err(mls)?;
        Ok(format!("{:?}", kp.ciphersuite()))
    }

    /// The suite, credential identity and leaf signature key of a serialised KeyPackage.
    /// The package is validated first (its signature is made with that signature key), so
    /// the caller can compare these with a device binding before adding the device.
    pub fn key_package_info(&self, key_package: &str) -> Result<KeyPackageInfo> {
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(key_package)?).map_err(mls)?;
        let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else { return Err(Error::Input("not a key package".into())) };
        let kp = kp.validate(self.provider.crypto(), ProtocolVersion::Mls10).map_err(mls)?;
        let leaf = kp.leaf_node();
        let identity = BasicCredential::try_from(leaf.credential().clone())
            .map(|c| String::from_utf8_lossy(c.identity()).into_owned())
            .map_err(|_| Error::Input("not a basic credential".into()))?;
        let binds = leaf.capabilities().extensions().contains(&ExtensionType::Unknown(BINDING_EXTENSION));
        Ok(KeyPackageInfo { ciphersuite: format!("{:?}", kp.ciphersuite()), identity, signature_key: b64(leaf.signature_key().as_slice()), binds })
    }

    /// Add members by their KeyPackages. Returns `{commit, welcome}`; the caller
    /// must deliver the commit to existing members and the welcome to the new ones,
    /// then call `mergePendingCommit` once the server has accepted the commit.
    pub fn add_members(&self, group_id: &str, key_packages: &[String]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let mut packages = Vec::with_capacity(key_packages.len());
        for kp in key_packages {
            let msg = MlsMessageIn::tls_deserialize_exact(unb64(kp)?).map_err(mls)?;
            let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else { return Err(Error::Input("not a key package".into())) };
            packages.push(kp.validate(self.provider.crypto(), ProtocolVersion::Mls10).map_err(mls)?);
        }
        let (commit, welcome, _) = group.add_members(&self.provider, &self.signer, &packages).map_err(mls)?;
        group.keep();
        Ok(CommitOut {
            commit: b64(&commit.tls_serialize_detached().map_err(mls)?),
            welcome: Some(b64(&welcome.tls_serialize_detached().map_err(mls)?)),
        })
    }

    /// Remove members by leaf index (see `members`).
    pub fn remove_members(&self, group_id: &str, leaf_indexes: &[u32]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let idx: Vec<LeafNodeIndex> = leaf_indexes.iter().copied().map(LeafNodeIndex::new).collect();
        let (commit, welcome, _) = group.remove_members(&self.provider, &self.signer, &idx).map_err(mls)?;
        group.keep();
        Ok(CommitOut {
            commit: b64(&commit.tls_serialize_detached().map_err(mls)?),
            welcome: welcome.map(|w| w.tls_serialize_detached().map(|b| b64(&b))).transpose().map_err(mls)?,
        })
    }

    /// Rotate our own leaf: fresh keys for this device, post-compromise security
    /// for everyone else once they process the commit.
    pub fn self_update(&self, group_id: &str) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let bundle = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(mls)?;
        group.keep();
        let commit = bundle.commit().tls_serialize_detached().map_err(mls)?;
        Ok(CommitOut { commit: b64(&commit), welcome: None })
    }

    pub fn merge_pending_commit(&self, group_id: &str) -> Result<()> {
        let mut group = self.group(group_id)?;
        group.merge_pending_commit(&self.provider).map_err(mls)?;
        group.keep();
        Ok(())
    }

    /// The server rejected our commit (someone else's landed first): drop it.
    pub fn clear_pending_commit(&self, group_id: &str) -> Result<()> {
        let mut group = self.group(group_id)?;
        group.clear_pending_commit(self.provider.storage()).map_err(mls)?;
        group.keep();
        Ok(())
    }

    /// Join a group from a Welcome, if every leaf of its tree is admitted.
    ///
    /// A Welcome carries the whole ratchet tree, and OpenMLS checks only that each leaf is
    /// signed by its own key. Whoever made the group could have put a leaf called
    /// `alice/<alice's device>` with a key of their own into it. So once the Welcome is
    /// decrypted and its tree verified, `admitted_at` is called with the group's epoch and
    /// returns the leaves the conversation admits at that epoch (the same list `process`
    /// checks commits against). Every leaf but this device's own must be in it. Otherwise
    /// nothing is stored, the key package is kept so the same Welcome can be tried again
    /// once the caller knows more, and the result lists the refused leaves. An error from
    /// `admitted_at` likewise stores nothing.
    pub fn join_from_welcome<F>(&self, welcome: &str, admitted_at: F) -> Result<Joined>
    where
        F: FnOnce(u64) -> Result<Vec<Leaf>>,
    {
        let backup = self.provider.storage().values.read().map_err(|_| Error::Mls("store poisoned".into()))?.clone();
        let restore = || -> Result<()> {
            *self.provider.storage().values.write().map_err(|_| Error::Mls("store poisoned".into()))? = backup.clone();
            Ok(())
        };
        let out = self.join_unchecked(welcome, admitted_at);
        match &out {
            Ok(joined) if joined.refused.is_empty() => {}
            // Staging the Welcome already deleted the key package from the store.
            _ => restore()?,
        }
        out
    }

    fn join_unchecked<F>(&self, welcome: &str, admitted_at: F) -> Result<Joined>
    where
        F: FnOnce(u64) -> Result<Vec<Leaf>>,
    {
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(welcome)?).map_err(mls)?;
        let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else { return Err(Error::Input("not a welcome".into())) };
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None).map_err(mls)?;
        let group_id = String::from_utf8_lossy(staged.group_context().group_id().as_slice()).into_owned();
        let epoch = staged.group_context().epoch().as_u64();
        let admitted = admitted_at(epoch)?;
        let own = staged.own_leaf_index();
        let refused: Vec<Leaf> = staged
            .members()
            .filter(|m| m.index != own)
            .map(|m| Leaf {
                identity: BasicCredential::try_from(m.credential).map(|c| String::from_utf8_lossy(c.identity()).into_owned()).unwrap_or_default(),
                signature_key: b64(&m.signature_key),
            })
            .filter(|l| !admitted.contains(l))
            .collect();
        if refused.is_empty() {
            staged.into_group(&self.provider).map_err(mls)?;
        }
        Ok(Joined { group_id, epoch, refused })
    }

    pub fn encrypt(&self, group_id: &str, plaintext: &[u8]) -> Result<String> {
        let mut group = self.group(group_id)?;
        let out = group.create_message(&self.provider, &self.signer, plaintext).map_err(mls)?;
        group.keep();
        Ok(b64(&out.tls_serialize_detached().map_err(mls)?))
    }

    /// Process anything from the group: application messages are decrypted,
    /// commits are merged so the group moves to the next epoch.
    ///
    /// OpenMLS checks that a commit is well formed and that each new leaf is signed by
    /// its own key, but not that the credential belongs to whoever it names. A member
    /// could otherwise add a leaf called `alice/<device>` with a key of their own, or a
    /// leaf for someone who is not in the conversation at all. So every leaf a commit
    /// adds or replaces (Add and Update proposals, and the committer's path leaf) must
    /// be in `admitted`, which the caller builds from the transparency log and the
    /// conversation's members. Otherwise nothing is merged, the group is restored to
    /// its state before this call (so the same commit can be retried once the caller
    /// knows more), and the result is "refused".
    ///
    /// An application message is decrypted only if its sender leaf is in `admitted` too,
    /// which for messages is the list admitted at the group's current epoch. Checking every
    /// leaf as it enters the tree is not enough on its own: a group joined before Welcomes
    /// were checked can still hold a leaf nobody admitted, and a leaf admitted when it
    /// entered can stop being admitted (its account gains a second identity key in the log,
    /// or the conversation stops listing a remote device). Such a message is "refused" with
    /// the sender leaf in `refused`, and its message key is restored with the rest of the
    /// store, so it can be read once the caller admits the leaf.
    ///
    /// Proposals sent on their own are not stored: AMS never sends them, and a stored
    /// Add proposal would be committed by this device's next self-update.
    pub fn process(&self, group_id: &str, message: &str, admitted: &[Leaf]) -> Result<Processed> {
        let backup = self.provider.storage().values.read().map_err(|_| Error::Mls("store poisoned".into()))?.clone();
        let out = self.process_unchecked(group_id, message, admitted);
        if matches!(&out, Ok(p) if p.kind == "refused") {
            *self.provider.storage().values.write().map_err(|_| Error::Mls("store poisoned".into()))? = backup;
        }
        out
    }

    fn process_unchecked(&self, group_id: &str, message: &str, admitted: &[Leaf]) -> Result<Processed> {
        let mut group = self.group(group_id)?;
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(message)?).map_err(mls)?;
        let protocol = msg.try_into_protocol_message().map_err(mls)?;
        // The group id and epoch are in the clear in every handshake and application message,
        // so the caller does not have to map its own epoch numbers onto the group's.
        let current = group.epoch().as_u64();
        let at = protocol.epoch().as_u64();
        let ours = protocol.group_id() == group.group_id();
        let application = protocol.content_type() == ContentType::Application;
        let unchanged = |kind: &str| Processed { kind: kind.into(), sender: None, sender_key: None, plaintext: None, epoch: current, refused: Vec::new(), problem: None };
        if ours && at > current {
            group.keep(); // not touched
            return Ok(unchanged("ahead"));
        }
        let processed = match group.process_message(&self.provider, protocol) {
            Ok(p) => p,
            // Only for application messages: a commit from an old epoch cannot be checked
            // either, but the caller decides whether it was one it applied.
            Err(e) if ours && application && at < current && no_keys_for_epoch(&e) => return Ok(unchanged("past")),
            Err(e) => return Err(mls(e)),
        };
        let sender = match processed.credential().credential_type() {
            CredentialType::Basic => BasicCredential::try_from(processed.credential().clone())
                .ok()
                .map(|c| String::from_utf8_lossy(c.identity()).into_owned()),
            _ => None,
        };
        // The sender's leaf in the tree the message was sent in. Application messages are
        // only ever decrypted at the current epoch (no past epochs are kept), so that is the
        // current tree, and the leaf must carry the credential OpenMLS verified against.
        let sender_leaf = match processed.sender() {
            Sender::Member(index) => group
                .member_at(*index)
                .filter(|m| &m.credential == processed.credential())
                .map(|m| Leaf { identity: sender.clone().unwrap_or_default(), signature_key: b64(&m.signature_key) }),
            _ => None,
        };
        let sender_key = sender_leaf.as_ref().map(|l| l.signature_key.clone());
        let epoch = group.epoch().as_u64();
        let refuse = |refused: Vec<Leaf>, problem: Option<String>| Processed { kind: "refused".into(), sender: sender.clone(), sender_key: sender_key.clone(), plaintext: None, epoch, refused, problem };
        let (kind, plaintext) = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                match &sender_leaf {
                    Some(leaf) if admitted.contains(leaf) => {}
                    Some(leaf) => return Ok(refuse(vec![leaf.clone()], None)),
                    None => return Ok(refuse(Vec::new(), Some("The sender of this message is not a member of the MLS group.".to_owned()))),
                }
                ("message", Some(m.into_bytes()))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // A GroupContextExtensions proposal replaces the whole extension list, so a
                // member could drop or rewrite the binding. OpenMLS accepts that; AMS does not.
                if binding_data(staged.group_context().extensions()) != binding_data(group.extensions()) {
                    let problem = Some("This commit would change which conversation the MLS group is bound to. It was not applied.".to_owned());
                    return Ok(refuse(Vec::new(), problem));
                }
                let refused: Vec<Leaf> = new_leaves(&staged).into_iter().filter(|l| !admitted.contains(l)).collect();
                if !refused.is_empty() {
                    return Ok(refuse(refused, None));
                }
                group.merge_staged_commit(&self.provider, *staged).map_err(mls)?;
                ("commit", None)
            }
            ProcessedMessageContent::ProposalMessage(_) => ("proposal", None),
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => ("proposal", None),
            ProcessedMessageContent::OwnPrivateMessage => ("own", None),
            // Our own commit, echoed back by the server: merge what we staged earlier.
            ProcessedMessageContent::OwnPendingCommit => {
                group.merge_pending_commit(&self.provider).map_err(mls)?;
                ("own-commit", None)
            }
        };
        group.keep();
        let epoch = group.epoch().as_u64().max(epoch);
        Ok(Processed { kind: kind.into(), sender, sender_key, plaintext, epoch, refused: Vec::new(), problem: None })
    }

    // The readers below change nothing, so they keep the group cached whatever happens.

    pub fn epoch(&self, group_id: &str) -> Result<u64> {
        let mut group = self.group(group_id)?;
        group.keep();
        Ok(group.epoch().as_u64())
    }

    /// The ciphersuite a group was created with; older groups keep theirs.
    pub fn group_ciphersuite(&self, group_id: &str) -> Result<String> {
        let mut group = self.group(group_id)?;
        group.keep();
        Ok(format!("{:?}", group.ciphersuite()))
    }

    /// `[{index, identity, signatureKey}]` for the group's current members.
    pub fn members(&self, group_id: &str) -> Result<Vec<Member>> {
        let mut group = self.group(group_id)?;
        group.keep();
        let list: Vec<Member> = group
            .members()
            .map(|m| Member {
                index: m.index.u32(),
                identity: BasicCredential::try_from(m.credential)
                    .map(|c| String::from_utf8_lossy(c.identity()).into_owned())
                    .unwrap_or_default(),
                signature_key: b64(&m.signature_key),
            })
            .collect();
        Ok(list)
    }

    /// Exported secret for this epoch, for example to key attachments.
    pub fn export_secret(&self, group_id: &str, label: &str, length: usize) -> Result<Vec<u8>> {
        let mut group = self.group(group_id)?;
        group.keep();
        group.export_secret(self.provider.crypto(), label, &[], length).map_err(mls)
    }

    /// Whole-client snapshot (identity, signing key, every group). Not encrypted;
    /// the caller wraps it before storing.
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        let values = self.provider.storage().values.read().map_err(|_| Error::Mls("store poisoned".into()))?;
        let store = values.iter().map(|(k, v)| (b64(k), b64(v))).collect();
        let signer = serde_json::to_vec(&self.signer).map_err(mls)?;
        serde_json::to_vec(&Snapshot { identity: self.identity.clone(), signer, store }).map_err(mls)
    }

    pub fn from_snapshot(bytes: &[u8]) -> Result<MlsClient> {
        let snap: Snapshot = serde_json::from_slice(bytes).map_err(mls)?;
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider.storage().values.write().map_err(|_| Error::Mls("store poisoned".into()))?;
            for (k, v) in snap.store {
                values.insert(unb64(&k)?, unb64(&v)?);
            }
        }
        let signer: SignatureKeyPair = serde_json::from_slice(&snap.signer).map_err(mls)?;
        Ok(MlsClient { provider, identity: snap.identity, signer, groups: Mutex::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proposals sent on their own are not kept. If they were, Alice's next self-update
    /// would commit Bob's Add proposal and put a leaf nobody vouched for in the tree.
    #[test]
    fn standalone_proposals_are_not_kept() {
        let alice = MlsClient::new("alice/a").unwrap();
        let bob = MlsClient::new("bob/b").unwrap();
        let gid = "g";
        alice.create_group(gid).unwrap();
        let add = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
        alice.merge_pending_commit(gid).unwrap();
        bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();

        let stranger = MlsClient::new("carol/x").unwrap();
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(&stranger.key_package().unwrap()).unwrap()).unwrap();
        let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else { panic!("not a key package") };
        let kp = kp.validate(bob.provider.crypto(), ProtocolVersion::Mls10).unwrap();
        let mut group = bob.group(gid).unwrap();
        let (proposal, _) = group.propose_add_member(&bob.provider, &bob.signer, &kp).unwrap();
        let proposal = b64(&proposal.tls_serialize_detached().unwrap());

        assert_eq!(alice.process(gid, &proposal, &[]).unwrap().kind, "proposal");
        let update = alice.self_update(gid).unwrap();
        alice.merge_pending_commit(gid).unwrap();
        assert_eq!(alice.members(gid).unwrap().len(), 2, "the proposal was not committed");
        assert!(update.welcome.is_none());
    }

    const UID: &str = "00112233445566778899aabbccddeeff";

    /// alice and bob in a group bound to UID on "a.example", bob joined from the welcome.
    fn bound_pair(gid: &str) -> (MlsClient, MlsClient) {
        let alice = MlsClient::new("alice/a").unwrap();
        let bob = MlsClient::new("bob/b").unwrap();
        alice.create_bound_group(gid, CIPHERSUITE, &Binding::new(UID, "a.example").unwrap()).unwrap();
        let add = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
        alice.merge_pending_commit(gid).unwrap();
        bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();
        (alice, bob)
    }

    /// Bob commits a GroupContextExtensions proposal setting `extensions`; alice processes it.
    fn commit_extensions(alice: &MlsClient, bob: &MlsClient, gid: &str, extensions: Vec<Extension>) -> Processed {
        let mut group = bob.group(gid).unwrap();
        let (commit, _, _) = group
            .update_group_context_extensions(&bob.provider, Extensions::from_vec(extensions).unwrap(), &bob.signer)
            .unwrap();
        // Bob's own new leaf is admitted, so only the binding check can refuse it.
        let bob_leaf = Leaf { identity: "bob/b".into(), signature_key: bob.signature_public_key() };
        alice.process(gid, &b64(&commit.tls_serialize_detached().unwrap()), &[bob_leaf]).unwrap()
    }

    /// OpenMLS lets any member replace the group context extensions. A commit that would
    /// rewrite or drop the binding is refused and leaves the group as it was.
    #[test]
    fn a_commit_changing_the_binding_is_refused() {
        let gid = "g";
        let (alice, bob) = bound_pair(gid);
        let epoch = alice.epoch(gid).unwrap();
        let required = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(BINDING_EXTENSION)], &[], &[]));
        let other = Binding::new("ffeeddccbbaa99887766554433221100", "a.example").unwrap();

        let out = commit_extensions(&alice, &bob, gid, vec![required.clone(), other.extension()]);
        assert_eq!(out.kind, "refused");
        assert!(out.problem.unwrap().contains("bound to"));
        assert_eq!(alice.epoch(gid).unwrap(), epoch, "the commit was not merged");
        assert_eq!(alice.group_binding(gid).unwrap().unwrap().uid, UID);

        bob.clear_pending_commit(gid).unwrap();
        let out = commit_extensions(&alice, &bob, gid, vec![required]);
        assert_eq!(out.kind, "refused", "dropping the binding is refused too");
        assert_eq!(alice.group_binding(gid).unwrap().unwrap().uid, UID);

        // Staging the refused commits must not have cost alice the epoch's secrets.
        bob.clear_pending_commit(gid).unwrap();
        let ct = bob.encrypt(gid, b"still here").unwrap();
        let out = alice.process(gid, &ct, &[bob.leaf()]).unwrap();
        assert_eq!(out.plaintext.as_deref(), Some(&b"still here"[..]));
    }

    /// A commit that keeps the binding as it is goes through.
    #[test]
    fn a_commit_keeping_the_binding_is_applied() {
        let gid = "g";
        let (alice, bob) = bound_pair(gid);
        let required = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(BINDING_EXTENSION)], &[], &[]));
        let same = Binding::new(UID, "a.example").unwrap();
        let out = commit_extensions(&alice, &bob, gid, vec![required, same.extension()]);
        assert_eq!(out.kind, "commit");
        assert_eq!(alice.group_binding(gid).unwrap(), Some(same));
    }

    /// A key package from a client that predates the binding has default capabilities. It
    /// can still join groups without a binding, but OpenMLS will not add it to a bound one.
    #[test]
    fn a_key_package_without_the_extension_fits_only_unbound_groups() {
        let alice = MlsClient::new("alice/a").unwrap();
        let old = MlsClient::new("old/o").unwrap();
        let bundle = KeyPackage::builder()
            .build(CIPHERSUITE, &old.provider, &old.signer, old.credential())
            .unwrap();
        let package = b64(&MlsMessageOut::from(bundle.key_package().clone()).tls_serialize_detached().unwrap());
        assert!(!alice.key_package_info(&package).unwrap().binds);
        assert!(alice.key_package_info(&old.key_package().unwrap()).unwrap().binds);

        alice.create_bound_group("bound", CIPHERSUITE, &Binding::new(UID, "").unwrap()).unwrap();
        assert!(alice.add_members("bound", &[package.clone()]).is_err());
        alice.create_group("legacy").unwrap();
        assert!(alice.add_members("legacy", &[package]).is_ok());
    }

    /// An extension of the binding's type that does not decode is an error, never "unbound".
    #[test]
    fn a_malformed_binding_is_an_error() {
        let alice = MlsClient::new("alice/a").unwrap();
        let required = RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(BINDING_EXTENSION)], &[], &[]);
        let garbage = Extension::Unknown(BINDING_EXTENSION, UnknownExtension(vec![1, 2, 3]));
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .capabilities(capabilities())
            .with_group_context_extensions(Extensions::from_vec(vec![Extension::RequiredCapabilities(required), garbage]).unwrap())
            .build();
        MlsGroup::new_with_group_id(&alice.provider, &alice.signer, &config, GroupId::from_slice(b"g"), alice.credential()).unwrap();
        assert!(alice.group_binding("g").is_err());
    }
}
