//! MLS (RFC 9420) groups via OpenMLS.
//!
//! One `MlsClient` is one device. It owns the OpenMLS provider (crypto + key
//! store), a basic credential bound to the device's signing key, and every group
//! that device is in. State persists as a JSON snapshot of the key store, which the
//! caller encrypts before writing it anywhere.
//!
//! OpenMLS verifies signatures, the ratchet tree and the key schedule. It cannot know
//! who belongs in a conversation, so AMS adds two checks on top:
//! - admission (`admission`): every leaf that enters the tree, from a Welcome or a
//!   commit, and the sender of every application message, must be a leaf the caller
//!   admits for the conversation;
//! - the conversation binding (`binding`): a group's GroupContext names the
//!   conversation it was made for, and no commit may change it.
//!
//! When either check refuses, the key store is put back as it was before the call
//! (`store::StoreBackup`). `processing` handles incoming messages and `store` holds
//! the group cache and the persisted snapshot.

mod admission;
mod binding;
mod processing;
mod store;
#[cfg(test)]
mod tests;

pub use admission::{Joined, Leaf};
pub use binding::{Binding, BINDING_EXTENSION};
pub use processing::Processed;

use crate::{Error, Result};
use binding::{binding_data, capabilities};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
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

/// A message TLS-serialised and in base64, as the caller sends it.
fn tls_b64(message: &impl TlsSerialize) -> Result<String> {
    Ok(b64(&message.tls_serialize_detached().map_err(mls)?))
}

/// The identity in a basic credential, or None for any other kind of credential.
fn basic_identity(credential: Credential) -> Option<String> {
    BasicCredential::try_from(credential).ok().map(|c| String::from_utf8_lossy(c.identity()).into_owned())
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
    Ok(builder.with_group_context_extensions(binding.group_context_extensions()?).build())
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitOut {
    /// The commit, TLS-serialised and base64, for every current member.
    pub commit: String,
    /// Welcome for the newly added members, if any.
    pub welcome: Option<String>,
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
        CredentialWithKey { credential: BasicCredential::new(self.identity.clone()).into(), signature_key: self.signer.public().into() }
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
        tls_b64(&out)
    }

    /// A serialised KeyPackage, parsed and validated by OpenMLS (which checks, among
    /// other things, that it is signed with its own leaf's signature key).
    fn validated_key_package(&self, key_package: &str) -> Result<KeyPackage> {
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(key_package)?).map_err(mls)?;
        let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else { return Err(Error::Input("not a key package".into())) };
        kp.validate(self.provider.crypto(), ProtocolVersion::Mls10).map_err(mls)
    }

    /// Which ciphersuite a serialised KeyPackage was made for. Packages published
    /// before a suite change are still on the server; the caller skips those.
    pub fn key_package_ciphersuite(&self, key_package: &str) -> Result<String> {
        let kp = self.validated_key_package(key_package)?;
        Ok(format!("{:?}", kp.ciphersuite()))
    }

    /// The suite, credential identity and leaf signature key of a serialised KeyPackage.
    /// The package is validated first (its signature is made with that signature key), so
    /// the caller can compare these with a device binding before adding the device.
    pub fn key_package_info(&self, key_package: &str) -> Result<KeyPackageInfo> {
        let kp = self.validated_key_package(key_package)?;
        let leaf = kp.leaf_node();
        let identity = basic_identity(leaf.credential().clone()).ok_or_else(|| Error::Input("not a basic credential".into()))?;
        let binds = leaf.capabilities().extensions().contains(&ExtensionType::Unknown(BINDING_EXTENSION));
        Ok(KeyPackageInfo {
            ciphersuite: format!("{:?}", kp.ciphersuite()),
            identity,
            signature_key: b64(leaf.signature_key().as_slice()),
            binds,
        })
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

    /// Add members by their KeyPackages. Returns `{commit, welcome}`; the caller
    /// must deliver the commit to existing members and the welcome to the new ones,
    /// then call `mergePendingCommit` once the server has accepted the commit.
    pub fn add_members(&self, group_id: &str, key_packages: &[String]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let mut packages = Vec::with_capacity(key_packages.len());
        for kp in key_packages {
            packages.push(self.validated_key_package(kp)?);
        }
        let (commit, welcome, _) = group.add_members(&self.provider, &self.signer, &packages).map_err(mls)?;
        group.keep();
        Ok(CommitOut { commit: tls_b64(&commit)?, welcome: Some(tls_b64(&welcome)?) })
    }

    /// Remove members by leaf index (see `members`).
    pub fn remove_members(&self, group_id: &str, leaf_indexes: &[u32]) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let idx: Vec<LeafNodeIndex> = leaf_indexes.iter().copied().map(LeafNodeIndex::new).collect();
        let (commit, welcome, _) = group.remove_members(&self.provider, &self.signer, &idx).map_err(mls)?;
        group.keep();
        Ok(CommitOut { commit: tls_b64(&commit)?, welcome: welcome.as_ref().map(tls_b64).transpose()? })
    }

    /// Rotate our own leaf: fresh keys for this device, post-compromise security
    /// for everyone else once they process the commit.
    pub fn self_update(&self, group_id: &str) -> Result<CommitOut> {
        let mut group = self.group(group_id)?;
        let bundle = group.self_update(&self.provider, &self.signer, LeafNodeParameters::default()).map_err(mls)?;
        group.keep();
        Ok(CommitOut { commit: tls_b64(bundle.commit())?, welcome: None })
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

    pub fn encrypt(&self, group_id: &str, plaintext: &[u8]) -> Result<String> {
        let mut group = self.group(group_id)?;
        let out = group.create_message(&self.provider, &self.signer, plaintext).map_err(mls)?;
        group.keep();
        tls_b64(&out)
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
                identity: basic_identity(m.credential).unwrap_or_default(),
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
}
