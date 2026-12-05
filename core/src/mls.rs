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

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(50, 2000))
        .build()
}

fn create_config(suite: Ciphersuite) -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(suite)
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(50, 2000))
        .build()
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
    /// "message", "commit", "proposal" or "own" (our own commit echoed back).
    pub kind: String,
    pub sender: Option<String>,
    #[serde(with = "serde_bytes")]
    pub plaintext: Option<Vec<u8>>,
    pub epoch: u64,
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

    /// A fresh KeyPackage for the server to hand to whoever wants to add us.
    /// Single use: OpenMLS consumes the private half when the Welcome arrives.
    pub fn key_package(&self) -> Result<String> {
        self.key_package_for(CIPHERSUITE)
    }

    pub fn key_package_for(&self, suite: Ciphersuite) -> Result<String> {
        let bundle = KeyPackage::builder()
            .build(suite, &self.provider, &self.signer, self.credential())
            .map_err(mls)?;
        let out: MlsMessageOut = bundle.key_package().clone().into();
        Ok(b64(&out.tls_serialize_detached().map_err(mls)?))
    }

    pub fn create_group(&self, group_id: &str) -> Result<()> {
        self.create_group_with(group_id, CIPHERSUITE)
    }

    pub fn create_group_with(&self, group_id: &str, suite: Ciphersuite) -> Result<()> {
        MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &create_config(suite),
            GroupId::from_slice(group_id.as_bytes()),
            self.credential(),
        )
        .map_err(mls)?;
        Ok(())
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
        Ok(KeyPackageInfo { ciphersuite: format!("{:?}", kp.ciphersuite()), identity, signature_key: b64(leaf.signature_key().as_slice()) })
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

    pub fn join_from_welcome(&self, welcome: &str) -> Result<String> {
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(welcome)?).map_err(mls)?;
        let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else { return Err(Error::Input("not a welcome".into())) };
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None).map_err(mls)?;
        let group = staged.into_group(&self.provider).map_err(mls)?;
        Ok(String::from_utf8_lossy(group.group_id().as_slice()).into_owned())
    }

    pub fn encrypt(&self, group_id: &str, plaintext: &[u8]) -> Result<String> {
        let mut group = self.group(group_id)?;
        let out = group.create_message(&self.provider, &self.signer, plaintext).map_err(mls)?;
        group.keep();
        Ok(b64(&out.tls_serialize_detached().map_err(mls)?))
    }

    /// Process anything from the group: application messages are decrypted,
    /// commits are merged so the group moves to the next epoch.
    pub fn process(&self, group_id: &str, message: &str) -> Result<Processed> {
        let mut group = self.group(group_id)?;
        let msg = MlsMessageIn::tls_deserialize_exact(unb64(message)?).map_err(mls)?;
        let protocol = msg.try_into_protocol_message().map_err(mls)?;
        let processed = group.process_message(&self.provider, protocol).map_err(mls)?;
        let sender = match processed.credential().credential_type() {
            CredentialType::Basic => BasicCredential::try_from(processed.credential().clone())
                .ok()
                .map(|c| String::from_utf8_lossy(c.identity()).into_owned()),
            _ => None,
        };
        let epoch = group.epoch().as_u64();
        let (kind, plaintext) = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => ("message", Some(m.into_bytes())),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group.merge_staged_commit(&self.provider, *staged).map_err(mls)?;
                ("commit", None)
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                group.store_pending_proposal(self.provider.storage(), *p).map_err(mls)?;
                ("proposal", None)
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => ("proposal", None),
            ProcessedMessageContent::OwnPrivateMessage => ("own", None),
            // Our own commit, echoed back by the server: merge what we staged earlier.
            ProcessedMessageContent::OwnPendingCommit => {
                group.merge_pending_commit(&self.provider).map_err(mls)?;
                ("own-commit", None)
            }
        };
        group.keep();
        Ok(Processed { kind: kind.into(), sender, plaintext, epoch: group.epoch().as_u64().max(epoch) })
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
