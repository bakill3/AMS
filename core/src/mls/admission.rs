//! Admission: which leaves may be in a group's tree.
//!
//! OpenMLS checks that every leaf is signed by its own key, but not that the credential
//! in it belongs to whoever it names. Anyone who can make a commit or a Welcome could
//! put in a leaf called `alice/<alice's device>` with a key of their own, or a leaf for
//! someone who is not in the conversation at all. So the caller passes in the leaves it
//! admits, built from the transparency log and the conversation's members, and a leaf
//! is compared with them by credential identity and signature key, both exactly.
//!
//! For a device that joins only with `join_from_welcome` and reads only with `process`,
//! this guarantees that:
//! - every other leaf of a tree it joined was admitted at the Welcome's epoch;
//! - every leaf a merged commit added or replaced (Add and Update proposals, and the
//!   committer's path leaf) was admitted when the commit was processed;
//! - every application message it returned the plaintext of was sent from a leaf that
//!   is admitted at the group's current epoch and carries the credential OpenMLS
//!   verified the message against.
//!
//! Commits this device makes itself are not checked here; the caller checks a key
//! package with `key_package_info` before adding it. A refusal leaves the key store as
//! it was before the call (see `StoreBackup`), so the same Welcome or message can be
//! tried again once the caller admits more.

use super::{b64, basic_identity, join_config, mls, unb64, MlsClient};
use crate::{Error, Result};
use openmls::prelude::*;
use serde::{Deserialize, Serialize};
use tls_codec::Deserialize as TlsDeserialize;

/// A leaf that a commit adds to the tree or replaces, as `identity` (the basic
/// credential) and its Ed25519 signature key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Leaf {
    pub identity: String,
    pub signature_key: String,
}

impl Leaf {
    fn of_node(node: &LeafNode) -> Leaf {
        Leaf {
            identity: basic_identity(node.credential().clone()).unwrap_or_default(),
            signature_key: b64(node.signature_key().as_slice()),
        }
    }

    fn of_member(member: Member) -> Leaf {
        Leaf { identity: basic_identity(member.credential).unwrap_or_default(), signature_key: b64(&member.signature_key) }
    }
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

/// Every leaf a staged commit would add to the tree or put in place of an existing one.
pub(super) fn new_leaves(staged: &StagedCommit) -> Vec<Leaf> {
    let mut out: Vec<Leaf> = staged.add_proposals().map(|p| Leaf::of_node(p.add_proposal().key_package().leaf_node())).collect();
    out.extend(staged.update_proposals().map(|p| Leaf::of_node(p.update_proposal().leaf_node())));
    out.extend(staged.update_path_leaf_node().map(Leaf::of_node));
    out
}

/// The leaves among `leaves` that are not in `admitted`, in their original order.
pub(super) fn unadmitted(leaves: impl IntoIterator<Item = Leaf>, admitted: &[Leaf]) -> Vec<Leaf> {
    leaves.into_iter().filter(|l| !admitted.contains(l)).collect()
}

impl MlsClient {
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
        let backup = self.backup_store()?;
        let out = self.join_unchecked(welcome, admitted_at);
        match &out {
            Ok(joined) if joined.refused.is_empty() => {}
            // Staging the Welcome already deleted the key package from the store.
            _ => self.restore_store(backup)?,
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
        let refused = unadmitted(staged.members().filter(|m| m.index != own).map(Leaf::of_member), &admitted);
        if refused.is_empty() {
            staged.into_group(&self.provider).map_err(mls)?;
        }
        Ok(Joined { group_id, epoch, refused })
    }
}
