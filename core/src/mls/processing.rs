//! Incoming group messages: application messages, commits and proposals.

use super::admission::{new_leaves, unadmitted};
use super::binding::same_binding;
use super::{b64, basic_identity, mls, unb64, Leaf, MlsClient};
use crate::Result;
use openmls::framing::errors::{MessageDecryptionError, SecretTreeError};
use openmls::prelude::*;
use serde::{Deserialize, Serialize};
use tls_codec::Deserialize as TlsDeserialize;

const NOT_A_MEMBER: &str = "The sender of this message is not a member of the MLS group.";
const BINDING_CHANGED: &str = "This commit would change which conversation the MLS group is bound to. It was not applied.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Processed {
    /// "message", "commit", "proposal", "own" (our own message echoed back),
    /// "own-commit", or "refused" (a commit that would change the group's binding or put
    /// a leaf in the tree that the caller did not admit, or an application message from a
    /// leaf the caller does not admit; the group is left exactly as it was), "ahead" (from an epoch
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

/// Why AMS refuses something OpenMLS accepted.
enum Refusal {
    /// Leaves the caller does not admit: a commit's new leaves, or a message's sender leaf.
    Unadmitted(Vec<Leaf>),
    /// Anything else, as a sentence for the user.
    Problem(&'static str),
}

impl Processed {
    /// A message that was not processed and changed nothing.
    fn unchanged(kind: &str, epoch: u64) -> Processed {
        Processed { kind: kind.into(), sender: None, sender_key: None, plaintext: None, epoch, refused: Vec::new(), problem: None }
    }

    fn refused(sender: Option<String>, sender_key: Option<String>, epoch: u64, refusal: Refusal) -> Processed {
        let (refused, problem) = match refusal {
            Refusal::Unadmitted(leaves) => (leaves, None),
            Refusal::Problem(problem) => (Vec::new(), Some(problem.to_owned())),
        };
        Processed { kind: "refused".into(), sender, sender_key, plaintext: None, epoch, refused, problem }
    }
}

/// The message is from an epoch this device holds no keys for: it joined later, or has
/// deleted them. Failures to decrypt or verify with keys it does hold are not included.
fn no_keys_for_epoch<E>(e: &ProcessMessageError<E>) -> bool {
    matches!(
        e,
        ProcessMessageError::ValidationError(
            ValidationError::WrongEpoch
                | ValidationError::NoPastEpochData
                | ValidationError::UnableToDecrypt(MessageDecryptionError::SecretTreeError(SecretTreeError::TooDistantInThePast))
        )
    )
}

/// An application message is read only if its sender leaf is admitted. A sender with no
/// leaf matching the verified credential is not a member at all.
fn sender_refusal(sender_leaf: Option<&Leaf>, admitted: &[Leaf]) -> Option<Refusal> {
    match sender_leaf {
        Some(leaf) if admitted.contains(leaf) => None,
        Some(leaf) => Some(Refusal::Unadmitted(vec![leaf.clone()])),
        None => Some(Refusal::Problem(NOT_A_MEMBER)),
    }
}

/// A commit is merged only if it keeps the group's binding and every leaf it adds or
/// replaces is admitted. The binding is checked first, so a commit that does both is
/// reported as a binding change.
fn commit_refusal(current: &Extensions<GroupContext>, staged: &StagedCommit, admitted: &[Leaf]) -> Option<Refusal> {
    // A GroupContextExtensions proposal replaces the whole extension list, so a
    // member could drop or rewrite the binding. OpenMLS accepts that; AMS does not.
    if !same_binding(current, staged.group_context().extensions()) {
        return Some(Refusal::Problem(BINDING_CHANGED));
    }
    let refused = unadmitted(new_leaves(staged), admitted);
    if refused.is_empty() {
        None
    } else {
        Some(Refusal::Unadmitted(refused))
    }
}

impl MlsClient {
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
        let backup = self.backup_store()?;
        let out = self.process_unchecked(group_id, message, admitted);
        if matches!(&out, Ok(p) if p.kind == "refused") {
            self.restore_store(backup)?;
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
        if ours && at > current {
            group.keep(); // not touched
            return Ok(Processed::unchanged("ahead", current));
        }
        let processed = match group.process_message(&self.provider, protocol) {
            Ok(p) => p,
            // Only for application messages: a commit from an old epoch cannot be checked
            // either, but the caller decides whether it was one it applied.
            Err(e) if ours && application && at < current && no_keys_for_epoch(&e) => return Ok(Processed::unchanged("past", current)),
            Err(e) => return Err(mls(e)),
        };
        let sender = basic_identity(processed.credential().clone());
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
        let (kind, plaintext) = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                if let Some(refusal) = sender_refusal(sender_leaf.as_ref(), admitted) {
                    return Ok(Processed::refused(sender, sender_key, epoch, refusal));
                }
                ("message", Some(m.into_bytes()))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if let Some(refusal) = commit_refusal(group.extensions(), &staged, admitted) {
                    return Ok(Processed::refused(sender, sender_key, epoch, refusal));
                }
                group.merge_staged_commit(&self.provider, *staged).map_err(mls)?;
                ("commit", None)
            }
            ProcessedMessageContent::ProposalMessage(_) | ProcessedMessageContent::ExternalJoinProposalMessage(_) => ("proposal", None),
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
}
