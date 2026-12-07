//! The conversation binding: a group context extension that names the conversation a
//! group was made for.
//!
//! The server stores which MLS group belongs to which conversation, but a server could
//! swap in another group. With the binding, the group itself says which conversation
//! it is, and every member can check that against the conversation it thinks it is in
//! (`group_binding`, read by the browser client's group pins).
//!
//! Where it is enforced:
//! - When a bound group is created: the extension is in the GroupContext and also in
//!   the required capabilities, so OpenMLS adds only members whose leaf lists it.
//! - When a commit is processed: OpenMLS lets any member replace the whole extension
//!   list with a GroupContextExtensions proposal, so `same_binding` compares the staged
//!   GroupContext with the current one and `process` refuses any change. This is the
//!   only point at which the binding can change, because the GroupContext of every
//!   epoch is authenticated by that epoch's key schedule.
//! - When a group is read: a binding that does not decode is an error, never "unbound",
//!   so a malformed extension cannot pass for a group made before bindings existed.

use super::mls;
use crate::{Error, Result};
use openmls::prelude::*;
use serde::{Deserialize, Serialize};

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

    pub(super) fn decode(data: &[u8]) -> Result<Binding> {
        let bad = || Error::Mls("the group's conversation binding is malformed".into());
        if data.len() < 17 || data[0] != BINDING_VERSION {
            return Err(bad());
        }
        let uid: String = data[1..17].iter().map(|b| format!("{b:02x}")).collect();
        let host = std::str::from_utf8(&data[17..]).map_err(|_| bad())?;
        Binding::new(&uid, host).map_err(|_| bad())
    }

    pub(super) fn extension(&self) -> Extension {
        Extension::Unknown(BINDING_EXTENSION, UnknownExtension(self.encode()))
    }

    /// The group context extensions of a group bound to this conversation. The binding
    /// is listed in the required capabilities too, so every member must support it, as
    /// RFC 9420 (section 11.1) expects of a group context extension.
    pub(super) fn group_context_extensions(&self) -> Result<Extensions<GroupContext>> {
        let required = RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(BINDING_EXTENSION)], &[], &[]);
        Extensions::from_vec(vec![Extension::RequiredCapabilities(required), self.extension()]).map_err(mls)
    }
}

/// The raw binding extension data in a set of group context extensions, if any.
pub(super) fn binding_data(extensions: &Extensions<GroupContext>) -> Option<&[u8]> {
    extensions.iter().find_map(|e| match e {
        Extension::Unknown(t, UnknownExtension(data)) if *t == BINDING_EXTENSION => Some(data.as_slice()),
        _ => None,
    })
}

/// Whether two GroupContexts carry the same binding, byte for byte (or both none). The
/// raw bytes are compared, not decoded bindings, so even a change between two encodings
/// that decode alike counts as a change.
pub(super) fn same_binding(current: &Extensions<GroupContext>, next: &Extensions<GroupContext>) -> bool {
    binding_data(current) == binding_data(next)
}

/// Leaf capabilities for this device: OpenMLS's defaults plus the binding extension. A
/// leaf must list every non-default group context extension, or OpenMLS refuses to add
/// it to (or let it join) a group that has one.
pub(super) fn capabilities() -> Capabilities {
    Capabilities::new(None, None, Some(&[ExtensionType::Unknown(BINDING_EXTENSION)]), None, None)
}
