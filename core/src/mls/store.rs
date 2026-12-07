//! The device's key store: the in-memory group cache over it, rolling it back after a
//! refusal, and the snapshot it is persisted as.

use super::{b64, mls, unb64, MlsClient};
use crate::{Error, Result};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

fn store_poisoned() -> Error {
    Error::Mls("store poisoned".into())
}

/// One call's hold on a cached group. It keeps the cache locked for the length of
/// the call, so two calls never work on two copies of the same group. `keep()` marks
/// the call as successful; if the guard is dropped without it (the call returned
/// early with an error) the group is evicted, and the next call reads it again from
/// the key store, which is how every call worked before the cache: whatever OpenMLS
/// changed in memory before failing is never reused. Hold at most one at a time.
///
/// A refused message or commit also drops the guard without `keep()`, so the next
/// call reads the group from the key store that `restore_store` has just put back.
pub(super) struct Checkout<'a> {
    cache: MutexGuard<'a, HashMap<Vec<u8>, MlsGroup>>,
    key: Vec<u8>,
    keep: bool,
}

impl Checkout<'_> {
    pub(super) fn keep(&mut self) {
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

/// A copy of the whole key store, taken before a call whose result AMS may refuse.
///
/// OpenMLS changes the store before AMS can look at the result: decrypting a message
/// deletes its message key, and staging a Welcome deletes the key package it was
/// encrypted to. When admission or the binding check then refuses, putting the copy
/// back leaves the device exactly as it was, so the same message or Welcome can be
/// processed again once the caller admits more. The copy is taken on every call
/// because whether it is needed is only known after OpenMLS has made those changes.
pub(super) struct StoreBackup(HashMap<Vec<u8>, Vec<u8>>);

/// The persisted form of an `MlsClient`, as JSON: `identity` and `signer` (the
/// serde_json encoding of the signature key pair) as byte arrays, and every key store
/// entry with key and value in base64. Stored snapshots must keep loading, so the field
/// names and encodings do not change.
#[derive(Serialize, Deserialize)]
struct Snapshot {
    identity: Vec<u8>,
    signer: Vec<u8>,
    store: HashMap<String, String>,
}

impl MlsClient {
    /// The group from the cache, or read from the key store on first use (or after a
    /// failed call). Call `keep()` on the result once the operation has succeeded.
    pub(super) fn group(&self, group_id: &str) -> Result<Checkout<'_>> {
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

    pub(super) fn backup_store(&self) -> Result<StoreBackup> {
        Ok(StoreBackup(self.provider.storage().values.read().map_err(|_| store_poisoned())?.clone()))
    }

    pub(super) fn restore_store(&self, backup: StoreBackup) -> Result<()> {
        *self.provider.storage().values.write().map_err(|_| store_poisoned())? = backup.0;
        Ok(())
    }

    /// Whole-client snapshot (identity, signing key, every group). Not encrypted;
    /// the caller wraps it before storing.
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        let values = self.provider.storage().values.read().map_err(|_| store_poisoned())?;
        let store = values.iter().map(|(k, v)| (b64(k), b64(v))).collect();
        let signer = serde_json::to_vec(&self.signer).map_err(mls)?;
        serde_json::to_vec(&Snapshot { identity: self.identity.clone(), signer, store }).map_err(mls)
    }

    pub fn from_snapshot(bytes: &[u8]) -> Result<MlsClient> {
        let snap: Snapshot = serde_json::from_slice(bytes).map_err(mls)?;
        let provider = OpenMlsRustCrypto::default();
        {
            let mut values = provider.storage().values.write().map_err(|_| store_poisoned())?;
            for (k, v) in snap.store {
                values.insert(unb64(&k)?, unb64(&v)?);
            }
        }
        let signer: SignatureKeyPair = serde_json::from_slice(&snap.signer).map_err(mls)?;
        Ok(MlsClient { provider, identity: snap.identity, signer, groups: Mutex::default() })
    }
}
