//! AMS cryptographic core.
//!
//! Thin wrappers around vodozemac (Olm: Double Ratchet with triple Diffie-Hellman
//! setup; Megolm: sender-key ratchet for groups) and OpenMLS (RFC 9420). No protocol
//! logic of our own lives here; this crate only decides which established
//! primitive to use for what, and gives every client the same API whether it runs
//! as WebAssembly in a browser or natively inside a desktop or mobile app.
//!
//! The `olm` and `mls` modules are plain Rust. `pq_seal` is the account's own
//! post-quantum seal (HPKE with X-Wing) for history sync and backups. `wasm` is the
//! JavaScript face of them and only exists on wasm32.

pub mod mls;
pub mod olm;
pub mod pq_seal;

#[cfg(target_arch = "wasm32")]
pub mod wasm;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("olm: {0}")]
    Olm(String),
    #[error("mls: {0}")]
    Mls(String),
    #[error("bad input: {0}")]
    Input(String),
    #[error("seal: {0}")]
    Seal(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub const VERSION: &str = concat!("ams-core ", env!("CARGO_PKG_VERSION"), " / vodozemac 0.12 / openmls 0.9");
