//! State read back from browser storage: MLS snapshots and Olm/Megolm pickles. Storage
//! is the user's own, but a corrupted or tampered copy must fail cleanly, not abort.
#![no_main]
use ams_core::mls::MlsClient;
use ams_core::olm::{InboundGroup, OlmAccount, OlmSession, OutboundGroupSession};
use libfuzzer_sys::fuzz_target;

const KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

fuzz_target!(|data: &[u8]| {
    let _ = MlsClient::from_snapshot(data);
    let text = String::from_utf8_lossy(data);
    let _ = OlmAccount::from_pickle(&text, KEY);
    let _ = OlmSession::from_pickle(&text, KEY);
    let _ = OutboundGroupSession::from_pickle(&text, KEY);
    let _ = InboundGroup::from_pickle(&text, KEY);
});
