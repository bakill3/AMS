//! Sealed history blobs and backup files: both arrive from outside (the server, or a
//! file the user picks). Any input must be refused cleanly, never abort.
#![no_main]
use ams_core::pq_seal::{open, version_of, Purpose};
use libfuzzer_sys::fuzz_target;

const IKM: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

fuzz_target!(|data: &[u8]| {
    let _ = version_of(data);
    let _ = open(IKM, Purpose::DeviceHistory, data);
    let _ = open(IKM, Purpose::Backup, data);
});
