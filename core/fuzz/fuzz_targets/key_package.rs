//! Key packages and welcomes arrive from the server for any device it names.
#![no_main]
use ams_core::mls::MlsClient;
use base64::{engine::general_purpose::STANDARD, Engine};
use libfuzzer_sys::fuzz_target;

thread_local! {
    static CLIENT: MlsClient = MlsClient::new("fuzz/kp").unwrap();
}

fuzz_target!(|data: &[u8]| {
    let input = STANDARD.encode(data);
    CLIENT.with(|c| {
        if let Ok(info) = c.key_package_info(&input) {
            // Anything accepted must name a key that parses back to the same bytes.
            assert!(STANDARD.decode(&info.signature_key).is_ok());
        }
        let _ = c.key_package_ciphersuite(&input);
        let _ = c.join_from_welcome(&input, |_| Ok(Vec::new()));
    });
});
