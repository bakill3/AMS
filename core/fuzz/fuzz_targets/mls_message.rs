//! Messages a group member processes: application messages, commits, proposals.
#![no_main]
use ams_core::mls::MlsClient;
use base64::{engine::general_purpose::STANDARD, Engine};
use libfuzzer_sys::fuzz_target;

thread_local! {
    // bob is in a two-member group with alice; inputs are processed as if the server
    // had delivered them to bob.
    static BOB: MlsClient = {
        let alice = MlsClient::new("alice/a").unwrap();
        let bob = MlsClient::new("bob/b").unwrap();
        alice.create_group("g").unwrap();
        let add = alice.add_members("g", &[bob.key_package().unwrap()]).unwrap();
        alice.merge_pending_commit("g").unwrap();
        bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();
        bob
    };
}

fuzz_target!(|data: &[u8]| {
    let input = STANDARD.encode(data);
    BOB.with(|bob| {
        let _ = bob.process("g", &input, &[]);
    });
});
