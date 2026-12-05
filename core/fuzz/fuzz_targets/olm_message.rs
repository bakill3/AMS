//! Olm (v3 one-to-one) and Megolm (v3 group) ciphertexts and session setup.
#![no_main]
use ams_core::olm::{InboundGroup, OlmAccount, OlmCiphertext, OutboundGroupSession};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use libfuzzer_sys::fuzz_target;
use std::cell::RefCell;

thread_local! {
    static STATE: RefCell<(OlmAccount, String, InboundGroup)> = {
        let account = OlmAccount::new();
        let peer = OlmAccount::new().identity_keys().curve25519;
        let group = InboundGroup::new(&OutboundGroupSession::new().session_key()).unwrap();
        RefCell::new((account, peer, group))
    };
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, rest)) = data.split_first() else { return };
    let input = STANDARD_NO_PAD.encode(rest);
    STATE.with(|s| {
        let (account, peer, group) = &mut *s.borrow_mut();
        assert!(group.decrypt(&input).is_err(), "a random Megolm message decrypted");
        if let Ok((mut session, _)) = account.create_inbound_session(peer, &input) {
            let _ = session.decrypt(&OlmCiphertext { kind: usize::from(kind % 2), body: input.clone() });
        }
    });
});
