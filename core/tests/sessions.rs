use ams_core::mls::MlsClient;
use ams_core::olm::{InboundGroup, OlmAccount, OlmSession, OutboundGroupSession, verify_ed25519};

const PICKLE_KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

fn pair() -> (OlmAccount, OlmAccount, OlmSession, OlmSession) {
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    bob.generate_one_time_keys(1);
    let bob_keys = bob.identity_keys();
    let otk = bob.one_time_keys().into_values().next().unwrap();
    bob.mark_keys_as_published();

    let mut a_session = alice.create_outbound_session(&bob_keys.curve25519, &otk).unwrap();
    let first = a_session.encrypt(b"hello bob").unwrap();
    assert_eq!(first.kind, 0, "first message is a pre-key message");

    let (b_session, plaintext) = bob
        .create_inbound_session(&alice.identity_keys().curve25519, &first.body)
        .unwrap();
    assert_eq!(plaintext, b"hello bob");
    (alice, bob, a_session, b_session)
}

#[test]
fn olm_session_round_trip_and_ratchet() {
    let (_alice, _bob, mut a, mut b) = pair();
    assert_eq!(a.session_id(), b.session_id());

    let reply = b.encrypt(b"hi alice").unwrap();
    assert_eq!(reply.kind, 1, "after the first reply messages are normal ratchet messages");
    assert_eq!(a.decrypt(&reply).unwrap(), b"hi alice");
    assert!(a.has_received_message());

    // Out-of-order delivery within the same chain still decrypts.
    let m1 = a.encrypt(b"one").unwrap();
    let m2 = a.encrypt(b"two").unwrap();
    assert_eq!(b.decrypt(&m2).unwrap(), b"two");
    assert_eq!(b.decrypt(&m1).unwrap(), b"one");

    // Same message twice is a replay and is refused.
    assert!(b.decrypt(&m1).is_err());

    // Pickle and restore keeps the ratchet position.
    let pickled = a.pickle(PICKLE_KEY).unwrap();
    let mut a2 = OlmSession::from_pickle(&pickled, PICKLE_KEY).unwrap();
    let m3 = a2.encrypt(b"three").unwrap();
    assert_eq!(b.decrypt(&m3).unwrap(), b"three");
    assert!(OlmSession::from_pickle(&pickled, b"wrong key wrong key wrong key!!!").is_err());
}

#[test]
fn olm_forward_secrecy_per_message() {
    // A snapshot of Bob's session taken after he decrypted message N cannot
    // decrypt message N again (the chain key has moved on and the message key
    // was deleted) and cannot decrypt anything before N either.
    let (_alice, _bob, mut a, mut b) = pair();
    let m1 = a.encrypt(b"first").unwrap();
    let m2 = a.encrypt(b"second").unwrap();
    assert_eq!(b.decrypt(&m1).unwrap(), b"first");
    assert_eq!(b.decrypt(&m2).unwrap(), b"second");

    let stolen = b.pickle(PICKLE_KEY).unwrap();
    let mut thief = OlmSession::from_pickle(&stolen, PICKLE_KEY).unwrap();
    assert!(thief.decrypt(&m1).is_err(), "old message keys are gone");
    assert!(thief.decrypt(&m2).is_err());

    // Post-compromise security: once Alice gets a reply, her next message uses a
    // fresh DH ratchet step the thief never saw.
    let reply = b.encrypt(b"ack").unwrap();
    a.decrypt(&reply).unwrap();
    let m3 = a.encrypt(b"after heal").unwrap();
    assert_eq!(b.decrypt(&m3).unwrap(), b"after heal");
    assert!(thief.decrypt(&m3).is_err(), "the thief's stale state cannot follow the new ratchet");
}

#[test]
fn account_signatures_verify() {
    let acct = OlmAccount::new();
    let keys = acct.identity_keys();
    let sig = acct.sign(b"device keys");
    assert!(verify_ed25519(&keys.ed25519, b"device keys", &sig));
    assert!(!verify_ed25519(&keys.ed25519, b"device key", &sig));
    assert!(!verify_ed25519(&OlmAccount::new().identity_keys().ed25519, b"device keys", &sig));

    let restored = OlmAccount::from_pickle(&acct.pickle(PICKLE_KEY).unwrap(), PICKLE_KEY).unwrap();
    assert_eq!(restored.identity_keys().curve25519, keys.curve25519);
}

#[test]
fn megolm_fan_out_with_replay_index() {
    let mut sender = OutboundGroupSession::new();
    let key_at_start = sender.session_key();
    let c0 = sender.encrypt(b"zero");
    let c1 = sender.encrypt(b"one");

    let mut early = InboundGroup::new(&key_at_start).unwrap();
    assert_eq!(early.session_id(), sender.session_id());
    let p1 = early.decrypt(&c1).unwrap();
    assert_eq!((p1.plaintext.as_slice(), p1.index), (b"one".as_slice(), 1));
    assert_eq!(early.decrypt(&c0).unwrap().index, 0);

    // Someone who joins later gets the ratchet at index 2 and cannot read earlier.
    let mut late = InboundGroup::new(&sender.session_key()).unwrap();
    assert_eq!(late.first_known_index(), 2);
    assert!(late.decrypt(&c1).is_err());
    let c2 = sender.encrypt(b"two");
    assert_eq!(late.decrypt(&c2).unwrap().index, 2);

    let restored = InboundGroup::from_pickle(&late.pickle(PICKLE_KEY).unwrap(), PICKLE_KEY).unwrap();
    assert_eq!(restored.first_known_index(), 2);
}

#[test]
fn mls_group_lifecycle() {
    let alice = MlsClient::new("alice@ams").unwrap();
    let bob = MlsClient::new("bob@ams").unwrap();
    let carol = MlsClient::new("carol@ams").unwrap();
    let gid = "storm-chasers";
    let all = [alice.leaf(), bob.leaf(), carol.leaf()];

    alice.create_group(gid).unwrap();
    assert_eq!(alice.group_ciphersuite(gid).unwrap(), ams_core::mls::CIPHERSUITE_NAME, "new groups use the hybrid ML-KEM + X25519 suite");
    assert_eq!(alice.key_package_ciphersuite(&bob.key_package().unwrap()).unwrap(), ams_core::mls::CIPHERSUITE_NAME);
    assert_eq!(alice.epoch(gid).unwrap(), 0);

    // Alice adds Bob: commit for existing members, welcome for Bob.
    let out = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    assert_eq!(bob.join_from_welcome(out.welcome.as_deref().unwrap(), |_| Ok(all.to_vec())).unwrap().group_id, gid);
    assert_eq!(alice.epoch(gid).unwrap(), 1);
    assert_eq!(bob.epoch(gid).unwrap(), 1);

    // Application messages both ways.
    let ct = alice.encrypt(gid, b"welcome bob").unwrap();
    let got = bob.process(gid, &ct, &all).unwrap();
    assert_eq!(got.kind, "message");
    assert_eq!(got.plaintext.unwrap(), b"welcome bob");
    assert_eq!(got.sender.as_deref(), Some("alice@ams"));

    let ct = bob.encrypt(gid, b"thanks").unwrap();
    assert_eq!(alice.process(gid, &ct, &all).unwrap().plaintext.unwrap(), b"thanks");

    // Replay is refused by the secret tree.
    assert!(alice.process(gid, &ct, &all).is_err());

    // Bob adds Carol; Alice applies the commit.
    let out = bob.add_members(gid, &[carol.key_package().unwrap()]).unwrap();
    bob.merge_pending_commit(gid).unwrap();
    assert_eq!(alice.process(gid, &out.commit, &all).unwrap().kind, "commit");
    carol.join_from_welcome(out.welcome.as_deref().unwrap(), |_| Ok(all.to_vec())).unwrap();
    assert_eq!(alice.epoch(gid).unwrap(), 2);
    assert_eq!(alice.members(gid).unwrap().len(), 3);

    // Carol reads what comes after she joined.
    let ct = alice.encrypt(gid, b"three of us").unwrap();
    assert_eq!(carol.process(gid, &ct, &all).unwrap().plaintext.unwrap(), b"three of us");
    assert_eq!(bob.process(gid, &ct, &all).unwrap().plaintext.unwrap(), b"three of us");

    // Alice removes Bob. Bob's state is left behind at the old epoch.
    let bob_index = alice.members(gid).unwrap().iter().find(|m| m.identity == "bob@ams").unwrap().index;
    let out = alice.remove_members(gid, &[bob_index]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    assert_eq!(carol.process(gid, &out.commit, &all).unwrap().kind, "commit");
    assert_eq!(alice.epoch(gid).unwrap(), 3);
    assert_eq!(alice.members(gid).unwrap().len(), 2);

    let ct = carol.encrypt(gid, b"bob is gone").unwrap();
    assert_eq!(alice.process(gid, &ct, &all).unwrap().plaintext.unwrap(), b"bob is gone");
    // To bob, who never saw the removal, the message is from an epoch he has not reached.
    let out = bob.process(gid, &ct, &all).unwrap();
    assert_eq!(out.kind, "ahead", "a removed member cannot read the new epoch");
    assert!(out.plaintext.is_none());

    // Post-compromise: Carol's self-update rotates her leaf; exported secrets change.
    let before = alice.export_secret(gid, "ams test", 32).unwrap();
    let out = carol.self_update(gid).unwrap();
    carol.merge_pending_commit(gid).unwrap();
    alice.process(gid, &out.commit, &all).unwrap();
    let after = alice.export_secret(gid, "ams test", 32).unwrap();
    assert_ne!(before, after);
    assert_eq!(after, carol.export_secret(gid, "ams test", 32).unwrap());

    // Snapshot and restore the whole client.
    let bytes = alice.snapshot().unwrap();
    let alice2 = MlsClient::from_snapshot(&bytes).unwrap();
    assert_eq!(alice2.epoch(gid).unwrap(), 4);
    let ct = alice2.encrypt(gid, b"from restored state").unwrap();
    assert_eq!(carol.process(gid, &ct, &all).unwrap().plaintext.unwrap(), b"from restored state");
}

/// The client keeps groups in memory between calls. The key store must still hold
/// every change by the time a call returns, or a snapshot taken then would bring back
/// used message keys (and a restored client could encrypt under a generation it had
/// already used, or decrypt a message twice).
#[test]
fn mls_snapshots_see_every_change_made_through_cached_groups() {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    let gid = "cached";
    alice.create_group(gid).unwrap();
    let out = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    bob.join_from_welcome(out.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();

    // Sender: three messages through the cached group, then a restored copy sends a
    // fourth. Bob accepts all four only if the copy continued the ratchet.
    let sent: Vec<String> = (0..3).map(|i| alice.encrypt(gid, format!("m{i}").as_bytes()).unwrap()).collect();
    let restored = MlsClient::from_snapshot(&alice.snapshot().unwrap()).unwrap();
    let fourth = restored.encrypt(gid, b"m3").unwrap();

    // Receiver: the first message through the cached group, then a restored copy must
    // refuse it (its key is gone from the store) and read the rest.
    assert_eq!(bob.process(gid, &sent[0], &[alice.leaf()]).unwrap().plaintext.unwrap(), b"m0");
    let bob2 = MlsClient::from_snapshot(&bob.snapshot().unwrap()).unwrap();
    assert!(bob2.process(gid, &sent[0], &[alice.leaf()]).is_err(), "a used message key came back from the snapshot");
    assert_eq!(bob2.process(gid, &sent[1], &[alice.leaf()]).unwrap().plaintext.unwrap(), b"m1");

    // A failed call drops the cached copy; the next call reads the store and goes on.
    assert!(bob.process(gid, "not even base64!", &[]).is_err());
    assert!(bob.process(gid, &out.commit, &[]).is_err(), "an old commit is refused");
    assert_eq!(bob.process(gid, &sent[1], &[alice.leaf()]).unwrap().plaintext.unwrap(), b"m1");
    assert_eq!(bob.process(gid, &sent[2], &[alice.leaf()]).unwrap().plaintext.unwrap(), b"m2");
    assert_eq!(bob.process(gid, &fourth, &[alice.leaf()]).unwrap().plaintext.unwrap(), b"m3");

    // A commit moves the cached group and the store together.
    let upd = bob.self_update(gid).unwrap();
    bob.merge_pending_commit(gid).unwrap();
    assert_eq!(alice.process(gid, &upd.commit, &[alice.leaf(), bob.leaf()]).unwrap().kind, "commit");
    let alice2 = MlsClient::from_snapshot(&alice.snapshot().unwrap()).unwrap();
    assert_eq!(alice2.epoch(gid).unwrap(), 2);
    assert_eq!(alice2.export_secret(gid, "t", 32).unwrap(), bob.export_secret(gid, "t", 32).unwrap());

    // Nothing can replace a group behind the cache's back: creating one under an id
    // the client already holds is refused, and the cached group is unchanged.
    assert!(alice.create_group(gid).is_err());
    assert_eq!(alice.epoch(gid).unwrap(), 2);
    assert_eq!(alice.members(gid).unwrap().len(), 2);
}

#[test]
fn mls_rejects_commit_from_a_non_member() {
    let alice = MlsClient::new("alice@ams").unwrap();
    let bob = MlsClient::new("bob@ams").unwrap();
    let mallory = MlsClient::new("mallory@ams").unwrap();
    let gid = "private";

    alice.create_group(gid).unwrap();
    let out = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    bob.join_from_welcome(out.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();

    // Mallory forges a group of the same id and tries to push a commit into it.
    mallory.create_group(gid).unwrap();
    let forged = mallory.add_members(gid, &[MlsClient::new("eve@ams").unwrap().key_package().unwrap()]).unwrap();
    assert!(bob.process(gid, &forged.commit, &[mallory.leaf()]).is_err());
    assert!(bob.process(gid, "not even base64!", &[]).is_err());
    assert_eq!(bob.epoch(gid).unwrap(), 1);
}

#[test]
fn key_package_info_reports_the_signed_identity_and_key() {
    let alice = MlsClient::new("alice/dev-a").unwrap();
    let bob = MlsClient::new("bob/dev-b").unwrap();
    let kp = bob.key_package().unwrap();
    let info = alice.key_package_info(&kp).unwrap();
    assert_eq!(info.identity, "bob/dev-b");
    assert_eq!(info.signature_key, bob.signature_public_key());
    assert_eq!(info.ciphersuite, ams_core::mls::CIPHERSUITE_NAME);

    // Any flipped byte must make the package unreadable or its signature invalid.
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD.decode(&kp).unwrap();
    for i in [raw.len() / 3, raw.len() / 2, raw.len() - 10] {
        let mut bad = raw.clone();
        bad[i] ^= 0x01;
        let bad = base64::engine::general_purpose::STANDARD.encode(bad);
        assert!(alice.key_package_info(&bad).is_err(), "a package altered at byte {i} was accepted");
    }
}

#[test]
fn mls_groups_can_be_created_on_any_supported_ciphersuite() {
    use ams_core::mls::{ciphersuite_by_name, SUPPORTED_CIPHERSUITES};
    for (name, suite) in SUPPORTED_CIPHERSUITES {
        assert_eq!(ciphersuite_by_name(name).unwrap(), suite);
        let alice = MlsClient::new("alice/a").unwrap();
        let bob = MlsClient::new("bob/b").unwrap();
        let kp = bob.key_package_for(suite).unwrap();
        assert_eq!(alice.key_package_ciphersuite(&kp).unwrap(), name, "package names its suite");
        alice.create_group_with("g", suite).unwrap();
        let add = alice.add_members("g", &[kp]).unwrap();
        alice.merge_pending_commit("g").unwrap();
        bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();
        assert_eq!(alice.group_ciphersuite("g").unwrap(), name);
        assert_eq!(bob.group_ciphersuite("g").unwrap(), name);
        let ct = alice.encrypt("g", b"hi").unwrap();
        let out = bob.process("g", &ct, &[alice.leaf()]).unwrap();
        assert_eq!(out.plaintext.as_deref(), Some(&b"hi"[..]), "message round-trips on {name}");
    }
    assert!(ciphersuite_by_name("MLS_NOPE").is_err());
}

/// Internal review finding 2: a member could add a leaf with any credential. Mallory is
/// a member; she adds a leaf that calls itself `bob/phone` but carries her own key.
/// Alice's client admits only the leaves her caller vouched for, so the commit is refused,
/// her group is untouched, and the same commit goes through once it is admitted.
#[test]
fn mls_refuses_a_commit_that_adds_an_unadmitted_leaf() {
    let alice = MlsClient::new("alice/a").unwrap();
    let mallory = MlsClient::new("mallory/m").unwrap();
    let impostor = MlsClient::new("bob/phone").unwrap();
    let gid = "g";
    alice.create_group(gid).unwrap();
    let add = alice.add_members(gid, &[mallory.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    mallory.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();

    let evil = mallory.add_members(gid, &[impostor.key_package().unwrap()]).unwrap();
    mallory.merge_pending_commit(gid).unwrap();
    let store = |c: &MlsClient| serde_json::from_slice::<serde_json::Value>(&c.snapshot().unwrap()).unwrap();
    let before = store(&alice);

    let out = alice.process(gid, &evil.commit, &[alice.leaf(), mallory.leaf()]).unwrap();
    assert_eq!(out.kind, "refused");
    assert_eq!(out.refused, vec![impostor.leaf()], "names the leaf it would not admit");
    assert_eq!(alice.epoch(gid).unwrap(), 1, "nothing was merged");
    assert_eq!(alice.members(gid).unwrap().len(), 2);
    assert_eq!(store(&alice), before, "the store is exactly as it was");

    // Retrying the same commit with the leaf admitted merges it, which shows the
    // rollback left the handshake keys in place.
    let out = alice.process(gid, &evil.commit, &[alice.leaf(), mallory.leaf(), impostor.leaf()]).unwrap();
    assert_eq!(out.kind, "commit");
    assert_eq!(alice.epoch(gid).unwrap(), 2);
}

/// The committer's update-path leaf is checked like an added leaf, so a device that is
/// no longer admitted (revoked, say) cannot keep committing, and no committer can put
/// a different credential in its own leaf.
#[test]
fn mls_refuses_a_path_update_that_is_not_admitted() {
    let alice = MlsClient::new("alice/a").unwrap();
    let mallory = MlsClient::new("mallory/m").unwrap();
    let gid = "g";
    alice.create_group(gid).unwrap();
    let add = alice.add_members(gid, &[mallory.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    mallory.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();

    let update = mallory.self_update(gid).unwrap();
    mallory.merge_pending_commit(gid).unwrap();
    // Her own leaf is admitted: an ordinary self-update goes through.
    assert_eq!(alice.process(gid, &update.commit, &[mallory.leaf()]).unwrap().kind, "commit");
    let update = mallory.self_update(gid).unwrap();
    mallory.merge_pending_commit(gid).unwrap();
    // Without her leaf admitted (for example, her device was revoked), it does not.
    let out = alice.process(gid, &update.commit, &[alice.leaf()]).unwrap();
    assert_eq!(out.kind, "refused");
    assert_eq!(out.refused, vec![mallory.leaf()]);
}

#[test]
fn mls_reports_messages_from_epochs_it_has_not_reached_or_no_longer_holds() {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    let gid = "g";
    alice.create_group(gid).unwrap();
    let add = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();
    let all = [alice.leaf(), bob.leaf()];

    // A commit bob has not seen, then a message in the epoch it starts.
    let first = alice.self_update(gid).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    let ahead = alice.encrypt(gid, b"next epoch").unwrap();
    let out = bob.process(gid, &ahead, &[]).unwrap();
    assert_eq!(out.kind, "ahead");
    assert_eq!(bob.epoch(gid).unwrap(), 1, "nothing changed");

    // Once the commit is merged, the same message decrypts.
    assert_eq!(bob.process(gid, &first.commit, &all).unwrap().kind, "commit");
    let out = bob.process(gid, &ahead, &all).unwrap();
    assert_eq!(out.kind, "message");
    assert_eq!(out.plaintext.as_deref(), Some(&b"next epoch"[..]));

    // The commit again, now behind: an error, so the caller decides whether it applied it.
    assert!(bob.process(gid, &first.commit, &all).is_err());

    // A message from before carol joined is from an epoch she never had keys for.
    let carol = MlsClient::new("carol/c").unwrap();
    let before = alice.encrypt(gid, b"before carol").unwrap();
    let add = alice.add_members(gid, &[carol.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    carol.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf(), bob.leaf()])).unwrap();
    assert_eq!(carol.process(gid, &before, &[]).unwrap().kind, "past");

    // A message of another group is still an error, not "past".
    alice.create_group("other").unwrap();
    let elsewhere = alice.encrypt("other", b"x").unwrap();
    assert!(bob.process(gid, &elsewhere, &[]).is_err());
}
