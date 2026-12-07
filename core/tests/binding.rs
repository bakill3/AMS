// Conversation binding in the MLS GroupContext (review finding 7). The device that
// creates a conversation binds its group to a random conversation uid and the origin
// host; joiners read the binding back after processing the Welcome and compare it with
// the conversation record (public/assets/group-pins.js).
use ams_core::mls::{ciphersuite_by_name, Binding, Leaf, MlsClient};

const UID_A: &str = "0123456789abcdef0123456789abcdef";
const UID_B: &str = "fedcba9876543210fedcba9876543210";

fn suite() -> openmls::prelude::Ciphersuite {
    ciphersuite_by_name(ams_core::mls::CIPHERSUITE_NAME).unwrap()
}

fn join(creator: &MlsClient, joiner: &MlsClient, gid: &str) -> String {
    let add = creator.add_members(gid, &[joiner.key_package().unwrap()]).unwrap();
    creator.merge_pending_commit(gid).unwrap();
    joiner.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![creator.leaf()])).unwrap().group_id
}

#[test]
fn the_binding_is_in_the_group_after_create_and_after_join() {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    let binding = Binding::new(UID_A, "A.Example:8443").unwrap();
    assert_eq!(binding.host, "a.example:8443", "hosts are compared in lower case");
    alice.create_bound_group("g", suite(), &binding).unwrap();
    assert_eq!(alice.group_binding("g").unwrap(), Some(binding.clone()));

    assert_eq!(join(&alice, &bob, "g"), "g");
    assert_eq!(bob.group_binding("g").unwrap(), Some(binding.clone()));

    // It stays through later epochs, commits from the joiner and a snapshot round trip.
    let update = bob.self_update("g").unwrap();
    bob.merge_pending_commit("g").unwrap();
    let bob_leaf = Leaf { identity: "bob/b".into(), signature_key: bob.signature_public_key() };
    assert_eq!(alice.process("g", &update.commit, &[bob_leaf]).unwrap().kind, "commit");
    assert_eq!(alice.group_binding("g").unwrap(), Some(binding.clone()));
    let restored = MlsClient::from_snapshot(&bob.snapshot().unwrap()).unwrap();
    assert_eq!(restored.group_binding("g").unwrap(), Some(binding));
}

#[test]
fn a_group_made_without_a_binding_reports_none() {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    alice.create_group("old").unwrap();
    join(&alice, &bob, "old");
    assert_eq!(bob.group_binding("old").unwrap(), None);
}

/// The server hands bob the Welcome of one conversation under the id of another. What
/// bob reads from the group names the conversation it was really made for.
#[test]
fn a_welcome_for_a_group_bound_to_another_conversation_is_detected() {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    alice.create_bound_group("ga", suite(), &Binding::new(UID_A, "").unwrap()).unwrap();
    alice.create_bound_group("gb", suite(), &Binding::new(UID_B, "").unwrap()).unwrap();
    let to_b = alice.add_members("gb", &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit("gb").unwrap();

    // Delivered as if it were conversation A's Welcome.
    let joined = bob.join_from_welcome(to_b.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap().group_id;
    let found = bob.group_binding(&joined).unwrap().unwrap();
    assert_eq!(found.uid, UID_B);
    assert_ne!(found.uid, UID_A, "the joiner sees that the group belongs to another conversation");
}

/// Re-keying copies the old group's binding into the new group, also onto another suite.
#[test]
fn migrating_keeps_the_binding() {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    alice.create_bound_group("old", suite(), &Binding::new(UID_A, "a.example").unwrap()).unwrap();
    join(&alice, &bob, "old");

    let classical = ciphersuite_by_name("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519").unwrap();
    let carried = alice.group_binding("old").unwrap().unwrap();
    alice.create_bound_group("new", classical, &carried).unwrap();
    let add = alice.add_members("new", &[bob.key_package_for(classical).unwrap()]).unwrap();
    alice.merge_pending_commit("new").unwrap();
    bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();

    assert_eq!(bob.group_ciphersuite("new").unwrap(), "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519");
    assert_eq!(bob.group_binding("new").unwrap(), bob.group_binding("old").unwrap());
}

#[test]
fn bindings_with_a_bad_uid_or_host_are_refused() {
    assert!(Binding::new("0123", "").is_err());
    assert!(Binding::new(&UID_A.to_uppercase(), "").is_err());
    assert!(Binding::new(UID_A, "a.example/path").is_err());
    assert!(Binding::new(UID_A, "a b").is_err());
    assert!(Binding::new(UID_A, "").is_ok());
    assert!(Binding::new(UID_A, "[::1]:8080").is_ok());
}
