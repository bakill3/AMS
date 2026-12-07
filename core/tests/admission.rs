// Admission of the leaves a Welcome brings and of the leaves that send (internal review 2,
// finding 1). OpenMLS checks that each leaf is signed by its own key, not that the
// credential names whoever holds that key, so a group creator can put a leaf called
// `alice/<alice's device>` with a key of her own into the tree she hands out. The caller
// says which leaves the conversation admits; the core refuses anything else.
use ams_core::mls::{Leaf, MlsClient};

fn leaf(c: &MlsClient) -> Leaf {
    c.leaf()
}

/// mallory creates `g` and adds a leaf named alice/a1 whose key she holds, plus bob.
fn forged_group() -> (MlsClient, MlsClient, MlsClient, String) {
    let mallory = MlsClient::new("mallory/m1").unwrap();
    let fake_alice = MlsClient::new("alice/a1").unwrap(); // mallory's key under alice's name
    let bob = MlsClient::new("bob/b1").unwrap();
    mallory.create_group("g").unwrap();
    let add = mallory.add_members("g", &[fake_alice.key_package().unwrap(), bob.key_package().unwrap()]).unwrap();
    mallory.merge_pending_commit("g").unwrap();
    (mallory, fake_alice, bob, add.welcome.unwrap())
}

#[test]
fn a_welcome_with_a_leaf_the_conversation_does_not_admit_leaves_no_group() {
    let (mallory, fake_alice, bob, welcome) = forged_group();
    let mut asked = None;
    let out = bob
        .join_from_welcome(&welcome, |epoch| {
            asked = Some(epoch);
            Ok(vec![leaf(&mallory)])
        })
        .unwrap();
    assert_eq!(asked, Some(1), "the caller is asked for the leaves admitted at the group's epoch");
    assert_eq!(out.group_id, "g");
    assert_eq!(out.epoch, 1);
    assert_eq!(out.refused, vec![leaf(&fake_alice)], "only the forged leaf; bob's own leaf is never judged");
    assert!(bob.epoch("g").is_err(), "nothing was stored");

    // fake_alice joins (her own leaf is not judged), and bob cannot read what she sends.
    fake_alice.join_from_welcome(&welcome, |_| Ok(vec![leaf(&mallory), leaf(&bob)])).unwrap();
    let ct = fake_alice.encrypt("g", b"hi bob, it's alice").unwrap();
    assert!(bob.process("g", &ct, &[leaf(&fake_alice)]).is_err(), "bob holds no group to read it with");
}

#[test]
fn a_refused_welcome_can_be_retried_once_the_caller_knows_more() {
    let (mallory, fake_alice, bob, welcome) = forged_group();
    let out = bob.join_from_welcome(&welcome, |_| Ok(vec![leaf(&mallory)])).unwrap();
    assert_eq!(out.refused.len(), 1);
    // Refusing restored the key package, so the same Welcome still works.
    let out = bob.join_from_welcome(&welcome, |_| Ok(vec![leaf(&mallory), leaf(&fake_alice)])).unwrap();
    assert!(out.refused.is_empty());
    assert_eq!(bob.members("g").unwrap().len(), 3);
}

#[test]
fn a_welcome_whose_tree_is_all_admitted_joins() {
    let alice = MlsClient::new("alice/a1").unwrap();
    let bob = MlsClient::new("bob/b1").unwrap();
    alice.create_group("g").unwrap();
    let add = alice.add_members("g", &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit("g").unwrap();
    let out = bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![leaf(&alice)])).unwrap();
    assert!(out.refused.is_empty());
    assert_eq!(bob.epoch("g").unwrap(), 1);
}

#[test]
fn an_error_from_the_caller_stores_nothing_and_keeps_the_key_package() {
    let alice = MlsClient::new("alice/a1").unwrap();
    let bob = MlsClient::new("bob/b1").unwrap();
    alice.create_group("g").unwrap();
    let add = alice.add_members("g", &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit("g").unwrap();
    let welcome = add.welcome.unwrap();
    assert!(bob.join_from_welcome(&welcome, |_| Err(ams_core::Error::Input("no record".into()))).is_err());
    assert!(bob.epoch("g").is_err());
    assert!(bob.join_from_welcome(&welcome, |_| Ok(vec![leaf(&alice)])).unwrap().refused.is_empty());
}

/// A leaf can be admitted when it enters the tree and not later (the log gains a second
/// identity key for its account, or the conversation stops listing a remote device). Its
/// messages are then refused without spending the message key, so the caller can try
/// again once it has looked again, and a message is never handed out with an unadmitted
/// sender.
#[test]
fn an_application_message_from_a_leaf_not_admitted_now_is_refused_and_kept() {
    let alice = MlsClient::new("alice/a1").unwrap();
    let bob = MlsClient::new("bob/b1").unwrap();
    alice.create_group("g").unwrap();
    let add = alice.add_members("g", &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit("g").unwrap();
    bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![leaf(&alice)])).unwrap();

    let ct = alice.encrypt("g", b"hello").unwrap();
    let out = bob.process("g", &ct, &[]).unwrap();
    assert_eq!(out.kind, "refused");
    assert_eq!(out.refused, vec![leaf(&alice)]);
    assert!(out.plaintext.is_none());

    // The same name with another key is not alice's leaf either.
    let impostor = Leaf { identity: "alice/a1".into(), signature_key: bob.signature_public_key() };
    assert_eq!(bob.process("g", &ct, &[impostor]).unwrap().kind, "refused");

    let out = bob.process("g", &ct, &[leaf(&alice)]).unwrap();
    assert_eq!(out.kind, "message");
    assert_eq!(out.plaintext.as_deref(), Some(&b"hello"[..]));
    assert_eq!(out.sender.as_deref(), Some("alice/a1"));
    assert_eq!(out.sender_key.as_deref(), Some(alice.signature_public_key().as_str()), "the sender's leaf key, for attribution");
}
