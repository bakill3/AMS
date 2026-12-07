use super::*;

/// Proposals sent on their own are not kept. If they were, Alice's next self-update
/// would commit Bob's Add proposal and put a leaf nobody vouched for in the tree.
#[test]
fn standalone_proposals_are_not_kept() {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    let gid = "g";
    alice.create_group(gid).unwrap();
    let add = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();

    let stranger = MlsClient::new("carol/x").unwrap();
    let msg = MlsMessageIn::tls_deserialize_exact(unb64(&stranger.key_package().unwrap()).unwrap()).unwrap();
    let MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else { panic!("not a key package") };
    let kp = kp.validate(bob.provider.crypto(), ProtocolVersion::Mls10).unwrap();
    let mut group = bob.group(gid).unwrap();
    let (proposal, _) = group.propose_add_member(&bob.provider, &bob.signer, &kp).unwrap();
    let proposal = b64(&proposal.tls_serialize_detached().unwrap());

    assert_eq!(alice.process(gid, &proposal, &[]).unwrap().kind, "proposal");
    let update = alice.self_update(gid).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    assert_eq!(alice.members(gid).unwrap().len(), 2, "the proposal was not committed");
    assert!(update.welcome.is_none());
}

const UID: &str = "00112233445566778899aabbccddeeff";

/// alice and bob in a group bound to UID on "a.example", bob joined from the welcome.
fn bound_pair(gid: &str) -> (MlsClient, MlsClient) {
    let alice = MlsClient::new("alice/a").unwrap();
    let bob = MlsClient::new("bob/b").unwrap();
    alice.create_bound_group(gid, CIPHERSUITE, &Binding::new(UID, "a.example").unwrap()).unwrap();
    let add = alice.add_members(gid, &[bob.key_package().unwrap()]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    bob.join_from_welcome(add.welcome.as_deref().unwrap(), |_| Ok(vec![alice.leaf()])).unwrap();
    (alice, bob)
}

/// Bob commits a GroupContextExtensions proposal setting `extensions`; alice processes it.
fn commit_extensions(alice: &MlsClient, bob: &MlsClient, gid: &str, extensions: Vec<Extension>) -> Processed {
    let mut group = bob.group(gid).unwrap();
    let (commit, _, _) =
        group.update_group_context_extensions(&bob.provider, Extensions::from_vec(extensions).unwrap(), &bob.signer).unwrap();
    // Bob's own new leaf is admitted, so only the binding check can refuse it.
    let bob_leaf = Leaf { identity: "bob/b".into(), signature_key: bob.signature_public_key() };
    alice.process(gid, &b64(&commit.tls_serialize_detached().unwrap()), &[bob_leaf]).unwrap()
}

/// OpenMLS lets any member replace the group context extensions. A commit that would
/// rewrite or drop the binding is refused and leaves the group as it was.
#[test]
fn a_commit_changing_the_binding_is_refused() {
    let gid = "g";
    let (alice, bob) = bound_pair(gid);
    let epoch = alice.epoch(gid).unwrap();
    let required =
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(BINDING_EXTENSION)], &[], &[]));
    let other = Binding::new("ffeeddccbbaa99887766554433221100", "a.example").unwrap();

    let out = commit_extensions(&alice, &bob, gid, vec![required.clone(), other.extension()]);
    assert_eq!(out.kind, "refused");
    assert!(out.problem.unwrap().contains("bound to"));
    assert_eq!(alice.epoch(gid).unwrap(), epoch, "the commit was not merged");
    assert_eq!(alice.group_binding(gid).unwrap().unwrap().uid, UID);

    bob.clear_pending_commit(gid).unwrap();
    let out = commit_extensions(&alice, &bob, gid, vec![required]);
    assert_eq!(out.kind, "refused", "dropping the binding is refused too");
    assert_eq!(alice.group_binding(gid).unwrap().unwrap().uid, UID);

    // Staging the refused commits must not have cost alice the epoch's secrets.
    bob.clear_pending_commit(gid).unwrap();
    let ct = bob.encrypt(gid, b"still here").unwrap();
    let out = alice.process(gid, &ct, &[bob.leaf()]).unwrap();
    assert_eq!(out.plaintext.as_deref(), Some(&b"still here"[..]));
}

/// A commit that keeps the binding as it is goes through.
#[test]
fn a_commit_keeping_the_binding_is_applied() {
    let gid = "g";
    let (alice, bob) = bound_pair(gid);
    let required =
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(BINDING_EXTENSION)], &[], &[]));
    let same = Binding::new(UID, "a.example").unwrap();
    let out = commit_extensions(&alice, &bob, gid, vec![required, same.extension()]);
    assert_eq!(out.kind, "commit");
    assert_eq!(alice.group_binding(gid).unwrap(), Some(same));
}

/// A key package from a client that predates the binding has default capabilities. It
/// can still join groups without a binding, but OpenMLS will not add it to a bound one.
#[test]
fn a_key_package_without_the_extension_fits_only_unbound_groups() {
    let alice = MlsClient::new("alice/a").unwrap();
    let old = MlsClient::new("old/o").unwrap();
    let bundle = KeyPackage::builder().build(CIPHERSUITE, &old.provider, &old.signer, old.credential()).unwrap();
    let package = b64(&MlsMessageOut::from(bundle.key_package().clone()).tls_serialize_detached().unwrap());
    assert!(!alice.key_package_info(&package).unwrap().binds);
    assert!(alice.key_package_info(&old.key_package().unwrap()).unwrap().binds);

    alice.create_bound_group("bound", CIPHERSUITE, &Binding::new(UID, "").unwrap()).unwrap();
    assert!(alice.add_members("bound", std::slice::from_ref(&package)).is_err());
    alice.create_group("legacy").unwrap();
    assert!(alice.add_members("legacy", &[package]).is_ok());
}

/// An extension of the binding's type that does not decode is an error, never "unbound".
#[test]
fn a_malformed_binding_is_an_error() {
    let alice = MlsClient::new("alice/a").unwrap();
    let required = RequiredCapabilitiesExtension::new(&[ExtensionType::Unknown(BINDING_EXTENSION)], &[], &[]);
    let garbage = Extension::Unknown(BINDING_EXTENSION, UnknownExtension(vec![1, 2, 3]));
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .with_group_context_extensions(Extensions::from_vec(vec![Extension::RequiredCapabilities(required), garbage]).unwrap())
        .build();
    MlsGroup::new_with_group_id(&alice.provider, &alice.signer, &config, GroupId::from_slice(b"g"), alice.credential()).unwrap();
    assert!(alice.group_binding("g").is_err());
}
