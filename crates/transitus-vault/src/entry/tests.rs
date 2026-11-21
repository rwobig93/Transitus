use super::*;

fn round_trip(kind: EntryKind) -> EntryKind {
    let dek = Dek::generate().expect("dek");
    let entry = VaultEntry::new(kind);
    let record = XChaChaEntryCipher.encrypt(&dek, &entry).expect("encrypt");
    XChaChaEntryCipher
        .decrypt(&dek, &record)
        .expect("decrypt")
        .kind
}

#[test]
fn every_entry_kind_round_trips() {
    match round_trip(EntryKind::Password(Secret::new("pässword".into()))) {
        EntryKind::Password(p) => assert_eq!(p.expose_secret(), "pässword"),
        other => panic!("wrong kind: {other:?}"),
    }
    for passphrase in [None, Some("phrase")] {
        let kind = EntryKind::SshKey {
            private_key: Secret::new(vec![0, 1, 2, 255]),
            passphrase: passphrase.map(|p| Secret::new(p.to_owned())),
        };
        match round_trip(kind) {
            EntryKind::SshKey {
                private_key,
                passphrase: got,
            } => {
                assert_eq!(private_key.expose_secret(), &[0, 1, 2, 255]);
                assert_eq!(got.as_ref().map(|p| p.expose_secret().as_str()), passphrase);
            }
            other => panic!("wrong kind: {other:?}"),
        }
    }
    match round_trip(EntryKind::KeyFileRef(PathBuf::from(
        "/home/u/.ssh/id_ed25519",
    ))) {
        EntryKind::KeyFileRef(p) => assert_eq!(p, PathBuf::from("/home/u/.ssh/id_ed25519")),
        other => panic!("wrong kind: {other:?}"),
    }
}

#[test]
fn ciphertext_moved_to_another_id_is_rejected() {
    let dek = Dek::generate().expect("dek");
    let a = XChaChaEntryCipher
        .encrypt(
            &dek,
            &VaultEntry::new(EntryKind::Password(Secret::new("a".into()))),
        )
        .expect("encrypt");
    let mut swapped = a.clone();
    swapped.id = CredentialRef::random();

    assert!(matches!(
        XChaChaEntryCipher.decrypt(&dek, &swapped),
        Err(VaultError::EntryIdMismatch)
    ));
}

/// Moving a ciphertext to another id together with a re-encoded header for that id (same
/// nonce, so every field check passes) must fail: only the AAD binding catches it.
#[test]
fn ciphertext_rebound_to_another_id_with_a_forged_header_is_rejected() {
    let dek = Dek::generate().expect("dek");
    let a = XChaChaEntryCipher
        .encrypt(
            &dek,
            &VaultEntry::new(EntryKind::Password(Secret::new("a".into()))),
        )
        .expect("encrypt");
    let target = CredentialRef::random();
    let mut forged = a.clone();
    forged.id = target;
    let header = Header {
        subject: target.0,
        ..forged.sealed.header().expect("header")
    };
    *forged.sealed_mut().raw_header_mut() = header.to_bytes();

    assert!(matches!(
        XChaChaEntryCipher.decrypt(&dek, &forged),
        Err(VaultError::Decrypt)
    ));
}

fn labelled(dek: &Dek) -> EntryRecord {
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("a".into())))
        .with_label("prod bastion")
        .expect("label");
    XChaChaEntryCipher.encrypt(dek, &entry).expect("encrypt")
}

#[test]
fn a_label_opens_only_with_the_dek_it_was_sealed_under() {
    let dek = Dek::generate().expect("dek");
    let record = labelled(&dek);

    assert_eq!(
        XChaChaEntryCipher
            .decrypt_label(&dek, &record)
            .expect("label")
            .as_deref(),
        Some("prod bastion")
    );
    assert_eq!(
        XChaChaEntryCipher
            .decrypt(&dek, &record)
            .expect("decrypt")
            .label
            .as_deref(),
        Some("prod bastion")
    );
    let other = Dek::generate().expect("dek");
    assert!(matches!(
        XChaChaEntryCipher.decrypt_label(&other, &record),
        Err(VaultError::Decrypt)
    ));
    assert!(matches!(
        XChaChaEntryCipher.decrypt(&other, &record),
        Err(VaultError::Decrypt)
    ));
}

#[test]
fn tampering_any_label_header_byte_drops_the_label_but_not_the_entry() {
    let dek = Dek::generate().expect("dek");
    let record = labelled(&dek);
    let header_len = record
        .clone()
        .label_mut()
        .expect("label")
        .raw_header_mut()
        .len();

    for position in 0..header_len {
        let mut tampered = record.clone();
        tampered.label_mut().expect("label").raw_header_mut()[position] ^= 1;
        assert!(
            XChaChaEntryCipher.decrypt_label(&dek, &tampered).is_err(),
            "byte {position} was not detected"
        );
        let entry = XChaChaEntryCipher
            .decrypt(&dek, &tampered)
            .expect("the secret still opens");
        assert!(matches!(entry.kind, EntryKind::Password(_)));
        assert_eq!(entry.label, None);
    }
}

/// The two blobs are sealed under different purposes, so neither stands in for the other.
#[test]
fn the_label_and_secret_blobs_cannot_be_swapped() {
    let dek = Dek::generate().expect("dek");
    let record = labelled(&dek);
    let mut swapped = record.clone();
    let label = swapped.label_mut().expect("label").clone();
    let secret = std::mem::replace(swapped.sealed_mut(), label);
    *swapped.label_mut().expect("label") = secret;

    assert!(XChaChaEntryCipher.decrypt(&dek, &swapped).is_err());
    assert!(XChaChaEntryCipher.decrypt_label(&dek, &swapped).is_err());
}

#[test]
fn debug_output_never_contains_secrets() {
    let entry = VaultEntry::new(EntryKind::SshKey {
        private_key: Secret::new(b"PRIVATE-KEY-SENTINEL".to_vec()),
        passphrase: Some(Secret::new("PASSPHRASE-SENTINEL".into())),
    })
    .with_username("USERNAME-SENTINEL")
    .expect("username");
    let debug = format!("{entry:?}");
    assert!(!debug.contains("SENTINEL"));
    let summary = EntrySummary {
        id: entry.id,
        label: Some("LABEL-SENTINEL".into()),
        username: Some("USERNAME-SENTINEL".into()),
        tags: vec!["TAG-SENTINEL".into()],
        host: Some("HOST-SENTINEL".into()),
        fields: vec![CustomField::new("site", "VALUE-SENTINEL")],
        source: Some(SourceId(Uuid::new_v4())),
    };
    assert!(!format!("{summary:?}").contains("SENTINEL"));
    assert!(!format!("{:?}", summary.fields).contains("SENTINEL"));
    let link = LinkEntry::new(sample_link())
        .with_username("USERNAME-SENTINEL")
        .expect("username");
    assert!(!format!("{link:?}").contains("SENTINEL"));
}

fn sample_link() -> ExternalLink {
    ExternalLink {
        source: SourceId(Uuid::new_v4()),
        item: Uuid::new_v4(),
        expects: ExternalKind::Password,
    }
}

#[test]
fn a_link_round_trips_and_its_secret_blob_is_only_the_link_tag() {
    let dek = Dek::generate().expect("dek");
    let link = LinkEntry::new(sample_link())
        .with_label("from keepass")
        .expect("label")
        .with_username("alice")
        .expect("username")
        .with_tags(["lab"])
        .expect("tags");
    let record = XChaChaEntryCipher.encrypt_link(&dek, &link).expect("seal");
    assert!(record.is_link());
    assert_eq!(record.stored_version(), 3);

    let opened = XChaChaEntryCipher
        .decrypt_link(&dek, &record)
        .expect("open");
    assert_eq!(opened.id, link.id);
    assert_eq!(opened.link, link.link);
    assert_eq!(opened.label.as_deref(), Some("from keepass"));
    assert_eq!(
        opened.username.as_ref().map(|u| u.expose_secret().as_str()),
        Some("alice")
    );
    assert_eq!(opened.tags, ["lab"]);
    assert_eq!(
        XChaChaEntryCipher
            .decrypt_external(&dek, &record)
            .expect("link"),
        Some(link.link)
    );

    let header = record.sealed.header().expect("header");
    let payload = record.sealed.open(&header, dek.key()).expect("secret blob");
    assert_eq!(payload.as_slice(), [TAG_EXTERNAL, 0, 0, 0, 0]);
    assert!(matches!(
        XChaChaEntryCipher.decrypt(&dek, &record),
        Err(VaultError::ExternalEntry(id)) if id == link.id
    ));
}

/// A link stripped of its `external` blob reads as a malformed entry, never as a secret.
#[test]
fn a_link_without_its_link_blob_is_never_a_secret() {
    let dek = Dek::generate().expect("dek");
    let mut record = XChaChaEntryCipher
        .encrypt_link(&dek, &LinkEntry::new(sample_link()))
        .expect("seal");
    *record.external_mut() = None;

    assert!(matches!(
        XChaChaEntryCipher.decrypt(&dek, &record),
        Err(VaultError::MalformedEntry(_))
    ));
    assert!(XChaChaEntryCipher.decrypt_link(&dek, &record).is_err());
}

/// The link blob opens only as its own entry's link, never as another blob.
#[test]
fn the_link_blob_cannot_be_swapped_or_moved() {
    let dek = Dek::generate().expect("dek");
    let link = LinkEntry::new(sample_link())
        .with_label("named")
        .expect("label");
    let record = XChaChaEntryCipher.encrypt_link(&dek, &link).expect("seal");

    let mut swapped = record.clone();
    let label = swapped.label_mut().expect("label").clone();
    *swapped.external_mut() = Some(label);
    assert!(XChaChaEntryCipher.decrypt_external(&dek, &swapped).is_err());
    assert!(XChaChaEntryCipher.decrypt_link(&dek, &swapped).is_err());

    let other = XChaChaEntryCipher
        .encrypt_link(&dek, &LinkEntry::new(sample_link()))
        .expect("seal");
    let mut moved = other.clone();
    moved.external.clone_from(&record.external);
    assert!(matches!(
        XChaChaEntryCipher.decrypt_external(&dek, &moved),
        Err(VaultError::EntryIdMismatch)
    ));
}

#[test]
fn malformed_link_blobs_are_errors_not_panics() {
    let link = sample_link();
    let good = link.to_bytes();
    assert_eq!(ExternalLink::from_bytes(&good).expect("parse"), link);
    let mut long = good.to_vec();
    long.push(0);
    let mut format = good.to_vec();
    format[0] = 2;
    let mut kind = good.to_vec();
    kind[ExternalLink::LEN - 1] = 9;
    for bad in [&[][..], &good[..10], &long, &format, &kind] {
        assert!(matches!(
            ExternalLink::from_bytes(bad),
            Err(VaultError::MalformedEntry(_))
        ));
    }
    for bad in [&[TAG_EXTERNAL][..], &[TAG_EXTERNAL, 0, 0, 0, 1, 7]] {
        assert!(matches!(decode(bad), Err(VaultError::MalformedEntry(_))));
    }
}

/// The label and username blobs are sealed under different purposes, so neither opens
/// as the other, and a username moved to another entry does not open there.
#[test]
fn a_username_blob_opens_only_as_its_own_entry_username() {
    let dek = Dek::generate().expect("dek");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("a".into())))
        .with_label("name")
        .expect("label")
        .with_username("alice")
        .expect("username");
    let record = XChaChaEntryCipher.encrypt(&dek, &entry).expect("encrypt");
    assert_eq!(
        XChaChaEntryCipher
            .decrypt_username(&dek, &record)
            .expect("username")
            .as_deref(),
        Some("alice")
    );

    let mut swapped = record.clone();
    let label = swapped.label_mut().expect("label").clone();
    let username = std::mem::replace(swapped.username_mut().expect("username"), label);
    *swapped.label_mut().expect("label") = username;
    assert!(XChaChaEntryCipher.decrypt_username(&dek, &swapped).is_err());
    assert!(XChaChaEntryCipher.decrypt_label(&dek, &swapped).is_err());

    let mut forged = record.clone();
    let header = Header {
        purpose: Purpose::EntryLabel,
        ..forged
            .username_mut()
            .expect("username")
            .header()
            .expect("header")
    };
    *forged.username_mut().expect("username").raw_header_mut() = header.to_bytes();
    *forged.label_mut().expect("label") = forged.username_mut().expect("username").clone();
    assert!(matches!(
        XChaChaEntryCipher.decrypt_label(&dek, &forged),
        Err(VaultError::Decrypt)
    ));

    let other = VaultEntry::new(EntryKind::Password(Secret::new("b".into())));
    let mut recipient = XChaChaEntryCipher.encrypt(&dek, &other).expect("encrypt");
    recipient.username = record.username.clone();
    assert!(matches!(
        XChaChaEntryCipher.decrypt_username(&dek, &recipient),
        Err(VaultError::EntryIdMismatch)
    ));
    let opened = XChaChaEntryCipher
        .decrypt(&dek, &recipient)
        .expect("the secret still opens");
    assert!(opened.username.is_none());
}

#[test]
fn malformed_custom_field_blobs_are_errors_not_panics() {
    let fields = [CustomField::new("a", "1"), CustomField::new("b", "")];
    let good = EntryFields::to_bytes(&fields).expect("encode");
    assert_eq!(EntryFields::from_bytes(&good).expect("decode"), fields);
    let mut long = good.to_vec();
    long.push(0);
    let mut format = good.to_vec();
    format[0] = 2;
    let mut count = good.to_vec();
    count[1] = 3;
    for bad in [&[][..], &good[..good.len() - 1], &long, &format, &count] {
        assert!(matches!(
            EntryFields::from_bytes(bad),
            Err(VaultError::MalformedEntry(_))
        ));
    }
}

#[test]
fn malformed_payloads_are_errors_not_panics() {
    for bad in [
        &[][..],
        &[9],
        &[TAG_PASSWORD, 0, 0, 0, 5, b'a'],
        &[TAG_SSH_KEY, 0, 0, 0, 0, 7],
    ] {
        assert!(matches!(decode(bad), Err(VaultError::MalformedEntry(_))));
    }
}
