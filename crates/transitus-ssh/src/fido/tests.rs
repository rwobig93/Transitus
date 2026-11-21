use super::*;

fn ed25519_sk() -> SkKey {
    let public = sk_public_key(SkAlgorithm::Ed25519, &[7u8; 32], DEFAULT_APPLICATION).unwrap();
    SkKey::new(public, vec![1, 2, 3], SK_USER_PRESENCE_REQUIRED, "test").unwrap()
}

fn auth_data(application: &str, flags: u8, counter: u32) -> Vec<u8> {
    let mut data = Sha256::digest(application.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    data
}

#[test]
fn der_signatures_convert_to_ssh_mpints() {
    // SEQUENCE { INTEGER 0x00 0x80 (positive, high bit set), INTEGER 0x01 }
    let der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01];
    let ssh = ecdsa_der_to_ssh(&der).unwrap();
    // mpint 0x80 keeps its leading zero; mpint 1 is a single byte.
    assert_eq!(ssh, [0, 0, 0, 2, 0x00, 0x80, 0, 0, 0, 1, 0x01]);
    assert!(ecdsa_der_to_ssh(&[0x30, 0x00]).is_err());
}

#[test]
fn authenticator_data_shape_is_enforced_before_the_signature() {
    let key = ed25519_sk();
    let response = |data: Vec<u8>| AssertionResponse {
        authenticator_data: data,
        signature: vec![0; 64],
    };
    let short = response(vec![0; AUTH_DATA_LEN - 1]);
    assert!(matches!(
        verify_assertion(&key, b"m", &short),
        Err(FidoError::InvalidResponse(_))
    ));
    let mut extended = auth_data(DEFAULT_APPLICATION, AUTH_DATA_USER_PRESENT, 1);
    extended.push(0xa0);
    assert!(matches!(
        verify_assertion(&key, b"m", &response(extended)),
        Err(FidoError::InvalidResponse(_))
    ));
    let flagged = auth_data(
        DEFAULT_APPLICATION,
        AUTH_DATA_USER_PRESENT | AUTH_DATA_EXTENSIONS,
        1,
    );
    assert!(matches!(
        verify_assertion(&key, b"m", &response(flagged)),
        Err(FidoError::InvalidResponse(_))
    ));
    let other_rp = auth_data("ssh:other", AUTH_DATA_USER_PRESENT, 1);
    assert_eq!(
        verify_assertion(&key, b"m", &response(other_rp)).err(),
        Some(FidoError::RelyingPartyMismatch)
    );
    let no_up = auth_data(DEFAULT_APPLICATION, 0, 1);
    assert_eq!(
        verify_assertion(&key, b"m", &response(no_up)).err(),
        Some(FidoError::UserPresenceMissing)
    );
    // Well-formed data but a garbage signature: rejected by local verification.
    let ok_shape = auth_data(DEFAULT_APPLICATION, AUTH_DATA_USER_PRESENT, 1);
    assert_eq!(
        verify_assertion(&key, b"m", &response(ok_shape)).err(),
        Some(FidoError::SignatureMismatch)
    );
}

#[test]
fn counters_must_strictly_increase_unless_unsupported() {
    let store = MemoryCounterStore::new();
    let id = [1u8; 32];
    store.check_and_record(&id, 5).unwrap();
    assert_eq!(
        store.check_and_record(&id, 5),
        Err(FidoError::CounterNotIncreasing {
            previous: 5,
            current: 5
        })
    );
    assert!(store.check_and_record(&id, 4).is_err());
    assert!(store.check_and_record(&id, 0).is_err());
    store.check_and_record(&id, 6).unwrap();
    assert_eq!(store.last(&id), Some(6));

    // An authenticator without counter support always reports zero.
    let zero = [2u8; 32];
    store.check_and_record(&zero, 0).unwrap();
    store.check_and_record(&zero, 0).unwrap();
    store.check_and_record(&zero, 3).unwrap();
    assert!(store.check_and_record(&zero, 0).is_err());
}

#[test]
fn credential_ids_bind_application_and_key_handle() {
    let key = ed25519_sk();
    let public = sk_public_key(SkAlgorithm::Ed25519, &[7u8; 32], "ssh:work").unwrap();
    let other_app = SkKey::new(public, vec![1, 2, 3], SK_USER_PRESENCE_REQUIRED, "t").unwrap();
    assert_ne!(key.credential_id(), other_app.credential_id());
    let public = sk_public_key(SkAlgorithm::Ed25519, &[7u8; 32], DEFAULT_APPLICATION).unwrap();
    let other_handle = SkKey::new(public, vec![1, 2, 4], SK_USER_PRESENCE_REQUIRED, "t").unwrap();
    assert_ne!(key.credential_id(), other_handle.credential_id());
}

#[test]
fn non_sk_keys_are_rejected() {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    assert!(!is_security_key(&key));
    assert!(matches!(
        SkKey::from_private_key(&key, "plain"),
        Err(FidoError::NotSecurityKey(_))
    ));
}

#[test]
fn debug_output_omits_key_handles() {
    let key = ed25519_sk();
    let rendered = format!("{key:?}");
    assert!(!rendered.contains("key_handle"), "{rendered}");
    assert!(rendered.contains("SkEd25519"), "{rendered}");
}
