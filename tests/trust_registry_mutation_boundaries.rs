use aegis_zero::{
    trust_registry::{
        TrustRegistryError, TrustRegistrySnapshot, TrustRegistryVerifier,
        MAX_TRUST_ENTRIES, MAX_TRUST_SNAPSHOT_LEN,
    },
    IdentitySecretKey, SIGNATURE_LEN,
};

fn empty_snapshot_body(generation: u64) -> Vec<u8> {
    let mut body = Vec::with_capacity(49);
    body.extend_from_slice(b"AZTR");
    body.push(1);
    body.extend_from_slice(&[9; 32]);
    body.extend_from_slice(&generation.to_be_bytes());
    body.extend_from_slice(&0_u32.to_be_bytes());
    body
}

fn signed_empty_snapshot(generation: u64, admin: &IdentitySecretKey) -> Vec<u8> {
    let body = empty_snapshot_body(generation);
    let signature = admin
        .sign_trust_registry_update(&body)
        .expect("administrative signature");
    let mut envelope = body;
    envelope.extend_from_slice(&signature);
    envelope
}

#[test]
fn parser_checks_snapshot_byte_limit_strictly() {
    let mut at_limit = vec![0_u8; MAX_TRUST_SNAPSHOT_LEN];
    at_limit[..4].copy_from_slice(b"AZTR");
    at_limit[4] = 1;
    // A zero-entry snapshot has no records; trailing padding is invalid, but
    // the exact maximum size must not be rejected as oversized.
    assert!(matches!(
        TrustRegistrySnapshot::parse(&at_limit),
        Err(TrustRegistryError::InvalidLength)
    ));

    let over_limit = vec![0_u8; MAX_TRUST_SNAPSHOT_LEN + 1];
    assert!(matches!(
        TrustRegistrySnapshot::parse(&over_limit),
        Err(TrustRegistryError::SizeLimitExceeded)
    ));
}

#[test]
fn parser_checks_entry_count_limit_before_record_parsing() {
    let mut at_limit = empty_snapshot_body(1);
    at_limit[45..49].copy_from_slice(
        &u32::try_from(MAX_TRUST_ENTRIES)
            .expect("limit fits u32")
            .to_be_bytes(),
    );
    assert!(matches!(
        TrustRegistrySnapshot::parse(&at_limit),
        Err(TrustRegistryError::InvalidLength)
    ));

    let mut over_limit = empty_snapshot_body(1);
    over_limit[45..49].copy_from_slice(
        &u32::try_from(MAX_TRUST_ENTRIES + 1)
            .expect("limit fits u32")
            .to_be_bytes(),
    );
    assert!(matches!(
        TrustRegistrySnapshot::parse(&over_limit),
        Err(TrustRegistryError::SizeLimitExceeded)
    ));
}

#[test]
fn verifier_checks_envelope_byte_limit_strictly() {
    let admin = IdentitySecretKey::from_seed(&[91; 64]);
    let verifier = TrustRegistryVerifier::new(admin.public_key(), [9; 32]);
    let maximum = MAX_TRUST_SNAPSHOT_LEN + SIGNATURE_LEN;

    // At the exact limit, the size check passes and signature verification
    // rejects the deliberately invalid envelope.
    let at_limit = vec![0_u8; maximum];
    assert!(matches!(
        verifier.verify_envelope(&at_limit),
        Err(TrustRegistryError::InvalidSignature)
    ));

    let over_limit = vec![0_u8; maximum + 1];
    assert!(matches!(
        verifier.verify_envelope(&over_limit),
        Err(TrustRegistryError::SizeLimitExceeded)
    ));
}

#[test]
fn bootstrap_requires_the_exact_provisioned_generation() {
    let admin = IdentitySecretKey::from_seed(&[92; 64]);
    let verifier = TrustRegistryVerifier::new(admin.public_key(), [9; 32]);

    let lower = signed_empty_snapshot(4, &admin);
    assert!(matches!(
        verifier.verify_bootstrap(&lower, 5),
        Err(TrustRegistryError::StaleGeneration)
    ));

    let exact = signed_empty_snapshot(5, &admin);
    assert_eq!(
        verifier
            .verify_bootstrap(&exact, 5)
            .expect("exact bootstrap generation")
            .generation(),
        5
    );

    let higher = signed_empty_snapshot(6, &admin);
    assert!(matches!(
        verifier.verify_bootstrap(&higher, 5),
        Err(TrustRegistryError::GenerationGap)
    ));
}

#[test]
fn trust_registry_errors_have_stable_display_messages() {
    assert_eq!(
        TrustRegistryError::InvalidLength.to_string(),
        "invalid trust registry snapshot length"
    );
    assert_eq!(
        TrustRegistryError::RevokedReactivation.to_string(),
        "revoked trust registry key was reactivated"
    );
}
