use aegis_zero::trust_registry::{
    TrustRegistryError, TrustRegistrySnapshot, MAX_TRUST_ENTRIES, MAX_TRUST_SNAPSHOT_LEN,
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

#[test]
fn parser_checks_snapshot_byte_limit_strictly() {
    let mut at_limit = vec![0_u8; MAX_TRUST_SNAPSHOT_LEN];
    at_limit[..4].copy_from_slice(b"AZTR");
    at_limit[4] = 1;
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
