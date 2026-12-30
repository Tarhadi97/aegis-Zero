use aegis_zero::{AegisError, SessionKey};

fn session_key() -> SessionKey {
    SessionKey::derive(
        b"0123456789abcdef0123456789abcdef",
        b"fedcba9876543210fedcba9876543210",
        b"AEGIS-ZERO-INTEGRATION-TEST-V1",
    )
    .expect("valid key schedule inputs")
}

#[test]
fn authenticated_envelope_round_trip_and_tamper_rejection() {
    let key = session_key();
    let message = b"Integration test: authenticated data must not be modified";
    let aad = b"protocol=v1;tenant=integration";

    let mut packet = key.seal(message, aad).expect("encryption succeeds");
    let plaintext = key.open(&packet, aad).expect("authentication succeeds");
    assert_eq!(plaintext.as_slice(), message);

    let final_byte = packet.len() - 1;
    packet[final_byte] ^= 0x80;
    assert_eq!(
        key.open(&packet, aad).err(),
        Some(AegisError::IntegrityViolation)
    );
}

#[test]
fn wrong_associated_data_is_rejected() {
    let key = session_key();
    let packet = key.seal(b"payload", b"account=alice").expect("seal");
    assert_eq!(
        key.open(&packet, b"account=bob").err(),
        Some(AegisError::IntegrityViolation)
    );
}
