use aegis_zero::{AegisError, HybridKeyExchange, QuantumSignature};

#[test]
fn test_sovereign_hybrid_encryption_and_tamper_detection() {
    let context = b"DIPLOMATIC-CHANNEL-ID-2026";
    let aad = b"HEADER-METADATA-UNENCRYPTED-BUT-AUTHENTICATED";
    let secret_document = b"RAHASIA NEGARA: KODE OTORISASI INFRASTRUKTUR ENERGI";

    let (srv_c_sk, srv_c_pk, srv_q_pk, srv_q_sk) = HybridKeyExchange::generate_server_keys();
    let (sender_session, client_c_pk, quantum_ct) =
        HybridKeyExchange::encapsulate(&srv_c_pk, &srv_q_pk, context);

    let mut encrypted_packet = sender_session
        .seal(secret_document, aad)
        .expect("Enkripsi harus berhasil");

    let receiver_session =
        HybridKeyExchange::decapsulate(&srv_c_sk, &srv_q_sk, &client_c_pk, &quantum_ct, context);

    let decrypted = receiver_session
        .open(&encrypted_packet, aad)
        .expect("Dekripsi harus berhasil");
    assert_eq!(secret_document.to_vec(), decrypted);

    // Simulasi serangan manipulasi bit
    let mid = encrypted_packet.len() / 2;
    encrypted_packet[mid] ^= 0x01;

    let attack_result = receiver_session.open(&encrypted_packet, aad);
    assert_eq!(attack_result, Err(AegisError::IntegrityViolation));
}

#[test]
fn test_post_quantum_digital_signature() {
    let (pk, sk) = QuantumSignature::keypair();
    let directive = b"PERINTAH RESMI: AKTIFKAN PROTOKOL PERTAHANAN SIBER";

    let signature = QuantumSignature::sign(directive, &sk);
    assert!(QuantumSignature::verify(directive, &signature, &pk).is_ok());

    let forged_directive = b"PERINTAH RESMI: NONAKTIFKAN PROTOKOL PERTAHANAN SIBER";
    assert_eq!(
        QuantumSignature::verify(forged_directive, &signature, &pk),
        Err(AegisError::InvalidSignature)
    );
}


#[test]
fn test_packet_rejects_truncation_and_wrong_aad() {
    let context = b"AEGIS-TEST-CONTEXT";
    let aad = b"authenticated-header";
    let (server_secret, server_public, kem_public, kem_secret) =
        HybridKeyExchange::generate_server_keys();
    let (sender, client_public, ciphertext) =
        HybridKeyExchange::encapsulate(&server_public, &kem_public, context);
    let receiver = HybridKeyExchange::decapsulate(
        &server_secret,
        &kem_secret,
        &client_public,
        &ciphertext,
        context,
    );

    assert_eq!(
        receiver.open(&[], aad),
        Err(AegisError::InvalidInputLength)
    );

    let packet = sender.seal(b"payload", aad).expect("seal should succeed");
    assert_eq!(
        receiver.open(&packet[..packet.len() - 1], aad),
        Err(AegisError::InvalidInputLength)
    );
    assert_eq!(
        receiver.open(&packet, b"modified-header"),
        Err(AegisError::IntegrityViolation)
    );
}

#[test]
fn test_signature_rejects_malformed_bytes() {
    let (public_key, _) = QuantumSignature::keypair();
    assert_eq!(
        QuantumSignature::verify(b"message", b"not-a-valid-signature", &public_key),
        Err(AegisError::InvalidSignature)
    );
}
