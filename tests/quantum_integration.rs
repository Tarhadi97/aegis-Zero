//! Attack scenarios against the public API.

use aegis_zero::{
    server_handshake, AegisError, ClientHandshake, IdentityPublicKey, IdentitySecretKey, Session,
    CLIENT_HELLO_LEN, IDENTITY_PUBLIC_KEY_LEN, MAX_PLAINTEXT_LEN, RECORD_OVERHEAD,
    SERVER_HELLO_LEN, SIGNATURE_LEN,
};

const CONTEXT: &[u8] = b"saluran-uji";
const AAD: &[u8] = b"header";

fn identity() -> IdentitySecretKey {
    let seed = IdentitySecretKey::generate_seed().expect("seed");
    IdentitySecretKey::from_seed(&seed)
}

/// Returns (client, server).
fn channel(identity: &IdentitySecretKey) -> (Session, Session) {
    let (pending, client_hello) = ClientHandshake::start().expect("start");
    let (server, server_hello) =
        server_handshake(identity, &client_hello, CONTEXT).expect("server");
    let client = pending
        .finish(&identity.public_key(), &server_hello, CONTEXT)
        .expect("client");
    (client, server)
}

#[test]
fn messages_flow_in_both_directions() {
    let (mut client, mut server) = channel(&identity());

    for message in [&b""[..], b"satu", b"RAHASIA: kode otorisasi"] {
        let record = client.seal(message, AAD).expect("seal");
        assert_eq!(record.len(), message.len() + RECORD_OVERHEAD);
        assert_eq!(server.open(&record, AAD).expect("open").as_slice(), message);

        let reply = server.seal(message, AAD).expect("seal");
        assert_ne!(reply, record, "each direction must use its own keys");
        assert_eq!(client.open(&reply, AAD).expect("open").as_slice(), message);
    }
}

#[test]
fn every_modified_byte_is_rejected() {
    let (mut client, mut server) = channel(&identity());
    let record = client.seal(b"data", AAD).expect("seal");

    for i in 0..record.len() {
        let mut bad = record.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            server.open(&bad, AAD).err(),
            Some(AegisError::IntegrityViolation),
            "byte {i}"
        );
    }
    assert_eq!(
        server.open(&record, b"header-lain").err(),
        Some(AegisError::IntegrityViolation)
    );
    // Rejected records must not knock the channel out of step.
    assert_eq!(server.open(&record, AAD).expect("open").as_slice(), b"data");
}

#[test]
fn replay_reorder_and_reflection_are_rejected() {
    let (mut client, mut server) = channel(&identity());
    let first = client.seal(b"transfer 100", AAD).expect("seal");
    let second = client.seal(b"transfer 200", AAD).expect("seal");

    // Reflection: a client's own record sent back to it.
    assert_eq!(
        client.open(&first, AAD).err(),
        Some(AegisError::IntegrityViolation)
    );
    // Reordering.
    assert_eq!(
        server.open(&second, AAD).err(),
        Some(AegisError::IntegrityViolation)
    );
    server.open(&first, AAD).expect("first");
    // Replay.
    assert_eq!(
        server.open(&first, AAD).err(),
        Some(AegisError::IntegrityViolation)
    );
    server.open(&second, AAD).expect("second");
}

#[test]
fn man_in_the_middle_is_rejected() {
    let real = identity();
    let attacker = identity();
    let (pending, client_hello) = ClientHandshake::start().expect("start");
    let (_, forged) = server_handshake(&attacker, &client_hello, CONTEXT).expect("forge");

    assert_eq!(
        pending.finish(&real.public_key(), &forged, CONTEXT).err(),
        Some(AegisError::InvalidSignature)
    );
}

#[test]
fn an_old_server_hello_cannot_be_replayed() {
    let identity = identity();
    let (_, first_hello) = ClientHandshake::start().expect("start");
    let (_, recorded) = server_handshake(&identity, &first_hello, CONTEXT).expect("server");

    let (victim, _) = ClientHandshake::start().expect("start");
    assert_eq!(
        victim
            .finish(&identity.public_key(), &recorded, CONTEXT)
            .err(),
        Some(AegisError::InvalidSignature)
    );
}

#[test]
fn modified_server_hello_is_rejected() {
    let identity = identity();
    let public = identity.public_key();
    let confirmation_at = SERVER_HELLO_LEN - 64;
    let signature_at = confirmation_at - SIGNATURE_LEN;

    // Runs a fresh handshake and damages the server's answer on the way.
    let attempt = |damage: &dyn Fn(&mut Vec<u8>)| {
        let (pending, client_hello) = ClientHandshake::start().expect("start");
        let (_, mut hello) = server_handshake(&identity, &client_hello, CONTEXT).expect("server");
        damage(&mut hello);
        pending.finish(&public, &hello, CONTEXT).err()
    };

    // X25519 key, ML-KEM ciphertext, Ed25519 signature, ML-DSA signature (twice).
    for i in [1, 40, signature_at, signature_at + 100, confirmation_at - 1] {
        assert_eq!(
            attempt(&|hello| hello[i] ^= 1),
            Some(AegisError::InvalidSignature),
            "byte {i}"
        );
    }
    assert_eq!(
        attempt(&|hello| hello[confirmation_at] ^= 1),
        Some(AegisError::IntegrityViolation)
    );
    assert_eq!(
        attempt(&|hello| hello[0] = 2),
        Some(AegisError::UnsupportedVersion)
    );
    assert_eq!(
        attempt(&|hello| hello.truncate(SERVER_HELLO_LEN - 1)),
        Some(AegisError::InvalidInputLength)
    );
}

#[test]
fn different_context_or_client_hello_is_detected() {
    let identity = identity();
    let public = identity.public_key();

    let (pending, client_hello) = ClientHandshake::start().expect("start");
    let (_, reply) = server_handshake(&identity, &client_hello, b"konteks-B").expect("server");
    assert_eq!(
        pending.finish(&public, &reply, b"konteks-A").err(),
        Some(AegisError::InvalidSignature)
    );

    // The client's keys are changed on the way to the server.
    let (pending, mut client_hello) = ClientHandshake::start().expect("start");
    client_hello[CLIENT_HELLO_LEN - 1] ^= 1;
    let (_, reply) = server_handshake(&identity, &client_hello, CONTEXT).expect("server");
    assert_eq!(
        pending.finish(&public, &reply, CONTEXT).err(),
        Some(AegisError::InvalidSignature)
    );
}

#[test]
fn channel_binding_matches_and_is_unique() {
    let identity = identity();
    let (client_a, server_a) = channel(&identity);
    let (client_b, _) = channel(&identity);

    assert_eq!(client_a.channel_binding(), server_a.channel_binding());
    assert_ne!(client_a.channel_binding(), client_b.channel_binding());
}

#[test]
fn malformed_input_is_rejected() {
    let identity = identity();
    let (_, good) = ClientHandshake::start().expect("start");
    let answer = |hello: &[u8]| server_handshake(&identity, hello, CONTEXT).err();

    assert_eq!(answer(&[3; 10]), Some(AegisError::InvalidInputLength));

    let mut old_version = good.clone();
    old_version[0] = 2;
    assert_eq!(answer(&old_version), Some(AegisError::UnsupportedVersion));

    // An all-zero X25519 key would force a known shared secret.
    let mut low_order = good.clone();
    low_order[1..33].fill(0);
    assert_eq!(answer(&low_order), Some(AegisError::InvalidPublicKey));

    // ML-KEM coefficients out of range.
    let mut bad_kem = good.clone();
    bad_kem[33..100].fill(0xff);
    assert_eq!(answer(&bad_kem), Some(AegisError::InvalidPublicKey));

    let (_, mut server) = channel(&identity);
    for length in [0, 1, RECORD_OVERHEAD - 1] {
        assert_eq!(
            server.open(&vec![0; length], AAD).err(),
            Some(AegisError::InvalidInputLength)
        );
    }
    assert_eq!(
        server.open(&[0; RECORD_OVERHEAD], AAD).err(),
        Some(AegisError::IntegrityViolation)
    );
}

#[test]
fn oversized_handshake_context_is_rejected_before_crypto() {
    let identity = identity();
    let (pending, client_hello) = ClientHandshake::start().expect("start");
    let oversized = vec![b'x'; 1025];

    assert_eq!(
        server_handshake(&identity, &client_hello, &oversized).err(),
        Some(AegisError::InvalidInputLength)
    );

    let (_, valid_reply) = server_handshake(&identity, &client_hello, CONTEXT).expect("server");
    assert_eq!(
        pending
            .finish(&identity.public_key(), &valid_reply, &oversized)
            .err(),
        Some(AegisError::InvalidInputLength)
    );
}

#[test]
fn oversized_messages_are_refused() {
    let (mut client, mut server) = channel(&identity());

    assert_eq!(
        client.seal(&vec![0; MAX_PLAINTEXT_LEN + 1], AAD),
        Err(AegisError::MessageTooLarge)
    );
    assert_eq!(
        server
            .open(&vec![0; MAX_PLAINTEXT_LEN + RECORD_OVERHEAD + 1], AAD)
            .err(),
        Some(AegisError::InvalidInputLength)
    );
}

#[test]
fn both_signatures_must_be_valid() {
    let identity = identity();
    let public = identity.public_key();
    let message = b"PERINTAH RESMI: AKTIFKAN";
    let signature = identity.sign(message).expect("sign");

    assert_eq!(signature.len(), SIGNATURE_LEN);
    public.verify(message, &signature).expect("valid");

    // First byte belongs to Ed25519, byte 100 to ML-DSA.
    for i in [0, 100] {
        let mut bad = signature.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            public.verify(message, &bad),
            Err(AegisError::InvalidSignature),
            "byte {i}"
        );
    }
    assert_eq!(
        public.verify(b"PERINTAH RESMI: MATIKAN", &signature),
        Err(AegisError::InvalidSignature)
    );
    assert_eq!(
        public.verify(message, &signature[..64]),
        Err(AegisError::InvalidSignature)
    );
}

#[test]
fn identity_keys_can_be_stored_and_reloaded() {
    let seed = IdentitySecretKey::generate_seed().expect("seed");
    let first = IdentitySecretKey::from_seed(&seed);
    let second = IdentitySecretKey::from_seed(&seed);
    let bytes = first.public_key().to_bytes();

    assert_eq!(bytes.len(), IDENTITY_PUBLIC_KEY_LEN);
    assert_eq!(bytes, second.public_key().to_bytes());

    let loaded = IdentityPublicKey::from_bytes(&bytes).expect("load");
    let signature = second.sign(b"pesan").expect("sign");
    loaded.verify(b"pesan", &signature).expect("verify");

    assert_eq!(
        IdentityPublicKey::from_bytes(&bytes[..100]).err(),
        Some(AegisError::InvalidInputLength)
    );
}

#[test]
fn aad_exact_limit_is_accepted_and_limit_plus_one_is_rejected() {
    use aegis_zero::MAX_AAD_LEN;

    let (mut client, mut server) = channel(&identity());
    let boundary_aad = vec![0x5a; MAX_AAD_LEN];
    let record = client
        .seal(b"boundary", &boundary_aad)
        .expect("exact AAD limit");
    assert_eq!(
        server
            .open(&record, &boundary_aad)
            .expect("open at exact AAD limit")
            .as_slice(),
        b"boundary"
    );

    let oversized_aad = vec![0x5a; MAX_AAD_LEN + 1];
    assert_eq!(
        client.seal(b"rejected", &oversized_aad).err(),
        Some(AegisError::InvalidInputLength)
    );
}

#[test]
fn empty_plaintext_is_valid_but_still_authenticated() {
    let (mut client, mut server) = channel(&identity());
    let record = client.seal(b"", AAD).expect("seal empty plaintext");
    assert_eq!(record.len(), RECORD_OVERHEAD);
    assert_eq!(
        server
            .open(&record, AAD)
            .expect("open empty plaintext")
            .as_slice(),
        b""
    );

    let next = client.seal(b"next", AAD).expect("next record");
    let mut tampered = next.clone();
    tampered[0] ^= 0x80;
    assert_eq!(
        server.open(&tampered, AAD).err(),
        Some(AegisError::IntegrityViolation)
    );
    assert_eq!(
        server
            .open(&next, AAD)
            .expect("valid record after rejection")
            .as_slice(),
        b"next"
    );
}

#[test]
fn record_length_and_aad_are_both_bound_to_authentication() {
    let (mut client, mut server) = channel(&identity());
    let record = client.seal(b"immutable payload", AAD).expect("seal");

    assert_eq!(
        server.open(&record, b"different aad").err(),
        Some(AegisError::IntegrityViolation)
    );

    let mut truncated = record.clone();
    truncated.pop();
    assert_eq!(
        server.open(&truncated, AAD).err(),
        Some(AegisError::IntegrityViolation)
    );
    assert_eq!(
        server
            .open(&record, AAD)
            .expect("valid after invalid records")
            .as_slice(),
        b"immutable payload"
    );
}
