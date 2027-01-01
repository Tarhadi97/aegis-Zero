//! Attack and failure scenarios against the public API.

use aegis_zero::{
    server_handshake, AegisError, ClientHandshake, IdentityPublicKey, IdentitySecretKey, Session,
    CLIENT_HELLO_LEN, IDENTITY_PUBLIC_KEY_LEN, MAX_BYTES, MAX_PLAINTEXT_LEN, MAX_RECORDS,
    RECORD_OVERHEAD, SERVER_HELLO_LEN, SIGNATURE_LEN,
};
use std::sync::Arc;
use zeroize::Zeroizing;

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

/// What `open` returns for a data record holding `bytes`.
fn data(bytes: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, AegisError> {
    Ok(Some(Zeroizing::new(bytes.to_vec())))
}

fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    getrandom::fill(&mut bytes).expect("randomness");
    bytes
}

/// A number from 0 to `limit - 1`, uniform enough for choosing test positions.
fn random_below(limit: usize) -> usize {
    let bytes = random_bytes(8).try_into().expect("eight bytes");
    usize::try_from(u64::from_le_bytes(bytes) % limit as u64).expect("below the limit")
}

/// A copy that differs from `original`: shortened, extended or with flipped bits.
fn damaged(original: &[u8]) -> Vec<u8> {
    loop {
        let mut copy = original.to_vec();
        match random_below(4) {
            0 => copy.truncate(random_below(original.len())),
            1 => copy.extend(random_bytes(1 + random_below(64))),
            _ => {
                for _ in 0..=random_below(3) {
                    let at = random_below(copy.len());
                    copy[at] ^= 1 << random_below(8);
                }
            }
        }
        if copy != original {
            return copy;
        }
    }
}

#[test]
fn messages_flow_in_both_directions() {
    let (mut client, mut server) = channel(&identity());

    for message in [&b""[..], b"satu", b"RAHASIA: kode otorisasi"] {
        let record = client.seal(message, AAD).expect("seal");
        assert_eq!(record.len(), message.len() + RECORD_OVERHEAD);
        assert_eq!(server.open(&record, AAD), data(message));

        let reply = server.seal(message, AAD).expect("seal");
        assert_ne!(reply, record, "each direction must use its own keys");
        assert_eq!(client.open(&reply, AAD), data(message));
    }
}

#[test]
fn many_messages_of_random_sizes_arrive_unchanged() {
    let (mut client, mut server) = channel(&identity());

    for number in 0..200 {
        let message = random_bytes(random_below(2048));
        let aad = random_bytes(random_below(64));
        let (from, to) = if random_below(2) == 0 {
            (&mut client, &mut server)
        } else {
            (&mut server, &mut client)
        };
        let record = from.seal(&message, &aad).expect("seal");
        assert_eq!(record.len(), message.len() + RECORD_OVERHEAD);
        assert_eq!(to.open(&record, &aad), data(&message), "message {number}");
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
            server.open(&bad, AAD),
            Err(AegisError::IntegrityViolation),
            "byte {i}"
        );
    }
    assert_eq!(
        server.open(&record, b"header-lain"),
        Err(AegisError::IntegrityViolation)
    );
    // Rejected records must not knock the channel out of step.
    assert_eq!(server.open(&record, AAD), data(b"data"));
}

#[test]
fn replay_reorder_and_reflection_are_rejected() {
    let (mut client, mut server) = channel(&identity());
    let first = client.seal(b"transfer 100", AAD).expect("seal");
    let second = client.seal(b"transfer 200", AAD).expect("seal");

    // Reflection: a client's own record sent back to it.
    assert_eq!(
        client.open(&first, AAD),
        Err(AegisError::IntegrityViolation)
    );
    // Reordering.
    assert_eq!(
        server.open(&second, AAD),
        Err(AegisError::IntegrityViolation)
    );
    server.open(&first, AAD).expect("first");
    // Replay.
    assert_eq!(
        server.open(&first, AAD),
        Err(AegisError::IntegrityViolation)
    );
    server.open(&second, AAD).expect("second");
}

#[test]
fn a_record_lost_by_the_network_stops_the_channel() {
    let (mut client, mut server) = channel(&identity());
    let _lost = client.seal(b"one", AAD).expect("seal");
    let second = client.seal(b"two", AAD).expect("seal");
    let goodbye = client.close(AAD).expect("close");

    for record in [&second, &goodbye] {
        assert_eq!(
            server.open(record, AAD),
            Err(AegisError::IntegrityViolation)
        );
    }
    assert!(
        !server.peer_closed(),
        "the gap must not look like an ending"
    );
}

#[test]
fn a_partly_received_record_can_be_completed() {
    let (mut client, mut server) = channel(&identity());
    let record = client.seal(b"slow network", AAD).expect("seal");

    for received in [0, 1, RECORD_OVERHEAD, record.len() - 1] {
        assert!(server.open(&record[..received], AAD).is_err());
    }
    assert_eq!(server.open(&record, AAD), data(b"slow network"));
}

#[test]
fn closing_is_authenticated_and_final() {
    let (mut client, mut server) = channel(&identity());
    let last = client.seal(b"last words", AAD).expect("seal");
    let goodbye = client.close(AAD).expect("close");
    assert_eq!(goodbye.len(), RECORD_OVERHEAD);

    // Nothing more can be sent.
    assert_eq!(client.seal(b"more", AAD), Err(AegisError::Closed));
    assert_eq!(client.close(AAD), Err(AegisError::Closed));

    // The closing record cannot overtake data.
    assert_eq!(
        server.open(&goodbye, AAD),
        Err(AegisError::IntegrityViolation)
    );
    assert_eq!(server.open(&last, AAD), data(b"last words"));
    // Until the closing record arrives, the stream is not known to be complete.
    assert!(!server.peer_closed());
    assert_eq!(server.open(&goodbye, AAD), Ok(None));
    assert!(server.peer_closed());
    assert_eq!(server.open(&goodbye, AAD), Err(AegisError::Closed));

    // The other direction is unaffected and closes on its own.
    assert!(!client.peer_closed());
    let reply = server.seal(b"received", AAD).expect("seal");
    assert_eq!(client.open(&reply, AAD), data(b"received"));
    let goodbye = server.close(AAD).expect("close");
    assert_eq!(client.open(&goodbye, AAD), Ok(None));
    assert!(client.peer_closed());
}

#[test]
fn an_empty_message_is_not_a_close() {
    let (mut client, mut server) = channel(&identity());
    let record = client.seal(b"", AAD).expect("seal");

    assert_eq!(server.open(&record, AAD), data(b""));
    assert!(!server.peer_closed());
}

#[test]
fn a_client_can_prove_who_it_is() {
    let server_identity = identity();
    let client_identity = identity();
    let public = client_identity.public_key();
    let (mut client, mut server) = channel(&server_identity);

    let proof = client.prove_client(&client_identity).expect("prove");
    assert_eq!(proof.len(), SIGNATURE_LEN);
    let record = client.seal(&proof, AAD).expect("seal");
    let received = server.open(&record, AAD).expect("open").expect("data");
    assert_eq!(server.verify_client(&public, &received), Ok(()));

    let rejected = Err(AegisError::InvalidSignature);
    // Another client's key.
    assert_eq!(
        server.verify_client(&identity().public_key(), &proof),
        rejected
    );
    // The same proof relayed to another channel.
    let (_, other_server) = channel(&server_identity);
    assert_eq!(other_server.verify_client(&public, &proof), rejected);
    // A damaged proof.
    assert_eq!(server.verify_client(&public, &damaged(&proof)), rejected);
    // A proof and an ordinary signature are not interchangeable.
    let binding = server.channel_binding();
    assert_eq!(public.verify(&binding, &proof), rejected);
    let signed = client_identity.sign(&binding).expect("sign");
    assert_eq!(server.verify_client(&public, &signed), rejected);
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
    let confirmation_at = SERVER_HELLO_LEN - 32;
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
        attempt(&|hello| hello[0] = 4),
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

    assert_eq!(answer(&[4; 10]), Some(AegisError::InvalidInputLength));

    let mut old_version = good.clone();
    old_version[0] = 4;
    assert_eq!(answer(&old_version), Some(AegisError::UnsupportedVersion));

    // ML-KEM coefficients out of range.
    let mut bad_kem = good.clone();
    bad_kem[33..100].fill(0xff);
    assert_eq!(answer(&bad_kem), Some(AegisError::InvalidPublicKey));

    let (_, mut server) = channel(&identity);
    for length in [0, 1, RECORD_OVERHEAD - 1] {
        assert_eq!(
            server.open(&vec![0; length], AAD),
            Err(AegisError::InvalidInputLength)
        );
    }
    assert_eq!(
        server.open(&[0; RECORD_OVERHEAD], AAD),
        Err(AegisError::IntegrityViolation)
    );
}

#[test]
fn weak_public_keys_are_rejected() {
    let identity = identity();
    let (_, good) = ClientHandshake::start().expect("start");

    // X25519 points of small order, which would force a known shared secret
    // (the list libsodium refuses).
    let mut points = vec![[0; 32]; 2];
    points[1][0] = 1;
    points.push([
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ]);
    points.push([
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ]);
    for low_byte in [0xec, 0xed, 0xee] {
        let mut point = [0xff; 32];
        point[0] = low_byte;
        point[31] = 0x7f;
        points.push(point);
    }
    for point in points {
        let mut hello = good.clone();
        hello[1..33].copy_from_slice(&point);
        assert_eq!(
            server_handshake(&identity, &hello, CONTEXT).err(),
            Some(AegisError::InvalidPublicKey),
            "{point:02x?}"
        );
    }

    // An Ed25519 identity key of small order would accept forged signatures.
    let mut weak = identity.public_key().to_bytes();
    weak[..32].fill(0);
    weak[0] = 1;
    assert_eq!(
        IdentityPublicKey::from_bytes(&weak).err(),
        Some(AegisError::InvalidPublicKey)
    );
    // Not a point on the curve at all.
    weak[0] = 2;
    assert_eq!(
        IdentityPublicKey::from_bytes(&weak).err(),
        Some(AegisError::InvalidPublicKey)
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
fn each_half_of_a_signature_covers_the_message() {
    let identity = identity();
    let public = identity.public_key();
    let one = identity.sign(b"pay 1").expect("sign");
    let two = identity.sign(b"pay 2").expect("sign");

    // Ed25519 is the first 64 bytes, ML-DSA the rest. A half made for another
    // message must not be accepted, or that half protects nothing.
    for mixed in [[&two[..64], &one[64..]], [&one[..64], &two[64..]]] {
        assert_eq!(
            public.verify(b"pay 1", &mixed.concat()),
            Err(AegisError::InvalidSignature)
        );
    }
}

#[test]
fn published_constants_match_the_protocol() {
    // Both ends must agree on these, so changing one is a protocol change.
    assert_eq!(MAX_PLAINTEXT_LEN, 16_777_216);
    assert_eq!(MAX_RECORDS, 16_777_216);
    assert_eq!(MAX_BYTES, 274_877_906_944);
    assert_eq!(RECORD_OVERHEAD, 33);
    assert_eq!(IDENTITY_PUBLIC_KEY_LEN, 2624);
    assert_eq!(SIGNATURE_LEN, 4691);
    assert_eq!(CLIENT_HELLO_LEN, 1601);
    assert_eq!(SERVER_HELLO_LEN, 6324);
    assert_eq!(aegis_zero::MAX_AAD_LEN, 65_536);
}

#[test]
fn a_signature_cannot_be_rewritten_into_another_valid_one() {
    let identity = identity();
    let public = identity.public_key();
    let signature = identity.sign(b"message").expect("sign");
    let rejected = Err(AegisError::InvalidSignature);

    // Ed25519: adding the group order to S gives the same equation (RFC 8032
    // requires rejecting it).
    let order: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut shifted = signature.clone();
    let mut carry = 0;
    for (byte, add) in shifted[32..64].iter_mut().zip(order) {
        let sum = u16::from(*byte) + u16::from(add) + carry;
        *byte = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(public.verify(b"message", &shifted), rejected);

    // ML-DSA ends with its hints: 75 index bytes, then a running count for each
    // of the 8 polynomials (FIPS 204 requires one encoding per set of hints).
    let hints = SIGNATURE_LEN - 83;
    let counts = hints + 75;
    let used = usize::from(signature[SIGNATURE_LEN - 1]);
    if used < 75 {
        let mut padded = signature.clone();
        padded[hints + used] = 1;
        assert_eq!(public.verify(b"message", &padded), rejected, "padding");
    }
    let mut start = 0;
    for polynomial in 0..8 {
        let end = usize::from(signature[counts + polynomial]);
        if end >= start + 2 {
            let mut swapped = signature.clone();
            swapped.swap(hints + start, hints + start + 1);
            assert_eq!(public.verify(b"message", &swapped), rejected, "order");
            let mut repeated = signature.clone();
            repeated[hints + start + 1] = repeated[hints + start];
            assert_eq!(public.verify(b"message", &repeated), rejected, "repeat");
        }
        start = end;
    }
    public.verify(b"message", &signature).expect("the original");
}

#[test]
fn hostile_input_only_produces_errors() {
    let identity = identity();
    let public = identity.public_key();
    let (mut client, mut server) = channel(&identity);
    let record = client.seal(b"data", AAD).expect("seal");
    let signature = identity.sign(b"message").expect("sign");
    let version = ClientHandshake::start().expect("start").1[0];

    // Noise around every length that a parser expects.
    let lengths = [
        1,
        RECORD_OVERHEAD,
        CLIENT_HELLO_LEN,
        IDENTITY_PUBLIC_KEY_LEN,
        SIGNATURE_LEN,
        SERVER_HELLO_LEN,
    ];
    for length in lengths.into_iter().flat_map(|n| [n - 1, n, n + 1]) {
        let mut noise = random_bytes(length);
        assert!(server.open(&noise, AAD).is_err());
        assert!(public.verify(b"message", &noise).is_err());
        // Any 2624 bytes may or may not be a key; this must simply not panic.
        let _ = IdentityPublicKey::from_bytes(&noise);
        // With the right version byte the parsers look further.
        if let Some(first) = noise.first_mut() {
            *first = version;
        }
        assert!(server_handshake(&identity, &noise, CONTEXT).is_err());
        let (pending, _) = ClientHandshake::start().expect("start");
        assert!(pending.finish(&public, &noise, CONTEXT).is_err());
    }

    // Damaged copies of genuine messages.
    for _ in 0..200 {
        assert!(server.open(&damaged(&record), AAD).is_err());
        assert!(public.verify(b"message", &damaged(&signature)).is_err());
    }
    for _ in 0..40 {
        let (pending, client_hello) = ClientHandshake::start().expect("start");
        let sent = damaged(&client_hello);
        // The server cannot always tell, but then the client must.
        if let Ok((_, reply)) = server_handshake(&identity, &sent, CONTEXT) {
            assert!(pending.finish(&public, &reply, CONTEXT).is_err());
        }

        let (pending, client_hello) = ClientHandshake::start().expect("start");
        let (_, reply) = server_handshake(&identity, &client_hello, CONTEXT).expect("server");
        assert!(pending.finish(&public, &damaged(&reply), CONTEXT).is_err());
    }

    // None of this disturbed the established channel.
    assert_eq!(server.open(&record, AAD), data(b"data"));
}

#[test]
fn oversized_messages_are_refused_and_the_largest_works() {
    let (mut client, mut server) = channel(&identity());

    assert_eq!(
        client.seal(&vec![0; MAX_PLAINTEXT_LEN + 1], AAD),
        Err(AegisError::MessageTooLarge)
    );
    assert_eq!(
        server.open(&vec![0; MAX_PLAINTEXT_LEN + RECORD_OVERHEAD + 1], AAD),
        Err(AegisError::InvalidInputLength)
    );

    let largest = vec![0x5a; MAX_PLAINTEXT_LEN];
    let record = client.seal(&largest, AAD).expect("largest");
    assert_eq!(record.len(), MAX_PLAINTEXT_LEN + RECORD_OVERHEAD);
    assert_eq!(server.open(&record, AAD), data(&largest));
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
fn a_server_can_handle_many_clients_at_once() {
    let identity = Arc::new(identity());
    let workers: Vec<_> = (0..8)
        .map(|worker| {
            let identity = Arc::clone(&identity);
            std::thread::spawn(move || {
                let message = format!("client {worker}");
                let (mut client, mut server) = channel(&identity);
                let record = client.seal(message.as_bytes(), AAD).expect("seal");
                assert_eq!(server.open(&record, AAD), data(message.as_bytes()));
                client.channel_binding()
            })
        })
        .collect();
    let mut bindings: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().expect("worker"))
        .collect();
    bindings.sort_unstable();
    bindings.dedup();
    assert_eq!(bindings.len(), 8);

    fn shareable<T: Send + Sync>() {}
    shareable::<Session>();
    shareable::<ClientHandshake>();
    shareable::<IdentitySecretKey>();
    shareable::<IdentityPublicKey>();
    shareable::<AegisError>();
}

#[test]
fn a_handshake_fits_in_a_one_megabyte_stack() {
    // The default for the main thread on Windows.
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            let identity = identity();
            let (mut client, mut server) = channel(&identity);
            let proof = client.prove_client(&identity).expect("prove");
            server
                .verify_client(&identity.public_key(), &proof)
                .expect("verify");
            let record = client.seal(b"data", AAD).expect("seal");
            assert_eq!(server.open(&record, AAD), data(b"data"));
        })
        .expect("thread")
        .join()
        .expect("no overflow");
}

#[test]
fn every_error_has_its_own_message() {
    use AegisError as E;
    let errors: [Box<dyn std::error::Error>; 14] = [
        E::RandomnessUnavailable,
        E::InvalidInputLength,
        E::UnsupportedVersion,
        E::InvalidPublicKey,
        E::InvalidSignature,
        E::IntegrityViolation,
        E::OperationFailed,
        E::MessageTooLarge,
        E::SessionExhausted,
        E::Closed,
        E::FaultDetected,
        E::SessionInvalidatedByFork,
        E::UnknownKey,
        E::DuplicateKeyId,
    ]
    .map(Into::into);
    let mut messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert!(messages.iter().all(|message| !message.is_empty()));
    messages.sort();
    messages.dedup();
    assert_eq!(messages.len(), 14);
}
