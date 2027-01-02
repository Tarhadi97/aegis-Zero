#![no_main]

use std::sync::OnceLock;

use aegis_zero::{trust_registry::TrustRegistryVerifier, IdentitySecretKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    static FIXTURE: OnceLock<(TrustRegistryVerifier, Vec<u8>)> = OnceLock::new();
    let (verifier, valid_envelope) = FIXTURE.get_or_init(|| {
        let administrator = IdentitySecretKey::from_seed(&[7; 64]);
        let public_key = administrator.public_key();
        let key_id = public_key.key_id();
        let encoded_key = public_key.to_bytes();

        // Build one canonical, valid AZTR v1 snapshot and sign it. Keeping a
        // valid fixture in the harness ensures successful envelope parsing is
        // reached even when libFuzzer's generated corpus contains no signature.
        let mut body = Vec::with_capacity(49 + 37 + encoded_key.len());
        body.extend_from_slice(b"AZTR");
        body.push(1);
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&4_u64.to_be_bytes());
        body.extend_from_slice(&1_u32.to_be_bytes());
        body.extend_from_slice(key_id.as_bytes());
        body.push(1); // Active
        body.extend_from_slice(
            &u32::try_from(encoded_key.len())
                .expect("public key length fits u32")
                .to_be_bytes(),
        );
        body.extend_from_slice(&encoded_key);

        let signature = administrator
            .sign_trust_registry_update(&body)
            .expect("deterministic fixture signature");
        let mut envelope = body;
        envelope.extend_from_slice(&signature);
        (
            TrustRegistryVerifier::new(public_key, [9; 32]),
            envelope,
        )
    });

    // Always exercise the successful signature and canonical-parser path.
    assert!(verifier.verify_envelope(valid_envelope).is_ok());

    // Also exercise rejection paths with arbitrary attacker-controlled bytes.
    let _ = verifier.verify_envelope(data);
});
