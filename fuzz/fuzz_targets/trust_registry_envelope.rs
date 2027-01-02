#![no_main]

use std::sync::OnceLock;

use aegis_zero::{trust_registry::TrustRegistryVerifier, IdentitySecretKey};
use libfuzzer_sys::fuzz_target;

// Exercise the signed-envelope boundary as well as the snapshot parser. The
// verifier checks the fixed-size hybrid signature before parsing the body.
fuzz_target!(|data: &[u8]| {
    static VERIFIER: OnceLock<TrustRegistryVerifier> = OnceLock::new();
    let verifier = VERIFIER.get_or_init(|| {
        let administrator = IdentitySecretKey::from_seed(&[7; 64]);
        TrustRegistryVerifier::new(administrator.public_key(), [9; 32])
    });

    let _ = verifier.verify_envelope(data);
});
