//! No change to a valid signature or message may still verify.
#![no_main]

use std::sync::OnceLock;

use aegis_zero::{IdentityPublicKey, IdentitySecretKey};
use libfuzzer_sys::fuzz_target;

const MESSAGE: &[u8] = b"the signed message";

fuzz_target!(|data: &[u8]| {
    static SIGNED: OnceLock<(IdentityPublicKey, Vec<u8>)> = OnceLock::new();
    let (public, signature) = SIGNED.get_or_init(|| {
        let secret = IdentitySecretKey::from_seed(&[7; 64]);
        let signature = secret.sign(MESSAGE).expect("sign");
        (secret.public_key(), signature)
    });

    // The raw input as a signature.
    assert!(public.verify(MESSAGE, data).is_err());

    // The valid signature with a few bytes changed: this reaches the decoder of
    // the ML-DSA hint, which random bytes rarely pass.
    let mut changed = signature.clone();
    for edit in data.as_chunks::<3>().0.iter().take(8) {
        let at = usize::from(u16::from_le_bytes([edit[0], edit[1]])) % changed.len();
        changed[at] ^= edit[2];
    }
    assert_eq!(
        public.verify(MESSAGE, &changed).is_ok(),
        changed == *signature
    );
    assert!(public.verify(data, signature).is_err() || data == MESSAGE);
});
