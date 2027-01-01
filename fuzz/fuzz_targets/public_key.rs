//! Parsing a public key must never panic, and an accepted key must serialize to
//! the bytes it came from.
#![no_main]

use aegis_zero::{IdentityPublicKey, IDENTITY_PUBLIC_KEY_LEN, SIGNATURE_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut shaped = data.to_vec();
    shaped.resize(IDENTITY_PUBLIC_KEY_LEN, 0x42);
    for bytes in [data, shaped.as_slice()] {
        if let Ok(key) = IdentityPublicKey::from_bytes(bytes) {
            assert_eq!(key.to_bytes(), bytes);
            assert!(key.verify(b"message", &vec![0; SIGNATURE_LEN]).is_err());
        }
    }
});
