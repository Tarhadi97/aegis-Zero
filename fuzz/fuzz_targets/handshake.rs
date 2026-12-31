#![no_main]

use aegis_zero::{server_handshake, IdentitySecretKey, MAX_CONTEXT_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Deterministic identity is test-only. Production identities must use
    // protected, randomly generated key material.
    let identity = IdentitySecretKey::from_seed(&[0xA5; 64]);
    let context_len = data.len().min(MAX_CONTEXT_LEN + 1);
    let context = &data[..context_len];
    let hello = if data.len() > context_len {
        &data[context_len..]
    } else {
        data
    };

    // The target is specifically looking for panics, aborts, hangs and
    // memory-safety failures on arbitrary handshake bytes.
    let _ = server_handshake(&identity, hello, context);
});
