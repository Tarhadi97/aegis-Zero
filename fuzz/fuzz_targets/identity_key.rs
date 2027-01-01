#![no_main]

use aegis_zero::{IdentityPublicKey, IDENTITY_PUBLIC_KEY_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = IdentityPublicKey::from_bytes(data);

    // Exercise the exact-size boundary explicitly through arbitrary input:
    // parsers must reject malformed lengths and never panic.
    if data.len() == IDENTITY_PUBLIC_KEY_LEN {
        let _ = IdentityPublicKey::from_bytes(data);
    }
});
