#![no_main]

use std::sync::OnceLock;

use aegis_zero::vault::{master_key_id, Keyring};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    static ROTATION: OnceLock<(Keyring, Keyring, Vec<u8>)> = OnceLock::new();
    let (rotating, current_only, valid_wrapped) = ROTATION.get_or_init(|| {
        let old_master = [7; 32];
        let new_master = [8; 32];
        let old = Keyring::new(1, &old_master);
        let (_, wrapped) = old.create_subject(b"subject").expect("create fixture");

        let mut rotating = Keyring::new(2, &new_master);
        rotating
            .add_old_key(1, &old_master)
            .expect("retain old key");
        let current_only = Keyring::new(2, &new_master);
        (rotating, current_only, wrapped)
    });

    // Arbitrary attacker-controlled wrapped-key bytes must never panic.
    if let Ok(rewrapped) = rotating.rewrap_subject(b"subject", data) {
        assert_eq!(master_key_id(&rewrapped), Ok(2));
        assert!(current_only.open_subject(b"subject", &rewrapped).is_ok());
    }

    // Mutate a known-valid old-format wrapped key to reach deeper parser and
    // authentication paths while retaining a reproducible valid baseline.
    let mut changed = valid_wrapped.clone();
    for edit in data.as_chunks::<3>().0.iter().take(8) {
        let at = usize::from(u16::from_le_bytes([edit[0], edit[1]])) % changed.len();
        changed[at] ^= edit[2];
    }
    if let Ok(rewrapped) = rotating.rewrap_subject(b"subject", &changed) {
        assert_eq!(master_key_id(&rewrapped), Ok(2));
        assert!(current_only.open_subject(b"subject", &rewrapped).is_ok());
    }

    // The unmodified fixture must always survive a full rotation.
    let rewrapped = rotating
        .rewrap_subject(b"subject", valid_wrapped)
        .expect("valid fixture");
    assert_eq!(master_key_id(&rewrapped), Ok(2));
    assert!(current_only.open_subject(b"subject", &rewrapped).is_ok());
});
