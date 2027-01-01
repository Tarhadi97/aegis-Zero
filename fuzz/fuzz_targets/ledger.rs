//! Only the signed events verify, and no input may cause a panic.
#![no_main]

use std::sync::OnceLock;

use aegis_zero::{ledger, IdentityPublicKey, IdentitySecretKey};
use libfuzzer_sys::fuzz_target;

const NAME: &[u8] = b"log";

fuzz_target!(|data: &[u8]| {
    static SIGNED: OnceLock<(IdentityPublicKey, Vec<Vec<u8>>, Vec<u8>)> = OnceLock::new();
    let (public, events, checkpoint) = SIGNED.get_or_init(|| {
        let auditor = IdentitySecretKey::from_seed(&[7; 64]);
        let events = vec![b"open".to_vec(), b"pay".to_vec(), b"close".to_vec()];
        let mut log = ledger::Ledger::new(NAME).expect("log");
        for event in &events {
            log.append(event).expect("append");
        }
        let checkpoint = log.checkpoint(&auditor).expect("checkpoint");
        (auditor.public_key(), events, checkpoint)
    });

    // The input as a list of events.
    let mine: Vec<Vec<u8>> = data.split(|&byte| byte == 0).map(<[u8]>::to_vec).collect();
    let verified = ledger::verify(NAME, &mine, checkpoint, public).is_ok();
    assert_eq!(verified, mine == *events);

    // The input as a checkpoint, and the real one with a few bytes changed.
    let _ = ledger::checkpoint_len(data);
    assert!(ledger::verify(NAME, events, data, public).is_err() || data == checkpoint);
    let mut changed = checkpoint.clone();
    for edit in data.as_chunks::<3>().0.iter().take(8) {
        let at = usize::from(u16::from_le_bytes([edit[0], edit[1]])) % changed.len();
        changed[at] ^= edit[2];
    }
    let verified = ledger::verify(NAME, events, &changed, public).is_ok();
    assert_eq!(verified, changed == *checkpoint);
});
