//! Nothing but what was sealed here may open, and no input may cause a panic.
#![no_main]

use std::sync::OnceLock;

use aegis_zero::vault::{master_key_id, Keyring, Place, SubjectKey, MAX_NAME_LEN};
use libfuzzer_sys::fuzz_target;

const PLACE: Place<'static> = Place {
    record: b"record",
    field: b"field",
    version: 1,
};

fuzz_target!(|data: &[u8]| {
    static STORED: OnceLock<(Keyring, SubjectKey, Vec<u8>, Vec<u8>)> = OnceLock::new();
    let (keyring, subject, wrapped, sealed) = STORED.get_or_init(|| {
        let keyring = Keyring::new(1, &[7; 32]);
        let (subject, wrapped) = keyring.create_subject(b"subject").expect("create");
        let sealed = subject.seal(&PLACE, b"the stored value").expect("seal");
        (keyring, subject, wrapped, sealed)
    });

    // The raw input as stored data.
    assert!(keyring.open_subject(b"subject", data).is_err() || data == wrapped);
    assert!(subject.open(&PLACE, data).is_err() || data == sealed);
    let _ = master_key_id(data);

    // Real stored data with a few bytes changed.
    let edited = |original: &[u8]| {
        let mut changed = original.to_vec();
        for edit in data.as_chunks::<3>().0.iter().take(8) {
            let at = usize::from(u16::from_le_bytes([edit[0], edit[1]])) % changed.len();
            changed[at] ^= edit[2];
        }
        changed
    };
    let changed = edited(sealed);
    assert_eq!(subject.open(&PLACE, &changed).is_ok(), changed == *sealed);
    let changed = edited(wrapped);
    let opened = keyring.open_subject(b"subject", &changed).is_ok();
    assert_eq!(opened, changed == *wrapped);

    // Any names and value come back, and only from the same place.
    let (names, value) = data.split_at(data.len() / 2);
    let (record, field) = names.split_at(names.len() / 2);
    let place = Place {
        record,
        field,
        version: data.len() as u64,
    };
    match subject.seal(&place, value) {
        Ok(stored) => {
            assert_eq!(*subject.open(&place, &stored).expect("open"), value);
            let moved = Place {
                version: place.version + 1,
                ..place
            };
            assert!(subject.open(&moved, &stored).is_err());
        }
        Err(_) => assert!([record, field]
            .iter()
            .any(|name| name.is_empty() || name.len() > MAX_NAME_LEN)),
    }
});
