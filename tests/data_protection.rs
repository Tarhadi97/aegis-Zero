//! Attacks on stored values and on the audit log.

use aegis_zero::ledger::{self, Ledger, CHECKPOINT_LEN, MAX_EVENT_LEN, MAX_LOG_NAME_LEN};
use aegis_zero::vault::{
    master_key_id, Keyring, Place, SubjectKey, MAX_NAME_LEN, SEALED_OVERHEAD, WRAPPED_KEY_LEN,
};
use aegis_zero::{AegisError, IdentitySecretKey, MAX_PLAINTEXT_LEN};

const SUBJECT: &[u8] = b"customer-42";
const BALANCE: Place<'static> = Place {
    record: b"account-7",
    field: b"balance",
    version: 1,
};

fn customer() -> (Keyring, SubjectKey, Vec<u8>) {
    let keyring = Keyring::new(1, &[0x11; 32]);
    let (customer, wrapped) = keyring.create_subject(SUBJECT).expect("create");
    (keyring, customer, wrapped)
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hexadecimal"))
        .collect()
}

#[test]
fn what_is_sealed_comes_back() {
    let (keyring, customer, wrapped) = customer();
    assert_eq!(wrapped.len(), WRAPPED_KEY_LEN);
    for value in [Vec::new(), b"150000000".to_vec(), vec![7; 1 << 20]] {
        let sealed = customer.seal(&BALANCE, &value).expect("seal");
        assert_eq!(sealed.len(), value.len() + SEALED_OVERHEAD);
        let again = keyring.open_subject(SUBJECT, &wrapped).expect("unwrap");
        assert_eq!(*again.open(&BALANCE, &sealed).expect("open"), value);
    }
}

#[test]
fn equal_values_never_look_equal() {
    let (keyring, customer, wrapped) = customer();
    let first = customer.seal(&BALANCE, b"same").expect("seal");
    let second = customer.seal(&BALANCE, b"same").expect("seal");
    assert_ne!(first[1..], second[1..]);
    let (_, other) = keyring.create_subject(SUBJECT).expect("create");
    assert_ne!(wrapped, other);
}

#[test]
fn a_value_cannot_be_moved() {
    let (keyring, customer, wrapped) = customer();
    // The last one would equal the first if names were simply joined together.
    let places = [
        BALANCE,
        Place {
            record: b"account-8",
            ..BALANCE
        },
        Place {
            field: b"name",
            ..BALANCE
        },
        Place {
            version: 0,
            ..BALANCE
        },
        Place {
            version: 2,
            ..BALANCE
        },
        Place {
            record: b"account-7b",
            field: b"alance",
            version: 1,
        },
    ];
    for (from, here) in places.iter().enumerate() {
        let sealed = customer.seal(here, b"value").expect("seal");
        for (to, there) in places.iter().enumerate() {
            assert_eq!(customer.open(there, &sealed).is_ok(), from == to);
        }
    }

    // Another customer's key does not open it, nor can they claim this key.
    let (other, _) = keyring.create_subject(b"customer-43").expect("create");
    let sealed = customer.seal(&BALANCE, b"value").expect("seal");
    assert_eq!(
        other.open(&BALANCE, &sealed).err(),
        Some(AegisError::IntegrityViolation)
    );
    assert_eq!(
        keyring.open_subject(b"customer-43", &wrapped).err(),
        Some(AegisError::IntegrityViolation)
    );
}

#[test]
fn every_changed_bit_is_rejected() {
    let (keyring, customer, wrapped) = customer();
    let sealed = customer.seal(&BALANCE, b"150000000").expect("seal");

    for at in 0..sealed.len() {
        for bit in 0..8 {
            let mut changed = sealed.clone();
            changed[at] ^= 1 << bit;
            assert!(customer.open(&BALANCE, &changed).is_err(), "{at}.{bit}");
        }
    }
    for at in 0..wrapped.len() {
        for bit in 0..8 {
            let mut changed = wrapped.clone();
            changed[at] ^= 1 << bit;
            assert!(
                keyring.open_subject(SUBJECT, &changed).is_err(),
                "{at}.{bit}"
            );
        }
    }
    for cut in 0..sealed.len() {
        assert!(customer.open(&BALANCE, &sealed[..cut]).is_err());
    }
    for cut in 0..wrapped.len() {
        assert!(keyring.open_subject(SUBJECT, &wrapped[..cut]).is_err());
    }
    let longer = |bytes: &[u8]| [bytes, &[0]].concat();
    assert!(customer.open(&BALANCE, &longer(&sealed)).is_err());
    assert!(keyring.open_subject(SUBJECT, &longer(&wrapped)).is_err());
}

#[test]
fn the_master_key_can_be_replaced() {
    let (old, new) = ([0x11; 32], [0x55; 32]);
    let (_, customer, wrapped) = customer();
    let sealed = customer.seal(&BALANCE, b"value").expect("seal");

    let mut both = Keyring::new(2, &new);
    both.add_old_key(1, &old).expect("old key");
    assert_eq!(master_key_id(&wrapped), Ok(1));
    let rewrapped = both.rewrap_subject(SUBJECT, &wrapped).expect("rewrap");
    assert_eq!(master_key_id(&rewrapped), Ok(2));
    assert_eq!(
        master_key_id(&wrapped[1..]),
        Err(AegisError::InvalidInputLength)
    );

    // Once everything is rewrapped, the old key can be destroyed.
    let only_new = Keyring::new(2, &new);
    let customer = only_new.open_subject(SUBJECT, &rewrapped).expect("unwrap");
    assert_eq!(*customer.open(&BALANCE, &sealed).expect("open"), b"value");
    assert_eq!(
        only_new.open_subject(SUBJECT, &wrapped).err(),
        Some(AegisError::UnknownKey)
    );
    assert_eq!(
        Keyring::new(1, &old)
            .open_subject(SUBJECT, &rewrapped)
            .err(),
        Some(AegisError::UnknownKey)
    );
}

#[test]
fn destroying_the_wrapped_key_destroys_the_values() {
    let (keyring, customer, wrapped) = customer();
    let sealed = customer.seal(&BALANCE, b"value").expect("seal");
    drop((customer, wrapped));

    let (reborn, _) = keyring.create_subject(SUBJECT).expect("create");
    assert_eq!(
        reborn.open(&BALANCE, &sealed).err(),
        Some(AegisError::IntegrityViolation)
    );
}

#[test]
fn bad_input_to_the_vault_is_refused() {
    let (keyring, customer, wrapped) = customer();
    let sealed = customer.seal(&BALANCE, b"value").expect("seal");

    let long = vec![b'a'; MAX_NAME_LEN + 1];
    for name in [&[][..], &long] {
        let error = Some(AegisError::InvalidInputLength);
        assert_eq!(keyring.create_subject(name).err(), error);
        assert_eq!(keyring.open_subject(name, &wrapped).err(), error);
        for place in [
            Place {
                record: name,
                ..BALANCE
            },
            Place {
                field: name,
                ..BALANCE
            },
        ] {
            assert_eq!(customer.seal(&place, b"value").err(), error);
            assert_eq!(customer.open(&place, &sealed).err(), error);
        }
    }
    assert!(keyring.create_subject(&long[1..]).is_ok());

    let largest = vec![1; MAX_PLAINTEXT_LEN];
    let big = customer.seal(&BALANCE, &largest).expect("largest value");
    assert_eq!(*customer.open(&BALANCE, &big).expect("open"), largest);
    assert_eq!(
        customer
            .seal(&BALANCE, &vec![1; MAX_PLAINTEXT_LEN + 1])
            .err(),
        Some(AegisError::MessageTooLarge)
    );
    assert_eq!(
        customer
            .open(&BALANCE, &vec![1; SEALED_OVERHEAD + MAX_PLAINTEXT_LEN + 1])
            .err(),
        Some(AegisError::InvalidInputLength)
    );

    assert_eq!(
        Keyring::new(1, &[0x12; 32])
            .open_subject(SUBJECT, &wrapped)
            .err(),
        Some(AegisError::IntegrityViolation)
    );

    let mut keyring = keyring;
    keyring.add_old_key(2, &[2; 32]).expect("new id");
    for id in [1, 2] {
        assert_eq!(
            keyring.add_old_key(id, &[3; 32]),
            Err(AegisError::DuplicateKeyId)
        );
    }

    let next_format = |bytes: &[u8]| [&[2], &bytes[1..]].concat();
    assert_eq!(
        customer.open(&BALANCE, &next_format(&sealed)).err(),
        Some(AegisError::UnsupportedVersion)
    );
    assert_eq!(
        keyring.open_subject(SUBJECT, &next_format(&wrapped)).err(),
        Some(AegisError::UnsupportedVersion)
    );
}

/// Made by `interop/interop.py --vectors`, which follows `docs/VAULT.md` without
/// the Rust code. If this fails, data already stored can no longer be read.
#[test]
fn stored_data_of_format_1_stays_readable() {
    let wrapped = unhex(
        "0100000001333333333333333333333333333333333333333333333333333333\
         333333333392b04665de801b932956e94a267491feb1ad22b45ea650b2c869dd\
         eecdde8a301a762f9d469cd9e6d90359b875156f5031ae00e21811a8ac6ef6a8\
         f0171bb9ce",
    );
    let sealed = unhex(
        "014444444444444444444444444444444444444444444444444444444444444444\
         d647fd3182fc3fb3064337a94225f6d52f7aa5a1fab9416d66570a3926d2842d\
         207e9b8763fa614574",
    );
    let customer = Keyring::new(1, &[0x11; 32])
        .open_subject(SUBJECT, &wrapped)
        .expect("unwrap");
    assert_eq!(
        *customer.open(&BALANCE, &sealed).expect("open"),
        b"150000000"
    );
}

/// Long random histories of writing, reading, copying, key rotation, erasure
/// and key retirement, each step compared with what should happen.
#[test]
fn random_histories_match_the_model() {
    const SUBJECTS: [&[u8]; 3] = [b"amir", b"budi", b"citra"];
    const FIELDS: [&[u8]; 3] = [b"balance", b"name", b"address"];

    struct Stored {
        life: u64,
        version: u64,
        value: Vec<u8>,
        sealed: Vec<u8>,
    }
    struct Account {
        wrapped: Vec<u8>,
        master: u32,
        life: u64,
    }
    let master = |id: u32| {
        let mut key = [0x5a; 32];
        key[..4].copy_from_slice(&id.to_be_bytes());
        key
    };
    // The master keys still held, newest last.
    let keyring = |ids: &[u32]| {
        let current = *ids.last().expect("a key");
        let mut keyring = Keyring::new(current, &master(current));
        for &id in &ids[..ids.len() - 1] {
            keyring.add_old_key(id, &master(id)).expect("old key");
        }
        keyring
    };
    let place = |field: usize, version| Place {
        record: b"main",
        field: FIELDS[field],
        version,
    };

    let runs = std::env::var("AEGIS_CHAOS_RUNS")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(40u64);
    for seed in 0..runs {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |limit: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % limit as u64).expect("small")
        };
        let mut ids = vec![0u32];
        let mut accounts: [Option<Account>; 3] = [None, None, None];
        let mut values: [[Option<Stored>; 3]; 3] = Default::default();

        for step in 0..200u64 {
            let (who, field) = (below(3), below(3));
            let held = |account: &Account| ids.contains(&account.master);
            match below(8) {
                0 if accounts[who].is_none() => {
                    let (_, wrapped) = keyring(&ids).create_subject(SUBJECTS[who]).expect("create");
                    let master = *ids.last().expect("a key");
                    accounts[who] = Some(Account {
                        wrapped,
                        master,
                        life: step,
                    });
                }
                1 => {
                    if let Some(account) = accounts[who].as_ref().filter(|a| held(a)) {
                        let key = keyring(&ids)
                            .open_subject(SUBJECTS[who], &account.wrapped)
                            .expect("unwrap");
                        let version = values[who][field].as_ref().map_or(1, |v| v.version + 1);
                        let value = vec![u8::try_from(below(256)).expect("byte"); below(48)];
                        let sealed = key.seal(&place(field, version), &value).expect("seal");
                        values[who][field] = Some(Stored {
                            life: account.life,
                            version,
                            value,
                            sealed,
                        });
                    }
                }
                // Reading, and a thief putting the value somewhere else.
                2 | 3 => {
                    let Some(stored) = &values[who][field] else {
                        continue;
                    };
                    let (to, into, version) = match below(4) {
                        0 => ((who + 1) % 3, field, stored.version),
                        1 => (who, (field + 1) % 3, stored.version),
                        2 => (who, field, stored.version + 1),
                        _ => (who, field, stored.version),
                    };
                    let honest = (to, into, version) == (who, field, stored.version);
                    let expected = honest
                        && accounts[who]
                            .as_ref()
                            .is_some_and(|a| a.life == stored.life && held(a));
                    let opened = accounts[to].as_ref().and_then(|account| {
                        keyring(&ids)
                            .open_subject(SUBJECTS[to], &account.wrapped)
                            .and_then(|key| key.open(&place(into, version), &stored.sealed))
                            .ok()
                    });
                    assert_eq!(opened.is_some(), expected, "seed {seed}, step {step}");
                    if let Some(opened) = opened {
                        assert_eq!(*opened, stored.value, "seed {seed}, step {step}");
                    }
                }
                4 => ids.push(ids.last().expect("a key") + 1),
                5 => {
                    let current = *ids.last().expect("a key");
                    let possible = accounts[who].as_ref().is_some_and(held);
                    if let Some(account) = accounts[who].as_mut().filter(|_| possible) {
                        account.wrapped = keyring(&ids)
                            .rewrap_subject(SUBJECTS[who], &account.wrapped)
                            .expect("rewrap");
                        account.master = current;
                    }
                }
                6 if below(4) == 0 => accounts[who] = None,
                7 if ids.len() > 1 => {
                    ids.remove(0);
                }
                _ => {}
            }
        }
    }
}

const LOG: &[u8] = b"branch-7";

fn signed_log() -> (IdentitySecretKey, Vec<Vec<u8>>, Vec<u8>) {
    let auditor = IdentitySecretKey::from_seed(&[3; 64]);
    let events: Vec<Vec<u8>> = (0..20).map(|i| format!("event {i}").into_bytes()).collect();
    let mut log = Ledger::new(LOG).expect("log");
    for event in &events {
        log.append(event).expect("append");
    }
    let checkpoint = log.checkpoint(&auditor).expect("checkpoint");
    (auditor, events, checkpoint)
}

#[test]
fn an_untouched_log_verifies_and_goes_on() {
    let (auditor, mut events, checkpoint) = signed_log();
    let public = auditor.public_key();
    assert_eq!(checkpoint.len(), CHECKPOINT_LEN);
    assert_eq!(ledger::checkpoint_len(&checkpoint), Ok(20));

    let mut log = ledger::verify(LOG, &events, &checkpoint, &public).expect("verify");
    assert_eq!((log.len(), log.is_empty()), (20, false));
    log.append(b"after the restart").expect("append");
    events.push(b"after the restart".to_vec());
    let next = log.checkpoint(&auditor).expect("checkpoint");
    assert!(ledger::verify(LOG, &events, &next, &public).is_ok());

    let empty = Ledger::new(LOG).expect("log");
    assert!(empty.is_empty());
    let checkpoint = empty.checkpoint(&auditor).expect("checkpoint");
    let nothing: [&[u8]; 0] = [];
    assert!(ledger::verify(LOG, nothing, &checkpoint, &public).is_ok());
}

#[test]
fn any_change_to_the_events_is_caught() {
    let (auditor, events, checkpoint) = signed_log();
    let public = auditor.public_key();
    let refused = |changed: &[Vec<u8>], what: &str| {
        assert_eq!(
            ledger::verify(LOG, changed, &checkpoint, &public).err(),
            Some(AegisError::IntegrityViolation),
            "{what}"
        );
    };

    for at in 0..events.len() {
        let mut changed = events.clone();
        changed[at][0] ^= 1;
        refused(&changed, "edited");
        let mut removed = events.clone();
        removed.remove(at);
        refused(&removed, "removed");
        let mut doubled = events.clone();
        doubled.insert(at, events[at].clone());
        refused(&doubled, "doubled");
        if at + 1 < events.len() {
            let mut swapped = events.clone();
            swapped.swap(at, at + 1);
            refused(&swapped, "swapped");
            // Moving a byte from one event to the next.
            let mut shifted = events.clone();
            let byte = shifted[at].pop().expect("a byte");
            shifted[at + 1].insert(0, byte);
            refused(&shifted, "shifted");
        }
    }
    refused(&events[..0], "emptied");
    let mut extended = events.clone();
    extended.push(Vec::new());
    refused(&extended, "extended");
}

#[test]
fn a_checkpoint_cannot_be_forged_or_borrowed() {
    let (auditor, events, checkpoint) = signed_log();
    let public = auditor.public_key();

    // Every byte of the count and chain, and bytes all over both signatures.
    for at in (0..72).chain((72..CHECKPOINT_LEN).step_by(37)) {
        let mut forged = checkpoint.clone();
        forged[at] ^= 1;
        assert!(
            ledger::verify(LOG, &events, &forged, &public).is_err(),
            "byte {at}"
        );
    }
    let stranger = IdentitySecretKey::from_seed(&[4; 64]).public_key();
    let invalid = Some(AegisError::InvalidSignature);
    assert_eq!(
        ledger::verify(LOG, &events, &checkpoint, &stranger).err(),
        invalid
    );
    assert_eq!(
        ledger::verify(b"branch-8", &events, &checkpoint, &public).err(),
        invalid
    );
    for cut in [0, 8, 72, CHECKPOINT_LEN - 1] {
        assert_eq!(
            ledger::verify(LOG, &events, &checkpoint[..cut], &public).err(),
            Some(AegisError::InvalidInputLength)
        );
    }
}

#[test]
fn the_log_has_limits() {
    let long = vec![b'a'; MAX_LOG_NAME_LEN + 1];
    for name in [&[][..], &long] {
        assert_eq!(
            Ledger::new(name).err(),
            Some(AegisError::InvalidInputLength)
        );
    }
    assert!(Ledger::new(&long[1..]).is_ok());
    let mut log = Ledger::new(LOG).expect("log");
    assert_eq!(log.append(&vec![0; MAX_EVENT_LEN]), Ok(()));
    assert_eq!(
        log.append(&vec![0; MAX_EVENT_LEN + 1]),
        Err(AegisError::MessageTooLarge)
    );
    assert_eq!(log.len(), 1);
}

#[test]
fn published_sizes_do_not_change() {
    // Stored data depends on these; changing one needs a new format number.
    assert_eq!((SEALED_OVERHEAD, WRAPPED_KEY_LEN), (65, 101));
    assert_eq!(CHECKPOINT_LEN, 4_763);
    assert_eq!((MAX_NAME_LEN, MAX_LOG_NAME_LEN), (1_024, 1_024));
    assert_eq!(MAX_EVENT_LEN, 65_536);
}

#[test]
fn new_master_keys_are_random() {
    let first = Keyring::generate_master_key().expect("random");
    let second = Keyring::generate_master_key().expect("random");
    assert_ne!(*first, *second);
    assert!(first.iter().any(|&byte| byte != first[0]));
}
