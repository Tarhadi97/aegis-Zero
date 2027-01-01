//! A channel accepts exactly what its peer sealed, and survives everything else.
#![no_main]

use std::cell::RefCell;

use aegis_zero::{server_handshake, AegisError, ClientHandshake, IdentitySecretKey, Session};
use libfuzzer_sys::fuzz_target;

fn channel() -> (Session, Session) {
    let identity = IdentitySecretKey::from_seed(&[7; 64]);
    let (pending, hello) = ClientHandshake::start().expect("start");
    let (server, reply) = server_handshake(&identity, &hello, b"fuzz").expect("server");
    let client = pending
        .finish(&identity.public_key(), &reply, b"fuzz")
        .expect("client");
    (client, server)
}

thread_local! {
    static CHANNEL: RefCell<(Session, Session)> = RefCell::new(channel());
}

fuzz_target!(|data: &[u8]| {
    CHANNEL.with_borrow_mut(|pair| {
        let (aad, body) = data.split_at(data.len().min(8));
        // Raw bytes from an attacker.
        assert!(pair.1.open(data, aad).is_err());

        // A real record, changed as the input says, then delivered untouched.
        // A channel carries a limited number of records, so a long run has to
        // start a new one when this one is used up.
        let record = pair.0.seal(body, aad).unwrap_or_else(|error| {
            assert_eq!(error, AegisError::SessionExhausted);
            *pair = channel();
            pair.0.seal(body, aad).expect("seal")
        });
        let server = &mut pair.1;
        let mut changed = record.clone();
        for edit in body.as_chunks::<3>().0.iter().take(4) {
            let at = usize::from(u16::from_le_bytes([edit[0], edit[1]])) % changed.len();
            changed[at] ^= edit[2];
        }
        if changed != record {
            assert!(server.open(&changed, aad).is_err());
        }
        let shorter = body.first().map_or(0, |&n| usize::from(n) % record.len());
        assert!(server.open(&record[..shorter], aad).is_err());
        let message = server.open(&record, aad).expect("untouched record");
        assert_eq!(message.expect("data").as_slice(), body);
        assert!(server.open(&record, aad).is_err(), "replay");
    });
});
