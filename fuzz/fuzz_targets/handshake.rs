//! Both handshake parsers must answer any bytes with an error or a result,
//! never with a panic.
#![no_main]

use std::sync::OnceLock;

use aegis_zero::{
    server_handshake, ClientHandshake, IdentitySecretKey, CLIENT_HELLO_LEN, SERVER_HELLO_LEN,
};
use libfuzzer_sys::fuzz_target;

/// The first byte of every handshake message.
const VERSION: u8 = 5;

/// The same bytes cut or padded to the length the parser expects, so that the
/// fuzzer gets past the first check.
fn shaped(data: &[u8], len: usize) -> Vec<u8> {
    let mut message = vec![VERSION];
    message.extend_from_slice(data);
    message.resize(len, 0);
    message
}

fuzz_target!(|data: &[u8]| {
    static IDENTITY: OnceLock<IdentitySecretKey> = OnceLock::new();
    let identity = IDENTITY.get_or_init(|| IdentitySecretKey::from_seed(&[7; 64]));

    let _ = server_handshake(identity, data, b"fuzz");
    let _ = server_handshake(identity, &shaped(data, CLIENT_HELLO_LEN), b"fuzz");

    // Nobody without the server's key can complete the client's side.
    let public = identity.public_key();
    for reply in [data.to_vec(), shaped(data, SERVER_HELLO_LEN)] {
        let (pending, _) = ClientHandshake::start().expect("randomness");
        assert!(pending.finish(&public, &reply, b"fuzz").is_err());
    }
});
