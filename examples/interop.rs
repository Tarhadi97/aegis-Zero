//! Speaks the protocol over standard input and output, for `interop/interop.py`.
//!
//! Every message travels as a frame: its length as four little-endian bytes, then
//! the bytes. A program using a socket does the same, and must likewise refuse an
//! oversized length before allocating memory for it.
//!
//! Usage: `interop server|client <own seed, hex> <peer public key, hex>`, or
//! `interop vault` to exchange stored data and audit checkpoints.

use std::error::Error;
use std::io::{Read, Write};

use aegis_zero::{
    ledger, server_handshake,
    vault::{Keyring, Place},
    ClientHandshake, IdentityPublicKey, IdentitySecretKey, Session, MAX_PLAINTEXT_LEN,
    RECORD_OVERHEAD,
};

const CONTEXT: &[u8] = b"interop";
const AAD: &[u8] = b"frame";

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn send(frame: &[u8]) -> Result<()> {
    let mut output = std::io::stdout().lock();
    output.write_all(&u32::try_from(frame.len())?.to_le_bytes())?;
    output.write_all(frame)?;
    output.flush()?;
    Ok(())
}

fn receive() -> Result<Vec<u8>> {
    let mut input = std::io::stdin().lock();
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let length = usize::try_from(u32::from_le_bytes(length))?;
    if length > MAX_PLAINTEXT_LEN + RECORD_OVERHEAD {
        return Err("frame too large".into());
    }
    let mut frame = vec![0; length];
    input.read_exact(&mut frame)?;
    Ok(frame)
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err("not hexadecimal".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&text[i..i + 2], 16)?))
        .collect()
}

fn main() -> Result<()> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments == ["vault"] {
        return stored_data();
    }
    let [role, seed, peer] = arguments.as_slice() else {
        return Err("usage: interop server|client <seed hex> <peer public key hex>".into());
    };
    let seed: [u8; 64] = unhex(seed)?.try_into().map_err(|_| "a seed is 64 bytes")?;
    let own = IdentitySecretKey::from_seed(&seed);
    let peer = IdentityPublicKey::from_bytes(&unhex(peer)?)?;

    // Identity keys and ordinary signatures.
    send(&own.public_key().to_bytes())?;
    send(&own.sign(b"interop")?)?;
    peer.verify(b"interop", &receive()?)?;

    match role.as_str() {
        "server" => serve(&own, &peer),
        "client" => connect(&own, &peer),
        _ => Err("the role is server or client".into()),
    }
}

/// Each side opens what the other sealed, and checks what the other signed.
fn stored_data() -> Result<()> {
    let master: [u8; 32] = receive()?.try_into().map_err(|_| "a key is 32 bytes")?;
    let (subject, record, field) = (receive()?, receive()?, receive()?);
    let version = receive()?.try_into().map_err(|_| "a version is 8 bytes")?;
    let (wrapped, sealed) = (receive()?, receive()?);
    let seed: [u8; 64] = receive()?.try_into().map_err(|_| "a seed is 64 bytes")?;
    let name = receive()?;
    let events = [receive()?, receive()?, receive()?];
    let checkpoint = receive()?;

    let keyring = Keyring::new(7, &master);
    let place = Place {
        record: &record,
        field: &field,
        version: u64::from_be_bytes(version),
    };
    let value = keyring
        .open_subject(&subject, &wrapped)?
        .open(&place, &sealed)?;
    let auditor = IdentitySecretKey::from_seed(&seed);
    let log = ledger::verify(&name, &events, &checkpoint, &auditor.public_key())?;

    let (key, wrapped) = keyring.create_subject(&subject)?;
    send(&value)?;
    send(&wrapped)?;
    send(&key.seal(&place, &value)?)?;
    send(&log.checkpoint(&auditor)?)
}

/// Opens the next record, which must carry data.
fn open_data(session: &mut Session) -> Result<Vec<u8>> {
    match session.open(&receive()?, AAD)? {
        Some(data) => Ok(data.to_vec()),
        None => Err("closed too early".into()),
    }
}

fn serve(own: &IdentitySecretKey, client: &IdentityPublicKey) -> Result<()> {
    let (mut session, hello) = server_handshake(own, &receive()?, CONTEXT)?;
    send(&hello)?;
    let proof = open_data(&mut session)?;
    session.verify_client(client, &proof)?;

    // Echo until the client closes, then close too.
    while let Some(message) = session.open(&receive()?, AAD)? {
        send(&session.seal(&message, AAD)?)?;
    }
    send(&session.close(AAD)?)
}

fn connect(own: &IdentitySecretKey, server: &IdentityPublicKey) -> Result<()> {
    let (pending, hello) = ClientHandshake::start()?;
    send(&hello)?;
    let mut session = pending.finish(server, &receive()?, CONTEXT)?;
    let proof = session.prove_client(own)?;
    send(&session.seal(&proof, AAD)?)?;

    for message in [Vec::new(), b"hello".to_vec(), vec![0xa5; 100_000]] {
        send(&session.seal(&message, AAD)?)?;
        if open_data(&mut session)? != message {
            return Err("the echo differs".into());
        }
    }
    send(&session.close(AAD)?)?;
    match session.open(&receive()?, AAD)? {
        None => Ok(()),
        Some(_) => Err("expected the closing record".into()),
    }
}
