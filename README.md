# aegis-Zero

An experimental Rust library for a hybrid post-quantum secure channel.

[Bahasa Indonesia](README.id.md)

> **Not independently audited and not certified. Do not use it to protect real
> data.** For production, use TLS 1.3 with the hybrid group `X25519MLKEM768`.

## What it uses

| Part | Choice |
|---|---|
| Key exchange | X25519 + ML-KEM-1024 (FIPS 203), one-time keys on both sides |
| Server authentication | Ed25519 + ML-DSA-87 (FIPS 204); both must verify |
| Client authentication | optional, same two algorithms, bound to the channel |
| Key derivation | HKDF-SHA-512 over the whole handshake, with key confirmation |
| Records | AES-256-GCM inside XChaCha20-Poly1305, keys per direction, counter nonces |
| End of stream | authenticated closing record |

## Usage

```rust
use aegis_zero::{server_handshake, ClientHandshake, IdentitySecretKey};

fn main() -> Result<(), aegis_zero::AegisError> {
    // Once: create and safely store a seed. Clients get the public key.
    let seed = IdentitySecretKey::generate_seed()?;
    let server_key = IdentitySecretKey::from_seed(&seed);
    let server_public = server_key.public_key(); // hand out by a trusted route

    // Every connection:
    // 1. The client sends client_hello.
    let (pending, client_hello) = ClientHandshake::start()?;
    // 2. The server answers with server_hello.
    let (mut server, server_hello) = server_handshake(&server_key, &client_hello, b"app-v1")?;
    // 3. The client checks the server.
    let mut client = pending.finish(&server_public, &server_hello, b"app-v1")?;

    let record = client.seal(b"hello", b"header")?;
    let message = server.open(&record, b"header")?.expect("data");
    assert_eq!(message.as_slice(), b"hello");

    // Say "nothing is missing" before hanging up.
    let goodbye = client.close(b"")?;
    assert_eq!(server.open(&goodbye, b"")?, None);
    Ok(())
}
```

To recognise clients, each client has its own key and sends
`session.prove_client(&client_key)` as its first message; the server checks it
with `session.verify_client(&client_public, &proof)`.

`examples/interop.rs` shows how to frame the messages over a byte stream.

## Stored data and audit log

`vault` encrypts stored values with one key per person and binds each value to its
place; `ledger` keeps a signed, tamper-evident audit log. Neither has been
reviewed by a cryptographer. Read [docs/VAULT.md](docs/VAULT.md) (Indonesian)
first.

## Rules for the application

* Get the other side's public key through a route you trust.
* Send every record exactly once and in order. If sending fails, never seal the
  data again on the same session: resend the same bytes or start over.
* If several threads send on one session, hold one lock around both `seal` and
  the write, so that records leave in the order they were sealed.
* After any error from `open`, drop the connection.
* If the connection ends while `peer_closed()` is false, data is missing.
* Never clone or restore a virtual machine that holds a session: it cannot be
  detected. (A `fork` is: the copy gets an error.)
* Limit the rate and number of handshakes, and set network timeouts.
* Handshakes need about 400 KiB of stack; very small thread stacks overflow.

## Documents

* [Protocol and test vectors](docs/PROTOCOL.md)
* [Threat model](docs/THREAT_MODEL.md): what is and is not protected
* [Audit findings](docs/AUDIT.md) (in Indonesian)
* [Certification evidence plan](docs/CERTIFICATION_EVIDENCE_PLAN.md)
* [Security policy](SECURITY.md)

## Testing

```sh
cargo test                       # unit, attack and failure tests
cargo build --example interop    # cross-check against OpenSSL:
python3 -m venv .venv
.venv/bin/pip install --require-hashes --only-binary=:all: -r interop/requirements.txt
.venv/bin/python interop/interop.py target/debug/examples/interop
```

Fuzzing needs [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and a nightly
toolchain: `cargo +nightly fuzz run <target>` (targets: `handshake`, `public_key`,
`signature`, `record`, `ledger`, `vault`, `trust_registry`).

Licensed under [Apache-2.0](LICENSE).
