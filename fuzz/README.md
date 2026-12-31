# AEGIS Zero fuzz targets

These are adversarial parser/handshake harnesses, not a proof of protocol
security. The deterministic identity seed is only a fuzz fixture.

## Prerequisites

Install the Rust nightly toolchain and cargo-fuzz:

```sh
rustup toolchain install nightly
cargo +nightly install cargo-fuzz
```

## Run

From the repository root:

```sh
cargo +nightly fuzz run handshake -- -max_total_time=300
cargo +nightly fuzz run identity_key -- -max_total_time=300
```

For longer campaigns, preserve the generated corpus and crash artifacts.
Run on a disposable CI worker with CPU, memory and wall-clock limits. Review
every crash and minimize it before changing production code.

## Scope and limitations

- `handshake` feeds arbitrary context and ClientHello bytes into the public
  server handshake API.
- `identity_key` feeds arbitrary byte strings into public-key decoding.
- The targets do not model a network server, rate limiting, concurrent I/O,
  storage durability, power loss, hardware faults, or side channels.
- A clean fuzz run is evidence only for the duration, corpus and platforms
  actually tested. It is not a security certification.
