# AEGIS Zero

AEGIS Zero is an experimental Rust cryptographic-engine project exploring
classical and post-quantum cryptographic building blocks.

> **Security status:** research and development only. This repository is not
> certified or approved for classified, government, national-security,
> safety-critical, or production deployment. Automated CI success is not a
> security certification.

## Current engineering scope

The current source tree contains:
- AES-256-GCM and XChaCha20-Poly1305 authenticated encryption components;
- X25519 key agreement and a Kyber-family KEM integration;
- a Dilithium-family detached-signature integration;
- Rust tests for hybrid key agreement, authenticated encryption, tamper
  detection, and signature verification.

These are implementation components, not proof that the complete protocol is
secure. In particular, peer authentication, transcript binding, key
confirmation, downgrade resistance, key lifecycle, nonce policy, side-channel
behaviour, and failure handling require further design and independent review.

## Build and test

Install a current stable Rust toolchain, then run:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo build --release --all-features
```

## Security

Read [SECURITY.md](SECURITY.md) before reporting a vulnerability. Do not use
this software to protect sensitive or regulated information until the
cryptographic protocol has been independently reviewed and the target
deployment has completed its applicable certification and authorization.

## Standards and deployment

The project aims to track relevant standards such as NIST FIPS 203 (ML-KEM),
FIPS 204 (ML-DSA), and applicable classical cryptographic guidance. The
specific algorithm identifiers, implementation versions, parameter sets, and
conformance test vectors must be verified before claiming standards
conformance. National deployment approval is jurisdiction- and use-case-
specific; there is no universal approval that automatically permits use in
every country.
