# AEGIS Zero

AEGIS Zero is a security-focused Rust project developing cryptographic
building blocks with an evidence-driven path toward independent assessment.

> **Security status:** research and development only. This code is not
> certified, has not completed an independent cryptographic audit, and must
> not protect regulated, classified, safety-critical, or production-sensitive
> information.

## Current implemented scope

- HKDF-SHA-256 key derivation with explicit domain separation.
- XChaCha20-Poly1305 authenticated-encryption envelope with a versioned
  packet format and authenticated application data.
- Secret-key zeroization on drop and zeroizing plaintext return buffers.
- Tests for round trips, tampering, malformed packets, and AAD mismatch.

The key-derivation API expects high-entropy input keying material from a
separately reviewed key-establishment mechanism. It does not implement key
establishment or peer authentication.

## Deliberate exclusions

This baseline does not implement ML-KEM, ML-DSA, a network protocol, mutual
authentication, replay protection, forward secrecy, HSM integration, or a
validated cryptographic module. Legacy Kyber/Dilithium dependencies were
removed from the active crate pending a standards-conformant replacement and
independent review. Do not infer post-quantum security from this release.

## Build and test

Run these commands with a current stable Rust toolchain:

    cargo fmt --all -- --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo test --all-features
    cargo build --release --all-features

## Security and certification

See SECURITY.md, docs/THREAT_MODEL.md, and docs/CERTIFICATION_SCOPE.md.

Certification requires an eligible implementation, a defined module boundary,
independent laboratory testing, and a verifiable decision from the relevant
certification authority. CI success is not certification.
