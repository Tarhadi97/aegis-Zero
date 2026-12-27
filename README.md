# AEGIS Zero

**AEGIS Zero** is an experimental Rust cryptography project exploring hybrid
classical and post-quantum key establishment, authenticated encryption, and
digital signatures.

> **Security status: experimental.** This repository is not yet independently
> audited or certified. Do not use it for production, regulated, classified,
> financial, medical, or safety-critical secrets.

## Current design

The current prototype contains:

- X25519 for classical key agreement.
- Kyber1024 through the current `pqcrypto-kyber` dependency for post-quantum
  key encapsulation.
- A BLAKE3-based key derivation construction.
- AES-256-GCM and XChaCha20-Poly1305 authenticated-encryption layers.
- Dilithium5 through the current `pqcrypto-dilithium` dependency for
  post-quantum signatures.
- Zeroization support for selected session-key material and intermediate buffers.
- Input limits: 16 MiB plaintext, 64 KiB AAD, and 1 KiB context.
- Fallible encapsulation/decapsulation APIs and rejection of non-contributory X25519 peer keys.

These are descriptions of the present code, **not a claim of NIST-standard
algorithm conformance or proven hybrid security**. The current Kyber/Dilithium
crate APIs must not be treated as ML-KEM/ML-DSA compatibility. Migration to the
final NIST standards remains a required engineering task. The Kyber and Dilithium
crate/API versions must be assessed against current ML-KEM and ML-DSA standards
before any compatibility or compliance claim is made.

## Goals for the engineering foundation

1. Reproducible builds with a committed dependency lockfile.
2. Formatting, linting, unit/integration tests, and release builds in CI.
3. Automated dependency and supply-chain checks.
4. Explicit protocol framing, versioning, input bounds, and domain separation.
5. Documented threat model and key lifecycle.
6. Independent cryptographic and implementation review before production use.

## Build and test

Install a current stable Rust toolchain, then run:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build --all-features --release
```

CI currently resolves dependencies and uses `--locked` within each job. A
reviewed, committed `Cargo.lock` is still required for reproducible releases.

## Repository structure

- `src/lib.rs` — current library implementation.
- `tests/` — integration tests.
- `.github/workflows/` — CI and security automation.
- `SECURITY.md` — vulnerability reporting and security status.

## API compatibility note

The hybrid `encapsulate` and `decapsulate` functions now return
`Result`; callers must handle failures. The session-key derivation API also
returns `Result`. Do not use a fixed context across unrelated protocols or
peers; bind a unique, authenticated protocol context at the application layer.

## Security reporting

See [SECURITY.md](SECURITY.md). Please report suspected vulnerabilities
privately rather than posting exploit details in a public issue.
