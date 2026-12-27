# Contributing

## Before opening a pull request

Run the following locally:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build --all-features --release
```

Include tests for behavior changes and document security-relevant design
decisions. Do not include secrets, private keys, real sensitive plaintext, or
production credentials in tests, fixtures, logs, or issues.

## Cryptographic changes

Cryptographic primitives and protocol composition are security-sensitive.
Do not introduce custom cryptographic algorithms or change key derivation,
nonce handling, serialization, or algorithm parameters without:
- explaining the threat-model impact;
- documenting standards and dependency versions;
- adding positive, negative, malformed-input, and interoperability tests;
- requesting independent review.

Passing CI is necessary but does not prove cryptographic security.

## Pull request expectations

Keep changes focused, explain compatibility impact, update documentation, and
include the exact commands and results used for validation.
