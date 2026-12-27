# AEGIS Zero (English summary)

A **serverless vault** for text and files. The page encrypts your data on your own device (AES-256-GCM, keys from
PBKDF2-HMAC-SHA512) and splits the key into *n* shards using Shamir secret sharing. You need *k* shards (and, if you
chose one, a passphrase) to open it. No account, no upload, no network.

It also has a built-in **authenticator** tab (TOTP, RFC 6238, SHA-1/256/512) that can store accounts inside the same
encrypted container.

The main document is the specification (`spec/FORMAT.md`, `spec/TOTP.md`). Three independent implementations
(Rust, Haskell, JavaScript) are tested against each other and must produce byte-identical results.

## Use it

1. Download `index.html` and `SHA512SUMS` from the latest **Release**.
2. Verify the SHA-512 and, on a computer with `gh`, the build attestation: see [`docs/VERIFIKASI.md`](docs/VERIFIKASI.md) (Indonesian; the commands are universal).
3. Open the file in a clean browser profile, ideally in airplane mode. The page clears secrets after 15 minutes of inactivity.
4. Store shards in different places. Pick passphrases from the generator, not from your head.

Command line: `engine/` builds the `aegis` CLI (`cargo build --release`). Containers made by the page open in the CLI and vice versa.

## What it does not do

- It is not "unhackable" and it is not formally proven. It is differential testing plus mutation testing (31 planted bugs, all caught).
- A compromised device, leaked shards, or a weak passphrase defeat everything.
- Third-party services accept only SHA-1/6-digit/30-second TOTP, and TOTP can be phished. Passkeys or hardware keys are stronger.
- Not independently audited. Do not make it the only protection for high-value assets.
- Quantum computers: no component is known to break (Shamir is information-theoretic; AES-256 keeps about 128-bit security against Grover; SHA-512 is fine).
  The delivery path (TLS, GitHub account, Sigstore signatures) uses elliptic curves and is not quantum-safe, which is why the page is a single file you can verify by hash and keep offline.

Details: [`THREAT_MODEL.md`](THREAT_MODEL.md) (Indonesian). Report vulnerabilities privately: see [`SECURITY.md`](SECURITY.md).

License: Apache-2.0 (see `LICENSE`).
