# AEGIS Zero Threat Model

Status: preliminary engineering document; not an independent assessment.

## System under review

The current implementation is an experimental client-initiated hybrid channel
prototype. It uses ephemeral X25519 and ML-KEM-1024 key establishment, server
identity signatures using Ed25519 and ML-DSA-87, HKDF-SHA-512 key derivation,
and ordered authenticated records. This description identifies implementation
choices; it is not a claim of standards validation or security certification.

## Assets

- Confidentiality and integrity of application plaintext.
- Long-term server identity signing seed.
- Ephemeral X25519 and ML-KEM private key material.
- Derived directional record keys and key-confirmation material.
- Channel binding and application identity/context.
- Integrity of build inputs, dependencies, release artifacts, and security logs.

## Trust boundaries and assumptions

- The client obtains the server's identity public key through an authenticated
  out-of-band trust mechanism. Receiving it from the same untrusted channel
  does not authenticate the server.
- The operating system random-number generator is correctly seeded and
  available. RNG failure must not be silently ignored.
- The host OS, compiler, runtime, and dependency supply chain are not already
  compromised.
- The application supplies a unique, stable context and correctly scoped AAD.
- Network transport delivers complete records in order. The record layer
  rejects replay/reordering but cannot detect truncation of the final records
  without application-level end-of-stream semantics.
- Client authentication is not provided by the current handshake.

## Adversary capabilities considered

- Observe, delay, drop, reorder, replay, truncate, inject, and modify handshake
  messages and encrypted records.
- Attempt server impersonation with an untrusted identity key.
- Submit malformed public keys, ciphertexts, signatures, contexts, and records.
- Attempt downgrade, cross-protocol, cross-session, and reflection attacks.
- Observe packet sizes and timing.

## Important unresolved risks

1. The protocol is custom and has not received independent cryptographic
   protocol analysis. Prefer a widely reviewed standard protocol and vetted
   implementation where the deployment permits it.
2. The ML-KEM and ML-DSA Rust implementations used here state that they have
   not been independently audited. Algorithm standardization does not equal
   implementation assurance.
3. Client authentication and authorization are external responsibilities.
4. The long-term identity seed requires a defined protected storage, rotation,
   revocation, backup, and recovery design. An in-memory seed API is not a
   production key-management solution.
5. The server handshake currently seeds a zeroizing ChaCha20-based CSPRNG
   through a fallible OS-entropy interface before calling ML-KEM's caller-RNG
   encapsulation API. An injected entropy-failure unit test checks that the
   KEM operation is not invoked on failure. This mitigates the previously
   identified infallible RNG panic path, but does not establish DRBG validation,
   formal correctness, side-channel resistance, or independent review. The
   ML-KEM implementation itself remains unaudited.
6. Record plaintext and intermediate secret lifetimes require careful review.
   Decrypted plaintext is returned in a zeroizing buffer; callers must not
   copy it into ordinary non-zeroizing allocations without a documented need.
7. Side-channel resistance, fault resistance, memory remanence, allocator
   behavior, and platform-specific hardening have not been independently
   established.
8. No HSM/TPM integration, secure boot policy, deployment hardening, tenant
   isolation, rate limiting, or operational monitoring is included in this
   library.
9. The current record layer uses a single AES-256-GCM AEAD with independent
   directional keys. The 96-bit nonce is a fixed four-byte prefix followed by
   a 64-bit sequence number; this construction requires strict session state
   and must never be reused across the same key. A 1 GiB per-direction data
   budget and 2^20-record limit force re-handshake before excessive GCM use.
10. No CAVP, CMVP/FIPS 140-3, Common Criteria, or national approval has been
    obtained.

## Required security gates before production consideration

- Independent review of the protocol and threat model.
- Conformance testing against published ML-KEM and ML-DSA test vectors.
- Verified randomness behavior with no panic or silent fallback.
- Explicit key lifecycle and protected identity-key storage.
- Client authentication, authorization, replay/truncation semantics, and
  application-level channel-binding rules.
- Fuzzing of every parser and state transition.
- Cross-platform interoperability and failure-injection tests.
- Side-channel and implementation review on each supported target.
- Dependency audit, SBOM, reproducible build evidence, signed artifacts, and
  vulnerability-response process.
- Independent penetration test and cryptographic audit.

## Security claims policy

Passing unit tests or CI does not prove protocol security. Do not claim
post-quantum security, FIPS validation, Common Criteria certification, or
government approval for the platform until the exact version, configuration,
and module boundary have passed the applicable independent evaluation.
