# AEGIS Zero Threat Model

## Status and scope

This document describes the intended review boundary for the current
experimental prototype. It is not a security certification, formal proof, or
claim that the implementation meets a standard.

## Assets

- Confidential plaintext and decrypted application data.
- X25519 and post-quantum private keys.
- Ephemeral shared secrets and derived session keys.
- Ciphertexts, nonces, signatures, public keys, and protocol metadata.
- Build and release integrity.

## Adversaries

The design should eventually account for:
- Network attackers who can observe, replay, reorder, truncate, or modify
  packets.
- Active attackers who can submit malformed public keys, ciphertexts,
  signatures, and oversized inputs.
- Attackers with access to logs, crash dumps, backups, or partially trusted
  host processes.
- Supply-chain attackers who compromise dependencies, build actions, or
  release artifacts.
- Future cryptanalytic capabilities, including quantum-capable adversaries.

## Security goals

- Confidentiality and integrity of encrypted messages.
- Authentication of the intended protocol context and message metadata.
- Robust rejection of malformed or modified inputs.
- Separation between sessions, peers, protocol versions, and purposes.
- Protection of long-term and ephemeral secret material where the platform
  permits it.
- Reproducible and reviewable builds.

## Out of scope for the current prototype

The current repository does not establish:
- Peer identity authentication or certificate/key distribution.
- Replay protection, sequence numbers, or a complete wire protocol.
- Forward secrecy guarantees across server-key compromise.
- Resistance to all timing, cache, power, or other side channels.
- Secure key storage, backup, rotation, revocation, or hardware isolation.
- Formal hybrid-combiner security or standards compliance.
- Availability under denial-of-service.

## Required review questions

Before production use, reviewers must verify:
1. Exact algorithm standards and parameter sets used by every dependency.
2. A formally reviewed hybrid combiner and KDF with unambiguous,
   domain-separated inputs, protocol-version binding, and documented entropy
   assumptions. The current BLAKE3 derive-key construction is experimental and
   is not a substitute for a reviewed hybrid combiner.
3. Nonce uniqueness requirements and safe behavior across process restarts,
   concurrency, and key reuse.
4. Explicit packet framing, versioning, lengths, algorithm identifiers, and
   authenticated metadata.
5. Rejection of low-order/invalid classical public keys and malformed inputs.
6. Replay handling and peer authentication at the protocol layer.
7. Secret zeroization coverage, including temporary buffers and dependency
   internals, without claiming guarantees the platform cannot provide.
8. Dependency provenance, lockfile integrity, CI action pinning, and release
   artifact verification.
9. Independent cryptographic review, fuzzing, and cross-implementation tests.
10. Migration and conformance testing for final NIST ML-KEM and ML-DSA APIs;
    the present Kyber/Dilithium dependencies must not be labeled standards-
    compliant without evidence.

## Release gate

Do not advertise the project as production-ready, quantum-safe, certified, or
compliant until the relevant standards mapping, independent audit, and release
gates are complete.


## Dependency audit findings (2026-12)

The current RustSec audit reports the following issues in the legacy
`pqcrypto-*` dependency family:

- `RUSTSEC-2026-0585`: `pqcrypto-mlkem` does not perform all FIPS 203 input
  checks required for encapsulation and decapsulation.
- `RUSTSEC-2026-0586`: the AVX2 ML-DSA verifier in `pqcrypto-mldsa` can accept
  non-conforming signatures and reject a class of valid signatures.
- `RUSTSEC-2026-0657`: `pqcrypto-mldsa::sign_ctx` can return uninitialized
  heap memory for contexts longer than 255 bytes.
- The RustSec database also marks the PQClean-backed `pqcrypto-*` crates as
  unmaintained.

These findings are release blockers. Do not suppress them with audit ignores
or claim a clean audit. The preferred migration targets are the maintained
RustCrypto `ml-kem` and `ml-dsa` crates, subject to API migration, test-vector
validation, dependency review, and independent security review. Until that
migration is complete and re-audited, this project remains experimental and
must not be used for production secrets.
