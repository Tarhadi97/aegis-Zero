# AEGIS Zero Threat Model (Initial Baseline)

Status: engineering baseline; not an independent security assessment.

## Scope

This document covers only the versioned authenticated-encryption envelope and
HKDF-SHA-256 key derivation currently implemented in the Rust crate. It does
not claim to cover a complete communications protocol, identity system,
network service, hardware security module, or deployment environment.

## Assets

- Confidentiality and integrity of plaintext protected by the envelope.
- The 256-bit session key and the input keying material used to derive it.
- Application-associated metadata supplied as AAD.
- Version and format integrity of serialized packets.

## Trust assumptions

- The operating system CSPRNG is correctly seeded and operational.
- The caller supplies high-entropy secret IKM from a separately reviewed
  key-establishment mechanism.
- The caller authenticates peers and binds the correct protocol transcript,
  identity, role, and session context before using the derived key.
- The runtime, compiler, target platform, and dependencies are not compromised.

## Adversary capabilities considered

- Read, modify, truncate, replay, reorder, or inject serialized envelopes.
- Supply incorrect AAD or malformed packet bytes.
- Observe public packet lengths and timing.
- Cause ordinary API errors and resource pressure.

## Explicitly out of scope / unresolved

- Peer authentication, authorization, replay windows, forward secrecy, key
  rotation, distributed key storage, HSM integration, and protocol state.
- Side-channel resistance on specific CPUs and operating systems.
- Compromised host, malicious kernel, physical attacks, fault injection, and
  supply-chain compromise.
- Post-quantum security: this baseline does not implement ML-KEM or ML-DSA.
- FIPS 140-3, CAVP, Common Criteria, or any other certification.

## Required next controls

1. Specify and review the authenticated key-establishment protocol.
2. Integrate a maintained, standards-conformant ML-KEM implementation only
   after API, test-vector, side-channel, and licensing review.
3. Add transcript binding, mutual authentication, key confirmation, replay
   protection, and downgrade resistance at protocol level.
4. Define key lifecycle, rotation, revocation, and hardware-backed storage.
5. Conduct independent cryptographic design and implementation reviews.
6. Establish fuzzing, interoperability vectors, supported-platform matrix,
   reproducible builds, SBOM, and vulnerability response evidence.
