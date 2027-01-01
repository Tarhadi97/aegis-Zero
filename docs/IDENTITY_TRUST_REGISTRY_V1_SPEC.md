# Identity trust registry v1 — implementation specification

Status: proposed API and wire-format specification. No runtime behavior is changed by this document.

## 1. Scope and security boundary

This stage defines a deterministic, in-memory trust-state verifier. It does not provide durable storage, trusted time, a network control plane, hardware-backed monotonic state, or automatic discovery.

The integrating application remains responsible for securely bootstrapping and storing the administrative public key; durably persisting registry snapshots and the highest accepted generation; supplying an independently protected rollback anchor when rollback resistance is required; and distributing updates with a freshness/offline policy.

The library must never describe a local file plus a counter stored beside it as rollback-resistant.

## 2. Decisions for v1

1. Verifier, not persistence engine: storage is application-owned.
2. One administrative authority per registry, configured out of band. Authority rotation is out of scope and requires a separately reviewed root-transition protocol.
3. Registry updates use the existing Ed25519 + ML-DSA-87 identity signature primitive under a new registry-specific domain label. Peer identity keys cannot authorize updates unless explicitly configured as the administrative authority.
4. Canonical key identifier: SHA-256("AEGIS-ZERO identity key id v1\\0" || serialized_identity_public_key). The serialized key must be exactly IDENTITY_PUBLIC_KEY_LEN bytes and pass IdentityPublicKey::from_bytes. The ID is the full 32-byte digest.
5. No wall-clock validity in v1. Expiry and trusted-time semantics are deferred.
6. Terminal revocation: a revoked key ID cannot become active again in an ordinary update. Recovery requires a new key pair and a new ID.
7. Atomic rotation: add a new active ID and revoke the old ID in the same signed generation. No overlap window in v1.
8. Fail closed: invalid signatures, malformed encodings, duplicate IDs, generation rollback, and conflicting transitions reject the entire update without mutating current state.

## 3. Canonical encoding

All integers are unsigned big-endian. No optional fields, unknown fields, duplicate entries, trailing bytes, or non-canonical ordering are accepted.

A snapshot body contains fixed magic AZTR; format version 1; registry identifier (32 bytes, configured by the application); generation (u64); entry count (u32); and entries sorted by ascending 32-byte key ID.

Each entry contains key ID (32 bytes); state (1 = active, 2 = revoked); serialized public key length (u32); and serialized public key bytes.

A revoked entry retains the public key bytes so the verifier can recompute and validate its ID. Snapshot size and entry count must have hard limits before allocation. Duplicate IDs and non-strict ordering are rejected.

The signed update envelope contains the exact canonical snapshot body and a fixed-length hybrid signature. The signature input is domain-separated with AEGIS-ZERO trust registry update v1 and covers the complete body byte-for-byte.

## 4. State transition rules

- Initial state must be explicitly provisioned by the application; an empty or missing trust root is not implicitly trusted.
- The first accepted generation is the configured bootstrap generation. Subsequent updates must be exactly current_generation + 1; gaps are rejected in v1.
- An update must verify under the configured administrative authority before candidate state is accepted.
- Every active entry must have a valid public key and matching canonical ID.
- A previously revoked ID must remain revoked in all later generations.
- A key ID cannot be rebound to different public-key bytes.
- A transition is committed only after the complete candidate state passes all checks. Any error leaves the prior state unchanged.
- The application must compare generation against its independently stored high-water mark before accepting a snapshot after restart. Without an independent anchor, rollback resistance is not provided.

## 5. Proposed Rust API boundary

Names are provisional and must be checked against crate conventions:

- IdentityKeyId([u8; 32]): opaque, comparable identifier with a read-only byte accessor.
- TrustEntryState: Active or Revoked.
- TrustRegistrySnapshot: validated canonical state; no public unchecked constructor.
- TrustRegistryVerifier: configured with the administrative IdentityPublicKey and registry ID; verifies signed updates and produces a new snapshot.
- TrustRegistrySnapshot::lookup(key_id): returns an active peer key only; revoked and unknown keys are indistinguishable to ordinary authentication callers.
- TrustRegistryVerifier::apply(current, envelope): returns a new state or an error, never mutates current.

The existing handshake APIs that accept IdentityPublicKey remain available for source compatibility in v1. Documentation must clearly label them as caller-trusted-key APIs. A later additive helper may resolve an active key from a verified snapshot before invoking existing handshake verification.

## 6. Error behavior

Use typed errors for malformed encoding, invalid public key, invalid signature, wrong registry, generation rollback/gap, duplicate ID, key-ID mismatch, revoked-key reactivation, size limit, and invalid state transition. Avoid returning secret or key-material bytes in error messages.

## 7. Required tests before implementation is complete

- Known-answer key-ID test and domain-separation test.
- Key-ID changes when any serialized public-key byte changes.
- Canonical ordering and rejection of duplicate/out-of-order entries.
- Truncated, oversized, trailing-byte, unknown-version and malformed-key rejection.
- Invalid administrative signature leaves prior state unchanged.
- Wrong registry ID, stale generation, skipped generation and conflicting generation rejection.
- Revocation is terminal across multiple generations.
- Rotation add-and-revoke is atomic; partial rotation is rejected by policy.
- Snapshot serialization is deterministic regardless of insertion order.
- Fuzz parser and transition function; enforce allocation bounds before allocation.
- Property tests proving failed updates never mutate the prior verified state.

## 8. Explicitly deferred

Administrative-root rotation/recovery, trusted time, expiring keys, bounded overlap windows, persistent adapters, anti-rollback hardware, transparency logs, distributed consensus, network distribution, and automatic migration of application-managed raw keys.

These require separate threat models and platform-specific guarantees. Do not imply they are implemented by this specification.