# Identity lifecycle design proposal

Status: design proposal only. This document does not implement a trust store,
revocation, key rotation, persistence, or network distribution.

## Context

The protocol authenticates peers against an `IdentityPublicKey` supplied by
the integrating application. The library does not currently provide a
versioned trust registry or a revocation mechanism. Applications must obtain
keys through an independently trusted route.

A registry added to the protocol core without a clearly defined trust root,
durable monotonic state, authenticated update channel, and rollback policy
would create a false sense of protection. This proposal therefore records the
security requirements before implementation.

## Required security properties

1. **Stable identity:** each key record has a canonical identifier derived
   from the complete serialized public key using a documented cryptographic
   hash and domain separator. A caller-supplied label is metadata, not identity.
2. **Versioned state:** every trust-store update has a monotonically increasing
   generation and an authenticated digest of the complete resulting state.
3. **Authenticated updates:** updates are signed by an explicitly configured
   administrative authority. The authority and its bootstrap procedure are
   outside the peer key being managed.
4. **Rollback resistance:** implementations persist the highest accepted
   generation in storage that cannot be silently rolled back with the registry
   file. If that guarantee is unavailable, the API must expose the limitation
   and fail closed when it detects a generation decrease.
5. **Revocation:** revocation is terminal for a key identifier. A revoked key
   cannot be reactivated by an ordinary update; recovery requires a new key
   identifier and an explicitly authorized recovery procedure.
6. **Rotation:** old and new keys may overlap only within a bounded,
   explicitly configured transition window. The new key must be authenticated
   by the trust authority or by a pre-authorized transition statement.
7. **Expiry and time:** validity checks require a trusted time source. The
   library must not silently assume the local wall clock is trustworthy.
8. **Fail closed:** unknown, expired, revoked, malformed, stale, or
   unauthenticated registry state must not authenticate a peer.
9. **Auditability:** state transitions record actor, generation, key
   identifier, reason code, and resulting state digest. Never record secret
   key material.
10. **Separation of duties:** trust administration is distinct from handshake
    signing keys. Compromise of one peer identity key must not automatically
    grant authority to rewrite the trust registry.

## API design questions to resolve before implementation

- Is the registry a library-owned in-memory verifier, or does the application
  own persistence and provide a verified snapshot to the library?
- Which administrative signature scheme and key lifecycle are supported?
- How is the administrative root bootstrapped, rotated, and recovered?
- What durable monotonic store is available on each supported platform?
- What is the policy for clock rollback, offline clients, and stale revocation
  information?
- How are simultaneous updates ordered and conflicting generations rejected?
- What compatibility guarantees apply to existing applications that pass a
  raw `IdentityPublicKey`?

## Proposed implementation stages

1. Specify canonical key IDs, registry encoding, signed update envelope, and
   deterministic state-transition rules.
2. Build parser and validation tests for malformed, duplicate, stale, and
   conflicting entries without adding persistence.
3. Add revocation and rotation transition tests, including attempted
   reactivation and downgrade.
4. Define a persistence adapter contract with explicit rollback guarantees;
   do not claim rollback resistance without a platform-backed monotonic anchor.
5. Integrate only after a threat-model review and API compatibility review.

## Required regression tests

- A changed public key cannot retain the old key identifier.
- Duplicate key identifiers and duplicate generations are rejected.
- Invalid administrative signatures do not mutate state.
- Older or same-generation conflicting updates are rejected.
- Revoked keys remain rejected after restart and after later ordinary updates.
- Rotation overlap follows exact start/end policy and expires deterministically.
- Missing, stale, or untrusted time is handled according to an explicit policy.
- Corrupt or truncated registry data never partially mutates active state.
- A failed update leaves the previous verified state unchanged.
- Serialization is canonical and independent of map iteration order.

## Non-goals

This design does not add a network control plane, a certificate authority,
hardware-backed storage, trusted time, or a distributed consensus system.
Those are deployment responsibilities unless a later proposal explicitly
defines and tests them.

## Security warning

A signed registry alone does not prevent rollback if an attacker can restore an
older signed snapshot. A local generation counter stored beside the registry
does not solve that problem if both can be restored together. Strong rollback
resistance needs an independent monotonic anchor or an external transparency
service with independently verified freshness.
