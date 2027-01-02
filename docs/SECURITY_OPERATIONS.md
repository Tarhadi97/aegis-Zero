# Security operations and integration requirements

Status: deployment guidance for applications integrating AEGIS Zero. This document does not add a network server, persistence engine, KMS adapter, or revocation distribution service to the library.

## 1. Network admission control

The library does not own sockets or a connection scheduler. A server must apply controls **before** running the expensive handshake:

- Enforce a global concurrent-handshake ceiling and a per-source ceiling.
- Apply token-bucket or equivalent rate limits per source and globally.
- Bound pending-connection queues; reject excess work instead of allowing unbounded growth.
- Apply handshake and idle deadlines, and cap total connection lifetime.
- Avoid trusting client-supplied identity fields before handshake authentication succeeds.
- Record aggregate counters for accepted, rejected, timed-out, and rate-limited handshakes. Do not log secrets, raw key material, or plaintext.
- Load-test the admission layer under bursts and sustained hostile traffic. Set limits from measured capacity, not guessed constants.

**Acceptance tests:** demonstrate that concurrent handshakes never exceed the configured ceiling; queues remain bounded; expired work is cancelled; one source cannot consume the whole global budget; and legitimate clients can still connect under the documented load profile.

## 2. Identity trust, rotation, and revocation

The trust-registry verifier is an in-memory verifier, not durable rollback protection.

- Bootstrap the administrative public key and registry identifier out of band.
- Persist the verified snapshot and highest accepted generation atomically.
- Store the high-water mark in a separately protected monotonic service or equivalent rollback-resistant anchor. A counter stored beside the snapshot is not independent protection.
- Verify the registry signature and exact next generation before making an update active.
- Reject unknown and revoked key IDs. Never silently fall back to an older key.
- Rotate by adding the replacement identity and revoking the old identity in one authorized generation. Publish the update through an authenticated administrative channel.
- Define recovery for loss or compromise of the administrative authority before deployment; the v1 registry does not define root rotation.

**Acceptance tests:** restart after a valid update; restore an older snapshot and prove rollback is rejected by the external anchor; reject invalid signatures, stale generations, gaps, removed entries, key rebinding, and revoked-key reactivation; and prove a failed update leaves the last accepted state intact.

## 3. Record handling and concurrency

- Treat any record authentication, ordering, or protocol error as fatal to that connection. Close the transport; do not continue using the session.
- Serialize each call to \`seal\` together with its corresponding transport write under one lock or single-owner task. Locking only the cryptographic call is insufficient because writes could be reordered.
- Serialize receive processing in transport order.
- Enforce application-specific maximum message and AAD sizes before allocation or buffering.
- Treat an authenticated close record as the only successful end-of-stream signal.

**Acceptance tests:** inject tampered, replayed, reordered, truncated, oversized, and post-close records; verify the connection is closed on the first protocol error; run concurrent senders and prove wire order matches record-counter order.

## 4. Secret and storage lifecycle

- Generate identity seeds from the operating system CSPRNG; never derive them directly from passwords.
- Keep master keys in a KMS/HSM where available. Do not store master keys beside encrypted records or in source control.
- Separate administrative signing keys from peer identity keys and data-encryption keys.
- Back up key material under a documented recovery policy and test restoration. A backup that cannot be decrypted is not a recovery plan.
- Increment record versions on every update and keep the authoritative version in storage that a database-only attacker cannot roll back.
- Remove wrapped subject keys from replicas and backups when cryptographic erasure is required; document backup retention limits.
- Keep audit checkpoints outside the administrative domain that can rewrite the event store.

## 5. Repository and CI controls

Configure a GitHub ruleset for \`main\` with:

- Pull requests required; direct pushes prohibited.
- Required status checks matching the actual CI job names.
- Force pushes and branch deletion blocked.
- Bypass restricted to explicitly named administrators and reviewed break-glass use.
- Stale approvals dismissed after new commits, if human review is required.
- Dependency and workflow changes included in required review scope.

Run the \`Long tests\` workflow after security-sensitive changes and retain its artifacts. Confirm scheduled runs are succeeding; a workflow being enabled does not prove that it ran.

## 6. Release gate

Do not describe an integration as production-ready until all of the following are evidenced:

- Independent cryptographic design and implementation review.
- Independent penetration test of the integrating application and its admission-control layer.
- Tested trust-root bootstrap, revocation, rotation, and rollback recovery.
- Tested backup restoration and key recovery.
- CI, dependency audit, fuzzing, stress, and mutation checks pass on the release candidate.
- Documented incident response, key compromise, and data breach procedures.

AEGIS Zero remains experimental and unaudited independently. Prefer a mature, independently reviewed protocol such as TLS 1.3 for production transport security unless a qualified review explicitly approves this design for the intended use.
