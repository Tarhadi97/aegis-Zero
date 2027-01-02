# Trust Store v1 — design and security invariants

Status: proposed design; not an implementation or production-readiness claim.

## 1. Scope

The current `TrustRegistryVerifier` authenticates bounded, sequential snapshots in memory. It does not persist a snapshot or provide rollback-resistant state. This document specifies the minimum contract for a future persistence layer without selecting a cloud provider, KMS, database, or platform-specific filesystem implementation.

The store MUST preserve existing verifier rules: authenticated envelope, configured registry ID, exact generation progression, no entry removal, no key-ID rebinding, and no revoked-key reactivation. It MUST NOT weaken or duplicate cryptographic verification.

Out of scope for v1: administrative root-key rotation, multi-region replication, automatic conflict resolution, network distribution, and a concrete external-anchor vendor integration.

## 2. Security objectives and trust boundaries

Two distinct durable components are required:

1. **Local durable snapshot store** — stores authenticated envelope bytes and metadata, supports crash-safe staging and retrieval by generation and digest. It is treated as rollbackable and potentially corruptible.
2. **Independent monotonic anchor** — an independently administered service or hardware-backed facility providing durable, linearizable compare-and-advance for a registry ID. It stores at least the accepted generation and a cryptographic digest of the exact authenticated envelope. It must reject decreases, same-generation digest changes, and generation skips.

A generation counter stored on the same disk, volume, database, backup domain, or administrator boundary as the snapshot is NOT an independent rollback anchor. A local hash chain alone is also insufficient.

The anchor's integrity, availability, and monotonicity are security dependencies. If it cannot be trusted or queried, the store fails closed rather than silently using a cached older snapshot.

## 3. Required interfaces (conceptual)

### 3.1 Snapshot storage

The local backend needs narrowly scoped operations equivalent to:

- `stage(registry_id, generation, digest, envelope)`: durably store an immutable candidate before anchor advancement; enforce size limits and verify the digest.
- `load(registry_id, generation, digest)`: retrieve exact bytes matching the anchor tuple and verify the digest before returning them.
- `mark_active(registry_id, generation, digest)`: optional recoverability/observability hint only; never authoritative for trust.
- `prune(...)`: remove obsolete copies only after a newer anchored state is recoverable and retention policy permits it.

Staged records should be immutable and addressed by registry ID, generation, and digest. A mutable `current` pointer may be maintained as a cache, but MUST NOT determine which generation is trusted.

### 3.2 Monotonic anchor

The anchor needs an operation equivalent to:

`compare_and_advance(registry_id, expected_generation, expected_digest, new_generation, new_digest)`

It MUST be linearizable and durable, and MUST enforce:
- Initial provisioning binds a registry ID to an explicitly authorized bootstrap generation and digest.
- Updates advance exactly one generation.
- The current tuple equals the caller's expected tuple.
- The new tuple cannot be overwritten by a different digest at the same generation.
- Concurrent writers cannot both succeed from the same expected tuple.
- Responses distinguish success, definite rejection, and indeterminate outcome (for example, timeout after request submission).

If the anchor cannot store a digest, an equivalent authenticated immutable commitment must be provided. A generation-only counter is weaker because it cannot bind the accepted generation to exact snapshot bytes.

## 4. Update transaction protocol

The anchor is authoritative. The local active pointer is not. A successful update follows this order:

1. Acquire the per-registry exclusive update lock. Locking covers read-current, verify/apply, staging, anchor advancement, and local activation bookkeeping.
2. Read the anchor tuple `(g, h)`. If unavailable or malformed, fail closed.
3. Load the exact locally stored envelope matching `(g, h)`; verify its digest and re-verify it using the configured administrative verifier and bootstrap/continuity policy. If no exact copy exists, fail closed and enter recovery; do not fall back to an older local file.
4. Verify the candidate signed envelope and apply the existing next-generation and continuity checks. Require candidate generation `g + 1`.
5. Compute the candidate digest and durably stage the exact candidate envelope. The stage operation must complete its data flush and required directory/metadata flush before returning success. Backend-specific crash-consistency guarantees must be documented and tested.
6. Call anchor `compare_and_advance((g,h), (g+1,h'))`.
7. On definite success, mark the candidate active as a convenience. The anchor tuple now determines the active generation.
8. On definite rejection, leave the old anchored generation active; the staged candidate is untrusted garbage and may be cleaned later.
9. On an indeterminate response, read the anchor:
   - If it equals `(g+1,h')`, treat the update as committed and complete local bookkeeping.
   - If it remains `(g,h)`, treat the update as not committed; do not activate the candidate.
   - If it is any other tuple, or cannot be read, fail closed and require recovery/operator intervention.

The store MUST never expose the candidate as active before the anchor confirms the exact new tuple. It MUST never accept a snapshot merely because a local active pointer or journal says it was committed.

## 5. Crash consistency and recovery

The protocol stages bytes before advancing the anchor. A crash after anchor advancement is recoverable: startup reads the authoritative anchor and loads the staged envelope matching its exact generation and digest, even if local activation bookkeeping was not completed.

Startup procedure:
1. Query and validate the anchor.
2. Load only the exact snapshot named by the anchor tuple.
3. Verify digest, envelope signature, registry ID, and expected generation.
4. Where policy requires it, verify continuity from a trusted prior state. Bootstrap must be separately provisioned and pinned.
5. Publish the verified snapshot to readers only after all checks succeed.

Failure cases:
- **Truncated/corrupt staged file:** fail closed; restore the exact anchored tuple from an independently protected backup or administrative recovery process. Never roll the anchor backward.
- **Anchor ahead of all local copies:** fail closed; fetch/restore the exact anchored envelope through an authenticated recovery channel, or require controlled re-provisioning under a documented incident process.
- **Local snapshot older than anchor:** reject as rollback.
- **Local snapshot newer than anchor:** do not activate it; it may be an uncommitted staged candidate.
- **Anchor unavailable:** do not initialize from cache or a backup that has not been matched to the anchor.
- **Lost anchor or compromised anchor authority:** treat as a security incident. There is no safe automatic downgrade. Recovery requires an out-of-band, audited root/re-provisioning procedure.

## 6. Concurrency and process coordination

- The local update lock must serialize updates within one process.
- Multiple processes or hosts require shared coordination, but local locks alone are insufficient.
- The anchor compare-and-advance is the final cross-process arbiter; only one writer may advance from a given expected tuple.
- A losing writer must re-read the anchor and restart verification from the new authoritative state. It must not retry its stale candidate blindly.
- Readers may use an immutable in-memory snapshot after startup validation. Update publication must be atomic so readers never observe partially decoded state.
- Lock acquisition must have bounded waiting and explicit timeout/error behavior. Do not hold a filesystem lock during unbounded network work without a defined timeout.

## 7. Bootstrap, key policy, and administrative authority

- Provision registry ID, administrative public key, initial generation, and initial envelope digest through an authenticated out-of-band ceremony.
- Pin the initial anchor tuple before accepting normal updates.
- Administrative signing keys must be separate from peer identity keys and data-encryption keys.
- Define key custody, quorum/approval, rotation, compromise response, backup, and recovery before deployment.
- v1 must not invent root-key rotation semantics. A future version must specify threshold authorization, overlap, revocation, and recovery without allowing a compromised old root to silently authorize its replacement.
- Signed registry updates do not prove the signer is uncompromised or the update is operationally safe.

## 8. Required tests and fault injection

A conforming implementation must include deterministic tests for:

1. Restart after a successful update loads the new anchored generation.
2. Old local snapshot restored while anchor is newer is rejected.
3. Anchor generation/digest mismatch is rejected.
4. Truncated, oversized, malformed, or digest-mismatched staged data is rejected.
5. Failure before stage durability leaves the old generation active.
6. Crash after durable stage but before anchor advancement leaves the old generation active.
7. Crash after anchor advancement but before local active bookkeeping recovers the new generation from the staged record.
8. Definite anchor rejection does not activate the candidate.
9. Indeterminate anchor response is resolved by reading the anchor; unreadable or conflicting state fails closed.
10. Two concurrent updates from the same expected tuple result in at most one anchor advancement.
11. Duplicate delivery of an already committed candidate is idempotently recognized only when its exact tuple matches the anchor.
12. Invalid signature, wrong registry, stale generation, generation gap, entry removal, key rebinding, and revoked-key reactivation are rejected.
13. Anchor loss/unavailability and missing anchored snapshot produce explicit fail-closed states.
14. Backup restoration is accepted only when restored bytes match the current anchor tuple.

Fault injection must cover every durable-write boundary and every anchor-call outcome. Tests must not simulate rollback resistance by placing the anchor in the same local test directory; use a separate fake with explicit monotonic/CAS semantics and integration tests for the chosen real anchor.

## 9. Observability and operational controls

Log structured, non-secret events for bootstrap, accepted update, rejected update, anchor unavailability, recovery, corruption, and administrative intervention. Include registry ID, generation, digest, and correlation ID where safe. Never log private keys, seeds, plaintext, or full sensitive payloads.

Alert on anchor failures, repeated invalid updates, generation conflicts, missing anchored snapshots, and recovery events. Rate-limit administrative update attempts. Preserve audit events in a domain that the registry administrator cannot silently rewrite.

## 10. Acceptance gate before implementation

Do not implement a backend until reviewers agree on:
- The anchor's actual monotonicity, linearizability, durability, and failure semantics.
- Whether the anchor binds generation to a snapshot digest.
- Crash-consistency guarantees of the selected local storage backend.
- Cross-process locking and multi-host behavior.
- Bootstrap, recovery, compromise, and root-key rotation policy.
- Exact error states and fail-closed behavior.
- The fault-injection test plan above.

The first implementation should target one documented storage backend and one explicit anchor adapter. Avoid speculative cloud/KMS abstractions until a real integration requires them.

## 11. Security limitations

This design does not itself provide implementation evidence, independent cryptographic review, secure hardware, distributed availability, or production readiness. A local store plus an unprotected local counter is not anti-rollback protection. The external anchor becomes a critical trust dependency and must be independently reviewed and operated.
