# Independent QA and Security Audit — AEGIS Zero v4

Status: engineering audit in progress. This is not an independent third-party certification or cryptographic protocol review.

Audited revision: `security/independent-review-v1` (PR #15). Findings below are based on source inspection and repository test coverage. CI results must be checked against the exact final commit before release.

## Severity model

- **Critical**: practical compromise of confidentiality, integrity, authentication, or systemic safety with severe impact.
- **High**: release blocker or remotely exploitable availability/security weakness with significant impact.
- **Medium**: important correctness, resilience, or operational weakness with bounded prerequisites/impact.
- **Low**: maintainability, observability, or defense-in-depth issue.

## Findings

### AZ-QA-001 — ML-KEM encapsulation can panic on system RNG failure

Severity: **High — release blocker**  
Status: **Mitigated in current source; independent review still required**

Evidence: `server_handshake()` now obtains OS entropy through fallible `SysRng` seeding of a zeroizing `ChaCha20Rng`, then calls `encapsulate_with_rng()`. Entropy acquisition failure maps to `AegisError::RandomnessUnavailable` before encapsulation is invoked. Unit test `mlkem_entropy_failure_returns_error_without_running_encapsulation` injects a failing RNG and verifies the operation closure is not run.

Residual risk: this removes the identified infallible OS-RNG call path at the AEGIS integration boundary, but does not establish a formal proof of the DRBG integration, implementation side-channel properties, or FIPS/CNSA approval. The ChaCha20-based generator is not claimed to be a validated NIST/CNSA DRBG, and the ML-KEM dependency remains unaudited.

Disposition: close the specific panic-path defect only after independent review of the RNG construction and ML-KEM API contract. Until then, treat this finding as mitigated, not fully closed.

### AZ-QA-002 — Unauthenticated handshake permits expensive resource consumption

Severity: **High**  
Status: **Open / integration-layer mitigation required**

Evidence: the server accepts a syntactically valid ClientHello and performs ML-KEM encapsulation plus Ed25519 and ML-DSA signing before the client is authenticated. The protocol does not implement admission control or rate limiting.

Impact: an attacker able to reach the service can force expensive cryptographic work and exhaust CPU or worker capacity.

Required remediation:
- Put bounded connection admission, per-source and global rate limits, handshake concurrency limits, timeouts, and overload shedding in the network/service adapter.
- Do not mistake a client-supplied token or an unauthenticated cookie for authentication unless it is statelessly verified and prevents amplification.
- Add load/abuse tests at the service integration layer. The core library alone cannot enforce network policy.

### AZ-QA-003 — No authenticated end-of-stream / truncation detection

Severity: **High**  
Status: **Open**

Evidence: the record layer authenticates individual records but has no authenticated close/final record or total-record commitment. The source documentation acknowledges that truncation of final records is not detected.

Impact: applications may treat a truncated transaction, file, or command stream as complete if they do not independently enforce an authenticated completion protocol.

Required remediation:
- Define an authenticated close message that includes a final sequence number and direction-specific transcript/stream state.
- Require the receiver to reject EOF before authenticated close.
- Add tests for missing close, duplicate close, close at the wrong sequence, and data after close.

### AZ-QA-004 — Client identity and authorization are outside the protocol

Severity: **High**  
Status: **Open / documented non-goal**

Evidence: the handshake authenticates the server only. The client is not authenticated; the application must bind authentication to `Session::channel_binding()`.

Impact: deployments that assume the encrypted channel itself authenticates both parties may accept an unknown client or bind credentials to the wrong channel.

Required remediation:
- Specify client authentication, credential lifecycle, authorization, and channel-binding requirements in the application protocol.
- Reject designs that treat possession of an encrypted channel as proof of client identity.
- Test cross-session credential replay and channel-binding mismatch.

### AZ-QA-005 — No certificate/trust lifecycle, revocation, or key rotation

Severity: **High**  
Status: **Open / deployment architecture required**

Evidence: identity public keys are supplied to `ClientHandshake::finish`; the library has no trust store, certificate chain, revocation, or rotation protocol.

Impact: stale, compromised, or incorrectly provisioned server identity keys can remain trusted indefinitely. The cryptographic handshake cannot repair a broken trust bootstrap.

Required remediation:
- Define authenticated provisioning, key identifiers, rollover overlap, emergency revocation, recovery, and rollback prevention.
- Protect private identity keys with an appropriate platform boundary (for example HSM/TPM where applicable).
- Test expired, revoked, unknown, replaced, and downgraded identities.

### AZ-QA-006 — Custom protocol and unaudited cryptographic dependencies

Severity: **High**  
Status: **Open / external review required**

Evidence: the v4 protocol is custom and the ML-KEM and ML-DSA crate documentation warns that the implementations have not been independently audited.

Impact: passing local tests does not establish protocol security, implementation conformance, constant-time behavior, or resistance to novel attacks.

Required remediation:
- Commission independent cryptographic protocol and implementation reviews.
- Verify FIPS 203 / FIPS 204 algorithm conformance with applicable test vectors and a recognized validation route.
- Evaluate whether a standardized, maintained secure-channel protocol with hybrid post-quantum support is preferable to maintaining a custom protocol.
- Keep certification claims disabled until the relevant authority issues a verifiable certificate for the exact module and configuration.

### AZ-QA-007 — Ordered transport is a hard protocol precondition

Severity: **Medium**  
Status: **Documented constraint; adapter enforcement required**

Evidence: record sequence numbers are implicit and are not carried in the record. The receiver uses the next expected counter. The protocol therefore requires reliable, ordered delivery.

Impact: datagram transport, record loss, duplication, or reordering breaks the session. An adapter that retries or reorders records can cause availability failures.

Required remediation:
- Enforce ordered reliable transport at the adapter boundary.
- Add an explicit transport capability contract and reject unsupported transports at configuration time.
- Test dropped, duplicated, reordered, and partially delivered records.

### AZ-QA-008 — No explicit per-session concurrency abstraction

Severity: **Medium**  
Status: **Open / API contract**

Evidence: `Session::seal` and `Session::open` mutate sequence counters through exclusive mutable access. This is memory-safe in Rust, but callers sharing a session across worker tasks must serialize access and preserve wire order.

Impact: application-level scheduling can reorder records or create head-of-line blocking. Unsafe wrappers or incorrectly designed FFI adapters could violate assumptions.

Required remediation:
- Document one-writer-per-direction ordering and serialize at the transport adapter.
- Prefer an actor/connection-owner abstraction over shared mutable session access.
- Add concurrent integration tests at the adapter layer, not just unit tests of the core type.

### AZ-QA-009 — Record/AAD boundary and recovery coverage was incomplete

Severity: **Medium**  
Status: **Additional regression tests added**

New integration tests cover:
- AAD exactly at the configured maximum and one byte above it.
- Empty plaintext with a valid authentication tag.
- Rejection of a modified record without consuming the receive sequence.
- AAD mismatch and truncated authentication tag without desynchronizing the next valid record.

These tests supplement, but do not replace, fuzzing and formal protocol analysis.

## Test strategy and release gates

| Area | Required automated evidence |
|---|---|
| Handshake parsing | Exact sizes, short/long messages, wrong versions, malformed X25519 and ML-KEM keys |
| Authentication | Wrong identity, each signature corrupted independently, context mismatch, stale hello replay |
| KDF/transcript | Domain separation, transcript-part ambiguity, client hello binding, both direction keys differ |
| Record layer | Empty and maximum payload, exact AAD boundary, tamper, truncation, replay, reorder, reflection |
| Usage limits | Exact record ceiling, one beyond, exact byte ceiling, one beyond, overflow-safe accounting |
| Error recovery | Failed decrypt does not advance receive state; encryption failure consumes nonce and forces session discard |
| RNG | Injected OS RNG failure returns a typed error; no panic/abort |
| Resilience | Handshake flood, bounded queues, timeouts, cancellation, slow peer, overload shedding |
| Concurrency | Ordered writes, simultaneous read/write, cancellation and close races at adapter boundary |
| Supply chain | Locked dependency audit, SBOM, reproducible build, provenance, vulnerability monitoring |
| Assurance | Fuzzing, property testing, independent protocol review, side-channel review, interoperability tests |

## Release decision

**NOT APPROVED FOR PRODUCTION.**

The remaining unauthenticated-handshake resource exposure, missing authenticated close, client identity lifecycle, trust/key lifecycle, custom-protocol review, and unaudited cryptographic dependencies prevent a production security approval. The prior ML-KEM infallible-RNG panic path has been mitigated in source and covered by an injected-failure unit test, but its replacement still requires independent review.

Passing CI is necessary but not sufficient. No CAVP, CMVP/FIPS 140-3, Common Criteria, or other certification is claimed.

## Regression suite expansion — latest audit pass

Additional unit tests were added in `src/lib.rs`:
- Transcript part length-prefixing rejects ambiguous byte partitioning and reordered parts.
- Record nonce encoding is checked at counter 0, 1, and `u64::MAX`.
- The aggregate plaintext-plus-AAD budget accepts the exact limit and rejects the next byte.
- An oversized AAD rejected before encryption does not consume the send sequence or byte budget.

Additional public-API integration tests were added in `tests/quantum_integration.rs`:
- Exact AAD limit and limit-plus-one.
- Empty plaintext still requires a valid authentication tag.
- Modified/truncated records and AAD mismatch are rejected without desynchronizing the next valid record.

These are regression tests, not evidence that the cryptographic protocol is secure. Their execution status must be read from CI for the exact commit SHA. The previously identified ML-KEM infallible-RNG panic path has been mitigated at the AEGIS integration boundary with fallible OS-entropy acquisition and a seeded ChaCha20Rng. Independent review of the RNG construction and ML-KEM API contract remains required; this is not a validated FIPS/CNSA DRBG claim.


## Latest verification and disposition

Verified against commit `c6415b6573d572c0c7b8c64957f4453ace1e50cf70ef87c560e58876c28c579c` on PR #15:

- GitHub Actions workflow `AEGIS Zero CI`: **success**.
- GitHub Actions workflow `audit`: **success**.
- These results establish only that the configured automated jobs passed for that commit. They do not establish external audit, formal verification, protocol security, or production readiness.

### Remediation boundary

Findings AZ-QA-002, AZ-QA-004, AZ-QA-005 and AZ-QA-008 cannot be honestly marked fixed by changing this cryptographic core alone: they require a concrete network/service adapter, application identity and authorization protocol, trust/key lifecycle implementation, and concurrency/transport integration. AZ-QA-003 requires a wire-protocol state-machine change and authenticated close semantics, with interoperability and truncation tests. AZ-QA-006 requires independent cryptographic review and dependency assurance, not a local code edit. AZ-QA-007 remains a documented transport precondition until an adapter enforces it. These remain open release blockers or integration gates.

No production approval or certification claim is made.


## ZERO-POINT adversarial harness additions

The following review artifacts were added after the earlier audit pass:

- `fuzz/fuzz_targets/handshake.rs`: arbitrary context and ClientHello input against the public server-handshake API.
- `fuzz/fuzz_targets/identity_key.rs`: arbitrary byte input against public identity-key decoding.
- `docs/SESSION_STATE.tla`: abstract bounded send/receive counter state machine.
- `docs/FORMAL_OBLIGATIONS.md`: preconditions, postconditions, and inductive counter/byte-budget invariants.

**Execution status:** these fuzz campaigns have not yet been run, and the TLA+ model has not yet been checked by TLC or Apalache. They are test/model artifacts only. They do not prove implementation refinement, cryptographic correctness, resilience to physical faults, or absence of vulnerabilities.

The fuzz targets currently do not cover network admission control, concurrency scheduling, authenticated close, durable state rollback, storage corruption, power interruption, side channels, or hardware fault injection. Those require additional components and platform-specific test environments.
