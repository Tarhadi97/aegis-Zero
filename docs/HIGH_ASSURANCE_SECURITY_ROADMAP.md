# AEGIS Zero — high-assurance security hardening roadmap

Status: engineering roadmap and gap register, not an audit certificate or deployment approval.
Baseline: `main` at `d0099b7cc21405df5de260a886cba2b114a756953d5feee6fe5ef7341c89a278`.
Scope: source-level review of repository structure, core modules, protocol/security docs, dependency policy, CI, fuzz targets, tests, and formal model. No local build, penetration test, independent cryptographic review, or production deployment test is claimed.

## 1. Executive decision

**Do not deploy AEGIS Zero as the sole security boundary for banking, government, or enterprise production systems at this stage.**

The repository has useful engineering controls: Rust unsafe code is forbidden, release overflow checks are enabled, dependencies are locked and audited, CI spans multiple operating systems, a TLA+ record-layer model exists, and fuzz/mutation/stress workflows are configured. These controls are positive evidence, not proof of protocol security.

The protocol documentation itself states that the custom protocol has not been independently reviewed and recommends TLS 1.3 for production transport. Keep that position. Use a mature, independently reviewed TLS 1.3 implementation for production transport. AEGIS components may be evaluated as supplementary components only after their individual security boundaries are established.

## 2. Release-blocking findings (P0)

| ID | Gap / risk | Required action | Exit evidence |
|---|---|---|---|
| P0-01 | Custom v5 channel and nested AEAD construction are experimental and unaudited. Tests cannot establish cryptographic soundness. | Do not use it as the production transport boundary. Prefer reviewed TLS 1.3; obtain independent protocol and implementation review before any exception. | Written independent review, threat analysis, retest, and explicit risk acceptance. |
| P0-02 | Trust registry is in-memory only; no durable store or independent rollback-resistant generation anchor. | Implement Trust Store only after design review. Anchor generation to the exact signed-envelope digest in an independent monotonic domain. | Crash/fault-injection evidence, restart/rollback tests, real anchor integration and recovery runbook. |
| P0-03 | Admission controller is process-local and does not own sockets, queues, deadlines, cancellation, or distributed limits. | Integrate before expensive handshake work; add bounded queues, connection caps, deadlines, cancellation, per-source/per-tenant/global quotas and distributed controls. | Adversarial load tests proving bounded resource use across processes/hosts. |
| P0-04 | `main` is not branch-protected. | Configure a GitHub ruleset: PR-only changes, required checks/reviews, no force-push/deletion, restricted bypass, signed release policy. | Read-back of active ruleset and a negative test proving direct push is blocked. |
| P0-05 | No independent crypto design/code audit or external penetration test is evidenced. | Commission qualified independent reviewers for crypto, protocol, memory, storage, integration, deployment and supply chain. | Written reports, severity-ranked findings, remediation commits and retest closure. |

## 3. Required before a regulated production pilot (P1)

| Area | Current gap | Required strengthening |
|---|---|---|
| Key management | No evidenced production KMS/HSM/TPM adapter or complete lifecycle. | Define generation, custody, wrapping, rotation, revocation, backup, restore, destruction, quorum and compromise response; test a real provider integration. |
| Application security | Library primitives do not provide authorization, tenant isolation, service identity or database transaction policy. | Enforce least privilege, tenant/account/record/field/version binding, authorization before decrypt, and separation of duties. Test cross-tenant and confused-deputy attacks. |
| Audit ledger | Replacing both log and checkpoint can roll back history; events are not encrypted; events after latest checkpoint are not covered. | Anchor checkpoints in an independently administered append-only/WORM domain; define checkpoint cadence, witness, retention, privacy and restore policy. |
| Data deletion | Key destruction does not guarantee erasure from backups, replicas, snapshots, caches or media. | Define cryptographic-erasure semantics and retention; test deletion propagation and residual-data exposure. |
| Memory/platform | Zeroization cannot protect against every dump, swap, snapshot, privileged attacker or side channel. | Review secret copies/lifetimes; define core-dump/swap, process isolation, VM snapshot/clone and platform assumptions. |
| Transport integration | Framing, deadlines, queues, cancellation and connection closure are application responsibilities. | Add a hardened reference adapter with strict length checks before allocation, serialized I/O, deadlines, cancellation and close-on-error. |
| Supply chain | Lockfiles and advisory scans do not establish provenance or reproducible releases. | Add SBOM, signed artifacts/attestations, reproducible-build checks, dependency review and retained evidence. |
| Dependency freshness | Green CI does not prove dependencies/toolchain are the latest secure releases. | Review Rust and direct/transitive dependencies on a schedule; update only through reviewed PRs with compatibility and security evidence. |

## 4. Module assessment

### Secure channel — `src/lib.rs`, `docs/PROTOCOL.md`
- Positive: dual signatures are required, transcript binds fresh client keys, key confirmation exists, record counters are direction-specific, record/byte/AAD bounds exist, and protocol errors are documented as connection-fatal.
- Risk: custom protocol and nonstandard nested AEAD construction remain unaudited. OpenSSL interop and tests are not cryptanalysis. The library does not own transport framing, deadlines, cancellation or shutdown.
- Action: production transport stays on reviewed TLS 1.3; independent review is mandatory before reconsidering custom protocol deployment.

### Vault — `src/vault.rs`, `docs/VAULT.md`
- Positive: encrypted data is bound to subject/place/version and master-key wrapping supports rewrap.
- Risk: key custody, durable metadata transactions, backup/restore, KMS/HSM integration, tenant authorization and deletion across backups are external or incomplete.
- Action: review every key/nonce/metadata transition; test crash consistency and rollback; specify the storage transaction contract and reject metadata that selects an unintended key context.

### Trust registry — `src/trust_registry.rs`
- Positive: bounded parser, signed envelope, registry ID check, exact generation checks, and continuity protections against removal, rebinding and revoked-key reactivation.
- Risk: in-memory only; no persistence or independent rollback anchor.
- Action: implement only after Trust Store v1 design review; bind anchor to generation plus exact envelope digest; fail closed on mismatch/unavailability.

### Ledger — `src/ledger.rs`
- Positive: bounded event size, chained hashes and signed checkpoints.
- Risk: events are not encrypted; latest unanchored events can be lost; replacing both log and checkpoint can roll back history.
- Action: independent checkpoint witness/WORM storage, privacy classification, retention and restore tests.

### Admission — `src/admission.rs`
- Positive: process-local concurrency bound, per-source token bucket, bounded source table and RAII permit.
- Risk: not distributed; does not control sockets, pending queues, transport deadlines or cancellation.
- Action: integrate at the edge before crypto work; test multi-process/multi-host shaping, source normalization, NAT fairness, queue limits and cancellation.

### Assurance tests
- Positive: unit/integration tests, mutation-boundary tests, fuzz targets, TLA+ record model, interop, and long-test workflow are present.
- Risk: workflow configuration does not prove a particular release commit ran the nightly suite. Fuzz time, corpus, coverage, mutation score and artifacts must be recorded per candidate.
- Action: retain an evidence bundle tied to immutable commit SHA.

## 5. Repository and CI observations

Positive controls observed:
- `Cargo.lock` is committed; cargo-deny checks advisories, licenses and sources.
- Dependabot covers Cargo, GitHub Actions, rust-toolchain and pip.
- CI includes formatting, Clippy, tests, release tests, docs, MSRV, OpenSSL interop, formal record-layer model checking, and Linux ARM/Windows/macOS tests.
- Inspected GitHub Actions are pinned to commit SHAs.
- Long tests configure fuzzing, stress tests and mutation testing.

Remaining gaps:
- `main` is currently unprotected.
- No successful scheduled long-test run and retained artifacts for the exact baseline commit were verified in this review.
- CI green does not establish independent assurance or cover every threat/platform.

## 6. Implementation sequence

1. Freeze production claims; keep the custom channel experimental and do not use it as the sole production boundary.
2. Protect `main`, require independent review and CI, and define release signing/provenance.
3. Review Trust Store v1 design, select a real independent anchor, then implement one backend with crash/fault-injection tests.
4. Strengthen vault key lifecycle, storage transaction semantics, KMS/HSM integration and recovery drills.
5. Build the application edge: bounded transport integration, authorization, tenant isolation and DDoS controls.
6. Anchor ledger checkpoints in independent append-only storage.
7. Complete independent crypto review, code audit, penetration test, supply-chain review and remediation retest.
8. Consider a regulated pilot only after the deploying organization completes threat acceptance, compliance mapping and operational readiness.

## 7. Assurance policy

Never claim AEGIS Zero is quantum-proof, unbreakable, government-approved, banking-grade, FIPS-validated, Common Criteria certified or production-ready without evidence from the relevant independent authority for the exact product/configuration.

Passing CI means only that configured checks passed for the checked commit. It does not prove absence of vulnerabilities, correct integration, resistance to unknown future attacks or regulatory compliance.

A high-assurance release needs a security case mapping each requirement to design controls, code locations, tests, independent evidence, residual risk and an accountable approver.
