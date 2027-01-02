# AEGIS Zero — comprehensive security modernization roadmap

Status: engineering roadmap and release-gate proposal. This document is not an audit report, certification, or authorization for production use.

## 1. Mission and non-negotiable claims policy

AEGIS Zero may be developed toward protecting high-value banking, government, enterprise, and critical-infrastructure data. The current repository is explicitly experimental and must not be deployed to protect real sensitive data. No implementation can promise immunity from all present or future attacks or universal approval across every country.

A passing CI pipeline is evidence that specified automated checks passed for a commit. It is not proof of cryptographic security, operational resilience, regulatory compliance, certification, or production readiness.

No release may claim FIPS 140-3 validation, CAVP validation, Common Criteria certification, government approval, quantum-proof security, or universal compliance unless the exact module, version, configuration, and jurisdiction have independently verifiable evidence.

## 2. Baseline observed on 2027-01-02

Repository baseline: `main` at `d0099b7cc21405df5de260a886cba2b114a756953d5feee6fe5ef7341c89a278`.

The repository contains Rust cryptographic and secure-channel code, trust-registry verification, vault and ledger modules, admission-control primitives, fuzz targets, a TLA+ record-layer model, cross-implementation tests, CI, dependency auditing, and a long-test workflow.

The project already has meaningful defensive engineering:
- Hybrid X25519 + ML-KEM-1024 key establishment and Ed25519 + ML-DSA-87 signatures in the custom protocol.
- Authenticated records, per-direction keys, counters, byte/record limits, authenticated close, and fault-injection tests.
- Bounded trust-registry parsing and sequential signed state transitions.
- A process-local admission controller with bounded capacity and per-source token buckets.
- Cargo dependency/license/advisory checks, pinned GitHub Actions by commit, cross-platform CI, a formal record-layer model, fuzzing and mutation/stress workflows.

These are useful foundations, not an assurance case.

## 3. Confirmed release blockers and major gaps

### P0 — stop-ship before any real sensitive data

1. **No independent cryptographic or protocol audit.** The custom protocol and its implementation have not been independently assessed. The repository's own threat model recommends TLS 1.3 with a standardized hybrid group where appropriate. Prefer a mature, independently reviewed TLS 1.3 implementation and standardized hybrid negotiation over a bespoke transport protocol unless a documented requirement and independent review justify the custom protocol.
2. **No production approval.** `SECURITY.md` explicitly states that the project is experimental, unaudited, uncertified, and unsupported for production. Preserve this warning until evidence justifies changing it.
3. **No complete deployment system.** The library does not own sockets, authenticated service orchestration, authorization, tenant isolation, persistent storage, operational monitoring, or incident response. A cryptographic channel alone does not secure a banking or government application.
4. **Trust-state persistence and anti-rollback are absent.** The trust registry is an in-memory verifier. A local snapshot and adjacent local counter do not provide rollback resistance. A separately protected monotonic anchor and crash-safe transaction protocol are required.
5. **No independently verified HSM/KMS/TPM integration.** Key custody, backup, rotation, access control, destruction, quorum, and disaster recovery are not implemented as an end-to-end operational system.
6. **No evidence of independent penetration testing, side-channel testing, fault-injection assessment, or red-team exercise.**
7. **No demonstrated jurisdictional compliance.** Banking, government, privacy, cryptography-export, critical-infrastructure, procurement, and data-residency requirements differ by country and sector.

### P1 — high-priority engineering work

1. **Protocol and crypto agility:** define version negotiation, downgrade resistance, algorithm deprecation, key-size policy, hybrid fallback rules, and safe migration without silent downgrade.
2. **Key lifecycle:** complete administrative root rotation/recovery, peer identity rotation, revocation freshness, expiry/trusted time, compromise response, and multi-party approval.
3. **Storage and data lifecycle:** define encryption-at-rest boundaries, authenticated metadata, backup/restore, secure deletion limits, key wrapping, database integration, and tenant isolation.
4. **Service-level admission and DoS:** integrate admission before expensive handshake work; enforce socket/connection caps, queue bounds, deadlines, cancellation, global and per-tenant fairness, and distributed limits. The existing controller is process-local and does not enforce transport deadlines or cancel sockets.
5. **Concurrency and transport integration:** guarantee a single ordered owner for seal plus network write; close connections after authentication/order errors; test partial writes, disconnects, retries, backpressure, and cancellation.
6. **Memory and side channels:** review secret copies, allocator/OS behavior, crash dumps, swap, core dumps, speculative execution, timing/cache leakage, compiler behavior, and hardware fault assumptions.
7. **Supply-chain controls:** SBOM, provenance/attestations, reproducible builds, signed releases, dependency review, action pinning, least-privilege tokens, secret scanning, artifact retention, and vulnerability response SLAs.
8. **Operational resilience:** backup restore drills, key-compromise drills, regional outage, anchor outage, disaster recovery, capacity/load testing, monitoring, alerting, and auditable incident response.
9. **Cross-platform assurance:** document supported CPU/OS/compiler combinations, test each supported configuration, and explicitly exclude untested environments.

## 4. Required workstreams and deliverables

### Workstream A — independent architecture and cryptography review
- Freeze a reviewable protocol and crypto-module boundary.
- Commission an independent cryptographer to review algorithms, composition, transcript binding, key schedule, nonce lifecycle, error behavior, and downgrade resistance.
- Commission an independent Rust memory-safety and implementation review.
- Record findings, severity, reproductions, remediation commits, and reviewer sign-off.
- Compare custom handshake against TLS 1.3 using a maintained implementation and standardized hybrid key exchange. Document why custom protocol is retained or removed.

### Workstream B — trust and key-management plane
- Complete the Trust Store v1 design review before implementation.
- Implement a narrowly scoped persistent backend and an independently operated monotonic anchor with explicit compare-and-advance semantics.
- Define root bootstrap, multi-party authorization, rotation, revocation, compromise recovery, trusted time, offline freshness, and audit-log retention.
- Add HSM/KMS/TPM adapters only for a named platform and verified security contract; never imply a generic adapter is hardware-backed.

### Workstream C — secure application integration
- Define authenticated service identity, authorization policy, tenant isolation, API input limits, data classification, and least privilege.
- Define data-at-rest and backup encryption, envelope encryption, key hierarchy, rotation, retention, and deletion.
- Integrate network admission, deadlines, cancellation, bounded queues, connection caps, and abuse telemetry.
- Build a reference service with threat-modelled configuration and secure defaults; keep demo code separate from production claims.

### Workstream D — assurance and supply chain
- Add SBOM generation (CycloneDX or SPDX), build provenance, artifact signing, release attestations, reproducible-build checks, and documented toolchain pinning.
- Add secret scanning and repository security configuration; verify private vulnerability reporting and response process.
- Run scheduled dependency/advisory checks and retain machine-readable reports and artifacts.
- Add fuzzing coverage goals and regression corpus management; distinguish short PR smoke fuzzing from long scheduled campaigns.
- Add independent mutation, sanitizer, property, differential, and fault-injection evidence. Record exact commit, tool versions, duration, corpus, and results.

### Workstream E — operational and regulatory assurance
- Build a control/evidence matrix mapped to applicable frameworks, such as NIST CSF 2.0, NIST SP 800-53, NIST SP 800-57, NIST SP 800-218 SSDF, ISO/IEC 27001, ISO/IEC 27002, PCI DSS where payment-card scope applies, and sector/jurisdiction-specific rules.
- Assess FIPS 140-3/CMVP and algorithm validation only with a qualified lab and an eligible cryptographic-module boundary.
- Assess Common Criteria only after defining the exact Target of Evaluation and applicable Protection Profile.
- Map privacy, data residency, export controls, procurement, breach notification, and critical-infrastructure obligations per country.
- Perform business continuity, disaster recovery, incident response, and independent penetration tests.

## 5. CI and repository hardening

The existing CI is a strong start but must be expanded and evidenced. Proposed controls:
- Require PR reviews and CODEOWNERS for cryptographic, protocol, key-management, and release-critical paths.
- Protect `main`: block force pushes/deletion; require signed commits if operationally feasible; require the exact required checks; require up-to-date branches; restrict bypass; require review by independent maintainers.
- Pin all third-party Actions to full commit SHA and verify provenance; do not use mutable tags for privileged workflows.
- Use minimal permissions per job, no persisted checkout credentials, explicit timeouts, and protected environments for release/signing.
- Add CodeQL/SAST, secret scanning, dependency review, SBOM, artifact attestations, container/IaC scanning where applicable, and license-policy checks.
- Separate untrusted PR workflows from privileged release/signing workflows; never expose secrets to forked or untrusted PR code.
- Retain long-test artifacts and reports. Verify scheduled fuzz, mutation, and stress jobs actually ran against the intended main commit.
- Treat a green check as only the specific check's evidence, never a blanket security verdict.

## 6. Test strategy and acceptance criteria

For every release candidate, retain:
- Exact source commit, signed tag, Cargo.lock, compiler/linker/toolchain versions, build flags, target, and build provenance.
- Unit, integration, negative, property, differential, fuzz, mutation, sanitizer, concurrency, fault-injection, and formal-model results.
- Known-answer vectors and independent interoperability evidence.
- SBOM, dependency/advisory/license reports, vulnerability disposition, and provenance attestations.
- Independent audit reports and proof that all critical/high findings are closed or explicitly risk-accepted by the accountable organization.
- Operational runbooks, key ceremonies, backup/restore results, incident exercises, monitoring evidence, and platform configuration.
- Compliance mapping and the exact certificates/approvals applicable to the deployed module and environment.

A release is blocked by any unresolved critical/high security issue, unbounded resource path, unverified key lifecycle, silent downgrade, missing recovery procedure, or unsupported platform claim.

## 7. Phased execution order

1. **Baseline and containment:** keep experimental/no-production warning; inventory all source, tests, dependencies, workflows, repository settings, and claims. Establish protected review path.
2. **Architecture decisions:** decide whether the custom secure-channel protocol remains justified or is replaced by mature TLS 1.3 integration. Complete threat-model and independent design review.
3. **Core security fixes:** address concrete findings in memory handling, protocol state, key management, storage, concurrency, and resource bounds.
4. **Trust and storage:** implement and test the reviewed Trust Store design with an independent anchor and recovery protocol.
5. **Service integration:** build reference network/service integration, authorization, tenant boundaries, observability, and deployment hardening.
6. **Assurance:** run long campaigns, independent audit, penetration and side-channel testing, red-team and recovery exercises.
7. **Certification and jurisdictional approvals:** engage qualified labs and local counsel/regulatory specialists for each intended market.
8. **Controlled pilot:** only after all gates, use synthetic or explicitly approved low-risk data, then expand by documented risk approval.

## 8. Definition of done

AEGIS Zero is not ready for a high-assurance production claim until:
- The architecture is independently reviewed and custom cryptographic design is either justified and audited or replaced with a mature standardized protocol.
- All critical/high findings are closed and independently retested.
- Key lifecycle, trust persistence, rollback protection, storage, backup, recovery, and administrative compromise paths are implemented and exercised.
- Application-level authorization, tenant isolation, data protection, DoS controls, monitoring, and incident response are demonstrably integrated.
- Supported platform configurations have reproducible evidence.
- Supply-chain and release provenance are verified.
- Required independent audits and applicable certifications/approvals exist for the exact product/module and deployment.
- Legal, privacy, export, data-residency, and sector obligations are assessed in each target jurisdiction.

Until then, keep the project explicitly experimental and do not use it to protect real banking, government, or enterprise secrets.
