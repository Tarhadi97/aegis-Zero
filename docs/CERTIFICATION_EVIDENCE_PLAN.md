# International Certification and Evidence Plan

Status: planning only. No certification application or laboratory engagement
is represented by this document.

## Product decomposition

AEGIS Zero is intended to become a platform. It must not be treated as one
undifferentiated certification object.

1. Cryptographic module: exact cryptographic services, key handling, entropy
   interfaces, self-tests, and module boundary.
2. Secure-channel protocol: handshake, identity trust, transcript binding,
   key confirmation, record sequencing, replay policy, and failure behavior.
3. Application and service layer: client authentication, authorization, API
   controls, tenant isolation, logging, and operational policy.
4. Platform integration: operating-system environment, HSM/TPM, secure boot,
   deployment, build pipeline, and release distribution.

A certificate or validation for one module does not certify the complete
platform, deployment, or every supported operating environment.

## Intended independent assessment routes

### NIST CAVP

Use only for eligible algorithm implementations and supported algorithm
validation paths. The lab must confirm that the selected implementation,
algorithm, parameter set, and validation route are eligible at the time of
application. Algorithm use alone is not CAVP validation.

### NIST/CCCS CMVP — FIPS 140-3

Define the cryptographic-module boundary and security policy, select the
applicable operational environment, and engage a CST laboratory with the
required NVLAP accreditation and CMVP scope. The laboratory performs the
required testing and submits evidence for CMVP review. A certificate is only
claimed after the authority issues a verifiable validation.

### Common Criteria — ISO/IEC 15408

Define the Target of Evaluation, Security Target, applicable Protection
Profile, evaluation assurance requirements, and supported configuration.
Engage an evaluation facility recognized by the relevant national scheme.
Claim certification only after the authorized certification body issues a
verifiable certificate.

### Independent security audit

Commission separate reviews for cryptographic design, source code, protocol,
platform integration, and deployment controls. An audit report is evidence of
the work performed; it is not a FIPS or Common Criteria certificate.

## Required evidence package

For each candidate release, retain:

- immutable source commit and signed release tag;
- exact Cargo.lock, compiler, linker, build flags, and target environment;
- SBOM, dependency audit, license inventory, and vulnerability disposition;
- published algorithm test vectors and reproducible test results;
- protocol specification, message formats, state machine, and failure model;
- threat model, security requirements, and architecture diagrams;
- module boundary, security policy, key-management policy, and entropy design;
- fuzzing corpus, coverage reports, negative tests, and interoperability
  evidence;
- independent audit reports and verified remediation records;
- lab application, test reports, findings, correspondence, and final
  certificate identifiers.

## Entry criteria before contacting a certification lab

- Product scope and module boundary are stable.
- Supported platforms and configurations are frozen for the candidate.
- Build and test pipeline is deterministic and passing.
- No unresolved critical or high-severity security findings remain.
- Key management and entropy behavior are fully specified.
- Algorithm implementation and parameter sets are eligible for the intended
  validation route.
- Documentation is complete enough for a pre-assessment.
- Funding, legal applicant identity, and ownership of the product are settled.

## Claims policy

Never state FIPS-validated, CAVP-validated, Common Criteria certified,
NIST-certified, or government-approved until the relevant authority has
published a verifiable result for the exact module/product version and
configuration. A library dependency's validation status does not transfer
automatically to AEGIS Zero.
