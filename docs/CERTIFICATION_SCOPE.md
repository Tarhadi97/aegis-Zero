# Certification Scope and Evidence Plan

Status: planning document. No certification application has been submitted.

## Product decomposition

AEGIS Zero is intended to become a platform composed of separately specified
components. Certification claims must identify the exact product version,
module boundary, operational environment, configuration, and security policy.

1. Cryptographic module: cryptographic services and key handling inside a
   documented boundary.
2. Protocol component: authenticated key establishment, transcript binding,
   replay/downgrade controls, and session lifecycle.
3. Application/service components: identity, authorization, APIs, tenant
   isolation, logging, and deployment controls.
4. Platform integrations: operating-system services, HSM/TPM integrations,
   build and release infrastructure.

A certificate for one component does not certify the whole platform.

## Intended independent assessment routes

- NIST CAVP: algorithm implementation validation where the algorithm and
  implementation are eligible under the current program.
- NIST/CCCS CMVP: FIPS 140-3 cryptographic-module validation through an
  appropriately accredited CST laboratory.
- Common Criteria: product evaluation against an approved Security Target
  and applicable Protection Profile through a recognized scheme and lab.
- Independent security audit: cryptographic design, source code, protocol,
  platform integration, and operational controls.

## Evidence register

For each release candidate, preserve:
- immutable source commit and release tag;
- compiler/toolchain versions and build instructions;
- dependency lockfile, vulnerability reports, and SBOM;
- test vectors, test results, fuzzing corpus and coverage reports;
- threat model, security requirements, design and interface specifications;
- key-management and module security policies;
- independent audit reports and remediation evidence;
- laboratory correspondence, test reports, and final certificate identifiers.

## Claims policy

Do not claim FIPS validated, CAVP validated, Common Criteria certified,
NIST-certified, quantum-proof, or government-approved until the exact
applicable authority has issued a verifiable result for the exact product
configuration. Use of a standardized algorithm alone is not validation.
