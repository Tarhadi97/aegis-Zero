# Security Policy

## Project status

AEGIS Zero is an experimental cryptographic software project. It has **not**
been certified for classified, national-security, safety-critical, or
production government deployments. Passing automated checks is not a security
certification and does not establish resistance to all attacks.

## Supported versions

Until a stable release and maintenance policy are formally published, only the
latest commit on the default branch is considered for triage. No release
version is currently designated as production-supported.

## Reporting a vulnerability

Do not publish exploit details, secrets, private keys, or sensitive
government/customer data in public issues or discussions.

Please use GitHub's **Private vulnerability reporting** feature for this
repository when it is enabled. If that feature is unavailable, contact the
maintainers privately through a verified channel listed on the repository
owner's GitHub profile. Do not send confidential material to an unverified
address.

Please include:
- affected commit or release and environment;
- impact and realistic attack prerequisites;
- a minimal reproduction or proof of concept, where safe;
- suggested mitigation, if known.

Maintainers should acknowledge a report within 7 calendar days and aim to
provide an initial triage decision within 14 calendar days. These are targets,
not guarantees. Coordinated disclosure timing will be agreed with the reporter.

## Security claims and deployment

Do not describe AEGIS Zero as FIPS-validated, Common Criteria certified,
NIST-certified, quantum-proof, or approved for government use unless the
specific product/version has completed the applicable independent assessment
and the relevant authority has issued the approval.

Deployment in any country is subject to local cryptography, export-control,
privacy, data-protection, procurement, and national-security requirements.
Independent cryptographic review and operational threat modelling are
required before production use.
