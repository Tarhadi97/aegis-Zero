# Security Policy

## Project status

AEGIS Zero is under active development. It has not undergone an independent
cryptographic audit or formal security certification. Do not use it to protect
production, regulated, classified, or safety-critical information until those
reviews are complete.

## Supported versions

Only the latest version on the default branch is currently considered for
security fixes. Pre-release builds and development branches are unsupported.

## Reporting a vulnerability

Do not publish exploitable vulnerability details in a public issue.

Please use GitHub's private vulnerability reporting feature for this repository
(if enabled). If private reporting is unavailable, contact the repository
maintainer privately through a verified contact channel listed on the
maintainer's GitHub profile.

Include the affected commit or release, impact, reproduction steps, and a
proposed mitigation where possible. Avoid including real secrets or personal
data.

## Response expectations

The maintainer will acknowledge a report when reasonably possible, validate
the issue, coordinate a fix, and publish an advisory after a fix is available.
Timelines depend on severity and maintainer availability; no guaranteed SLA is
currently offered.

## Security design notes

The presence of cryptographic algorithms or passing tests is not proof of
security. Algorithm selection, protocol composition, key lifecycle, nonce
management, side-channel behavior, dependency health, and deployment
configuration require independent review.
