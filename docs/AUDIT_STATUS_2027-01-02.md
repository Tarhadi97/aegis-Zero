# Audit status update — 2 January 2027

This note supersedes the opening scope statement in [AUDIT.md](AUDIT.md), which says that the vault and ledger modules have not been audited. That statement is now too broad and should be read as historical.

## Current scope and assurance

- The current \`vault\`, \`ledger\`, and \`trust_registry\` modules have received limited source-level review and automated test coverage.
- The current CI run after PR #33 passed its configured jobs, including formatting, Clippy, unit/integration tests, release tests, documentation, fuzz-target linting, cross-platform tests, TLA+ model checking, and OpenSSL interoperability.
- CodeQL completed successfully for Rust, Python, and GitHub Actions in the corresponding post-merge run.
- This work is not an independent cryptographic audit, penetration test, formal proof of the Rust implementation, or certification. The historical fuzz and mutation figures in AUDIT.md are not evidence that the same duration or mutation set ran on the current commit.
- No production-readiness claim is made.

## Remaining assurance gaps

1. **Independent cryptographic review (H3):** obtain a written review of protocol design, key schedule, signature composition, state machine, and implementation.
2. **Application admission control (M5):** this crate has no network listener. Integrating servers must enforce connection limits, per-source and global rate limits, bounded queues, deadlines, and load tests before invoking expensive handshake operations.
3. **Identity lifecycle (M7):** the trust registry verifies signed snapshots and sequential transitions in memory. The application must persist the highest accepted generation using an independently protected rollback anchor and distribute updates through an authenticated administrative channel.
4. **Repository protection (M8):** configure a GitHub ruleset for \`main\`; require pull requests and successful required checks, block force pushes and deletion, and restrict bypass.
5. **Long-running tests:** run the \`Long tests\` workflow on the current \`main\` revision and retain its fuzz, stress, and mutation results as separate evidence.
6. **Operational constraints:** applications must close a channel after a rejected record, serialize each send and its transport write, bound application-level allocations, and protect identity seeds.

## Evidence references

- Main commit after PR #33: \`be694883156789d35833b133e7ac2f93491ddb8dc778ce4cdd5b277111d23fb3\`.
- CI: https://github.com/Tarhadi97/aegis-Zero/actions/runs/53253030291
- CodeQL: https://github.com/Tarhadi97/aegis-Zero/actions/runs/53253029853
- Long tests: https://github.com/Tarhadi97/aegis-Zero/actions/workflows/soak.yml

A green CI run is evidence that configured checks passed, not proof that the system is secure.
