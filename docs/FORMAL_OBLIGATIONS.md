# AEGIS Zero — Formal obligations (record state)

This document states proof obligations for the current v4 record counters.
It is not a machine-checked proof of the Rust implementation. The companion
TLA+ model (`SESSION_STATE.tla`) abstracts away cryptography, allocation,
compiler behavior, transport, and hardware faults.

## State

For each direction, the implementation stores:

- (n \in \mathbb{N}): next record sequence number.
- (b \in \mathbb{N}): cumulative plaintext plus AAD bytes accepted.
- (N = 2^{20}): maximum records.
- (B = 2^{30}): maximum accounted bytes.

The nonce function is (Nonce(n) = 0^{32} \parallel BE64(n)).

## Preconditions

For a successful send or receive:

1. (0 \le n < N).
2. (0 \le b \le B).
3. Input length conversions to u64 succeed.
4. (x = |plaintext| + |AAD|) is computed without overflow.
5. (b + x \le B).
6. The session is exclusively mutably borrowed for the state transition.
7. The peer and transport preserve the protocol's ordered-record requirement.

## Postconditions

Successful `seal`:
- Returns one AEAD record for the current sequence number.
- Advances (n' = n + 1).
- Sets (b' = b + x).
- The caller must discard the session if encryption fails after state consumption.

Successful `open`:
- Returns plaintext only after AEAD authentication succeeds.
- Advances (n' = n + 1) and (b' = b + x).
- Authentication failure leaves (n) and (b) unchanged.

Rejected pre-validation input:
- Leaves all session state unchanged.

## Inductive invariants

Base case: handshake initialization sets (n=0), (b=0), satisfying
(0 \le n \le N) and (0 \le b \le B).

Inductive step: an accepted operation requires (n<N) and (b+x\le B).
It assigns (n'=n+1\le N) and (b'=b+x\le B). A rejected operation
leaves the state unchanged. Therefore the bounds are inductive in the
abstract state model.

Because (N=2^{20}\ll 2^{64}-1), the accepted increment cannot overflow a
u64. The byte counter is updated only after checked addition and an explicit
upper-bound filter.

Nonce uniqueness within one direction follows from strict monotonicity of
(n), assuming the session key is not reused across sessions and state is not
rolled back or cloned. Independent directional keys prevent cross-direction
nonce collision from becoming same-key nonce reuse.

## Unproven obligations / environmental assumptions

- The TLA+ abstraction does not prove the Rust code refines the model.
- It does not prove AEAD correctness, constant-time behavior, RNG quality,
  ML-KEM/ML-DSA conformance, compiler correctness, or zeroization.
- It assumes no snapshot rollback, memory corruption, key duplication, or
  malicious runtime/compiler.
- It does not model power loss, disk corruption, Byzantine networks, or DoS.
- It does not establish authenticated stream completion. A peer can truncate
  the final records unless the application supplies its own authenticated
  completion protocol.
- It does not establish client identity or authorization.

To claim formal verification, bind the implementation to a reviewed refinement
proof, execute TLC/Apalache with recorded tool versions and configurations,
and retain the model-checking artifacts. No such run is claimed by this change.
