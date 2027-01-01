# Threat model

Status: an engineering document, not an independent assessment. It describes
protocol version 5 ([PROTOCOL.md](PROTOCOL.md)).

## What is protected

* Confidentiality and integrity of application data.
* Authenticity of the server, and of the client if it sends a proof.
* The long-term identity seeds and the one-time and record keys.

## Assumptions

* Each side gets the other's identity public key through a trusted route. A key
  received over the same untrusted connection authenticates nothing.
* The operating system's random number generator works. A failure is reported
  as an error, never replaced by weaker randomness.
* The host, the compiler and the dependencies are not already compromised.
* The transport delivers complete records in order.
* A process holding a session is never duplicated (`fork`, cloned virtual
  machine). The library records the creating PID and rejects `seal`/`open` when
  the current PID differs. This does not detect VM snapshots that preserve PID.

## Attacker

Can read, drop, delay, reorder, replay, cut off, inject and change every byte on
the network; can connect as a client; can record traffic today and attack it
with a quantum computer later; sees message sizes and timing.

## Addressed

| Attack | Defence |
|---|---|
| Server impersonation | Both signatures over the whole handshake |
| Replay of an old server answer | Signature covers the client's fresh keys |
| Recording now, decrypting later | ML-KEM-1024 together with X25519 |
| Later theft of an identity key | One-time keys; identity keys only sign |
| Modified, replayed, reordered, reflected records | Two AEADs, counters, keys per direction |
| Cut-off stream | Authenticated closing record |\n| Per-direction volume exhaustion | 256 GiB byte budget, checked on send and receive |\n| Oversized associated data | 64 KiB per-record AAD limit |
| Relayed client login | Client proof signs the channel binding |
| Cross-purpose use of a signature | Separate domains |
| Weak or small-order public keys | Rejected |

## Not addressed

1. **Custom protocol, no independent cryptographic review.** Prefer TLS 1.3 with
   `X25519MLKEM768` where you can.
2. **ML-KEM and ML-DSA implementations** in Rust have not been independently
   audited. Standardised algorithms do not make an implementation assured.
3. **Denial of service.** A handshake is unauthenticated and costs the server
   cryptographic CPU. The library does not yet provide a built-in admission
   limiter; applications must limit rates and concurrency before calling
   `server_handshake`, and set transport timeouts. This remains an open finding (M5).
4. **Key management.** Storage, rotation, revocation and recovery of identity
   seeds are the application's job. To rotate a server key, give clients the new
   public key first; a client can retry with the old one during the change.
5. **Traffic analysis.** Sizes and timing are visible.
6. **Side channels and fault attacks** have not been studied on any target.
7. **Memory.** Keys and received plaintext are erased on drop, but copies made by
   the application, the allocator or the operating system are not.

## Claims

Passing tests and CI is not proof of security. Nothing here is FIPS validated,
Common Criteria certified or approved by any government. See
[CERTIFICATION_EVIDENCE_PLAN.md](CERTIFICATION_EVIDENCE_PLAN.md). Use and export
of cryptography are regulated differently in different countries; check the
rules that apply to you.
