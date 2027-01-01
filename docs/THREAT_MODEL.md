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
* A virtual machine holding a session is never cloned or restored from a
  snapshot.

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
| Cut-off stream | Authenticated closing record |
| Relayed client login | Client proof signs the channel binding |
| Cross-purpose use of a signature | Separate domains |
| Weak or small-order public keys | Rejected |
| One faulty signature computation | Signature checked before release |
| A flipped bit in a record counter | Counter stored twice |
| A forked process reusing nonces | Process ID checked (Unix, Windows) |

## Not addressed

1. **Custom protocol, no independent cryptographic review.** Prefer TLS 1.3 with
   `X25519MLKEM768` where you can.
2. **ML-KEM and ML-DSA implementations** in Rust have not been independently
   audited. Standardised algorithms do not make an implementation assured.
3. **Denial of service.** A handshake is unauthenticated and costs the server
   CPU for two signatures. This library has no network listener or connection
   scheduler, so it cannot enforce per-peer rate limits or concurrency. The
   integrating server must apply admission control before expensive work,
   bounded queues, handshake deadlines, per-source and global rate limits, and
   load tests. Do not expose the raw handshake operation without those controls.
4. **Key management.** Storage, rotation, revocation and recovery of identity
   seeds are the application's job. Maintain a versioned trust store and a
   revocation mechanism delivered over an authenticated administrative channel.
   Clients must reject revoked key identifiers and must not silently fall back
   to an obsolete key. To rotate a server key, distribute the new public key
   through a trusted route before activation.
5. **Traffic analysis.** Sizes and timing are visible.
6. **Side channels** have not been measured. Of fault attacks, only the two
   listed above are covered: a fault that skips a check or alters a key is not.
   Hardware that resists this is needed where it matters.
7. **Memory.** Keys and received plaintext are erased on drop, but copies made by
   the application, the allocator or the operating system are not.

## Claims

Passing tests and CI is not proof of security. Nothing here is FIPS validated,
Common Criteria certified or approved by any government. See
[CERTIFICATION_EVIDENCE_PLAN.md](CERTIFICATION_EVIDENCE_PLAN.md). Use and export
of cryptography are regulated differently in different countries; check the
rules that apply to you.
