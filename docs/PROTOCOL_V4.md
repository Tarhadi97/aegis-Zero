# AEGIS Zero Wire Protocol v4 — Implementation Specification

Status: implementation specification for review, not an IETF/RFC standard and
not independently reviewed. Do not expose this custom protocol to production
traffic until independent protocol analysis and interoperability testing are
complete.

## 1. Cryptographic suite

- Classical key establishment: X25519.
- Post-quantum key establishment: ML-KEM-1024 (intended FIPS 203 parameter set).
- Server identity signatures: Ed25519 and ML-DSA-87 (intended FIPS 204 parameter set); both must verify.
- Key derivation: HKDF-SHA-512.
- Server key confirmation: HMAC-SHA-512.
- Record protection: AES-256-GCM, one AEAD invocation per record.
- Secret-memory handling: zeroize key schedules and returned plaintext buffers where implemented.

The Rust ML-KEM and ML-DSA dependencies state that they have not been
independently audited. The use of standardized algorithms does not make this
protocol or implementation validated.

## 2. Fixed sizes

| Field | Bytes |
|---|---:|
| X25519 public key | 32 |
| ML-KEM-1024 encapsulation key | 1,568 |
| ML-KEM-1024 ciphertext | 1,568 |
| Ed25519 public key | 32 |
| ML-DSA-87 public key | 2,592 |
| Ed25519 signature | 64 |
| ML-DSA-87 signature | 4,627 |
| HMAC-SHA-512 confirmation | 64 |
| AES-256-GCM tag | 16 |

All integers in wire messages are absent in v4 except the version octet; record
sequence numbers are implicit protocol state.

## 3. ClientHello

Exactly 1,601 bytes:

1. Version: `0x04` (1 byte).
2. Ephemeral X25519 public key (32 bytes).
3. One-time ML-KEM-1024 encapsulation public key (1,568 bytes).

The client creates fresh ephemeral private material for every handshake. The
client must not reuse a ClientHello or its one-time private keys.

## 4. ServerHello

Exactly 6,356 bytes:

1. Version: `0x04` (1 byte).
2. Ephemeral X25519 public key (32 bytes).
3. ML-KEM-1024 ciphertext (1,568 bytes).
4. Ed25519 signature (64 bytes).
5. ML-DSA-87 signature (4,627 bytes).
6. HMAC-SHA-512 key-confirmation tag (64 bytes).

The signed server-share prefix is bytes 0 through 1,600 inclusive (1,601 bytes).
The signature authenticates the transcript described below. The client must
possess the server identity public key through an independently trusted
provisioning channel. Obtaining the identity key from this same untrusted
connection defeats server authentication.

## 5. Transcript and signatures

The transcript digest is SHA-512 over each of these four parts in order:

1. Application context.
2. Serialized server identity public key.
3. Complete ClientHello.
4. ServerHello signed prefix (version, X25519 public key, ML-KEM ciphertext).

Each part is encoded as an unsigned 64-bit little-endian byte length followed
by the part bytes. Application context is limited to 1,024 bytes.

The Ed25519 signature covers:

`"AEGIS-ZERO v4 server hello" || 0x00 || transcript_digest`

The ML-DSA-87 signature uses the same transcript digest as message and
`"AEGIS-ZERO v4 server hello"` as the ML-DSA context. Both signatures are
mandatory. No algorithm fallback is allowed.

## 6. Key schedule and confirmation

The input keying material is the concatenation:

`X25519_shared_secret || ML-KEM_shared_secret`

HKDF-SHA-512 uses the salt/domain string
`AEGIS-ZERO v4 key schedule`. Each output is expanded with the purpose label
and transcript digest as separate info components.

Independent 32-byte keys are derived for client-to-server AES-256-GCM and
server-to-client AES-256-GCM. Separate output material is derived for the
server-confirmation key and channel binding.

The server confirmation is:

`HMAC-SHA-512(confirmation_key, DOMAIN_CONFIRMATION || transcript_digest)`

where DOMAIN_CONFIRMATION is
`AEGIS-ZERO v4 server key confirmation`. The confirmation key itself is
never transmitted. The client compares the received 64-byte tag in constant
time.

## 7. Record protection

Each direction maintains an independent 64-bit sequence counter beginning at
zero. The 96-bit AES-GCM nonce is:

`0x00000000 || uint64_be(sequence)`

The record wire format is:

`AES-256-GCM(ciphertext || 16-byte tag)`

The application-provided AAD is authenticated but not encrypted. The sequence
number is not transmitted: both peers must process records in order on a
reliable ordered transport. A failed authentication does not advance the
receive sequence. A sender consumes the sequence before attempting encryption;
if encryption returns an error, the caller must discard the session.

Limits per direction/session:

- Maximum plaintext per record: 16 MiB.
- Maximum AAD per record: 64 KiB.
- Maximum records: 2^20.
- Maximum aggregate plaintext plus AAD: 1 GiB.

The first limit reached requires a new handshake and new directional keys.
These conservative limits are part of the nonce/key-usage safety contract and
must not be raised without a cryptographic review.

## 8. Explicit non-goals and known protocol gaps

- Client identity authentication is not part of this protocol.
- No certificate chain, trust store, identity revocation, or key rotation is
  implemented.
- No in-band negotiation, algorithm agility, downgrade negotiation, or
  backward compatibility with v3 exists. Version mismatch is rejected.
- No datagram/reordering transport support exists.
- Truncation of the final records is not detectable by this record layer;
  applications need authenticated close/finalization semantics.
- No DoS protection, rate limiting, admission control, or network framing layer
  is provided by this library.
- No independently reviewed security proof or formal protocol analysis exists.

## 9. Compatibility and migration

Version 4 is wire-incompatible with version 3. All peers must upgrade together.
Do not attempt to auto-detect or silently downgrade to v3. A migration gateway,
if ever required, must terminate each version in separately isolated protocol
implementations and must not reuse session keys across versions.

## 10. Release gate

Before production use, independent reviewers must validate the state machine,
transcript construction, nonce uniqueness, key schedule, error behavior,
signature context handling, ML-KEM/ML-DSA conformance, and platform side-channel
properties. Passing repository CI is necessary but not sufficient.
