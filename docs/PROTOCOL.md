# AEGIS-ZERO protocol, version 5

This document fixes every byte on the wire. (Pull request #15 proposed a
different format that it also numbered 4; version 5 cannot be confused with it.) `interop/interop.py` is a second
implementation written from it, on OpenSSL, and CI checks that it and the Rust
library understand each other in both roles.

The protocol is **experimental and has not been reviewed by an independent
cryptographer**. For production systems, prefer TLS 1.3 with the standard hybrid
group `X25519MLKEM768`.

## 1. Algorithms

| Purpose | Algorithm | Reference |
|---|---|---|
| Key exchange | X25519 and ML-KEM-1024, both required | RFC 7748, FIPS 203 |
| Signatures | Ed25519 and ML-DSA-87, both required | RFC 8032, FIPS 204 |
| Transcript | SHA-512 | FIPS 180-4 |
| Key derivation | HKDF-SHA-512 | RFC 5869 |
| Records | AES-256-GCM, then XChaCha20-Poly1305 | SP 800-38D, draft-irtf-cfrg-xchacha |

All integers are unsigned. `||` is concatenation; `"..."` is the ASCII bytes
without a terminator.

## 2. Identity keys and signatures

A long-term key is made from a 64-byte secret seed:

* bytes 0..32: the Ed25519 private key (RFC 8032);
* bytes 32..64: the ML-DSA-87 seed ξ (FIPS 204, `ML-DSA.KeyGen_internal`).

The public key is `ed25519_pk (32) || mldsa_pk (2592)`: 2624 bytes.

A signature over `message` in a `domain` is 4691 bytes:

* `Ed25519.Sign(domain || 0x00 || message)` (64), then
* `ML-DSA-87.Sign(message, ctx = domain)` (4627), hedged (randomized) variant.

A verifier accepts only if **both** parts are valid. Ed25519 verification is
strict: non-canonical `S`, small-order public keys and small-order `R` are
rejected.

| Domain | Used for |
|---|---|
| `AEGIS-ZERO signed message v1` | application messages (stable across protocol versions) |
| `AEGIS-ZERO v5 server hello` | server authentication |
| `AEGIS-ZERO v5 client proof` | optional client authentication |

## 3. Handshake

The client must already hold the server's public key from a trusted source.
`context` is an application-chosen byte string that both sides know.

### ClientHello (1601 bytes)

```
0x05 || x25519_public (32) || mlkem1024_encapsulation_key (1568)
```

Both keys are new for every handshake.

### ServerHello (6324 bytes)

```
share        = 0x05 || x25519_public (32) || mlkem1024_ciphertext (1568)
ServerHello  = share || signature (4691) || confirmation (32)
```

The server must reject a ClientHello whose length or version is wrong, whose
ML-KEM key fails the FIPS 203 input check, or whose X25519 key gives an all-zero
shared secret.

### Transcript

```
transcript = SHA-512( L(context) || L(server_public_key) || L(ClientHello) || L(share) )
L(x)       = length of x as 8 bytes, little endian || x
```

`signature` is the server's signature over the 64-byte `transcript` in the
domain `AEGIS-ZERO v5 server hello`. It covers the client's one-time keys, so an
old ServerHello cannot be replayed.

### Key schedule

```
PRK        = HKDF-Extract(salt = "AEGIS-ZERO v5 key schedule",
                          IKM  = x25519_shared (32) || mlkem_shared (32))
key(label) = HKDF-Expand(PRK, label || transcript, 32)
```

| Label | Value |
|---|---|
| `server confirmation` | `confirmation` in ServerHello |
| `channel binding` | the channel binding |
| `client>server AES-256-GCM` | client to server, inner key |
| `client>server XChaCha20` | client to server, outer key |
| `server>client AES-256-GCM` | server to client, inner key |
| `server>client XChaCha20` | server to client, outer key |

The client verifies the signature before using anything else in the message,
then compares `confirmation` in constant time. Any failure ends the handshake.

## 4. Records

Each direction has its own keys and its own counter `n`, starting at 0.

```
type   = 0x00 (data) or 0x01 (close)
inner  = AES-256-GCM(aes_key, 0x00000000 || n as 8 bytes BE,
                     plaintext = data || type, aad)
record = XChaCha20-Poly1305(xchacha_key, 16 zero bytes || n as 8 bytes BE,
                            plaintext = inner, aad)
```

A record is `len(data) + 33` bytes. `aad` is authenticated and not sent by this
protocol; the application decides how the other side learns it.

* `data` is at most 16 MiB.
* A closing record has empty `data` and is the last record of its direction.
* Each direction carries at most 2^24 records, and the last number is reserved
  for the closing record.
* A sender stops after 2^38 bytes of `data` plus `aad`, and a receiver
  refuses data beyond that. A closing record has empty `data`, but its `aad`
  still counts toward the same byte limit.
* `aad` is at most 65,536 bytes per record.
* A receiver refuses a data record that carries the reserved last number.

The receiver accepts only the record for its expected `n`, so replayed, dropped,
reordered and reflected records are rejected. It does not advance `n` for a
rejected record, and it rejects an unknown `type` or a closing record with data.
A transport that ends before the closing record has arrived was cut off.

Records need a transport that delivers them complete and in order (for example
TCP), and the application adds its own framing. Read the length first and refuse
more than 16 MiB + 33 bytes before allocating.

## 5. Client authentication (optional)

The client signs the channel binding with its own identity key, in the domain
`AEGIS-ZERO v5 client proof`, and sends the signature as data inside the channel.
The server verifies it against a client key it already trusts. Because the
binding is unique to the channel, a proof cannot be relayed to another one.

## 6. Test vectors

Shared secrets `x25519 = 32 × 0x01`, `mlkem = 32 × 0x02`, and
`transcript = SHA-512(L("context") || L("identity") || L("client hello") || L("server share"))`:

```
server confirmation        693790f0457b9818bd317e3ef5fd423ea03bf82473bbbb6a8f0c8a74649f4682
channel binding            a73d1e3ae732c046a6fa6f855d6169c141a747e42d0ce900060eb22d02bdd9cf
client>server AES-256-GCM  003116ad73fd2444364e257a2aa129bc8e37a1f29891b1ce1836e3e88a3db729
client>server XChaCha20    93f7482a5792e91a746ab0b277e584683649b65f7261d19d45b9babd773d7f78
server>client AES-256-GCM  83679b449b336c801ba961071c4924e4acdaaf80518d83690deba453d53140e9
server>client XChaCha20    dc858175f87642d50cf2d725a60c10d10d456f9d7a8241227ac03885af4aa36c
```

With the client-to-server keys, `aad = "header"`:

```
record 0, data "AEGIS-ZERO"
  d8b961b0890c13d946a361bca80762ac3fb1a57dc6b571ceb65dc34924c977d6
  4f57c3dbfc0bddea4a3cd5
record 1, close
  8a33c00b06e51c5eb7856b76d7222f775da65f6e60b8c5cd4ea8c157c5860e9ab2
```

Identity seed `00 01 02 ... 3f`: SHA-512 of the public key is

```
6419c8386d78fb989e9b198b1bc97bb4e328f330ac5423d3af1ba3ecd52a32d2
41dfda6f68d35e0cbb685363e3b4a156fc41be63fe86d242d9030adeb4c41f5f
```

The Ed25519 half (first 64 bytes) of that key's signature on the message
`AEGIS-ZERO`:

```
a8140fa9458194fa0663bc5a7efbe7875b1c8f5911cab1951f02a8ee1f87021d
ce466d9094199af21b4261890d60cdf49968f4cb6a0a3c2608e5353f0d54670c
```

`python interop/interop.py --vectors` recomputes all of them.
