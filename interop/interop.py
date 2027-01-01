#!/usr/bin/env python3
"""A second implementation of the AEGIS-ZERO protocol, written from docs/PROTOCOL.md.

It uses the `cryptography` package (OpenSSL) instead of the Rust crates, and talks
to `examples/interop.rs` as client and as server. If the two implementations
disagree about a single byte, this fails.

Usage:
    python interop/interop.py target/debug/examples/interop
    python interop/interop.py --vectors    # print the vectors used in src/lib.rs
"""

import hashlib
import hmac
import os
import struct
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

VERSION = b"\x05"
DATA, CLOSE = 0, 1
SERVER_SHARE_LEN = 1 + 32 + 1568
SIGNATURE_LEN = 64 + 4627
CONTEXT = b"interop"
AAD = b"frame"

DOMAIN_MESSAGE = b"AEGIS-ZERO signed message v1"
DOMAIN_SERVER_HELLO = b"AEGIS-ZERO v5 server hello"
DOMAIN_CLIENT_PROOF = b"AEGIS-ZERO v5 client proof"
DOMAIN_KEY_SCHEDULE = b"AEGIS-ZERO v5 key schedule"


def check(condition, what):
    if not condition:
        raise SystemExit(f"FAILED: {what}")


class Identity:
    """A long-term Ed25519 + ML-DSA-87 key made from a 64-byte seed."""

    def __init__(self, seed):
        self.ed25519 = Ed25519PrivateKey.from_private_bytes(seed[:32])
        self.mldsa = MLDSA87PrivateKey.from_seed_bytes(seed[32:])
        self.public = (
            self.ed25519.public_key().public_bytes_raw()
            + self.mldsa.public_key().public_bytes_raw()
        )

    def sign(self, domain, message):
        return self.ed25519.sign(domain + b"\0" + message) + self.mldsa.sign(
            message, context=domain
        )


def verify(public, domain, message, signature):
    """Raises unless both signatures are valid."""
    check(len(signature) == SIGNATURE_LEN, "signature length")
    Ed25519PublicKey.from_public_bytes(public[:32]).verify(
        signature[:64], domain + b"\0" + message
    )
    MLDSA87PublicKey.from_public_bytes(public[32:]).verify(
        signature[64:], message, context=domain
    )


def transcript_hash(*parts):
    return hashlib.sha512(
        b"".join(struct.pack("<Q", len(part)) + part for part in parts)
    ).digest()


def key_schedule(classical_shared, quantum_shared, transcript):
    """HKDF-SHA-512. One expand block is enough for each 32-byte output."""
    prk = hmac.new(
        DOMAIN_KEY_SCHEDULE, classical_shared + quantum_shared, hashlib.sha512
    ).digest()

    def expand(label):
        return hmac.new(prk, label + transcript + b"\x01", hashlib.sha512).digest()[:32]

    return {
        "confirmation": expand(b"server confirmation"),
        "binding": expand(b"channel binding"),
        "client": (
            expand(b"client>server AES-256-GCM"),
            expand(b"client>server XChaCha20"),
        ),
        "server": (
            expand(b"server>client AES-256-GCM"),
            expand(b"server>client XChaCha20"),
        ),
    }


def hchacha20(key, nonce16):
    """The subkey step of XChaCha20 (draft-irtf-cfrg-xchacha, section 2.2)."""
    state = list(struct.unpack("<16I", b"expand 32-byte k" + key + nonce16))

    def quarter(a, b, c, d):
        for x, y, z, bits in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            state[x] = (state[x] + state[y]) & 0xFFFFFFFF
            state[z] ^= state[x]
            state[z] = ((state[z] << bits) | (state[z] >> (32 - bits))) & 0xFFFFFFFF

    for _ in range(10):
        quarter(0, 4, 8, 12)
        quarter(1, 5, 9, 13)
        quarter(2, 6, 10, 14)
        quarter(3, 7, 11, 15)
        quarter(0, 5, 10, 15)
        quarter(1, 6, 11, 12)
        quarter(2, 7, 8, 13)
        quarter(3, 4, 9, 14)
    return struct.pack("<8I", *state[:4], *state[12:])


class Direction:
    """The record keys and counter of one direction."""

    def __init__(self, keys):
        self.aes_key, self.chacha_key = keys
        self.counter = 0

    def _ciphers(self):
        counter = self.counter.to_bytes(8, "big")
        x_nonce = bytes(16) + counter
        xchacha = ChaCha20Poly1305(hchacha20(self.chacha_key, x_nonce[:16]))
        return (
            AESGCM(self.aes_key),
            bytes(4) + counter,
            xchacha,
            bytes(4) + x_nonce[16:],
        )

    def seal(self, kind, data, aad):
        aes, aes_nonce, xchacha, chacha_nonce = self._ciphers()
        inner = aes.encrypt(aes_nonce, data + bytes([kind]), aad)
        self.counter += 1
        return xchacha.encrypt(chacha_nonce, inner, aad)

    def open(self, record, aad):
        aes, aes_nonce, xchacha, chacha_nonce = self._ciphers()
        inner = xchacha.decrypt(chacha_nonce, record, aad)
        plain = aes.decrypt(aes_nonce, inner, aad)
        self.counter += 1
        return plain[-1], plain[:-1]


class Peer:
    """The Rust program, spoken to over its standard input and output."""

    def __init__(self, binary, role, seed, peer_public):
        self.process = subprocess.Popen(
            [binary, role, seed.hex(), peer_public.hex()],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def send(self, frame):
        self.process.stdin.write(struct.pack("<I", len(frame)) + frame)
        self.process.stdin.flush()

    def receive(self):
        header = self.process.stdout.read(4)
        check(len(header) == 4, "the Rust side stopped early")
        length = struct.unpack("<I", header)[0]
        frame = self.process.stdout.read(length)
        check(len(frame) == length, "truncated frame")
        return frame

    def finish(self):
        self.process.stdin.close()
        check(self.process.wait(timeout=60) == 0, "the Rust side reported an error")


def exchange_identities(peer, rust, own):
    check(peer.receive() == rust.public, "one seed gives the same public key")
    verify(rust.public, DOMAIN_MESSAGE, b"interop", peer.receive())
    peer.send(own.sign(DOMAIN_MESSAGE, b"interop"))


def python_client_rust_server(binary):
    rust_seed = os.urandom(64)
    rust, own = Identity(rust_seed), Identity(os.urandom(64))
    peer = Peer(binary, "server", rust_seed, own.public)
    exchange_identities(peer, rust, own)

    x25519 = X25519PrivateKey.generate()
    mlkem = MLKEM1024PrivateKey.generate()
    hello = (
        VERSION
        + x25519.public_key().public_bytes_raw()
        + mlkem.public_key().public_bytes_raw()
    )
    peer.send(hello)

    reply = peer.receive()
    check(len(reply) == SERVER_SHARE_LEN + SIGNATURE_LEN + 32, "server hello length")
    share = reply[:SERVER_SHARE_LEN]
    signature = reply[SERVER_SHARE_LEN:-32]
    check(share[:1] == VERSION, "server hello version")
    transcript = transcript_hash(CONTEXT, rust.public, hello, share)
    verify(rust.public, DOMAIN_SERVER_HELLO, transcript, signature)

    classical = x25519.exchange(X25519PublicKey.from_public_bytes(share[1:33]))
    keys = key_schedule(classical, mlkem.decapsulate(share[33:]), transcript)
    check(reply[-32:] == keys["confirmation"], "key confirmation")
    send, receive = Direction(keys["client"]), Direction(keys["server"])

    proof = own.sign(DOMAIN_CLIENT_PROOF, keys["binding"])
    peer.send(send.seal(DATA, proof, AAD))
    for message in (b"", b"hello", os.urandom(100_000)):
        peer.send(send.seal(DATA, message, AAD))
        check(receive.open(peer.receive(), AAD) == (DATA, message), "echo")
    peer.send(send.seal(CLOSE, b"", AAD))
    check(receive.open(peer.receive(), AAD) == (CLOSE, b""), "closing record")
    peer.finish()


def python_server_rust_client(binary):
    rust_seed, own_seed = os.urandom(64), os.urandom(64)
    rust, own = Identity(rust_seed), Identity(own_seed)
    peer = Peer(binary, "client", rust_seed, own.public)
    exchange_identities(peer, rust, own)

    hello = peer.receive()
    check(len(hello) == 1 + 32 + 1568 and hello[:1] == VERSION, "client hello")
    x25519 = X25519PrivateKey.generate()
    quantum_key = MLKEM1024PublicKey.from_public_bytes(hello[33:])
    quantum_shared, ciphertext = quantum_key.encapsulate()
    share = VERSION + x25519.public_key().public_bytes_raw() + ciphertext
    transcript = transcript_hash(CONTEXT, own.public, hello, share)
    classical = x25519.exchange(X25519PublicKey.from_public_bytes(hello[1:33]))
    keys = key_schedule(classical, quantum_shared, transcript)
    peer.send(
        share + own.sign(DOMAIN_SERVER_HELLO, transcript) + keys["confirmation"]
    )
    send, receive = Direction(keys["server"]), Direction(keys["client"])

    kind, proof = receive.open(peer.receive(), AAD)
    check(kind == DATA, "proof record")
    verify(rust.public, DOMAIN_CLIENT_PROOF, keys["binding"], proof)
    while True:
        kind, message = receive.open(peer.receive(), AAD)
        if kind == CLOSE:
            break
        check(kind == DATA, "record type")
        peer.send(send.seal(DATA, message, AAD))
    check(message == b"", "closing record is empty")
    peer.send(send.seal(CLOSE, b"", AAD))
    peer.finish()


def print_vectors():
    """The values pinned in the unit tests of src/lib.rs."""
    transcript = transcript_hash(
        b"context", b"identity", b"client hello", b"server share"
    )
    keys = key_schedule(bytes([1] * 32), bytes([2] * 32), transcript)
    print("confirmation     ", keys["confirmation"].hex())
    print("channel binding  ", keys["binding"].hex())
    for side in ("client", "server"):
        print(f"{side} AES-256-GCM", keys[side][0].hex())
        print(f"{side} XChaCha20  ", keys[side][1].hex())
    direction = Direction(keys["client"])
    print("data record      ", direction.seal(DATA, b"AEGIS-ZERO", b"header").hex())
    print("closing record   ", direction.seal(CLOSE, b"", b"header").hex())
    identity = Identity(bytes(range(64)))
    print("SHA-512(public key of seed 00..3f)", hashlib.sha512(identity.public).hexdigest())
    message = DOMAIN_MESSAGE + b"\0" + b"AEGIS-ZERO"
    print("Ed25519 half, that seed, message AEGIS-ZERO", identity.ed25519.sign(message).hex())


def main():
    # draft-irtf-cfrg-xchacha, section 2.2.1
    check(
        hchacha20(bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927")).hex()
        == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
        "HChaCha20 test vector",
    )
    if sys.argv[1:] == ["--vectors"]:
        print_vectors()
        return
    check(len(sys.argv) == 2, "usage: interop.py <path to the interop example>")
    python_client_rust_server(sys.argv[1])
    print("ok: Python client, Rust server")
    python_server_rust_client(sys.argv[1])
    print("ok: Rust client, Python server")


if __name__ == "__main__":
    main()
