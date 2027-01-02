//! # aegis-Zero
//!
//! Experimental hybrid post-quantum secure channel, with encryption for stored
//! data ([`vault`]) and a signed audit log ([`ledger`]).
//!
//! The channel:
//!
//! * Key exchange: X25519 + ML-KEM-1024, with one-time keys on both sides.
//! * Server authentication: Ed25519 + ML-DSA-87; both signatures must verify, and
//!   they cover the client's fresh keys, so an old answer cannot be replayed.
//! * Client authentication (optional): the same two signatures, bound to the channel.
//! * Key derivation: HKDF-SHA-512 over the whole handshake, with key confirmation.
//! * Records: AES-256-GCM inside XChaCha20-Poly1305, separate keys per direction
//!   and counter nonces, so replayed or reordered records are rejected.
//! * An authenticated closing record, so that a cut-off stream can be noticed.
//!
//! The exact bytes are specified in `docs/PROTOCOL.md`. This code has **not** been
//! independently audited.
//!
//! # Rules for the application
//!
//! * Get the server's public key through a route you trust.
//! * Send every record exactly once and in order. If sending fails, never seal the
//!   data again on the same session: resend the same bytes or start over.
//! * If several threads send, hold one lock around both [`Session::seal`] and
//!   the write, so that records leave in the order they were sealed.
//! * After any error from [`Session::open`], drop the connection.
//! * Never use one session in two copies of a process: both would encrypt with
//!   the same nonces. A `fork` is detected and refused; a cloned or restored
//!   virtual machine cannot be detected.
//! * Limit the rate of incoming handshakes; each one costs the server two signatures.
//! * Handshakes need about 400 KiB of stack; very small thread stacks overflow.
//!
//! ```
//! use aegis_zero::{server_handshake, ClientHandshake, IdentitySecretKey};
//!
//! # fn main() -> Result<(), aegis_zero::AegisError> {
//! // Once: the server creates and safely stores a seed; clients get the public key.
//! // A client that must be recognised does the same with a key of its own.
//! let server_key = IdentitySecretKey::from_seed(&*IdentitySecretKey::generate_seed()?);
//! let client_key = IdentitySecretKey::from_seed(&*IdentitySecretKey::generate_seed()?);
//!
//! // Every connection:
//! let (pending, client_hello) = ClientHandshake::start()?;
//! let (mut server, server_hello) = server_handshake(&server_key, &client_hello, b"app-v1")?;
//! let mut client = pending.finish(&server_key.public_key(), &server_hello, b"app-v1")?;
//!
//! // The client shows who it is, inside the encrypted channel.
//! let record = client.seal(&client.prove_client(&client_key)?, b"")?;
//! let proof = server.open(&record, b"")?.expect("not a closing record");
//! server.verify_client(&client_key.public_key(), &proof)?;
//!
//! // Data, then a clean end.
//! let record = client.seal(b"hello", b"header")?;
//! let message = server.open(&record, b"header")?.expect("data");
//! assert_eq!(message.as_slice(), b"hello");
//! let goodbye = client.close(b"")?;
//! assert_eq!(server.open(&goodbye, b"")?, None);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs, clippy::all, clippy::pedantic)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{
    aead::{AeadInOut, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::Signer as _;
use getrandom::SysRng;
use hkdf::Hkdf;
use ml_dsa::{signature::Keypair as _, EncodedVerifyingKey, MlDsa87};
use ml_kem::{
    kem::Decapsulate,
    ml_kem_1024::{DecapsulationKey, EncapsulationKey},
    KeyExport,
};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq as _;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod admission;
pub mod ledger;
pub mod trust_registry;
pub mod vault;

const VERSION: u8 = 5;

// The last byte inside every record.
const RECORD_DATA: u8 = 0;
const RECORD_CLOSE: u8 = 1;

const X25519_LEN: usize = 32;
const MLKEM_PUBLIC_LEN: usize = 1568;
const MLKEM_CIPHERTEXT_LEN: usize = 1568;
const ED25519_PUBLIC_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA_PUBLIC_LEN: usize = 2592;
const MLDSA_SIGNATURE_LEN: usize = 4627;
const CONFIRMATION_LEN: usize = 32;
const TAG_LEN: usize = 16;
const SERVER_SHARE_LEN: usize = 1 + X25519_LEN + MLKEM_CIPHERTEXT_LEN;

/// Length of [`IdentityPublicKey::to_bytes`].
pub const IDENTITY_PUBLIC_KEY_LEN: usize = ED25519_PUBLIC_LEN + MLDSA_PUBLIC_LEN;
/// Length of a signature made by [`IdentitySecretKey::sign`].
pub const SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + MLDSA_SIGNATURE_LEN;
/// Length of the message returned by [`ClientHandshake::start`].
pub const CLIENT_HELLO_LEN: usize = 1 + X25519_LEN + MLKEM_PUBLIC_LEN;
/// Length of the message returned by [`server_handshake`].
pub const SERVER_HELLO_LEN: usize = SERVER_SHARE_LEN + SIGNATURE_LEN + CONFIRMATION_LEN;
/// Largest plaintext accepted by [`Session::seal`].
pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
/// Records per direction before a new handshake is needed. The last one is kept
/// for [`Session::close`].
pub const MAX_RECORDS: u64 = 1 << 24;
/// Plaintext and `aad` bytes that one side may send before a new handshake is
/// needed (256 GiB). Keeps the amount of data under one key small.
pub const MAX_BYTES: u64 = 1 << 38;
/// Largest `aad` accepted with one record (64 KiB).
pub const MAX_AAD_LEN: usize = 64 * 1024;
/// Bytes that [`Session::seal`] adds to a plaintext (a type byte and two
/// authentication tags).
pub const RECORD_OVERHEAD: usize = 1 + 2 * TAG_LEN;

// Domain labels keep a value made for one purpose from being accepted for another.
// They must not contain a zero byte (see `prefixed`).
// Signatures on messages may be stored for years, so their label has its own
// version, separate from the protocol's.
const DOMAIN_MESSAGE: &[u8] = b"AEGIS-ZERO signed message v1";
const DOMAIN_TRUST_REGISTRY_UPDATE: &[u8] = b"AEGIS-ZERO trust registry update v1";
const DOMAIN_SERVER_HELLO: &[u8] = b"AEGIS-ZERO v5 server hello";
const DOMAIN_CLIENT_PROOF: &[u8] = b"AEGIS-ZERO v5 client proof";
const DOMAIN_KEY_SCHEDULE: &[u8] = b"AEGIS-ZERO v5 key schedule";

/// Everything that can go wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AegisError {
    /// The operating system could not supply random bytes.
    RandomnessUnavailable,
    /// An input has the wrong length.
    InvalidInputLength,
    /// The peer or the stored data uses a version this library does not know.
    UnsupportedVersion,
    /// A public key is malformed or weak.
    InvalidPublicKey,
    /// A signature does not verify.
    InvalidSignature,
    /// A record was modified, replayed, reordered or made with other keys.
    IntegrityViolation,
    /// A cipher or signer refused to produce output.
    OperationFailed,
    /// The plaintext is longer than [`MAX_PLAINTEXT_LEN`].
    MessageTooLarge,
    /// [`MAX_RECORDS`] or [`MAX_BYTES`] were used; start a new handshake.
    SessionExhausted,
    /// This direction of the channel was already closed.
    Closed,
    /// A consistency check on the library's own work failed. Suspect faulty
    /// memory or hardware: drop the session and do not trust the machine.
    FaultDetected,
    /// The process was forked after this handshake or session was made. The copy
    /// must not use it: it would repeat the other process's nonces.
    SessionInvalidatedByFork,
    /// The keyring has no master key with the id a wrapped key names.
    UnknownKey,
    /// The keyring already holds a master key under this id.
    DuplicateKeyId,
}

impl core::fmt::Display for AegisError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::RandomnessUnavailable => "no randomness available",
            Self::InvalidInputLength => "invalid input length",
            Self::UnsupportedVersion => "unsupported protocol version",
            Self::InvalidPublicKey => "invalid public key",
            Self::InvalidSignature => "invalid signature",
            Self::IntegrityViolation => "integrity check failed",
            Self::OperationFailed => "cryptographic operation failed",
            Self::MessageTooLarge => "message too large",
            Self::SessionExhausted => "session used up",
            Self::Closed => "channel closed",
            Self::FaultDetected => "consistency check failed",
            Self::SessionInvalidatedByFork => "session belongs to another process",
            Self::UnknownKey => "unknown master key",
            Self::DuplicateKeyId => "master key id already in use",
        })
    }
}

impl std::error::Error for AegisError {}

fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, AegisError> {
    #[cfg(test)]
    tests::injected_fault()?;
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| AegisError::RandomnessUnavailable)?;
    Ok(bytes)
}

/// `domain || 0 || message`; unambiguous because no domain contains a zero byte.
fn prefixed(domain: &[u8], message: &[u8]) -> Vec<u8> {
    [domain, &[0], message].concat()
}

/// A long-term signing key (Ed25519 and ML-DSA-87) that identifies a server or a
/// client. Never use one key for both.
///
/// It only signs. Leaking it later does not decrypt recorded traffic.
pub struct IdentitySecretKey {
    classical: ed25519_dalek::SigningKey,
    quantum: ml_dsa::SigningKey<MlDsa87>,
}

impl IdentitySecretKey {
    /// Creates a new 64-byte seed. Protect it like any private key, and never
    /// make one from a password or other guessable text.
    ///
    /// # Errors
    /// [`AegisError::RandomnessUnavailable`] if the system has no randomness.
    pub fn generate_seed() -> Result<Zeroizing<[u8; 64]>, AegisError> {
        random_bytes()
    }

    /// Rebuilds the key from a seed made by [`Self::generate_seed`].
    #[must_use]
    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let (first, second) = seed.split_at(32);
        let mut classical = Zeroizing::new([0u8; 32]);
        let mut quantum = Zeroizing::new([0u8; 32]);
        classical.copy_from_slice(first);
        quantum.copy_from_slice(second);
        Self {
            classical: ed25519_dalek::SigningKey::from_bytes(&classical),
            quantum: ml_dsa::SigningKey::<MlDsa87>::from_seed(&(*quantum).into()),
        }
    }

    /// The public key. The other side must get it through a route it trusts.
    #[must_use]
    pub fn public_key(&self) -> IdentityPublicKey {
        IdentityPublicKey {
            classical: self.classical.verifying_key(),
            quantum: self.quantum.verifying_key(),
        }
    }

    /// Signs a message with both algorithms.
    ///
    /// # Errors
    /// [`AegisError::OperationFailed`] if signing fails, and
    /// [`AegisError::FaultDetected`] if the signature does not verify.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AegisError> {
        self.sign_in_domain(DOMAIN_MESSAGE, message)
    }

    #[cfg(test)]
    pub(crate) fn sign_trust_registry_update(&self, body: &[u8]) -> Result<Vec<u8>, AegisError> {
        self.sign_in_domain(DOMAIN_TRUST_REGISTRY_UPDATE, body)
    }

    fn sign_in_domain(&self, domain: &[u8], message: &[u8]) -> Result<Vec<u8>, AegisError> {
        let classical = self.classical.sign(&prefixed(domain, message));
        // Randomized ("hedged") signing, the FIPS 204 default.
        let quantum = self
            .quantum
            .expanded_key()
            .sign_randomized(message, domain, &mut SysRng)
            .map_err(|_| AegisError::OperationFailed)?;

        let mut signature = Vec::with_capacity(SIGNATURE_LEN);
        signature.extend_from_slice(&classical.to_bytes());
        signature.extend_from_slice(&quantum.encode());
        #[cfg(test)]
        tests::injected_signing_fault(&mut signature);
        // Ed25519 signing is deterministic, so one wrong computation released to
        // an attacker can give away the key. Check the result before using it.
        self.public_key()
            .verify_in_domain(domain, message, &signature)
            .map_err(|_| AegisError::FaultDetected)?;
        Ok(signature)
    }
}

/// Public half of [`IdentitySecretKey`].
#[derive(Clone)]
pub struct IdentityPublicKey {
    classical: ed25519_dalek::VerifyingKey,
    quantum: ml_dsa::VerifyingKey<MlDsa87>,
}

impl IdentityPublicKey {
    /// Serializes the key ([`IDENTITY_PUBLIC_KEY_LEN`] bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(IDENTITY_PUBLIC_KEY_LEN);
        bytes.extend_from_slice(self.classical.as_bytes());
        bytes.extend_from_slice(&self.quantum.encode());
        bytes
    }

    /// Parses a key made by [`Self::to_bytes`].
    ///
    /// # Errors
    /// [`AegisError::InvalidInputLength`] or [`AegisError::InvalidPublicKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AegisError> {
        let (classical, quantum) = bytes
            .split_first_chunk::<ED25519_PUBLIC_LEN>()
            .ok_or(AegisError::InvalidInputLength)?;
        let quantum: &EncodedVerifyingKey<MlDsa87> = quantum
            .try_into()
            .map_err(|_| AegisError::InvalidInputLength)?;
        let classical = ed25519_dalek::VerifyingKey::from_bytes(classical)
            .map_err(|_| AegisError::InvalidPublicKey)?;
        if classical.is_weak() {
            return Err(AegisError::InvalidPublicKey);
        }
        Ok(Self {
            classical,
            quantum: ml_dsa::VerifyingKey::decode(quantum),
        })
    }

    /// Returns the stable identifier for this complete serialized public key.
    ///
    /// The identifier is SHA-256 over a versioned domain separator and the
    /// canonical public-key serialization. It is an identifier, not proof that
    /// the key is trusted or currently active.
    #[must_use]
    pub fn key_id(&self) -> trust_registry::IdentityKeyId {
        trust_registry::IdentityKeyId::from_public_key(self)
    }

    /// Checks a signature made by [`IdentitySecretKey::sign`].
    ///
    /// # Errors
    /// [`AegisError::InvalidSignature`] unless **both** signatures are valid.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), AegisError> {
        self.verify_in_domain(DOMAIN_MESSAGE, message, signature)
    }

    pub(crate) fn verify_trust_registry_update(
        &self,
        body: &[u8],
        signature: &[u8],
    ) -> Result<(), AegisError> {
        self.verify_in_domain(DOMAIN_TRUST_REGISTRY_UPDATE, body, signature)
    }

    fn verify_in_domain(
        &self,
        domain: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), AegisError> {
        let (classical, quantum) = signature
            .split_first_chunk::<ED25519_SIGNATURE_LEN>()
            .ok_or(AegisError::InvalidSignature)?;
        let quantum = ml_dsa::Signature::<MlDsa87>::try_from(quantum)
            .map_err(|_| AegisError::InvalidSignature)?;

        self.classical
            .verify_strict(
                &prefixed(domain, message),
                &ed25519_dalek::Signature::from_bytes(classical),
            )
            .map_err(|_| AegisError::InvalidSignature)?;
        if self.quantum.verify_with_context(message, domain, &quantum) {
            Ok(())
        } else {
            Err(AegisError::InvalidSignature)
        }
    }
}

/// A record number, stored as is and inverted. A bit flipped by faulty hardware
/// could otherwise send the number back, and a repeated number repeats a nonce.
/// This catches accidents, not an attacker who can write to memory at will.
#[derive(Zeroize)]
struct Counter {
    value: u64,
    inverse: u64,
}

impl Counter {
    const ZERO: Self = Self {
        value: 0,
        inverse: u64::MAX,
    };

    fn get(&self) -> Result<u64, AegisError> {
        // `black_box` stops the compiler from assuming that the two agree.
        let value = std::hint::black_box(self.value);
        if value != !std::hint::black_box(self.inverse) {
            return Err(AegisError::FaultDetected);
        }
        Ok(value)
    }

    fn set(&mut self, value: u64) {
        self.value = value;
        self.inverse = !value;
    }
}

/// Keys and record counter for one direction. Erased when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
struct Direction {
    aes_key: [u8; 32],
    chacha_key: [u8; 32],
    next: Counter,
}

/// Each (key, counter) pair is used once, so the counter is a safe nonce.
fn nonces(counter: u64) -> (AesNonce<aes_gcm::aead::consts::U12>, XNonce) {
    // All zeros, with the counter written at the end.
    let mut aes = AesNonce::<aes_gcm::aead::consts::U12>::default();
    let mut chacha = XNonce::default();
    aes.split_at_mut(4)
        .1
        .copy_from_slice(&counter.to_be_bytes());
    chacha
        .split_at_mut(16)
        .1
        .copy_from_slice(&counter.to_be_bytes());
    (aes, chacha)
}

/// One end of an established channel.
///
/// Records must arrive complete and in order, as they do over TCP; a missing or
/// damaged record stops the channel at that point. Each direction ends with its
/// own closing record ([`close`](Self::close)). If the transport ends while
/// [`peer_closed`](Self::peer_closed) is still `false`, data may have been cut off.
pub struct Session {
    send: Direction,
    receive: Direction,
    channel_binding: [u8; 32],
    sent_bytes: u64,
    sent_close: bool,
    peer_closed: bool,
    received_bytes: u64,
    owner: u32,
}

/// The running process, to notice a `fork`. Only Unix and Windows are asked:
/// other targets, such as WebAssembly, cannot fork, and asking them panics.
fn process_id() -> u32 {
    if cfg!(any(unix, windows)) {
        std::process::id()
    } else {
        0
    }
}

fn owned_here(owner: u32) -> Result<(), AegisError> {
    if owner == process_id() {
        Ok(())
    } else {
        Err(AegisError::SessionInvalidatedByFork)
    }
}

impl Session {
    fn new(send: Direction, receive: Direction, channel_binding: [u8; 32]) -> Self {
        Self {
            send,
            receive,
            channel_binding,
            sent_bytes: 0,
            sent_close: false,
            peer_closed: false,
            received_bytes: 0,
            owner: process_id(),
        }
    }

    /// A value that is the same on both ends and unique to this channel.
    ///
    /// An application with its own login method should tie the login to this
    /// value, so that a login relayed from another channel is rejected.
    #[must_use]
    pub fn channel_binding(&self) -> [u8; 32] {
        self.channel_binding
    }

    /// Shows the server who the client is, by signing this channel's
    /// [`channel_binding`](Self::channel_binding). Send the result to the server
    /// inside the channel, so that nobody else learns who the client is.
    ///
    /// # Errors
    /// [`AegisError::OperationFailed`] if signing fails.
    pub fn prove_client(&self, client: &IdentitySecretKey) -> Result<Vec<u8>, AegisError> {
        client.sign_in_domain(DOMAIN_CLIENT_PROOF, &self.channel_binding)
    }

    /// Checks a proof made by [`Self::prove_client`] for this very channel. Until
    /// this succeeds, the server must treat the client as anonymous.
    ///
    /// # Errors
    /// [`AegisError::InvalidSignature`] for another key, another channel or a
    /// damaged proof.
    pub fn verify_client(
        &self,
        client: &IdentityPublicKey,
        proof: &[u8],
    ) -> Result<(), AegisError> {
        client.verify_in_domain(DOMAIN_CLIENT_PROOF, &self.channel_binding, proof)
    }

    /// Encrypts and authenticates one record. `aad` is authenticated but not encrypted.
    ///
    /// # Errors
    /// [`AegisError::MessageTooLarge`] (`plaintext` or `aad`),
    /// [`AegisError::Closed`], [`AegisError::SessionExhausted`],
    /// [`AegisError::SessionInvalidatedByFork`], [`AegisError::FaultDetected`]
    /// or [`AegisError::OperationFailed`].
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(AegisError::MessageTooLarge);
        }
        let sent_bytes = self
            .sent_bytes
            .saturating_add(plaintext.len() as u64)
            .saturating_add(aad.len() as u64);
        if sent_bytes > MAX_BYTES {
            return Err(AegisError::SessionExhausted);
        }
        // The final record number is left for `close`.
        let record = self.seal_record(RECORD_DATA, plaintext, aad, MAX_RECORDS - 1)?;
        self.sent_bytes = sent_bytes;
        Ok(record)
    }

    /// Makes the closing record, the last thing this side sends. It tells the
    /// peer that nothing is missing. The other direction stays open.
    ///
    /// # Errors
    /// [`AegisError::MessageTooLarge`] (`aad`), [`AegisError::Closed`],
    /// [`AegisError::SessionExhausted`],
    /// [`AegisError::SessionInvalidatedByFork`], [`AegisError::FaultDetected`]
    /// or [`AegisError::OperationFailed`].
    pub fn close(&mut self, aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        let sent_bytes = self.sent_bytes.saturating_add(aad.len() as u64);
        if sent_bytes > MAX_BYTES {
            return Err(AegisError::SessionExhausted);
        }
        let record = self.seal_record(RECORD_CLOSE, &[], aad, MAX_RECORDS)?;
        self.sent_bytes = sent_bytes;
        self.sent_close = true;
        Ok(record)
    }

    fn seal_record(
        &mut self,
        kind: u8,
        plaintext: &[u8],
        aad: &[u8],
        limit: u64,
    ) -> Result<Vec<u8>, AegisError> {
        owned_here(self.owner)?;
        if self.sent_close {
            return Err(AegisError::Closed);
        }
        if aad.len() > MAX_AAD_LEN {
            return Err(AegisError::MessageTooLarge);
        }
        let counter = self.send.next.get()?;
        if counter >= limit {
            return Err(AegisError::SessionExhausted);
        }
        // Use up the number first: no failure below may ever lead to a reused nonce.
        self.send.next.set(counter + 1);

        let (aes_nonce, chacha_nonce) = nonces(counter);
        // Holds the plaintext until encrypted, so it is wiped if anything fails.
        let mut record = Zeroizing::new(Vec::with_capacity(plaintext.len() + RECORD_OVERHEAD));
        record.extend_from_slice(plaintext);
        record.push(kind);
        Aes256Gcm::new((&self.send.aes_key).into())
            .encrypt_in_place(&aes_nonce, aad, &mut *record)
            .map_err(|_| AegisError::OperationFailed)?;
        XChaCha20Poly1305::new((&self.send.chacha_key).into())
            .encrypt_in_place(&chacha_nonce, aad, &mut *record)
            .map_err(|_| AegisError::OperationFailed)?;
        Ok(core::mem::take(&mut *record))
    }

    /// Verifies and decrypts the next record from the peer.
    ///
    /// Returns `Ok(None)` for the peer's closing record: everything it sent has
    /// arrived. The plaintext is erased from memory when dropped. A rejected
    /// record does not advance the counter.
    ///
    /// # Errors
    /// [`AegisError::Closed`] after the closing record,
    /// [`AegisError::InvalidInputLength`], [`AegisError::MessageTooLarge`]
    /// (`aad`), [`AegisError::SessionExhausted`],
    /// [`AegisError::SessionInvalidatedByFork`], [`AegisError::FaultDetected`]
    /// or [`AegisError::IntegrityViolation`].
    pub fn open(
        &mut self,
        record: &[u8],
        aad: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>, AegisError> {
        owned_here(self.owner)?;
        if self.peer_closed {
            return Err(AegisError::Closed);
        }
        if aad.len() > MAX_AAD_LEN {
            return Err(AegisError::MessageTooLarge);
        }
        if !(RECORD_OVERHEAD..=MAX_PLAINTEXT_LEN + RECORD_OVERHEAD).contains(&record.len()) {
            return Err(AegisError::InvalidInputLength);
        }
        let counter = self.receive.next.get()?;
        if counter >= MAX_RECORDS {
            return Err(AegisError::SessionExhausted);
        }

        let (aes_nonce, chacha_nonce) = nonces(counter);
        let mut buffer = Zeroizing::new(record.to_vec());
        XChaCha20Poly1305::new((&self.receive.chacha_key).into())
            .decrypt_in_place(&chacha_nonce, aad, &mut *buffer)
            .map_err(|_| AegisError::IntegrityViolation)?;
        Aes256Gcm::new((&self.receive.aes_key).into())
            .decrypt_in_place(&aes_nonce, aad, &mut *buffer)
            .map_err(|_| AegisError::IntegrityViolation)?;
        let message = match buffer.pop() {
            // The last record number is kept for closing.
            Some(RECORD_DATA) if counter < MAX_RECORDS - 1 => Some(buffer),
            Some(RECORD_CLOSE) if buffer.is_empty() => None,
            _ => return Err(AegisError::IntegrityViolation),
        };
        // Count AAD on every record, including the authenticated closing record.
        let received_bytes = self
            .received_bytes
            .saturating_add(message.as_ref().map_or(0, |data| data.len()) as u64)
            .saturating_add(aad.len() as u64);
        if received_bytes > MAX_BYTES {
            return Err(AegisError::SessionExhausted);
        }
        self.received_bytes = received_bytes;

        self.receive.next.set(counter + 1);
        self.peer_closed = message.is_none();
        Ok(message)
    }

    /// Whether the peer's closing record has arrived. If the transport ends while
    /// this is `false`, treat what was received as incomplete.
    #[must_use]
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }
}

/// SHA-512 over length-prefixed parts, so that different splits of the same bytes
/// give different hashes.
fn transcript_hash(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// Everything derived from one handshake.
struct Schedule {
    client_to_server: Direction,
    server_to_client: Direction,
    confirmation: [u8; CONFIRMATION_LEN],
    channel_binding: [u8; 32],
}

fn key_schedule(
    classical_shared: &[u8],
    quantum_shared: &[u8],
    transcript: &[u8; 64],
) -> Result<Schedule, AegisError> {
    let secret = Zeroizing::new([classical_shared, quantum_shared].concat());
    let hkdf = Hkdf::<Sha512>::new(Some(DOMAIN_KEY_SCHEDULE), &secret);
    let expand = |label: &[u8], output: &mut [u8; 32]| {
        hkdf.expand_multi_info(&[label, transcript], output)
            .map_err(|_| AegisError::OperationFailed)
    };
    let direction = |aes_label: &[u8], chacha_label: &[u8]| {
        // Both keys are filled from the handshake secret right below.
        let mut direction = Direction {
            aes_key: <[u8; 32]>::default(),
            chacha_key: <[u8; 32]>::default(),
            next: Counter::ZERO,
        };
        expand(aes_label, &mut direction.aes_key)?;
        expand(chacha_label, &mut direction.chacha_key)?;
        Ok::<_, AegisError>(direction)
    };

    let mut confirmation = [0; CONFIRMATION_LEN];
    expand(b"server confirmation", &mut confirmation)?;
    let mut channel_binding = [0; 32];
    expand(b"channel binding", &mut channel_binding)?;

    Ok(Schedule {
        client_to_server: direction(b"client>server AES-256-GCM", b"client>server XChaCha20")?,
        server_to_client: direction(b"server>client AES-256-GCM", b"server>client XChaCha20")?,
        confirmation,
        channel_binding,
    })
}

/// Checks length and version of a handshake message and returns what follows.
fn message_body(message: &[u8], expected_len: usize) -> Result<&[u8], AegisError> {
    if message.len() != expected_len {
        return Err(AegisError::InvalidInputLength);
    }
    match message.split_first() {
        Some((&VERSION, body)) => Ok(body),
        Some(_) => Err(AegisError::UnsupportedVersion),
        None => Err(AegisError::InvalidInputLength),
    }
}

/// The client's side of a handshake in progress. Holds one-time keys.
pub struct ClientHandshake {
    classical: X25519Secret,
    quantum: DecapsulationKey,
    hello: Vec<u8>,
    owner: u32,
}

impl ClientHandshake {
    /// Creates one-time keys and the first message to send to the server.
    ///
    /// # Errors
    /// [`AegisError::RandomnessUnavailable`] if the system has no randomness.
    pub fn start() -> Result<(Self, Vec<u8>), AegisError> {
        let classical = X25519Secret::from(*random_bytes::<32>()?);
        let quantum = DecapsulationKey::from_seed((*random_bytes::<64>()?).into());

        let mut hello = Vec::with_capacity(CLIENT_HELLO_LEN);
        hello.push(VERSION);
        hello.extend_from_slice(X25519Public::from(&classical).as_bytes());
        hello.extend_from_slice(&quantum.encapsulation_key().to_bytes());

        let pending = Self {
            classical,
            quantum,
            hello: hello.clone(),
            owner: process_id(),
        };
        Ok((pending, hello))
    }

    /// Verifies the server's answer and returns the channel. The one-time keys are
    /// consumed and erased (forward secrecy), whether or not this succeeds.
    ///
    /// `server` must come from a source the client already trusts; taking it from
    /// the same connection as `server_hello` removes all protection against
    /// man-in-the-middle attacks. `context` names the application or channel and
    /// must match the server's.
    ///
    /// # Errors
    /// [`AegisError::InvalidSignature`] if the message is not that server's answer
    /// to this handshake (or the contexts differ),
    /// [`AegisError::IntegrityViolation`] if key confirmation fails,
    /// [`AegisError::SessionInvalidatedByFork`] in a forked copy of the process
    /// that started the handshake, or another [`AegisError`] for malformed input.
    pub fn finish(
        self,
        server: &IdentityPublicKey,
        server_hello: &[u8],
        context: &[u8],
    ) -> Result<Session, AegisError> {
        // Both copies of a forked process would derive the same keys.
        owned_here(self.owner)?;
        let body = message_body(server_hello, SERVER_HELLO_LEN)?;
        let (share, rest) = server_hello.split_at(SERVER_SHARE_LEN);
        let (signature, confirmation) = rest.split_at(SIGNATURE_LEN);
        // Authenticate before using anything the message contains.
        let transcript = transcript_hash(&[context, &server.to_bytes(), &self.hello, share]);
        server.verify_in_domain(DOMAIN_SERVER_HELLO, &transcript, signature)?;

        let (classical_public, rest) = body
            .split_first_chunk::<X25519_LEN>()
            .ok_or(AegisError::InvalidInputLength)?;
        let (ciphertext, _) = rest
            .split_first_chunk::<MLKEM_CIPHERTEXT_LEN>()
            .ok_or(AegisError::InvalidInputLength)?;
        let classical_shared = self
            .classical
            .diffie_hellman(&X25519Public::from(*classical_public));
        if !classical_shared.was_contributory() {
            return Err(AegisError::InvalidPublicKey);
        }
        let quantum_shared = Zeroizing::new(self.quantum.decapsulate(ciphertext.into()));

        let schedule = key_schedule(
            classical_shared.as_bytes(),
            quantum_shared.as_slice(),
            &transcript,
        )?;
        if !bool::from(schedule.confirmation.as_slice().ct_eq(confirmation)) {
            return Err(AegisError::IntegrityViolation);
        }
        Ok(Session::new(
            schedule.client_to_server,
            schedule.server_to_client,
            schedule.channel_binding,
        ))
    }
}

/// Answers a client's first message with the server's channel and the signed reply
/// to send back. The server keeps no other handshake state.
///
/// This call does not authenticate the client; see [`Session::verify_client`].
/// The client is only known to hold the keys once its first record opens. Each
/// call costs a key exchange and two signatures, so rate-limit it on an open
/// network.
///
/// # Errors
/// [`AegisError`] for malformed input or a failed operation.
pub fn server_handshake(
    identity: &IdentitySecretKey,
    client_hello: &[u8],
    context: &[u8],
) -> Result<(Session, Vec<u8>), AegisError> {
    let (classical_public, rest) = message_body(client_hello, CLIENT_HELLO_LEN)?
        .split_first_chunk::<X25519_LEN>()
        .ok_or(AegisError::InvalidInputLength)?;
    let (quantum_public, _) = rest
        .split_first_chunk::<MLKEM_PUBLIC_LEN>()
        .ok_or(AegisError::InvalidInputLength)?;
    let quantum_public =
        EncapsulationKey::new(quantum_public.into()).map_err(|_| AegisError::InvalidPublicKey)?;

    let secret = X25519Secret::from(*random_bytes::<32>()?);
    let classical_shared = secret.diffie_hellman(&X25519Public::from(*classical_public));
    if !classical_shared.was_contributory() {
        return Err(AegisError::InvalidPublicKey);
    }
    // FIPS 203 ML-KEM.Encaps: draw 32 random bytes, then derive the result from
    // them. The library's `encapsulate()` does the same, but panics when the
    // system has no randomness.
    let entropy = random_bytes::<32>()?;
    let (ciphertext, quantum_shared) = quantum_public.encapsulate_deterministic((&*entropy).into());
    let quantum_shared = Zeroizing::new(quantum_shared);

    let mut hello = Vec::with_capacity(SERVER_HELLO_LEN);
    hello.push(VERSION);
    hello.extend_from_slice(X25519Public::from(&secret).as_bytes());
    hello.extend_from_slice(&ciphertext);

    // The signature covers the client's one-time keys, which makes it fresh.
    let public = identity.public_key().to_bytes();
    let transcript = transcript_hash(&[context, &public, client_hello, &hello]);
    let signature = identity.sign_in_domain(DOMAIN_SERVER_HELLO, &transcript)?;
    let schedule = key_schedule(
        classical_shared.as_bytes(),
        quantum_shared.as_slice(),
        &transcript,
    )?;
    hello.extend_from_slice(&signature);
    hello.extend_from_slice(&schedule.confirmation);

    let session = Session::new(
        schedule.server_to_client,
        schedule.client_to_server,
        schedule.channel_binding,
    );
    Ok((session, hello))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Random draws that still succeed before the system "fails".
        static DRAWS_LEFT: Cell<Option<u32>> = const { Cell::new(None) };
        /// Byte of the next signature to damage, as faulty hardware might.
        static DAMAGE: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// Called by `sign_in_domain` in test builds only.
    pub(super) fn injected_signing_fault(signature: &mut [u8]) {
        if let Some(at) = DAMAGE.with(Cell::take) {
            signature[at] ^= 1;
        }
    }

    /// Called by `random_bytes` in test builds only.
    pub(super) fn injected_fault() -> Result<(), AegisError> {
        DRAWS_LEFT.with(|left| match left.get() {
            Some(0) => Err(AegisError::RandomnessUnavailable),
            Some(draws) => {
                left.set(Some(draws - 1));
                Ok(())
            }
            None => Ok(()),
        })
    }

    /// Runs `action` while only `draws` more random draws succeed.
    fn with_randomness_for<T>(draws: u32, action: impl FnOnce() -> T) -> T {
        DRAWS_LEFT.with(|left| left.set(Some(draws)));
        let result = action();
        DRAWS_LEFT.with(|left| left.set(None));
        result
    }

    /// Returns (client, server) after a real handshake.
    fn channel() -> (Session, Session) {
        let identity = IdentitySecretKey::from_seed(&[7; 64]);
        let (pending, hello) = ClientHandshake::start().expect("start");
        let (server, reply) = server_handshake(&identity, &hello, b"ctx").expect("server");
        let client = pending
            .finish(&identity.public_key(), &reply, b"ctx")
            .expect("client");
        (client, server)
    }

    /// The key schedule for fixed inputs, so that its results can be pinned.
    fn fixed_schedule() -> Schedule {
        let transcript =
            transcript_hash(&[b"context", b"identity", b"client hello", b"server share"]);
        key_schedule(&[1; 32], &[2; 32], &transcript).expect("schedule")
    }

    /// Bytes from their hexadecimal form.
    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hexadecimal"))
            .collect()
    }

    #[test]
    fn each_direction_has_its_own_keys() {
        let (client, server) = channel();
        assert_eq!(client.send.aes_key, server.receive.aes_key);
        assert_eq!(client.send.chacha_key, server.receive.chacha_key);
        assert_eq!(client.receive.aes_key, server.send.aes_key);
        assert_eq!(client.receive.chacha_key, server.send.chacha_key);

        let keys = [
            client.send.aes_key,
            client.send.chacha_key,
            client.receive.aes_key,
            client.receive.chacha_key,
            client.channel_binding,
        ];
        for (i, key) in keys.iter().enumerate() {
            assert!(!keys[i + 1..].contains(key));
        }
    }

    #[test]
    fn record_limit_ends_the_session() {
        let (mut client, mut server) = channel();
        client.send.next.set(MAX_RECORDS - 2);
        server.receive.next.set(MAX_RECORDS - 2);

        let record = client.seal(b"last data", b"").expect("last data record");
        assert!(server.open(&record, b"").expect("open").is_some());
        // The final number is reserved for closing.
        assert_eq!(client.seal(b"over", b""), Err(AegisError::SessionExhausted));
        let goodbye = client.close(b"").expect("reserved for this");
        assert_eq!(client.close(b""), Err(AegisError::Closed));
        assert_eq!(server.open(&goodbye, b""), Ok(None));

        // The same limits hold even without the "closed" flags.
        client.sent_close = false;
        server.peer_closed = false;
        assert_eq!(client.close(b""), Err(AegisError::SessionExhausted));
        assert_eq!(
            server.open(&goodbye, b""),
            Err(AegisError::SessionExhausted)
        );
    }

    #[test]
    fn byte_limit_ends_the_session() {
        let (mut client, mut server) = channel();
        client.sent_bytes = MAX_BYTES - 10;

        let record = client.seal(b"12345", b"abcde").expect("exactly the limit");
        assert_eq!(client.sent_bytes, MAX_BYTES);
        assert_eq!(client.seal(b"x", b""), Err(AegisError::SessionExhausted));
        assert_eq!(client.seal(b"", b"x"), Err(AegisError::SessionExhausted));
        assert_eq!(
            client.send.next.get(),
            Ok(1),
            "refused data must not use a number"
        );

        // Closing is still possible when its AAD fits the remaining budget.
        assert_eq!(client.close(b"x"), Err(AegisError::SessionExhausted));
        assert!(server.open(&record, b"abcde").expect("open").is_some());
        // A close with no AAD remains possible at the exact data limit.
        let goodbye = client.close(b"").expect("close");
        assert_eq!(server.open(&goodbye, b""), Ok(None));
    }

    #[test]
    fn unexpected_record_types_are_rejected() {
        // A peer that holds the keys but does not follow the protocol.
        for (kind, data) in [(2, &b""[..]), (0xff, b"x"), (RECORD_CLOSE, b"x")] {
            let (mut client, mut server) = channel();
            let record = client
                .seal_record(kind, data, b"", MAX_RECORDS)
                .expect("seal");
            assert_eq!(
                server.open(&record, b""),
                Err(AegisError::IntegrityViolation)
            );
            assert!(!server.peer_closed());
            assert_eq!(server.receive.next.get(), Ok(0));
        }
    }

    #[test]
    fn signature_domains_are_separate() {
        let identity = IdentitySecretKey::from_seed(&[7; 64]);
        let public = identity.public_key();
        let domains = [DOMAIN_MESSAGE, DOMAIN_SERVER_HELLO, DOMAIN_CLIENT_PROOF];

        for signed_in in domains {
            let signature = identity
                .sign_in_domain(signed_in, b"same bytes")
                .expect("sign");
            for checked_in in domains {
                let result = public.verify_in_domain(checked_in, b"same bytes", &signature);
                assert_eq!(result.is_ok(), signed_in == checked_in);
            }
        }
    }

    // The expected values in the next four tests come from a separate
    // implementation: `python interop/interop.py --vectors` (hashlib and OpenSSL).

    #[test]
    fn key_schedule_matches_test_vectors() {
        let schedule = fixed_schedule();
        for (value, expected) in [
            (
                schedule.confirmation,
                "693790f0457b9818bd317e3ef5fd423ea03bf82473bbbb6a8f0c8a74649f4682",
            ),
            (
                schedule.channel_binding,
                "a73d1e3ae732c046a6fa6f855d6169c141a747e42d0ce900060eb22d02bdd9cf",
            ),
            (
                schedule.client_to_server.aes_key,
                "003116ad73fd2444364e257a2aa129bc8e37a1f29891b1ce1836e3e88a3db729",
            ),
            (
                schedule.client_to_server.chacha_key,
                "93f7482a5792e91a746ab0b277e584683649b65f7261d19d45b9babd773d7f78",
            ),
            (
                schedule.server_to_client.aes_key,
                "83679b449b336c801ba961071c4924e4acdaaf80518d83690deba453d53140e9",
            ),
            (
                schedule.server_to_client.chacha_key,
                "dc858175f87642d50cf2d725a60c10d10d456f9d7a8241227ac03885af4aa36c",
            ),
        ] {
            assert_eq!(value.as_slice(), unhex(expected));
        }
    }

    #[test]
    fn records_match_test_vectors() {
        let client = fixed_schedule();
        let server = fixed_schedule();
        let mut client = Session::new(
            client.client_to_server,
            client.server_to_client,
            client.channel_binding,
        );
        let mut server = Session::new(
            server.server_to_client,
            server.client_to_server,
            server.channel_binding,
        );
        let data = unhex(concat!(
            "d8b961b0890c13d946a361bca80762ac3fb1a57dc6b571ceb65dc34924c977d6",
            "4f57c3dbfc0bddea4a3cd5",
        ));
        let goodbye = unhex("8a33c00b06e51c5eb7856b76d7222f775da65f6e60b8c5cd4ea8c157c5860e9ab2");

        assert_eq!(client.seal(b"AEGIS-ZERO", b"header"), Ok(data.clone()));
        assert_eq!(client.close(b"header"), Ok(goodbye.clone()));
        let message = server.open(&data, b"header").expect("open").expect("data");
        assert_eq!(message.as_slice(), b"AEGIS-ZERO");
        assert_eq!(server.open(&goodbye, b"header"), Ok(None));
    }

    #[test]
    fn identity_keys_match_test_vectors() {
        // Also catches a dependency upgrade that would change stored identities.
        let seed: [u8; 64] = core::array::from_fn(|i| u8::try_from(i).expect("small"));
        let public = IdentitySecretKey::from_seed(&seed).public_key().to_bytes();
        let expected = unhex(concat!(
            "6419c8386d78fb989e9b198b1bc97bb4e328f330ac5423d3af1ba3ecd52a32d2",
            "41dfda6f68d35e0cbb685363e3b4a156fc41be63fe86d242d9030adeb4c41f5f",
        ));
        assert_eq!(Sha512::digest(&public).as_slice(), expected);
    }

    #[test]
    fn the_ed25519_half_signs_the_domain_and_the_message() {
        // Ed25519 is deterministic, so this half can be pinned exactly.
        let seed: [u8; 64] = core::array::from_fn(|i| u8::try_from(i).expect("small"));
        let signature = IdentitySecretKey::from_seed(&seed)
            .sign(b"AEGIS-ZERO")
            .expect("sign");
        let expected = unhex(concat!(
            "a8140fa9458194fa0663bc5a7efbe7875b1c8f5911cab1951f02a8ee1f87021d",
            "ce466d9094199af21b4261890d60cdf49968f4cb6a0a3c2608e5353f0d54670c",
        ));
        assert_eq!(&signature[..64], expected);
    }

    #[test]
    fn losing_randomness_is_an_error_not_a_panic() {
        let identity = IdentitySecretKey::from_seed(&[7; 64]);
        let (_, hello) = ClientHandshake::start().expect("start");

        let seed = with_randomness_for(0, || IdentitySecretKey::generate_seed().err());
        assert_eq!(seed, Some(AegisError::RandomnessUnavailable));
        // Client: X25519 and ML-KEM keys. Server: X25519 key and encapsulation.
        for draws in 0..2 {
            let client = with_randomness_for(draws, || ClientHandshake::start().err());
            assert_eq!(client, Some(AegisError::RandomnessUnavailable));
            let server =
                with_randomness_for(draws, || server_handshake(&identity, &hello, b"ctx").err());
            assert_eq!(server, Some(AegisError::RandomnessUnavailable));
        }
        assert!(with_randomness_for(2, || {
            server_handshake(&identity, &hello, b"ctx").is_ok()
        }));
    }

    #[test]
    fn a_dishonest_server_is_still_held_to_the_rules() {
        // A server with a valid identity key signs whatever it likes. The client
        // must still refuse values that would weaken or break the channel.
        let identity = IdentitySecretKey::from_seed(&[7; 64]);
        let public = identity.public_key();
        let answer = |x25519: [u8; 32]| {
            let (pending, hello) = ClientHandshake::start().expect("start");
            let mut reply = vec![VERSION];
            reply.extend_from_slice(&x25519);
            // ML-KEM decapsulation accepts any bytes (implicit rejection).
            reply.extend_from_slice(&[0x5a; MLKEM_CIPHERTEXT_LEN]);
            let transcript = transcript_hash(&[b"ctx", &public.to_bytes(), &hello, &reply]);
            let signature = identity.sign_in_domain(DOMAIN_SERVER_HELLO, &transcript);
            reply.extend(signature.expect("sign"));
            reply.extend_from_slice(&[0; CONFIRMATION_LEN]);
            pending.finish(&public, &reply, b"ctx").err()
        };
        // A point of small order would make the X25519 half worthless.
        assert_eq!(answer([0; 32]), Some(AegisError::InvalidPublicKey));
        // Acceptable values, but no proof of holding the matching keys.
        assert_eq!(answer([9; 32]), Some(AegisError::IntegrityViolation));
    }

    #[test]
    fn a_peer_is_held_to_the_limits_too() {
        // Data on the number kept for closing, from a sender that ignores that.
        let (mut client, mut server) = channel();
        client.send.next.set(MAX_RECORDS - 1);
        server.receive.next.set(MAX_RECORDS - 1);
        let record = client.seal_record(RECORD_DATA, b"x", b"", MAX_RECORDS);
        assert_eq!(
            server.open(&record.expect("seal"), b"").err(),
            Some(AegisError::IntegrityViolation)
        );

        // Data beyond the byte limit is refused without using up a number.
        let (mut client, mut server) = channel();
        server.received_bytes = MAX_BYTES - 1;
        let record = client.seal(b"xy", b"").expect("seal");
        assert_eq!(
            server.open(&record, b"").err(),
            Some(AegisError::SessionExhausted)
        );
        assert_eq!(server.receive.next.get(), Ok(0));

        // Associated data is bounded in every direction.
        let big = vec![0; MAX_AAD_LEN + 1];
        assert_eq!(client.seal(b"", &big), Err(AegisError::MessageTooLarge));
        assert_eq!(client.close(&big), Err(AegisError::MessageTooLarge));
        assert_eq!(
            server.open(&record, &big).err(),
            Some(AegisError::MessageTooLarge)
        );
        assert!(client.seal(b"", &big[..MAX_AAD_LEN]).is_ok());

        // Exactly at both limits, the receiver accepts.
        let (mut client, mut server) = channel();
        let aad = &big[..MAX_AAD_LEN];
        server.received_bytes = MAX_BYTES - 2 - MAX_AAD_LEN as u64;
        let record = client.seal(b"xy", aad).expect("seal");
        assert!(server.open(&record, aad).is_ok());
        assert_eq!(server.received_bytes, MAX_BYTES);

        // Closing AAD also consumes the remaining byte budget on both sides.
        let (mut client, mut server) = channel();
        client.sent_bytes = MAX_BYTES - 3;
        server.received_bytes = MAX_BYTES - 3;
        let goodbye = client.close(b"end").expect("close at exact limit");
        assert_eq!(client.sent_bytes, MAX_BYTES);
        assert_eq!(server.open(&goodbye, b"end"), Ok(None));
        assert_eq!(server.received_bytes, MAX_BYTES);

        let (mut client, _) = channel();
        client.sent_bytes = MAX_BYTES;
        assert_eq!(client.close(b"x"), Err(AegisError::SessionExhausted));
        assert!(
            !client.sent_close,
            "refused close must not close the session"
        );
    }

    #[test]
    fn a_wrong_signature_is_never_released() {
        let identity = IdentitySecretKey::from_seed(&[7; 64]);
        // One flipped bit in the Ed25519 half, then one in the ML-DSA half.
        for at in [0, ED25519_SIGNATURE_LEN] {
            DAMAGE.with(|damage| damage.set(Some(at)));
            assert_eq!(identity.sign(b"m"), Err(AegisError::FaultDetected));
        }
        assert!(identity.sign(b"m").is_ok());
    }

    #[test]
    fn a_flipped_bit_in_a_counter_cannot_repeat_a_nonce() {
        let (mut client, mut server) = channel();
        let mut record = Vec::new();
        for _ in 0..5 {
            record = client.seal(b"x", b"").expect("seal");
            server.open(&record, b"").expect("open");
        }
        // 5 becomes 1: the nonce of the second record would be used again.
        client.send.next.value ^= 4;
        assert_eq!(client.seal(b"y", b""), Err(AegisError::FaultDetected));
        assert_eq!(client.close(b""), Err(AegisError::FaultDetected));
        // A receiver moved back would accept an old record a second time.
        server.receive.next.value = 4;
        assert_eq!(
            server.open(&record, b"").err(),
            Some(AegisError::FaultDetected)
        );
    }
}
