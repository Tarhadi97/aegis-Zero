//! # aegis-Zero
//!
//! Experimental hybrid post-quantum secure channel.
//!
//! * Key exchange: X25519 + ML-KEM-1024, with one-time keys on both sides.
//! * Server authentication: Ed25519 + ML-DSA-87; both signatures must verify, and
//!   they cover the client's fresh keys, so an old answer cannot be replayed.
//! * Key derivation: HKDF-SHA-512 over the whole handshake, with key confirmation.
//! * Records: AES-256-GCM with independent directional keys and monotonically
//!   increasing 96-bit nonces, so replayed or reordered records are rejected.
//!
//! The client is **not** authenticated, and this code has **not** been
//! independently audited.
//!
//! ```
//! use aegis_zero::{server_handshake, ClientHandshake, IdentitySecretKey};
//!
//! # fn main() -> Result<(), aegis_zero::AegisError> {
//! // Once: the server creates and safely stores a seed; clients get the public key.
//! let seed = IdentitySecretKey::generate_seed()?;
//! let identity = IdentitySecretKey::from_seed(&seed);
//! let server_public = identity.public_key();
//!
//! // Every connection:
//! let (pending, client_hello) = ClientHandshake::start()?;
//! let (mut server, server_hello) = server_handshake(&identity, &client_hello, b"app-v1")?;
//! let mut client = pending.finish(&server_public, &server_hello, b"app-v1")?;
//!
//! let record = client.seal(b"hello", b"header")?;
//! assert_eq!(server.open(&record, b"header")?.as_slice(), b"hello");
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

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use chacha20::ChaCha20Rng;
use ed25519_dalek::Signer as _;
use getrandom::SysRng;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::{signature::Keypair as _, EncodedVerifyingKey, MlDsa87};
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    ml_kem_1024::{DecapsulationKey, EncapsulationKey},
    KeyExport,
};
use rand_core::{SeedableRng as _, TryRng as _};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq as _;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const VERSION: u8 = 4;

const X25519_LEN: usize = 32;
const MLKEM_PUBLIC_LEN: usize = 1568;
const MLKEM_CIPHERTEXT_LEN: usize = 1568;
const ED25519_PUBLIC_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA_PUBLIC_LEN: usize = 2592;
const MLDSA_SIGNATURE_LEN: usize = 4627;
const CONFIRMATION_LEN: usize = 64;
/// Maximum application context accepted during a handshake (1 KiB).
pub const MAX_CONTEXT_LEN: usize = 1024;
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
/// Records that may be sent in each direction before a new handshake is needed.
pub const MAX_RECORDS: u64 = 1 << 20;
/// Maximum authenticated plaintext plus AAD processed per direction and session (1 GiB).
pub const MAX_BYTES_PER_DIRECTION: u64 = 1 << 30;
/// Maximum associated data accepted for one record (64 KiB).
pub const MAX_AAD_LEN: usize = 64 * 1024;
/// Bytes that [`Session::seal`] adds to a plaintext (one authentication tag).
pub const RECORD_OVERHEAD: usize = 16;

// Domain labels keep a value made for one purpose from being accepted for another.
// They must not contain a zero byte (see `prefixed`).
const DOMAIN_MESSAGE: &[u8] = b"AEGIS-ZERO v4 signed message";
const DOMAIN_SERVER_HELLO: &[u8] = b"AEGIS-ZERO v4 server hello";
const DOMAIN_KEY_SCHEDULE: &[u8] = b"AEGIS-ZERO v4 key schedule";
const DOMAIN_CONFIRMATION: &[u8] = b"AEGIS-ZERO v4 server key confirmation";

/// Everything that can go wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AegisError {
    /// The operating system could not supply random bytes.
    RandomnessUnavailable,
    /// An input has the wrong length.
    InvalidInputLength,
    /// The peer speaks another protocol version.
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
    /// The per-direction record or byte budget has been exhausted.
    SessionExhausted,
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
            Self::SessionExhausted => "session usage limit reached",
        })
    }
}

impl std::error::Error for AegisError {}

fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, AegisError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| AegisError::RandomnessUnavailable)?;
    Ok(bytes)
}

/// `domain || 0 || message`; unambiguous because no domain contains a zero byte.
fn prefixed(domain: &[u8], message: &[u8]) -> Vec<u8> {
    [domain, &[0], message].concat()
}

/// A server's long-term signing key (Ed25519 and ML-DSA-87).
///
/// It only signs. Leaking it later does not decrypt recorded traffic.
pub struct IdentitySecretKey {
    classical: ed25519_dalek::SigningKey,
    quantum: ml_dsa::SigningKey<MlDsa87>,
}

impl IdentitySecretKey {
    /// Creates a new 64-byte seed. Protect it like any private key.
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

    /// The public key. Clients must get it through a route they trust.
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
    /// [`AegisError::OperationFailed`] if signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AegisError> {
        self.sign_in_domain(DOMAIN_MESSAGE, message)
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

    /// Checks a signature made by [`IdentitySecretKey::sign`].
    ///
    /// # Errors
    /// [`AegisError::InvalidSignature`] unless **both** signatures are valid.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), AegisError> {
        self.verify_in_domain(DOMAIN_MESSAGE, message, signature)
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

/// Keys and record counter for one direction. Erased when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
struct Direction {
    aead_key: [u8; 32],
    next: u64,
    bytes_used: u64,
}

/// A 96-bit GCM nonce: four zero bytes followed by a big-endian record counter.
/// Each direction has an independent key, and the counter never repeats.
fn record_nonce(counter: u64) -> Nonce<aes_gcm::aead::consts::U12> {
    let mut bytes = [0u8; 12];
    bytes
        .split_at_mut(4)
        .1
        .copy_from_slice(&counter.to_be_bytes());
    bytes.into()
}

/// One end of an established channel.
///
/// Records must arrive complete and in order, as they do over TCP. A dropped
/// record breaks the channel. Cutting off the *last* records is not detected, so
/// the application should send its own end-of-stream message.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Session {
    send: Direction,
    receive: Direction,
    channel_binding: [u8; 32],
}

impl Session {
    /// A value that is the same on both ends and unique to this channel.
    ///
    /// When authenticating the client in the application, sign or MAC this value,
    /// so that a login relayed from another channel is rejected.
    #[must_use]
    pub fn channel_binding(&self) -> [u8; 32] {
        self.channel_binding
    }

    /// Encrypts and authenticates one record. `aad` is authenticated but not encrypted.
    ///
    /// # Errors
    /// [`AegisError::MessageTooLarge`], [`AegisError::InvalidInputLength`],
    /// [`AegisError::SessionExhausted`] or [`AegisError::OperationFailed`].
    ///
    /// The send counter and byte budget are consumed before encryption. If this
    /// method returns an error after validation, discard this session and start
    /// a new handshake; do not retry with the same session.
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(AegisError::MessageTooLarge);
        }
        if aad.len() > MAX_AAD_LEN {
            return Err(AegisError::InvalidInputLength);
        }
        let counter = self.send.next;
        if counter >= MAX_RECORDS {
            return Err(AegisError::SessionExhausted);
        }
        let record_bytes = u64::try_from(plaintext.len())
            .map_err(|_| AegisError::InvalidInputLength)?
            .checked_add(u64::try_from(aad.len()).map_err(|_| AegisError::InvalidInputLength)?)
            .ok_or(AegisError::SessionExhausted)?;
        let new_bytes = self
            .send
            .bytes_used
            .checked_add(record_bytes)
            .filter(|total| *total <= MAX_BYTES_PER_DIRECTION)
            .ok_or(AegisError::SessionExhausted)?;

        // Consume the nonce and usage budget before encryption: after any
        // cryptographic failure the caller must discard this session.
        self.send.next = counter + 1;
        self.send.bytes_used = new_bytes;

        let nonce = record_nonce(counter);
        Aes256Gcm::new((&self.send.aead_key).into())
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AegisError::OperationFailed)
    }

    /// Verifies and decrypts the next record from the peer.
    ///
    /// The returned plaintext is zeroized when dropped. A rejected record does
    /// not advance the counter.
    ///
    /// # Errors
    /// [`AegisError::InvalidInputLength`], [`AegisError::SessionExhausted`] or
    /// [`AegisError::IntegrityViolation`].
    pub fn open(&mut self, record: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, AegisError> {
        if !(RECORD_OVERHEAD..=MAX_PLAINTEXT_LEN + RECORD_OVERHEAD).contains(&record.len())
            || aad.len() > MAX_AAD_LEN
        {
            return Err(AegisError::InvalidInputLength);
        }
        let counter = self.receive.next;
        if counter >= MAX_RECORDS {
            return Err(AegisError::SessionExhausted);
        }
        let plaintext_len = record.len() - RECORD_OVERHEAD;
        let record_bytes = u64::try_from(plaintext_len)
            .map_err(|_| AegisError::InvalidInputLength)?
            .checked_add(u64::try_from(aad.len()).map_err(|_| AegisError::InvalidInputLength)?)
            .ok_or(AegisError::SessionExhausted)?;
        let new_bytes = self
            .receive
            .bytes_used
            .checked_add(record_bytes)
            .filter(|total| *total <= MAX_BYTES_PER_DIRECTION)
            .ok_or(AegisError::SessionExhausted)?;

        let nonce = record_nonce(counter);
        let plaintext = Aes256Gcm::new((&self.receive.aead_key).into())
            .decrypt(&nonce, Payload { msg: record, aad })
            .map_err(|_| AegisError::IntegrityViolation)?;

        self.receive.next = counter + 1;
        self.receive.bytes_used = new_bytes;
        Ok(Zeroizing::new(plaintext))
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
    let direction = |label: &[u8]| {
        let mut direction = Direction {
            aead_key: [0; 32],
            next: 0,
            bytes_used: 0,
        };
        expand(label, &mut direction.aead_key)?;
        Ok::<_, AegisError>(direction)
    };

    // Never transmit a confirmation key. Send only an HMAC over the transcript.
    let mut confirmation_key = Zeroizing::new([0; 32]);
    expand(b"server confirmation key", &mut confirmation_key)?;
    let mut mac = Hmac::<Sha512>::new_from_slice(confirmation_key.as_slice())
        .map_err(|_| AegisError::OperationFailed)?;
    mac.update(DOMAIN_CONFIRMATION);
    mac.update(transcript);
    let confirmation_tag = mac.finalize().into_bytes();
    let mut confirmation = [0; CONFIRMATION_LEN];
    confirmation.copy_from_slice(&confirmation_tag);

    let mut channel_binding = [0; 32];
    expand(b"channel binding", &mut channel_binding)?;

    Ok(Schedule {
        client_to_server: direction(b"client>server AES-256-GCM")?,
        server_to_client: direction(b"server>client AES-256-GCM")?,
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
    /// [`AegisError::IntegrityViolation`] if key confirmation fails, or another
    /// [`AegisError`] for malformed input.
    pub fn finish(
        self,
        server: &IdentityPublicKey,
        server_hello: &[u8],
        context: &[u8],
    ) -> Result<Session, AegisError> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(AegisError::InvalidInputLength);
        }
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
        Ok(Session {
            send: schedule.client_to_server,
            receive: schedule.server_to_client,
            channel_binding: schedule.channel_binding,
        })
    }
}

/// Seeds a zeroizing ChaCha20 CSPRNG from a fallible entropy source before use.
///
/// The operation is never invoked if entropy acquisition fails.
fn with_seeded_rng<R, T>(
    source: &mut R,
    operation: impl FnOnce(&mut ChaCha20Rng) -> T,
) -> Result<T, AegisError>
where
    R: rand_core::TryRng + ?Sized,
{
    let mut rng =
        ChaCha20Rng::try_from_rng(source).map_err(|_| AegisError::RandomnessUnavailable)?;
    Ok(operation(&mut rng))
}

/// Answers a client's first message with the server's channel and the signed reply
/// to send back. The server keeps no other handshake state.
///
/// The client is **not** authenticated, and is only known to hold the keys once
/// its first record opens. Each call costs a key exchange and two signatures, so
/// rate-limit it on an open network.
///
/// # Errors
/// [`AegisError`] for malformed input or a failed operation.
///
pub fn server_handshake(
    identity: &IdentitySecretKey,
    client_hello: &[u8],
    context: &[u8],
) -> Result<(Session, Vec<u8>), AegisError> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(AegisError::InvalidInputLength);
    }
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
    let mut system_rng = SysRng;
    let (ciphertext, quantum_shared) = with_seeded_rng(&mut system_rng, |rng| {
        quantum_public.encapsulate_with_rng(rng)
    })?;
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

    let session = Session {
        send: schedule.server_to_client,
        receive: schedule.client_to_server,
        channel_binding: schedule.channel_binding,
    };
    Ok((session, hello))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel() -> (Session, Session) {
        let identity = IdentitySecretKey::from_seed(&[7; 64]);
        let (pending, hello) = ClientHandshake::start().expect("start");
        let (server, reply) = server_handshake(&identity, &hello, b"ctx").expect("server");
        let client = pending
            .finish(&identity.public_key(), &reply, b"ctx")
            .expect("client");
        (client, server)
    }

    #[test]
    fn mlkem_entropy_failure_returns_error_without_running_encapsulation() {
        struct FailingRng;

        impl rand_core::TryRng for FailingRng {
            type Error = std::io::Error;

            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Err(std::io::Error::other("injected entropy failure"))
            }

            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Err(std::io::Error::other("injected entropy failure"))
            }

            fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), Self::Error> {
                Err(std::io::Error::other("injected entropy failure"))
            }
        }

        let mut source = FailingRng;
        let mut operation_called = false;
        let result = with_seeded_rng(&mut source, |_| {
            operation_called = true;
        });

        assert_eq!(result, Err(AegisError::RandomnessUnavailable));
        assert!(!operation_called, "ML-KEM must not run with failed entropy");
    }

    #[test]
    fn each_direction_has_its_own_keys() {
        let (client, server) = channel();
        assert_eq!(client.send.aead_key, server.receive.aead_key);
        assert_eq!(client.receive.aead_key, server.send.aead_key);

        let keys = [
            client.send.aead_key,
            client.receive.aead_key,
            client.channel_binding,
        ];
        for (i, key) in keys.iter().enumerate() {
            assert!(!keys[i + 1..].contains(key));
        }
    }

    #[test]
    fn record_limit_ends_the_session() {
        let (mut client, mut server) = channel();
        client.send.next = MAX_RECORDS - 1;
        server.receive.next = MAX_RECORDS - 1;

        let record = client.seal(b"last", b"").expect("last record");
        assert_eq!(server.open(&record, b"").expect("open").as_slice(), b"last");
        assert_eq!(
            client.seal(b"over", b"").err(),
            Some(AegisError::SessionExhausted)
        );
        assert_eq!(
            server.open(&record, b"").err(),
            Some(AegisError::SessionExhausted)
        );
    }

    #[test]
    fn record_aad_is_bounded() {
        let (mut client, mut server) = channel();
        let oversized_aad = vec![0u8; MAX_AAD_LEN + 1];
        assert_eq!(
            client.seal(b"payload", &oversized_aad).err(),
            Some(AegisError::InvalidInputLength)
        );

        let record = client.seal(b"payload", b"").expect("seal");
        assert_eq!(
            server.open(&record, &oversized_aad).err(),
            Some(AegisError::InvalidInputLength)
        );
    }

    #[test]
    fn per_direction_gcm_usage_budget_is_enforced() {
        let (mut client, mut server) = channel();
        client.send.bytes_used = MAX_BYTES_PER_DIRECTION;
        assert_eq!(
            client.seal(b"one more byte", b"").err(),
            Some(AegisError::SessionExhausted)
        );
        client.send.bytes_used = 0;

        let record = client.seal(b"payload", b"").expect("seal");
        server.receive.bytes_used = MAX_BYTES_PER_DIRECTION;
        assert_eq!(
            server.open(&record, b"").err(),
            Some(AegisError::SessionExhausted)
        );
    }

    #[test]
    fn transcript_length_prefix_prevents_ambiguous_partitioning() {
        let left = transcript_hash(&[b"ab", b"c"]);
        let right = transcript_hash(&[b"a", b"bc"]);
        let reordered = transcript_hash(&[b"c", b"ab"]);

        assert_ne!(left, right);
        assert_ne!(left, reordered);
    }

    #[test]
    fn record_nonce_is_unique_at_counter_boundaries() {
        let zero = record_nonce(0);
        let one = record_nonce(1);
        let maximum = record_nonce(u64::MAX);

        assert_ne!(zero, one);
        assert_ne!(one, maximum);
        assert_ne!(zero, maximum);
        assert_eq!(zero.as_slice(), &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(one.as_slice(), &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            maximum.as_slice(),
            &[0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255]
        );
    }

    #[test]
    fn byte_budget_accepts_exact_limit_and_rejects_next_byte() {
        let (mut client, mut server) = channel();
        let payload = b"exact-boundary";
        let aad = b"metadata";
        let used_before = MAX_BYTES_PER_DIRECTION - payload.len() as u64 - aad.len() as u64;
        client.send.bytes_used = used_before;
        server.receive.bytes_used = used_before;

        let record = client.seal(payload, aad).expect("exact byte budget");
        assert_eq!(
            server
                .open(&record, aad)
                .expect("peer exact byte budget")
                .as_slice(),
            payload
        );
        assert_eq!(client.send.bytes_used, MAX_BYTES_PER_DIRECTION);
        assert_eq!(server.receive.bytes_used, MAX_BYTES_PER_DIRECTION);

        assert_eq!(
            client.seal(b"x", b"").err(),
            Some(AegisError::SessionExhausted)
        );
    }

    #[test]
    fn rejected_oversized_aad_does_not_consume_send_sequence() {
        let (mut client, _) = channel();
        let oversized = vec![0; MAX_AAD_LEN + 1];

        assert_eq!(
            client.seal(b"payload", &oversized).err(),
            Some(AegisError::InvalidInputLength)
        );
        assert_eq!(client.send.next, 0);
        assert_eq!(client.send.bytes_used, 0);

        assert!(client.seal(b"payload", b"").is_ok());
        assert_eq!(client.send.next, 1);
    }

    #[test]
    fn signature_domains_are_separate() {
        let identity = IdentitySecretKey::from_seed(&[7; 64]);
        let public = identity.public_key();
        let as_message = identity.sign(b"same bytes").expect("sign");
        let as_hello = identity
            .sign_in_domain(DOMAIN_SERVER_HELLO, b"same bytes")
            .expect("sign");

        assert_eq!(
            public.verify_in_domain(DOMAIN_SERVER_HELLO, b"same bytes", &as_message),
            Err(AegisError::InvalidSignature)
        );
        assert_eq!(
            public.verify(b"same bytes", &as_hello),
            Err(AegisError::InvalidSignature)
        );
    }
}
