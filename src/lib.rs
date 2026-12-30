//! # aegis-Zero
//!
//! Experimental hybrid post-quantum secure channel.
//!
//! * Key exchange: X25519 + ML-KEM-1024, with one-time keys on both sides.
//! * Server authentication: Ed25519 + ML-DSA-87; both signatures must verify, and
//!   they cover the client's fresh keys, so an old answer cannot be replayed.
//! * Key derivation: HKDF-SHA-512 over the whole handshake, with key confirmation.
//! * Records: AES-256-GCM inside XChaCha20-Poly1305, separate keys per direction
//!   and counter nonces, so replayed or reordered records are rejected.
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
//! assert_eq!(server.open(&record, b"header")?, b"hello");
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
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::Signer as _;
use getrandom::SysRng;
use hkdf::Hkdf;
use ml_dsa::{signature::Keypair as _, EncodedVerifyingKey, MlDsa87};
use ml_kem::{
    kem::{Decapsulate, Encapsulate},
    ml_kem_1024::{DecapsulationKey, EncapsulationKey},
    KeyExport,
};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq as _;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const VERSION: u8 = 3;

const X25519_LEN: usize = 32;
const MLKEM_PUBLIC_LEN: usize = 1568;
const MLKEM_CIPHERTEXT_LEN: usize = 1568;
const ED25519_PUBLIC_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const MLDSA_PUBLIC_LEN: usize = 2592;
const MLDSA_SIGNATURE_LEN: usize = 4627;
const CONFIRMATION_LEN: usize = 32;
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
pub const MAX_RECORDS: u64 = 1 << 24;
/// Bytes that [`Session::seal`] adds to a plaintext (two authentication tags).
pub const RECORD_OVERHEAD: usize = 32;

// Domain labels keep a value made for one purpose from being accepted for another.
// They must not contain a zero byte (see `prefixed`).
const DOMAIN_MESSAGE: &[u8] = b"AEGIS-ZERO v3 signed message";
const DOMAIN_SERVER_HELLO: &[u8] = b"AEGIS-ZERO v3 server hello";
const DOMAIN_KEY_SCHEDULE: &[u8] = b"AEGIS-ZERO v3 key schedule";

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
    /// [`MAX_RECORDS`] were used; start a new handshake.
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
            Self::SessionExhausted => "session used up",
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
    aes_key: [u8; 32],
    chacha_key: [u8; 32],
    next: u64,
}

/// Each (key, counter) pair is used once, so the counter is a safe nonce.
fn nonces(counter: u64) -> (AesNonce<aes_gcm::aead::consts::U12>, XNonce) {
    let mut aes = [0u8; 12];
    let mut chacha = [0u8; 24];
    aes.split_at_mut(4)
        .1
        .copy_from_slice(&counter.to_be_bytes());
    chacha
        .split_at_mut(16)
        .1
        .copy_from_slice(&counter.to_be_bytes());
    (aes.into(), chacha.into())
}

/// One end of an established channel.
///
/// Records must arrive complete and in order, as they do over TCP. A dropped
/// record breaks the channel. Cutting off the *last* records is not detected, so
/// the application should send its own end-of-stream message.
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
    /// [`AegisError::MessageTooLarge`], [`AegisError::SessionExhausted`] or
    /// [`AegisError::OperationFailed`].
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(AegisError::MessageTooLarge);
        }
        let counter = self.send.next;
        if counter >= MAX_RECORDS {
            return Err(AegisError::SessionExhausted);
        }
        // Use up the number first: no failure below may ever lead to a reused nonce.
        self.send.next = counter + 1;

        let (aes_nonce, chacha_nonce) = nonces(counter);
        let inner = Aes256Gcm::new((&self.send.aes_key).into())
            .encrypt(
                &aes_nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AegisError::OperationFailed)?;
        XChaCha20Poly1305::new((&self.send.chacha_key).into())
            .encrypt(&chacha_nonce, Payload { msg: &inner, aad })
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
        if !(RECORD_OVERHEAD..=MAX_PLAINTEXT_LEN + RECORD_OVERHEAD).contains(&record.len()) {
            return Err(AegisError::InvalidInputLength);
        }
        let counter = self.receive.next;
        if counter >= MAX_RECORDS {
            return Err(AegisError::SessionExhausted);
        }

        let (aes_nonce, chacha_nonce) = nonces(counter);
        let inner = XChaCha20Poly1305::new((&self.receive.chacha_key).into())
            .decrypt(&chacha_nonce, Payload { msg: record, aad })
            .map_err(|_| AegisError::IntegrityViolation)?;
        let plaintext = Aes256Gcm::new((&self.receive.aes_key).into())
            .decrypt(&aes_nonce, Payload { msg: &inner, aad })
            .map_err(|_| AegisError::IntegrityViolation)?;

        self.receive.next = counter + 1;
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
    let direction = |aes_label: &[u8], chacha_label: &[u8]| {
        let mut direction = Direction {
            aes_key: [0; 32],
            chacha_key: [0; 32],
            next: 0,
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
/// # Panics
/// Panics if the operating system cannot supply randomness during ML-KEM
/// encapsulation.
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
    let (ciphertext, quantum_shared) = quantum_public.encapsulate();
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
        client.send.next = MAX_RECORDS - 1;
        server.receive.next = MAX_RECORDS - 1;

        let record = client.seal(b"last", b"").expect("last record");
        assert_eq!(server.open(&record, b"").expect("open"), b"last");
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
