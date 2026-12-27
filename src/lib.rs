#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::pedantic)]

//! Experimental hybrid cryptographic primitives for AEGIS Zero.
//! This is not a complete secure channel: identity, replay defense, key
//! management, and a network protocol must be supplied by an application.

use aes_gcm::{aead::Aead as AesAead, Aes256Gcm, KeyInit as AesKeyInit, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ml_dsa::{
    Keypair as MlDsaKeypair, MlDsa87, Signature as MlDsaSignature, Signer as MlDsaSigner,
    SigningKey as MlDsaSigningKey, Verifier as MlDsaVerifier,
};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem},
    ml_kem_1024::{
        Ciphertext as MlKemCiphertext, DecapsulationKey as MlKemDecapsulationKey,
        EncapsulationKey as MlKemEncapsulationKey,
    },
    MlKem1024,
};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
pub const MAX_AAD_LEN: usize = 64 * 1024;
pub const MAX_CONTEXT_LEN: usize = 1024;

const AES_NONCE_LEN: usize = 12;
const XCHACHA_NONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;
const PACKET_OVERHEAD: usize = XCHACHA_NONCE_LEN + AEAD_TAG_LEN + AES_NONCE_LEN + AEAD_TAG_LEN;

#[derive(Debug, PartialEq, Eq)]
pub enum AegisError {
    EncryptionFailed,
    IntegrityViolation,
    InvalidSignature,
    InvalidInputLength,
    InputTooLarge,
    InvalidKeyMaterial,
    RandomnessUnavailable,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SovereignSessionKey {
    aes_layer_key: [u8; 32],
    chacha_layer_key: [u8; 32],
}

impl SovereignSessionKey {
    /// Derives independent keys with unambiguous length framing and
    /// separate BLAKE3 derive-key contexts.
    ///
    /// # Errors
    /// Returns `InvalidKeyMaterial` for secrets not exactly 32 bytes, or
    /// `InputTooLarge` when the context exceeds its limit.
    pub fn derive_hybrid(
        classical_shared: &[u8],
        quantum_shared: &[u8],
        context: &[u8],
    ) -> Result<Self, AegisError> {
        if classical_shared.len() != 32 || quantum_shared.len() != 32 {
            return Err(AegisError::InvalidKeyMaterial);
        }
        validate_context(context)?;

        let mut ikm = Vec::with_capacity(80 + context.len());
        ikm.extend_from_slice(&(context.len() as u64).to_be_bytes());
        ikm.extend_from_slice(context);
        ikm.extend_from_slice(&(classical_shared.len() as u64).to_be_bytes());
        ikm.extend_from_slice(classical_shared);
        ikm.extend_from_slice(&(quantum_shared.len() as u64).to_be_bytes());
        ikm.extend_from_slice(quantum_shared);

        let aes_layer_key = blake3::derive_key("AEGIS-ZERO/v1/session/aes-256-gcm", &ikm);
        let chacha_layer_key = blake3::derive_key("AEGIS-ZERO/v1/session/xchacha20-poly1305", &ikm);
        ikm.zeroize();

        Ok(Self {
            aes_layer_key,
            chacha_layer_key,
        })
    }

    /// Encrypts with two AEAD layers and independently generated nonces.
    ///
    /// # Errors
    /// Returns `InputTooLarge` for oversized inputs, `RandomnessUnavailable`
    /// if the OS RNG fails, or `EncryptionFailed` if encryption fails.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        validate_message(plaintext, aad)?;

        let mut aes_nonce_bytes = [0u8; AES_NONCE_LEN];
        getrandom::fill(&mut aes_nonce_bytes).map_err(|_| AegisError::RandomnessUnavailable)?;

        let aes_cipher = Aes256Gcm::new((&self.aes_layer_key).into());
        let layer1_ciphertext = aes_cipher
            .encrypt(
                AesNonce::from_slice(&aes_nonce_bytes),
                aes_gcm::aead::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AegisError::EncryptionFailed)?;

        let mut inner_packet = Vec::with_capacity(AES_NONCE_LEN + layer1_ciphertext.len());
        inner_packet.extend_from_slice(&aes_nonce_bytes);
        inner_packet.extend_from_slice(&layer1_ciphertext);

        let mut chacha_nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
        if getrandom::fill(&mut chacha_nonce_bytes).is_err() {
            inner_packet.zeroize();
            return Err(AegisError::RandomnessUnavailable);
        }

        let chacha_cipher = XChaCha20Poly1305::new((&self.chacha_layer_key).into());
        let outer_result = chacha_cipher.encrypt(
            XNonce::from_slice(&chacha_nonce_bytes),
            chacha20poly1305::aead::Payload {
                msg: &inner_packet,
                aad,
            },
        );
        inner_packet.zeroize();
        let outer_ciphertext = outer_result.map_err(|_| AegisError::EncryptionFailed)?;

        let mut packet = Vec::with_capacity(XCHACHA_NONCE_LEN + outer_ciphertext.len());
        packet.extend_from_slice(&chacha_nonce_bytes);
        packet.extend_from_slice(&outer_ciphertext);
        aes_nonce_bytes.zeroize();
        chacha_nonce_bytes.zeroize();
        Ok(packet)
    }

    /// Authenticates and decrypts a packet, rejecting oversized inputs.
    ///
    /// # Errors
    /// Returns `InputTooLarge` for oversized inputs, `InvalidInputLength` for
    /// malformed packets, or `IntegrityViolation` when authentication fails.
    pub fn open(&self, packet: &[u8], aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        if aad.len() > MAX_AAD_LEN || packet.len() > MAX_PLAINTEXT_LEN + PACKET_OVERHEAD {
            return Err(AegisError::InputTooLarge);
        }
        if packet.len() < PACKET_OVERHEAD {
            return Err(AegisError::InvalidInputLength);
        }

        let (outer_nonce, outer_ciphertext) = packet.split_at(XCHACHA_NONCE_LEN);
        let chacha_cipher = XChaCha20Poly1305::new((&self.chacha_layer_key).into());
        let mut inner_packet = chacha_cipher
            .decrypt(
                XNonce::from_slice(outer_nonce),
                chacha20poly1305::aead::Payload {
                    msg: outer_ciphertext,
                    aad,
                },
            )
            .map_err(|_| AegisError::IntegrityViolation)?;

        if inner_packet.len() < AES_NONCE_LEN + AEAD_TAG_LEN
            || inner_packet.len() > MAX_PLAINTEXT_LEN + AES_NONCE_LEN + AEAD_TAG_LEN
        {
            inner_packet.zeroize();
            return Err(AegisError::InvalidInputLength);
        }

        let (inner_nonce, inner_ciphertext) = inner_packet.split_at(AES_NONCE_LEN);
        let aes_cipher = Aes256Gcm::new((&self.aes_layer_key).into());
        let plaintext_result = aes_cipher.decrypt(
            AesNonce::from_slice(inner_nonce),
            aes_gcm::aead::Payload {
                msg: inner_ciphertext,
                aad,
            },
        );
        inner_packet.zeroize();
        let plaintext = plaintext_result.map_err(|_| AegisError::IntegrityViolation)?;
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(AegisError::InputTooLarge);
        }
        Ok(plaintext)
    }
}

fn validate_context(context: &[u8]) -> Result<(), AegisError> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(AegisError::InputTooLarge);
    }
    Ok(())
}

fn validate_message(plaintext: &[u8], aad: &[u8]) -> Result<(), AegisError> {
    if plaintext.len() > MAX_PLAINTEXT_LEN || aad.len() > MAX_AAD_LEN {
        return Err(AegisError::InputTooLarge);
    }
    Ok(())
}

fn generate_x25519_secret() -> Result<X25519Secret, AegisError> {
    let mut secret_bytes = [0u8; 32];
    if getrandom::fill(&mut secret_bytes).is_err() {
        secret_bytes.zeroize();
        return Err(AegisError::RandomnessUnavailable);
    }
    let secret = X25519Secret::from(secret_bytes);
    secret_bytes.zeroize();
    Ok(secret)
}

pub struct HybridKeyExchange;

impl HybridKeyExchange {
    /// Generates server keys. The PQ dependency performs its own RNG calls.
    ///
    /// # Errors
    /// Returns `RandomnessUnavailable` if operating-system randomness for
    /// the X25519 secret cannot be obtained.
    pub fn generate_server_keys() -> Result<
        (
            X25519Secret,
            X25519Public,
            MlKemEncapsulationKey,
            MlKemDecapsulationKey,
        ),
        AegisError,
    > {
        let classical_secret = generate_x25519_secret()?;
        let classical_public = X25519Public::from(&classical_secret);
        let (kem_secret, kem_public) = MlKem1024::generate_keypair();
        Ok((classical_secret, classical_public, kem_public, kem_secret))
    }

    /// Encapsulates to the server public keys and derives a session key.
    ///
    /// # Errors
    /// Returns `InputTooLarge` for an oversized context, `InvalidKeyMaterial`
    /// for a non-contributory peer key, or a key-derivation error.
    pub fn encapsulate(
        server_classical_pk: &X25519Public,
        server_quantum_pk: &MlKemEncapsulationKey,
        context: &[u8],
    ) -> Result<(SovereignSessionKey, X25519Public, MlKemCiphertext), AegisError> {
        validate_context(context)?;
        let client_secret = generate_x25519_secret()?;
        let client_public = X25519Public::from(&client_secret);
        let classical_shared = client_secret.diffie_hellman(server_classical_pk);
        if !classical_shared.was_contributory() {
            return Err(AegisError::InvalidKeyMaterial);
        }
        let (quantum_ct, quantum_shared) = server_quantum_pk.encapsulate();
        let session = SovereignSessionKey::derive_hybrid(
            classical_shared.as_bytes(),
            quantum_shared.as_ref(),
            context,
        )?;
        Ok((session, client_public, quantum_ct))
    }

    /// Decapsulates and derives the receiver session key.
    ///
    /// # Errors
    /// Returns `InputTooLarge` for an oversized context, `InvalidKeyMaterial`
    /// for a non-contributory peer key, or a key-derivation error.
    pub fn decapsulate(
        server_classical_sk: &X25519Secret,
        server_quantum_sk: &MlKemDecapsulationKey,
        client_classical_pk: &X25519Public,
        quantum_ct: &MlKemCiphertext,
        context: &[u8],
    ) -> Result<SovereignSessionKey, AegisError> {
        validate_context(context)?;
        let classical_shared = server_classical_sk.diffie_hellman(client_classical_pk);
        if !classical_shared.was_contributory() {
            return Err(AegisError::InvalidKeyMaterial);
        }
        let quantum_shared = server_quantum_sk.decapsulate(quantum_ct);
        SovereignSessionKey::derive_hybrid(
            classical_shared.as_bytes(),
            quantum_shared.as_bytes(),
            context,
        )
    }
}

pub struct QuantumSignature;

impl QuantumSignature {
    /// Generates an ML-DSA-87 signing and verification keypair using the OS RNG.
    ///
    /// # Errors
    /// Returns `RandomnessUnavailable` if the operating-system RNG fails.
    pub fn keypair() -> Result<(ml_dsa::VerifyingKey<MlDsa87>, MlDsaSigningKey<MlDsa87>), AegisError>
    {
        let signing_key = MlDsaSigningKey::<MlDsa87>::try_generate()
            .map_err(|_| AegisError::RandomnessUnavailable)?;
        let verifying_key = signing_key.verifying_key();
        Ok((verifying_key, signing_key))
    }

    /// Signs a message using ML-DSA-87.
    #[must_use]
    pub fn sign(message: &[u8], sk: &MlDsaSigningKey<MlDsa87>) -> Vec<u8> {
        MlDsaSigner::sign(sk, message).to_vec()
    }

    /// Verifies a detached post-quantum signature.
    ///
    /// # Errors
    /// Returns `InvalidSignature` if the signature encoding or verification fails.
    pub fn verify(
        message: &[u8],
        signature_bytes: &[u8],
        pk: &ml_dsa::VerifyingKey<MlDsa87>,
    ) -> Result<(), AegisError> {
        let signature = MlDsaSignature::<MlDsa87>::try_from(signature_bytes)
            .map_err(|_| AegisError::InvalidSignature)?;
        MlDsaVerifier::verify(pk, message, &signature).map_err(|_| AegisError::InvalidSignature)
    }
}
