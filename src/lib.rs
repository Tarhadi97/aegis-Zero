#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::pedantic)]

//! # aegis-Zero Core Engine
//! Mesin kriptografi hibrida tahan kuantum (Post-Quantum) dengan enkripsi berlapis.

use aes_gcm::{aead::Aead as AesAead, Aes256Gcm, KeyInit as AesKeyInit, Nonce as AesNonce};
use blake3::Hasher;
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pqcrypto_dilithium::dilithium5;
use pqcrypto_kyber::kyber1024;
use pqcrypto_traits::{kem::SharedSecret, sign::DetachedSignature};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, PartialEq, Eq)]
pub enum AegisError {
    EncryptionFailed,
    IntegrityViolation,
    InvalidSignature,
    InvalidInputLength,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SovereignSessionKey {
    aes_layer_key: [u8; 32],
    chacha_layer_key: [u8; 32],
}

impl SovereignSessionKey {
    #[must_use]
    pub fn derive_hybrid(classical_shared: &[u8], quantum_shared: &[u8], context: &[u8]) -> Self {
        let mut hasher_aes = Hasher::new();
        hasher_aes.update(b"AEGIS-ZERO-LAYER1-AES256GCM-V1");
        hasher_aes.update(context);
        hasher_aes.update(classical_shared);
        hasher_aes.update(quantum_shared);
        let aes_layer_key = *hasher_aes.finalize().as_bytes();

        let mut hasher_chacha = Hasher::new();
        hasher_chacha.update(b"AEGIS-ZERO-LAYER2-XCHACHA20-V1");
        hasher_chacha.update(context);
        hasher_chacha.update(quantum_shared);
        hasher_chacha.update(classical_shared);
        let chacha_layer_key = *hasher_chacha.finalize().as_bytes();

        Self {
            aes_layer_key,
            chacha_layer_key,
        }
    }

    /// Encrypts plaintext and authenticates the associated data.
    ///
    /// # Errors
    /// Returns `EncryptionFailed` if an AEAD operation fails.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        let aes_cipher = Aes256Gcm::new((&self.aes_layer_key).into());
        let mut aes_nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut aes_nonce_bytes);
        let aes_nonce = AesNonce::from_slice(&aes_nonce_bytes);

        let layer1_ciphertext = aes_cipher
            .encrypt(
                aes_nonce,
                aes_gcm::aead::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AegisError::EncryptionFailed)?;

        let mut combined_layer1 = Vec::with_capacity(12 + layer1_ciphertext.len());
        combined_layer1.extend_from_slice(&aes_nonce_bytes);
        combined_layer1.extend_from_slice(&layer1_ciphertext);

        let chacha_cipher = XChaCha20Poly1305::new((&self.chacha_layer_key).into());
        let mut chacha_nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut chacha_nonce_bytes);
        let chacha_nonce = XNonce::from_slice(&chacha_nonce_bytes);

        let layer2_result = chacha_cipher.encrypt(
            chacha_nonce,
            chacha20poly1305::aead::Payload {
                msg: &combined_layer1,
                aad,
            },
        );
        // Clear the intermediate plaintext even if the outer AEAD operation fails.
        combined_layer1.zeroize();
        let layer2_ciphertext =
            layer2_result.map_err(|_| AegisError::EncryptionFailed)?;

        let mut final_packet = Vec::with_capacity(24 + layer2_ciphertext.len());
        final_packet.extend_from_slice(&chacha_nonce_bytes);
        final_packet.extend_from_slice(&layer2_ciphertext);

        Ok(final_packet)
    }

    /// Authenticates and decrypts a packet using the supplied associated data.
    ///
    /// # Errors
    /// Returns `InvalidInputLength` for truncated packets and `IntegrityViolation`
    /// when authentication fails.
    pub fn open(&self, packet: &[u8], aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        if packet.len() < 24 + 16 + 12 + 16 {
            return Err(AegisError::InvalidInputLength);
        }

        let (chacha_nonce_bytes, layer2_ciphertext) = packet.split_at(24);
        let chacha_cipher = XChaCha20Poly1305::new((&self.chacha_layer_key).into());
        let chacha_nonce = XNonce::from_slice(chacha_nonce_bytes);

        let mut combined_layer1 = chacha_cipher
            .decrypt(
                chacha_nonce,
                chacha20poly1305::aead::Payload {
                    msg: layer2_ciphertext,
                    aad,
                },
            )
            .map_err(|_| AegisError::IntegrityViolation)?;

        let (aes_nonce_bytes, layer1_ciphertext) = combined_layer1.split_at(12);
        let aes_cipher = Aes256Gcm::new((&self.aes_layer_key).into());
        let aes_nonce = AesNonce::from_slice(aes_nonce_bytes);

        let plaintext_result = aes_cipher.decrypt(
            aes_nonce,
            aes_gcm::aead::Payload {
                msg: layer1_ciphertext,
                aad,
            },
        );
        // Clear the decrypted inner packet on both success and authentication failure.
        combined_layer1.zeroize();
        let plaintext = plaintext_result.map_err(|_| AegisError::IntegrityViolation)?;

        Ok(plaintext)
    }
}

pub struct HybridKeyExchange;

impl HybridKeyExchange {
    #[must_use]
    pub fn generate_server_keys() -> (
        X25519Secret,
        X25519Public,
        kyber1024::PublicKey,
        kyber1024::SecretKey,
    ) {
        let classical_secret = X25519Secret::random_from_rng(OsRng);
        let classical_public = X25519Public::from(&classical_secret);
        let (kem_public, kem_secret) = kyber1024::keypair();
        (classical_secret, classical_public, kem_public, kem_secret)
    }

    #[must_use]
    pub fn encapsulate(
        server_classical_pk: &X25519Public,
        server_quantum_pk: &kyber1024::PublicKey,
        context: &[u8],
    ) -> (SovereignSessionKey, X25519Public, kyber1024::Ciphertext) {
        let client_secret = X25519Secret::random_from_rng(OsRng);
        let client_public = X25519Public::from(&client_secret);
        let classical_shared = client_secret.diffie_hellman(server_classical_pk);

        let (quantum_shared, quantum_ct) = kyber1024::encapsulate(server_quantum_pk);

        let session_key = SovereignSessionKey::derive_hybrid(
            classical_shared.as_bytes(),
            quantum_shared.as_bytes(),
            context,
        );

        (session_key, client_public, quantum_ct)
    }

    #[must_use]
    pub fn decapsulate(
        server_classical_sk: &X25519Secret,
        server_quantum_sk: &kyber1024::SecretKey,
        client_classical_pk: &X25519Public,
        quantum_ct: &kyber1024::Ciphertext,
        context: &[u8],
    ) -> SovereignSessionKey {
        let classical_shared = server_classical_sk.diffie_hellman(client_classical_pk);
        let quantum_shared = kyber1024::decapsulate(quantum_ct, server_quantum_sk);

        SovereignSessionKey::derive_hybrid(
            classical_shared.as_bytes(),
            quantum_shared.as_bytes(),
            context,
        )
    }
}

pub struct QuantumSignature;

impl QuantumSignature {
    #[must_use]
    pub fn keypair() -> (dilithium5::PublicKey, dilithium5::SecretKey) {
        dilithium5::keypair()
    }

    #[must_use]
    pub fn sign(message: &[u8], sk: &dilithium5::SecretKey) -> Vec<u8> {
        dilithium5::detached_sign(message, sk).as_bytes().to_vec()
    }

    /// Verifies a detached post-quantum signature.
    ///
    /// # Errors
    /// Returns `InvalidSignature` for malformed or invalid signatures.
    pub fn verify(
        message: &[u8],
        signature_bytes: &[u8],
        pk: &dilithium5::PublicKey,
    ) -> Result<(), AegisError> {
        let sig = DetachedSignature::from_bytes(signature_bytes)
            .map_err(|_| AegisError::InvalidSignature)?;
        dilithium5::verify_detached_signature(&sig, message, pk)
            .map_err(|_| AegisError::InvalidSignature)
    }
}
