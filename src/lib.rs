#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! AEGIS Zero cryptographic building blocks.
//!
//! This crate currently provides a versioned authenticated-encryption envelope
//! and HKDF-SHA-256 key derivation. It does not implement a complete network
//! protocol, peer authentication, ML-KEM, ML-DSA, or a validated FIPS module.
//! Do not use it for regulated or production-sensitive data before independent
//! review and the applicable certification process.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const FORMAT_VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 1;
const DOMAIN: &[u8] = b"AEGIS-ZERO/ENVELOPE/V1";
const KDF_DOMAIN: &[u8] = b"AEGIS-ZERO/SESSION-KEY/XCHACHA20-POLY1305/V1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AegisError {
    InvalidInput,
    InvalidPacket,
    UnsupportedVersion,
    EntropyUnavailable,
    KeyDerivationFailed,
    EncryptionFailed,
    IntegrityViolation,
}

/// A 256-bit AEAD key. Secret material is zeroized when this value is dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKey {
    key: [u8; 32],
}

impl SessionKey {
    /// Derives a 256-bit key using HKDF-SHA-256.
    ///
    /// IKM must be high-entropy secret material from an independently reviewed
    /// key-establishment mechanism (for example, a vetted KEM). This function
    /// does not itself establish, authenticate, or validate a shared secret.
    /// A salt of at least 16 bytes is required by this API contract.
    pub fn derive(ikm: &[u8], salt: &[u8], context: &[u8]) -> Result<Self, AegisError> {
        if ikm.len() < 32 || salt.len() < 16 || context.len() > 1024 {
            return Err(AegisError::InvalidInput);
        }

        let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
        let context_len = u64::try_from(context.len()).map_err(|_| AegisError::InvalidInput)?;
        let mut info = Vec::with_capacity(KDF_DOMAIN.len() + 8 + context.len());
        info.extend_from_slice(KDF_DOMAIN);
        info.extend_from_slice(&context_len.to_be_bytes());
        info.extend_from_slice(context);

        let mut key = [0u8; 32];
        hk.expand(&info, &mut key)
            .map_err(|_| AegisError::KeyDerivationFailed)?;
        info.zeroize();

        Ok(Self { key })
    }

    /// Encrypts plaintext into the AEGIS Zero v1 envelope.
    ///
    /// Packet format: version (1 byte) || XChaCha20 nonce (24 bytes) ||
    /// ciphertext and authentication tag. The caller must supply correctly
    /// scoped associated data for the application protocol.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AegisError> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| AegisError::EncryptionFailed)?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        let mut rng = OsRng;
        rng.try_fill_bytes(&mut nonce_bytes)
            .map_err(|_| AegisError::EntropyUnavailable)?;

        let authenticated_data = build_aad(aad)?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &authenticated_data,
                },
            )
            .map_err(|_| AegisError::EncryptionFailed)?;

        let mut packet = Vec::with_capacity(HEADER_LEN + NONCE_LEN + ciphertext.len());
        packet.push(FORMAT_VERSION);
        packet.extend_from_slice(&nonce_bytes);
        packet.extend_from_slice(&ciphertext);

        nonce_bytes.zeroize();
        Ok(packet)
    }

    /// Authenticates and decrypts an AEGIS Zero v1 envelope.
    ///
    /// The returned plaintext is zeroized when dropped. Authentication errors
    /// are intentionally collapsed to avoid exposing decryption details.
    pub fn open(&self, packet: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, AegisError> {
        if packet.len() < HEADER_LEN + NONCE_LEN + TAG_LEN {
            return Err(AegisError::InvalidPacket);
        }
        if packet[0] != FORMAT_VERSION {
            return Err(AegisError::UnsupportedVersion);
        }

        let nonce = XNonce::from_slice(&packet[HEADER_LEN..HEADER_LEN + NONCE_LEN]);
        let ciphertext = &packet[HEADER_LEN + NONCE_LEN..];
        let authenticated_data = build_aad(aad)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| AegisError::IntegrityViolation)?;

        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &authenticated_data,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| AegisError::IntegrityViolation)
    }
}

fn build_aad(aad: &[u8]) -> Result<Vec<u8>, AegisError> {
    let aad_len = u64::try_from(aad.len()).map_err(|_| AegisError::InvalidInput)?;
    let mut result = Vec::with_capacity(DOMAIN.len() + 1 + 8 + aad.len());
    result.extend_from_slice(DOMAIN);
    result.push(FORMAT_VERSION);
    result.extend_from_slice(&aad_len.to_be_bytes());
    result.extend_from_slice(aad);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{AegisError, SessionKey};

    fn test_key() -> SessionKey {
        SessionKey::derive(&[0x42; 32], &[0x24; 32], b"unit-test-context")
            .expect("valid test key material")
    }

    #[test]
    fn envelope_round_trip() {
        let key = test_key();
        let plaintext = b"AEGIS Zero authenticated envelope";
        let aad = b"tenant=example;purpose=test";
        let packet = key.seal(plaintext, aad).expect("seal");
        let opened = key.open(&packet, aad).expect("open");
        assert_eq!(opened.as_slice(), plaintext);
    }

    #[test]
    fn tampering_is_rejected() {
        let key = test_key();
        let mut packet = key.seal(b"secret", b"metadata").expect("seal");
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert_eq!(
            key.open(&packet, b"metadata").err(),
            Some(AegisError::IntegrityViolation)
        );
    }

    #[test]
    fn associated_data_is_authenticated() {
        let key = test_key();
        let packet = key.seal(b"secret", b"tenant-a").expect("seal");
        assert_eq!(
            key.open(&packet, b"tenant-b").err(),
            Some(AegisError::IntegrityViolation)
        );
    }

    #[test]
    fn malformed_and_unknown_versions_are_rejected() {
        let key = test_key();
        assert_eq!(
            key.open(&[1, 2, 3], b"").err(),
            Some(AegisError::InvalidPacket)
        );
        let mut packet = key.seal(b"x", b"").expect("seal");
        packet[0] = 99;
        assert_eq!(
            key.open(&packet, b"").err(),
            Some(AegisError::UnsupportedVersion)
        );
    }

    #[test]
    fn weak_kdf_inputs_are_rejected() {
        assert!(SessionKey::derive(&[1; 31], &[2; 32], b"ctx").is_err());
        assert!(SessionKey::derive(&[1; 32], &[2; 15], b"ctx").is_err());
    }
}
