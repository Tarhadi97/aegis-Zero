//! Canonical identifiers for hybrid identity public keys.
//!
//! An identifier names key bytes; it does not establish trust, validity,
//! revocation status, or authorization.

use sha2::{Digest, Sha256};

use crate::{IdentityPublicKey, IDENTITY_PUBLIC_KEY_LEN};

const ID_DOMAIN: &[u8] = b"AEGIS-ZERO identity key id v1\0";

/// Full SHA-256 identifier of a serialized hybrid identity public key.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IdentityKeyId([u8; 32]);

impl IdentityKeyId {
    /// Derives an identifier from the complete canonical public-key encoding.
    #[must_use]
    pub fn from_public_key(key: &IdentityPublicKey) -> Self {
        let encoded = key.to_bytes();
        debug_assert_eq!(encoded.len(), IDENTITY_PUBLIC_KEY_LEN);
        let digest = Sha256::new()
            .chain_update(ID_DOMAIN)
            .chain_update(&encoded)
            .finalize();
        let mut id = [0_u8; 32];
        id.copy_from_slice(&digest);
        Self(id)
    }

    /// Returns the complete 32-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::IdentityKeyId;
    use crate::IdentitySecretKey;
    use sha2::{Digest, Sha256};

    #[test]
    fn key_id_matches_domain_separated_sha256() {
        let seed = [7_u8; 64];
        let key = IdentitySecretKey::from_seed(&seed).public_key();
        let encoded = key.to_bytes();
        let expected = Sha256::new()
            .chain_update(b"AEGIS-ZERO identity key id v1\0")
            .chain_update(&encoded)
            .finalize();
        let actual = IdentityKeyId::from_public_key(&key);
        assert_eq!(actual.as_bytes().as_slice(), expected.as_slice());
    }

    #[test]
    fn different_public_keys_have_different_identifiers() {
        let first = IdentitySecretKey::from_seed(&[1_u8; 64]).public_key();
        let second = IdentitySecretKey::from_seed(&[2_u8; 64]).public_key();
        assert_ne!(
            IdentityKeyId::from_public_key(&first),
            IdentityKeyId::from_public_key(&second)
        );
    }

    #[test]
    fn identifier_is_stable_for_same_public_key() {
        let key = IdentitySecretKey::from_seed(&[3_u8; 64]).public_key();
        assert_eq!(
            IdentityKeyId::from_public_key(&key),
            IdentityKeyId::from_public_key(&key)
        );
    }
}
