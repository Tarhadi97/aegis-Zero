//! Protection for data at rest, such as account records and personal details.
//!
//! One *master key* wraps one key for each person or account holder (the
//! *subject*), and that key encrypts the subject's values:
//!
//! - every value is bound to its subject and [`Place`], so it cannot be copied to
//!   another subject, record, field or version;
//! - the master key can be replaced without touching the encrypted values;
//! - destroying a subject's wrapped key makes that subject's values unreadable,
//!   in every backup that does not also hold the wrapped key.
//!
//! The stored format is described in `docs/VAULT.md`. It has not been reviewed by
//! a cryptographer.
//!
//! ```
//! use aegis_zero::vault::{Keyring, Place};
//!
//! # fn main() -> Result<(), aegis_zero::AegisError> {
//! // In real use the master key comes from a KMS or HSM, never from the database.
//! let master = Keyring::generate_master_key()?;
//! let keyring = Keyring::new(1, &master);
//!
//! // Once for each customer. Store `wrapped` in the database.
//! let (customer, wrapped) = keyring.create_subject(b"customer-42")?;
//! let balance = Place { record: b"account-7", field: b"balance", version: 1 };
//! let stored = customer.seal(&balance, b"150000000")?;
//!
//! // Later.
//! let customer = keyring.open_subject(b"customer-42", &wrapped)?;
//! assert_eq!(*customer.open(&balance, &stored)?, b"150000000");
//! # Ok(())
//! # }
//! ```

use aes_gcm::Aes256Gcm;
use chacha20poly1305::{
    aead::{AeadInOut, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::{random_bytes, AegisError, MAX_PLAINTEXT_LEN, TAG_LEN};

/// The longest subject, record or field name, in bytes. Names cannot be empty.
pub const MAX_NAME_LEN: usize = 1024;

const FORMAT: u8 = 1;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;
const HEADER_LEN: usize = 1 + 4;

/// Bytes that [`SubjectKey::seal`] adds to a value.
pub const SEALED_OVERHEAD: usize = 1 + SALT_LEN + 2 * TAG_LEN;

/// Size of a wrapped subject key.
pub const WRAPPED_KEY_LEN: usize = HEADER_LEN + SALT_LEN + KEY_LEN + 2 * TAG_LEN;

const LABEL_SUBJECT_KEY: &[u8] = b"AEGIS-ZERO vault v1 subject key";
const LABEL_VALUE: &[u8] = b"AEGIS-ZERO vault v1 value";

/// Where a value belongs. Opening it needs exactly the same place.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    /// The row or document, for example an account number.
    pub record: &'a [u8],
    /// The column or attribute, for example `balance`.
    pub field: &'a [u8],
    /// Raise it each time the value changes, and keep the expected number where
    /// the database administrator cannot write it (a [`ledger`](crate::ledger),
    /// for instance). Otherwise an old value can be put back unnoticed.
    pub version: u64,
}

/// The master keys: one to write with, and older ones that can still be read.
///
/// Whoever holds a master key and the database can read everything. Keep it in a
/// KMS or HSM, apart from the data and its backups, and keep a safe copy: if it
/// is lost, so is every value.
pub struct Keyring {
    current: u32,
    // Boxed, so that growing the list leaves no copy of a key behind.
    keys: Vec<(u32, Box<Zeroizing<[u8; KEY_LEN]>>)>,
}

impl Keyring {
    /// Creates a new random master key.
    ///
    /// # Errors
    /// [`AegisError::RandomnessUnavailable`] if the system has no randomness.
    pub fn generate_master_key() -> Result<Zeroizing<[u8; KEY_LEN]>, AegisError> {
        random_bytes()
    }

    /// A keyring that writes with `master_key`. Give every master key its own
    /// `id`, and never reuse an `id` for another key.
    #[must_use]
    pub fn new(id: u32, master_key: &[u8; KEY_LEN]) -> Self {
        Self {
            current: id,
            keys: vec![(id, Box::new(Zeroizing::new(*master_key)))],
        }
    }

    /// Adds an earlier master key, for reading what was wrapped with it.
    ///
    /// # Errors
    /// [`AegisError::DuplicateKeyId`] if the keyring already has this `id`.
    pub fn add_old_key(&mut self, id: u32, master_key: &[u8; KEY_LEN]) -> Result<(), AegisError> {
        if self.find(id).is_some() {
            return Err(AegisError::DuplicateKeyId);
        }
        self.keys.push((id, Box::new(Zeroizing::new(*master_key))));
        Ok(())
    }

    /// Creates a key for a new subject. Returns it together with its wrapped
    /// form ([`WRAPPED_KEY_LEN`] bytes), which is what to store.
    ///
    /// # Errors
    /// [`AegisError::InvalidInputLength`] (the name),
    /// [`AegisError::RandomnessUnavailable`] or [`AegisError::OperationFailed`].
    pub fn create_subject(&self, subject: &[u8]) -> Result<(SubjectKey, Vec<u8>), AegisError> {
        check_name(subject)?;
        let key = random_bytes::<KEY_LEN>()?;
        let wrapped = self.wrap(subject, &key)?;
        let subject = subject.to_vec();
        Ok((SubjectKey { key, subject }, wrapped))
    }

    /// Unwraps a subject's key.
    ///
    /// # Errors
    /// [`AegisError::UnknownKey`] if its master key is not in the keyring,
    /// [`AegisError::IntegrityViolation`] if it was changed, belongs to another
    /// subject or was wrapped with a different key,
    /// [`AegisError::InvalidInputLength`] or [`AegisError::UnsupportedVersion`].
    pub fn open_subject(&self, subject: &[u8], wrapped: &[u8]) -> Result<SubjectKey, AegisError> {
        check_name(subject)?;
        let parts = Wrapped::parse(wrapped)?;
        let master = self.find(parts.id).ok_or(AegisError::UnknownKey)?;
        let context = encode(&[LABEL_SUBJECT_KEY, &header(parts.id), subject]);
        let plain = decrypt(master, parts.salt, &context, parts.body)?;
        if plain.len() != KEY_LEN {
            return Err(AegisError::IntegrityViolation);
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&plain);
        let subject = subject.to_vec();
        Ok(SubjectKey { key, subject })
    }

    /// Wraps a subject's key again with the current master key. The subject's
    /// values stay as they are. Store the result in place of `wrapped`.
    ///
    /// # Errors
    /// As [`open_subject`](Self::open_subject), and
    /// [`AegisError::RandomnessUnavailable`].
    pub fn rewrap_subject(&self, subject: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, AegisError> {
        let open = self.open_subject(subject, wrapped)?;
        self.wrap(subject, &open.key)
    }

    fn find(&self, id: u32) -> Option<&[u8; KEY_LEN]> {
        self.keys
            .iter()
            .find(|(known, _)| *known == id)
            .map(|(_, key)| &***key)
    }

    fn wrap(&self, subject: &[u8], key: &[u8; KEY_LEN]) -> Result<Vec<u8>, AegisError> {
        let master = self.find(self.current).ok_or(AegisError::UnknownKey)?;
        let header = header(self.current);
        let salt = random_bytes::<SALT_LEN>()?;
        let context = encode(&[LABEL_SUBJECT_KEY, &header, subject]);
        let body = encrypt(master, &salt, &context, key)?;
        Ok([header.as_slice(), salt.as_slice(), &body].concat())
    }
}

/// The key that encrypts one subject's values.
pub struct SubjectKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    subject: Vec<u8>,
}

impl SubjectKey {
    /// Encrypts a value for one place. The result is [`SEALED_OVERHEAD`] bytes
    /// longer than the value, so its length is visible to whoever reads it.
    ///
    /// # Errors
    /// [`AegisError::MessageTooLarge`] above [`MAX_PLAINTEXT_LEN`],
    /// [`AegisError::InvalidInputLength`] (a name),
    /// [`AegisError::RandomnessUnavailable`] or [`AegisError::OperationFailed`].
    pub fn seal(&self, place: &Place<'_>, plaintext: &[u8]) -> Result<Vec<u8>, AegisError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(AegisError::MessageTooLarge);
        }
        let context = self.context(place)?;
        let salt = random_bytes::<SALT_LEN>()?;
        let body = encrypt(&self.key, &salt, &context, plaintext)?;
        Ok([[FORMAT].as_slice(), salt.as_slice(), &body].concat())
    }

    /// Verifies and decrypts a value. The result is erased from memory when
    /// dropped.
    ///
    /// # Errors
    /// [`AegisError::IntegrityViolation`] if the value was changed, or belongs to
    /// another subject or place, [`AegisError::InvalidInputLength`] or
    /// [`AegisError::UnsupportedVersion`].
    pub fn open(&self, place: &Place<'_>, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, AegisError> {
        if sealed.len() > SEALED_OVERHEAD + MAX_PLAINTEXT_LEN || sealed.len() < SEALED_OVERHEAD {
            return Err(AegisError::InvalidInputLength);
        }
        let (format, rest) = sealed.split_first().ok_or(AegisError::InvalidInputLength)?;
        if *format != FORMAT {
            return Err(AegisError::UnsupportedVersion);
        }
        let (salt, body) = rest
            .split_first_chunk::<SALT_LEN>()
            .ok_or(AegisError::InvalidInputLength)?;
        decrypt(&self.key, salt, &self.context(place)?, body)
    }

    fn context(&self, place: &Place<'_>) -> Result<Vec<u8>, AegisError> {
        check_name(place.record)?;
        check_name(place.field)?;
        Ok(encode(&[
            LABEL_VALUE,
            &[FORMAT],
            &self.subject,
            place.record,
            place.field,
            &place.version.to_be_bytes(),
        ]))
    }
}

/// The id of the master key that `wrapped` says it was made with, to find out
/// what still needs [`Keyring::rewrap_subject`] before an old key is destroyed.
/// This only reads the label; [`Keyring::open_subject`] is what checks it.
///
/// # Errors
/// [`AegisError::InvalidInputLength`] or [`AegisError::UnsupportedVersion`].
pub fn master_key_id(wrapped: &[u8]) -> Result<u32, AegisError> {
    Wrapped::parse(wrapped).map(|parts| parts.id)
}

struct Wrapped<'a> {
    id: u32,
    salt: &'a [u8; SALT_LEN],
    body: &'a [u8],
}

impl<'a> Wrapped<'a> {
    fn parse(wrapped: &'a [u8]) -> Result<Self, AegisError> {
        if wrapped.len() != WRAPPED_KEY_LEN {
            return Err(AegisError::InvalidInputLength);
        }
        let (format, rest) = wrapped
            .split_first()
            .ok_or(AegisError::InvalidInputLength)?;
        if *format != FORMAT {
            return Err(AegisError::UnsupportedVersion);
        }
        let (id, rest) = rest
            .split_first_chunk::<4>()
            .ok_or(AegisError::InvalidInputLength)?;
        let (salt, body) = rest
            .split_first_chunk::<SALT_LEN>()
            .ok_or(AegisError::InvalidInputLength)?;
        Ok(Self {
            id: u32::from_be_bytes(*id),
            salt,
            body,
        })
    }
}

fn header(id: u32) -> [u8; HEADER_LEN] {
    let [a, b, c, d] = id.to_be_bytes();
    [FORMAT, a, b, c, d]
}

fn check_name(name: &[u8]) -> Result<(), AegisError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(AegisError::InvalidInputLength);
    }
    Ok(())
}

/// Every part is preceded by its length, so different inputs never look alike.
fn encode(parts: &[&[u8]]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for part in parts {
        encoded.extend_from_slice(&(part.len() as u64).to_be_bytes());
        encoded.extend_from_slice(part);
    }
    encoded
}

/// Two ciphers with keys for one single encryption, from a fresh random `salt`.
/// That is why their nonces can be zero.
fn layers(
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    context: &[u8],
) -> Result<(Aes256Gcm, XChaCha20Poly1305), AegisError> {
    let mut keys = Zeroizing::new([0u8; 2 * KEY_LEN]);
    Hkdf::<Sha512>::new(Some(salt), key)
        .expand(context, keys.as_mut_slice())
        .map_err(|_| AegisError::OperationFailed)?;
    let (aes, chacha) = keys.split_at(KEY_LEN);
    Ok((
        Aes256Gcm::new_from_slice(aes).map_err(|_| AegisError::OperationFailed)?,
        XChaCha20Poly1305::new_from_slice(chacha).map_err(|_| AegisError::OperationFailed)?,
    ))
}

fn encrypt(
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AegisError> {
    let (aes, chacha) = layers(key, salt, context)?;
    // Room for both tags, so the plaintext is never moved and left behind.
    let mut buffer = Zeroizing::new(Vec::with_capacity(plaintext.len() + 2 * TAG_LEN));
    buffer.extend_from_slice(plaintext);
    aes.encrypt_in_place(&aes_gcm::Nonce::default(), context, &mut *buffer)
        .map_err(|_| AegisError::OperationFailed)?;
    chacha
        .encrypt_in_place(&XNonce::default(), context, &mut *buffer)
        .map_err(|_| AegisError::OperationFailed)?;
    Ok(core::mem::take(&mut *buffer))
}

fn decrypt(
    key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
    context: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AegisError> {
    let (aes, chacha) = layers(key, salt, context)?;
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    chacha
        .decrypt_in_place(&XNonce::default(), context, &mut *buffer)
        .map_err(|_| AegisError::IntegrityViolation)?;
    aes.decrypt_in_place(&aes_gcm::Nonce::default(), context, &mut *buffer)
        .map_err(|_| AegisError::IntegrityViolation)?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_bound_to_subject_record_field_and_version() {
        let master = [7u8; KEY_LEN];
        let keyring = Keyring::new(1, &master);
        let (subject, _) = keyring.create_subject(b"customer-1").expect("subject");
        let place = Place {
            record: b"account-1",
            field: b"balance",
            version: 4,
        };
        let sealed = subject.seal(&place, b"1000").expect("seal");

        assert_eq!(&*subject.open(&place, &sealed).expect("open"), b"1000");
        assert!(subject
            .open(
                &Place {
                    record: b"account-2",
                    ..place
                },
                &sealed
            )
            .is_err());
        assert!(subject
            .open(
                &Place {
                    field: b"limit",
                    ..place
                },
                &sealed
            )
            .is_err());
        assert!(subject
            .open(
                &Place {
                    version: 5,
                    ..place
                },
                &sealed
            )
            .is_err());

        let (other_subject, _) = keyring
            .create_subject(b"customer-2")
            .expect("other subject");
        assert!(other_subject.open(&place, &sealed).is_err());
    }

    #[test]
    fn modified_and_malformed_values_are_rejected() {
        let master = [9u8; KEY_LEN];
        let keyring = Keyring::new(3, &master);
        let (subject, _) = keyring.create_subject(b"customer-3").expect("subject");
        let place = Place {
            record: b"account-3",
            field: b"status",
            version: 1,
        };
        let sealed = subject.seal(&place, b"active").expect("seal");

        let mut modified = sealed.clone();
        let last = modified.len() - 1;
        modified[last] ^= 1;
        assert!(subject.open(&place, &modified).is_err());
        assert!(subject
            .open(&place, &sealed[..SEALED_OVERHEAD - 1])
            .is_err());
        assert!(subject
            .open(&place, &vec![0u8; SEALED_OVERHEAD + MAX_PLAINTEXT_LEN + 1])
            .is_err());
    }

    #[test]
    fn wrapped_subject_keys_can_be_rewrapped_during_master_rotation() {
        let old_master = [11u8; KEY_LEN];
        let new_master = [12u8; KEY_LEN];
        let old_keyring = Keyring::new(10, &old_master);
        let (subject, wrapped_old) = old_keyring.create_subject(b"customer-10").expect("subject");

        let mut new_keyring = Keyring::new(11, &new_master);
        new_keyring
            .add_old_key(10, &old_master)
            .expect("add old key");
        let wrapped_new = new_keyring
            .rewrap_subject(b"customer-10", &wrapped_old)
            .expect("rewrap");

        assert_eq!(master_key_id(&wrapped_old).expect("old id"), 10);
        assert_eq!(master_key_id(&wrapped_new).expect("new id"), 11);
        assert!(new_keyring
            .open_subject(b"customer-10", &wrapped_new)
            .is_ok());
        assert!(new_keyring
            .open_subject(b"another-customer", &wrapped_new)
            .is_err());

        let place = Place {
            record: b"r",
            field: b"f",
            version: 1,
        };
        let value = subject.seal(&place, b"preserved").expect("seal");
        let reopened = new_keyring
            .open_subject(b"customer-10", &wrapped_new)
            .expect("open");
        assert_eq!(
            &*reopened.open(&place, &value).expect("value"),
            b"preserved"
        );
    }
}
