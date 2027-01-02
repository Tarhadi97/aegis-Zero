//! Canonical identity identifiers and bounded trust-registry snapshots.
//!
//! Key identifiers name public-key bytes; they do not establish trust. This
//! module parses unsigned snapshot bodies, not administrative authorization.

use crate::{IdentityPublicKey, IDENTITY_PUBLIC_KEY_LEN, SIGNATURE_LEN};
use sha2::{Digest, Sha256};

const ID_DOMAIN: &[u8] = b"AEGIS-ZERO identity key id v1\0";
const SNAPSHOT_MAGIC: &[u8; 4] = b"AZTR";
const SNAPSHOT_VERSION: u8 = 1;
const HEADER_LEN: usize = 49;
const ENTRY_HEADER_LEN: usize = 37;

/// Maximum number of entries accepted in one snapshot.
pub const MAX_TRUST_ENTRIES: usize = 1_024;
/// Maximum encoded snapshot size accepted by the parser (4 MiB).
pub const MAX_TRUST_SNAPSHOT_LEN: usize = 4 * 1024 * 1024;

/// Full SHA-256 identifier of a serialized hybrid identity public key.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IdentityKeyId([u8; 32]);

impl IdentityKeyId {
    /// Derives an identifier from the complete canonical public-key encoding.
    #[must_use]
    pub fn from_public_key(key: &IdentityPublicKey) -> Self {
        let encoded = key.to_bytes();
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

/// Whether a registry entry permits or denies peer authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TrustEntryState {
    /// The key may be selected for authentication.
    Active = 1,
    /// The key is permanently denied by ordinary registry updates.
    Revoked = 2,
}

/// A validated registry entry retaining the public key in both states.
pub struct TrustRegistryEntry {
    key_id: IdentityKeyId,
    state: TrustEntryState,
    public_key: IdentityPublicKey,
}

impl TrustRegistryEntry {
    /// Returns this entry's canonical key identifier.
    #[must_use]
    pub const fn key_id(&self) -> IdentityKeyId {
        self.key_id
    }
    /// Returns the entry state.
    #[must_use]
    pub const fn state(&self) -> TrustEntryState {
        self.state
    }
    /// Returns the validated public key.
    #[must_use]
    pub const fn public_key(&self) -> &IdentityPublicKey {
        &self.public_key
    }
}

/// A fully parsed canonical snapshot body. Parsing does not authenticate it.
pub struct TrustRegistrySnapshot {
    registry_id: [u8; 32],
    generation: u64,
    entries: Vec<TrustRegistryEntry>,
    // True only when this value was produced by TrustRegistryVerifier.
    authenticated: bool,
}

/// Errors produced while parsing a canonical registry snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustRegistryError {
    /// Input is truncated or contains trailing bytes.
    InvalidLength,
    /// Snapshot exceeds byte or entry limits.
    SizeLimitExceeded,
    /// Magic or format version is unsupported.
    UnsupportedFormat,
    /// Entries are not strictly sorted or contain a duplicate identifier.
    NonCanonicalOrder,
    /// Entry state is unknown.
    InvalidEntryState,
    /// Public key is invalid or its derived identifier does not match.
    InvalidKey,
    /// The administrative hybrid signature is invalid.
    InvalidSignature,
    /// The current snapshot was parsed but not authenticated by the verifier.
    UnauthenticatedCurrentSnapshot,
    /// The snapshot belongs to another configured registry.
    WrongRegistry,
    /// The candidate generation is older than the current generation.
    StaleGeneration,
    /// The candidate generation skips one or more required generations.
    GenerationGap,
    /// A previously known key identifier was removed from the snapshot.
    EntryRemoved,
    /// A key identifier was reused for different public-key bytes.
    KeyRebinding,
    /// A revoked key was made active again.
    RevokedReactivation,
}

impl core::fmt::Display for TrustRegistryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "invalid trust registry snapshot length",
            Self::SizeLimitExceeded => "trust registry snapshot exceeds size limits",
            Self::UnsupportedFormat => "unsupported trust registry snapshot format",
            Self::NonCanonicalOrder => "trust registry entries are not canonically ordered",
            Self::InvalidEntryState => "invalid trust registry entry state",
            Self::InvalidKey => "invalid trust registry public key or key identifier",
            Self::InvalidSignature => "invalid trust registry administrative signature",
            Self::UnauthenticatedCurrentSnapshot => "current trust registry snapshot is not authenticated",
            Self::WrongRegistry => "trust registry identifier does not match configuration",
            Self::StaleGeneration => "trust registry generation is stale",
            Self::GenerationGap => "trust registry generation skips an update",
            Self::EntryRemoved => "trust registry entry was removed",
            Self::KeyRebinding => "trust registry key identifier was rebound",
            Self::RevokedReactivation => "revoked trust registry key was reactivated",
        })
    }
}
impl std::error::Error for TrustRegistryError {}

impl TrustRegistrySnapshot {
    /// Parses and validates a canonical AZTR v1 snapshot body.
    ///
    /// Limits are checked before entry allocation. Every hybrid public key and
    /// derived identifier is validated. Entries must be strictly ascending;
    /// trailing bytes are rejected. Administrative signatures are not checked.
    ///
    /// # Errors
    /// Returns a typed error for malformed, oversized, non-canonical, or invalid data.
    pub fn parse(bytes: &[u8]) -> Result<Self, TrustRegistryError> {
        if bytes.len() > MAX_TRUST_SNAPSHOT_LEN {
            return Err(TrustRegistryError::SizeLimitExceeded);
        }
        if bytes.len() < HEADER_LEN {
            return Err(TrustRegistryError::InvalidLength);
        }
        let mut cursor = 0_usize;
        if take(bytes, &mut cursor, 4)? != SNAPSHOT_MAGIC {
            return Err(TrustRegistryError::UnsupportedFormat);
        }
        let version = take(bytes, &mut cursor, 1)?
            .first()
            .copied()
            .ok_or(TrustRegistryError::InvalidLength)?;
        if version != SNAPSHOT_VERSION {
            return Err(TrustRegistryError::UnsupportedFormat);
        }
        let mut registry_id = [0_u8; 32];
        registry_id.copy_from_slice(take(bytes, &mut cursor, 32)?);
        let generation = read_u64(bytes, &mut cursor)?;
        let count = usize::try_from(read_u32(bytes, &mut cursor)?)
            .map_err(|_| TrustRegistryError::SizeLimitExceeded)?;
        if count > MAX_TRUST_ENTRIES {
            return Err(TrustRegistryError::SizeLimitExceeded);
        }
        let min_entry = ENTRY_HEADER_LEN
            .checked_add(IDENTITY_PUBLIC_KEY_LEN)
            .ok_or(TrustRegistryError::SizeLimitExceeded)?;
        let remaining = bytes
            .len()
            .checked_sub(cursor)
            .ok_or(TrustRegistryError::InvalidLength)?;
        let minimum_total = count
            .checked_mul(min_entry)
            .ok_or(TrustRegistryError::SizeLimitExceeded)?;
        if remaining != minimum_total {
            return Err(TrustRegistryError::InvalidLength);
        }

        let mut entries = Vec::with_capacity(count);
        let mut previous: Option<IdentityKeyId> = None;
        for _ in 0..count {
            let mut id_bytes = [0_u8; 32];
            id_bytes.copy_from_slice(take(bytes, &mut cursor, 32)?);
            let key_id = IdentityKeyId(id_bytes);
            if previous.is_some_and(|prior| prior >= key_id) {
                return Err(TrustRegistryError::NonCanonicalOrder);
            }
            let state_byte = take(bytes, &mut cursor, 1)?
                .first()
                .copied()
                .ok_or(TrustRegistryError::InvalidLength)?;
            let state = match state_byte {
                1 => TrustEntryState::Active,
                2 => TrustEntryState::Revoked,
                _ => return Err(TrustRegistryError::InvalidEntryState),
            };
            let key_len = usize::try_from(read_u32(bytes, &mut cursor)?)
                .map_err(|_| TrustRegistryError::SizeLimitExceeded)?;
            if key_len != IDENTITY_PUBLIC_KEY_LEN {
                return Err(TrustRegistryError::InvalidLength);
            }
            let public_key = IdentityPublicKey::from_bytes(take(bytes, &mut cursor, key_len)?)
                .map_err(|_| TrustRegistryError::InvalidKey)?;
            if IdentityKeyId::from_public_key(&public_key) != key_id {
                return Err(TrustRegistryError::InvalidKey);
            }
            entries.push(TrustRegistryEntry {
                key_id,
                state,
                public_key,
            });
            previous = Some(key_id);
        }
        if cursor != bytes.len() {
            return Err(TrustRegistryError::InvalidLength);
        }
        Ok(Self {
            registry_id,
            generation,
            entries,
            authenticated: false,
        })
    }

    /// Returns the application-configured 32-byte registry identifier.
    #[must_use]
    pub const fn registry_id(&self) -> &[u8; 32] {
        &self.registry_id
    }
    /// Returns the snapshot generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    /// Returns validated entries in canonical key-ID order.
    #[must_use]
    pub fn entries(&self) -> &[TrustRegistryEntry] {
        &self.entries
    }
    /// Returns an active key; unknown and revoked identifiers both return None.
    #[must_use]
    pub fn lookup(&self, key_id: &IdentityKeyId) -> Option<&IdentityPublicKey> {
        self.entries.iter().find_map(|entry| {
            if entry.key_id == *key_id && entry.state == TrustEntryState::Active {
                Some(&entry.public_key)
            } else {
                None
            }
        })
    }
}

fn take<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    length: usize,
) -> Result<&'a [u8], TrustRegistryError> {
    let end = cursor
        .checked_add(length)
        .ok_or(TrustRegistryError::InvalidLength)?;
    let part = bytes
        .get(*cursor..end)
        .ok_or(TrustRegistryError::InvalidLength)?;
    *cursor = end;
    Ok(part)
}
fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, TrustRegistryError> {
    let raw: [u8; 4] = take(bytes, cursor, 4)?
        .try_into()
        .map_err(|_| TrustRegistryError::InvalidLength)?;
    Ok(u32::from_be_bytes(raw))
}
fn read_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, TrustRegistryError> {
    let raw: [u8; 8] = take(bytes, cursor, 8)?
        .try_into()
        .map_err(|_| TrustRegistryError::InvalidLength)?;
    Ok(u64::from_be_bytes(raw))
}

/// Verifies administrative signatures on bounded trust-registry snapshot envelopes.
///
/// This verifier authenticates one snapshot but does not persist state, enforce
/// generation transitions, or provide rollback protection. The application must
/// still enforce its independently stored generation high-water mark.
pub struct TrustRegistryVerifier {
    administrative_key: IdentityPublicKey,
    registry_id: [u8; 32],
}

impl TrustRegistryVerifier {
    /// Creates a verifier from an out-of-band trusted administrative public key
    /// and the expected registry identifier.
    #[must_use]
    pub const fn new(administrative_key: IdentityPublicKey, registry_id: [u8; 32]) -> Self {
        Self {
            administrative_key,
            registry_id,
        }
    }

    /// Verifies the explicitly provisioned initial snapshot generation.
    ///
    /// The expected generation must be supplied by the integrating application
    /// as part of its out-of-band bootstrap policy; no generation is trusted by
    /// default.
    ///
    /// # Errors
    /// Returns an error if signature, registry, snapshot, or generation is invalid.
    pub fn verify_bootstrap(
        &self,
        envelope: &[u8],
        expected_generation: u64,
    ) -> Result<TrustRegistrySnapshot, TrustRegistryError> {
        let snapshot = self.verify_envelope(envelope)?;
        if snapshot.generation() < expected_generation {
            return Err(TrustRegistryError::StaleGeneration);
        }
        if snapshot.generation() > expected_generation {
            return Err(TrustRegistryError::GenerationGap);
        }
        Ok(snapshot)
    }

    /// Verifies and applies the next sequential signed snapshot.
    ///
    /// The current snapshot is never mutated. The returned candidate is only
    /// produced after signature, generation, key continuity, and terminal
    /// revocation checks all pass. The application must atomically persist the
    /// returned snapshot with an independently protected rollback high-water mark.
    ///
    /// # Errors
    /// Returns an error for invalid envelopes, generation rollback/gaps, removed
    /// entries, key-ID rebinding, or revoked-key reactivation.
    pub fn apply(
        &self,
        current: &TrustRegistrySnapshot,
        envelope: &[u8],
    ) -> Result<TrustRegistrySnapshot, TrustRegistryError> {
        if current.registry_id() != &self.registry_id {
            return Err(TrustRegistryError::WrongRegistry);
        }
        if !current.authenticated {
            return Err(TrustRegistryError::UnauthenticatedCurrentSnapshot);
        }
        let candidate = self.verify_envelope(envelope)?;
        if candidate.generation() <= current.generation() {
            return Err(TrustRegistryError::StaleGeneration);
        }
        let expected = current
            .generation()
            .checked_add(1)
            .ok_or(TrustRegistryError::GenerationGap)?;
        if candidate.generation() != expected {
            return Err(TrustRegistryError::GenerationGap);
        }
        for previous in &current.entries {
            let next_index = candidate
                .entries
                .binary_search_by_key(&previous.key_id, |entry| entry.key_id)
                .map_err(|_| TrustRegistryError::EntryRemoved)?;
            let next = candidate
                .entries
                .get(next_index)
                .ok_or(TrustRegistryError::EntryRemoved)?;
            if previous.public_key.to_bytes() != next.public_key.to_bytes() {
                return Err(TrustRegistryError::KeyRebinding);
            }
            if previous.state == TrustEntryState::Revoked && next.state != TrustEntryState::Revoked
            {
                return Err(TrustRegistryError::RevokedReactivation);
            }
        }
        Ok(candidate)
    }

    /// Verifies an envelope encoded as `canonical_body || hybrid_signature`.
    ///
    /// The signature is checked before parsing the body. The body remains bounded
    /// by [`MAX_TRUST_SNAPSHOT_LEN`], and its registry identifier must match the
    /// verifier configuration.
    ///
    /// # Errors
    /// Returns an error for oversized/truncated envelopes, invalid signatures,
    /// malformed snapshot bodies, or a different registry identifier.
    pub fn verify_envelope(
        &self,
        envelope: &[u8],
    ) -> Result<TrustRegistrySnapshot, TrustRegistryError> {
        let maximum = MAX_TRUST_SNAPSHOT_LEN
            .checked_add(SIGNATURE_LEN)
            .ok_or(TrustRegistryError::SizeLimitExceeded)?;
        if envelope.len() > maximum {
            return Err(TrustRegistryError::SizeLimitExceeded);
        }
        let minimum = HEADER_LEN
            .checked_add(SIGNATURE_LEN)
            .ok_or(TrustRegistryError::SizeLimitExceeded)?;
        if envelope.len() < minimum {
            return Err(TrustRegistryError::InvalidLength);
        }
        let body_len = envelope
            .len()
            .checked_sub(SIGNATURE_LEN)
            .ok_or(TrustRegistryError::InvalidLength)?;
        let (body, signature) = envelope.split_at(body_len);
        self.administrative_key
            .verify_trust_registry_update(body, signature)
            .map_err(|_| TrustRegistryError::InvalidSignature)?;
        let mut snapshot = TrustRegistrySnapshot::parse(body)?;
        if snapshot.registry_id() != &self.registry_id {
            return Err(TrustRegistryError::WrongRegistry);
        }
        snapshot.authenticated = true;
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IdentitySecretKey;

    fn body(entries: &[(TrustEntryState, [u8; 64])]) -> Vec<u8> {
        body_at(4, entries)
    }

    fn body_at(generation: u64, entries: &[(TrustEntryState, [u8; 64])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.push(SNAPSHOT_VERSION);
        out.extend_from_slice(&[9; 32]);
        out.extend_from_slice(&generation.to_be_bytes());
        out.extend_from_slice(&u32::try_from(entries.len()).expect("small").to_be_bytes());
        let mut records: Vec<_> = entries
            .iter()
            .map(|(state, seed)| {
                let key = IdentitySecretKey::from_seed(seed).public_key();
                (key.key_id(), *state, key.to_bytes())
            })
            .collect();
        records.sort_by_key(|record| record.0);
        for (id, state, key) in records {
            out.extend_from_slice(id.as_bytes());
            out.push(state as u8);
            out.extend_from_slice(&u32::try_from(key.len()).expect("small").to_be_bytes());
            out.extend_from_slice(&key);
        }
        out
    }

    #[test]
    fn apply_rejects_unsigned_parsed_current_snapshot() {
        let admin = IdentitySecretKey::from_seed(&[77; 64]);
        let verifier = TrustRegistryVerifier::new(admin.public_key(), [9; 32]);
        let unsigned_current =
            TrustRegistrySnapshot::parse(&body(&[(TrustEntryState::Active, [1; 64])]))
                .expect("well-formed unsigned snapshot");
        let next_body = body_at(5, &[(TrustEntryState::Active, [1; 64])]);
        let signature = admin
            .sign_trust_registry_update(&next_body)
            .expect("sign");
        let mut envelope = next_body;
        envelope.extend_from_slice(&signature);
        assert!(matches!(
            verifier.apply(&unsigned_current, &envelope),
            Err(TrustRegistryError::UnauthenticatedCurrentSnapshot)
        ));
    }

    #[test]
    fn verifies_signed_envelope_and_rejects_tampering_and_wrong_registry() {
        let admin = IdentitySecretKey::from_seed(&[77; 64]);
        let body = body(&[(TrustEntryState::Active, [1; 64])]);
        let signature = admin.sign_trust_registry_update(&body).expect("sign");
        let mut envelope = body.clone();
        envelope.extend_from_slice(&signature);
        let verifier = TrustRegistryVerifier::new(admin.public_key(), [9; 32]);
        let snapshot = verifier.verify_envelope(&envelope).expect("valid envelope");
        assert_eq!(snapshot.generation(), 4);

        let mut tampered = envelope.clone();
        tampered[5] ^= 1;
        assert!(matches!(
            verifier.verify_envelope(&tampered),
            Err(TrustRegistryError::InvalidSignature)
        ));

        let wrong_registry = TrustRegistryVerifier::new(admin.public_key(), [8; 32]);
        assert!(matches!(
            wrong_registry.verify_envelope(&envelope),
            Err(TrustRegistryError::WrongRegistry)
        ));
    }

    #[test]
    fn applies_only_the_next_generation_and_preserves_revocation() {
        let admin = IdentitySecretKey::from_seed(&[77; 64]);
        let verifier = TrustRegistryVerifier::new(admin.public_key(), [9; 32]);
        let initial_body = body(&[
            (TrustEntryState::Active, [1; 64]),
            (TrustEntryState::Active, [2; 64]),
        ]);
        let initial_signature = admin
            .sign_trust_registry_update(&initial_body)
            .expect("sign");
        let mut initial_envelope = initial_body;
        initial_envelope.extend_from_slice(&initial_signature);
        let current = verifier
            .verify_bootstrap(&initial_envelope, 4)
            .expect("bootstrap");

        let next_body = body_at(
            5,
            &[
                (TrustEntryState::Revoked, [1; 64]),
                (TrustEntryState::Active, [2; 64]),
            ],
        );
        let next_signature = admin.sign_trust_registry_update(&next_body).expect("sign");
        let mut next_envelope = next_body;
        next_envelope.extend_from_slice(&next_signature);
        let updated = verifier
            .apply(&current, &next_envelope)
            .expect("next generation");
        assert_eq!(updated.generation(), 5);
        assert!(updated
            .lookup(&IdentitySecretKey::from_seed(&[1; 64]).public_key().key_id())
            .is_none());
        assert!(current
            .lookup(&IdentitySecretKey::from_seed(&[1; 64]).public_key().key_id())
            .is_some());

        let gap_body = body_at(
            7,
            &[
                (TrustEntryState::Revoked, [1; 64]),
                (TrustEntryState::Active, [2; 64]),
            ],
        );
        let gap_signature = admin.sign_trust_registry_update(&gap_body).expect("sign");
        let mut gap_envelope = gap_body;
        gap_envelope.extend_from_slice(&gap_signature);
        assert!(matches!(
            verifier.apply(&updated, &gap_envelope),
            Err(TrustRegistryError::GenerationGap)
        ));

        let stale_body = body_at(
            5,
            &[
                (TrustEntryState::Revoked, [1; 64]),
                (TrustEntryState::Active, [2; 64]),
            ],
        );
        let stale_signature = admin.sign_trust_registry_update(&stale_body).expect("sign");
        let mut stale_envelope = stale_body;
        stale_envelope.extend_from_slice(&stale_signature);
        assert!(matches!(
            verifier.apply(&updated, &stale_envelope),
            Err(TrustRegistryError::StaleGeneration)
        ));
    }

    #[test]
    fn rejects_revoked_reactivation_and_entry_removal() {
        let admin = IdentitySecretKey::from_seed(&[77; 64]);
        let verifier = TrustRegistryVerifier::new(admin.public_key(), [9; 32]);
        let current_body = body(&[(TrustEntryState::Revoked, [1; 64])]);
        let current_signature = admin
            .sign_trust_registry_update(&current_body)
            .expect("sign");
        let mut current_envelope = current_body;
        current_envelope.extend_from_slice(&current_signature);
        let current = verifier
            .verify_bootstrap(&current_envelope, 4)
            .expect("bootstrap");

        let active_body = body_at(5, &[(TrustEntryState::Active, [1; 64])]);
        let active_signature = admin
            .sign_trust_registry_update(&active_body)
            .expect("sign");
        let mut active_envelope = active_body;
        active_envelope.extend_from_slice(&active_signature);
        assert!(matches!(
            verifier.apply(&current, &active_envelope),
            Err(TrustRegistryError::RevokedReactivation)
        ));

        let empty_body = body_at(5, &[]);
        let empty_signature = admin.sign_trust_registry_update(&empty_body).expect("sign");
        let mut empty_envelope = empty_body;
        empty_envelope.extend_from_slice(&empty_signature);
        assert!(matches!(
            verifier.apply(&current, &empty_envelope),
            Err(TrustRegistryError::EntryRemoved)
        ));
        assert_eq!(current.generation(), 4);
    }

    #[test]
    fn parses_valid_snapshot_and_only_returns_active_key() {
        let bytes = body(&[
            (TrustEntryState::Active, [1; 64]),
            (TrustEntryState::Revoked, [2; 64]),
        ]);
        let snapshot = TrustRegistrySnapshot::parse(&bytes).expect("valid");
        assert_eq!(snapshot.registry_id(), &[9; 32]);
        assert_eq!(snapshot.generation(), 4);
        assert_eq!(snapshot.entries().len(), 2);
        assert!(snapshot
            .lookup(&IdentitySecretKey::from_seed(&[1; 64]).public_key().key_id())
            .is_some());
        assert!(snapshot
            .lookup(&IdentitySecretKey::from_seed(&[2; 64]).public_key().key_id())
            .is_none());
    }

    #[test]
    fn rejects_truncation_and_trailing_bytes() {
        let bytes = body(&[(TrustEntryState::Active, [1; 64])]);
        assert!(matches!(
            TrustRegistrySnapshot::parse(&bytes[..bytes.len() - 1]),
            Err(TrustRegistryError::InvalidLength)
        ));
        let mut extra = bytes;
        extra.push(0);
        assert!(matches!(
            TrustRegistrySnapshot::parse(&extra),
            Err(TrustRegistryError::InvalidLength)
        ));
    }

    #[test]
    fn rejects_bad_magic_and_version() {
        let mut bytes = body(&[]);
        bytes[0] = b'X';
        assert!(matches!(
            TrustRegistrySnapshot::parse(&bytes),
            Err(TrustRegistryError::UnsupportedFormat)
        ));
        bytes[0..4].copy_from_slice(SNAPSHOT_MAGIC);
        bytes[4] = 2;
        assert!(matches!(
            TrustRegistrySnapshot::parse(&bytes),
            Err(TrustRegistryError::UnsupportedFormat)
        ));
    }

    #[test]
    fn rejects_count_limit_before_allocating_entries() {
        let mut bytes = body(&[]);
        bytes[45..49].copy_from_slice(
            &u32::try_from(MAX_TRUST_ENTRIES + 1)
                .expect("small")
                .to_be_bytes(),
        );
        assert!(matches!(
            TrustRegistrySnapshot::parse(&bytes),
            Err(TrustRegistryError::SizeLimitExceeded)
        ));
    }

    #[test]
    fn rejects_unknown_state_and_wrong_key_length() {
        let mut bytes = body(&[(TrustEntryState::Active, [1; 64])]);
        bytes[HEADER_LEN + 32] = 3;
        assert!(matches!(
            TrustRegistrySnapshot::parse(&bytes),
            Err(TrustRegistryError::InvalidEntryState)
        ));
        let mut bytes = body(&[(TrustEntryState::Active, [1; 64])]);
        let at = HEADER_LEN + 33;
        bytes[at..at + 4].copy_from_slice(&1_u32.to_be_bytes());
        assert!(matches!(
            TrustRegistrySnapshot::parse(&bytes),
            Err(TrustRegistryError::InvalidLength)
        ));
    }

    #[test]
    fn snapshot_size_limit_is_exactly_four_mib() {
        assert_eq!(MAX_TRUST_SNAPSHOT_LEN, 4 * 1024 * 1024);
    }

    #[test]
    fn bootstrap_rejects_both_stale_and_future_generations() {
        let admin = IdentitySecretKey::from_seed(&[77; 64]);
        let verifier = TrustRegistryVerifier::new(admin.public_key(), [9; 32]);

        let sign_envelope = |generation| {
            let body = body_at(generation, &[]);
            let signature = admin.sign_trust_registry_update(&body).expect("sign");
            let mut envelope = body;
            envelope.extend_from_slice(&signature);
            envelope
        };

        let stale = sign_envelope(3);
        assert!(matches!(
            verifier.verify_bootstrap(&stale, 4),
            Err(TrustRegistryError::StaleGeneration)
        ));

        let future = sign_envelope(5);
        assert!(matches!(
            verifier.verify_bootstrap(&future, 4),
            Err(TrustRegistryError::GenerationGap)
        ));

        let exact = sign_envelope(4);
        let accepted = verifier
            .verify_bootstrap(&exact, 4)
            .expect("exact bootstrap");
        assert_eq!(accepted.generation(), 4);
    }

    #[test]
    fn envelope_size_limit_rejects_oversize_and_allows_exact_limit_past_size_guard() {
        let admin = IdentitySecretKey::from_seed(&[77; 64]);
        let verifier = TrustRegistryVerifier::new(admin.public_key(), [9; 32]);
        let maximum = MAX_TRUST_SNAPSHOT_LEN + SIGNATURE_LEN;

        let oversized = vec![0_u8; maximum + 1];
        assert!(matches!(
            verifier.verify_envelope(&oversized),
            Err(TrustRegistryError::SizeLimitExceeded)
        ));

        let exact_limit = vec![0_u8; maximum];
        assert!(!matches!(
            verifier.verify_envelope(&exact_limit),
            Err(TrustRegistryError::SizeLimitExceeded)
        ));
    }

    #[test]
    fn rejects_key_id_mismatch() {
        let mut bytes = body(&[(TrustEntryState::Active, [1; 64])]);
        bytes[HEADER_LEN] ^= 1;
        assert!(matches!(
            TrustRegistrySnapshot::parse(&bytes),
            Err(TrustRegistryError::InvalidKey)
        ));
    }
}
