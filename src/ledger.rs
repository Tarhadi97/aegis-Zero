//! A tamper-evident audit log: who did what, in order, shown to be unchanged.
//!
//! Every event is chained to all the events before it. A *checkpoint* signs the
//! number of events and the end of the chain with a hybrid post-quantum key.
//! With a checkpoint and the events it covers, anyone can tell whether one of
//! them was changed, removed, added or moved.
//!
//! It says nothing about events after the last checkpoint, and whoever can
//! replace both the log and the checkpoint can go back to an earlier pair. Send
//! every checkpoint somewhere the log's administrator cannot change it. Events
//! are not encrypted; seal secrets with the [`vault`](crate::vault) first.
//!
//! ```
//! use aegis_zero::{ledger, IdentitySecretKey};
//!
//! # fn main() -> Result<(), aegis_zero::AegisError> {
//! let auditor = IdentitySecretKey::from_seed(&*IdentitySecretKey::generate_seed()?);
//! let mut log = ledger::Ledger::new(b"branch-7")?;
//! log.append(b"teller 3 opened account 42")?;
//! let checkpoint = log.checkpoint(&auditor)?;
//!
//! let stored = [b"teller 3 opened account 42".to_vec()];
//! ledger::verify(b"branch-7", &stored, &checkpoint, &auditor.public_key())?;
//! # Ok(())
//! # }
//! ```

use crate::{transcript_hash, AegisError, IdentityPublicKey, IdentitySecretKey, SIGNATURE_LEN};

/// The longest event, in bytes.
pub const MAX_EVENT_LEN: usize = 64 * 1024;

/// The longest log name, in bytes. A name cannot be empty.
pub const MAX_LOG_NAME_LEN: usize = 1024;

const HASH_LEN: usize = 64;

/// Size of a checkpoint.
pub const CHECKPOINT_LEN: usize = 8 + HASH_LEN + SIGNATURE_LEN;

const DOMAIN_CHECKPOINT: &[u8] = b"AEGIS-ZERO ledger checkpoint v1";
const LABEL_START: &[u8] = b"AEGIS-ZERO ledger v1 start";
const LABEL_EVENT: &[u8] = b"AEGIS-ZERO ledger v1 event";

/// The running end of a log's chain. The events themselves are stored by the
/// application.
#[derive(Clone, Debug)]
pub struct Ledger {
    name: Vec<u8>,
    len: u64,
    head: [u8; HASH_LEN],
}

impl Ledger {
    /// An empty log. The name is part of the chain, so one log's checkpoint is
    /// not accepted for another.
    ///
    /// # Errors
    /// [`AegisError::InvalidInputLength`] (the name).
    pub fn new(name: &[u8]) -> Result<Self, AegisError> {
        if name.is_empty() || name.len() > MAX_LOG_NAME_LEN {
            return Err(AegisError::InvalidInputLength);
        }
        Ok(Self {
            name: name.to_vec(),
            len: 0,
            head: transcript_hash(&[LABEL_START, name]),
        })
    }

    /// Adds an event to the chain.
    ///
    /// # Errors
    /// [`AegisError::MessageTooLarge`] above [`MAX_EVENT_LEN`].
    pub fn append(&mut self, event: &[u8]) -> Result<(), AegisError> {
        if event.len() > MAX_EVENT_LEN {
            return Err(AegisError::MessageTooLarge);
        }
        let len = self.len.checked_add(1).ok_or(AegisError::OperationFailed)?;
        self.head = transcript_hash(&[LABEL_EVENT, &self.head, &len.to_be_bytes(), event]);
        self.len = len;
        Ok(())
    }

    /// The number of events.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether the log has no events.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Signs the log as it is now ([`CHECKPOINT_LEN`] bytes).
    ///
    /// # Errors
    /// [`AegisError::OperationFailed`] or [`AegisError::FaultDetected`].
    pub fn checkpoint(&self, signer: &IdentitySecretKey) -> Result<Vec<u8>, AegisError> {
        let statement = statement(&self.name, self.len, &self.head);
        let signature = signer.sign_in_domain(DOMAIN_CHECKPOINT, &statement)?;
        Ok([
            self.len.to_be_bytes().as_slice(),
            self.head.as_slice(),
            &signature,
        ]
        .concat())
    }
}

/// The number of events a checkpoint claims to cover, not yet verified. Use it to
/// pick the events to give to [`verify`].
///
/// # Errors
/// [`AegisError::InvalidInputLength`].
pub fn checkpoint_len(checkpoint: &[u8]) -> Result<u64, AegisError> {
    if checkpoint.len() != CHECKPOINT_LEN {
        return Err(AegisError::InvalidInputLength);
    }
    checkpoint
        .first_chunk::<8>()
        .map(|len| u64::from_be_bytes(*len))
        .ok_or(AegisError::InvalidInputLength)
}

/// Checks that `events` are exactly the events that `signer` signed in
/// `checkpoint`, in order. Returns the log, ready to add to.
///
/// # Errors
/// [`AegisError::InvalidSignature`] if the checkpoint is not the signer's for
/// this log, [`AegisError::IntegrityViolation`] if the events differ,
/// [`AegisError::InvalidInputLength`] or [`AegisError::MessageTooLarge`].
pub fn verify<I>(
    name: &[u8],
    events: I,
    checkpoint: &[u8],
    signer: &IdentityPublicKey,
) -> Result<Ledger, AegisError>
where
    I: IntoIterator,
    I::Item: AsRef<[u8]>,
{
    let len = checkpoint_len(checkpoint)?;
    let (head, signature) = checkpoint
        .get(8..)
        .and_then(<[u8]>::split_first_chunk::<HASH_LEN>)
        .ok_or(AegisError::InvalidInputLength)?;
    let mut log = Ledger::new(name)?;
    // The signature first: a forged checkpoint then costs no work on the events.
    signer.verify_in_domain(DOMAIN_CHECKPOINT, &statement(name, len, head), signature)?;

    for event in events {
        if log.len == len {
            return Err(AegisError::IntegrityViolation);
        }
        log.append(event.as_ref())?;
    }
    if log.len != len || log.head != *head {
        return Err(AegisError::IntegrityViolation);
    }
    Ok(log)
}

fn statement(name: &[u8], len: u64, head: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    transcript_hash(&[name, &len.to_be_bytes(), head])
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::fmt::Write as _;

    /// Made by `interop/interop.py --vectors`.
    #[test]
    fn the_chain_of_format_1_does_not_change() {
        let mut log = Ledger::new(b"branch-7").expect("log");
        log.append(b"first").expect("append");
        log.append(b"second").expect("append");
        let expected = [
            "2aee223a3ce7dc6bb2f2023f0870ae5fcdead8289d8f529f534b3f22e1201b6f",
            "bcbcef5bf4049f77450b4d5f98582c4998a1082b1316c32182004f98c5509603",
        ]
        .concat();
        let head = log.head.iter().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").expect("write");
            hex
        });
        assert_eq!(head, expected);
    }

    #[test]
    fn checkpoint_rejects_changed_missing_extra_and_wrong_log_events() {
        let seed = IdentitySecretKey::generate_seed().expect("seed");
        let signer = IdentitySecretKey::from_seed(&seed);
        let mut log = Ledger::new(b"payments").expect("log");
        log.append(b"created").expect("append");
        log.append(b"settled").expect("append");
        let checkpoint = log.checkpoint(&signer).expect("checkpoint");
        let public = signer.public_key();

        let verified = verify(
            b"payments",
            [b"created".as_slice(), b"settled".as_slice()],
            &checkpoint,
            &public,
        )
        .expect("verify");
        assert_eq!(verified.len(), 2);
        assert!(verify(b"payments", [b"created".as_slice()], &checkpoint, &public).is_err());
        assert!(verify(
            b"payments",
            [
                b"created".as_slice(),
                b"settled".as_slice(),
                b"extra".as_slice()
            ],
            &checkpoint,
            &public
        )
        .is_err());
        assert!(verify(
            b"other-log",
            [b"created".as_slice(), b"settled".as_slice()],
            &checkpoint,
            &public
        )
        .is_err());
        assert!(verify(
            b"payments",
            [b"created".as_slice(), b"changed".as_slice()],
            &checkpoint,
            &public
        )
        .is_err());
    }

    #[test]
    fn ledger_enforces_event_and_name_bounds() {
        assert!(Ledger::new(b"").is_err());
        assert!(Ledger::new(&vec![b'x'; MAX_LOG_NAME_LEN + 1]).is_err());
        let mut log = Ledger::new(b"bounded").expect("log");
        assert!(log.append(&vec![b'x'; MAX_EVENT_LEN + 1]).is_err());
        assert_eq!(log.len(), 0);
        assert!(log.is_empty());
    }
}
