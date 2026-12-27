//! AEGIS Zero, mesin Rust. Mengikuti `spec/FORMAT.md`.
#![forbid(unsafe_code)]

pub mod container;
pub mod gf;
pub mod payload;
pub mod shamir;
pub mod shard;
pub mod totp;
pub mod util;
pub mod vectors;

use std::fmt;

/// Kode galat yang stabil; sama dengan implementasi JavaScript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    Format,
    Params,
    Limit,
    Shard,
    Mismatch,
    Dup,
    Few,
    Pass,
    Auth,
}

impl Code {
    pub fn name(self) -> &'static str {
        match self {
            Code::Format => "FORMAT",
            Code::Params => "PARAMS",
            Code::Limit => "LIMIT",
            Code::Shard => "SHARD",
            Code::Mismatch => "MISMATCH",
            Code::Dup => "DUP",
            Code::Few => "FEW",
            Code::Pass => "PASS",
            Code::Auth => "AUTH",
        }
    }
}

#[derive(Debug)]
pub struct Error {
    pub code: Code,
    pub detail: String,
}

impl Error {
    pub fn new(code: Code, detail: &str) -> Self {
        Error {
            code,
            detail: detail.to_string(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.name(), self.detail)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn err<T>(code: Code, detail: &str) -> Result<T> {
    Err(Error::new(code, detail))
}
