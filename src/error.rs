#![forbid(unsafe_code)]

use std::fmt;

/// Errors never carry secret values or passwords.
#[derive(Debug)]
pub enum Error {
    /// The master password did not decrypt the vault key. Deliberately says nothing more.
    WrongPassword,
    /// Too many wrong passwords in a row; try again after this many seconds.
    TooManyAttempts {
        wait_secs: u64,
    },
    /// An encrypted value failed authentication (tampered, swapped, or wrong key).
    Decrypt,
    /// The vault is locked; unlock it first.
    Locked,
    /// The vault already exists or does not exist yet, depending on the call.
    State(&'static str),
    /// A file or stored blob is not in the expected format.
    Format(String),
    /// The vault file was made by an earlier, incompatible build (its format version).
    OldFormat(i64),
    /// Operating system randomness or KDF failure.
    Crypto(String),
    Db(rusqlite::Error),
    Io(std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::WrongPassword => write!(f, "Wrong password"),
            Error::TooManyAttempts { wait_secs } => {
                write!(f, "Too many wrong tries. Wait {wait_secs} s")
            }
            Error::Decrypt => write!(f, "Data failed integrity check (tampered or wrong key)"),
            Error::Locked => write!(f, "The vault is locked"),
            Error::State(s) => write!(f, "{s}"),
            Error::Format(s) => write!(f, "Bad format: {s}"),
            Error::OldFormat(v) => write!(
                f,
                "This vault file was made by an earlier test build of KeyVault (format {v}) and cannot be opened by this version"
            ),
            Error::Crypto(s) => write!(f, "Crypto error: {s}"),
            Error::Db(e) => write!(f, "Database error: {e}"),
            Error::Io(e) => write!(f, "File error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Db(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
