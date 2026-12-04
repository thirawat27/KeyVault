//! KeyVault core: crypto, storage and seed data. No GUI and no network code lives here.
#![forbid(unsafe_code)]

pub mod crypto;
pub mod dates;
pub mod error;
pub mod icon;
pub mod model;
pub mod presets;
pub mod release;
pub mod seed;
pub mod vault;

pub use error::{Error, Result};
pub use model::{AttachmentInfo, Entry, EntryMeta, Kind, Settings};
pub use vault::Vault;
