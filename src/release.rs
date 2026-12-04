//! Release signing rules shared by the built-in updater (verify) and the release
//! pipeline (sign).
//!
//! Every release file `F` ships with `F.sig`: the hex Ed25519 signature over
//! `"keyvault-update-v1\n" || F's file name || "\n" || SHA-256(F)`. The file name contains
//! the version, so a validly signed old file cannot be passed off under a new name. The
//! private key lives only in the release pipeline's secret store; the public key is built
//! into the app.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Public half of the release signing key.
pub const PUBLIC_KEY_HEX: &str = "d09214b3d1998e482105e150b6a5cb0be693a64f1799191fa45322eb3a48d186";

/// GitHub repository the updater checks.
pub const REPO: &str = "thirawat27/KeyVault";

/// The bytes that get signed for a release file.
pub fn signed_message(file_name: &str, data: &[u8]) -> Vec<u8> {
    let mut m = b"keyvault-update-v1\n".to_vec();
    m.extend_from_slice(file_name.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(&Sha256::digest(data));
    m
}

/// Checks `sig_hex` (contents of the `.sig` file) for `file_name` / `data` against `public_hex`.
pub fn verify_with(public_hex: &str, file_name: &str, data: &[u8], sig_hex: &str) -> Result<()> {
    let bad = |what: &str| Error::Format(format!("update signature: {what}"));
    let pk: [u8; 32] = from_hex(public_hex)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| bad("bad public key"))?;
    let sig: [u8; 64] = from_hex(sig_hex.trim())
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| bad("malformed"))?;
    let key = VerifyingKey::from_bytes(&pk).map_err(|_| bad("bad public key"))?;
    key.verify_strict(
        &signed_message(file_name, data),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| bad("does not match"))
}

/// Checks a release file against the built-in public key.
pub fn verify(file_name: &str, data: &[u8], sig_hex: &str) -> Result<()> {
    verify_with(PUBLIC_KEY_HEX, file_name, data, sig_hex)
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// `"v1.2.3"` or `"1.2.3"` → `(1, 2, 3)`. Pre-release suffixes are not accepted.
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let mut it = s.trim().trim_start_matches('v').split('.');
    let v = (
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    );
    it.next().is_none().then_some(v)
}

/// True only if `candidate` is strictly newer than `current` (no downgrades, no re-installs).
pub fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((parse_version(candidate), parse_version(current)), (Some(a), Some(b)) if a > b)
}

/// What the updater downloads on this platform, by version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    /// Windows installer (for copies installed under Program Files).
    WindowsMsi,
    /// Windows portable executable.
    WindowsExe,
    /// macOS universal binary (replaces the binary inside the app bundle).
    MacBinary,
    /// Linux x86_64 binary.
    LinuxBinary,
}

impl Package {
    pub fn file_name(self, version: &str) -> String {
        let v = version.trim_start_matches('v');
        match self {
            Package::WindowsMsi => format!("keyvault-{v}-x86_64.msi"),
            Package::WindowsExe => format!("keyvault-{v}-windows-x86_64.exe"),
            Package::MacBinary => format!("keyvault-{v}-macos-universal"),
            Package::LinuxBinary => format!("keyvault-{v}-linux-x86_64"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed(key: &SigningKey, name: &str, data: &[u8]) -> String {
        to_hex(&key.sign(&signed_message(name, data)).to_bytes())
    }

    #[test]
    fn signature_binds_name_and_content() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pk = to_hex(key.verifying_key().as_bytes());
        let sig = signed(&key, "keyvault-1.2.0-linux-x86_64", b"binary");
        verify_with(&pk, "keyvault-1.2.0-linux-x86_64", b"binary", &sig).unwrap();
        // Different bytes, different name (e.g. an old file renamed), other key: all refused.
        assert!(verify_with(&pk, "keyvault-1.2.0-linux-x86_64", b"binarY", &sig).is_err());
        assert!(verify_with(&pk, "keyvault-1.3.0-linux-x86_64", b"binary", &sig).is_err());
        let other = to_hex(
            SigningKey::from_bytes(&[8u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        assert!(verify_with(&other, "keyvault-1.2.0-linux-x86_64", b"binary", &sig).is_err());
        assert!(verify_with(&pk, "keyvault-1.2.0-linux-x86_64", b"binary", "zz").is_err());
        assert!(verify_with(&pk, "keyvault-1.2.0-linux-x86_64", b"binary", "").is_err());
    }

    #[test]
    fn built_in_key_is_valid() {
        let pk: [u8; 32] = from_hex(PUBLIC_KEY_HEX).unwrap().try_into().unwrap();
        VerifyingKey::from_bytes(&pk).unwrap();
    }

    #[test]
    fn versions() {
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(is_newer("1.0.0", "0.9.9"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("v0.2.0-beta", "0.1.0"));
        assert!(!is_newer("garbage", "0.1.0"));
        assert_eq!(parse_version("v10.20.30"), Some((10, 20, 30)));
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
    }
}
