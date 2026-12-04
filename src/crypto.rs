//! Thin wrappers over audited RustCrypto primitives. No home-made primitives here.
//!
//! - Argon2id turns the master password into a key-encryption key (KEK).
//! - XChaCha20-Poly1305 encrypts everything, with a fresh random 24-byte nonce per encryption.
//! - All random bytes come from the operating system (`getrandom`).
#![forbid(unsafe_code)]

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;

/// A 32-byte symmetric key that is wiped from memory when dropped.
pub type SecretKey = SecretBox<[u8; KEY_LEN]>;

/// Argon2id cost parameters, stored next to the salt so they can be raised later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// About 64 MiB, 3 passes, 1 lane: the baseline from the design.
    pub const DEFAULT: KdfParams = KdfParams {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// Tiny parameters for unit tests only. Never used by the app.
    pub const INSECURE_TEST: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    /// Bounds accepted from disk, so a crafted file cannot ask for absurd memory.
    pub fn validate(&self) -> Result<()> {
        // Upper bounds keep a tampered file or backup from making the app allocate
        // gigabytes or spin for minutes: at most 1 GiB, and no more total work than the
        // default memory at 64 passes.
        let ok = (8..=1024 * 1024).contains(&self.m_cost_kib)
            && (1..=64).contains(&self.t_cost)
            && (1..=16).contains(&self.p_cost)
            && u64::from(self.m_cost_kib) * u64::from(self.t_cost) <= 64 * 1024 * 64;
        if ok {
            Ok(())
        } else {
            Err(Error::Format("KDF parameters out of range".into()))
        }
    }

    /// Start at the default and add passes until one derivation takes at least `target_ms`
    /// (aim: unlocking takes about 0.5–1 s on this computer).
    pub fn calibrate(target_ms: u128) -> KdfParams {
        let mut p = KdfParams::DEFAULT;
        let start = std::time::Instant::now();
        if derive_kek(b"calibration", &[0u8; SALT_LEN], &p).is_err() {
            return KdfParams::DEFAULT;
        }
        let ms = start.elapsed().as_millis().max(1);
        if ms < target_ms {
            // Time grows linearly with passes; never go below the default 3 passes.
            let passes = (u128::from(p.t_cost) * target_ms).div_ceil(ms);
            p.t_cost = passes.clamp(3, 12) as u32;
        }
        p
    }
}

/// Fill a fixed-size array from the OS random number generator.
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| Error::Crypto(format!("OS random: {e}")))?;
    Ok(out)
}

/// A brand-new random vault key.
pub fn new_key() -> Result<SecretKey> {
    let mut result = Ok(());
    let key = SecretBox::init_with_mut(|out: &mut [u8; KEY_LEN]| {
        result = getrandom::fill(out).map_err(|e| Error::Crypto(format!("OS random: {e}")));
    });
    result.map(|_| key)
}

/// Argon2id(password, salt, params) -> 32-byte key-encryption key.
pub fn derive_kek(password: &[u8], salt: &[u8; SALT_LEN], params: &KdfParams) -> Result<SecretKey> {
    params.validate()?;
    let p = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| Error::Crypto(format!("argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut result = Ok(());
    let key = SecretBox::init_with_mut(|out: &mut [u8; KEY_LEN]| {
        result = argon
            .hash_password_into(password, salt, out)
            .map_err(|e| Error::Crypto(format!("argon2: {e}")));
    });
    result.map(|_| key)
}

/// Ciphertext plus the nonce it was sealed with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

fn cipher(key: &SecretKey) -> XChaCha20Poly1305 {
    // The cipher zeroizes its key copy on drop (crate feature `zeroize`).
    XChaCha20Poly1305::new_from_slice(key.expose_secret()).expect("key is 32 bytes")
}

/// Encrypt `plaintext` under `key`, binding it to `aad` (for example the entry id).
pub fn seal(key: &SecretKey, aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
    let nonce = random_array::<NONCE_LEN>()?;
    let ciphertext = cipher(key)
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("encrypt failed".into()))?;
    Ok(Sealed { nonce, ciphertext })
}

/// Decrypt and authenticate. Any change to the ciphertext, nonce, key or `aad` fails.
pub fn open(
    key: &SecretKey,
    aad: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Decrypt)?;
    cipher(key)
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// Wrap the vault key with the KEK.
pub fn wrap_key(kek: &SecretKey, vault_key: &SecretKey, aad: &[u8]) -> Result<Sealed> {
    seal(kek, aad, vault_key.expose_secret())
}

/// Unwrap the vault key. A wrong password shows up here as an AEAD failure.
pub fn unwrap_key(kek: &SecretKey, aad: &[u8], nonce: &[u8], wrapped: &[u8]) -> Result<SecretKey> {
    let raw = open(kek, aad, nonce, wrapped)?;
    if raw.len() != KEY_LEN {
        return Err(Error::Decrypt);
    }
    Ok(SecretBox::init_with_mut(|out: &mut [u8; KEY_LEN]| {
        out.copy_from_slice(&raw)
    }))
}

/// Constant-time equality for byte strings (used for the clipboard check).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_aad_binding() {
        let k = new_key().unwrap();
        let s = seal(&k, b"row:1", b"hello").unwrap();
        assert_eq!(
            &open(&k, b"row:1", &s.nonce, &s.ciphertext).unwrap()[..],
            b"hello"
        );
        assert!(matches!(
            open(&k, b"row:2", &s.nonce, &s.ciphertext),
            Err(Error::Decrypt)
        ));
        let mut bad = s.ciphertext.clone();
        bad[0] ^= 1;
        assert!(matches!(
            open(&k, b"row:1", &s.nonce, &bad),
            Err(Error::Decrypt)
        ));
    }

    #[test]
    fn nonces_are_unique() {
        let k = new_key().unwrap();
        let a = seal(&k, b"", b"x").unwrap();
        let b = seal(&k, b"", b"x").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn kek_depends_on_password_and_salt() {
        let p = KdfParams::INSECURE_TEST;
        let s1 = [1u8; SALT_LEN];
        let s2 = [2u8; SALT_LEN];
        let a = derive_kek(b"pw", &s1, &p).unwrap();
        let b = derive_kek(b"pw", &s1, &p).unwrap();
        let c = derive_kek(b"pw2", &s1, &p).unwrap();
        let d = derive_kek(b"pw", &s2, &p).unwrap();
        assert!(ct_eq(a.expose_secret(), b.expose_secret()));
        assert!(!ct_eq(a.expose_secret(), c.expose_secret()));
        assert!(!ct_eq(a.expose_secret(), d.expose_secret()));
    }

    #[test]
    fn rejects_absurd_params() {
        let p = KdfParams {
            m_cost_kib: u32::MAX,
            t_cost: 1,
            p_cost: 1,
        };
        assert!(derive_kek(b"pw", &[0; SALT_LEN], &p).is_err());
    }
}
