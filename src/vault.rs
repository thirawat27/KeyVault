//! The vault: one SQLite file. Every entry field (details and value) and every attachment
//! (name, size, bytes) is encrypted with the vault key; the vault key is stored only wrapped
//! by the master-password KEK. The only plaintext is row ids, nonces, `vault_meta` and the
//! UI settings (language, timers), so a copy of the file reveals how many entries exist and
//! little else.
#![forbid(unsafe_code)]

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::crypto::{self, KdfParams, SALT_LEN, SecretKey};
use crate::dates::now_unix;
use crate::error::{Error, Result};
use crate::model::{AttachmentInfo, Entry, EntryMeta, Settings};
use serde::{Deserialize, Serialize};

/// 2: every entry field encrypted (version 1 kept some details in plain text).
pub const FORMAT_VERSION: i64 = 2;
const AAD_VAULT_KEY: &[u8] = b"keyvault/v1/vault-key";
const AAD_CHECK: &[u8] = b"keyvault/v1/check";
const CHECK_PLAINTEXT: &[u8] = b"keyvault-ok";
const BACKUP_MAGIC: &[u8; 8] = b"KVBACKUP";
const BACKUP_VERSION: u8 = 1;

/// Failed unlocks allowed before each new attempt has to wait.
pub const FREE_ATTEMPTS: i64 = 5;

/// Plaintext is padded to a multiple of this many bytes before encryption, so ciphertext
/// sizes do not give away the exact length of a name or value.
const PAD_TO: usize = 64;

fn aad_secret(id: i64) -> Vec<u8> {
    format!("keyvault/v2/entry/{id}/secret").into_bytes()
}
fn aad_meta(id: i64) -> Vec<u8> {
    format!("keyvault/v2/entry/{id}/meta").into_bytes()
}
fn aad_att(att_id: i64, part: &str) -> Vec<u8> {
    format!("keyvault/v2/attachment/{att_id}/{part}").into_bytes()
}

/// What the encrypted details blob of an entry holds.
#[derive(Serialize, Deserialize)]
struct StoredEntry {
    #[serde(flatten)]
    meta: EntryMeta,
    has_secret: bool,
    created_at: i64,
    updated_at: i64,
}

/// What the encrypted details blob of an attachment holds.
#[derive(Serialize, Deserialize)]
struct StoredAttachment {
    entry_id: i64,
    name: String,
    size: i64,
    created_at: i64,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS vault_meta (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    format_version  INTEGER NOT NULL,
    kdf_salt        BLOB NOT NULL,
    kdf_m_cost_kib  INTEGER NOT NULL,
    kdf_t_cost      INTEGER NOT NULL,
    kdf_p_cost      INTEGER NOT NULL,
    wrapped_key     BLOB NOT NULL,
    wrapped_nonce   BLOB NOT NULL,
    check_ct        BLOB NOT NULL,
    check_nonce     BLOB NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    last_failed_at  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS entries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    meta_ct      BLOB NOT NULL,
    meta_nonce   BLOB NOT NULL,
    secret_ct    BLOB NOT NULL,
    secret_nonce BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS attachments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    meta_ct     BLOB NOT NULL,
    meta_nonce  BLOB NOT NULL,
    data_ct     BLOB NOT NULL,
    data_nonce  BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

struct MetaRow {
    salt: [u8; SALT_LEN],
    params: KdfParams,
    wrapped_key: Vec<u8>,
    wrapped_nonce: Vec<u8>,
    check_ct: Vec<u8>,
    check_nonce: Vec<u8>,
    failed_attempts: i64,
    last_failed_at: i64,
}

pub struct Vault {
    conn: Connection,
    key: Option<SecretKey>,
}

impl Vault {
    /// Open (or create) the database file. The vault starts locked.
    pub fn open(path: &Path) -> Result<Vault> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        Self::from_conn(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Vault> {
        Self::from_conn(Connection::open_in_memory()?)
    }

    fn from_conn(conn: Connection) -> Result<Vault> {
        // secure_delete overwrites freed pages so old ciphertext/details do not linger.
        conn.execute_batch(
            "PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON; PRAGMA journal_mode = DELETE;",
        )?;
        conn.execute_batch(SCHEMA)?;
        Ok(Vault { conn, key: None })
    }

    pub fn is_initialized(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM vault_meta", [], |r| {
                r.get::<_, i64>(0)
            })?
            > 0)
    }

    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    fn key(&self) -> Result<&SecretKey> {
        self.key.as_ref().ok_or(Error::Locked)
    }

    /// First run: set the master password. Leaves the vault unlocked.
    pub fn create(&mut self, password: &[u8], params: KdfParams) -> Result<()> {
        if self.is_initialized()? {
            return Err(Error::State("Vault already exists"));
        }
        if password.is_empty() {
            return Err(Error::State("Master password must not be empty"));
        }
        let vault_key = crypto::new_key()?;
        let salt = crypto::random_array::<SALT_LEN>()?;
        let kek = crypto::derive_kek(password, &salt, &params)?;
        let wrapped = crypto::wrap_key(&kek, &vault_key, AAD_VAULT_KEY)?;
        let check = crypto::seal(&vault_key, AAD_CHECK, CHECK_PLAINTEXT)?;
        self.conn.execute(
            "INSERT INTO vault_meta (id, format_version, kdf_salt, kdf_m_cost_kib, kdf_t_cost,
                kdf_p_cost, wrapped_key, wrapped_nonce, check_ct, check_nonce)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                FORMAT_VERSION,
                &salt[..],
                params.m_cost_kib,
                params.t_cost,
                params.p_cost,
                wrapped.ciphertext,
                &wrapped.nonce[..],
                check.ciphertext,
                &check.nonce[..],
            ],
        )?;
        self.key = Some(vault_key);
        Ok(())
    }

    fn meta_row(&self) -> Result<MetaRow> {
        let row = self
            .conn
            .query_row(
                "SELECT format_version, kdf_salt, kdf_m_cost_kib, kdf_t_cost, kdf_p_cost,
                        wrapped_key, wrapped_nonce, check_ct, check_nonce,
                        failed_attempts, last_failed_at
                 FROM vault_meta WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        KdfParams {
                            m_cost_kib: r.get(2)?,
                            t_cost: r.get(3)?,
                            p_cost: r.get(4)?,
                        },
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, Vec<u8>>(6)?,
                        r.get::<_, Vec<u8>>(7)?,
                        r.get::<_, Vec<u8>>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, i64>(10)?,
                    ))
                },
            )
            .optional()?
            .ok_or(Error::State("Vault not created yet"))?;
        if row.0 != FORMAT_VERSION {
            return Err(Error::Format(format!(
                "unsupported vault version {}",
                row.0
            )));
        }
        let salt: [u8; SALT_LEN] = row
            .1
            .as_slice()
            .try_into()
            .map_err(|_| Error::Format("salt length".into()))?;
        row.2.validate()?;
        Ok(MetaRow {
            salt,
            params: row.2,
            wrapped_key: row.3,
            wrapped_nonce: row.4,
            check_ct: row.5,
            check_nonce: row.6,
            failed_attempts: row.7,
            last_failed_at: row.8,
        })
    }

    /// Salt and parameters, so the slow KDF can run on a worker thread.
    pub fn kdf_info(&self) -> Result<([u8; SALT_LEN], KdfParams)> {
        let m = self.meta_row()?;
        Ok((m.salt, m.params))
    }

    /// Seconds to wait before another unlock attempt is allowed (0 = go ahead).
    /// The first five wrong tries are free; then 5 s, 10 s, 20 s ... up to 5 minutes.
    pub fn unlock_wait_secs(&self) -> Result<u64> {
        let m = self.meta_row()?;
        Ok(wait_for(m.failed_attempts, m.last_failed_at, now_unix()))
    }

    pub fn failed_attempts(&self) -> Result<i64> {
        Ok(self.meta_row()?.failed_attempts)
    }

    /// Unlock with the master password (derives the KEK on this thread).
    pub fn unlock(&mut self, password: &[u8]) -> Result<()> {
        let wait = self.unlock_wait_secs()?;
        if wait > 0 {
            return Err(Error::TooManyAttempts { wait_secs: wait });
        }
        let (salt, params) = self.kdf_info()?;
        let kek = crypto::derive_kek(password, &salt, &params)?;
        self.unlock_with_kek(&kek)
    }

    /// Finish unlocking with a KEK derived elsewhere. Records failures for the back-off.
    pub fn unlock_with_kek(&mut self, kek: &SecretKey) -> Result<()> {
        let m = self.meta_row()?;
        let wait = wait_for(m.failed_attempts, m.last_failed_at, now_unix());
        if wait > 0 {
            return Err(Error::TooManyAttempts { wait_secs: wait });
        }
        match open_vault_key(kek, &m) {
            Ok(key) => {
                self.conn.execute(
                    "UPDATE vault_meta SET failed_attempts = 0, last_failed_at = 0 WHERE id = 1",
                    [],
                )?;
                self.key = Some(key);
                Ok(())
            }
            Err(_) => {
                self.conn.execute(
                    "UPDATE vault_meta SET failed_attempts = failed_attempts + 1,
                        last_failed_at = ?1 WHERE id = 1",
                    [now_unix()],
                )?;
                Err(Error::WrongPassword)
            }
        }
    }

    /// Drop the vault key; `SecretBox` zeroizes it.
    pub fn lock(&mut self) {
        self.key = None;
    }

    /// Re-wrap the vault key under a new password. Secrets are not re-encrypted.
    pub fn change_password(&mut self, old: &[u8], new: &[u8], params: KdfParams) -> Result<()> {
        if new.is_empty() {
            return Err(Error::State("Master password must not be empty"));
        }
        let m = self.meta_row()?;
        let old_kek = crypto::derive_kek(old, &m.salt, &m.params)?;
        let vault_key = open_vault_key(&old_kek, &m).map_err(|_| Error::WrongPassword)?;
        let salt = crypto::random_array::<SALT_LEN>()?;
        let kek = crypto::derive_kek(new, &salt, &params)?;
        let wrapped = crypto::wrap_key(&kek, &vault_key, AAD_VAULT_KEY)?;
        self.conn.execute(
            "UPDATE vault_meta SET kdf_salt = ?1, kdf_m_cost_kib = ?2, kdf_t_cost = ?3,
                kdf_p_cost = ?4, wrapped_key = ?5, wrapped_nonce = ?6 WHERE id = 1",
            params![
                &salt[..],
                params.m_cost_kib,
                params.t_cost,
                params.p_cost,
                wrapped.ciphertext,
                &wrapped.nonce[..]
            ],
        )?;
        self.key = Some(vault_key);
        Ok(())
    }

    /// Check a password against this vault without changing lock state.
    pub fn verify_password(&self, password: &[u8]) -> Result<()> {
        let m = self.meta_row()?;
        let kek = crypto::derive_kek(password, &m.salt, &m.params)?;
        open_vault_key(&kek, &m)
            .map(|_| ())
            .map_err(|_| Error::WrongPassword)
    }

    // ---------------------------------------------------------------- settings

    fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [key, value],
        )?;
        Ok(())
    }

    /// Settings are readable while locked (the lock screen needs language and timers).
    pub fn settings(&self) -> Result<Settings> {
        let d = Settings::default();
        let num = |k: &str, def: u32| -> Result<u32> {
            Ok(self.setting(k)?.and_then(|v| v.parse().ok()).unwrap_or(def))
        };
        Ok(Settings {
            auto_lock_minutes: num("auto_lock_minutes", d.auto_lock_minutes)?.clamp(1, 240),
            clipboard_seconds: num("clipboard_seconds", d.clipboard_seconds)?.clamp(5, 600),
            thai: self.setting("thai")?.map(|v| v == "1").unwrap_or(d.thai),
        })
    }

    /// Whether the user has chosen a language yet (if not, follow the system language).
    pub fn language_chosen(&self) -> Result<bool> {
        Ok(self.setting("thai")?.is_some())
    }

    pub fn save_settings(&mut self, s: &Settings) -> Result<()> {
        self.set_setting(
            "auto_lock_minutes",
            &s.auto_lock_minutes.clamp(1, 240).to_string(),
        )?;
        self.set_setting(
            "clipboard_seconds",
            &s.clipboard_seconds.clamp(5, 600).to_string(),
        )?;
        self.set_setting("thai", if s.thai { "1" } else { "0" })?;
        Ok(())
    }

    /// Adds key details (no values) from a details file, skipping names already present.
    /// Returns how many were added.
    pub fn import_details(&mut self, items: &[EntryMeta]) -> Result<usize> {
        self.key()?;
        let mut existing: Vec<String> = self
            .list_entries()?
            .into_iter()
            .map(|e| e.meta.name.to_lowercase())
            .collect();
        let mut n = 0;
        for m in items {
            let lname = m.name.trim().to_lowercase();
            if lname.is_empty() || existing.contains(&lname) {
                continue;
            }
            self.add_entry(m, None)?;
            existing.push(lname);
            n += 1;
        }
        Ok(n)
    }

    // ---------------------------------------------------------------- entries

    fn load_entry(&self, id: i64) -> Result<StoredEntry> {
        let key = self.key()?;
        let (ct, nonce): (Vec<u8>, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT meta_ct, meta_nonce FROM entries WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(Error::State("No such entry"))?;
        from_json(&open_padded(key, &aad_meta(id), &nonce, &ct)?)
    }

    fn all_attachments(&self) -> Result<Vec<(i64, StoredAttachment)>> {
        let key = self.key()?;
        let mut stmt = self
            .conn
            .prepare("SELECT id, meta_ct, meta_nonce FROM attachments ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ct, nonce) = row?;
            let a: StoredAttachment =
                from_json(&open_padded(key, &aad_att(id, "meta"), &nonce, &ct)?)?;
            out.push((id, a));
        }
        Ok(out)
    }

    /// Decrypts every entry's details (never the secret values) and sorts by name.
    pub fn list_entries(&self) -> Result<Vec<Entry>> {
        let key = self.key()?;
        let attachments = self.all_attachments()?;
        let mut stmt = self
            .conn
            .prepare("SELECT id, meta_ct, meta_nonce FROM entries")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ct, nonce) = row?;
            let s: StoredEntry = from_json(&open_padded(key, &aad_meta(id), &nonce, &ct)?)?;
            out.push(Entry {
                id,
                attachment_count: attachments.iter().filter(|(_, a)| a.entry_id == id).count()
                    as i64,
                has_secret: s.has_secret,
                created_at: s.created_at,
                updated_at: s.updated_at,
                meta: s.meta,
            });
        }
        out.sort_by(|a, b| {
            a.meta
                .name
                .to_lowercase()
                .cmp(&b.meta.name.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        Ok(out)
    }

    pub fn add_entry(&mut self, meta: &EntryMeta, secret: Option<&SecretString>) -> Result<i64> {
        let key = self.key()?;
        let now = now_unix();
        let tx = self.conn.unchecked_transaction()?;
        // A placeholder row first: the id is bound into the associated data.
        self.conn.execute(
            "INSERT INTO entries (meta_ct, meta_nonce, secret_ct, secret_nonce)
             VALUES (x'', x'', x'', x'')",
            [],
        )?;
        let id = self.conn.last_insert_rowid();
        let has_secret = write_secret(&self.conn, key, id, secret)?;
        let stored = StoredEntry {
            meta: clean(meta),
            has_secret,
            created_at: now,
            updated_at: now,
        };
        write_entry(&self.conn, key, id, &stored)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn update_entry(&mut self, id: i64, meta: &EntryMeta) -> Result<()> {
        let mut s = self.load_entry(id)?;
        s.meta = clean(meta);
        s.updated_at = now_unix();
        write_entry(&self.conn, self.key()?, id, &s)
    }

    /// Replace the secret value (`None` or empty clears it).
    pub fn set_secret(&mut self, id: i64, secret: Option<&SecretString>) -> Result<()> {
        let mut s = self.load_entry(id)?;
        let key = self.key()?;
        let tx = self.conn.unchecked_transaction()?;
        s.has_secret = write_secret(&self.conn, key, id, secret)?;
        s.updated_at = now_unix();
        write_entry(&self.conn, key, id, &s)?;
        tx.commit()?;
        Ok(())
    }

    /// Decrypt exactly one secret value, on request.
    pub fn reveal_secret(&self, id: i64) -> Result<Option<SecretString>> {
        let key = self.key()?;
        let (ct, nonce): (Vec<u8>, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT secret_ct, secret_nonce FROM entries WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(Error::State("No such entry"))?;
        let bytes = open_padded(key, &aad_secret(id), &nonce, &ct)?;
        if bytes.is_empty() {
            return Ok(None);
        }
        let s =
            std::str::from_utf8(&bytes).map_err(|_| Error::Format("secret not UTF-8".into()))?;
        Ok(Some(SecretString::from(s.to_owned())))
    }

    /// Deletes the entry and its attachments.
    pub fn delete_entry(&mut self, id: i64) -> Result<()> {
        let atts = self.all_attachments()?;
        let tx = self.conn.unchecked_transaction()?;
        for (att_id, a) in atts {
            if a.entry_id == id {
                self.conn
                    .execute("DELETE FROM attachments WHERE id = ?1", [att_id])?;
            }
        }
        self.conn
            .execute("DELETE FROM entries WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    // ---------------------------------------------------------------- attachments

    pub fn add_attachment(&mut self, entry_id: i64, name: &str, data: &[u8]) -> Result<i64> {
        let mut entry = self.load_entry(entry_id)?;
        let key = self.key()?;
        let now = now_unix();
        let tx = self.conn.unchecked_transaction()?;
        self.conn.execute(
            "INSERT INTO attachments (meta_ct, meta_nonce, data_ct, data_nonce)
             VALUES (x'', x'', x'', x'')",
            [],
        )?;
        let id = self.conn.last_insert_rowid();
        let meta = StoredAttachment {
            entry_id,
            name: name.to_owned(),
            size: data.len() as i64,
            created_at: now,
        };
        let m = seal_padded(key, &aad_att(id, "meta"), &to_json(&meta)?)?;
        let d = crypto::seal(key, &aad_att(id, "data"), data)?;
        self.conn.execute(
            "UPDATE attachments SET meta_ct = ?1, meta_nonce = ?2, data_ct = ?3, data_nonce = ?4
             WHERE id = ?5",
            params![m.ciphertext, &m.nonce[..], d.ciphertext, &d.nonce[..], id],
        )?;
        entry.updated_at = now;
        write_entry(&self.conn, key, entry_id, &entry)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn list_attachments(&self, entry_id: i64) -> Result<Vec<AttachmentInfo>> {
        Ok(self
            .all_attachments()?
            .into_iter()
            .filter(|(_, a)| a.entry_id == entry_id)
            .map(|(id, a)| AttachmentInfo {
                id,
                entry_id,
                name: a.name,
                size: a.size,
            })
            .collect())
    }

    pub fn read_attachment(&self, att_id: i64) -> Result<Zeroizing<Vec<u8>>> {
        let key = self.key()?;
        let (ct, nonce): (Vec<u8>, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT data_ct, data_nonce FROM attachments WHERE id = ?1",
                [att_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(Error::State("No such attachment"))?;
        crypto::open(key, &aad_att(att_id, "data"), &nonce, &ct)
    }

    pub fn delete_attachment(&mut self, att_id: i64) -> Result<()> {
        self.key()?;
        self.conn
            .execute("DELETE FROM attachments WHERE id = ?1", [att_id])?;
        Ok(())
    }

    // ---------------------------------------------------------------- backup

    /// The whole vault database, encrypted again under a key derived from `password`
    /// (which must be this vault's master password). Never touches the disk unencrypted.
    pub fn export_backup(&mut self, password: &[u8]) -> Result<Vec<u8>> {
        self.verify_password(password)?;
        let (_, params) = self.kdf_info()?;
        let db = Zeroizing::new(self.conn.serialize(rusqlite::MAIN_DB)?.to_vec());
        let salt = crypto::random_array::<SALT_LEN>()?;
        let header = backup_header(&salt, &params);
        let kek = crypto::derive_kek(password, &salt, &params)?;
        let sealed = crypto::seal(&kek, &header, &db)?;
        let mut out = header;
        out.extend_from_slice(&sealed.nonce);
        out.extend_from_slice(&sealed.ciphertext);
        Ok(out)
    }

    /// Replace this vault with a backup. `password` is the master password of the backup.
    /// Afterwards the vault is locked; unlock it with the backup's password.
    pub fn import_backup(&mut self, file: &[u8], password: &[u8]) -> Result<()> {
        let header_len = BACKUP_MAGIC.len() + 1 + SALT_LEN + 12;
        if file.len() < header_len + crypto::NONCE_LEN + 16 || &file[..8] != BACKUP_MAGIC {
            return Err(Error::Format("not a KeyVault backup file".into()));
        }
        if file[8] != BACKUP_VERSION {
            return Err(Error::Format(format!(
                "unsupported backup version {}",
                file[8]
            )));
        }
        let header = &file[..header_len];
        let salt: [u8; SALT_LEN] = header[9..9 + SALT_LEN].try_into().expect("length checked");
        let u = |i: usize| u32::from_le_bytes(header[i..i + 4].try_into().expect("length checked"));
        let p = 9 + SALT_LEN;
        let params = KdfParams {
            m_cost_kib: u(p),
            t_cost: u(p + 4),
            p_cost: u(p + 8),
        };
        let nonce = &file[header_len..header_len + crypto::NONCE_LEN];
        let ct = &file[header_len + crypto::NONCE_LEN..];
        let kek = crypto::derive_kek(password, &salt, &params)?;
        let db = crypto::open(&kek, header, nonce, ct).map_err(|_| Error::WrongPassword)?;

        // Load into memory, prove the inner vault opens with the same password, then copy.
        let mut mem = Connection::open_in_memory()?;
        mem.deserialize_read_exact(rusqlite::MAIN_DB, &db[..], db.len(), false)?;
        let mut staged = Vault::from_conn(mem)?;
        staged.verify_password(password)?;
        staged.key = None;
        self.lock();
        {
            let backup = rusqlite::backup::Backup::new(&staged.conn, &mut self.conn)?;
            backup.run_to_completion(256, std::time::Duration::ZERO, None)?;
        }
        Ok(())
    }
}

fn backup_header(salt: &[u8; SALT_LEN], p: &KdfParams) -> Vec<u8> {
    let mut h = Vec::with_capacity(8 + 1 + SALT_LEN + 12);
    h.extend_from_slice(BACKUP_MAGIC);
    h.push(BACKUP_VERSION);
    h.extend_from_slice(salt);
    h.extend_from_slice(&p.m_cost_kib.to_le_bytes());
    h.extend_from_slice(&p.t_cost.to_le_bytes());
    h.extend_from_slice(&p.p_cost.to_le_bytes());
    h
}

fn open_vault_key(kek: &SecretKey, m: &MetaRow) -> Result<SecretKey> {
    let key = crypto::unwrap_key(kek, AAD_VAULT_KEY, &m.wrapped_nonce, &m.wrapped_key)?;
    // The verifier proves this really is the key the entries were written with.
    let ok = crypto::open(&key, AAD_CHECK, &m.check_nonce, &m.check_ct)?;
    if !crypto::ct_eq(&ok, CHECK_PLAINTEXT) {
        return Err(Error::Decrypt);
    }
    Ok(key)
}

fn wait_for(failed: i64, last_failed_at: i64, now: i64) -> u64 {
    if failed < FREE_ATTEMPTS {
        return 0;
    }
    let step = (failed - FREE_ATTEMPTS).min(6) as u32;
    let wait = (5i64 << step).min(300);
    (last_failed_at + wait - now).max(0) as u64
}

/// Trims what the UI would otherwise store with stray spaces.
fn clean(m: &EntryMeta) -> EntryMeta {
    let mut m = m.clone();
    m.name = m.name.trim().to_owned();
    m.expires_at = m.expires_at.trim().to_owned();
    m
}

fn to_json<T: Serialize>(v: &T) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(
        serde_json::to_vec(v).map_err(|e| Error::Format(e.to_string()))?,
    ))
}

fn from_json<T: for<'a> Deserialize<'a>>(b: &[u8]) -> Result<T> {
    serde_json::from_slice(b).map_err(|e| Error::Format(e.to_string()))
}

/// Encrypts `len (u32 LE) || data || zeros`, padded to a multiple of `PAD_TO`.
fn seal_padded(key: &SecretKey, aad: &[u8], data: &[u8]) -> Result<crypto::Sealed> {
    let len = u32::try_from(data.len()).map_err(|_| Error::Format("too large".into()))?;
    let total = (4 + data.len()).div_ceil(PAD_TO) * PAD_TO;
    let mut buf = Zeroizing::new(Vec::with_capacity(total));
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(data);
    buf.resize(total, 0);
    crypto::seal(key, aad, &buf)
}

fn open_padded(key: &SecretKey, aad: &[u8], nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let buf = crypto::open(key, aad, nonce, ct)?;
    let bad = || Error::Format("bad padding".into());
    let len = u32::from_le_bytes(
        buf.get(..4)
            .ok_or_else(bad)?
            .try_into()
            .map_err(|_| bad())?,
    ) as usize;
    let data = buf.get(4..4 + len).ok_or_else(bad)?;
    Ok(Zeroizing::new(data.to_vec()))
}

fn write_entry(conn: &Connection, key: &SecretKey, id: i64, s: &StoredEntry) -> Result<()> {
    let sealed = seal_padded(key, &aad_meta(id), &to_json(s)?)?;
    conn.execute(
        "UPDATE entries SET meta_ct = ?1, meta_nonce = ?2 WHERE id = ?3",
        params![sealed.ciphertext, &sealed.nonce[..], id],
    )?;
    Ok(())
}

/// Always writes a value blob (an empty value when there is none), so the file does not
/// show which entries have a value. Returns whether a value was stored.
fn write_secret(
    conn: &Connection,
    key: &SecretKey,
    id: i64,
    secret: Option<&SecretString>,
) -> Result<bool> {
    let value = secret.map(|s| s.expose_secret().as_bytes()).unwrap_or(b"");
    let sealed = seal_padded(key, &aad_secret(id), value)?;
    conn.execute(
        "UPDATE entries SET secret_ct = ?1, secret_nonce = ?2 WHERE id = ?3",
        params![sealed.ciphertext, &sealed.nonce[..], id],
    )?;
    Ok(!value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_schedule() {
        assert_eq!(wait_for(4, 100, 100), 0);
        assert_eq!(wait_for(5, 100, 100), 5);
        assert_eq!(wait_for(6, 100, 100), 10);
        assert_eq!(wait_for(5, 100, 106), 0);
        assert_eq!(wait_for(50, 100, 100), 300);
    }
}
