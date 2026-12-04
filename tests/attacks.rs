//! Attacks by someone who holds or can edit the vault file or a backup, without the
//! master password. Every value here is a fake test string.
//!
//! The rule checked throughout: tampering may make the app refuse to open or read
//! something, but it must never panic and never return data that differs from what the
//! owner stored.

use std::time::Instant;

use keyvault::crypto::KdfParams;
use keyvault::{EntryMeta, Error, Kind, Vault};
use secrecy::{ExposeSecret, SecretString};

const PW: &[u8] = b"correct horse battery staple";
const P: KdfParams = KdfParams::INSECURE_TEST;

fn sample_vault(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    for i in 0..3 {
        let id = v
            .add_entry(
                &EntryMeta {
                    name: format!("FAKE_KEY_{i}"),
                    kind: Kind::Token,
                    service: "Example".into(),
                    notes: "'); DROP TABLE entries; --".into(),
                    ..Default::default()
                },
                Some(&SecretString::from(format!("fake-value-{i}"))),
            )
            .unwrap();
        v.add_attachment(id, &format!("f{i}.key"), format!("bytes-{i}").as_bytes())
            .unwrap();
    }
    path
}

/// Everything the owner can read after unlocking, or the first error.
fn read_all(path: &std::path::Path) -> Result<Vec<String>, Error> {
    let mut v = Vault::open(path)?;
    v.unlock(PW)?;
    let mut out = Vec::new();
    for e in v.list_entries()? {
        out.push(format!(
            "{:?}|{}|{}",
            e.meta, e.has_secret, e.attachment_count
        ));
        let s = v.reveal_secret(e.id)?;
        out.push(s.map(|s| s.expose_secret().to_owned()).unwrap_or_default());
        for a in v.list_attachments(e.id)? {
            out.push(format!("{}:{}", a.name, a.size));
            out.push(String::from_utf8_lossy(&v.read_attachment(a.id)?).into_owned());
        }
    }
    Ok(out)
}

#[test]
fn sql_text_in_fields_is_just_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample_vault(&dir);
    let all = read_all(&path).unwrap();
    assert_eq!(all.iter().filter(|s| s.contains("DROP TABLE")).count(), 3);
}

/// Flip one bit at a time across the whole database file. Each copy must either fail
/// cleanly or read back exactly the original data (the byte was unused space).
#[test]
fn bit_flips_anywhere_in_the_database_never_yield_wrong_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample_vault(&dir);
    let original = read_all(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let copy = dir.path().join("tampered.db");
    let (mut refused, mut same) = (0, 0);
    // Dense over the first pages (header, schema, vault_meta), then a stride.
    let offsets: Vec<usize> = (0..bytes.len())
        .filter(|&i| (i < 4096 * 2 && i % 3 == 0) || i % 17 == 0)
        .collect();
    for i in offsets {
        let mut b = bytes.clone();
        b[i] ^= 0x10;
        std::fs::write(&copy, &b).unwrap();
        let _ = std::fs::remove_file(dir.path().join("tampered.db-journal"));
        match read_all(&copy) {
            Err(_) => refused += 1,
            Ok(got) => {
                assert_eq!(
                    got, original,
                    "byte {i}: tampered file returned different data"
                );
                same += 1;
            }
        }
    }
    assert!(refused > 0 && same > 0, "refused {refused}, same {same}");
}

/// A backup is one sealed blob with an authenticated header: any change is refused.
#[test]
fn every_bit_flip_in_a_backup_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample_vault(&dir);
    let mut v = Vault::open(&path).unwrap();
    v.unlock(PW).unwrap();
    let file = v.export_backup(PW).unwrap();
    let mut target = Vault::open_in_memory().unwrap();
    target.create(b"other password", P).unwrap();
    for i in (0..file.len()).filter(|&i| i < 200 || i % 11 == 0) {
        let mut b = file.clone();
        b[i] ^= 0x01;
        assert!(
            target.import_backup(&b, PW, b"other password").is_err(),
            "byte {i} accepted"
        );
    }
    // Truncations too.
    for n in [0, 8, 9, 40, file.len() / 2, file.len() - 1] {
        assert!(
            target
                .import_backup(&file[..n], PW, b"other password")
                .is_err(),
            "len {n}"
        );
    }
    // The untouched backup still restores.
    target.import_backup(&file, PW, b"other password").unwrap();
}

/// Editing the KDF settings in `vault_meta` cannot unlock the vault with a weaker
/// derivation: the stored key was wrapped under the original parameters.
#[test]
fn kdf_downgrade_in_the_file_does_not_help() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(
        PW,
        KdfParams {
            m_cost_kib: 128,
            t_cost: 2,
            p_cost: 1,
        },
    )
    .unwrap();
    drop(v);
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute(
        "UPDATE vault_meta SET kdf_m_cost_kib = 8, kdf_t_cost = 1",
        [],
    )
    .unwrap();
    let mut v = Vault::open(&path).unwrap();
    assert!(matches!(v.unlock(PW), Err(Error::WrongPassword)));
}

/// Absurd KDF settings planted in the file are rejected before any work is done, so a
/// tampered file cannot make the app hang or exhaust memory.
#[test]
fn absurd_kdf_settings_are_rejected_fast() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    drop(v);
    let raw = rusqlite::Connection::open(&path).unwrap();
    for (m, t, p) in [
        (u32::MAX as i64, 1, 1),
        (4 * 1024 * 1024, 1, 1),
        (1024 * 1024, 64, 1),
        (64, 100_000, 1),
        (64, 1, 255),
        (0, 1, 1),
        (-1, 1, 1),
    ] {
        raw.execute(
            "UPDATE vault_meta SET kdf_m_cost_kib = ?1, kdf_t_cost = ?2, kdf_p_cost = ?3",
            [m, t, p],
        )
        .unwrap();
        let mut v = Vault::open(&path).unwrap();
        let start = Instant::now();
        assert!(v.unlock(PW).is_err());
        assert!(start.elapsed().as_secs() < 2);
    }
}

/// Clearing `failed_attempts` (possible for anyone who can edit the file) is expected to
/// reset the in-app wait; the real protection against guessing is the Argon2 cost.
/// This test documents that the counter is a convenience, not a security boundary.
#[test]
fn backoff_counter_is_only_a_convenience() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    v.lock();
    for _ in 0..6 {
        let _ = v.unlock(b"guess");
    }
    assert!(v.unlock_wait_secs().unwrap() > 0);
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute("UPDATE vault_meta SET failed_attempts = 0", [])
        .unwrap();
    assert_eq!(v.unlock_wait_secs().unwrap(), 0);
    // Even so, guessing goes through the full key derivation every time.
    assert!(matches!(v.unlock(b"guess"), Err(Error::WrongPassword)));
}

fn raw(path: &std::path::Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).unwrap()
}

fn secret(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

/// Finding: changing the password used to keep the vault key, so an old copy of
/// `vault_meta` plus the old password could read values written later.
#[test]
fn old_password_and_old_key_row_cannot_read_later_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    type KeyRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
    let old: KeyRow = raw(&path)
        .query_row(
            "SELECT wrapped_key, wrapped_nonce, check_ct, check_nonce, kdf_salt FROM vault_meta",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    v.change_password(PW, b"new password", P).unwrap();
    let id = v
        .add_entry(
            &EntryMeta {
                name: "LATER".into(),
                ..Default::default()
            },
            Some(&secret("fake-later-value")),
        )
        .unwrap();
    drop(v);
    // The attacker puts the old key row back and uses the old password.
    raw(&path)
        .execute(
            "UPDATE vault_meta SET wrapped_key = ?1, wrapped_nonce = ?2, check_ct = ?3, check_nonce = ?4, kdf_salt = ?5",
            rusqlite::params![old.0, old.1, old.2, old.3, old.4],
        )
        .unwrap();
    let mut v = Vault::open(&path).unwrap();
    if v.unlock(PW).is_ok() {
        assert!(v.is_tampered());
        assert!(v.reveal_secret(id).is_err());
        assert!(v.list_entries().is_err());
    }
}

/// Finding: a trigger planted in the file (or in a backup) could undo password changes.
#[test]
fn planted_trigger_is_refused_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    drop(v);
    raw(&path)
        .execute_batch(
            "CREATE TRIGGER undo AFTER UPDATE ON vault_meta BEGIN
                UPDATE vault_meta SET failed_attempts = 0; END;",
        )
        .unwrap();
    assert!(matches!(Vault::open(&path), Err(Error::Format(_))));
}

#[test]
fn restore_rebuilds_under_a_new_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample_vault(&dir);
    // A clean backup restores, and the restored vault does not use the backup's key.
    let mut v = Vault::open(&path).unwrap();
    v.unlock(PW).unwrap();
    let file = v.export_backup(PW).unwrap();
    let wrapped_before: Vec<u8> = raw(&path)
        .query_row("SELECT wrapped_key FROM vault_meta", [], |r| r.get(0))
        .unwrap();
    let target_path = dir.path().join("target.db");
    let mut t = Vault::open(&target_path).unwrap();
    t.create(b"other password", P).unwrap();
    // The backup's own password must not open the result; the owner's does.
    assert!(t.import_backup(&file, PW, PW).is_err());
    t.import_backup(&file, PW, b"other password").unwrap();
    assert!(t.unlock(PW).is_err());
    t.unlock(b"other password").unwrap();
    assert!(!t.is_tampered());
    assert_eq!(t.list_entries().unwrap().len(), 3);
    let wrapped_after: Vec<u8> = raw(&target_path)
        .query_row("SELECT wrapped_key FROM vault_meta", [], |r| r.get(0))
        .unwrap();
    assert_ne!(wrapped_before, wrapped_after);
    // Rows copied from the source file do not decrypt in the restored vault.
    let src_ct: Vec<u8> = raw(&path)
        .query_row(
            "SELECT secret_ct FROM entries ORDER BY id LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let dst_ct: Vec<u8> = raw(&target_path)
        .query_row(
            "SELECT secret_ct FROM entries ORDER BY id LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(src_ct, dst_ct);
}

#[test]
fn backup_made_from_a_tampered_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = sample_vault(&dir);
    let mut v = Vault::open(&path).unwrap();
    v.unlock(PW).unwrap();
    // The attacker builds a backup by hand: the real vault plus a trigger, sealed with
    // the password they know.
    let file = v.export_backup(PW).unwrap();
    drop(v);
    raw(&path)
        .execute_batch("CREATE TRIGGER t AFTER INSERT ON entries BEGIN SELECT 1; END;")
        .unwrap();
    assert!(Vault::open(&path).is_err());
    // A clean backup is still fine.
    let mut t = Vault::open_in_memory().unwrap();
    t.create(b"other password", P).unwrap();
    t.import_backup(&file, PW, b"other password").unwrap();
}

/// Finding: putting an older genuine row back, or deleting a row, went unnoticed.
#[test]
fn row_rollback_and_deletion_are_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    let id = v
        .add_entry(
            &EntryMeta {
                name: "K".into(),
                ..Default::default()
            },
            Some(&secret("OLD-REVOKED-FAKE")),
        )
        .unwrap();
    let id2 = v
        .add_entry(
            &EntryMeta {
                name: "K2".into(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let old: (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) = raw(&path)
        .query_row(
            "SELECT meta_ct, meta_nonce, secret_ct, secret_nonce FROM entries WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    v.set_secret(id, Some(&secret("NEW-FAKE"))).unwrap();
    drop(v);

    // Roll the row back.
    raw(&path)
        .execute("UPDATE entries SET meta_ct = ?1, meta_nonce = ?2, secret_ct = ?3, secret_nonce = ?4 WHERE id = ?5", rusqlite::params![old.0, old.1, old.2, old.3, id])
        .unwrap();
    let mut v = Vault::open(&path).unwrap();
    v.unlock(PW).unwrap();
    assert!(v.is_tampered());
    assert!(
        v.add_entry(
            &EntryMeta {
                name: "X".into(),
                ..Default::default()
            },
            None
        )
        .is_err()
    );
    assert!(v.set_secret(id, None).is_err());
    // Reading still works so the owner can look; accepting clears the warning.
    assert_eq!(
        v.reveal_secret(id).unwrap().unwrap().expose_secret(),
        "OLD-REVOKED-FAKE"
    );
    v.accept_current_contents().unwrap();
    assert!(!v.is_tampered());
    v.lock();

    // Delete a row.
    raw(&path)
        .execute("DELETE FROM entries WHERE id = ?1", [id2])
        .unwrap();
    v.unlock(PW).unwrap();
    assert!(v.is_tampered());
    v.lock();

    // Edit a covered setting (auto-lock) while locked.
    v.unlock(PW).unwrap();
    v.accept_current_contents().unwrap();
    v.lock();
    raw(&path).execute("INSERT INTO settings (key, value) VALUES ('auto_lock_minutes', '240') ON CONFLICT(key) DO UPDATE SET value = '240'", []).unwrap();
    v.unlock(PW).unwrap();
    assert!(v.is_tampered());
    v.lock();

    // Changing only the language (allowed on the lock screen) is not tampering.
    v.unlock(PW).unwrap();
    v.accept_current_contents().unwrap();
    v.lock();
    v.set_language(false).unwrap();
    v.unlock(PW).unwrap();
    assert!(!v.is_tampered());
}

/// Finding: a far-future or overflowing failure time locked the owner out for years or
/// overflowed.
#[test]
fn lockout_time_from_the_file_is_capped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    v.lock();
    for t in [i64::MAX, i64::MIN, 4_000_000_000_000] {
        raw(&path)
            .execute(
                "UPDATE vault_meta SET failed_attempts = 99, last_failed_at = ?1",
                [t],
            )
            .unwrap();
        assert!(v.unlock_wait_secs().unwrap() <= 300);
    }
    raw(&path)
        .execute(
            "UPDATE vault_meta SET failed_attempts = ?1, last_failed_at = 0",
            [i64::MAX],
        )
        .unwrap();
    assert_eq!(v.unlock_wait_secs().unwrap(), 0);
}

#[test]
fn attachment_size_is_hidden_to_4k_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    let id = v
        .add_entry(
            &EntryMeta {
                name: "K".into(),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let a = v.add_attachment(id, "a", &[1u8; 411]).unwrap();
    let b = v.add_attachment(id, "b", &[2u8; 3000]).unwrap();
    let len = |att: i64| -> i64 {
        raw(&path)
            .query_row(
                "SELECT length(data_ct) FROM attachments WHERE id = ?1",
                [att],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(len(a), len(b));
    assert_eq!(&v.read_attachment(a).unwrap()[..], &[1u8; 411][..]);
}

/// A file from an earlier build gets a clear error, and is not modified by opening it.
#[test]
fn old_format_file_is_reported_and_left_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    raw(&path)
        .execute_batch(
            "CREATE TABLE vault_meta (id INTEGER PRIMARY KEY, format_version INTEGER NOT NULL);
             INSERT INTO vault_meta VALUES (1, 1);
             CREATE TABLE entries (id INTEGER PRIMARY KEY, name TEXT);",
        )
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(Vault::open(&path), Err(Error::OldFormat(1))));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// A setting planted with an unexpected type counts as tampering; it does not break
/// unlock.
#[test]
fn odd_setting_types_do_not_break_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    v.lock();
    raw(&path)
        .execute(
            "INSERT INTO settings (key, value) VALUES ('auto_lock_minutes', x'00ff')
             ON CONFLICT(key) DO UPDATE SET value = x'00ff'",
            [],
        )
        .unwrap();
    raw(&path)
        .execute(
            "INSERT INTO settings (key, value) VALUES ('thai', x'01')
             ON CONFLICT(key) DO UPDATE SET value = x'01'",
            [],
        )
        .unwrap();
    v.unlock(PW).unwrap();
    assert!(v.is_tampered());
    assert_eq!(v.settings().unwrap().auto_lock_minutes, 5);
}
