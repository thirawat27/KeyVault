//! End-to-end tests of every crypto path in the "Done when" list.
//! All secret values here are obviously fake test strings.

use keyvault::crypto::KdfParams;
use keyvault::seed::parse_details_json;
use keyvault::{EntryMeta, Error, Kind, Vault};
use secrecy::{ExposeSecret, SecretString};

const PW: &[u8] = b"correct horse battery staple";
const P: KdfParams = KdfParams::INSECURE_TEST;
/// A recognisable fake value we can search the raw database file for.
const CANARY: &str = "KV-TEST-CANARY-7f3a9c1e-not-a-real-secret";

fn meta(name: &str) -> EntryMeta {
    EntryMeta {
        name: name.into(),
        kind: Kind::Token,
        service: "Example".into(),
        used_in: "owner/repo → secret X".into(),
        notes: "บันทึกภาษาไทย".into(),
        ..Default::default()
    }
}

fn secret(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

fn new_vault(dir: &tempfile::TempDir) -> (Vault, std::path::PathBuf) {
    let path = dir.path().join("vault.db");
    let mut v = Vault::open(&path).unwrap();
    v.create(PW, P).unwrap();
    (v, path)
}

fn reveal(v: &Vault, id: i64) -> String {
    v.reveal_secret(id)
        .unwrap()
        .unwrap()
        .expose_secret()
        .to_owned()
}

#[test]
fn create_lock_unlock_again() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    let id = v.add_entry(&meta("A"), Some(&secret("value-a"))).unwrap();
    v.lock();
    assert!(!v.is_unlocked());
    assert!(matches!(v.reveal_secret(id), Err(Error::Locked)));
    assert!(matches!(v.list_entries(), Err(Error::Locked)));
    v.unlock(PW).unwrap();
    assert_eq!(reveal(&v, id), "value-a");
    drop(v);

    // Reopen from disk.
    let mut v = Vault::open(&path).unwrap();
    assert!(v.is_initialized().unwrap());
    assert!(!v.is_unlocked());
    v.unlock(PW).unwrap();
    assert_eq!(reveal(&v, id), "value-a");
    assert_eq!(v.list_entries().unwrap()[0].meta.notes, "บันทึกภาษาไทย");
}

#[test]
fn wrong_password_fails_and_backs_off() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, _) = new_vault(&dir);
    v.lock();
    for _ in 0..5 {
        assert!(matches!(v.unlock(b"wrong"), Err(Error::WrongPassword)));
        assert!(!v.is_unlocked());
    }
    // Sixth try must wait, even with the right password.
    assert!(matches!(v.unlock(PW), Err(Error::TooManyAttempts { .. })));
    assert!(v.unlock_wait_secs().unwrap() > 0);
}

#[test]
fn cannot_create_twice() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, _) = new_vault(&dir);
    assert!(v.create(b"other", P).is_err());
}

#[test]
fn tampered_ciphertext_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    let id = v.add_entry(&meta("A"), Some(&secret("value-a"))).unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    let mut ct: Vec<u8> = raw
        .query_row("SELECT secret_ct FROM entries WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .unwrap();
    ct[3] ^= 0x01;
    raw.execute(
        "UPDATE entries SET secret_ct = ?1 WHERE id = ?2",
        rusqlite::params![ct, id],
    )
    .unwrap();
    assert!(matches!(v.reveal_secret(id), Err(Error::Decrypt)));
}

#[test]
fn tampered_wrapped_key_fails_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    v.lock();
    let raw = rusqlite::Connection::open(&path).unwrap();
    let mut wk: Vec<u8> = raw
        .query_row("SELECT wrapped_key FROM vault_meta", [], |r| r.get(0))
        .unwrap();
    wk[0] ^= 0x80;
    raw.execute("UPDATE vault_meta SET wrapped_key = ?1", [wk])
        .unwrap();
    assert!(matches!(v.unlock(PW), Err(Error::WrongPassword)));
}

#[test]
fn swapped_rows_fail() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    let a = v.add_entry(&meta("A"), Some(&secret("value-a"))).unwrap();
    let b = v.add_entry(&meta("B"), Some(&secret("value-b"))).unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    // Copy A's value and details blobs into row B.
    raw.execute(
        "UPDATE entries SET (secret_ct, secret_nonce, meta_ct, meta_nonce) =
            (SELECT secret_ct, secret_nonce, meta_ct, meta_nonce FROM entries WHERE id = ?1)
         WHERE id = ?2",
        [a, b],
    )
    .unwrap();
    assert!(matches!(v.reveal_secret(b), Err(Error::Decrypt)));
    assert!(matches!(v.list_entries(), Err(Error::Decrypt)));
    assert!(matches!(
        v.update_entry(b, &meta("B2")),
        Err(Error::Decrypt)
    ));
    assert_eq!(reveal(&v, a), "value-a");
}

#[test]
fn swapped_attachment_fails() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    let a = v.add_entry(&meta("A"), None).unwrap();
    let b = v.add_entry(&meta("B"), None).unwrap();
    let att = v.add_attachment(a, "test.key", b"fake key bytes").unwrap();
    assert_eq!(&v.read_attachment(att).unwrap()[..], b"fake key bytes");
    assert_eq!(v.list_attachments(a).unwrap()[0].name, "test.key");
    let att2 = v.add_attachment(b, "other.key", b"other bytes").unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    // Moving one attachment's bytes, or its name/owner blob, into another row is detected.
    raw.execute(
        "UPDATE attachments SET (data_ct, data_nonce) =
            (SELECT data_ct, data_nonce FROM attachments WHERE id = ?1) WHERE id = ?2",
        [att2, att],
    )
    .unwrap();
    assert!(matches!(v.read_attachment(att), Err(Error::Decrypt)));
    raw.execute(
        "UPDATE attachments SET (meta_ct, meta_nonce) =
            (SELECT meta_ct, meta_nonce FROM attachments WHERE id = ?1) WHERE id = ?2",
        [att, att2],
    )
    .unwrap();
    assert!(matches!(v.list_attachments(a), Err(Error::Decrypt)));
}

#[test]
fn change_password_keeps_every_secret() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    let ids: Vec<i64> = (0..5)
        .map(|i| {
            v.add_entry(
                &meta(&format!("K{i}")),
                Some(&secret(&format!("value-{i}"))),
            )
            .unwrap()
        })
        .collect();
    let att = v.add_attachment(ids[0], "f.bin", &[1, 2, 3]).unwrap();
    assert!(matches!(
        v.change_password(b"wrong", b"new pw", P),
        Err(Error::WrongPassword)
    ));
    v.change_password(PW, b"new pw", P).unwrap();
    drop(v);

    let mut v = Vault::open(&path).unwrap();
    assert!(matches!(v.unlock(PW), Err(Error::WrongPassword)));
    v.unlock(b"new pw").unwrap();
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(reveal(&v, *id), format!("value-{i}"));
    }
    assert_eq!(&v.read_attachment(att).unwrap()[..], &[1, 2, 3]);
}

#[test]
fn export_import_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, _) = new_vault(&dir);
    let id = v.add_entry(&meta("A"), Some(&secret("value-a"))).unwrap();
    let att = v.add_attachment(id, "a.key", b"attachment").unwrap();
    assert!(matches!(
        v.export_backup(b"wrong"),
        Err(Error::WrongPassword)
    ));
    let file = v.export_backup(PW).unwrap();
    assert!(!file.windows(7).any(|w| w == b"value-a"));

    // Restore into a different, fresh vault.
    let other = dir.path().join("other.db");
    let mut w = Vault::open(&other).unwrap();
    w.create(b"other pw", P).unwrap();
    w.add_entry(&meta("will be replaced"), None).unwrap();
    assert!(matches!(
        w.import_backup(&file, b"wrong", b"other pw"),
        Err(Error::WrongPassword)
    ));
    let mut bad = file.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(w.import_backup(&bad, PW, b"other pw").is_err());
    assert!(w.import_backup(b"garbage", PW, b"other pw").is_err());

    // Restoring needs this vault's own password, and keeps it.
    assert!(matches!(
        w.import_backup(&file, PW, b"not mine"),
        Err(Error::WrongPassword)
    ));
    w.import_backup(&file, PW, b"other pw").unwrap();
    assert!(!w.is_unlocked());
    assert!(matches!(w.unlock(PW), Err(Error::WrongPassword)));
    w.unlock(b"other pw").unwrap();
    let list = w.list_entries().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].meta.name, "A");
    assert_eq!(reveal(&w, id), "value-a");
    assert_eq!(&w.read_attachment(att).unwrap()[..], b"attachment");
}

#[test]
fn database_file_has_no_plaintext_details() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    let details = EntryMeta {
        name: "KV_TEST_NAME_51c0".into(),
        kind: Kind::ApiKey,
        service: "KvTestService4e2b".into(),
        used_in: "kv-test-owner/kv-test-repo-9d1f".into(),
        request_url: "https://kv-test-request-a71c.example/new".into(),
        manage_url: "https://kv-test-manage-b62d.example/keys".into(),
        scopes: "kv_test_scope_c53e".into(),
        expires_at: "2031-07-19".into(),
        notes: "kv test note d44f บันทึกทดสอบ".into(),
        tags: "kvtesttag-e35a".into(),
    };
    let id = v.add_entry(&details, None).unwrap();
    v.add_attachment(id, "kv-test-attachment-f26b.key", b"fake")
        .unwrap();
    // Edit once, so the old details blob is overwritten too.
    v.update_entry(id, &details).unwrap();
    let got = v.list_entries().unwrap();
    assert_eq!(got[0].meta, details);
    assert_eq!(got[0].attachment_count, 1);
    assert!(!got[0].has_secret);
    drop(v);

    let needles: [&[u8]; 11] = [
        b"KV_TEST_NAME_51c0",
        b"KvTestService4e2b",
        b"kv-test-repo-9d1f",
        b"kv-test-request-a71c",
        b"kv-test-manage-b62d",
        b"kv_test_scope_c53e",
        b"2031-07-19",
        b"kv test note d44f",
        "บันทึกทดสอบ".as_bytes(),
        b"kvtesttag-e35a",
        b"kv-test-attachment-f26b",
    ];
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        for n in needles {
            assert!(
                !contains(&bytes, n),
                "found {:?} in the database file",
                String::from_utf8_lossy(n)
            );
        }
        assert!(!contains(&bytes, b"api_key"), "kind leaked");
    }
    assert!(path.exists());
}

#[test]
fn value_blob_does_not_show_whether_a_value_exists() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    let with = v.add_entry(&meta("A"), Some(&secret("short"))).unwrap();
    let without = v.add_entry(&meta("B"), None).unwrap();
    let raw = rusqlite::Connection::open(&path).unwrap();
    let len = |id: i64| -> i64 {
        raw.query_row(
            "SELECT length(secret_ct) FROM entries WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(len(with), len(without));
    assert!(v.reveal_secret(without).unwrap().is_none());
    // Clearing a value works too.
    v.set_secret(with, None).unwrap();
    assert!(v.reveal_secret(with).unwrap().is_none());
    assert!(!v.list_entries().unwrap()[0].has_secret);
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn database_file_never_contains_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, path) = new_vault(&dir);
    let id = v.add_entry(&meta("canary"), Some(&secret(CANARY))).unwrap();
    v.add_attachment(id, "canary.txt", CANARY.as_bytes())
        .unwrap();
    // Overwrite and delete too: freed pages must not keep the old value (secure_delete).
    v.set_secret(id, Some(&secret(&format!("{CANARY}-2"))))
        .unwrap();
    let id2 = v
        .add_entry(&meta("gone"), Some(&secret(&format!("{CANARY}-3"))))
        .unwrap();
    v.delete_entry(id2).unwrap();
    assert_eq!(reveal(&v, id), format!("{CANARY}-2"));
    drop(v);
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(
            !contains(&bytes, CANARY.as_bytes()),
            "canary found in database file"
        );
        assert!(!contains(&bytes, b"KV-TEST-CANARY"), "canary prefix found");
    }
    assert!(path.exists());
}

#[test]
fn details_import_skips_duplicates_and_has_no_values() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, _) = new_vault(&dir);
    let items = parse_details_json(include_str!("../examples/keys-example.json")).unwrap();
    let n = v.import_details(&items).unwrap();
    assert_eq!(n, items.len());
    assert_eq!(v.import_details(&items).unwrap(), 0);
    for e in v.list_entries().unwrap() {
        assert!(!e.has_secret);
        assert!(v.reveal_secret(e.id).unwrap().is_none());
    }
}
