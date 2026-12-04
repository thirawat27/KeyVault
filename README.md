# KeyVault

A small, offline desktop app that keeps your API keys and tokens encrypted on your own
computer, together with the things password managers usually forget: **what each key is
for, where it is set, and where to get a new one.**

- Pure Rust with a native GUI ([egui](https://github.com/emilk/egui)). No web engine, no
  WebView, no JavaScript, no Node.
- Fully offline. No telemetry, no update checks, no sync. The only outgoing action is
  opening a key's "get new key" or "manage" link in your default browser.
- Thai and English UI (Thai text renders with the bundled Noto Sans Thai font).

แอปเดสก์ท็อปเล็ก ๆ ที่เก็บ API key และ token แบบเข้ารหัสไว้ในเครื่องของคุณเท่านั้น พร้อมบันทึกว่า
แต่ละคีย์ใช้ทำอะไร ตั้งไว้ที่ไหน และไปขอคีย์ใหม่ได้ที่ไหน ไม่มีคลาวด์ ไม่ส่งข้อมูลออกนอกเครื่อง

## Features

- Each key keeps its **details**: name, kind, service, where it is used
  (for example `owner/repo → secret NPM_TOKEN`), link to get a new key, link to manage it,
  scopes, expiry date, notes and tags.
- **Every field is encrypted**: the value and all the details (name, kind, service, links,
  scopes, dates, notes, tags), and every attachment's name and bytes. Search, sorting and
  expiry badges work in memory after unlock; while locked the app shows only the unlock
  screen.
- The value reaches the screen only while you hold **Hold to reveal**, or goes to the
  clipboard when you press **Copy**.
- Copy keeps the value out of Windows clipboard history (Win+V) and cloud clipboard, and
  clears the clipboard after 30 seconds (configurable) if it still holds that value.
- Expiry badges: red when expired, yellow within 30 days. Summary tiles show how many keys
  are expired, expiring soon, or still have no value.
- Search, filter by service or tag.
- Encrypted file attachments (for example a signing `.key` file or an exported GPG key).
- Locks automatically after 5 idle minutes (configurable), when you press Win+L, and when
  the computer goes to sleep.
- One-file encrypted backup and restore.
- Import a list of key **details** from a JSON file (no values), then paste each value.

## Install

### From the MSI

Download `keyvault-<version>-x86_64.msi` from the releases page and run it. It installs
`keyvault.exe` under Program Files and adds a Start menu shortcut.

### From source

You need the Rust toolchain (stable, 1.88 or newer) on Windows 11.

```powershell
git clone <this repository>
cd KeyVault
cargo run --release
```

The vault database is created at
`%LOCALAPPDATA%\KeyVault\data\keyvault.db`. To use another file (for example on a USB
stick, or a throwaway file for testing), set `KEYVAULT_DB`:

```powershell
$env:KEYVAULT_DB = "E:\keyvault.db"; cargo run --release
```

### Build the MSI

The MSI uses [cargo-wix](https://github.com/volks73/cargo-wix) and the WiX Toolset 3.x.

```powershell
cargo install cargo-wix --locked
cargo wix --nocapture
```

If WiX is not on `PATH`, point cargo-wix at its `bin` folder with `-b <path>`. The MSI is
written to the `wix` folder inside cargo's target directory.

## First run

1. Choose a **master password** (at least 8 characters; 12 or more, or a few words, is
   better). It is not stored anywhere.
2. Add keys one by one with **Add key**, or go to **Settings & backup → Import details**
   and pick a JSON file like [`examples/keys-example.json`](examples/keys-example.json).
3. Open each key with **Edit** and paste its value.

### Details file format

A JSON array of objects. Only `name` is required. The importer refuses files that contain
fields such as `secret`, `value` or `password`, so values never end up in a plain file.

```json
[
  {
    "name": "NPM_TOKEN",
    "kind": "token",
    "service": "npm",
    "used_in": "your-name/your-package → Actions secret NPM_TOKEN",
    "request_url": "https://www.npmjs.com/settings/~/tokens",
    "manage_url": "https://www.npmjs.com/settings/~/tokens",
    "scopes": "Automation",
    "expires_at": "2027-06-30",
    "notes": "Publishes the package from CI.",
    "tags": "release, npm"
  }
]
```

`kind` is one of `token`, `api_key`, `private_key`, `password`, `file`.
Keep your own details file out of git (this repository ignores `private/`).

## Backup

**Settings & backup → Export backup** writes one `.kvbackup` file. The whole vault
database is encrypted again with a key derived from your master password (Argon2id with a
fresh salt, then XChaCha20-Poly1305), so the backup file reveals nothing without that
password: not the values, and not the key names either.

**Restore backup** asks for the master password *of the backup file*, checks it, and then
**replaces** everything in the current vault. Afterwards you unlock with the backup's
password.

Keep at least one backup somewhere other than this computer (a USB stick, another disk).

## If you forget the master password

**The data cannot be recovered.** There is no reset, no recovery key and no back door.
Nobody, including the authors of this app, can decrypt the vault or a backup without the
master password. If you forget it, delete the database file and start again, then get new
keys from each service using the links you saved (or from your notes elsewhere).

ถ้าลืมรหัสผ่านหลัก **จะกู้ข้อมูลคืนไม่ได้** ไม่มีวิธีรีเซ็ต ไม่มีประตูหลัง ไม่มีใครถอดรหัสได้
ต้องลบไฟล์ฐานข้อมูลแล้วเริ่มใหม่ และไปขอคีย์ใหม่จากแต่ละบริการ

## Threat model

**KeyVault protects against:**

- A stolen laptop, disk or backup file. Everything secret is encrypted with a key that only
  your master password can unlock.
- Another Windows user on the same computer, or anyone who copies the database file.
- Swapping or editing encrypted rows in the database: every ciphertext is bound to its row,
  so tampering is detected and refused.
- Shoulder-surfing of the list: values are hidden until you hold Reveal.

**KeyVault does not protect against:**

- Malware already running as you while the vault is unlocked: a keylogger can capture the
  master password, and a memory reader or screen grabber can read revealed or copied values.
  No local app can defend against that. Keep Windows and your antivirus up to date.
- Someone who knows or guesses your master password. Use a long one.
- A value you copied and pasted elsewhere; once it leaves the clipboard it is out of
  KeyVault's hands.
- Someone with the database file can see **how many** entries and attachments there are,
  roughly how large each attachment is, and the UI settings (language, auto-lock and
  clipboard timers), which are kept readable so the lock screen can use them. Nothing else.

## Security design

| Piece | How |
| --- | --- |
| Master password → key-encryption key (KEK) | Argon2id, 64 MiB memory, parallelism 1, passes tuned at setup so one unlock takes about 0.5–1 s; random 16-byte salt |
| Vault key | 32 random bytes from the OS, stored only wrapped (encrypted) by the KEK with XChaCha20-Poly1305 |
| Verifier | A known constant encrypted with the vault key, checked after unwrapping |
| Each entry | Two blobs: the details (all fields as JSON) and the value. Each is XChaCha20-Poly1305 under the vault key with a fresh random 24-byte nonce and the entry id as associated data, so a blob moved to another row fails to decrypt |
| Each attachment | Two blobs the same way: name, size, date and owning entry; and the file bytes |
| Padding | Details and values are padded to a multiple of 64 bytes, and an entry with no value still stores an (empty) value blob, so sizes do not reveal name lengths or which keys have a value |
| What stays plain | Row ids, nonces, the `vault_meta` row (salt, KDF settings, wrapped key) and UI settings |
| Wrong password | AEAD decryption fails; the app says only "Wrong password". After 5 wrong tries each new try waits 5 s, 10 s, 20 s … up to 5 minutes (survives restarts) |
| Memory | Vault key, master password and revealed values live in `secrecy`/`zeroize` types and are wiped on drop; locking drops the vault key and clears the UI's text memory |
| Change master password | Re-wraps the vault key only; values are not re-encrypted |
| Database | SQLite (bundled) with `secure_delete` on, so overwritten or deleted rows are zeroed on disk |
| Randomness | `getrandom` (the operating system's CSPRNG) |

Only audited RustCrypto crates are used (`argon2`, `chacha20poly1305`); there are no
home-made primitives. `unsafe` exists only in `src/winsys.rs` (the Win32 calls for
"session locked" and "going to sleep" notifications and the UI language); every other
module has `#![forbid(unsafe_code)]`.

Limits to be honest about: the GUI library copies text it draws, so a revealed value can
remain in freed memory until it is reused; Windows may write memory to the page file or a
hibernation file. Reveal only when needed.

### Alternative

[KeePassXC](https://keepassxc.org/) is free, audited and does most of this already. KeyVault
is smaller and adds the "where is it used / where do I renew it" view that general password
managers lack. Pick what fits you.

## Development

```powershell
cargo test                          # crypto paths, tamper/swap detection, backup round-trip
cargo clippy --all-targets -- -D warnings
cargo audit
cargo deny check
cargo run --example demo_vault -- C:\temp\demo.db   # throwaway vault with fake values
```

The demo vault's password is `demo-password-123`; all its values are fake.

Tests never use real secrets. Two tests write known fake values and details, then search
the raw database file to prove none of them (value, name, URLs, notes, tags, attachment
name) is there in plain text.

## Licenses

- KeyVault: [MIT](LICENSE)
- Noto Sans Thai font: SIL Open Font License 1.1 ([assets/fonts/OFL.txt](assets/fonts/OFL.txt))
- Phosphor icons (via `egui-phosphor`): MIT
