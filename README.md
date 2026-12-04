# KeyVault

A small, offline desktop app for **Windows, macOS and Linux** that keeps your API keys and
tokens encrypted on your own computer, together with the things password managers usually
forget: **what each key is for, where it is set, and where to get a new one.**

แอปเดสก์ท็อปเล็ก ๆ (Windows, macOS, Linux) ที่เก็บ API key และ token แบบเข้ารหัสไว้ในเครื่องของคุณ
พร้อมบันทึกว่าแต่ละคีย์ใช้ทำอะไร ตั้งไว้ที่ไหน และไปขอคีย์ใหม่ได้ที่ไหน ไม่มีคลาวด์ ไม่ส่งข้อมูลออกนอกเครื่อง

![KeyVault: list of keys with expiry badges](docs/screenshots/list.png)

| Unlock | Edit a key | Settings, backup and updates |
| --- | --- | --- |
| ![Unlock screen](docs/screenshots/unlock.png) | ![Edit screen](docs/screenshots/edit.png) | ![Settings screen](docs/screenshots/settings.png) |

<details>
<summary>ภาษาไทย (Thai UI) and the expiry calendar</summary>

![KeyVault in Thai](docs/screenshots/list-th.png)

![Expiry calendar: days, and the month and year picker](docs/screenshots/calendar-th.png)

</details>

All screenshots use the demo vault from `examples/demo_vault.rs`; every value in it is fake.

- Pure Rust with a native GUI ([egui](https://github.com/emilk/egui)). No web engine, no
  WebView, no JavaScript, no Node.
- Offline by default. No telemetry, no sync, no account. The app goes online only when
  you open a key's link, or when you press **Check for updates** (see [Updates](#updates)).
- Thai and English UI (Thai text renders with the bundled Noto Sans Thai font).

## Features

- Each key keeps its **details**: name, kind, service, where it is used
  (for example `owner/repo → secret NPM_TOKEN`), link to get a new key, link to manage it,
  scopes, expiry date, notes and tags.
- **Every field is encrypted**: the value, all the details, and every attachment's name,
  size and bytes. Search, sorting and expiry badges work in memory after unlock; while
  locked the app shows only the unlock screen.
- The value reaches the screen only while you hold **Hold to reveal**, or goes to the
  clipboard when you press **Copy**.
- Copy marks the value so clipboard-history tools skip it (Windows Win+V history and
  cloud clipboard, macOS managers that follow nspasteboard.org, Linux managers that follow
  the KDE password hint), and clears the clipboard after 30 seconds (configurable) if it
  still holds that value.
- Expiry badges: red when expired, yellow within 30 days. Summary tiles show how many keys
  are expired, expiring soon, or still have no value.
- Search, filter by service or tag.
- **Less typing**: pick a known service (GitHub, OpenAI, Anthropic, Stripe, AWS, npm, PyPI
  and more) and the name, kind and links fill themselves in; paste a value and the app
  recognises the service from how the key starts. Tags you already use are one click away.
- **Expiry calendar**: pick a date from a calendar (jump by month or year, or open the
  month and year grid), or use the quick choices +30 days, +90 days, +6 months, +1 year
  and Never.
- Keyboard shortcuts: **Ctrl+F** search, **Ctrl+N** add a key, **Ctrl+S** save,
  **Esc** cancel or clear the search, **Ctrl+L** lock (Cmd on macOS).
- Smooth, quiet UI: short fades and hover transitions, and optional sound cues for copy,
  unlock, lock, save and delete (generated in the app, no audio files; turn them off in
  Settings). The layout adapts to narrow windows and scales up in large ones.
- Encrypted file attachments (for example a signing `.key` file or an exported GPG key).
- Locks automatically after 5 idle minutes (configurable). On Windows it also locks on
  Win+L and when the computer goes to sleep.
- **Tamper detection**: if someone edits the vault file while the app is closed (deletes,
  adds or rolls back keys, or changes settings), the app says so after unlock and blocks
  changes and copying until you have looked.
- One-file encrypted backup and restore.
- Import a list of key **details** from a JSON file (no values), then paste each value.
- Built-in updater that installs only releases signed by this project.

## Install

Download from the [releases page](https://github.com/thirawat27/KeyVault/releases/latest):

| System | File | Notes |
| --- | --- | --- |
| Windows 10/11 (x64) | `keyvault-<version>-x86_64.msi` | Installs under Program Files with a Start menu shortcut |
| Windows, portable | `keyvault-<version>-windows-x86_64.exe` | One file, no install |
| macOS 11+ (Apple silicon and Intel) | `KeyVault-<version>-macos-universal.zip` | Unzip and move **KeyVault.app** to Applications. The app is not notarized: the first time, right-click it → **Open** |
| Linux x86_64 (X11 or Wayland) | `keyvault-<version>-linux-x86_64.tar.gz` | Unpack and run `keyvault`; a `.desktop` file and icon are included |

Each file has a `.sig` (Ed25519 signature, checked by the built-in updater) and
`SHA256SUMS.txt` lists the checksums.

Where the vault is stored:

| System | Path |
| --- | --- |
| Windows | `%LOCALAPPDATA%\KeyVault\data\keyvault.db` |
| macOS | `~/Library/Application Support/KeyVault/keyvault.db` |
| Linux | `~/.local/share/keyvault/keyvault.db` |

To use another file (a USB stick, or a throwaway file for testing), set `KEYVAULT_DB`:

```powershell
$env:KEYVAULT_DB = "E:\keyvault.db"; keyvault
```

### From source

You need the Rust toolchain (stable). On Linux also install
`libxkbcommon-dev libgl1-mesa-dev libwayland-dev libx11-dev libasound2-dev pkg-config`
(Debian/Ubuntu names).

```powershell
git clone https://github.com/thirawat27/KeyVault
cd KeyVault
cargo run --release
```

## First run

1. Choose a **master password** of at least 12 characters. A few random words
   (`maple tiger cloud 47 river`) are easier to remember and much harder to guess than
   a short complex one. It is not stored anywhere.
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
**Export details** writes the same format; that file is not encrypted.

## Backup

**Settings & backup → Export backup** writes one `.kvbackup` file. The whole vault is
encrypted again with a key derived from your master password (Argon2id with a fresh salt,
then XChaCha20-Poly1305), so the file reveals nothing without that password.

**Restore backup** asks for the backup file's password and your current master password.
It replaces everything in this vault with the backup's contents, re-encrypted under a
brand-new vault key, and **keeps your current master password**. A backup made by someone
else therefore cannot leave their password or their key in charge of your vault.

Keep at least one backup somewhere other than this computer (a USB stick, another disk).

## Updates

**Settings & backup → Updates → Check for updates** asks GitHub for the latest release of
this repository. Nothing about your vault is sent. You can also turn on
**Check when the app starts**; it runs only after a successful unlock. It is off by default.

**Download and install** fetches the file for your system and its `.sig`, and installs it
only if:

- the Ed25519 signature verifies against the public key built into the app (the private key
  exists only in the release pipeline's secret store and the maintainer's offline backup);
- the signed message names that exact file, version included, so an old signed file cannot
  be passed off as a new one;
- the version is newer than the one running (no downgrades).

On Windows an installed copy runs the new MSI; a portable copy, macOS and Linux replace
the program file and offer **Restart now**.

## If you forget the master password

**The data cannot be recovered.** There is no reset, no recovery key and no back door.
Nobody, including the authors of this app, can decrypt the vault or a backup without the
master password. If you forget it, delete the database file and start again, then get new
keys from each service using the links you saved (or from your notes elsewhere).

ถ้าลืมรหัสผ่านหลัก **จะกู้ข้อมูลคืนไม่ได้** ไม่มีวิธีรีเซ็ต ไม่มีประตูหลัง ไม่มีใครถอดรหัสได้
ต้องลบไฟล์ฐานข้อมูลแล้วเริ่มใหม่ และไปขอคีย์ใหม่จากแต่ละบริการ

## Threat model

**KeyVault protects against:**

- A stolen laptop, disk or backup file. Everything is encrypted with a key that only your
  master password can unlock; a copy of the file shows only how many keys and attachments
  there are (attachment sizes are rounded up to 4 KiB).
- Another user on the same computer, or anyone who copies the database file.
- Editing the file while the app is closed: moving, swapping or altering encrypted values
  makes them fail to decrypt; deleting, adding or rolling back rows, or changing settings,
  is reported after unlock; a planted database trigger or view makes the file refuse to
  open.
- Someone who knew an **old** master password: changing the password re-encrypts the
  vault under a new key, so an old copy of the key record plus the old password cannot
  read anything written afterwards.
- Shoulder-surfing of the list: values are hidden until you hold Reveal.

**KeyVault does not protect against:**

- Malware already running as you while the vault is unlocked: a keylogger can capture the
  master password, and a memory reader or screen grabber can read revealed or copied values.
  No local app can defend against that. Keep your system and antivirus up to date.
- A weak master password. Someone with a copy of the file can guess offline as fast as
  their hardware allows; the in-app wait after wrong tries does not apply to them. Argon2id
  makes each guess expensive (tuned to about 0.7 s on your computer, 64 MiB of memory), but
  short or common passwords still fall. Use 12+ characters or several random words.
- Replacing the **whole** file with an older copy of itself (made with the same master
  password). Every local app has this limit; keep backups you trust.
- A value you copied and pasted elsewhere; once it leaves the clipboard it is out of
  KeyVault's hands.

## Security design

| Piece | How |
| --- | --- |
| Master password → key-encryption key (KEK) | Argon2id, 64 MiB memory, parallelism 1, passes tuned at setup so one unlock takes about 0.5–1 s; random 16-byte salt. Parameters read from a file are bounded (≤ 1 GiB) so a tampered file cannot hang the app |
| Vault key | 32 random bytes from the OS, stored only wrapped (encrypted) by the KEK with XChaCha20-Poly1305; replaced by a new key on every password change and restore |
| Verifier | A known constant encrypted with the vault key, checked after unwrapping |
| Each entry | Two blobs: the details (all fields as JSON) and the value. XChaCha20-Poly1305 under the vault key, a fresh random 24-byte nonce every time, and the entry id as associated data |
| Each attachment | Two blobs the same way: name, size, date and owning entry; and the file bytes |
| Padding | Details and values padded to 64 bytes, attachments to 4 KiB; an entry with no value still stores an empty value blob |
| Integrity index | SHA-256 over every row id, every nonce and the settings, sealed with the vault key and checked on unlock |
| Database | SQLite (bundled), `secure_delete` on, defensive mode on, schema must match exactly on open (no triggers or views) |
| Wrong password | AEAD decryption fails; the app says only "Wrong password". After 5 wrong tries each new try waits 5 s, 10 s, 20 s … up to 5 minutes |
| Memory | Vault key, master password, revealed values and decrypted details live in `secrecy`/`zeroize` types and are wiped on lock |
| Updates | Ed25519 signature over file name + SHA-256, verified with `verify_strict` against a built-in public key; HTTPS only; no downgrades |
| Randomness | `getrandom` (the operating system's CSPRNG) |

Only audited RustCrypto/dalek crates are used (`argon2`, `chacha20poly1305`, `sha2`,
`ed25519-dalek`); there are no home-made primitives. `unsafe` exists only in `src/os.rs`
(the Win32 calls for "session locked" and "going to sleep" and the UI language); every
other module has `#![forbid(unsafe_code)]`.

Limits to be honest about: the GUI library copies text it draws, so a revealed value can
remain in freed memory until it is reused; the system may write memory to a page or
hibernation file. Reveal only when needed.

### How it was tested

- `tests/crypto_paths.rs`: create/lock/unlock, wrong passwords and back-off, tampered and
  swapped rows, password change, backup round trip, and raw-file searches proving no value,
  name, URL, note, tag or attachment name is stored in plain text.
- `tests/attacks.rs`: an attacker's view of the file. Thousands of single-bit flips across
  the database must either be refused or read back exactly the original data; every bit
  flip in a backup is refused; KDF downgrade and absurd parameters; planted triggers;
  row rollback and deletion; old key record plus old password after a password change;
  restoring someone else's backup; lock-out timestamps that overflow; odd stored types.
- An independent review attacked the design (offline copy, file edits, malicious backups,
  the updater). Its findings were fixed and re-checked; the remaining limits are listed in
  the threat model above.
- `cargo run --release --example crack_attempt -- <vault.db> [wordlist]` shows the cost of
  offline guessing on your hardware.

### Alternative

[KeePassXC](https://keepassxc.org/) is free, audited and does most of this already. KeyVault
is smaller and adds the "where is it used / where do I renew it" view that general password
managers lack. Pick what fits you.

## Development

```powershell
cargo test                          # crypto paths, attacks, updater signatures
cargo clippy --all-targets -- -D warnings
cargo audit
cargo deny check
cargo run --example demo_vault -- C:\temp\demo.db   # throwaway vault with fake values
```

The demo vault's password is `demo-password-123`; all its values are fake. Tests never use
real secrets.

### Releasing

1. Bump `version` in `Cargo.toml`, commit, and push a tag `v<version>`.
2. `.github/workflows/release.yml` runs the tests on all three systems, builds the MSI,
   portable exe, macOS universal app and Linux tarball, signs every file with the
   `KEYVAULT_SIGNING_KEY` repository secret, and publishes the release.

The signing key was made with `cargo run --example release_sign -- keygen <file>`; its
public half is `PUBLIC_KEY_HEX` in `src/release.rs`. Whoever holds the private key can ship
updates to every user, so keep it out of git and backed up offline.

## Licenses

- KeyVault: [MIT](LICENSE)
- Noto Sans Thai font: SIL Open Font License 1.1 ([assets/fonts/OFL.txt](assets/fonts/OFL.txt))
- Phosphor icons (via `egui-phosphor`): MIT
