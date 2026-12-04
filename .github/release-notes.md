KeyVault @VERSION@: an offline, encrypted vault for API keys and tokens, with notes on where each key is used and where to renew it.

![KeyVault](https://raw.githubusercontent.com/thirawat27/KeyVault/v@VERSION@/docs/screenshots/list.png)

## Download

| System | File |
| --- | --- |
| Windows 10/11, installer | `keyvault-@VERSION@-x86_64.msi` |
| Windows, portable | `keyvault-@VERSION@-windows-x86_64.exe` |
| macOS 11+ (Apple silicon and Intel) | `KeyVault-@VERSION@-macos-universal.zip` (not notarized: the first time, right-click **KeyVault.app** → **Open**) |
| Linux x86_64 | `keyvault-@VERSION@-linux-x86_64.tar.gz` |

`keyvault-@VERSION@-macos-universal` and `keyvault-@VERSION@-linux-x86_64` are the bare program files the built-in updater uses.
Every file has an Ed25519 `.sig` checked by the updater, and `SHA256SUMS.txt` lists the checksums:

```
sha256sum -c SHA256SUMS.txt --ignore-missing
```

## New in 1.0

- Redesigned interface: consistent buttons, fields and dropdowns, a sidebar with counts, summary tiles, and layouts that adapt to narrow windows and scale up in large ones.
- Expiry calendar with month and year jumps, a month and year grid, and quick choices (+30 days to +1 year, Never).
- Less typing: pick a known service to fill in the name, kind and links; a pasted value is recognised by how it starts; existing tags are one click away.
- Shortcuts: Ctrl+F search, Ctrl+N add, Ctrl+S save, Esc cancel, Ctrl+L lock.
- Smooth fades and hover transitions, and quiet sound cues for copy, unlock, lock, save and delete (can be turned off in Settings).

## Highlights

- Every field is encrypted (Argon2id + XChaCha20-Poly1305): values, details, attachment names and contents.
- Tamper detection: deleted, added or rolled-back rows and changed settings are reported after unlock.
- Changing the master password re-encrypts the vault under a new key; restoring a backup keeps your own password.
- Copy skips clipboard history and clears itself after 30 seconds.
- Opt-in, signed updates from this repository only. No telemetry, no sync, no account.
- Thai and English.

**If you forget the master password, the data cannot be recovered.** Keep a backup somewhere other than this computer.

See the [README](https://github.com/thirawat27/KeyVault#readme) for the threat model and how it was tested.
