# Credential vault

Audience: end users who want to know how Transitus stores passwords and keys, and what works today

The vault is Transitus's encrypted store for passwords, SSH private keys with their passphrases, and references to key files. Sessions never hold a secret: a session only stores the id of a vault entry, and the secret is read when a connection needs it

## Status

The vault is built and tested as a library, but the app has no way to create or unlock one yet. Not yet implemented in the window: creating a vault, choosing a master password or keyring, unlocking it, and adding, editing or deleting entries. The app starts without a vault open, so today:

- The **Credential** list in the session dialog is empty and says `No vault credentials are available to pick`
- Connections ask for passwords, key passphrases and PINs in a dialog each time. Nothing is saved
- Button bar variables `{vault:...}` and the scripting `vault` capability report that the vault is locked or not available
- Scheduled and headless runs have no vault. The unattended unlock for them is not yet implemented in the command line

SSH keys in `~/.ssh` and the SSH agent keep working as before, and are not part of the vault

## How the vault protects secrets

| Aspect | What it does |
| --- | --- |
| Entry encryption | Every entry is encrypted with XChaCha20-Poly1305 under a random 256-bit data key. The file holds only a header, a nonce and ciphertext |
| Key wrapping | The data key is itself encrypted by a key-encryption key, from your master password or from your operating system's keyring (Windows Credential Manager, Secret Service on Linux). Changing the master password, or switching between password and keyring, only re-wraps the data key, so entries are not re-encrypted |
| Master password | Stretched with Argon2id using 64 MiB of memory, 3 passes and 1 lane. An empty password is refused, and there is no default key. The cost settings are stored with the vault and checked against upper bounds before use, so a tampered file cannot force an enormous derivation |
| Tamper detection | The header (algorithm, purpose, vault id, cost settings, salt, nonce) is authenticated with the ciphertext. Changing any of it makes decryption fail |
| Entry names | An entry can carry a name such as `prod bastion key` (up to 128 characters, no control characters, spaces at the ends removed). The name is encrypted under the same data key as the secret, in its own block of the entry file, so listing names never decrypts a secret and no name is stored in plain text. A name that cannot be read is shown as no name and does not affect the secret. The window does not show or edit names yet: pickers still list `Credential` plus the start of the id. The PuTTY and Remmina importers name the entries they create after the session or profile, and a native export carries names |
| Decrypt on demand | Unlocking decrypts only the data key. An entry is decrypted when a connection needs it, never all at once |
| Memory | Keys live in memory locked against swapping on a best-effort basis, and are wiped when the vault locks or the key is dropped. Decrypted secrets are redacted in logs and cannot be serialised |
| Unattended slot | A second key slot, held in the keyring of the account a scheduler runs as, lets headless runs open the vault without a prompt. It can be revoked on its own without touching your master password |
| Data key rotation | Replaces the data key: every entry is re-encrypted under a new one, wrapped again for every slot, and all entry backups and temporary files left by an interrupted save are deleted. It needs the password or keyring for every slot, so revoke a slot whose key source is gone first. An interrupted rotation loses nothing: the vault still opens with any slot, and running the rotation again finishes it. The app has no button for it yet |

### What it does not do

- The vault protects secrets at rest. While it is unlocked, its key is in the memory of the Transitus process, and a program running as your user may be able to read that memory
- Memory locking can fail without an error, for example when the operating system's limits are too low
- Changing the master password or revoking a slot does not change the data key. Anyone with an older copy of `vault.toml` and the old password or keyring entry can still decrypt the current entries until the data key is rotated
- A rotation cannot reach copies of the vault folder made before it, such as backups or synced copies. Each copy stays readable with the secrets that were valid when it was made, but only for the entries it holds itself
- Deleted files can remain readable on SSDs and copy-on-write file systems
- Secrets typed into a dialog and sent to a host are not stored by the vault. A session transcript, if you turn logging on, is not redacted

## Locking

The vault locks when the machine suspends. The app notices a suspend because its periodic check comes much later than scheduled (more than 15 seconds), and locks the vault when that happens. Locking the screen without suspending (Win+L on Windows, a logind lock on Linux) is not detected. The vault library can also lock after a period of inactivity, but the app does not use an idle timeout yet. A vault operation such as a script fetching a credential does not count as activity, so automated fetches cannot keep an unattended vault unlocked

## Files

A vault is a folder with `vault.toml` (the vault id and one wrapped data key per slot, never the data key itself) and `entries/<id>.toml`, one encrypted entry per file with its own `.backups` folder. All changes are made under a lock shared by the window and the command line. While a rotation is unfinished, `vault.toml` also holds the new data key wrapped for every slot. Versions of Transitus from before rotation existed refuse to open a vault once a rotation has started, also after it finished. Entry files without a name read as before. Versions from before entry names existed refuse an entry file that has a name instead of reading it without the name, and fall back to the previous version of that entry if it has one, which they report as possibly outdated

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Password dialog although a credential is chosen | No vault is open in this version | Type the password; see [Status](#status) |
| `The vault is locked or not available` from a button | The vault is not open | Not yet implemented, see [Status](#status) |
| `A credential the button uses is not in the vault` | The `{vault:id}` id is unknown | Check the id |
