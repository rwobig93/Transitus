# Credential vault

Audience: end users who want to know how Transitus stores passwords and keys, and what works today

The vault is Transitus's encrypted store for passwords, SSH private keys with their passphrases, and references to key files. Sessions never hold a secret: a session only stores the id of a vault entry, and the secret is read when a connection needs it

## Status

Transitus opens the vault in the `vault` folder of its [data folder](settings.md#where-files-live) when one exists there, and you can unlock and lock it from the window. Not yet implemented in the window: creating a vault, choosing a master password or keyring, and adding, editing or deleting entries. No menu creates a vault yet, so without one:

- The **Credential** list in the session dialog is empty and says `No vault credentials are available to pick`
- Connections ask for passwords, key passphrases and PINs in a dialog each time. Nothing is saved
- Button bar variables `{vault:...}` and the scripting `vault` capability report that the vault is locked or not available
- Scheduled and headless runs have no vault. The unattended unlock for them is not yet implemented in the command line

SSH keys in `~/.ssh` and the SSH agent keep working as before, and are not part of the vault

## Unlocking

| Vault opened with | At start |
| --- | --- |
| A master password | The **Unlock the credential vault** dialog opens with the window. Type the master password and choose **Unlock** or press Enter |
| Your system keyring (Windows Credential Manager, Secret Service on Linux) | Unlocked without asking. If the keyring cannot give the key, the vault stays locked |

Choose **Skip** or press Escape to leave the vault locked. Connections then ask for their passwords as if there were no vault. The toolbar shows **Vault: locked** while the vault is locked; choose it to open the dialog again

A wrong password shows `Wrong password` with the number of failed attempts. There is no lockout, but from the fourth attempt on each attempt takes at least a second, also after closing and reopening the dialog. Unlocking with the right password resets the count

When a connection needs a stored credential while the vault is locked, the dialog opens first:

- An SSH session asks when it reads the credential: when it connects, when it reconnects and for a jump host that uses a stored credential. After **Unlock** it signs in with the stored credential; after **Skip** it asks for the password
- An RDP or VNC session asks when you connect it from the session tree, and connects once the dialog closes, with the stored password or, after **Skip**, asking for it

If several connections wait at once, one dialog answers all of them

If the vault cannot be opened, for example because `vault.toml` is damaged or comes from a newer version of Transitus, a message says why and Transitus runs without the vault. Nothing in the vault folder is changed or deleted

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

The vault locks in three ways:

| When | How |
| --- | --- |
| You choose **Lock vault** in the toolbar | At once |
| You have not used Transitus for a while | After the time set in **Settings**, **Credential vault**, **Lock after inactivity**: Never, 5, 15, 30 or 60 minutes, 15 by default ([settings](settings.md#settings-screen)). Keyboard, mouse and touch input in any Transitus window counts as use |
| The machine suspends | The app notices a suspend because its periodic check comes much later than scheduled (more than 15 seconds). Locking the screen without suspending (Win+L on Windows, a logind lock on Linux) is not detected |

Reading a credential is not use: connections, reconnects, scripts, button bars and the automation API reading from the vault do not delay the inactivity lock, so automated fetches cannot keep an unattended vault unlocked

Locking wipes the data key from memory. Connections that are already open keep running; the next one that needs a stored credential asks to unlock the vault again

## Files

The app's vault is the `vault` folder in the data folder (`data\vault` next to the program in portable mode). A vault is a folder with `vault.toml` (the vault id and one wrapped data key per slot, never the data key itself) and `entries/<id>.toml`, one encrypted entry per file with its own `.backups` folder. All changes are made under a lock shared by the window and the command line. While a rotation is unfinished, `vault.toml` also holds the new data key wrapped for every slot. Versions of Transitus from before rotation existed refuse to open a vault once a rotation has started, also after it finished. Entry files without a name read as before. Versions from before entry names existed refuse an entry file that has a name instead of reading it without the name, and fall back to the previous version of that entry if it has one, which they report as possibly outdated

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Password dialog although a credential is chosen | No vault exists, or the unlock was skipped | Type the password, or choose **Vault: locked** in the toolbar and unlock first; see [Unlocking](#unlocking) |
| `The vault is locked or not available` from a button or script | The vault is locked or does not exist | Choose **Vault: locked** in the toolbar and unlock it |
| `The credential vault could not be opened, so Transitus runs without it: ...` | `vault.toml` is unreadable or from a newer version | Restore the vault folder from a backup, or use the newer version |
| A keyring vault shows **Vault: locked** after start | The system keyring did not give the key (locked, not running, or the entry is gone) | Unlock the keyring and choose **Vault: locked**, then **Unlock** |
| **Unlock the credential vault** says the vault has no key slot this window can open | The vault only has the headless slot used by scheduled runs | Not yet fixable in the window |
| `A credential the button uses is not in the vault` | The `{vault:id}` id is unknown | Check the id |
