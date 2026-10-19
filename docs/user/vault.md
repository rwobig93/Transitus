# Credential vault

Audience: end users who want to create a vault, keep passwords and keys in it, and know how it protects them

The vault is Transitus's encrypted store for passwords, SSH private keys with their passphrases, and references to key files. Sessions never hold a secret: a session only stores the id of a vault entry, and the secret is read when a connection needs it

## Create a vault

Transitus uses the vault in the `vault` folder of its [data folder](settings.md#where-files-live). Without one, connections ask for passwords, key passphrases and PINs each time and nothing is saved

1. Choose **Create vault** (the shield with a plus at the right end of the toolbar; each toolbar icon shows its name when you hover it or Tab to it)
2. Choose how the vault opens:
   - **With a master password**: type it twice. It needs at least 12 characters, and the line under the fields counts them. Nothing opens the vault without this password, and it cannot be recovered
   - **With the system keyring**: the vault's key is kept in Windows Credential Manager or the Secret Service on Linux, and the vault opens without a password whenever you are signed in. If the keyring cannot keep the key, a message says why and the dialog switches to a master password
3. Choose **Create**. Deriving the key from a password takes a moment

The new vault is unlocked. The credential manager and the session dialog's **Credential** list use it at once. Connections, button bars and scripts were set up when Transitus started, so they use the new vault after you restart Transitus; until then they ask for passwords as before

**Show** displays the typed passwords for 20 seconds, until you turn it off, or until you choose **Create**. If the `vault` folder already holds a vault, or the entries of one whose `vault.toml` is gone, the dialog says so and creates nothing: Transitus never replaces a vault

SSH keys in `~/.ssh` and the SSH agent keep working as before, and are not part of the vault. Scheduled and headless runs have no vault: their unattended unlock is not yet implemented in the command line

## Manage credentials

Choose **Credentials** (the key icon) in the toolbar while the vault is unlocked, or **Manage credentials...** under the **Credential** list in the session dialog (which asks you to unlock the vault first when it is locked). The list shows each entry by its name, followed by its username in brackets when it has one, for example `prod bastion (deploy)`

The manager opens in a window of its own, centered over the main window and opening at the size you last gave it; choosing it again brings that window forward. New, Edit and Rename show their form in the same window, and the discard and delete questions appear over it. The window's close button closes the manager, asking first if a form holds typed text

| Action | What it does |
| --- | --- |
| **New** | Adds an entry. Give it a name, optionally the **Username** to sign in with, and choose its kind: **Password**, **SSH key** or **Key file reference**. A session using the entry signs in with its username: SSH skips the user name prompt, RDP connects without a connect dialog (the dialog opens, filled in, only when the credential has no password) and VNC uses it when the session has no username of its own (see [User name](sessions.md#user-name)). A name typed at connect is never saved to the entry |
| **Edit** | Changes the selected entry's name, username or secret. Empty the **Username** field to remove the username. The stored secret is never shown: leave a secret field empty to keep it, or type a new one to replace it |
| **Rename** | Changes only the name |
| **Delete** | Asks first, naming the entry and what still uses it: saved sessions (as their credential, their proxy's or the SOCKS login of one of their dynamic forwards), the default proxy, button bars (`{vault:...}` or `{vault-user:...}` in a button) and library scripts (a `vault` permission). A place Transitus could not read is named as not checked, never counted as unused. Those keep pointing at the entry and no longer find it. Deleting removes the entry's temporary files, its backups and then its file, so a failed delete leaves the entry in the list to try again |
| **Lock vault** | Closes the manager window and locks the vault |

| Kind | What you give |
| --- | --- |
| Password | The password, typed into a masked field |
| SSH key | The private key, with **Paste from clipboard** after copying the whole key text, or the full path of the key file in **Or read from file** (read when you save; a regular file of at most 256 KiB). OpenSSH, PuTTY and PEM keys are accepted. Add the key's passphrase if it has one. To change the passphrase of a stored key, give the key again |
| Key file reference | The full path of a key file. The path is not secret and is shown when you edit the entry |

A [button bar](button-bars.md) button can type a Password entry's password and, with `{vault-user:...}`, its username into a session. Pick the entry in the button editor instead of typing its id; a locked vault is then unlocked when the button is clicked

**Show** displays typed passwords and passphrases for 20 seconds. Escape leaves a form, asking first if you typed something. A save that fails changes nothing and keeps what you typed, and the vault locking closes the manager window and discards what was typed

![The credentials manager listing three credentials by name and user, with New, Edit, Rename, Delete, Lock vault and Close buttons](../assets/screenshots/credentials.png)

## Unlocking

| Vault opened with | At start |
| --- | --- |
| A master password | The **Unlock the credential vault** dialog opens with the window. Type the master password and choose **Unlock** or press Enter |
| Your system keyring (Windows Credential Manager, Secret Service on Linux) | Unlocked without asking. If the keyring cannot give the key, the vault stays locked |

Choose **Skip** or press Escape to leave the vault locked. Connections then ask for their passwords as if there were no vault. The toolbar shows a closed lock, named **Vault: locked**, while the vault is locked; choose it to open the dialog again. While the vault is unlocked the lock beside the key is open and locks the vault (**Lock vault**)

A wrong password shows `Wrong password` with the number of failed attempts. There is no lockout, but from the fourth attempt on each attempt takes at least a second, also after closing and reopening the dialog. Unlocking with the right password resets the count

When a connection needs a stored credential while the vault is locked, the dialog opens first:

- An SSH session asks when it reads the credential: when it connects, when it reconnects and for a jump host that uses a stored credential. After **Unlock** it signs in with the stored credential, which also decides the sign-in method (see [Authentication](sessions.md#authentication)); after **Skip** it signs in as if no credential were chosen, with the session's **Authentication** method first, and asks for the password when it needs one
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
| Entry names | An entry can carry a name such as `prod bastion key` (up to 128 characters, no control characters, spaces at the ends removed). The name is encrypted under the same data key as the secret, in its own block of the entry file, so listing names never decrypts a secret and no name is stored in plain text. A name that cannot be read is shown as no name and does not affect the secret. While the vault is unlocked, the credential manager and the session dialog list entries by name; while it is locked, and for an entry without a name, they show `Credential` plus the start of the id. Characters that would reorder or hide text are left out when a name is shown. The PuTTY and Remmina importers name the entries they create after the session or profile, and a native export carries names |
| Entry usernames | An entry can also carry a username (up to 256 characters, no control characters, spaces at the ends removed), for any kind of entry. It is encrypted like the name, in a block of its own, so listing entries or reading the username never decrypts a secret and no username is stored in plain text. A username that cannot be read is treated as none and does not affect the secret. While the vault is unlocked, the credential manager and the session dialog show it in brackets after the name. A native export carries usernames. The importers do not set usernames on the entries they create |
| Decrypt on demand | Unlocking decrypts only the data key. An entry is decrypted when a connection needs it, never all at once |
| Memory | Keys live in memory locked against swapping on a best-effort basis, and are wiped when the vault locks or the key is dropped. Decrypted secrets are redacted in logs and cannot be serialised |
| Unattended slot | Not available yet, planned. A second key slot, held in the keyring of the account a scheduler runs as, lets headless runs open the vault without a prompt. It can be revoked on its own without touching your master password |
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
| You choose **Lock vault** in the toolbar or the credential manager | At once |
| You have not used Transitus for a while | After the time set in **Settings**, **Credential vault**, **Vault idle lock**: Never, 5, 15, 30 minutes, 1 hour, 2, 4, 8, 12 hours, 1, 2, 3 or 7 days, 15 minutes by default ([settings](settings.md#settings-window)). Keyboard, mouse and touch input in any Transitus window counts as use |
| The machine suspends | The app notices a suspend because its periodic check comes much later than scheduled (more than 15 seconds). Locking the screen without suspending (Win+L on Windows, a logind lock on Linux) is not detected |

Locking the screen does not lock the vault; lock it yourself or rely on the idle lock

Reading a credential is not use: connections, reconnects, scripts, button bars and the automation API reading from the vault do not delay the inactivity lock, so automated fetches cannot keep an unattended vault unlocked

Locking wipes the data key from memory. Connections that are already open keep running; the next one that needs a stored credential asks to unlock the vault again

## Files

The app's vault is the `vault` folder in the data folder (`data\vault` next to the program in portable mode). A vault is a folder with `vault.toml` (the vault id and one wrapped data key per slot, never the data key itself) and `entries/<id>.toml`, one encrypted entry per file with its own `.backups` folder. All changes are made under a lock shared by the window and the command line. While a rotation is unfinished, `vault.toml` also holds the new data key wrapped for every slot. Versions of Transitus from before rotation existed refuse to open a vault once a rotation has started, also after it finished. Entry files without a name read as before. Versions from before entry names existed refuse an entry file that has a name instead of reading it without the name, and fall back to the previous version of that entry if it has one, which they report as possibly outdated. Entry files without a username read as before, and versions from before entry usernames existed refuse an entry file that has a username in the same way

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Password dialog although a credential is chosen | No vault exists, the unlock was skipped, or the vault was created after Transitus started | Type the password, or choose **Vault: locked** in the toolbar and unlock first; see [Unlocking](#unlocking). After creating a vault, restart Transitus |
| **Create vault** says the folder already holds a vault | `vault.toml` or entry files are in the `vault` folder, for example a vault Transitus could not open | Restore the vault, or move the folder away by hand to start over |
| `That is not a private key Transitus can read` | The pasted text or file is not an OpenSSH, PuTTY or PEM private key, for example a public key | Copy the private key file's whole text, or give the private key file's path |
| `The vault is locked or not available` from a button or script | The vault is locked or does not exist, or you skipped the unlock a button asked for | Choose **Vault: locked** in the toolbar and unlock it, then click again. A button asks to unlock by itself; a script that clicks a button does not |
| `The credential vault could not be opened, so Transitus runs without it: ...` | `vault.toml` is unreadable or from a newer version | Restore the vault folder from a backup, or use the newer version |
| A keyring vault shows **Vault: locked** after start | The system keyring did not give the key (locked, not running, or the entry is gone) | Unlock the keyring and choose **Vault: locked**, then **Unlock** |
| **Unlock the credential vault** says the vault has no key slot this window can open | The vault only has the headless slot used by scheduled runs | Not yet fixable in the window |
| `A credential the button uses is not in the vault` | The `{vault:id}` or `{vault-user:id}` id is unknown | Pick the credential again in the button bar editor |
| `A credential the button uses has no username` | A `{vault-user:id}` names a credential without a username | Add a **Username** to the credential |
