# Credential vault

Audience: users

The vault is Transitus's encrypted store for passwords, SSH private keys with their passphrases, and references to key files. Sessions never hold a secret: a session only stores the id of a vault entry, and the secret is read when a connection needs it

## Create a vault

Transitus uses the vault in the `vault` folder of its [data folder](settings.md#where-files-live). Without one, connections ask for passwords, key passphrases and PINs each time and nothing is saved

1. Choose **Create vault** (the shield with a plus at the right end of the toolbar; each toolbar icon shows its name when you hover it or Tab to it)
2. Choose how the vault opens:
   - **With a master password**: type it twice. It needs at least 12 characters, and the line under the fields counts them. Nothing opens the vault without this password, and it cannot be recovered
   - **With the system keyring**: the vault's key is kept in Windows Credential Manager or the Secret Service on Linux, and the vault opens without a password whenever you are signed in. On Windows the key stays on this computer and does not roam with your Windows profile to other computers. If the keyring cannot keep the key, a message says why and the dialog switches to a master password
3. Choose **Create**. Deriving the key from a password takes a moment

The new vault is unlocked and in use at once: the credential manager, the session dialog's **Credential** list, new connections, button bars and scripts all read it without a restart. Connections that are already open keep the sign-in they started with

Hold **Show** to display the typed passwords (up to 20 seconds). If the `vault` folder already holds a vault, or the entries of one whose `vault.toml` is gone, the dialog says so and creates nothing: Transitus never replaces a vault

SSH keys in `~/.ssh` and the SSH agent keep working as before, and are not part of the vault. Scheduled and headless runs of `transitus-cli` open the vault only when [unattended unlock](#unattended-unlock) is turned on for the account they run as

## Manage credentials

Choose **Credentials** (the key icon) in the toolbar while the vault is unlocked, or **Manage credentials...** under the **Credential** list in the session dialog (which asks you to unlock the vault first when it is locked). The list shows each entry by its name, followed by its username in brackets when it has one, for example `prod bastion (deploy)`

The manager opens in a window of its own, centered over the main window and opening at the size you last gave it; choosing it again brings that window forward. It has three tabs under the title: **Credentials**, described here, [**Script secrets**](#script-secrets) and [**Sources**](#credential-sources). New, Edit and Rename show their form in the same window, and the discard and delete questions appear over it. Switching tabs with a form that holds typed text asks first, like leaving the form. The window's close button closes the manager, asking first if a form holds typed text

Each list has a search box above it, focused with Ctrl+F: type words to show only the rows that contain all of them. Credentials match on name, user, tag and source, sources on name, kind and path, and script secrets on name and allowed script; a stored secret value is never searched. **Clear** shows every row again. A selected row that the search hides is deselected, and each tab keeps its own search while you switch tabs

| Action | What it does |
| --- | --- |
| **New** | Adds an entry. Give it a name, optionally the **Username** to sign in with, and choose its kind: **Password**, **SSH key** or **Key file reference**. A session using the entry signs in with its username: SSH skips the user name prompt, RDP connects without a connect dialog (the dialog opens, filled in, only when the credential has no password) and VNC uses it when the session has no username of its own (see [User name](ssh-authentication.md#user-name)). A name typed at connect is never saved to the entry |
| **Edit** | Changes the selected entry's name, username or secret. Empty the **Username** field to remove the username. The stored secret is never shown: leave a secret field empty to keep it, or type a new one to replace it |
| **Rename** | Changes only the name |
| **Delete** | Asks first, naming the entry and what still uses it: saved sessions (as their credential, their proxy's or the SOCKS login of one of their dynamic forwards), protocol profiles (as their credential, hop or forward credential), the default proxy, the administrator's proxy, button bars (`{vault:...}` or `{vault-user:...}` in a button) and library scripts (a `vault` permission). A place Transitus could not read is named as not checked, never counted as unused. Those keep pointing at the entry and no longer find it. Deleting removes the entry's temporary files, its backups and then its file, so a failed delete leaves the entry in the list to try again |
| **Lock vault** | Closes the manager window and locks the vault |
| **Turn off** | In the status row under the buttons, shown only while [unattended unlock](#unattended-unlock) is on for this vault. The row reads `Unattended unlock: On` and says that scheduled runs of the account that turned it on can open the vault without the master password. **Turn off** asks first, with **Keep** as the safe answer (Escape keeps it too), then removes the unattended key slot and this account's key from its keyring, and the row reads `Off`. Your master password and the entries are not touched. When it is off the row says so and how to turn it on, without a button; when the key slots cannot be read it reads `unknown` |
| **Change master password** | Under the status row, shown only when the vault opens with a master password. Opens a form for the **Current password**, the **New password** and the new password again; the line under the fields says what still keeps **Save** off (the new password needs at least 12 characters, must be typed twice the same and must differ from the current one). Saving re-wraps the data key under the new password, so no entry is re-encrypted, and the old password stops opening the vault. A wrong current password changes nothing and the form stays as typed. The key derivation takes a few seconds, shown as `Changing the password...`. Connects, scripts and the rest of the window keep working meanwhile, and closing the credential manager asks first. If [unattended unlock](#unattended-unlock) was on it is turned off by the change and this account's key for it is removed from its keyring; the account that turned it on must remove its own with `transitus-cli vault unattended disable --vault-id ID`. Changing between a master password and the keyring is not offered here |
| **Rotate data key** | Next to **Change master password**. Replaces the data key, see the Data key rotation row under [How the vault protects secrets](#how-the-vault-protects-secrets). It asks first, with **Keep** as the safe answer, and says that copies of the vault folder made earlier keep working for what they hold. A vault that opens with a master password asks for it in the question (it is not remembered), one that opens with the keyring needs nothing. The question shows `Rotating the data key...` while it works, which can take a while: everything else that uses the vault (connects, script secrets) waits until it is done, and closing the window meanwhile asks first and does not stop it. Until then credential lists show short ids in place of names, and a closed credential manager does not open again: a notice says that the key is being rotated. A wrong password changes nothing. While [unattended unlock](#unattended-unlock) is on the question only explains that its key lives in another account's keyring and offers **Turn off unattended unlock**; rotate after that, then turn it on again with `transitus-cli`. A rotation that stopped half-way (a failed entry, a shutdown) shows `A data key rotation was left unfinished` with **Finish rotation** in place of the button, and the failure text says that rotating again continues where it stopped |

| Kind | What you give |
| --- | --- |
| Password | The password, typed into a masked field |
| SSH key | The private key, with the full path of the key file in **Or read from file** (read when you save; a regular file of at most 256 KiB), or with **Paste from clipboard** after copying the whole key text. Transitus empties the clipboard after the paste when it still holds the key, but a clipboard history such as Win+V may keep a copy, so prefer the file. OpenSSH, PuTTY and PEM keys are accepted. Add the key's passphrase if it has one. To change the passphrase of a stored key, give the key again |
| Key file reference | The full path of a key file, or a path that starts with `~` for your home folder (for example `~/.ssh/id_ed25519`), which is expanded each time the key is read. The path is not secret and is shown when you edit the entry |

### Credentials applied by tag

The **New** and **Edit** form has three tabs, **Details**, **Custom fields** and **Tags**. A saved session that carries one of the credential's tags and has no credential of its own (the **Credential** row is not set) signs in with that credential. This comes before a credential its protocol profile gives, and it works for every protocol that signs in, also for a session used as a jump host

- A session's own credential, and **None** on the session, always win: **None** never picks up a tag credential
- Tags match exactly, with case: the tag `Core` on a credential does not apply to a session tagged `core`
- When several credentials carry one of the session's tags, the first by name is used, and the **Credential** row of the session says which ones were passed over. The row names the tag, for example `Inherited: lab key (from tag lab)`
- A credential applied by tag counts as inherited: it is only sent where the server is checked first, see [Inherited credentials](sessions.md#inherited-credentials)
- **Delete** also counts the saved sessions that sign in with the entry through a tag
- A script with the `credentials:write` scope can set and clear the tags of the entries it may assign, never a password, key, name or user name, see [Tag a vault entry](scripting-api.md#tag-a-vault-entry)
- An entry's **Scripts** page limits which scripts read the entry, tag it, type it with a button or make it the login of a session, profile or port forward, see [Scripts that assign credentials](scripting-capabilities.md#scripts-that-assign-credentials)
- Tags are encrypted with the entry like its name. Transitus reads them when the vault unlocks and keeps them in memory, never on disk, until it closes, so they still apply while the vault is locked again. Before the first unlock after Transitus starts it cannot know them: connecting a tagged session that has no credential of its own asks to unlock the vault once, and a session restored at start waits for the unlock. If you skip the unlock the session connects as it would without the tag. A script run, a trigger or the local API never asks, so it does not connect such a session, nor one that uses it as its jump host, until the vault was unlocked once; Telnet and serial sessions are not affected
- When there is a vault that Transitus cannot open, because it is damaged or a newer version wrote it, a tagged session that has no credential of its own does not connect, and neither does a session that uses one as its jump host: Transitus cannot know which login it should use and does not pick another. Give the session a credential of its own or **None**, use **One-time connect with...** and type a credential, or restore or update and start Transitus again. Telnet and serial sessions are not affected
- An entry with tags is saved in a newer file format that older versions of Transitus refuse to read instead of dropping its tags; an entry without tags is saved as before. A [native export](import-export.md) with credentials carries the tags, and importing it brings them back

### Host and custom fields

An entry can also hold a host and a list of custom fields, each a name and a text value. They describe the entry and are not secret: never put a password or key in them. They can feed script parameters

- Edit the host in the **Host** row under **Username** on the **Details** tab, and the fields on the **Custom fields** tab: **Add field** adds a name and value row and **Remove** deletes one. A row left empty is ignored when you save; a name that is empty, used twice or too long, or a host that is too long, shows a message and **Save** writes nothing
- A credential [added from a source](#add-a-credential-from-a-source) takes the item's host. When you edit such a link, the host the source reports shows in the empty **Host** row as grey text, and its fields are listed on the **Custom fields** tab as `From the source: name = value` unless the link has a field of the same name. Only what you type is stored with the link, and it wins over the source's value of the same host or field name

- Both are encrypted with the entry like its name and user name, and are read without opening the secret
- A host has at most 255 characters and no control characters
- An entry has at most 64 custom fields. A name has at most 128 characters and no control characters, and two fields of one entry cannot have the same name, with or without capitals. A value has at most 4,096 characters and may hold tabs and line breaks but no other control characters. The fields keep their order
- Changing the name, user name, tags or secret of an entry keeps its host and fields, and a [data key rotation](#how-the-vault-protects-secrets) encrypts them again with the rest of the entry
- A [native export](import-export.md) with credentials carries them, and importing it brings them back. Such a file is refused by older versions of Transitus instead of being imported without them
- An entry with a host or custom fields is saved in a newer file format that older versions of Transitus refuse to read; an entry without them is saved as before, so older versions still read it

A [button bar](button-bars.md) button can type a Password entry's password and, with `{vault-user:...}`, its username into a session. Pick the entry in the button editor instead of typing its id; a locked vault is then unlocked when the button is clicked

Hold **Show** to display typed passwords and passphrases (up to 20 seconds). Escape leaves a form, asking first if you typed something. A save that fails changes nothing and keeps what you typed, and the vault locking closes the manager window and discards what was typed

![The credentials manager listing three credentials by name and user, under the Credentials and Script secrets tabs, with New, Edit, Rename, Delete, Lock vault and Close buttons and, under them, the Unattended unlock status row reading Off with the command that turns it on and the Change master password and Rotate data key buttons](../assets/screenshots/credentials.png)

## Script secrets

A [script secret](scripting.md#script-secrets) is a named value, such as the API token of an inventory system, that scripts read with `secrets.get`. It is kept in the vault apart from the credentials: the **Credentials** tab and the session dialog's **Credential** list never show one, and no session can sign in with one. Open the **Script secrets** tab of the credential manager (the vault must be unlocked, so the manager asks you to unlock it first). The list shows each secret by its name with how many scripts it allows, `no scripts allowed` standing out because no script can read such a secret. A note under the list says that a script reads a secret only when its manifest lists the secret's name and the script is on the secret's allowed list

![The Script secrets tab listing three script secrets by name with the number of scripts each allows, one reading no scripts allowed](../assets/screenshots/script-secrets.png)

| Action | What it does |
| --- | --- |
| **New** | Adds a secret. Give it a **Name** and a **Value**, and the scripts allowed to read it. The name has lowercase letters, digits, `.`, `_` and `-`, starts with a letter or digit and has at most 64 characters; the form says so under the field while the name does not fit. A name another secret has is refused, and so is a vault that holds the most secrets it can (256) |
| **Edit** | Changes the value or the allowed scripts of the selected secret. The stored value is never shown: leave **New value** empty to keep it, or type a new one to replace it. Saving with nothing typed and the allowed scripts unchanged writes nothing. The name is changed with **Rename** |
| **Rename** | Changes only the name. Scripts and button arguments that use the old name stop finding the secret; the allowed scripts stay with it |
| **Delete** | Asks first, with **Keep** as the safe answer. Scripts that read the secret fail until a secret with that name is stored again |

Hold **Show** to display the typed value (up to 20 seconds), like for a password. Escape leaves a form, asking first if you typed something, and a save that fails (for example because another process changed the same secret) changes nothing and keeps what you typed

### Allowed scripts

Each secret has its own list of allowed scripts, edited in its form. A script outside the list is refused, even when its manifest names the secret. Each entry names a script the way Transitus names the script file it runs (see [The script's identity](scripting.md#the-scripts-identity)): its path below your script folder (`network/netbox_sync.py`), `builtin:` and its path for a [built-in script](builtin-scripts.md), or `file:` and the full path for any other file

- **Add from library**: type part of a script's name and choose it from the list, which offers the library and, while they are turned on, the built-in scripts, minus those already listed. Enter adds the first match. The field says the library is not available when there is no script library
- **Add by path**: type the full path of a script file, or choose **Browse...**, then **Add** (or Enter). The path must be a file that exists. A file inside your script folder or the built-in scripts folder is listed under that identity, any other file as `file:` with its full path. A script that is already listed is not added twice
- **Remove**: drops the entry. Nothing is written until you choose **Save**
- A secret allows at most 64 scripts
- An entry whose script is no longer there reads `not found - renamed, moved or turned off?`: a renamed or moved script has a new identity and is refused until you add it again, and a built-in script that is turned off is not found by the list. Remove such entries when the script is gone
- A script can create a secret and put itself on its list with `secrets.set`, and cannot change the list afterwards. When you type a new value for an existing secret, the list is headed **These scripts will be able to read the new value**, so check it before saving
- A script's **Properties** window can also add that script to the list of a secret that one of its `secret` parameters is bound to, after asking, and adds nothing else (see [Bind a secret parameter to a script secret](scripting.md#bind-a-secret-parameter-to-a-script-secret))

Scripts can use script secrets only when they are not forbidden: an administrator can turn script secrets off with the `ForbidScriptSecrets` policy ([policy reference](../admin/policy-reference.md)). The tab still works then and says `Scripts may not read script secrets on this computer`. A script secret is read in the window while the vault is unlocked; when it is locked the window asks you to unlock it, and a headless `transitus-cli` run needs [unattended unlock](#unattended-unlock). The manifest `secrets` key and the scopes are described in [Script secrets](scripting.md#script-secrets). Script secrets are not part of an export

## Credential sources

A credential source lets sessions, button bars and scripts use passwords that stay in a KeePass database or a Bitwarden account. Transitus keeps a link in the vault and reads the secret from the source each time it is used. Sources are read-only: Transitus never changes a database or an account

Prerequisites: the vault is created and unlocked. For KeePass, a KDBX file (KDB, KDBX3 and KDBX4 open, up to 64 MiB) and its password or key file. For Bitwarden, the [Bitwarden CLI](https://bitwarden.com/help/cli/) (`bw`) installed and a Bitwarden account. The CLI release 2026.4.0 is refused: update it

### Add a KeePass source

1. In the credential manager, open the **Sources** tab and choose **New**
2. Under **Kind**, choose **KeePass database**
3. Give the source a **Name**, the full path of the `.kdbx` file under **Database** (or **Browse...**) and, if the database uses one, its **Key file**
4. Under **Unlock**, choose **Ask me for the password**, or **Use a password stored in the vault** and pick that vault entry (see [How a source is unlocked](#how-a-source-is-unlocked))
5. Choose **Save**. The source shows `Locked` in the list

### Add a Bitwarden source

1. In the **Sources** tab, choose **New** and under **Kind** choose **Bitwarden CLI**
2. Give the source a **Name**. Under **bw program**, leave the field empty to use `bw` from your `PATH`, or choose the file. The tab shows which `bw` it found and its version. An administrator can pin the program, then it cannot be changed here
3. Leave **bw data** on **Its own folder (recommended)**. `bw` then keeps this source's sign-in and unlocked state in a folder of its own inside the Transitus data folder, so locking the source never locks the `bw` sessions you use in your own terminals. **The bw default folder** shares the folder of your own `bw`, and locking the source then locks those sessions too; the form warns about it. **A folder I choose** uses a folder you name
4. Choose **Unlock** as for KeePass, then **Save**
5. Sign in once. The form shows a `bw login` command for the source's data folder once it knows the `bw` program. Choose **Copy command**, paste it in a terminal and sign in. The command sets the data folder for that one run, so it signs in the folder Transitus uses and not your own `bw`

   ```bash
   BITWARDENCLI_APPDATA_DIR='/home/me/.local/share/Transitus/credential-sources/6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10/bitwarden-cli' '/usr/bin/bw' login
   ```

   With **The bw default folder**, run `bw login` in your own terminal. Use `bw config server` first when you use a self-hosted server. Transitus signs in nothing itself: it only unlocks, reads and locks

A source that shows `Unavailable: sign in with bw login first` has no sign-in in its data folder yet

### How a source is unlocked

| Unlock | What happens |
| --- | --- |
| **Ask me for the password** | When a connection needs a credential from a locked source, **Unlock a credential source** opens and asks for the master password (for KeePass, empty when the key file alone opens the database). **Skip** or **Enter credentials instead** leaves it locked, and the connection asks for its own login, used once. You can also choose **Unlock source** in the Sources tab |
| **Use a password stored in the vault** | Transitus reads the password from the named Password entry of the vault when the source is used, so reconnects, button bars and [scripts](scripting.md#linked-credentials-in-scripts) can unlock it without you. The entry must be a stored password, not a linked credential |

### Add a credential from a source

1. In the **Credentials** tab, choose **Add from source...**
2. Choose the **Source**. It has to be unlocked: choose **Unlock** in the dialog or **Unlock source** in the Sources tab first, or the dialog says `The source is locked. Unlock it, then search again`
3. Type part of the item's title under **Search** and choose **Search**. The list shows up to 50 items with their user names
4. Choose the item, then **Add**

The new credential is listed with a badge, for example `prod db [KeePass]`, and every place that takes a credential accepts it: the session **Credential** list, protocol profiles, tags, button bars and scripts. Only Bitwarden items of the Login kind can be added; a KeePass entry without a password cannot be read. Its **Secret** field reads `Read from KeePass when used` and cannot be edited: change the secret in KeePass or Bitwarden. **Rename**, **Delete** and the user name and tags work like for any credential. **Delete** removes the link only, never the item in the source. Deleting a source asks first and says how many credentials link to it; they cannot be read until the source is added again

### What a link stores

A link keeps these in the vault, encrypted like any entry: the name (the item's title), the user name copied when you added it, tags, the id of the source and the id of the item in it, and optionally a host and custom fields of its own. It never keeps the password or any other field of the item, and Transitus keeps no copy of a secret it read from a source. The user name is a copy: a later change of it in the source is not picked up. The source's own settings (paths, `bw` program, unlock mode) are in `credential-sources.toml` in the config folder, and hold no secret. A vault that holds a link is refused by older versions of Transitus

A link also reports a host and custom fields that Transitus reads from the source each time the entry is used, without storing them. A host or field set on the link itself wins: the host as a whole, a field by its name. What the source supplies:

| Source | Host | Custom fields |
| --- | --- | --- |
| KeePass | The URL | Every custom string field except the title, user name, password, URL, notes and `otp` |
| Bitwarden | The first web address (URI) of the login | The custom fields of type Text |

Protected KeePass fields and Bitwarden hidden, boolean and linked fields are never read. A host or field that breaks the entry limits, such as an over-long value, is skipped


### Locking and sources

Sources lock exactly when the vault locks, by any of the ways in [Locking](#locking), and the vault's **Lock vault on screen lock or sleep** setting decides for sources too. Locking drops what Transitus holds of a source: for KeePass the opened database and the key, for Bitwarden the session key, and `bw lock` runs for the source's data folder. Connections that are already open keep running. Unlocking the vault does not unlock sources; they unlock when a credential needs them

While a KeePass source is unlocked, Transitus keeps its opened database in memory, because the file is encrypted as a whole. This is the same exposure as holding the password, which opens the file anyway. See the [security model](../dev/security-model.md#external-credential-sources) for what else is not protected

If the file changes while the source is unlocked, for example KeePassXC saves it, Transitus reads it again

### Import and export

A [native export](import-export.md) carries a link as the item's name, user name, tags and ids, and the settings of the sources the links use (name, kind, file paths and the `bw` program), never a password or how a source is unlocked. An export never asks a source for a secret, so it also works while a source is locked. Such a file is a newer format that older versions refuse

An import adds the sources it does not have yet and leaves a source with the same id as it is. Nothing is unlocked or contacted. Each added source is set to **Ask me for the password** and may show `Unavailable` until you point it at the database or `bw` on this computer under **Edit**, and, for Bitwarden, sign in. A source whose paths are not valid on this system is reported and left out, and its links stay and fail until you add the source again. Imports from PuTTY, SecureCRT, Remmina and OpenSSH config are not affected

### Administrator policy

An administrator can turn off KeePass sources, Bitwarden sources, pin the `bw` program and forbid unattended source unlocks. A credential that links to a source the policy blocks fails and shows `blocked by policy`. See the [policy reference](../admin/policy-reference.md)

## Unlocking

| Vault opened with | At start |
| --- | --- |
| A master password | The **Unlock the credential vault** dialog opens with the window. Type the master password and choose **Unlock** or press Enter |
| Your system keyring (Windows Credential Manager, Secret Service on Linux) | Unlocked without asking. If the keyring cannot give the key, the vault stays locked |

In the dialog that opens at start or from the toolbar, choose **Skip** or press Escape to leave the vault locked. Connections then ask for their passwords as if there were no vault. The toolbar shows a closed lock, named **Vault: locked**, while the vault is locked; choose it to open the dialog again. While the vault is unlocked the lock beside the key is open and locks the vault (**Lock vault**)

A wrong password shows `Wrong password` with the number of failed attempts. There is no lockout, but from the fourth attempt on each attempt takes at least a second, also after closing and reopening the dialog. Unlocking with the right password resets the count

When a connection needs a stored credential while the vault is locked, the dialog opens first. In this dialog the button that leaves the vault locked reads **Enter credentials instead** (Escape does the same): the vault stays locked and the connection asks for its own login, which is used for that connection only:

- An SSH session asks when it reads the credential: when it connects, when it reconnects and for a jump host that uses a stored credential. After **Unlock** it signs in with the stored credential, which also decides the sign-in method (see [Authentication](ssh-authentication.md#authentication)); after **Enter credentials instead** it signs in as if no credential were chosen, with the session's **Authentication** method first, and asks for the password when it needs one
- An RDP or VNC session asks when you connect it from the session tree, when you reconnect it from its bar, its tab menu or its failure panel, and when it is restored from a saved layout. It connects once the dialog closes, with the stored password or, after **Enter credentials instead**, asking for it. It asks again at every reconnect, also right after leaving the vault locked
- An SFTP or FTP tab asks when it reads the stored login, at its first connect and at every reconnect; after **Enter credentials instead** it asks for the sign-in
- After leaving the vault locked, an SSH, SFTP or FTP connection does not ask again for a minute and goes straight to its password prompt

If several connections wait at once, one dialog answers all of them

A sign-in prompt can unlock the vault too. Choose **Saved credential** under **Sign in with**, then **Unlock...**: the unlock dialog opens over the prompt, and once the vault is unlocked the prompt lists the credentials to choose from. What you typed in the prompt stays

If the vault cannot be opened, for example because `vault.toml` is damaged or comes from a newer version of Transitus, a message says why and Transitus runs without the vault. The toolbar shows **Vault: cannot be opened**; choosing it, or **Manage credentials...**, repeats the reason. Windows and script errors that would use the vault say that it could not be opened, saved references to its entries are kept, and a script parameter that [reads its default from an entry](scripting.md#read-a-default-from-a-vault-entry) uses the next default in a run started from the window (a triggered or `transitus-cli` run does not start). Tagged sessions that may take their credential from it do not connect, see [Credentials applied by tag](#credentials-applied-by-tag). Nothing in the vault folder is changed or deleted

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
| Unattended slot | Off unless you turn it on with `transitus-cli vault unattended enable`. A second key slot, held in the keyring of the account a scheduler runs as, lets headless runs of that account open the vault without a prompt. It can be turned off on its own without touching your master password, and changing the master password or switching between password and keyring turns it off. See [Unattended unlock](#unattended-unlock) |
| Data key rotation | Replaces the data key: every entry is re-encrypted under a new one, wrapped again for every slot, and all entry backups and temporary files left by an interrupted save are deleted. It needs the password or keyring for every slot, so revoke a slot whose key source is gone first. An interrupted rotation loses nothing: the vault still opens with any slot, and running the rotation again finishes it. **Rotate data key** in the [credential manager](#manage-credentials) runs it, and the same window finishes an interrupted one |

### What it does not do

- The vault protects secrets at rest. While it is unlocked, its key is in the memory of the Transitus process, and a program running as your user may be able to read that memory
- Memory locking can fail without an error, for example when the operating system's limits are too low
- Changing the master password or revoking a slot does not change the data key. Anyone with an older copy of `vault.toml` and the old password or keyring entry can still decrypt the current entries until the data key is rotated
- The list of [scripts allowed to read an entry](scripting-capabilities.md) is tied to the entry's secret, so removing the list from the entry file closes the entry to scripts instead of opening it. A list made with Transitus 1.8.0 or earlier is tied only once you save a change to the entry or its list. After updating, use **Rotate data key** once to do that for every entry
- When the list of an entry was damaged or removed, scripts are refused, an import cannot replace its secret and a data key rotation stops at it. Choose **Edit** in the credential manager: the form says so, and saving it stores the list you see. Then finish the rotation if one was stopped
- Transitus 1.8.0 and earlier cannot read the secret of an entry whose list is tied to it, and a rotation started there stops at it. Finish that rotation with the newer version. If you share a vault with a computer on one of these versions, update it first
- A rotation cannot reach copies of the vault folder made before it, such as backups or synced copies. Each copy stays readable with the secrets that were valid when it was made, but only for the entries it holds itself
- Deleted files can remain readable on SSDs and copy-on-write file systems
- Secrets typed into a dialog and sent to a host are not stored by the vault. A session transcript, if you turn logging on, is not redacted

## Locking

The vault locks in four ways:

| When | How |
| --- | --- |
| You choose **Lock vault** in the toolbar or the credential manager | At once |
| You have not used Transitus for a while | After the time set in **Settings**, **Credential vault**, **Lock vault when idle**: Never, 5, 15, 30 minutes, 1 hour, 2, 4, 8, 12 hours, 1, 2, 3 or 7 days, 1 day by default ([settings](settings.md#settings-window)). Keyboard, mouse and touch input in any Transitus window counts as use |
| The screen locks | Where the operating system reports it, while **Settings**, **Credential vault**, **Lock vault on screen lock or sleep** is on (it is off by default). Where it reports nothing, locking the screen does not lock the vault; lock it yourself or rely on the idle lock |
| The machine suspends | Where the operating system reports the suspend, before the machine sleeps, while **Lock vault on screen lock or sleep** is on (it is off by default). On every platform the app also notices a suspend afterwards because its periodic check comes much later than scheduled (more than 15 seconds), and then locks the vault under the same setting |

What the operating system reports:

| System | Screen lock | Suspend |
| --- | --- | --- |
| Windows | Every lock of your Windows session, such as Win+L or Ctrl+Alt+Del and **Lock** | Sleep and hibernation |
| Linux with systemd-logind | A lock through logind (`loginctl lock-session`) and a lock of a desktop that tells logind about it, such as GNOME and KDE Plasma. A desktop that does neither is not detected; rely on the idle lock there | Suspend and hibernation through logind, such as `systemctl suspend` or the desktop's sleep button |
| Other systems, or Linux without a system bus or logind | Nothing | Nothing; the periodic check still notices the suspend afterwards |

Reading a credential is not use: connections, reconnects, scripts, button bars and the automation API reading from the vault do not delay the inactivity lock, so automated fetches cannot keep an unattended vault unlocked

Locking wipes the data key from memory and locks every [credential source](#locking-and-sources). Connections that are already open keep running; the next one that needs a stored credential asks to unlock the vault again

A lock always takes effect, also while Transitus is busy with the vault. An unlock or the creation of a vault that is running then ends with a locked vault. A data key rotation or a change of the master password finishes first and then locks, because stopping half way would need a repair; the toolbar shows the vault as locked at once, no credential is read in between, and a notice says how the change ended

## Unattended unlock

Unattended unlock lets the scheduled and headless `transitus-cli` runs of one account open the vault without the master password: a headless Lua or JavaScript script can list the vault and read the credentials its manifest grants, and `transitus-cli export --with-credentials` can include credentials in a backup. It is off until you turn it on, and it is turned on for one account at a time

Turning it on stores a key that opens the whole vault in the OS keyring of that account (Windows Credential Manager, or the Secret Service on Linux). Any program running as that account can then open every credential in the vault without the master password: scheduled jobs, scripts, other apps, malware, and anyone who can sign in or start tasks as that account

- Use a dedicated service account that runs only Transitus jobs and that nobody signs in to
- Never turn it on for a shared account or an administrator account. On Linux `enable` refuses `root`; on Windows an administrator account is not detected, so the choice is yours
- Python scripts and runs against a running Transitus never get a credential, with or without it: credentials never travel over the [local API](../admin/local-api-policy.md). [Script secrets](scripting.md#script-secrets) are the exception: they do travel over the local API, to a script whose manifest lists the secret and that the secret allows. A headless run reads them with this key too
- An administrator can forbid it with the `ForbidUnattendedVaultUnlock` policy ([policy reference](../admin/policy-reference.md#what-each-setting-does)). Then `enable` is refused with exit code 6, a key turned on earlier is not used and runs that need the vault end with exit code 8, and `disable` keeps working so you can remove the key. The window has no row for this policy

### Turn it on

Prerequisites: a vault in the data folder of that account (create it in the Transitus window as that account, or give the folder with `--data-dir`), its master password, and a terminal signed in as the account the scheduler uses

1. Run, as that account

   ```bash
   transitus-cli vault unattended enable
   ```

2. Read the warning, then type `enable unattended unlock` and press Enter. Any other answer cancels with exit code 130 and changes nothing
3. Type the master password. It is not shown while you type. A vault that opens with the keyring uses the keyring of this account instead
4. Check that the account can use it

   ```bash
   transitus-cli vault unattended status
   ```

   ```text
   vault folder: /home/svc-transitus/.local/share/Transitus/vault
   vault id: 6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10
   unattended unlock: on
   usable by the account svc-transitus here: yes
   ```

`status` asks for nothing and exits with `0` only when unattended unlock is on and the account that runs it can use it here, else with `8` and the reason, so a scheduled job can run it first as a check ([example](cli-reference.md#unattended-vault-unlock)). Running `enable` again when it is on says so and changes nothing

### Where it works

| Scheduler | What it needs |
| --- | --- |
| Windows Task Scheduler | A task that runs as the account with **Run whether user is logged on or not** and the account's password stored. A task with **Do not store password** (S4U) cannot read Credential Manager: its runs end with exit code 8 and say so |
| Linux | A reachable, unlocked Secret Service (GNOME Keyring, KWallet) on the D-Bus session bus of the account, for example a `systemd --user` timer while the account is signed in. Cron jobs and servers without a desktop session usually have neither: their runs end with exit code 8 and a message naming the Secret Service |

### Turn it off

In the Transitus window, open **Credentials** and choose **Turn off** in the `Unattended unlock` row under the buttons, then confirm. Turning it on is possible only with `transitus-cli`, run as the scheduler account. The window removes the unattended key slot from the vault and the key from the keyring of the account that runs the window. That is often not the account that turned it on: its key then stays in its keyring, where it opens nothing. Copies of a vault folder share one key, so when the window does delete it, unattended runs stop opening the other copies too. The command does the same

```bash
transitus-cli vault unattended disable
```

It removes the unattended slot from the vault and the account's key from its keyring, without asking for a confirmation. When the account's key no longer opens the vault, it asks for the master password instead (read from standard input when not on a terminal). When the vault folder is gone, `--vault-id ID` removes only the key that is left in the keyring

It is also turned off when:

- The master password changes, or the vault switches between master password and keyring: the vault drops the unattended slot. The key stays in the keyring of the account that turned it on, where it opens nothing; `transitus-cli vault unattended disable --vault-id ID` as that account removes it
- The vault is replaced: a vault created after the old folder was moved away never has the slot

A copy of the vault folder, such as a backup or a synced copy, shares the key with the original, because the key belongs to the vault id. Turning it on for a copy reuses the key that is there, and turning it off removes the key for every copy

### Audit log

Every `enable`, `disable`, unattended unlock of a run and `export --with-credentials` adds one line to `vault-audit.log` in the Transitus log folder (`DIR/logs` with `--data-dir DIR`): the time in UTC, the event, the vault id, the account name, the script of a run, and `ok` or the reason it failed. No secret, password or key is written. A run whose line cannot be written does not open the vault

```text
2026-10-21T02:00:01Z unlock vault=6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10 account="svc-transitus" script="/home/svc-transitus/jobs/rotate.lua" result=ok
```

A headless run also adds a line for every [script secret](scripting.md#script-secrets) its script reads (`script-secret-read`) or writes (`script-secret-write`), and for every one it is refused because the manifest does not list it (`condition=not-in-manifest`) or the secret does not allow the script (`condition=not-on-allowed-list`). The line names the script's identity and the secret, never its value. A value whose line cannot be written is not given to the script

```text
2026-10-21T02:00:02Z script-secret-read vault=6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10 account="svc-transitus" script="netbox_sync.py" identity="network/netbox_sync.py" secret="netbox" result=ok
2026-10-21T02:00:02Z script-secret-read vault=6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10 account="svc-transitus" script="netbox_sync.py" identity="network/netbox_sync.py" secret="nautobot" result=denied condition=not-in-manifest
```

A headless run that reads a credential linked to an [external source](#credential-sources) adds an `external-read` line, and one that unlocks a source with its vault password entry adds an `external-source-unlock` line. Both name the source and the vault entry (for a read the link, for an unlock the password entry; `-` when nothing was read), and the result: `ok`, `failed` with a reason, or `forbidden-by-policy`. They never hold an item id, a password or any other value. A line that cannot be written fails the call: the value is dropped and the source is locked again

```text
2026-10-21T02:00:03Z external-source-unlock vault=6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10 account="svc-transitus" script="rotate.lua" source=0c9d5b1e-6e0a-4d7c-8b3a-5d2f1e9a7c44 entry=a3b2c1d0-1111-4222-8333-444455556666 result=ok
2026-10-21T02:00:03Z external-read vault=6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10 account="svc-transitus" script="rotate.lua" source=0c9d5b1e-6e0a-4d7c-8b3a-5d2f1e9a7c44 entry=9e8d7c6b-2222-4333-8444-555566667777 result=ok
```

## Files

The app's vault is the `vault` folder in the data folder (`data\vault` next to the program in portable mode). A vault is a folder with `vault.toml` (the vault id and one wrapped data key per slot, never the data key itself) and `entries/<id>.toml`, one encrypted entry per file with its own `.backups` folder. [Script secrets](scripting.md#script-secrets) are kept the same way in `script-secrets/<id>.toml`, apart from the credentials, with their name, value and allowed scripts encrypted. While at least one script secret exists, versions of Transitus from before script secrets existed refuse to open the vault, so they cannot change its keys without the script secrets. All changes are made under a lock shared by the window and the command line. While a rotation is unfinished, `vault.toml` also holds the new data key wrapped for every slot. Versions of Transitus from before rotation existed refuse to open a vault once a rotation has started, also after it finished. Entry files without a name read as before. Versions from before entry names existed refuse an entry file that has a name instead of reading it without the name, and fall back to the previous version of that entry if it has one, which they report as possibly outdated. Entry files without a username read as before, and versions from before entry usernames existed refuse an entry file that has a username in the same way

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Password dialog although a credential is chosen | No vault exists, or the unlock was skipped | Type the password, or choose **Vault: locked** in the toolbar and unlock first; see [Unlocking](#unlocking) |
| **Create vault** says the folder already holds a vault | `vault.toml` or entry files are in the `vault` folder, for example a vault Transitus could not open | Restore the vault, or move the folder away by hand to start over |
| `That is not a private key Transitus can read` | The pasted text or file is not an OpenSSH, PuTTY or PEM private key, for example a public key | Copy the private key file's whole text, or give the private key file's path |
| `The vault is locked or not available` from a button or script | The vault is locked or does not exist, or you skipped the unlock a button asked for | Choose **Vault: locked** in the toolbar and unlock it, then click again. A button asks to unlock by itself; a script that clicks a button does not |
| `The credential vault could not be opened, so Transitus runs without it: ...` | `vault.toml` is unreadable or from a newer version | Restore the vault folder from a backup, or use the newer version |
| A keyring vault shows **Vault: locked** after start | The system keyring did not give the key (locked, not running, or the entry is gone) | Unlock the keyring and choose **Vault: locked**, then **Unlock** |
| **Unlock the credential vault** says the vault has no key slot this window can open | The vault only has the [unattended slot](#unattended-unlock) used by headless runs | Not fixable in the window |
| `A credential the button uses is not in the vault` | The `{vault:id}` or `{vault-user:id}` id is unknown | Pick the credential again in the button bar editor |
| `A credential the button uses has no username` | A `{vault-user:id}` names a credential without a username | Add a **Username** to the credential |
| Exit code 8, `the vault is not turned on for unattended use` | Unattended unlock is off, or the master password changed since it was turned on | Run `transitus-cli vault unattended enable` as the account the job runs as |
| Exit code 8, `this account holds no unattended key for this vault` | Unattended unlock was turned on by another account, or its key was removed from the keyring | Run `transitus-cli vault unattended disable`, then `enable`, as the account the job runs as |
| Exit code 8, `the OS keyring of this account is not reachable` | A Windows task without a stored password, or no unlocked Secret Service for a Linux job | See [Where it works](#where-it-works) |
| Exit code 8, `wrong master password` from `enable` or `disable` | The master password was mistyped | Run the command again; nothing was changed |
| `The credential source is locked` or **Unlock a credential source** opens | A credential links to a source that is locked, and its unlock is **Ask me for the password** | Type the source's password, or choose **Unlock source** in the Sources tab first |
| `Unavailable: sign in with bw login first` on a Bitwarden source | `bw` has no sign-in in the source's data folder | Copy the command from the source's form and run it in a terminal, see [Add a Bitwarden source](#add-a-bitwarden-source) |
| `bw was not found. Install the Bitwarden CLI or choose its file` | `bw` is not on the `PATH` | Install it, or choose the file under **bw program** |
| A credential reads `blocked by policy` | Your administrator turned off that kind of source | Ask your administrator, see the [policy reference](../admin/policy-reference.md) |
| A headless run says the credential source is locked | The source asks for its password, or the administrator forbids unattended unlocks | Set the source to **Use a password stored in the vault**, see [Linked credentials in scripts](scripting.md#linked-credentials-in-scripts) |

## Next steps

- [SSH sign-in](ssh-authentication.md#authentication) for how a session uses a credential
- [Import and export](import-export.md) to move credentials in an encrypted file
- [Scripting](scripting.md) for scripts that use vault secrets
