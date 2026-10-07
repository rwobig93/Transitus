# Import and export

Audience: end users who move sessions between Transitus installs or bring them over from SecureCRT, PuTTY or Remmina

## Status

The export and import engine is built and tested, but nothing in the app calls it yet. Not yet implemented: there is no menu item, dialog, command-line option or script call for exporting or importing. This page describes what the engine does, so you know what to expect when it is connected, and lists what you can do today

What works today:

| Goal | How |
| --- | --- |
| Back up everything | Copy the [config and data folders](settings.md#where-files-live) while Transitus is not running |
| Move sessions to another install | Copy the `sessions`, `folders` and `profiles` folders into the other install's data folder |
| Share a button bar | **Export** and **Import** in the [Button bars](button-bars.md) panel, through the clipboard |
| Bring in many sessions from a spreadsheet | A [script](../scripting-examples.md) that calls `transitus.sessions.create`; the examples include a CSV import |

## Native export file

- Always encrypted. There is no plaintext export. The file is protected with a passphrase you choose for that file, which is unrelated to a vault master password. It is stretched with Argon2id and the data is sealed with XChaCha20-Poly1305. The file header is authenticated with the data, so a changed header fails to open. The same format and cost settings as the [vault](vault.md) apply
- Credentials are left out unless you opt in. When you do, every credential that the exported sessions, proxies and button strings refer to is included, still only inside the encrypted file
- A selection is closed over what it needs. A folder brings its whole subtree, and every session brings its parent folders, its jump-host sessions and its SSH algorithm profile, so the result imports into an empty store intact. Color, highlight and keepalive profiles and button bars can be selected too. A full backup selects everything, without credentials
- Files larger than 64 MiB are refused when written or read

## Importing

Every import, native or third-party, goes through the same three steps:

1. **Parse** the file into a bundle of folders, sessions and profiles. Nothing is written. Input is treated as untrusted and bounded
2. **Preview** each item against your existing data: `New`, `Identical` (an equal item exists and is skipped without asking) or `Conflict` (a different item with the same id exists)
3. **Apply** with one choice per conflict, or a fallback for all of them: **Skip** keeps the existing item, **Rename** imports a copy with a ` (imported)` style suffix and points the import's own references at it, **Overwrite** replaces the existing item. Credentials cannot be renamed, because button strings refer to their id. A conflict with no choice fails the import before anything is written

Applying is all or nothing: if a write fails, everything written so far is rolled back. A crash in the middle can leave some items written, but never a truncated or corrupt file. Importing credentials needs an unlocked vault. A credential's [name](vault.md) travels with it and is shown in the preview in place of its type; the name does not take part in the comparison, so an incoming credential that differs only in its name is `Identical` and skipped. A credential whose stored content equals the incoming one (same type, secret, key and passphrase or key file path) is `Identical` and skipped, so importing the same file again asks nothing; a credential with the same id and other content, or one that cannot be read, is a `Conflict`. Fields the importer cannot map are reported by name, never with their values

### SecureCRT

Reads the session `.ini` files under `Config/Sessions`, in the same folders as the session manager, and builds SSH2, Telnet and serial sessions. It also reads the single XML file of SecureCRT's **Tools > Export Settings**: every session below its `Sessions` key is imported with its folders, and the rest of the export (global options, button bars, host keys) is ignored. Both formats give the same sessions and the same report. Passwords are never decrypted: password and login-script fields are reported as not imported and their values are dropped. The user name and port-forward tables are reported too, because Transitus sessions do not store them. The `RDP` protocol key and a few authentication and parity values are assumptions that were not checked against real files. The XML layout was also not checked against an export from a real SecureCRT: numbers are read as plain decimal, and a number written as eight hex digits is refused rather than guessed. A file that looks cut off, has a document type declaration or is malformed is refused

### PuTTY

Reads saved sessions from the Windows registry, a `.reg` export, or `~/.putty/sessions` on Linux. SSH, Telnet and serial sessions go into a `PuTTY` folder, with a reference to each private key file (the path only, the key is never opened), HTTP and SOCKS5 proxies, and the keepalive interval. Sessions that Transitus cannot express without connecting around a proxy (raw and rlogin, SOCKS4, Telnet and command proxies) are left out and reported. Host keys PuTTY trusted are listed for you to confirm and are never added to the known hosts store automatically

### Remmina

Reads `*.remmina` profiles (normally in `~/.local/share/remmina/`). RDP, VNC and SSH profiles become sessions, and a profile's group becomes nested folders under one root folder. Profiles that go through an SSH tunnel, an RD gateway or a VNC repeater are left out and reported, since importing them would connect around that hop. Passwords are imported only when you supply the Remmina secret, which decrypts them in memory straight into the vault. Without it they are reported as not imported. Values are read the way Remmina writes them, so an escaped space (`\s`) or line break (`\n`) in a name or key path comes through as the character. SSH profiles map Remmina's authentication types password, identity file, agent, automatic public key and keyboard-interactive; Kerberos (GSSAPI) has no equivalent, so it is imported as password authentication and reported. Importing the same directory again finds its earlier items as identical instead of duplicating them

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Nothing to click | The engine is not connected to the app yet | Use the options in [Status](#status) |
| Imported sessions ask for a user name | Third-party importers do not carry user names into sessions | Enter it when you connect |
