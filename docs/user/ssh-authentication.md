# SSH sign-in and host keys

Audience: users

Choose how an SSH, SFTP or SCP session signs in, check the server's host key and allow the algorithms that old equipment needs. The rest of the session setup is in [Sessions](sessions.md)

## User name

An SSH, SFTP or SCP session can store a user name (the **User name** row of its SSH tab). Transitus signs in with it and does not ask. Without one, a vault credential with a username (see [Vault](vault.md#manage-credentials)) is used. Otherwise Transitus asks when you connect and remembers the name until you close Transitus. A session used as a jump host signs in to its own hop with its saved name; hops without one use the name of the connection. A Telnet session's jump hosts always use the remembered or typed name, not the Telnet credential

Transitus uses the first of these:

1. The user name saved in the session or inherited from its protocol profile (or the `user@` typed in the connect bar)
2. The username of the session's vault credential, read at every connect, so a changed username applies to the next connect
3. The name you typed for this session earlier in this run
4. The user name prompt

If the credential is in a locked vault, Transitus first asks you to unlock it. If you skip, it goes on with 3 or 4. Connections started by a script never ask to unlock. A name you type is never saved to the credential or the session; change the credential in the credential manager instead

## Authentication

Transitus first asks the server which methods it accepts, then tries the method that comes first, then the others in this order: public key, Kerberos (`gssapi-with-mic`), keyboard interactive, password. Which method comes first:

- With a vault credential chosen, the credential decides, whatever **Authentication** says: an SSH key or key file reference tries public key first, a password tries password first, then keyboard interactive, where the stored password answers the server's password question. Further questions, such as a one-time code, still appear as dialogs
- Without a credential, or when the credential cannot be read (it was deleted, or you skip unlocking the vault), the session's **Authentication** method comes first
- A jump host follows the same rules with its own saved session's credential and **Authentication**

Every source available on your machine is used:

| Method | Sources, in order |
| --- | --- |
| Public key | The vault credential's key (so many agent keys cannot use up the server's attempts first), the SSH agent and the default key files `~/.ssh/id_ed25519`, `id_ecdsa` and `id_rsa`, security keys (`~/.ssh/id_ed25519_sk`, `id_ecdsa_sk`), smart cards (Windows CNG, or PKCS#11 when a module path is set under [Settings](settings.md)) |
| Kerberos | The system ticket (SSPI on Windows, the system GSSAPI library on Linux) |
| Keyboard interactive | The vault credential's password for the server's password question, then dialogs |
| Password | The vault credential's password, then a password prompt |

Passphrases, PINs, security key touches and keyboard-interactive questions appear as dialogs over the window. Without an unlocked vault, saved credentials cannot be read and Transitus asks for the password instead (see [Vault](vault.md)). For the platform setup of Kerberos and smart cards see the admin pages [Kerberos](../admin/kerberos.md) and [Smart card on Linux](../admin/smartcard-linux.md)

### Choosing a smart card key

By default every key on every connected card is tried in turn. To sign in with one key, open the SSH tab of the session editor and press **Choose key...** next to **Smart card key (optional)**. Transitus reads the keys on the cards (never asking for a PIN) and lists them as token, key label and the start of the SHA256 fingerprint. **Any key** goes back to trying every key. **Refresh keys** reads the cards again after you plug one in

With a key chosen, only that key is offered and Transitus never falls back to another card key. If the card is not connected, or the key is gone, the connection report says "the chosen smart card key was not found" and the other sign-in methods go on. A stored choice whose card is absent stays in the list marked "not present", so you can see and keep it. Listing keys on Linux needs the PKCS#11 module path under [Settings](settings.md); the same module is used when connecting. A key is chosen by its token label, key label and fingerprint together, so a card re-issued with a new key under the same labels is not used until you choose it again. A jump host signs in with the key chosen in its own saved session

Some cards show their keys only after the PIN is entered, so **Choose key...** cannot list them. For such a card type the key id (the PKCS#11 `CKA_ID` in hex, such as `01` as shown by `pkcs11-tool --list-objects` after login) or the key label, or both, in **Key id (hex) or label** under the picker, and the card's token label when several cards are connected; the editor marks an id that is not hex. Typing replaces the fingerprint of a picked key. When connecting, if no key listed without the PIN matches, Transitus asks for the card's PIN right away, before the server is offered any key, and uses the key only when exactly one key on the card matches. No match, several matches, a wrong PIN or several connected cards without a token label end the smart card attempt with a message naming the key, never a guess. The public half of the key must also be readable after login, from a public key object or certificate on the card, or from the key itself (RSA keys always qualify); an EC key with neither cannot be used this way. In the picker such a key shows as "looked up after the PIN". This applies to PKCS#11 modules; keys in the Windows certificate store are always listed without a PIN

### Security keys

Transitus signs in with the security key files `ssh-keygen` makes (`ssh-keygen -t ed25519-sk` or `-t ecdsa-sk`). On Linux the key is reached over USB, and on Windows through the Windows security dialog

An older key that supports only U2F, not FIDO2, works on Linux with `ecdsa-sk` files. It has no Ed25519, PIN or resident keys, so an `ed25519-sk` file or one made with `-O verify-required` is refused on it with a message that says so

Transitus remembers the signature counter of every security key in `ssh/fido-counters` in the data folder. A key whose counter does not increase between uses (a cloned key or a replayed signature) is refused, also after a restart. Delete a line from that file only after you knowingly reset or replaced a key. If the file ever fills up (10,000 keys), signing with keys it has not seen yet is refused rather than forgetting older ones

WebAuthn redirection, which lets a website inside a session use your security key, exists for RDP only (see [Security keys and Windows Hello](remote-desktop.md#security-keys-and-windows-hello)); SSH sign-in with a security key uses the `sk-*` keys above and works over agent forwarding through the system agent

## Host keys

Transitus keeps its own known hosts file (`ssh/known_hosts` in the data folder) and also reads your OpenSSH `~/.ssh/known_hosts`, the system-wide OpenSSH file (`%ProgramData%\ssh\ssh_known_hosts` on Windows, `/etc/ssh/ssh_known_hosts` on Linux) and any files your administrator lists. It never writes to them

| Situation | What happens |
| --- | --- |
| Unknown host | A dialog shows the key type and SHA256 fingerprint. **Reject**, **Accept once** or **Accept and remember**. Compare the fingerprint with one from the server's administrator first |
| Host certificate from a trusted `@cert-authority` | Accepted if the certificate is valid for the host |
| A host a trusted `@cert-authority` covers, without a valid certificate from it | A warning dialog names the authority, because someone may have stripped the certificate. **Accept once** and **Accept and remember** work only after you tick that you checked the key with the server's administrator. An administrator can refuse such hosts instead |
| Changed host key | The connection is refused. To trust the new key, verify it out of band and type its SHA256 fingerprint into the dialog. A host that now offers a key of a different type than before is treated as changed |
| Revoked key (`@revoked`) | Refused, no override. A `@revoked` line that cannot be read revokes nothing: it blocks the question for new hosts it names and shows a warning on connect, on every host when the marker or host name is damaged so that the host cannot be told |

An administrator can remove the option to accept a changed key altogether ([policy](../admin/changed-identity-policy.md)). Administrator policy can also refuse unknown host keys without a prompt, refuse servers that lack strict key exchange, and forbid legacy host key algorithms (DSA, short RSA keys, SHA-1 `ssh-rsa`). Changed policy and your own choices apply to the sessions that start after you save in Settings, new tabs and reconnects, with no restart; a tab that is already connected keeps what it connected with ([settings](../admin/policy-reference.md)). You can set the same three choices yourself under **Protocols**, **SSH host keys** in [Settings](settings.md#settings-window); a value the administrator sets is shown there as locked and wins

The host key dialog works from the keyboard. **Reject** has focus when it opens, Enter presses whichever button has focus, and Escape rejects from anywhere. Enter does nothing while no button has focus. To accept, press Tab to **Accept once** or **Accept and remember** and press Enter or Space on it. On a changed host key **Close** has focus when it opens, Escape closes the dialog, and Tab moves to **Override** (Shift+Tab to the fingerprint field, where Enter does nothing). Replacing the stored key takes typing the new fingerprint, Tab to the **Override** button and a press on it. The same keys work in the other dialogs: Escape cancels (a session or profile editor with unsaved changes asks first), Enter runs the default action such as Save or Connect, and Tab and Shift+Tab move between fields and buttons. Left and Right move focus to the previous or next enabled button in any dialog button row and stop at the ends; text fields keep their arrow keys

## Algorithms and legacy equipment

New sessions use the **Modern** algorithm set. Old network gear that only offers legacy algorithms needs an [algorithm profile](profiles.md) that explicitly allows them. A connection never falls back to a weaker set on its own, and a session that negotiates a legacy algorithm shows a warning in its warnings pill. If an administrator forbids legacy profiles or lists the allowed ones, a session with any other profile (jump hosts included) fails to start and the tab says which policy refused it

To give one session its own algorithms without creating a profile, tick **Custom algorithms** on the SSH tab. The four lists (key exchange, host key, ciphers, MACs) start as a copy of the profile that applies to the session, one name per line in order of preference, a **Compression** choice (**None**, **Zlib** for plain `zlib`, or **Both** for `zlib@openssh.com` first and then `zlib`; uncompressed always stays acceptable) and the **Allow legacy algorithms** opt-in. The custom set wins over the profile; unticking it applies the profile again. Each problem is shown under its list in the same words as the profile editor, and the session cannot be saved until they are fixed. Administrator policy on algorithms is checked when the session connects, not in this dialog: a custom set that allows legacy algorithms is refused like a legacy profile, and when the administrator lists the allowed profiles a custom set is refused unless the list names it. A session used as a jump host connects to it with its own custom set too. **Kerberos delegation** applies when the session connects, to that server only (never to a jump host, even when the jump host's own session has it on)

## Next steps

- [Jump hosts and proxies](sessions.md#jump-hosts-and-proxies) and [port knocking](sessions.md#port-knocking) for reaching a host behind a firewall
- [Algorithm profiles](profiles.md) to keep the algorithm choices of many sessions in one place
- [Credential vault](vault.md) to store the passwords and keys these sign-ins use
