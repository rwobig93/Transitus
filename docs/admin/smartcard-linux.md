# Smart card access on Linux (pcscd + polkit)

Audience: administrators

This page shows how to give a non-root user or service account access to smart cards on Linux, for the PC/SC and PKCS#11 support in Transitus

## `pcscd` is required

Unlike Windows (WinSCard, a built-in service), Linux needs `pcscd` (pcsc-lite's resource manager daemon) running and reachable before Transitus can establish a PC/SC context - install the distro's `pcscd`/`pcsc-lite` package and make sure the service is enabled (`systemctl enable --now pcscd`). Without it, Transitus reports the smart card service as unavailable

## polkit gates access by default

Modern distros (anything shipping a recent pcsc-lite) route every PC/SC client connection through polkit, not raw Unix permissions - a client with no polkit rule matching its request is refused even if the calling user could otherwise read the reader's device node. Two action IDs matter here:

- `org.debian.pcsc-lite.access_pcsc` - permission to connect to the pcscd service at all
- `org.debian.pcsc-lite.access_card` - permission to access a specific reader/card, looked up per-request via `action.lookup("reader")`

The out-of-the-box default is restrictive - pcsc-lite refuses non-local (non-console) users by default, and there is no admin-facing GUI prompt for these two actions the way there is for e.g. mounting removable media - so a Transitus install running as a background service or a non-interactive user needs an explicit rule, or every PC/SC call in the app fails with an access-denied error that looks identical to "no polkit rule matches"

## Rule: grant a service account/group access

Create `/etc/polkit-1/rules.d/49-transitus-pcsc.rules` (numbered below polkit's own `50-default.rules`, so it is evaluated first and can `return polkit.Result.YES` outright):

```javascript
polkit.addRule(function(action, subject) {
    if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
         action.id == "org.debian.pcsc-lite.access_card") &&
        subject.isInGroup("transitus-smartcard")) {
        return polkit.Result.YES;
    }
});
```

Then add the service account (or the interactive user running Transitus) to that group:

```sh
groupadd --system transitus-smartcard
usermod --append --groups transitus-smartcard <user-or-service-account>
```

`access_card` additionally receives the reader name via `action.lookup("reader")` if a rule needs to restrict access to one specific reader (`action.lookup("reader").startsWith("Alcor Micro AU9540")` is the pattern pcsc-lite's own examples use, since reader names carry a trailing index/slot suffix that varies by plug order) - the group-based rule above intentionally does not restrict by reader name, since Transitus does not know in advance which reader model a user's smart card will be plugged into

No `pcscd` restart is required - `polkitd` watches `/etc/polkit-1/rules.d/` and `/usr/share/polkit-1/rules.d/` and picks up a new or changed `.rules` file automatically

## Verifying the rule

```sh
pcsc_scan
```

run as the service account (or `sudo -u <account> pcsc_scan`) should list readers instead of failing with a permission/access error. `journalctl -u polkit` around the same timestamp will show the action ID and subject polkit evaluated if the rule still does not match

## Choosing a key for SSH sessions

A saved SSH session can name one key on one card (`smartcard_key` in the session's SSH options: `token_label`, `key_label` and `fingerprint`, all of which must match). The session editor fills it from the keys it reads off the cards. Reading uses public objects only and never logs in, so it works without a PIN and without unlocking the token. Both the editor and the connection read the PKCS#11 module from the `pkcs11_module_path` setting; without it the editor reports that no module is configured, and a connection does not use PKCS#11 at all. At most 64 keys are listed. A token that exposes its keys only after login does not show any keys in the list

## Sources

- polkit rule file location and action IDs (`org.debian.pcsc-lite.access_pcsc`/`access_card`), checked 2026-09-28: [Red Hat Enterprise Linux 9 - Controlling access to smart cards using polkit](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/assembly_controlling-access-to-smart-cards-using-polkit_security-hardening)
- Worked rule examples (user- and reader-scoped), default-restrictive behavior for non-local users, checked 2026-09-28: [pcsc-lite and polkit](https://blog.apdu.fr/posts/2023/11/pcsc-lite-and-polkit/)

## Code

Code: `crates/transitus-smartcard/src/pcsc.rs` (PC/SC), `crates/transitus-smartcard/src/pkcs11.rs` (PKCS#11)
