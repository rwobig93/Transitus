# Smart card SSH auth: manual hardware checks

Audience: developers

This checklist verifies the smart card signers (`crates/transitus-ssh/src/smartcard/`) on real hardware. CI covers the PKCS#11 path with SoftHSM2 and the Windows CNG path with a fake provider; only a real card proves PIN pad, retry-counter and driver behavior

Run these before a release that touches `transitus-ssh/src/smartcard/` or `transitus-smartcard/`, on both Windows and Linux

## What you need

- A YubiKey with a PIV key in slot 9a (PIV Authentication) whose public key is in the target account's `authorized_keys`, ideally a second one to test lockout on a spare
- Linux: `pcscd` running and OpenSC installed (see [smartcard-linux.md](../admin/smartcard-linux.md)); check with `pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so -L`
- Windows: the YubiKey minidriver (installed by Windows Update or the YubiKey Smart Card Minidriver) so the certificate shows in `certmgr.msc` under Personal; OpenSC is only needed for the PKCS#11 path
- An SSH server you can reach with the card's key
- Export the public keys for `authorized_keys`: `ssh-keygen -D <path to opensc-pkcs11>`; pick the line for slot 9a

Slot 9c (Digital Signature) keys demand the PIN for every signature (`CKA_ALWAYS_AUTHENTICATE`) and are not supported over PKCS#11: expect a clear error, not a hang

## Automated signature check against the card

This signs with every usable key and verifies the signature locally; it does not need a server. The PIN is read from the environment, never printed

PKCS#11 (Linux or Windows with OpenSC):

```
TRANSITUS_HW_PKCS11_PIN=<pin> [TRANSITUS_HW_PKCS11_MODULE=<path to opensc-pkcs11>] cargo test -p transitus-ssh --test smartcard -- --ignored hardware_pkcs11 --nocapture
```

Windows CNG (no PKCS#11 middleware):

```
TRANSITUS_HW_CNG_PIN=<pin> cargo test -p transitus-ssh --test smartcard -- --ignored hardware_cng --nocapture
```

Expected: `signed with <token>: <key>` per key and `test ... ok`

## Checklist

Tick each item per platform and backend (PKCS#11, and CNG on Windows)

### PIN entry and signing

- [ ] Connect with the card inserted: the PIN dialog names the card, and the connection succeeds with the right PIN
- [ ] Nothing asks for a PIN before the server has accepted the key offer (the server-side log shows the publickey probe before the signature)
- [ ] With two keys on the card that the server accepts, only one PIN prompt appears per connection
- [ ] The PIN never appears in the log file (search the session log for it after the run)
- [ ] Reader with a PIN pad: no prompt on the host, the PIN is typed on the reader and the connection succeeds (PKCS#11 path)
- [ ] Windows CNG: a second connection in the same run signs without a prompt (the provider's PIN cache); after the app exits, a new run prompts again

### Key types

- [ ] ECDSA P-521 (`ecdsa-sha2-nistp521`; PIV on a YubiKey stops at P-384, so use a token that holds a P-521 key, for example a SmartCard-HSM): the connection succeeds over PKCS#11 and over Windows CNG; the CNG path has no automated test with a P-521 key

### Failure behavior

- [ ] Wrong PIN: the connection fails with an "incorrect PIN" message, the card is not asked again for the other keys, and the retry counter drops by exactly one (check with `ykman piv info`)
- [ ] Cancel the PIN dialog: the connection ends without a second prompt and without touching the card
- [ ] One attempt left (PIV retry counter at 1): the dialog says it is the last attempt (PKCS#11 path; CNG exposes no counter)
- [ ] Locked PIN (use a spare card; enter a wrong PIN until `ykman piv info` shows 0 attempts): connecting reports the PIN is locked and shows no PIN dialog; unblock with `ykman piv access unblock-pin` and confirm login works again
- [ ] Remove the card mid-session before the signature: the attempt fails with an error (no hang) and the client falls through to the next auth method
- [ ] No card inserted: the signer offers no keys and the other auth methods still run

### Teardown

- [ ] After the connection is established, the card is logged out: on Linux `pkcs11-tool -L --login` from another shell prompts for the PIN as usual and `ykman piv info` shows no lingering session
- [ ] Closing the app while connected leaves the card usable by other apps (no stuck `pcscd` client: `pcsc_scan` still shows the reader)

### Certificates

- [ ] A key exposed only as an X.509 certificate (PIV cards via OpenSC or the minidriver) is offered and authenticates
- [ ] An OpenSSH user certificate configured for the card's key is offered after the plain key and accepted by a `TrustedUserCAKeys` server
