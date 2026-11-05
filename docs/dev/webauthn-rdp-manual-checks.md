# RDP WebAuthn redirection: manual checks

Audience: developers and QA verifying WebAuthn redirection (`crates/transitus-rdp/src/channels/webauthn/`) against real hosts and authenticators. The unit tests drive the channel, the request guard and each backend over fakes; only a real host proves what webauthn.dll does as a channel plugin, what the server's browser accepts and how the Windows Security dialog behaves

Run these before a release that touches `channels/webauthn/`, `transitus-fido` or the WebAuthn settings and policy

## What you need

- Two RDP hosts with WebAuthn redirection allowed (the server GPO "Do not allow WebAuthn redirection" not configured):
  - Windows Server 2022: sends hash-only requests (no clientDataJSON)
  - Windows 11 25H2 or Windows Server 2025: sends clientDataJSON
- A browser on each host (Edge or Chrome) that reaches https://webauthn.io
- A FIDO2 security key with a PIN set (for example a YubiKey 5); ideally a second key
- Windows client: Windows 11 with Windows Hello set up (PIN or biometrics)
- A session in Transitus with WebAuthn redirection on

Each check is done against both host kinds unless it names one

## Windows client

### Registering and signing in

- [ ] webauthn.io, Register with the security key: the Allow question names `webauthn.io`, register and the host; after Allow the Windows Security dialog appears in front of the Transitus window, asks for the key's PIN and a touch; registration succeeds
- [ ] webauthn.io, Authenticate with the same key: the Windows Security dialog appears after Allow and sign-in succeeds
- [ ] Repeat both with Windows Hello instead of the key: the dialog offers Windows Hello and both succeed
- [ ] With the Allow question turned off in the session: the Windows Security dialog appears straight away, the tab shows only the status pill
- [ ] Deny the Allow question: the browser reports the request as not allowed and no Windows Security dialog appears

### Plugin and fallback

- [ ] Hash-only host (Server 2022): registration and sign-in succeed (they need webauthn.dll's channel plugin; the public API cannot serve them)
- [ ] The log at DEBUG names neither the website at INFO or above nor any request content: search the log for `webauthn.io` and check every hit is a DEBUG line
- [ ] Put a file named `webauthn.dll` (any content) in the folder Transitus starts in: redirection still works and Process Monitor shows only `C:\Windows\System32\webauthn.dll` loaded

### Policy and the server

- [ ] Server GPO "Do not allow WebAuthn redirection" enabled: the browser does not offer the security key over RDP and Transitus shows no question
- [ ] Transitus policy turns redirection off: the session editor shows the row locked off and the server's browser sees no remote authenticator

### Cancel, close and concurrency

- [ ] Start a sign-in, then cancel it in the remote browser while the Windows Security dialog is open: note whether the dialog closes by itself (webauthn.dll may only see the cancel once its dialog is closed); after closing it, a new sign-in works without reconnecting
- [ ] Start a sign-in and close the tab while the Windows Security dialog is open: Transitus stays responsive, the dialog can be closed and no second dialog appears; a new session can sign in
- [ ] Start a sign-in in two browser tabs on the host at once: the second one fails at once (busy) and the first completes
- [ ] Disconnect the network during a ceremony: the session reconnects and a new sign-in works

## Linux client

Needs read and write access to the key's `/dev/hidraw*` node (systemd's `70-uaccess` rule grants it to the logged-in user for FIDO keys; check with `ls -l /dev/hidraw*` after plugging the key in). There is no platform authenticator: the server's browser sees a USB security key only

### Registering and signing in

- [ ] webauthn.io, Register with the key (user verification "required"): after Allow, Transitus asks for the key's PIN with the remaining attempts, then shows the touch notice; registration succeeds. With "preferred", the PIN is asked only when the key insists on it
- [ ] webauthn.io, Authenticate: sign-in succeeds; with user verification set to "discouraged" on webauthn.io no PIN is asked
- [ ] Hash-only host (Server 2022): both succeed (the key gets the server's clientDataHash unchanged)
- [ ] A key with a fingerprint (for example a YubiKey Bio) and user verification "preferred": no PIN question, the key asks for the finger
- [ ] A CTAP 2.0 key (an older YubiKey 5 firmware or a Solo 1) and a CTAP 2.1 key: both register and sign in

### PIN and touch

- [ ] Wrong PIN: Transitus asks again and shows one attempt fewer; the right PIN then succeeds (check the counter with `ykman fido info`)
- [ ] Cancel the PIN question: the browser reports the request as not allowed and the key does not blink
- [ ] Do not touch the key until the request times out: the browser reports a timeout and the touch notice goes away
- [ ] Two keys plugged in: the touch notice appears, both keys blink, the touched one is used and the other stops blinking
- [ ] No key plugged in: sign-in reports that no authenticator is available; registration fails the same way
- [ ] The PIN never appears in the log at any level (search the session log for it after the run)

### Cancel and close

- [ ] Cancel the sign-in in the remote browser while the key blinks: the key stops blinking and the touch notice goes away
- [ ] Close the tab while the key blinks: the key stops blinking within a few seconds and Transitus stays responsive
