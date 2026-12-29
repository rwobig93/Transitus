# Design notes

Audience: developers

Each section holds the facts a code comment or script relies on. For the security rules see [security-model.md](security-model.md)

## VNC client (`transitus-rfb`)

Transitus has its own RFB client instead of a VNC crate

- Core protocol: [RFC 6143](https://www.rfc-editor.org/info/rfc6143/) (versions 3.3, 3.7 and 3.8). Extensions follow the community document [rfbproto.rst](https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst), whose prose license is unverified
- Encodings: Raw and CopyRect as the baseline, Hextile as the legacy fallback many servers still emit, ZRLE (TigerVNC, RealVNC, QEMU, wayvnc), Tight and TightPNG (TigerVNC, TightVNC, UltraVNC). Pseudo-encodings: Cursor, DesktopSize, ExtendedDesktopSize, LastRect, ContinuousUpdates, Fence, QEMU extended key events (needed for QEMU keyboard correctness) and ExtendedClipboard
- Security types: None, VNC auth (DES), Tight (16), VeNCrypt (19, with rustls), RA2 family, Apple ARD (30, Diffie-Hellman and AES with an MD5-derived key, only for macOS Screen Sharing), UltraVNC MS-Logon II (113, 64-bit Diffie-Hellman and DES, wire format from LibVNC's client, selected only by automatic choice and not pinnable). Not implemented are RA2r (13, 133), VeNCrypt 0.1 (`u8` subtypes), TLSSASL/X509SASL, and Tight Unix Login (129) and External (130) auth. rustls has no anonymous cipher suites, so VeNCrypt TLSNone/TLSVnc/TLSPlain work only against a server that presents a certificate, which is verified like X509*
- RA2 and RA2ne (RealVNC RSA-AES) have no authoritative wire spec. Sources: [RealVNC security](https://www.realvnc.com/en/connect/security/) and the third-party [RFB protocol security analysis (PDF)](https://logon-int.com/wp-content/uploads/2021/03/realvnc-rfb-protocol-security-analysis.pdf). The PDF could not be text-extracted, so `security/ra2.rs` is written from rfbproto and TigerVNC's client and needs re-verification against a live RealVNC server
- Multi-monitor: ExtendedDesktopSize carries a screen layout (id, x, y, width, height, flags) and the client sends SetDesktopSize. TigerVNC and wayvnc expose real multi-head. x11vnc and many RealVNC setups present one large framebuffer that the client splits per monitor using the screen rectangles
- Licensing rule: LibVNCServer and TigerVNC are GPL, so they are read for understanding only and no code is copied. `vnc-rs` (MIT or Apache-2.0) is the only reuse source for decoders, with attribution
- Interop test servers: `xtigervnc-docker` from GHCR is confirmed; x11vnc and wayvnc images are built into the project registry

## SSH authentication (`transitus-ssh`, `transitus-smartcard`)

Transitus keeps the `russh` transport and builds its own authentication modules on russh's hooks. An own SSH stack would mean reimplementing key exchange, strict KEX, ciphers, rekeying and constant-time hygiene with no benefit, because the hooks exist (russh 0.67.1)

- `Handle::authenticate_publickey_with<S: auth::Signer>` and `authenticate_certificate_with` take a custom `Signer::auth_sign(key, hash_alg, to_sign)`. FIDO sk keys and PKCS#11 are `Signer` implementations
- `authenticate_gssapi_with_mic<G: auth::GssapiAuthenticator>` implements RFC 4462 on the client; the app supplies `gssapi_step` and `gssapi_error` with the real mechanism. `gssapi-keyex` is not implemented and not needed
- russh has no generic hook for new auth method names; none is needed
- FIDO sk keys: the wire format is [PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f) (CTAP2 getAssertion over the SHA-256 of application `ssh:` and of the data to sign, returning signature, flags and counter). Linux speaks CTAP2 over raw HID through `transitus-fido`, which frames CTAPHID itself on top of `hidapi` (statically linked hidraw backend, so building needs libudev headers); the same crate also reaches NFC keys over PC/SC and BLE keys over BlueZ. A USB key without CTAP2 (no CBOR bit in the CTAPHID INIT capabilities) signs `ecdsa-sk` through U2F_AUTHENTICATE of the [U2F raw message formats](https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html) in CTAPHID MSG frames: the request is sent again until the touch, and the answer is the same authenticator data and signature a CTAP2 key gives. The tests cover this with the example of the specification and scripted keys, so a real U2F-only key has to be checked by hand. Windows 10 1903 and later require non-admin apps to use the Win32 WebAuthn API (`webauthn.dll`), and raw HID needs elevation, so Windows uses own `windows-sys` bindings with an elevated HID fallback. The signer enforces user presence and verification flags and rejects replayed or stale counters
- PKCS#11 (`cryptoki`) loads vendor modules at runtime, with OpenSC as the common smart card middleware, then SoftHSM2 for tests. The flow follows OpenSSH's PKCS11Provider: enumerate slots and objects, `C_Login` with the PIN, `C_Sign` (`CKM_RSA_PKCS` or `CKM_ECDSA`), map to `rsa-sha2-256/512` or `ecdsa-sha2-*`. The PIN never reaches disk or logs, is not cached beyond the token session, and `C_Logout` runs when the last connection that uses the token is done with it
- Windows smart cards without middleware use a CNG (NCrypt) signer, preferred over legacy CAPI
- Kerberos uses SSPI on Windows and the system GSSAPI on Unix. The SPN is `host/<fqdn>`, delegation is opt-in only, and OS credential caches are used

## Stack and packaging decisions

Verified on 2026-09-28; re-check a version before relying on it

- GUI: iced 0.14 (wgpu, cosmic-text). Pre-1.0 with API churn per release. IME is maturing and needs a QA budget (see [ime-review.md](ime-review.md)). iced has no accessibility integration ([iced #552](https://github.com/iced-rs/iced/issues/552))
- Scripting is Lua (mlua), JavaScript (rquickjs) and out-of-process Python. SCP and VNC are own clients. The smart card layer is `pcsc` plus `cryptoki`
- The primary dependency picks contain no GPL, LGPL or AGPL crates. `serialport` (MPL-2.0, through `tokio-serial`) is file-scoped weak copyleft: compatible, and listed in the third-party notices
- MSI: WiX v5 (MS-RL). WiX v6 and later carry an Open Source Maintenance Fee above US$10k revenue ([WixSharp wiki](https://github.com/oleg-shilo/wixsharp/wiki/New-WiX-v6-Licencing-Model), [FireGiant](https://docs.firegiant.com/wix/whatsnew/)), so the toolchain stays on the v5 branch
- AppImage: `linuxdeploy` and `appimagetool` run with `APPIMAGE_EXTRACT_AND_RUN=1` because the Docker build environment has no FUSE ([AppImage FUSE](https://docs.appimage.org/user-guide/troubleshooting/fuse.html)). The AppImage tool landscape is shifting, so re-check it
- `cargo-dist` is not usable because it supports GitHub Actions only
- Release upload uses the Generic Package Registry with `CI_JOB_TOKEN`; release-cli is deprecated in GitLab 18.0, so `glab release create` is used
- Dependency Scanning is an Ultimate-only GitLab template, so `cargo-deny` covers advisories. Push rules are Premium, so commit linting is a CI job plus lefthook
- Versioning: `xtask version next` implements the bump rule itself, with the header `!` as the only breaking-change signal. The Conventional Commits spec treats `!` and a `BREAKING CHANGE:` footer as equivalent, and no tool documents "`!` only", so the rule was proven with fixture commits in `xtask/tests/version_fixtures.rs`. The commit lint rejects bare `BREAKING CHANGE:` footers without `!` as the fallback

## RDP smart card NLA

Decision: no-go. Smart card NLA (PKINIT through sspi-rs inside IronRDP's CredSSP) is not implemented. The fallback ships instead: smart card redirection with NLA turned off for that one session, a standing warning, an admin policy that can forbid it, and smart card sign-in at the server's own Windows sign-in screen (admin guide: [rdp-smartcard-sign-in.md](../admin/rdp-smartcard-sign-in.md))

Why

- RDP always sends Client Cluster Data (`REDIRECTION_SUPPORTED`, version 6): without it an RD Connection Broker refuses a client it cannot redirect. A redirected connect adds the redirected session id, the routing token as `load_balance_info` and the password cookie of the redirect PDU (`redirect.rs`). The cookie replaces the password in the Client Info PDU only; CredSSP still uses the saved password. A cookie encrypted for RDSTLS (`PASSWORD_IS_PK_ENCRYPTED`) is dropped, so a farm that needs it falls back to the sign-in screen or CredSSP
- `ironrdp-connector` 0.12.0 could not pass a real card to sspi: it parsed `Credentials::SmartCard` config with `PrivateKey::from_pkcs1` and always built `SmartCardType::Emulated`, and a PIV card never exports its private key. The locked 0.14.0 has `SmartCardKey::Device`, which hands an sspi `SmartCardType` backend to CredSSP; Transitus does not use it
- sspi 0.24.0 has `SmartCardType::SystemProvided { pkcs11_module_path }` and `WindowsNative`, with limits:
  - smart card Negotiate forces Kerberos and needs a KDC for the certificate's realm; NTLM refuses smart cards
  - the PKCS#11 signer picks the slot by exact reader name and signs with the private key that has the certificate's `CKA_ID`, and tries every key of the type only when the token links none. sspi marks this path as untested
  - it signs RSA (SHA-1 `DigestInfo`) and ECDSA P-256 (SHA-256); P-384 is not a signing scheme. Whether a hardened AD KDC accepts SHA-1 PKINIT signatures is unverified
  - it creates its own `cryptoki::Pkcs11` and calls `C_Initialize` itself. A module may be initialized once per process, so with an SSH smart card session on the same module sspi fails with `CKR_CRYPTOKI_ALREADY_INITIALIZED`, and there is no way to inject Transitus's module, signer or `PinPrompt` without patching sspi
  - CredSSP delegates `TSSmartCardCreds` (PIN, reader, card, container and CSP names), so the server finishes the Windows logon through the redirected card. That depends on redirection and on container names matching what the server's minidriver sees; deriving the container name from a PC/SC-redirected PIV card on Linux is unknown
- Open sspi defects on the PKINIT path: DH integers are encoded as negative ([sspi-rs #859](https://github.com/Devolutions/sspi-rs/issues/859)) and SHA-2 signed KDC replies are refused ([sspi-rs #860](https://github.com/Devolutions/sspi-rs/pull/860)), both open on 2026-12-28
- The FreeRDP-proven path does not carry over. sspi-rs PR #492 (macOS system-provided smart card) was tested with FreeRDP only. Issue #508 first failed with "the requested key container does not exist on the smart card" and was closed as fixed on macOS only. That setup uses sspi-rs as both the SSPI and the WinSCard module with the container name and certificate supplied by hand, while Transitus replays the server's calls on the native PC/SC service
- Not testable at the time: an end-to-end PKINIT CredSSP logon (no AD CS, domain-joined Windows Server or real card), sspi's AS exchange against any KDC, and whether the Windows sign-in screen works fully over the redirection (`SCardControl`, `GetAttrib`, `SetAttrib`, `LocateCards` and reader groups answer `SCARD_E_UNSUPPORTED_FEATURE`). xrdp cannot show a smart card sign-in at all

Revisit when all of these hold

- an IronRDP release lets `Credentials::SmartCard` use a real card (`SystemProvided` or `WindowsNative`): met by 0.14.0
- sspi's PKCS#11 signer accepts an injected signer or an already initialized module
- a Windows Server with AD CS and a YubiKey PIV test target is available to demonstrate an end-to-end logon

First step of a future attempt: a SoftHSM2 plus MIT KDC harness (`pkinit_*` in `kdc.conf`) driving sspi's Kerberos client with `SystemProvided`, then passing that backend as `SmartCardKey::Device`, then the Windows run. Cap the `sspi` log target first (already done in `transitus_core::logging`, because sspi logs the encoded password or PIN at DEBUG)

Upstream asks

- sspi: a PKCS#11 signer that accepts an already initialized module or an injected signer, and does not log credentials at DEBUG

How the fallback behaves

- Per session, under the RDP tab's smart card reader: "Sign in with the smart card at the server's sign-in screen", offered only with a reader picked and off by default. The session offers TLS only (no CredSSP), turns auto-logon off and sends no password. The PIN goes to the card as a VERIFY APDU through the redirection and never passes through Transitus's UI or PIN prompt
- The downgrade is carried by that session's redirected reader (`SmartCardShare::sign_in_without_nla`), never by a global switch
- Standing, non-dismissible status-bar warnings last for the life of the tab, and the summary line shows "TLS only (no NLA)"
- Admin policy `rdp_smartcard_nla_fallback` (TOML) or `RdpSmartCardNlaFallback` (registry DWORD, 0 forbids) locks the field and ignores a stored "on". A session that turned NLA off itself gets no reader redirected, because that combination is the same fallback by another route

## RD Gateway (`transitus-rdp` `gateway.rs`)

Decision: adopt `ironrdp-mstsgu` 0.1 with its limits instead of writing an own MS-TSGU transport. User and admin view: [RD Gateway](../user/remote-desktop.md#rd-gateway), [rdp-gateway.md](../admin/rdp-gateway.md)

Why it is built this way

- `ironrdp-mstsgu` opens and secures its own TCP connections to the gateway (a second one for the dual HTTP fallback, more for reauthentication) and reads only `HTTPS_PROXY` and `NO_PROXY` itself, so it cannot run over a Transitus chain. The app refuses a gateway together with the session's own jump host or proxy, or with an app-wide proxy that applies to the gateway's host (`GatewayTarget::resolve` in `crates/transitus-app/src/rdp_session/gateway.rs` asks `app_wide_hop` about the gateway, not the server), and a target with a gateway has no chain and is never dialled without its gateway leg. The editor shows the same text for its own check (`RDP_GATEWAY_WITH_HOP`)
- `GatewayDialer` is a `Dialer::routed`, so a server redirection tunnels to the new server through the same gateway, and every attempt (reconnects included) opens a new tunnel with the same account. The RDP leg inside the tunnel is unchanged: TLS, pins, NLA and Kerberos name the RDP server
- The gateway certificate is validated by `ironrdp-tls` (native roots, no revocation), and only when those refuse does the callback consult a separate `CertificateTrust` with its own pin file (`FilePinStore::gateways`, `<data>/rdp/gateway-certificates`). The callback cannot ask, so it records the refusal as an `UntrustedCertificate` of `CertificateRole::Gateway`, and the session's supervisor asks and retries like for a server. Because the callback never sees a certificate the native roots accept, a gateway with a pin is first probed by `PinProbe` (`gateway.rs`): one direct TLS handshake through `CertificateTrust::upgrade_as` with the pin-first verifier, before `Tunnel::open`. A different certificate is the changed-certificate question, a failed probe fails the dial (never an unprobed tunnel). The probe is its own connection, so it catches a rotation, not a MITM that answers the probe with the pinned certificate
- sspi's `network_client` (needed by mstsgu) compiles `aws-lc-rs` in next to `ring`, and `ironrdp-tls` builds its configuration from the process default provider, which rustls cannot choose with two compiled in. `ensure_process_provider` installs `ring` before each gateway dial
- `GwClient::poll_write` packs each write into one data packet of an 8192-byte buffer, so `PacketSizedWrites` caps a write at 8182 bytes (an upstream limit to watch)
- `ironrdp-mstsgu` still has `assert!`s on gateway packets. The connect runs on a task of its own and the tunnel on the library's task, so a malformed packet fails the connect or ends the stream, never the session thread; the panic hook still reports it
- The tunnel authorization's redirection flags become `GatewayLimits` ("disable all" wins over "enable all"); only the clipboard and drive flags matter, as Transitus redirects no printers, ports or Plug and Play devices and the gateway never covers smart cards. The channels are left out of the connect, and the tab keeps them off for its session with a warning each (`TabChannels::limit`)
- A gateway refusal (`RdpError::GatewayAuthentication`, HTTP 401/403 or a CAP/RAP code) is an authentication failure that is never retried; the session reports `RdpEvent::GatewaySignInRefused` first, so the tab asks for the gateway account rather than the server password
- Not supported: RPC over HTTP for legacy gateways (the library has an `RpchStream`; the app does not wire it), smart card and PAA gateway sign-in, showing a consent message (the library accepts it on the validating connect path, which has no callback for it), client-side enforcement of the gateway idle timeout
