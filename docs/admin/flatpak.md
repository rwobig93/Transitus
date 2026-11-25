# Install Transitus as a Flatpak

Audience: administrators and Linux users

Linux users: [Quickstart](#quickstart), [What the sandbox allows](#what-the-sandbox-allows) and [Troubleshooting](#troubleshooting). Administrators and maintainers: [Differences from the other packages](#differences-from-the-other-packages) and [Build the Flatpak](#build-the-flatpak)

Transitus can run as a Flatpak (`tech.wobig.Transitus`). The Flatpak is built from this repository and installed from a repository you host or from a single bundle file. It is not on Flathub

## Quickstart

Prerequisites: Linux with a Flatpak release that knows `--socket=pcsc` and the Flathub remote (the app needs the `org.freedesktop.Platform` 26.08 runtime from it)

1. Get the bundle `transitus.flatpak`. Build it yourself with [the build steps](#build-the-flatpak) below

2. Install it for your user

   ```bash
   flatpak install --user ./transitus.flatpak
   ```

3. Start it

   ```bash
   flatpak run tech.wobig.Transitus
   ```

4. Check that it runs inside the sandbox: Settings shows the install type **Flatpak** under **Updates**

From a repository you host, add it once and install by name instead:

```bash
flatpak remote-add --user --if-not-exists transitus <repository-url>
flatpak install --user transitus tech.wobig.Transitus
```

## What the sandbox allows

Transitus asks for these permissions and no more. Each one is there for a feature; remove it with `flatpak override --user --no<permission>` and that feature stops working

| Permission | Feature that needs it |
| --- | --- |
| `--share=network` | All connections and the update check |
| `--share=ipc`, `--socket=wayland`, `--socket=fallback-x11` | The window, on Wayland or X11 |
| `--device=all` | Serial ports and FIDO security keys. Flatpak has no narrower class for either. It includes the GPU |
| `--socket=ssh-auth` | SSH agent sign-in and agent forwarding (`$SSH_AUTH_SOCK`) |
| `--socket=pcsc` | Smart cards and NFC security keys through the host `pcscd` |
| `--talk-name=org.freedesktop.secrets` | Keeping the vault key in the system keyring |
| `--system-talk-name=org.freedesktop.login1` | Locking the vault when the session locks or the computer suspends |
| `--system-talk-name=org.bluez` | Bluetooth (BLE) FIDO security keys for RDP WebAuthn |
| `--socket=pulseaudio` | Playing RDP session sound, when turned on for a session. Transitus never records |

Open and save dialogs and Open with... go through desktop portals, which need no permission. Your home folder is not shared: choose key files, imports and download folders in the portal's file chooser, or share a folder yourself

```bash
flatpak override --user --filesystem=~/.ssh:ro tech.wobig.Transitus
```

## Differences from the other packages

| Area | In the Flatpak |
| --- | --- |
| Updates | Transitus never installs itself. Update with `flatpak update`. The update window only announces a new release |
| Local shell sessions | They start inside the sandbox. They see the Flatpak runtime and the app's own folders, not your host programs or home folder. There is no host access to leave the sandbox |
| Administrator policy | The sandbox cannot read `/etc/transitus/policy.d/`, so a policy there is not applied. Use the MSI, deb or AppImage where policy must be enforced |
| Local automation API | The socket is inside the sandbox. A script or `transitus-cli` on the host needs `flatpak override --user --filesystem=xdg-run/transitus tech.wobig.Transitus` |
| Kerberos | The GSSAPI library is not part of the runtime, so Kerberos single sign-on is not available |
| Data folder | `~/.var/app/tech.wobig.Transitus/` (settings, sessions, vault, logs) |
| Smart cards | `pcscd` must run on the host. The polkit rule in [smartcard-linux.md](smartcard-linux.md) applies to the host |

`transitus-cli` is available as `flatpak run --command=transitus-cli tech.wobig.Transitus`

## Build the Flatpak

Prerequisites: `flatpak-builder`, `git`, `curl`, `python3` with `venv`, and the `org.freedesktop.Sdk` and `org.freedesktop.Sdk.Extension.rust-stable` 26.08 refs (the script installs them from Flathub)

1. Build into `target/flatpak/repo`

   ```bash
   scripts/flatpak/build.sh --bundle
   ```

2. Take the single-file bundle from `target/flatpak/transitus.flatpak`, or publish `target/flatpak/repo` on a web server and add it as a remote

The build is offline: `scripts/flatpak/build.sh --sources-only` writes `target/flatpak/cargo-sources.json` (one checksummed source per crate in `Cargo.lock`) without building. The manifest is [`packaging/flatpak/tech.wobig.Transitus.yml`](../../packaging/flatpak/tech.wobig.Transitus.yml); the Python runtime source and its SHA-256 repeat `packaging/python-runtime/manifest.toml`, so change both together when the runtime is bumped

The runtime's Rust extension lags the toolchain pinned in `rust-toolchain.toml`. If the build fails on a compiler error, check `rustc --version` in the build log against the pin first

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| No smart card readers | `pcscd` is not running on the host, or the `pcsc` socket was removed | Start `pcscd` ([smartcard-linux.md](smartcard-linux.md)), then `flatpak override --user --reset tech.wobig.Transitus` |
| The vault asks for the password every time | No Secret Service on the host, or the talk permission was removed | Run GNOME Keyring or KWallet; reset the overrides as above |
| A serial port is missing | You are not in the `dialout` group on the host | Add yourself to the group that owns the device and sign in again |
| The window has a generic icon in the task bar | The desktop file name differs from the window class `transitus` | Cosmetic; the launcher entry still works |
