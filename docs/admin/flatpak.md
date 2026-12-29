# Install Transitus as a Flatpak

Audience: users, administrators

Linux users: [Quickstart](#quickstart), [Update](#update), [What the sandbox allows](#what-the-sandbox-allows) and [Troubleshooting](#troubleshooting). Administrators and maintainers: [Host your own repository](#host-your-own-repository), [Differences from the other packages](#differences-from-the-other-packages) and [Build the Flatpak](#build-the-flatpak)

Transitus can run as a Flatpak (`tech.wobig.Transitus`). The bundle `transitus-<version>-linux-x86_64.flatpak` is on the page of every release from the first one that has it. It is not on Flathub

## Quickstart

Prerequisites: Linux on x86_64 with a Flatpak release that knows `--socket=pcsc`. The first install must reach Flathub for the `org.freedesktop.Platform` 26.08 runtime. You do not have to add Flathub yourself: the bundle names it and Flatpak adds it (answer yes if it asks)

1. Download `transitus-<version>-linux-x86_64.flatpak` and `SHA256SUMS` from the [releases page](https://github.com/rwobig93/Transitus/releases)

2. Check the file in the download folder. The line it prints ends in `OK`

   ```bash
   sha256sum --check --ignore-missing SHA256SUMS
   ```

   The [release process](../dev/release-process.md#verify-a-release) also shows how to verify the release signature

3. Install it for your user

   ```bash
   flatpak install --user ./transitus-<version>-linux-x86_64.flatpak
   ```

4. Start it

   ```bash
   flatpak run tech.wobig.Transitus
   ```

5. Check that it runs inside the sandbox: Settings shows the install type **Flatpak** under **Updates**

## Update

Transitus does not update itself in a Flatpak. The update window announces a new release and links to its release page

For a copy installed from a downloaded file, download the new file, check it as above and install it over the old one

```bash
flatpak install --user ./transitus-<version>-linux-x86_64.flatpak
```

Use the same scope as the first time: `--user`, or `--system` for an install for all users. The other scope makes a second copy. Sessions and settings stay in `~/.var/app/tech.wobig.Transitus/`. To go back, install the older file the same way

`flatpak update` still updates the runtime, but not a copy of Transitus installed from a file. For a copy from a repository, see [Host your own repository](#host-your-own-repository)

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
| Updates | Transitus never installs itself. Install the next file over the old one, or run `flatpak update` for a copy from a repository, see [Update](#update). The update window only announces a new release |
| Local shell sessions | They start inside the sandbox. They see the Flatpak runtime and the app's own folders, not your host programs or home folder. There is no host access to leave the sandbox |
| Administrator policy | The sandbox cannot read `/etc/transitus/policy.d/`, so a policy there is not applied. Use the MSI, deb or AppImage where policy must be enforced |
| Local automation API | The socket is inside the sandbox. A script or `transitus-cli` on the host needs `flatpak override --user --filesystem=xdg-run/transitus tech.wobig.Transitus` |
| Kerberos | The GSSAPI library is not part of the runtime, so Kerberos single sign-on is not available |
| Data folder | `~/.var/app/tech.wobig.Transitus/` (settings, sessions, vault, logs) |
| Smart cards | `pcscd` must run on the host. The polkit rule in [smartcard-linux.md](smartcard-linux.md) applies to the host |

`transitus-cli` is available as `flatpak run --command=transitus-cli tech.wobig.Transitus`

## Host your own repository

Administrators can publish `target/flatpak/repo`, which the [build from source](#build-the-flatpak) makes, on a web server. Only a copy installed this way gets new versions of Transitus through `flatpak update`

Flatpak refuses a repository without a signature by default, and the build does not sign. Sign it with your own GPG key after every build, before you publish it, and give users the public key:

```bash
flatpak build-sign target/flatpak/repo --gpg-sign=<key-id>
flatpak build-update-repo target/flatpak/repo --gpg-sign=<key-id>
gpg --export <key-id> > transitus-repo.gpg
```

Users add the repository once and install by name:

```bash
flatpak remote-add --user --if-not-exists --gpg-import=transitus-repo.gpg transitus <repository-url>
flatpak install --user transitus tech.wobig.Transitus
```

## Build the Flatpak

The release file comes from `cargo xtask package flatpak`, run in the Linux CI image (`ci/linux/Dockerfile`). It packs the release build of the other Linux packages and writes `target/package/dist/transitus-<version>-linux-x86_64.flatpak`

`scripts/flatpak/build.sh` builds from source with `flatpak-builder` and is not run in CI. Prerequisites: `flatpak-builder`, `git`, `curl`, `python3` with `venv`, and the `org.freedesktop.Sdk` and `org.freedesktop.Sdk.Extension.rust-stable` 26.08 refs (the script installs them from Flathub)

1. Build into `target/flatpak/repo`

   ```bash
   scripts/flatpak/build.sh --bundle
   ```

2. Take the single-file bundle from `target/flatpak/transitus.flatpak`, or publish `target/flatpak/repo` as above

The build is offline: `scripts/flatpak/build.sh --sources-only` writes `target/flatpak/cargo-sources.json` (one checksummed source per crate in `Cargo.lock`) without building. The manifest is [`packaging/flatpak/tech.wobig.Transitus.yml`](../../packaging/flatpak/tech.wobig.Transitus.yml); the Python runtime source and its SHA-256 repeat `packaging/python-runtime/manifest.toml`, so change both together when the runtime is bumped

The runtime's Rust extension lags the toolchain pinned in `rust-toolchain.toml`. If the build fails on a compiler error, check `rustc --version` in the build log against the pin first

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| No smart card readers | `pcscd` is not running on the host, or the `pcsc` socket was removed | Start `pcscd` ([smartcard-linux.md](smartcard-linux.md)), then `flatpak override --user --reset tech.wobig.Transitus` |
| The vault asks for the password every time | No Secret Service on the host, or the talk permission was removed | Run GNOME Keyring or KWallet; reset the overrides as above |
| A serial port is missing | You are not in the `dialout` group on the host | Add yourself to the group that owns the device and sign in again |
| The window has a generic icon in the task bar | The desktop file name differs from the window class `transitus` | Cosmetic; the launcher entry still works |
