# RDP H.264 graphics (admin policy and the OpenH264 library)

Audience: administrators

## What it does

An RDP session can let the server draw through the graphics pipeline (MS-RDPEGFX) with H.264 video, which is smoother for video and fast-moving content and uses less bandwidth than RemoteFX. Transitus decodes H.264 with Cisco's OpenH264 library, which it does not ship: Cisco's H.264 patent licence covers only Cisco's own binary when each user or administrator downloads it from Cisco. So H.264 needs two things:

- The **Use H.264 graphics** option of the session (RDP tab of the session editor, or the RDP protocol profile), off by default
- Cisco's OpenH264 library file on the computer, in one of the places below

When the option is on but the library is missing or is not Cisco's exact file, the session connects without the graphics pipeline and the server draws with RemoteFX or plain bitmaps, as with the option off. The tab shows a warning with the reason

The separate **Use the graphics pipeline** option (same tabs, off by default, no policy key) draws through the pipeline with the codecs Windows prefers, progressive and ClearCodec, without H.264; with H.264 also on and working, the pipeline carries H.264 too. The H.264 policy does not affect it

With the library, Transitus offers both H.264 modes: AVC420 and AVC444 (full colour H.264, sharper text and coloured edges). The server chooses; Windows sends AVC444 only when its group policy **Prioritize H.264/AVC 444 graphics mode for Remote Desktop Connections** is enabled

## Get Cisco's library

Transitus loads only OpenH264 2.7.0, and only the file Cisco publishes for the platform, checked against the SHA-256 Cisco publishes next to it. Any other file, another version included, is refused before it is loaded

| Platform | File | SHA-256 (Cisco) |
| --- | --- | --- |
| Windows x64 | `openh264-2.7.0-win64.dll` | `0ef5e7f3b38753b15c13afa0418d4d7805fa228e6adfd3e425bbf758cff1c288` |
| Windows ARM64 | `openh264-2.7.0-win-arm64.dll` | `2f8f11a40d1450fd5c7afc1c5e38b9f6ba6c95c47582845b16c0bfe154ed75a4` |
| Linux x64 | `libopenh264-2.7.0-linux64.8.so` | `1522f873a482923c5ec018a4415e1866898197528828c50f90fd300c94620df3` |
| Linux ARM64 | `libopenh264-2.7.0-linux-arm64.8.so` | `9ac664b0154fd0868491c2a904397b8a05779874c0603b8b1f16ad15de1ffd82` |

1. Download `https://ciscobinary.openh264.org/<file>.bz2`, for example `https://ciscobinary.openh264.org/openh264-2.7.0-win64.dll.bz2`. The [OpenH264 2.7.0 release](https://github.com/cisco/openh264/releases/tag/v2.7.0) lists every file and links Cisco's binary licence
2. Unpack it (`bzip2 -d <file>.bz2` on Linux, 7-Zip on Windows), keeping the file name
3. Compare its SHA-256 with the table and with `https://ciscobinary.openh264.org/<file>.signed.sha256.txt`:

```powershell
Get-FileHash .\openh264-2.7.0-win64.dll -Algorithm SHA256
```

```bash
sha256sum libopenh264-2.7.0-linux64.8.so
```

"OpenH264 Video Codec provided by Cisco Systems, Inc." Cisco's binary licence, with the conditions its patent licence sets, is reproduced in `THIRD-PARTY-NOTICES` in the application folder

## Where Transitus looks

| Order | Place | Who sets it |
| --- | --- | --- |
| 1 | The path in the `RdpH264Library` policy (Linux: `rdp_h264_library`) | Administrator. When set, it is the only place looked at |
| 2 | `openh264\<file>` in the user's data folder: `%LOCALAPPDATA%\Transitus\openh264\openh264-2.7.0-win64.dll` on Windows, `~/.local/share/Transitus/openh264/libopenh264-2.7.0-linux64.8.so` on Linux (`$XDG_DATA_HOME/Transitus` when set), `data\openh264` next to the program in portable mode | The user |

The library is checked and loaded at each connect, so a file put in place takes effect at the next connect without a restart. For one library for every user, put it in a folder only administrators can write to (for example `C:\Program Files\OpenH264\` or `/opt/openh264/`) and point `RdpH264Library` at it

## Policies

| Setting | Windows (`HKLM\Software\Policies\Transitus`) | Linux (`/etc/transitus/policy.d/*.toml`) | Effect |
| --- | --- | --- | --- |
| RDP graphics pipeline with H.264 | `RdpH264` (DWORD) | `rdp_h264` | `0` or `false` turns H.264 off for every session and locks the session option off; `1`, `true` or unmanaged leaves it to each session |
| OpenH264 library | `RdpH264Library` (string) | `rdp_h264_library` | The absolute path of Cisco's library file. A relative path is ignored and reported as a policy problem; an empty string leaves it unmanaged |

```toml
rdp_h264 = true
rdp_h264_library = "/opt/openh264/libopenh264-2.7.0-linux64.8.so"
```

A policy change reaches new tabs and reconnects once a setting is saved in Settings, as for every policy. A session that already uses H.264 when `RdpH264` turns it off keeps it until it reconnects and shows a warning meanwhile. Scripts and the automation API cannot turn the session option on while the policy locks it

## Troubleshooting

| Warning on the tab | Cause | Fix |
| --- | --- | --- |
| "no OpenH264 library at ..." | The file is not where Transitus looks | Put it there under Cisco's file name, or set `RdpH264Library` |
| "... is not Cisco's OpenH264 2.7.0 for this computer (its SHA-256 is ...)" | Another version, another platform's file, a file still packed as `.bz2`, or a modified file | Download the file for this platform from the table and check its SHA-256 |
| "... did not load: ..." | The file is Cisco's but the system refused to load it, for example blocked by application control | Allow the file in the application control policy |
| "The graphics pipeline failed (...); this session draws without it until you reconnect" | The server sent graphics pipeline data Transitus could not read, so the connection ended | Nothing to fix on the client: the session reconnected once and draws with RemoteFX or bitmaps. Reconnecting by hand tries the pipeline again; if it fails again, report the server version and the reason |
| No warning, but no H.264 either | The policy problem list in Settings names `RdpH264Library` (a relative path), or the server does not use H.264 | Use an absolute path; on the server, check that the graphics pipeline and H.264 are not turned off by its own policy |

## Related

- [Admin policy reference](policy-reference.md) lists every setting
- [Remote desktop](../user/remote-desktop.md) describes the session option for users
