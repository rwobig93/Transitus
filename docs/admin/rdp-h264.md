# RDP H.264 graphics (admin policy)

Audience: administrators

## What it does

An RDP session can let the server draw through the graphics pipeline (MS-RDPEGFX) with H.264 video, which is smoother for video and fast-moving content and uses less bandwidth than RemoteFX. Transitus decodes H.264 itself, with a decoder built into the program: there is nothing to download or install. H.264 is used when the **Use H.264 graphics** option of the session (RDP tab of the session editor, or the RDP protocol profile) is on; it is off by default

The separate **Use the graphics pipeline** option (same tabs, off by default, no policy key) draws through the pipeline with the codecs Windows prefers, progressive and ClearCodec, without H.264; with H.264 also on, the pipeline carries H.264 too. The H.264 policy does not affect it

With H.264 on, Transitus offers both H.264 modes: AVC420 and AVC444 (full colour H.264, sharper text and coloured edges). The server chooses; Windows sends AVC444 only when its group policy **Prioritize H.264/AVC 444 graphics mode for Remote Desktop Connections** is enabled

## Policies

| Setting | Windows (`HKLM\Software\Policies\Transitus`) | Linux (`/etc/transitus/policy.d/*.toml`) | Effect |
| --- | --- | --- | --- |
| RDP graphics pipeline with H.264 | `RdpH264` (DWORD) | `rdp_h264` | `0` or `false` turns H.264 off for every session and locks the session option off; `1`, `true` or unmanaged leaves it to each session |

```toml
rdp_h264 = false
```

A policy change reaches new tabs and reconnects once a setting is saved in Settings, as for every policy. A session that already uses H.264 when `RdpH264` turns it off keeps it until it reconnects and shows a warning meanwhile. Scripts and the automation API cannot turn the session option on while the policy locks it

Earlier versions loaded a separately downloaded H.264 library and had a policy for its path, `RdpH264Library` (Linux: `rdp_h264_library`). It no longer does anything: a policy file that still sets `rdp_h264_library` loads as before and lists the key in the policy problem list in Settings, and the `RdpH264Library` registry value is ignored. Remove both, and any copy of the library, at your convenience

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "The graphics pipeline failed (...); this session draws without it until you reconnect" | The server sent graphics pipeline data Transitus could not read, H.264 it could not decode included, so the connection ended | Nothing to fix on the client: the session reconnected once and draws with RemoteFX or bitmaps. Reconnecting by hand tries the pipeline again; if it fails again, report the server version and the reason |
| No H.264 although the option is on | `RdpH264` turns it off, or the server does not use H.264 | Check the policy; on the server, check that the graphics pipeline and H.264 are not turned off by its own policy |

## Related

- [Admin policy reference](policy-reference.md) lists every setting
- [Remote desktop](../user/remote-desktop.md) describes the session option for users
