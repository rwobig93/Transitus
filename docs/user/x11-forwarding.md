# X11 forwarding

Audience: users

X11 forwarding is off by default and is turned on per session. When it is on, a graphical program started in the SSH session opens its window on your local screen

Status: untrusted forwarding works when the session connects. Trusted forwarding asks for your confirmation each time the session connects, see [Trusted mode](#trusted-mode)

## Quickstart

1. Have a local X server running (see [Local X server](#local-x-server))
2. Open the session, choose the **SSH** tab and set **X11 forwarding** to **Untrusted**
3. Connect, then start a graphical program on the host, for example `xclock`
4. The window opens on your desktop

If anything stops forwarding from working, the session still connects and a warning in its warnings pill (bottom right of the status bar) tells you why. Transitus looks for the local X server when the session connects, so starting the X server and reconnecting is enough

## Local X server

| System | What you need |
| --- | --- |
| Linux (X11 or XWayland) | Nothing extra - Transitus uses your `DISPLAY` |
| Windows | An X server such as VcXsrv or X410, started before you connect |

On Windows there is no built-in X server. Install VcXsrv or X410, start it, then enter its address in the **X server** field of the session's X11 settings, in `host:display` form. For a server on the same machine that is usually:

```text
localhost:0
```

The address `tcp:HOST:PORT` also works when the server listens on a port other than 6000 plus the display number

If the server cannot be reached, Transitus shows a warning naming the address it tried and starts the session without X11

## Untrusted and trusted forwarding

| Mode | What the remote host can do | Default |
| --- | --- | --- |
| Untrusted | Show windows and receive input for its own windows only - the X server blocks reading other windows and injecting keystrokes into them | Yes |
| Trusted | Everything you can do in your X server: read the screen, capture keystrokes, control other windows | No |

Untrusted mode needs the X SECURITY extension in your X server. Some servers do not have it, including XWayland. Without it the session runs with no X11 and a warning says untrusted forwarding is unavailable. Transitus never switches to trusted mode on its own

In both modes the remote host only ever receives a random substitute for your X authentication cookie. Transitus swaps in the real one locally, so your real cookie never leaves your machine

In untrusted mode the cookie your X server issues has no expiry, so a long session does not break. Transitus keeps it in memory only and revokes it when the session ends. If Transitus crashes, that cookie stays valid, with no process holding it, until the X server restarts

### Trusted mode

Trusted mode gives the remote host full access to your local X server for as long as the connection is open. Choose it only for hosts you fully control

Every time a session set to **Trusted** connects, and every time it reconnects, Transitus asks first:

1. After you sign in, a dialog titled **Allow trusted X11 forwarding to host:port?** names the host the session connects to and repeats the warning. Nothing is sent to the host until you answer
2. **Do not forward** is selected when the dialog opens, and Escape picks it too. Pressing Enter on the selected button denies. To allow, press Tab to **Forward (trusted)** and activate it
3. If you allow, the session starts with trusted forwarding and the warnings pill lists the trusted-forwarding warning for as long as the session is open
4. If you deny, or do not answer within 2 minutes, the session still connects but without X11, and the status bar says X11 forwarding was not enabled. Transitus never switches to untrusted forwarding in its place

The answer is not remembered: the next connection asks again. If your administrator has turned X11 forwarding off, the session connects without X11 and you are not asked; see [SSH forwarding policy](../admin/ssh-forwarding-policy.md)

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Warning "no local X server" | On Linux `DISPLAY` is not set, on Windows no address is configured | Start a desktop session or X server, or enter the X server address in the session's X11 settings |
| Warning "the local X server at ... is unreachable" | The X server is not running or is listening elsewhere | Start it, check the address and that it accepts connections from this machine |
| Warning "the local X server refused the connection" | The X server did not accept your cookie | Check `XAUTHORITY`, or on Windows start the X server with access control matching your setup |
| Warning "does not support the SECURITY extension" | Untrusted mode is not available on this X server | Use an X server with the extension, or choose trusted mode if you fully trust the host |
| Warning that the server refused X11 forwarding | The host has `X11Forwarding no` in its `sshd_config` | Ask the host administrator to enable it |
| Program says "Can't open display" | The host has no `xauth` installed, or `DISPLAY` was not set by the host | Install `xauth` on the host and check `echo $DISPLAY` inside the session |

## Next steps

- [Forwarding](forwarding.md) for port and agent forwarding
- [Sessions](sessions.md#warnings-you-may-see) for the warnings X11 problems raise
