# Forwarding: ports, X11 and agent

Audience: end users who tunnel TCP ports or graphical programs through SSH

Transitus can forward local, remote and dynamic (SOCKS5) ports and X11 over an SSH connection. The forwarding engine is built and tested, but the app does not yet offer it: the session dialog has no forwarding fields, and no setting, panel or script call turns a forward on. Today SSH sessions open with no port forwarding, no X11 forwarding and no agent forwarding

## Status

| Feature | Engine | Available from the window |
| --- | --- | --- |
| Local forward (`-L`) | Yes | Not yet implemented |
| Remote forward (`-R`) | Yes | Not yet implemented |
| Dynamic forward, SOCKS5 (`-D`) | Yes | Not yet implemented |
| X11 forwarding, see [X11 forwarding](x11-forwarding.md) | Yes | Not yet implemented |
| Agent forwarding | Yes | Not yet implemented. Sessions never enable it |
| Jump hosts and proxies | Yes | Yes, the **Jump host** field of the [session dialog](sessions.md#jump-hosts-and-proxies) |

To reach a service behind an SSH host today, use a jump host session. For a SOCKS or HTTP proxy hop, the stored session data can carry one (see [Sessions](sessions.md#jump-hosts-and-proxies))

## How forwards behave in the engine

This is what to expect once a forward can be set from the window. The rules are enforced in the engine now:

- **Loopback by default.** Local and dynamic forwards listen on `127.0.0.1` only. Listening on other addresses needs an explicit per-forward opt-in and is refused when the administrator policy forbids it. When it is allowed, the session shows a warning that the forward is reachable from other machines
- **Remote forwards are matched.** Only connections that match a forward the client requested are accepted. Every other channel the server opens is rejected
- **SOCKS5 is parsed defensively.** The dynamic forward's handshake is bounded and fails closed, and can require a user name and password
- **Limits.** Each forward carries at most 256 simultaneous connections and bounds the SOCKS handshake and the connect to the local target of a remote forward to 10 seconds each
- **Cleanup.** Removing a forward, or the SSH session ending for any reason, closes its listeners, tunnelled connections and channels
- **Policy.** The engine takes a forwarding policy (everything allowed, loopback binds only, or forwarding off). The administrator policy has no such field yet, so no administrator setting can change it

X11 forwarding is untrusted by default, with a substitute cookie, and trusted forwarding needs an explicit confirmation: see [X11 forwarding](x11-forwarding.md)
