# Forwarding: ports, X11 and agent

Audience: end users who tunnel TCP ports or graphical programs through SSH

Transitus can forward local, remote and dynamic (SOCKS5) ports and X11 over an SSH connection. The forwarding engine is built and tested, and the **SSH** tab of the session dialog stores the choices, but connecting does not use them yet. Today SSH sessions still open with no port forwarding, no X11 forwarding and no agent forwarding

## Status

| Feature | Engine | Set in the session dialog | Used when connecting |
| --- | --- | --- | --- |
| Local forward (`-L`) | Yes | Yes | Not yet implemented |
| Remote forward (`-R`) | Yes | Yes | Not yet implemented |
| Dynamic forward, SOCKS5 (`-D`) | Yes | Yes | Not yet implemented |
| X11 forwarding, see [X11 forwarding](x11-forwarding.md) | Yes | Yes | Not yet implemented |
| Agent forwarding | Yes | Yes | Not yet implemented |
| Jump hosts and proxies | Yes | Yes, the **Jump host** field of the [session dialog](sessions.md#jump-hosts-and-proxies) | Yes |

To reach a service behind an SSH host today, use a jump host session. For a SOCKS or HTTP proxy hop, the stored session data can carry one (see [Sessions](sessions.md#jump-hosts-and-proxies))

## Setting forwards in the session dialog

Open the session, choose the **SSH** tab and scroll to **Forwarding**:

- **Add forward** adds a row. Pick **Local (-L)**, **Remote (-R)** or **Dynamic SOCKS (-D)**, then enter the listen address and port and, for local and remote forwards, the host and port to connect to. An empty listen port lets the system pick a free one. A session can have at most 32 forwards
- A listen address beyond loopback (for example `0.0.0.0`) needs **Allow connections from other machines**, and the row then shows **Exposed to the network**. Two forwards cannot listen on the same address and port
- **Forward the SSH agent** lets the server use your agent's keys while connected; turn it on only for hosts you trust
- **X11 forwarding** is **Off**, **Untrusted** or **Trusted**; see [X11 forwarding](x11-forwarding.md). The editor only stores the choice

Saving is blocked while a row has a problem, and the message appears under that row

## How forwards behave in the engine

This is what to expect once a forward can be set from the window. The rules are enforced in the engine now:

- **Loopback by default.** Local and dynamic forwards listen on `127.0.0.1` only. Listening on other addresses needs an explicit per-forward opt-in and is refused when the administrator policy forbids it. When it is allowed, the session shows a warning that the forward is reachable from other machines
- **Remote forwards are matched.** Only connections that match a forward the client requested are accepted. Every other channel the server opens is rejected
- **SOCKS5 is parsed defensively.** The dynamic forward's handshake is bounded and fails closed, and can require a user name and password
- **Limits.** Each forward carries at most 256 simultaneous connections and bounds the SOCKS handshake and the connect to the local target of a remote forward to 10 seconds each
- **Cleanup.** Removing a forward, or the SSH session ending for any reason, closes its listeners, tunnelled connections and channels
- **Policy.** The engine takes a forwarding policy (everything allowed, loopback binds only, or forwarding off). The administrator policy has no such field yet, so no administrator setting can change it

X11 forwarding is untrusted by default, with a substitute cookie, and trusted forwarding needs an explicit confirmation: see [X11 forwarding](x11-forwarding.md)
