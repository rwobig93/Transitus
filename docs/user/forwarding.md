# Forwarding: ports, X11 and agent

Audience: end users who tunnel TCP ports or graphical programs through SSH

Transitus forwards local, remote and dynamic (SOCKS5) ports, X11 and the SSH agent over an SSH connection. Each session stores its choices on the **SSH** tab of the session dialog, and they apply every time the session connects

## Status

| Feature | Set in the session dialog | Used when connecting |
| --- | --- | --- |
| Local forward (`-L`) | Yes | Yes |
| Remote forward (`-R`) | Yes | Yes |
| Dynamic forward, SOCKS5 (`-D`) | Yes | Yes, one that requires a SOCKS login reads it from a vault credential, see [SOCKS login](#socks-login) |
| X11 forwarding, see [X11 forwarding](x11-forwarding.md) | Yes | Yes, trusted mode after a confirmation on every connection |
| Agent forwarding | Yes | Yes |
| Jump hosts and proxies | Yes, the **Jump host** field of the [session dialog](sessions.md#jump-hosts-and-proxies) | Yes |

Forwarding applies to the session's own server only. Jump hosts on the way never forward ports, X11 or the agent

## Setting forwards in the session dialog

Open the session, choose the **SSH** tab and scroll to **Forwarding**:

- **Add forward** adds a row. Pick **Local (-L)**, **Remote (-R)** or **Dynamic SOCKS (-D)**, then enter the listen address and port and, for local and remote forwards, the host and port to connect to. An empty listen port lets the system pick a free one. A session can have at most 32 forwards
- A listen address beyond loopback (for example `0.0.0.0`) needs **Allow connections from other machines**, and the row then shows **Exposed to the network**. Two forwards cannot listen on the same address and port
- A dynamic forward can **Require a SOCKS user name and password**; see [SOCKS login](#socks-login)
- **Forward the SSH agent** lets the server use your agent's keys while connected; turn it on only for hosts you trust
- **X11 forwarding** is **Off**, **Untrusted** or **Trusted**; see [X11 forwarding](x11-forwarding.md)

Saving is blocked while a row has a problem, and the message appears under that row

## While the session is connected

- The status bar lists the running forwards on one line, for example `Forwards: L 8080 -> db:5432, D 1080`, with the port the system picked for an empty listen port. Hover over the line to see each forward with its listen address
- A forward that cannot start does not stop the session or the other forwards. The status bar shows a warning that names the forward and the reason, for example a listen port already in use or a remote forward the server refused
- With agent forwarding on, the status bar warns that the server can use your agent's keys for as long as the session is open
- Every warning stays in the status bar until the tab is closed
- Disconnecting stops every forward and closes its listeners. **Reconnect** starts them again on the new connection

## How forwards behave

- **Loopback by default.** Local and dynamic forwards listen on `127.0.0.1` unless the row says otherwise. Listening on other addresses needs **Allow connections from other machines** on that row and is refused when the administrator policy forbids it. When it is allowed, the session shows a warning that the forward is reachable from other machines
- **Remote forwards and the server.** A remote forward bound to `localhost` can still be exposed to other machines by a server configured with `GatewayPorts yes`; that is a server setting outside Transitus's control
- **Remote forwards are matched.** Only connections that match a forward the client requested are accepted. Every other channel the server opens is rejected
- **SOCKS5 is parsed defensively.** The dynamic forward's handshake is bounded and fails closed
- **Limits.** Each forward carries at most 256 simultaneous connections and bounds the SOCKS handshake and the connect to the local target of a remote forward to 10 seconds each
- **Cleanup.** The session ending for any reason (disconnect, reconnect, closed tab, lost connection) closes the forwards' listeners, tunnelled connections and channels
- **Policy.** An administrator can turn off port forwarding, forwards beyond loopback, agent forwarding and X11 forwarding. The session editor then shows that field with a lock and the stored value, and the session connects without the forbidden feature and says so in the status bar. See [SSH forwarding policy](../admin/ssh-forwarding-policy.md)

X11 forwarding is untrusted by default, with a substitute cookie: see [X11 forwarding](x11-forwarding.md)

## SOCKS login

A dynamic forward with **Require a SOCKS user name and password** asks the programs that use it for that login. Choose the **SOCKS login credential** under the option: a vault **Password** entry with a **Username** (the list shows every entry; one of another kind fails as described below). The session stores only the entry, never the login

- The login is read from the vault every time the forward starts, after connecting and after a reconnect, and nothing is asked: a reconnect needs no dialog
- The forward does not start, and the status bar warns with the reason, when no credential is chosen, the vault is locked, the entry was deleted, is not a Password entry or has no username. Unlock the vault and reconnect to start it. The other forwards of the session start as usual
- A forward that requires a login is never started open
- The vault asks before deleting an entry that a forward uses, see [the credential manager](vault.md#manage-credentials)

## Limits

- There is no panel to add or remove forwards while a session is connected
