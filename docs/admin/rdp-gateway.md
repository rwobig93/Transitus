# RD Gateway (administrators)

Audience: administrators

Transitus connects RDP sessions through a Windows RD Gateway over HTTPS. Users set the gateway per session or inherit it from an RDP protocol profile, see [RD Gateway](../user/remote-desktop.md#rd-gateway) in the user guide. There is no policy key of its own: you hand out a gateway through a provided protocol profile

## What Transitus supports

| Area | Supported | Not supported |
| --- | --- | --- |
| Transport | The HTTP transport: WebSocket first, then the two HTTP channels | RPC over HTTP (gateways of Windows Server 2008 R2 and older) |
| Gateway sign-in | Negotiate (Kerberos, else NTLM), NTLM, Basic | Smart card and pluggable (PAA) sign-in, an access token |
| Gateway certificate | The operating system's trust store, then the user's pins for gateways | Revocation checks of the gateway certificate |
| Route to the gateway | Direct | A jump host, a proxy, an app-wide custom proxy, a system proxy for the gateway's host |
| Gateway policies | Connection (CAP) and resource (RAP) authorization refusals, device redirection limits for the clipboard and drives | Showing a consent message (it is accepted), enforcing the gateway's idle timeout on the client |

## Hand out a gateway

Put the gateway into a provided RDP profile ([Provide protocol profiles](protocol-profiles-policy.md)). Sessions that use the profile, or all RDP sessions when users make it their default, connect through the gateway. On Linux, in a file in `/etc/transitus/policy.d/` (this is the RDP profile of the example on that page):

```toml
[[protocol_profiles]]
protocol = "rdp"
id = "5daf6e84-70c1-4152-9e9b-a26fc0418d55"
name = "Desktops"
endpoint = { port = 3390 }
connect = { attempts = 3 }
rdp = { gateway = { host = "rdgw.example.com", credential = "same_as_session" } }
```

- `host` is a host name or address without scheme, path or port; `port` is optional and defaults to 443
- `credential` is `"same_as_session"` (the user's account for the server also signs in to the gateway) or `"ask"` (the connect dialog asks for the gateway account each time). A provided profile cannot name a vault entry, because the vault is per user
- On Windows the same profile goes into the `ProtocolProfiles` registry key as one inline table, see [Windows](protocol-profiles-policy.md#windows)

A provided gateway is a default, not a lock: a session can set **None** or its own gateway, and no key requires or locks a gateway yet

## Proxy and firewall

- The client needs outbound TCP to the gateway's port (443 unless you set another). The gateway, not the client, reaches the RDP servers (3389 or the session's port)
- The gateway is connected to directly. While policy sets a custom proxy (`ProxyMode = Custom`), every gateway session is refused with a clear message, never connected around the proxy. With `System`, a gateway session connects only while no system proxy applies to the gateway's host: add the host to `NO_PROXY` or the Internet Settings `ProxyOverride` when it is reachable directly. See [Proxy configuration](deployment.md#proxy-configuration)
- A session with its own jump host or proxy and a gateway is refused the same way

## Certificates

Transitus first checks the gateway certificate against the operating system's trust store (the Windows certificate store, on Linux the system CA bundle), without revocation checks. A gateway whose certificate comes from a public CA, or from an internal CA you deploy to the machines' trust store, connects without a question. Otherwise users get the **Unknown RD Gateway certificate** question and can trust the certificate once or pin it; pins live in `rdp/gateway-certificates` in each user's data folder, apart from the RDP server pins. Once a gateway certificate is pinned, every connect first opens one extra direct TLS connection to the gateway (no proxy, 15 s timeout) and compares the certificate with the pin, so a certificate that differs from the pin asks the changed-certificate question even when the trust store vouches for it; a failed check fails the connect. The check runs on a connection of its own, so it catches a replaced certificate, not an attacker who presents the pinned certificate to the check and another one to the gateway connection. [`ForbidChangedIdentityUpdate`](changed-identity-policy.md) applies to gateway certificates as well. The RDP server behind the gateway is checked as usual after the gateway

## Kerberos to the gateway

Negotiate uses Kerberos when Transitus finds a domain controller (KDC) for the account's realm: through `SSPI_KDC_URL_<REALM>` or `SSPI_KDC_URL` (for example `tcp://dc01.example.com:88`), `krb5.conf` or DNS SRV records. It falls back to NTLM otherwise. Use the user principal name or `DOMAIN\user` as the account. A KDC proxy (MS-KKDCP) is not used

## Gateway policies

- A refusal by the gateway's connection or resource authorization policy ends the connection as a failed sign-in naming the gateway; Transitus does not retry it on its own and asks for the gateway account on the next try
- When the gateway's device redirection settings turn off the clipboard or drives, Transitus keeps the clipboard and the shared folder off for that session and shows a warning. Smart card redirection is never turned off by the gateway

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "An RD Gateway cannot be combined with a jump host or proxy" | A custom proxy, a system proxy for the gateway's host, or the session's own jump host or proxy | Remove the proxy or jump host, or bypass the system proxy for the gateway's host |
| Sign-in failed naming the gateway and HTTP 401 or 403 | The gateway refused the account | Check the gateway account; the next try asks for it |
| Sign-in failed with `E_PROXY_NAP_ACCESSDENIED` or `E_PROXY_RAP_ACCESSDENIED` | The connection (CAP) or resource (RAP) authorization policy refused the user or the server | Add the user to the CAP's group or the server to the RAP's resource group |
| "asks for a sign-in this client does not support" | The gateway requires smart card or PAA sign-in | Allow password sign-in on the gateway for these users |
