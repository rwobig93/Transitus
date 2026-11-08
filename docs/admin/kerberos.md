# Kerberos (GSSAPI) single sign-on for SSH

Audience: administrators

This page explains how Transitus signs in to SSH servers with Kerberos tickets (`gssapi-with-mic`), what a Linux host needs and how to test it against Active Directory

## How it works

Transitus offers `gssapi-with-mic` (RFC 4462) with the Kerberos 5 mechanism only, using the signed-in user's existing tickets - it never asks for or stores a Kerberos password, and never reads ticket bytes itself

- Windows: the native SSPI `Kerberos` package and the LSA ticket cache (domain-joined machine, signed in with a domain account)
- Linux: the system GSSAPI library and the krb5 credential cache (`kinit`, `KRB5CCNAME`, `sssd`/`pam_krb5` tickets)
- The method is skipped silently (never an error) when there is no ticket, the TGT expired, the KDC is unreachable, the host has no SPN, or the GSSAPI library is missing - password or keyboard-interactive auth still follows in the configured order

The service principal is `host/<fqdn>` built from the host name as typed in the session, lower-cased, without DNS canonicalisation (like OpenSSH `GSSAPITrustDns no`) - connect to the name the server's keytab holds, not to an IP address or a CNAME

Credential delegation (forwardable tickets) is off by default and is enabled only per session (no admin policy key controls it), never because a server asks for it. The ticket is delegated only to the destination server, never to jump hosts

## Linux packaging and runtime

- Nothing links against Kerberos at build time: no `libkrb5-dev`, `pkg-config` or libclang is required
- At run time the library is loaded on demand: `libgssapi_krb5.so.2` (Debian/Ubuntu `libgssapi-krb5-2`, Fedora `krb5-libs`) or Heimdal `libgssapi.so.3`
- Packages should list it as a recommended (not required) dependency, so hosts without Kerberos still install and run
- Tickets must exist for the user running Transitus: `kinit user@REALM`, or SSSD/`pam_sss` on domain-joined hosts

## Automated end-to-end test (MIT KDC)

`scripts/kerberos-e2e.sh` starts an MIT krb5 KDC and an OpenSSH server with GSSAPI in a throwaway `public.ecr.aws/docker/library/rust:1.99.1-bookworm` container, gets a ticket for a test user and runs `crates/transitus-ssh/tests/kerberos_e2e.rs` (delegation off)

```sh
scripts/kerberos-e2e.sh
```

The image comes from Docker Hub by default; point `KRB5_E2E_IMAGE` at a mirror in the project registry for CI use

## Manual AD checklist (not automated)

A container KDC cannot reproduce Active Directory, so run these on a domain-joined Windows machine and a Linux host joined to the same domain, against a Windows-domain SSH server (OpenSSH for Windows with GSSAPI, or a Linux server joined via SSSD)

1. Baseline: signed in as a domain user, connect by FQDN with delegation off - status bar shows `Kerberos (SSPI)` or `Kerberos (GSSAPI)`, no password prompt
2. No ticket: `klist purge` (Windows) or `kdestroy` (Linux), reconnect - falls through to the next method with no error dialog
3. Expired TGT: wait out or backdate the ticket lifetime - same fall-through
4. SPN edge cases
   - connect by short name and by FQDN when both resolve - the short name only works if the domain search suffix expands it to the FQDN the SPN was registered for
   - connect via a DNS CNAME or load balancer - expected to fall through unless an SPN exists for that alias (`setspn -S host/alias server`)
   - connect by IP address - method is not applicable
   - server registered under a non-`host` class - set `KerberosConfig::service_class`
   - duplicate SPNs on two accounts (`setspn -X`) - the KDC refuses the ticket, expect fall-through
5. Delegation on (per session): on an account and service marked "trusted for delegation" verify a forwardable TGT arrives (`klist` on the server); on an account not trusted verify authentication still succeeds without delegation
6. Windows vs Linux delegation parity (Win32-OpenSSH#1606): repeat the delegation check above with constrained delegation (resource-based, protocol transition) on both clients and record differences - Windows SSPI and MIT/Heimdal GSSAPI decide delegation differently, so do not assume identical results
7. Cross-realm: connect from a client in one realm to a server in a trusted realm - needs `[capaths]` on Linux and works transparently on Windows
8. Clock skew beyond 5 minutes - authentication must fall through, not hang

## Code

Code: `crates/transitus-ssh/src/gssapi.rs`
