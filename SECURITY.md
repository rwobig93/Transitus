# Security policy

Audience: users and security researchers

## Supported versions

Security fixes go into the latest 1.x release. Older releases do not receive fixes, so update to the latest version first: see [Updates](docs/user/updates.md)

## Report a vulnerability

Email **security@wobigtech.net**. Do not open a public issue, merge request or discussion for a vulnerability

Include:

- The Transitus version, from `transitus-cli --version`
- Your operating system and whether Transitus is installed, portable or a Flatpak
- What an attacker needs (network position, access to a file, a malicious server) and what they gain
- Steps or a proof of concept that reproduce it, with logs where they help. Remove passwords, keys and host names you do not want to share

## What to expect

Transitus is maintained by a small team, so these are intentions and not guarantees:

- You get an acknowledgement within about 7 days
- You get an assessment, and a fix plan if the report is valid, within about 30 days
- Fixes ship in a normal release, and the release notes credit the reporter unless you ask not to be named

## Coordinated disclosure

Give the maintainers a reasonable time to ship a fix before you publish details. 90 days from your report is the default. Tell us if you need a different timeline, for example because the issue is already exploited. We will tell you when the fix is released so you can publish

## Scope

In scope:

- The Transitus client application, `transitus-cli`, the local automation API and the scripting runtimes
- The update path: manifest and package signature verification and the installers
- The credential vault, exported files and imported files
- The packages published on the [releases page](https://gitlab.wobig.tech/applications/transitus/-/releases)

Out of scope:

- Weaknesses in the servers you connect to, or in a protocol itself, that Transitus does not make worse
- Findings that need an attacker who already controls your user account or can edit your settings files
- Known third-party advisories that the project tracks and has reviewed, listed in the [security model](docs/dev/security-model.md)

How Transitus is designed to resist attack is in the [security model](docs/dev/security-model.md)
