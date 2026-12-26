# Contributing to Transitus

Audience: developers

This page covers the commit message format this project enforces and how to set up the local git hook that checks it before a commit is even created; for the broader developer toolchain (build, test, lint, package), see [`docs/dev/`](docs/dev/)

## Commit message format

Every commit header must follow Conventional Commits:

```text
type(optional scope)!: subject
```

- `type` is one of `feat`, `fix`, `perf`, `refactor`, `revert`, `docs`, `chore`, `ci`, `test`, `build`, `style`
- `scope` is optional and, when present, must be non-empty, e.g. `feat(vault): ...`
- `!` immediately before the colon is the **only** signal this project treats as a breaking change - see [Breaking changes](#breaking-changes) below
- `subject` must be non-empty
- The `subject` of a `feat`, `fix`, `perf` or breaking commit becomes a release note: write what users notice

Examples:

| Header | Valid | Why |
|---|---|---|
| `feat(vault): add argon2id kdf` | Yes | Known type, non-empty scope and subject, not breaking |
| `fix: correct off-by-one` | Yes | Known type, no scope needed, not breaking |
| `feat(vault)!: change wrap format` | Yes | `!` marks it breaking |
| `wip: try something` | No | `wip` is not an allowed type |
| `feat(vault): change wrap format`, with a `BREAKING CHANGE: ...` footer but no `!` | No | See below |

### Breaking changes

The Conventional Commits spec treats a `!` on the header and a `BREAKING CHANGE:` footer as equivalent ways to mark a breaking change, but this project deliberately diverges from that - **only `!` on the header counts**. A commit with a `BREAKING CHANGE:` (or `BREAKING-CHANGE:`) footer but no `!` on its header is rejected by the linter rather than silently treated as non-breaking, so you are forced to add the `!` instead of relying on the footer alone:

```text
feat(vault)!: change wrap format

BREAKING CHANGE: old vaults must be re-wrapped before upgrading
```

is valid; the same body without the `!` on the header line is not

### Merge requests

Squash on merge is off for this project, so the commits of a merge request are the commits that land, and each one must follow this format. The `commit-lint:linux` job lints them on the merge request pipeline

## Local hook setup

This repository ships a [lefthook](https://lefthook.dev/) config (`lefthook.yml`) that lints your commit message locally, before the commit is created, using the same code (`cargo xtask commit-lint`) the CI pipeline runs; install [lefthook](https://github.com/evilmartians/lefthook) once, then run:

```bash
lefthook install
```

from the repository root - after that, a malformed commit message is rejected at commit time instead of only being caught later in CI

This local hook is a convenience, not the enforcement mechanism: server-side push rules, which could reject a bad commit message on the server, are a paid-tier GitLab feature and are not used - the `commit-lint:linux` CI job on the merge request pipeline is what actually gates a merge

## Checks before you push

The checks to run before a push, the code conventions and the documentation rules are in [Contributing, developer guide](docs/dev/contributing.md)

## Community

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md). Report a vulnerability by email as described in the [Security policy](SECURITY.md), never in a public issue. Code, merge requests and pipelines are on [GitLab](https://gitlab.wobig.tech/applications/transitus), and merge requests start from the template in [`.gitlab/merge_request_templates/`](.gitlab/merge_request_templates/). Bug reports and feature requests go to [GitHub issues](https://github.com/rwobig93/Transitus/issues) and start from its issue forms
