# Contributing to Transitus

Audience: developers opening a merge request against this repository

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

### Merge requests with squash-on-merge

If a merge request is set to squash on merge, the merge request **title** becomes the squashed commit's message, so the title itself must also follow this format - the CI pipeline lints it separately from the per-commit history in that case

## Local hook setup

This repository ships a [lefthook](https://lefthook.dev/) config (`lefthook.yml`) that lints your commit message locally, before the commit is created, using the same code (`cargo xtask commit-lint`) the CI pipeline runs; install [lefthook](https://github.com/evilmartians/lefthook) once, then run:

```bash
lefthook install
```

from the repository root - after that, a malformed commit message is rejected at commit time instead of only being caught later in CI

This local hook is a convenience, not the enforcement mechanism: this GitLab instance's tier is not confirmed, and server-side push rules that could otherwise reject a bad commit message on the server are only available on paid tiers, so they are not relied on here - the `commit-lint`/`commit-lint-title` CI jobs on the merge request pipeline are what actually gate a merge

## Running the full quality pipeline locally

`cargo xtask ci` runs the same fmt-check, lint, test and deny stages as the CI pipeline's `lint`/`test`/`security` jobs, in the same order, stopping at the first failure:

```bash
cargo xtask ci
```
