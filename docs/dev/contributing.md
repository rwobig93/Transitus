# Contributing

Audience: developers

The rules that CI enforces on every commit, and the one command that runs the same checks locally, are here. The commit message format and the git hook have their own page in the repository root, [CONTRIBUTING.md](../../CONTRIBUTING.md), which holds them and is not repeated here

Code, merge requests and pipelines are on GitLab. File bugs and feature requests as [GitHub issues](https://github.com/rwobig93/Transitus/issues), never as a merge request

## Quickstart: your first merge request

1. Build the project and run the checks once, so you know the tree is green: see [Build, test and package](build.md)
2. Install the git hooks (commit message and pre-push), once per clone

   ```bash
   lefthook install
   ```

3. Create a branch from `main`, make a focused change, and add or update tests
4. Run the fast checks before every push

   ```bash
   cargo xtask pre-push
   ```

   It runs, in order and stopping at the first failure: formatting, the toolchain pin and dev-only feature checks, commit-lint of `origin/main..HEAD` (`--base <ref>` changes the base), `cargo deny` (needs network for the advisory database), `cargo check --workspace --all-targets --locked` and the same check of the `fuzz/` workspace. It prints each step with its time, and takes about two minutes with a warm `target/`. With `lefthook install` it runs on every `git push`. Full clippy, the tests, the Linux build and packaging run in the merge request pipeline, which is the full gate; `cargo xtask ci` runs the host part of them locally if you want it before pushing
5. Commit with a Conventional Commits header, for example `fix(ssh): refuse a changed host key without the fingerprint`. See [Commit message format](../../CONTRIBUTING.md#commit-message-format)
6. Open a merge request into `main`. Squash on merge is off, so every commit of the branch must follow the same format

## What the pipeline checks

| Check | Command | Fails when |
| --- | --- | --- |
| Commit messages | `cargo xtask commit-lint` | A header is not `type(scope)!: subject`, or a `BREAKING CHANGE:` footer has no `!` on the header |
| Formatting | `cargo xtask fmt-check` | `cargo fmt` would change a file |
| Lint | `cargo xtask lint` | Clippy reports a warning, or a dev-only feature is enabled outside `[dev-dependencies]` |
| Tests | `cargo xtask test` | Any test fails |
| Dependencies | `cargo xtask deny` (`--only policy` and `--only advisories` run the two halves) | A license outside the allowed list, a known vulnerability, a yanked or unmaintained crate, or an unknown registry or git source |
| Secrets | GitLab secret detection | A secret is committed |

The git hooks are a convenience. The merge request pipeline is what gates a merge, and what a commit's type means for the version is in [Release process](release-process.md#how-a-release-happens)

## Code conventions

- **Style.** `rustfmt` defaults on edition 2024, 4-space indentation in Rust and 2-space in TOML and YAML, LF line endings (`.editorconfig`)
- **No `unsafe` by default.** The workspace denies `unsafe_code`. A crate that needs it adds a crate-level `#![allow(unsafe_code)]` with a `// SAFETY:` comment at each block, and the reason belongs in the review
- **Dev-only features.** A feature that must never reach a release, such as `transitus-vault/test-util`, is listed in `[workspace.metadata.transitus].dev-only-features` in the root `Cargo.toml`, and `cargo xtask lint` fails if a member enables it outside `[dev-dependencies]`
- **User-facing text.** Every string a user can read goes in `crates/transitus-app/src/strings/`, never inline in a widget. A test enforces this. Strings of the shared widgets go in `strings/ui.rs`, which takes no type of a feature. This is the seam for a future i18n framework; see [Architecture](architecture.md#user-facing-text-and-i18n)
- **UI components.** Buttons, pills, drawer, window and section headers come from `crates/transitus-app/src/widgets/ui/` (`ButtonKind`, `ButtonRow`, `Pill`/`PillKind`, `DrawerHeader`, `WindowHeader`, `SectionHeader`), and colors from `style.rs` and `theme::Derived`. A test rejects direct button styles, literal title sizes, local small-button helpers and iced `text::secondary`
- **Secrets.** Wrap secrets in `Secret<T>`, never log them, and never put them in a URL, an argument or an environment variable. Error text that reaches the UI must be safe to show: strip control characters from anything a server sent
- **Untrusted input.** A parser of data from the network, a server or a file you did not write is bounded, fails closed, never panics, and has a cargo-fuzz target in [`fuzz/`](../../fuzz/README.md)
- **Defaults are decisions.** A security-relevant default, such as which escape sequences are allowed or whether NLA is required, is documented in the user docs and should have a test that fails if it changes
- **Dependencies.** Prefer what is in the tree. A new crate must pass `cargo xtask deny` and appear correctly in the generated third-party notices; see [Third-party notices](build.md#third-party-notices). iced is pinned to 0.14 and moves only in a dedicated change, which also removes the advisory `ignore` entries in `deny.toml` that exist because of it (the `unused-ignored-advisory` check flags them)
- **Tests.** Put behaviour in plain types and test those. Protocol code is tested against an in-process server or the mocks, not the network. A test that needs hardware or Docker is `#[ignore]` or lives in `scripts/`, and says how to run it

## Where to add things

[Architecture, extension seams](architecture.md#extension-seams) lists where each kind of change goes and what must be updated with it, for example regenerating the API schema when the automation model changes

## Documentation

Docs live in `docs/`, one topic per file: `docs/user/` for end users, `docs/admin/` for administrators, `docs/dev/` for developers, and the root `README.md` as the entry point. When you change behaviour, change its page in the same merge request:

- State the audience on line 3 as `Audience: <role>` (`users`, `administrators`, `developers` or `maintainers`)
- Describe what the code does, and never describe a plan as shipped
- Task-oriented headings in sentence case, one command per code block, tables for parallel facts
- Use `-` instead of an em dash, and no emoji
- Link to a fact that lives elsewhere instead of copying it
- Add a new page to the index in [`docs/README.md`](../README.md), then run `cargo xtask docs-links` (`cargo xtask lint` and `pre-push` run it too): it fails on a broken link or anchor and on a page the index does not list

## Releases

Releases are cut by the pipeline from Conventional Commits, not by hand. See [Release process](release-process.md)
