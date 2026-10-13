# Release process

Audience: maintainers who configure, run or troubleshoot Transitus releases

Releases are fully automated: every push to `main` that contains a releasable Conventional Commit gets a `vX.Y.Z` tag, and every protected `vX.Y.Z` tag pipeline builds all packages, signs a release manifest with minisign and publishes a GitLab Release at <https://gitlab.wobig.tech/applications/transitus/-/releases>

## How a release happens

1. A merge lands on `main`. The normal lint, test, security, build and `package:*` jobs run
2. `plan-release` runs `xtask version next` and stores the answer as an artifact
3. `tag-release` reads that answer:
   - `<version> (no release)` - logs `no releasable commits since v<version> ... - not tagging` and exits 0 without contacting the remote
   - `<version>` - pushes one annotated tag `v<version>` on the pipeline's commit using `RELEASE_TOKEN`
4. The tag push starts a tag pipeline: `package:*` (both runners), then `merge-sha256sums`, `release-notes`, `sign-manifest` and `publish-release`

Which commits are releasable, and the pre-1.0 bump rule, is defined in [`xtask/src/commands/version.rs`](../../xtask/src/commands/version.rs)

A Maintainer can also cut a release by pushing a `vX.Y.Z` tag by hand; the tag pipeline is identical

## Versions

Versions come from Conventional Commits, and only the header counts: a `!` before the colon is the one breaking-change signal, and a `BREAKING CHANGE:` footer without it is rejected by [commit lint](../../CONTRIBUTING.md#breaking-changes). While the major version is 0, which it is until the first deliberate 1.0.0:

| Commit type | Next version |
| --- | --- |
| `!` (any type), `feat` | Minor bump, for example `0.3.1` to `0.4.0` |
| `fix`, `perf`, `refactor`, `revert` | Patch bump |
| `docs`, `chore`, `ci`, `test`, `build`, `style` | No release |

With no `v*` tag yet, the first release is `0.1.0`. From 1.0 on, `!` bumps the major and `feat` the minor. Preview the next version with `cargo xtask version next`; its output is the version, or `<version> (no release)`. A built package takes its version from `--version`, else `CI_COMMIT_TAG`, else `0.0.0-dev`, so a local build is never mistaken for a release. `cargo xtask changelog` and `cargo xtask release-notes --tag vX.Y.Z` render the notes with git-cliff, using [`cliff.toml`](../../cliff.toml); lines are sorted by scope within each group, unscoped lines last

## Pipeline jobs

Defined in [`ci/release.yml`](../../ci/release.yml); the shell steps live in [`scripts/release/`](../../scripts/release/) so they can be run and tested locally

| Job | Pipeline | Secret in scope | What it does |
|---|---|---|---|
| `plan-release` | `main` push | none | `xtask version next` -> `target/release/next-version.txt` |
| `tag-release` | `main` push | `RELEASE_TOKEN` | [`tag-release.sh`](../../scripts/release/tag-release.sh): tag and push, or log a no-op |
| `package:*` | tag | none | builds MSI, zip, deb, AppImage and tarball ([`ci/package.yml`](../../ci/package.yml)) |
| `merge-sha256sums` | tag | none | `xtask release-manifest --notes-file target/release/release-notes.md` -> canonical `SHA256SUMS` + `release-manifest.json` with the notes embedded (needs `release-notes`) |
| `release-notes` | tag | none | `xtask release-notes` -> `release-notes.md` for this tag only |
| `sign-manifest` | tag | `MINISIGN_SECRET_KEY_B64`, `MINISIGN_KEY_PASSWORD` | [`sign-manifest.sh`](../../scripts/release/sign-manifest.sh) -> `release-manifest.json.minisig`. Refuses a manifest without `release_notes` before it touches a secret |
| `publish-release` | tag | `CI_JOB_TOKEN` only | [`publish-release.sh`](../../scripts/release/publish-release.sh): verify, upload, `glab release create` |

Release jobs only run on protected refs: `main` push pipelines, and tags matching `^v[0-9]+\.[0-9]+\.[0-9]+$` with `CI_COMMIT_REF_PROTECTED == "true"`

### Release assets

Every asset is uploaded to the Generic Package Registry as package `transitus`, version `X.Y.Z`, and linked from the release:

- `transitus-X.Y.Z-windows-x86_64.msi`, `transitus-X.Y.Z-windows-x86_64.zip`
- `transitus-X.Y.Z-linux-x86_64.deb`, `transitus-X.Y.Z-linux-x86_64.AppImage`, `transitus-X.Y.Z-linux-x86_64.tar.gz`
- `SHA256SUMS` - `sha256sum -c` format, one line per package
- `release-manifest.json` - schema version, name, version, tag, commit, each asset's name, kind, OS, architecture, size and SHA-256, and the `release_notes`
- `release-manifest.json.minisig` - minisign signature by key `23E96C26D7128E8C`

The manifest carries the version so the update client can refuse a version lower than or equal to the installed one. The app calls the `transitus-update` crate, which finds the latest release, verifies this manifest against either embedded minisign key when it checks (a bad signature is never announced), verifies it again before installing, checks the asset size and SHA256 and installs per install type. The user and admin pages for updates are [Updates](../user/updates.md) and [Update check policy](../admin/update-check-policy.md)

#### Signed release notes

The notes the update dialog shows come from the signed manifest, not from the unsigned GitLab release description, so they are as trustworthy as the version and the hashes. They are shown as plain text

- `xtask release-manifest --notes-file <file>` reads `release-notes.md`, turns CRLF into LF, drops control characters other than newline and tab, trims it and cuts it to 16 KiB at a character boundary, ending a cut text with a `...` line. The result is the `release_notes` string of the manifest, which stays schema version 1 (an optional, additive field, so older clients ignore it). In a tag pipeline (`CI_COMMIT_TAG` set) a missing flag, a missing file or empty notes fail the command. Elsewhere the field is left out with a warning
- `sign-manifest.sh` signs the whole file, so the notes are covered. In a tag pipeline it refuses a manifest without non-empty `release_notes`, before any secret is read
- `publish-release.sh` fails unless the signed notes equal `release-notes.md`, or are its first 16 KiB followed by the `...` line. The same text is still published as the release description for people on the release page. Notes that needed cleaning (a CR or a control character) fail the check, so keep `release-notes.md` clean

Every package contains the `LICENSE` and a `THIRD-PARTY-NOTICES` file generated at build time, see [Third-party notices](build.md#third-party-notices)

Verify a download by hand:

```bash
minisign -V -p packaging/keys/transitus.pub -m release-manifest.json
```

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

### Signing keys

| File | Key ID | Role |
|---|---|---|
| [`packaging/keys/transitus.pub`](../../packaging/keys/transitus.pub) | `23E96C26D7128E8C` | Signs every release today |
| [`packaging/keys/transitus-next.pub`](../../packaging/keys/transitus-next.pub) | `A5771C1D4CABF440` | Rotation key, shipped ahead of use so clients already trust it when the primary is retired |

Both secret keys are held offline by the maintainer. `sign-manifest` refuses to publish a signature that does not verify against `packaging/keys/transitus.pub`

## Security model

- **Tag creation** uses `RELEASE_TOKEN`, a project access token, because `CI_JOB_TOKEN` cannot push tags. The token is passed to git through a credential helper that reads it from the environment, so it never appears in a URL, argument or config file
- **No secret during compilation** - protected variables reach every job on a protected ref, including `package:*`, which compiles third-party crates. Each secret is therefore also limited to a GitLab environment scope, and only the job that needs it declares that environment with `action: prepare` (grants the environment's variables without recording a deployment). Those jobs build nothing: the version and manifest are computed by secret-free jobs first
- **Signing key handling** - `sign-manifest.sh` forces `set +x`, fails closed if either variable is missing or empty, decodes the key into a `0700` directory on `/dev/shm` (tmpfs, never inside the project directory), pipes the password to minisign on stdin, runs minisign with both variables removed from its environment, and deletes the key in an `EXIT` trap that also fires on `INT`/`TERM`/`HUP`. The job's `after_script` removes the same temp pattern again if the shell was killed outright
- **Publish gates** - `publish-release.sh` refuses to upload anything unless every asset matches `SHA256SUMS`, the manifest signature verifies against the committed public key, the manifest version matches the tag, and the signed release notes match `release-notes.md`. `glab release create --no-update` makes a re-run fail instead of rewriting a published release
- **No re-tag loop** - `tag-release` only matches branch push pipelines, `tag-release.sh` refuses to run when `CI_COMMIT_TAG` is set, and a tag push adds no commit to `main`
- **Races** - `tag-release` uses `resource_group: release-tagging`, skips when the tag already exists on the remote, and skips when its commit is no longer the tip of `main` (the newer pipeline tags instead)
- Do not enable `CI_DEBUG_TRACE` on release pipelines: it dumps job variables into the log

## One-time setup

Completed by the maintainer on 2026-09-28, except the environment-scope step, which this pipeline design adds and which is still required. None of these settings is assumed to be correct: confirm each one with the verification below before the first release

| # | Setting | Expected state | Status |
|---|---|---|---|
| 1 | minisign keypairs | Primary `23E96C26D7128E8C` and next `A5771C1D4CABF440` generated offline; public keys committed under `packaging/keys/` | Completed 2026-09-28 |
| 2 | `MINISIGN_SECRET_KEY_B64` | Primary secret key file, `base64 -w0`, protected + masked, type Variable (not File) | Completed 2026-09-28 |
| 3 | `MINISIGN_KEY_PASSWORD` | Primary key password, protected + masked | Completed 2026-09-28 |
| 4 | `RELEASE_TOKEN` | Project access token `release-tagger`, role Maintainer, scope `write_repository`, with an expiry date; stored protected + masked | Completed 2026-09-28 |
| 5 | Protected tags | `v*`, allowed to create: Maintainers | Completed 2026-09-28 |
| 6 | Protected branch | `main` | Completed 2026-09-28 |
| 7 | Runners | The `general` and `windows` runners may run jobs on protected refs | Completed 2026-09-28 |
| 8 | `CI_JOB_TOKEN` allowlist | Enabled, limited to this project | Completed 2026-09-28 |
| 9 | Environment scopes | `RELEASE_TOKEN` scope `release-tagging`; `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` scope `release-signing` | **Required - not yet done** |
| 10 | CI image | `ci/linux/Dockerfile` rebuilt with minisign and glab, pushed, and its digest set as `CI_LINUX_IMAGE` in `.gitlab-ci.yml` ([build-image.md](../../ci/linux/build-image.md)) | **Required - not yet done** |

The `release-tagger` token's expiry date is the maintainer's to track; rotate it before it lapses or `tag-release` fails with an authentication error

To set step 9, edit each variable in **Settings > CI/CD > Variables** and set **Environments** to the scope above (type the name if the environment does not exist yet; it is created on the first job that uses it)

## Verify the setup

Use the GitLab API from a checkout of this repository, logged in to the instance with a Maintainer's personal access token that has the `read_api` scope. `glab api` replaces `:id` with this project's ID. `jq` is only used to hide variable values from your terminal

```bash
glab auth login --hostname gitlab.wobig.tech
```

| # | Command | Pass when |
|---|---|---|
| 2, 3, 4, 9 | `glab api projects/:id/variables \| jq '.[] \| {key, protected, masked, hidden, variable_type, environment_scope}'` | All three variables show `protected: true`, `masked: true`, `variable_type: "env_var"`, and the environment scopes from step 9 |
| 4 | `glab api projects/:id/access_tokens \| jq '.[] \| {name, scopes, access_level, expires_at, active, revoked}'` | `release-tagger` is active, not revoked, `scopes: ["write_repository"]`, `access_level: 40`, `expires_at` set |
| 5 | `glab api projects/:id/protected_tags` | An entry `name: "v*"` whose `create_access_levels` are all `access_level: 40` |
| 6 | `glab api projects/:id/protected_branches/main` | Returns the branch (HTTP 200) with the intended push and merge access levels |
| 7 | `glab api projects/:id/runners` then `glab api runners/<id>` per runner | Each runner is online and `access_level` is `not_protected` or `ref_protected` |
| 8 | `glab api projects/:id/job_token_scope` and `glab api projects/:id/job_token_scope/allowlist` | `inbound_enabled: true`, and the allowlist names no other project |
| 10 | `grep CI_LINUX_IMAGE: .gitlab-ci.yml` | The digest is not the all-zero placeholder |

If API access is not available, ask the maintainer for screenshots of **Settings > CI/CD > Variables**, **Settings > Access tokens**, **Settings > Repository > Protected branches / Protected tags**, **Settings > CI/CD > Runners** and **Settings > CI/CD > Job token permissions** showing the same values

To confirm the signing variables do not reach other jobs, open a throwaway MR whose pipeline adds a job running `[ -n "${MINISIGN_KEY_PASSWORD:-}" ] && echo present || echo absent` without an `environment:`; it must print `absent`. Close the MR without merging

## Run the release steps locally

Release notes for an existing tag:

```bash
cargo xtask release-notes --tag v0.1.0
```

Canonical `SHA256SUMS` and manifest from a directory of built packages (fails unless every package kind is present). `--notes-file` embeds the notes and is optional outside a tag pipeline, where the command warns and writes the manifest without them:

```bash
cargo xtask release-manifest --dist target/package/dist --version 0.1.0 --output-dir target/release --notes-file target/release/release-notes.md
```

To try the updater against two real builds without a release, run the [update end-to-end test](build.md#update-end-to-end-test)

Check the publish plan without uploading (needs the signed manifest and release notes in `target/release/`):

```bash
RELEASE_DRY_RUN=1 CI_COMMIT_TAG=v0.1.0 CI_API_V4_URL=https://gitlab.wobig.tech/api/v4 CI_PROJECT_ID=0 CI_PROJECT_PATH=applications/transitus bash scripts/release/publish-release.sh
```

To exercise `sign-manifest.sh`, generate a throwaway password-protected key with `minisign -G -p throwaway.pub -s throwaway.key`, then run the script with `MINISIGN_SECRET_KEY_B64="$(base64 -w0 throwaway.key)"`, `MINISIGN_KEY_PASSWORD` and `MINISIGN_PUBLIC_KEY=throwaway.pub` set. Never use the real secret key outside CI

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `sign-manifest: error: required variable MINISIGN_... is missing or empty` | Tag not protected, variable not protected, or environment scope not `release-signing` | Re-check setup steps 2, 3, 5 and 9 |
| `signature does not verify against packaging/keys/transitus.pub` | `MINISIGN_SECRET_KEY_B64` holds a different key than the committed public key | Re-encode the primary secret key (`23E96C26D7128E8C`) into the variable |
| `minisign could not sign ... (wrong password or corrupt key?)` | Password does not match the key, or the base64 value was truncated | Re-enter `MINISIGN_KEY_PASSWORD`, re-encode the key with `base64 -w0` |
| `tag-release: error: required variable RELEASE_TOKEN is missing or empty` | Token variable missing, unprotected, or not scoped to `release-tagging` | Re-check setup steps 4 and 9 |
| `tag-release` push fails with HTTP 401/403 | Token expired or revoked, or lacks Maintainer role on the `v*` protected tag | Rotate `release-tagger`, update `RELEASE_TOKEN` |
| `merge-sha256sums`: `no ... asset for kind(s)` | A `package:*` job produced no file matching its artifact path | Fix that package job; the release is intentionally blocked |
| `glab release create` returns 404 | `GITLAB_TOKEN` was set to `CI_JOB_TOKEN` | Leave `GITLAB_TOKEN` unset; the script uses `GLAB_ENABLE_CI_AUTOLOGIN=true` |
| Re-running `publish-release` fails at `glab release create` | The release already exists (`--no-update`) | Nothing to do if the release page is complete; otherwise delete the release and re-run |

## Sources

- Generic Package Registry upload with `CI_JOB_TOKEN`: <https://docs.gitlab.com/user/packages/generic_packages/>
- `glab release create` flags and CI auto-login: <https://docs.gitlab.com/cli/release/create/>, <https://docs.gitlab.com/cli/authentication/>
- Job token permissions: <https://docs.gitlab.com/ci/jobs/ci_job_token/>
- Environment-scoped variables and `action: prepare`: <https://docs.gitlab.com/ci/environments/>
- minisign: <https://jedisct1.github.io/minisign/>
