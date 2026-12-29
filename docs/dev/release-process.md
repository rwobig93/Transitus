# Release process

Audience: developers

This page describes how releases are cut, signed and published, how to set the pipeline up and how to roll a release back. Releases are fully automated: every merge request pipeline validates the change, packaging included; every push to `main` that contains a releasable Conventional Commit gets a `vX.Y.Z` tag; and every protected `vX.Y.Z` tag pipeline builds all packages, signs a release manifest with minisign and publishes a GitLab Release at <https://gitlab.wobig.tech/applications/transitus/-/releases>

## How a release happens

1. The merge request pipeline runs every check automatically: lint, commit lint, tests, interop, script examples, Semgrep, secret detection, the optional ggshield scan, cargo-deny, and the `package:windows` and `package:linux` jobs that build all six packages. The MR can only merge when its pipeline passes
2. The merge lands on `main`. The `main` pipeline has two jobs and nothing else, so a merge cannot fail it on code, flaky tests or newly published advisories. `plan-release` runs `xtask version next` and stores the answer as an artifact
3. `tag-release` reads that answer:
   - `<version> (no release)` - logs `no releasable commits since v<version> ... - not tagging` and exits 0 without contacting the remote
   - `<version>` - pushes one annotated tag `v<version>` on the pipeline's commit using `RELEASE_TOKEN`
4. The tag push starts a tag pipeline: `package:windows:release` and `package:linux:release` (the same scripts the MR ran, on the same runners), with `release-notes` before them in the same stage, then `merge-sha256sums`, `sign-manifest`, `publish-release` and `publish-github`

Which commits are releasable, and how each bumps the version, is defined in [`xtask/src/commands/version.rs`](../../xtask/src/commands/version.rs)

## Pipelines

Workflow rules and job rules live in [`.gitlab-ci.yml`](../../.gitlab-ci.yml) and `ci/*.yml`. Merge request jobs start at once (`needs:`), not stage by stage

| Job | Merge request | `main` push | `v*` tag | Schedule |
|---|---|---|---|---|
| `lint:linux` (fmt-check, clippy), `lint:windows` (clippy), `commit-lint:linux` | yes | - | - | - |
| `test:linux`, `test:windows` | yes | - | - | - |
| `vnc-interop:*` (4 jobs), `rdp-interop`, `ftp-interop` | yes | - | - | - |
| `script-examples:lua-js`, `script-examples:python`, `builtin-scripts:python` | yes | - | - | - |
| `sast:semgrep-rust`, `secret_detection`, `secret:ggshield` (scans only with a key) | yes | - | - | - |
| `deny:policy` | yes | - | - | - |
| `deny:advisories` | yes | - | - | yes |
| `package:windows` (MSI and zip), `package:linux` (deb, AppImage, tarball and Flatpak) | yes | - | - | - |
| `package:windows:release`, `package:linux:release` (the same packages) | - | - | protected `v*` | - |
| `smoke:msi`, `smoke:deb`, `smoke:appimage`, `smoke:tarball`, `smoke:flatpak` | yes | - | - | - |
| `smoke:msi:release`, `smoke:deb:release`, `smoke:appimage:release`, `smoke:tarball:release`, `smoke:flatpak:release` | - | - | protected `v*` | - |
| `vnc-image:*`, `rdp-image:xrdp` | when its Dockerfile changes | - | - | - |
| `plan-release`, `tag-release` | - | yes | - | - |
| `release-notes`, `release-sbom`, `merge-sha256sums`, `sign-manifest`, `publish-release`, `publish-github` | - | - | protected `vX.Y.Z` only | - |
| `fuzz:scheduled` | - | - | - | unless `SCHEDULE_KIND` is `advisories` |
| `release:sources-agree` | - | - | - | yes |

- **Why `main` runs no checks** - a check that can fail on `main` blocks nothing it could still prevent, it only reports a broken release path after the fact. Advisories are the clearest case: `cargo deny check advisories` gives a different answer tomorrow for the same tree, so it runs on every MR and on the schedules, never on `main` or tags
- **Fast-forward merges** - GitLab CE has no merged-results pipelines or merge trains, so only a fast-forward merge guarantees that `main` is exactly the tree the MR pipeline tested; with merge commits, two MRs that pass separately can still break together. See setting 11 of the [one-time setup](#one-time-setup)
- **Schedules** - every schedule runs `deny:advisories` and `release:sources-agree`; the weekly `fuzz` schedule (no variable) also runs `fuzz:scheduled`, the daily schedule with the variable `SCHEDULE_KIND=advisories` does not. A failed scheduled pipeline means a new advisory or a fuzz finding against `main`, fixed in a merge request, or that GitHub and GitLab name different latest releases (see [Troubleshooting](#troubleshooting))
- **Test-server images** - a merge request that changes `ci/vnc-*.Dockerfile`, `ci/rdp-xrdp.Dockerfile` or `ci/rdp-xrdp-gfx.Dockerfile` builds and pushes that image and prints its digest; pin the digest in the same MR so its interop jobs test the new image
- **Package artifacts** expire after 7 days on both MR and tag pipelines (one shared job definition); the Generic Package Registry upload by `publish-release` is the durable copy of a release
- **Heavy Linux compiles** - `lint:linux`, `test:linux` and `package:linux` each compile the whole workspace on the shared Linux runners, and running them all at once exceeds the runner capacity and hits the 1 h timeout. `package:linux` waits for `lint:linux` (on MRs only), so one pipeline runs at most two of them at a time, and each has its own `resource_group`, so overlapping pipelines run at most one of each. Explicit timeouts at about 2-2.5x the healthy duration (lint 20 min, test 25 min, `package:linux` 45 min, Windows 15, 25 and 50 min) surface an overloaded runner early. Packing the Flatpak adds about 4 minutes to `package:linux`, because its bundle is compressed on one core. Each of the three Linux jobs prints one `runner capacity:` line (CPUs, memory, load average) at its start; [`ci/quality.yml`](../../ci/quality.yml) explains the numbers

## Versions

Versions come from Conventional Commits, and only the header counts: a `!` before the colon is the one breaking-change signal, and a `BREAKING CHANGE:` footer without it is rejected by [commit lint](../../CONTRIBUTING.md#breaking-changes). Each commit since the last tag bumps the version as follows, and the highest bump wins:

| Commit type | Next version |
| --- | --- |
| `!` (any type) | Major bump, for example `1.4.2` to `2.0.0` |
| `feat` | Minor bump, for example `1.4.2` to `1.5.0` |
| `fix`, `perf`, `refactor`, `revert` | Patch bump, for example `1.4.2` to `1.4.3` |
| `docs`, `chore`, `ci`, `test`, `build`, `style` | No release |

Preview the next version with `cargo xtask version next`; its output is the version, or `<version> (no release)`. A built package takes its version from `--version`, else `CI_COMMIT_TAG`, else `0.0.0-dev`, so a local build is never mistaken for a release. `cargo xtask release-notes --tag vX.Y.Z` renders the notes of one tag from the commit headers, and `cargo xtask changelog` the same sections for every tag into an uncommitted `CHANGELOG.md`. The sections are Breaking changes (any type with `!`, followed by the text of its `BREAKING CHANGE:` footer), New features (`feat`), Fixes (`fix`) and Performance (`perf`). The other types, `refactor` and `revert` included, are left out, although those two still release a patch; a release with nothing to list reads "Maintenance release with internal improvements". Entries are sorted by scope, unscoped entries last. The release page adds commit links and Install and Verify blocks. The description of a commit is its release note, so write it for the people who use Transitus

### The 1.0.0 release

The release is made like any other, by a merge request. The release merge request carries a `chore(release)!: 1.0.0` commit, and its `!` makes `xtask version next` compute `1.0.0` from the `0.x` tags. The version bump also changes `Cargo.lock` and `fuzz/Cargo.lock` (the fuzz workspace is separate and path-depends on the workspace crates), so refresh both and run `bash scripts/xtask.sh pre-push` after the bump commit, not only before it. After the merge, the `main` pipeline's `tag-release` pushes `v1.0.0` and the tag pipeline builds, signs and publishes the release. Nothing is tagged by hand

## Pipeline jobs

Defined in [`ci/release.yml`](../../ci/release.yml); the shell steps live in [`scripts/release/`](../../scripts/release/) so they can be run and tested locally

| Job | Pipeline | Secret in scope | What it does |
|---|---|---|---|
| `plan-release` | `main` push | none | `xtask version next` -> `target/release/next-version.txt` |
| `tag-release` | `main` push | `RELEASE_TOKEN` | [`tag-release.sh`](../../scripts/release/tag-release.sh): tag and push, or log a no-op |
| `package:windows:release`, `package:linux:release` | tag | none | builds MSI and zip, and deb, AppImage, tarball and Flatpak, each from one release build; the MR runs the same script as `package:windows` and `package:linux` ([`ci/package.yml`](../../ci/package.yml)); both start with the secret canary `xtask release-guard --secrets-only` ([ci-security.md](ci-security.md#secret-reachability)) and end with `xtask release-guard`. They wait for `release-notes` and embed its `release-notes.app.md` in the app (`TRANSITUS_RELEASE_NOTES_FILE`): a `vX.Y.Z` package without it fails, and so does one whose app binary does not hold the file. Merge requests embed [`release-notes.sample.md`](../../packaging/release-notes.sample.md) and pass the same binary check |
| `smoke:*:release` | tag | none | installs or unpacks one package in a clean environment and requires `transitus-cli --version` to print `transitus <version>`: [`smoke-linux.sh`](../../scripts/ci/smoke-linux.sh) in a bare Ubuntu 24.04 container for deb (installed with `apt-get`, then removed), AppImage (extracted, plus `--appimage-extract-and-run --version` on the GUI binary), tarball and Flatpak, and [`smoke-msi.ps1`](../../scripts/ci/smoke-msi.ps1) on the Windows runner (`msiexec /i`, run the installed CLI, `msiexec /x`, install folder gone; the msiexec logs are artifacts on failure). The Flatpak test installs the bundle with `flatpak install`, which fetches the runtime from Flathub, and runs `transitus-cli`, `transitus` and the bundled Python with `chroot` inside that runtime: it catches a broken bundle, a missing library, a newer glibc than the runtime has and a wrong version, but not wrong sandbox permissions, a window that does not open or anything else that needs `flatpak run`. `publish-release` needs all five, so a package that does not install is never published. Merge requests run the same scripts against the `package:*` artifacts as `smoke:msi`, `smoke:deb`, `smoke:appimage`, `smoke:tarball` and `smoke:flatpak` |
| `merge-sha256sums` | tag | none | `xtask release-manifest --notes-file target/release/release-notes.txt --markdown-notes-file target/release/release-notes.app.md` -> canonical `SHA256SUMS` + `release-manifest.json` with both notes embedded (needs `release-notes`) |
| `release-notes` | tag | none | runs in the `build` stage, before packaging. `xtask release-notes` for this tag only -> `release-notes.md` (release pages), `release-notes.txt` and `release-notes.app.md` (signed) |
| `release-sbom` | tag | none | [`generate-sbom.sh`](../../scripts/release/generate-sbom.sh): CycloneDX JSON SBOM of `transitus-app` (every platform, no build or dev dependencies) from the pinned cargo-cyclonedx -> `transitus-X.Y.Z.cdx.json` in the dist directory, so `merge-sha256sums` hashes and signs it with the packages |
| `sign-manifest` | tag | `MINISIGN_SECRET_KEY_B64`, `MINISIGN_KEY_PASSWORD` | [`sign-manifest.sh`](../../scripts/release/sign-manifest.sh) -> `release-manifest.json.minisig`. Refuses a manifest without `release_notes` before it touches a secret |
| `publish-release` | tag | `CI_JOB_TOKEN` only | [`publish-release.sh`](../../scripts/release/publish-release.sh): verify, upload, `glab release create` |
| `publish-github` | tag | `WT_GITHUB_MIRROR_TOKEN` | [`publish-github.sh`](../../scripts/release/publish-github.sh): the same integrity gates, then a GitHub release of `rwobig93/Transitus` through the REST API (see [GitHub release](#github-release)) |

The other release jobs only run on protected refs: `main` push pipelines, and tags matching `^v[0-9]+\.[0-9]+\.[0-9]+$` with `CI_COMMIT_REF_PROTECTED == "true"`

### Release assets

Every asset is uploaded to the Generic Package Registry as package `transitus`, version `X.Y.Z`, and linked from the release:

- `transitus-X.Y.Z-windows-x86_64.msi`, `transitus-X.Y.Z-windows-x86_64.zip`
- `transitus-X.Y.Z-linux-x86_64.deb`, `transitus-X.Y.Z-linux-x86_64.AppImage`, `transitus-X.Y.Z-linux-x86_64.tar.gz`, `transitus-X.Y.Z-linux-x86_64.flatpak`
- `transitus-X.Y.Z.cdx.json` - CycloneDX 1.5 SBOM listing the dependency tree of `transitus-app` (`transitus-cli` uses a subset of it); the component version inside is the Cargo manifest version, the file name carries the release version. It is listed in the manifest as kind `sbom` for OS and architecture `any`, so the update client never selects it
- `SHA256SUMS` - `sha256sum -c` format, one line per package and the SBOM
- `release-manifest.json` - schema version, name, version, tag, commit, each asset's name, kind, OS, architecture, size and SHA-256, and the `release_notes`
- `release-manifest.json.minisig` - minisign signature by key `23E96C26D7128E8C`

The manifest carries the version so the update client can refuse a version lower than or equal to the installed one. The app calls the `transitus-update` crate, which finds the latest release, verifies this manifest against either embedded minisign key when it checks (a bad signature is never announced), verifies it again before installing, checks the asset size and SHA256 and installs per install type. The user and admin pages for updates are [Updates](../user/updates.md) and [Update check policy](../admin/update-check-policy.md)

#### Signed release notes

The notes the update dialog shows come from the signed manifest, not from the unsigned GitLab release description, so they are as trustworthy as the version and the hashes. They are shown as plain text

The manifest has two notes fields. `release_notes` is plain text and read by every client. `release_notes_markdown` is the same release in Markdown, without commit links; clients up to 1.8.0 ignore it, since they skip fields they do not know and the schema version stays 1

- `--markdown-notes-file <file>` embeds `release_notes_markdown`. The file must exist, be UTF-8, hold text and be at most 16 KiB. It is never cut here: `release-notes --app-output` leaves off whole entries itself. A client drops a longer or non-string value and keeps the plain notes
- `xtask release-manifest --notes-file <file>` reads `release-notes.txt`, turns CRLF into LF, drops control characters other than newline and tab, trims it and cuts it to 16 KiB at a character boundary, ending a cut text with a `...` line. The result is the `release_notes` string of the manifest, which stays schema version 1 (an optional, additive field, so older clients ignore it). In a tag pipeline (`CI_COMMIT_TAG` set) a missing flag, a missing file or empty notes fail the command. Elsewhere the field is left out with a warning
- `sign-manifest.sh` signs the whole file, so the notes are covered. In a tag pipeline it refuses a manifest without non-empty `release_notes`, before any secret is read
- `publish-release.sh` and `publish-github.sh` fail unless the signed `release_notes` equal `release-notes.txt`, or are its first 16 KiB followed by the `...` line, and the signed `release_notes_markdown` equals `release-notes.app.md` exactly. Notes that needed cleaning (a CR or a control character) fail the check. The release description on both release pages is `release-notes.md`, which carries the commit links and the Install and Verify blocks and is not signed; the job fails when it is missing or empty. `RELEASE_APP_NOTES_OPTIONAL=1` skips the Markdown comparison and is for the backfill of older releases only

Every package contains the `LICENSE` and a `THIRD-PARTY-NOTICES` file generated at build time, see [Third-party notices](build.md#third-party-notices)

The Flatpak is packed by `cargo xtask package flatpak` from the same release build as the other Linux packages. It has the branch `stable` and names Flathub as the source of its runtime. It is not GPG-signed: like the other packages, it is trusted through the signed manifest. [`add-release.sh`](../../scripts/flatpak/add-release.sh) adds the AppStream `<releases>` entry (the build version and the commit date; a version with a suffix, `0.0.0-dev` included, gets a development release) to the metainfo in the bundle, so the committed metainfo carries no per-release entry. The runtime, `org.freedesktop.Platform` 26.08, is supported until about September 2028 ([endoflife.date](https://endoflife.date/freedesktop-sdk), third-party): move `runtime-version` once a year when the new runtime is out, and let the smoke test prove it

To verify a download by hand, see [Verify a release](#verify-a-release)

### GitHub release

`publish-github` runs after `publish-release` and publishes the same assets, the three integrity files included, as a release of the public mirror `rwobig93/Transitus`. It uses the GitHub REST API through `curl` and the pinned Python of the CI image for JSON, so the image needs neither `gh` nor `jq`. [`publish-github.sh`](../../scripts/release/publish-github.sh):

- runs the same gates as `publish-release.sh` before any request (shared in [`lib.sh`](../../scripts/release/lib.sh))
- waits up to 10 minutes for the mirror to carry the tag and requires it to name `CI_COMMIT_SHA`
- creates a draft release with `release-notes.md` as its description, its links to GitLab commits and files rewritten to the GitHub mirror, uploads every asset, checks the draft's names, sizes and digests against the local files, then publishes it, so `latest` never shows a half-populated release
- reads `WT_GITHUB_MIRROR_TOKEN` (scope `release-github`) into a private curl config file that is removed on exit; the token is never an argument, printed or traced

Dry run: the command under [Run the release steps locally](#run-the-release-steps-locally) prints the planned calls and the draft request body and makes no request.

Recovery: the job is safe to retry. A published release for the tag is only verified against the files (the job then succeeds without changes), and a leftover draft from a failed run is deleted and recreated. A published release whose assets differ fails the job: delete that GitHub release by hand and retry. A failure here never touches the GitLab release.

Backfill: [`backfill-github.sh`](../../scripts/release/backfill-github.sh) copies every GitLab release to GitHub, oldest first, for a mirror that was created or recreated after the releases were published. Run it locally with `glab`, `curl`, `jq`, `minisign`, `python3` and `WT_GITHUB_MIRROR_TOKEN` available; `--dry-run` needs no token, `--only <tag>` and `--from <tag>` narrow the run. Each release is downloaded from its GitLab asset links, goes through `publish-github.sh` with its recorded tag commit, and the download is deleted afterwards. Only the newest release becomes GitHub's `latest` (`RELEASE_GITHUB_LATEST=false` for the others). Releases from before the SBOM existed are published without it (`RELEASE_SBOM_OPTIONAL=1`, set by the script). The description comes from the GitLab release and the signed notes from the downloaded manifest; a manifest without `release_notes_markdown` sets `RELEASE_APP_NOTES_OPTIONAL=1` for that release. Every other gate still applies. The script is safe to re-run: published releases are verified and skipped, failures are listed in the summary and the exit status is non-zero.

### GitHub mirror

GitLab pushes `main` and the protected tags to https://github.com/rwobig93/Transitus through a project push mirror (Settings > Repository > Mirroring repositories, protected branches only, divergent refs not kept). The mirror stores its own copy of the GitHub token in its URL; it does not read `WT_GITHUB_MIRROR_TOKEN`

- The GitHub repository must use the SHA-1 object format, like this repository; a SHA-256 GitHub repository rejects every push with "the receiving end does not support this repository's hash algorithm"
- Rotate the token in both places: edit the mirror URL's password, then update `WT_GITHUB_MIRROR_TOKEN` (scope `release-github`)
- Force a sync with `glab api -X POST projects/:id/remote_mirrors/:mirror_id/sync` and read `update_status` and `last_error` from `glab api projects/:id/remote_mirrors`

### Signing keys

| File | Key ID | Role |
|---|---|---|
| [`packaging/keys/transitus.pub`](../../packaging/keys/transitus.pub) | `23E96C26D7128E8C` | Signs every release |
| [`packaging/keys/transitus-next.pub`](../../packaging/keys/transitus-next.pub) | `A5771C1D4CABF440` | Rotation key, shipped ahead of use so clients already trust it when the primary is retired |

Both secret keys are held offline by the maintainer. `sign-manifest` refuses to publish a signature that does not verify against `packaging/keys/transitus.pub`

## Security model

- **Tag creation** uses `RELEASE_TOKEN`, a project access token, because `CI_JOB_TOKEN` cannot push tags. The token is passed to git through a credential helper that reads it from the environment, so it never appears in a URL, argument or config file
- **No secret during compilation** - protected variables reach every job on a protected ref, including the package jobs of a tag pipeline, which compile third-party crates. Each secret is therefore also limited to a GitLab environment scope, and only the job that needs it declares that environment with `action: prepare` (grants the environment's variables without recording a deployment). Those jobs build nothing: the version and manifest are computed by secret-free jobs first
- **Signing key handling** - `sign-manifest.sh` forces `set +x`, fails closed if either variable is missing or empty, decodes the key into a `0700` directory on `/dev/shm` (tmpfs, never inside the project directory), pipes the password to minisign on stdin, runs minisign with both variables removed from its environment, and deletes the key in an `EXIT` trap that also fires on `INT`/`TERM`/`HUP`. The job's `after_script` removes the same temp pattern again if the shell was killed outright
- **Publish gates** - `publish-release.sh` refuses to upload anything unless every asset matches `SHA256SUMS`, the manifest signature verifies against the committed public key, the manifest version matches the tag, `SHA256SUMS` names the same files with the same hashes as the manifest, and the signed release notes match `release-notes.txt` and `release-notes.app.md`. `glab release create --no-update` makes a re-run fail instead of rewriting a published release. It also fails before the first upload when the package already holds a file with the name of an asset, so a failed publish is re-run after deleting that package version, and the registry settings 14 and 15 keep anyone else from replacing a file. An option that avoids the registry as the trust anchor is to attach the assets from the artifacts of the protected-tag jobs instead of uploading copies
- **No re-tag loop** - `tag-release` only matches branch push pipelines, `tag-release.sh` refuses to run when `CI_COMMIT_TAG` is set, and a tag push adds no commit to `main`
- **Races** - `tag-release` uses `resource_group: release-tagging`, skips when the tag already exists on the remote, and skips when its commit is no longer the tip of `main` (the newer pipeline tags instead)
- Do not enable `CI_DEBUG_TRACE` on release pipelines: it dumps job variables into the log

## One-time setup

Settings 1 to 8 were completed by the maintainer on 2026-09-28. Settings 9, 11, 12, 14 and 15 (environment scopes, merge settings and package protection) were applied by the owner before the 1.0.0 release, and the pipeline design relies on them. Confirm each setting with [Verify the setup](#verify-the-setup) before a release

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
| 9 | Environment scopes | `RELEASE_TOKEN` scope `release-tagging`; `WT_GITHUB_MIRROR_TOKEN` scope `release-github`; `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` scope `release-signing` | Applied by the owner before release |
| 10 | CI image | `ci/linux/Dockerfile` rebuilt with minisign and glab, pushed, and its digest set as `CI_LINUX_IMAGE` in `.gitlab-ci.yml` ([build-image.md](../../ci/linux/build-image.md)) | Completed - v0.1.0 to v0.3.0 were signed and published with it |
| 11 | Merge method | **Settings > Merge requests > Merge method**: Fast-forward merge, so `main` only ever receives the tree its MR pipeline tested | Applied by the owner before release |
| 12 | Merge checks | **Pipelines must succeed** on, **Skipped pipelines are considered successful** off, so a `[ci skip]` push cannot merge untested | Applied by the owner before release |
| 13 | Maximum artifacts size | At least 400 MB (an administrator setting, in MB, on the project, group or instance), because `package:linux` uploads deb, AppImage, tarball and Flatpak together (about 300 MB) | Raised by the owner on 2026-10-15; the project value was 1500 MB on 2026-12-28 |
| 14 | Generic package protection | **Settings > Packages and registries > Package registry > Protected packages**: a rule for package name `transitus`, type generic, minimum access level to push **Maintainer**, to delete **Maintainer** or higher, so a Developer or a merge request pipeline `CI_JOB_TOKEN` cannot add or remove release files | Applied by the owner before release |
| 15 | Duplicate generic packages | Top-level group **Settings > Packages and registries > Package registry > Allow duplicates** off, and no exception regex that matches `transitus`, so a second upload under a release asset name is refused | Applied by the owner before release |

The `release-tagger` token's expiry date is the maintainer's to track; rotate it before it lapses or `tag-release` fails with an authentication error

To set setting 9, edit each variable in **Settings > CI/CD > Variables** and set **Environments** to the scope above (type the name if the environment does not exist yet; it is created on the first job that uses it)

## Verify the setup

Use the GitLab API from a checkout of this repository, logged in to the instance with a Maintainer's personal access token that has the `read_api` scope. `glab api` replaces `:id` with this project's ID. `jq` is only used to hide variable values from your terminal

```bash
glab auth login --hostname gitlab.wobig.tech
```

| # | Command | Pass when |
|---|---|---|
| 2, 3, 4, 9 | `glab api projects/:id/variables \| jq '.[] \| {key, protected, masked, hidden, variable_type, environment_scope}'` | All three variables show `protected: true`, `masked: true`, `variable_type: "env_var"`, and the environment scopes from setting 9 |
| 4 | `glab api projects/:id/access_tokens \| jq '.[] \| {name, scopes, access_level, expires_at, active, revoked}'` | `release-tagger` is active, not revoked, `scopes: ["write_repository"]`, `access_level: 40`, `expires_at` set |
| 5 | `glab api projects/:id/protected_tags` | An entry `name: "v*"` whose `create_access_levels` are all `access_level: 40` |
| 6 | `glab api projects/:id/protected_branches/main` | Returns the branch (HTTP 200) with the intended push and merge access levels |
| 7 | `glab api projects/:id/runners` then `glab api runners/<id>` per runner | Each runner is online and `access_level` is `not_protected` or `ref_protected` |
| 8 | `glab api projects/:id/job_token_scope` and `glab api projects/:id/job_token_scope/allowlist` | `inbound_enabled: true`, and the allowlist names no other project |
| 10 | `grep CI_LINUX_IMAGE: .gitlab-ci.yml` | The digest is not the all-zero placeholder |
| 11, 12 | `glab api projects/:id \| jq '{merge_method, only_allow_merge_if_pipeline_succeeds, allow_merge_on_skipped_pipeline}'` | `"ff"`, `true`, `false` |
| 13 | `glab api projects/:id \| jq .max_artifacts_size`; with `null`, ask an administrator for **Admin > Settings > CI/CD > Maximum artifacts size** | At least `400`, or the latest MR pipeline's `package:linux` uploaded its artifacts |
| 14, 15 | `bash scripts/ci/check-package-protection.sh` (reads the protection rules and the group package settings with `glab`, needs `jq`) | Exits 0 and prints `package-protection: ... is protected`; otherwise it names each missing setting |

If API access is not available, ask the maintainer for screenshots of **Settings > CI/CD > Variables**, **Settings > Access tokens**, **Settings > Repository > Protected branches / Protected tags**, **Settings > CI/CD > Runners** and **Settings > CI/CD > Job token permissions** showing the same values

To confirm the signing variables do not reach other jobs, open a throwaway MR whose pipeline adds a job running `[ -n "${MINISIGN_KEY_PASSWORD:-}" ] && echo present || echo absent` without an `environment:`; it must print `absent`. Close the MR without merging

## Run the release steps locally

Release notes for an existing tag, the release page Markdown and the two signed bodies:

```bash
cargo xtask release-notes --tag v0.1.0 --output target/release/release-notes.md --plain-output target/release/release-notes.txt --app-output target/release/release-notes.app.md
```

To embed notes in a local build or package, set `TRANSITUS_RELEASE_NOTES_FILE` to the absolute path of `release-notes.app.md` (UTF-8, not blank, at most 16 KiB). Without it the app carries no changelog

Canonical `SHA256SUMS` and manifest from a directory of built packages (fails unless every package kind is present). `--notes-file` and `--markdown-notes-file` embed the notes; the first is optional outside a tag pipeline, where the command warns and writes the manifest without them:

```bash
cargo xtask release-manifest --dist target/package/dist --version 0.1.0 --output-dir target/release --notes-file target/release/release-notes.txt --markdown-notes-file target/release/release-notes.app.md
```

To try the updater against two real builds without a release, run the [update end-to-end test](build.md#update-end-to-end-test)

Check the publish plan without uploading (needs the signed manifest and release notes in `target/release/`):

```bash
RELEASE_DRY_RUN=1 CI_COMMIT_TAG=v0.1.0 CI_API_V4_URL=https://gitlab.wobig.tech/api/v4 CI_PROJECT_ID=0 CI_PROJECT_PATH=applications/transitus bash scripts/release/publish-release.sh
```

Check the GitHub plan the same way (no token, no request; needs `minisign` and the same inputs):

```bash
RELEASE_DRY_RUN=1 CI_COMMIT_TAG=v0.1.0 CI_COMMIT_SHA=0000000000000000000000000000000000000000 bash scripts/release/publish-github.sh
```

To exercise `sign-manifest.sh`, generate a throwaway password-protected key with `minisign -G -p throwaway.pub -s throwaway.key`, then run the script with `MINISIGN_SECRET_KEY_B64="$(base64 -w0 throwaway.key)"`, `MINISIGN_KEY_PASSWORD` and `MINISIGN_PUBLIC_KEY=throwaway.pub` set. Never use the real secret key outside CI

## Verify a release

Run these checks after each tag pipeline. Checks marked **unverified** have not been run against a published release

1. **Pipeline and page** - the tag pipeline passed, and the release page lists the six packages, the SBOM `transitus-X.Y.Z.cdx.json`, `SHA256SUMS`, `release-manifest.json` and `release-manifest.json.minisig`, with the notes of the `release-notes` job
2. **Signature and hashes** - download every asset into one empty folder. The project is public and each asset has a direct link on the release:

   ```bash
   v=X.Y.Z; for f in transitus-$v-windows-x86_64.msi transitus-$v-windows-x86_64.zip transitus-$v-linux-x86_64.deb transitus-$v-linux-x86_64.AppImage transitus-$v-linux-x86_64.tar.gz transitus-$v-linux-x86_64.flatpak transitus-$v.cdx.json SHA256SUMS release-manifest.json release-manifest.json.minisig; do curl -fsSLO "https://gitlab.wobig.tech/applications/transitus/-/releases/v$v/downloads/$f"; done
   ```

   Check the signature with the primary key from a checkout of this repository. It must verify, and its trusted comment must name `tag:vX.Y.Z`:

   ```bash
   minisign -V -p packaging/keys/transitus.pub -m release-manifest.json
   ```

   The same check against the rotation key is expected to fail while the primary key signs. Record the result anyway:

   ```bash
   minisign -V -p packaging/keys/transitus-next.pub -m release-manifest.json
   ```

   Check the packages against `SHA256SUMS`:

   ```bash
   sha256sum -c SHA256SUMS
   ```

   The signature covers `release-manifest.json`, not `SHA256SUMS`, so `sha256sum -c` alone cannot detect a swapped `SHA256SUMS` together with swapped packages. Compare the signed hashes with `SHA256SUMS`; no output means they match:

   ```bash
   jq -r '.assets[] | "\(.sha256)  \(.name)"' release-manifest.json | sort -k2 | diff - <(sort -k2 SHA256SUMS)
   ```

   `jq -r .version release-manifest.json` must print `X.Y.Z`. The download links and the manifest-to-`SHA256SUMS` match were checked for v0.3.0 on 2026-10-14. The hand `minisign` check is **unverified**; `publish-release` already verifies the signature in CI before it uploads anything
3. **Clean-machine install** (**unverified**) - verify the downloads first, then on each clean machine:

   | Target | Install | Pass when |
   |---|---|---|
   | Windows 10 22H2, Windows 11, Server 2022, MSI per user | `msiexec /i transitus-X.Y.Z-windows-x86_64.msi /qn /norestart /l*v "%TEMP%\transitus-install.log"` | Exit code 0, Transitus starts, reports X.Y.Z and opens a session |
   | The same, MSI per machine (at least one machine) | Elevated, add `ALLUSERS=1 MSIINSTALLPERUSER=""` | Exit code 0 or 3010, installed under `Program Files\Transitus` |
   | Windows portable zip | Extract into a writable folder and run `transitus.exe` | Settings and data are created inside the extracted folder |
   | Ubuntu, X11 and GNOME Wayland sessions | `sudo apt install ./transitus-X.Y.Z-linux-x86_64.deb` | Starts in both session types |
   | Fedora, X11, GNOME Wayland and KDE Wayland sessions | `chmod +x` and run the AppImage, or extract the tarball and run `transitus` | The window renders and a local session opens |
   | Fedora or another Flatpak desktop | `flatpak install --user ./transitus-X.Y.Z-linux-x86_64.flatpak` | Starts from the menu, opens a session, Settings shows Flatpak |

   Record per machine: OS build, session type, install log, version string
4. **In-app update** (**unverified** between two published releases) - install the previous release, run `transitus --check-for-updates`, which must report `update available X.Y.Z`, then update from the app and confirm the new version. Expected per install type: the MSI is installed and Transitus restarts; the portable zip and the tarball swap on restart and keep `.transitus-update/rollback-<old version>/`; the AppImage keeps `<file>.previous`; the deb is only downloaded. Installing the newer package by hand is not this check. `scripts/update-e2e/` runs the same flow locally between two builds ([update end-to-end test](build.md#update-end-to-end-test))

## Roll back a release

The updater only moves forward, so the preferred remedy for a bad release is a newer one. Steps that rely on tool behaviour that no real release has shown are marked **unverified**

What the rollback relies on:

- `RollbackGuard` ([`crates/transitus-update/src/rollback.rs`](../../crates/transitus-update/src/rollback.rs)) refuses equal, lower and pre-release versions, before the download and again on the signed manifest, so **Check for updates** never moves anyone down
- There is no revocation list: a genuinely signed manifest stays valid
- The updater finds the newest release through `releases/permalink/latest`, so deleting the bad release changes what clients are offered (which release GitLab returns after a deletion is **unverified**)
- The MSI refuses an in-place downgrade (`MajorUpgrade` with `DowngradeErrorMessage` and no `AllowDowngrades` in [`packaging/wix/main.wxs`](../../packaging/wix/main.wxs)): uninstall the newer version first, in the same scope
- An older version leaves files of a newer format alone and asks to be updated, see [files written by a newer build](compatibility.md#files-written-by-a-newer-build). Releases up to 1.7.0 load an older backup instead and can save over the newer file: back up the data directory before any rollback

Steps, with B the bad version and G the last known-good one:

1. **Classify** - a defect (data loss, crash, broken feature) or a suspected compromise of the pipeline or the signing key. A compromise also needs the suspected-compromise step below
2. **Pick G** - confirm the release vG and the Generic Package Registry package `transitus` version G both exist, and verify G again ([Verify a release](#verify-a-release), signature and hashes) before pointing anyone at it
3. **Contain** - delete the release vB (`glab release delete vB`) and its GitHub release on `rwobig93/Transitus` (Releases page or `DELETE /repos/rwobig93/Transitus/releases/<id>`), then check that `curl -i https://gitlab.wobig.tech/api/v4/projects/applications%2Ftransitus/releases/permalink/latest` no longer returns vB. Deleting a release keeps the tag and the registry files; delete those only if the files themselves are harmful. Never publish a different build under the same version, and do not re-run `publish-release` for vB: `--no-update` makes it fail by design
4. **Roll forward** (preferred) - fix `main` with a `fix:` or `revert:` commit. Both bump the patch version while the major version is 0, so `tag-release` creates the next patch release. Verify it like any release. Being strictly newer, it reaches updater and manual users alike
5. **Reinstall G by hand** when users cannot wait for the fix. Back up first: `%LOCALAPPDATA%\Transitus` on Windows, the XDG data and config directories on Linux, the `data` folder of a portable copy

   | Install type | Roll back |
   |---|---|
   | MSI per user | `msiexec /x transitus-B-windows-x86_64.msi /qn`, then `msiexec /i transitus-G-windows-x86_64.msi /qn /norestart /l*v "%TEMP%\transitus-rollback.log"` |
   | MSI per machine | The same two steps, elevated, both with `ALLUSERS=1 MSIINSTALLPERUSER=""`; fleets push both through their distribution tool |
   | Portable zip, tarball, AppImage after an in-app update | `transitus --rollback-update` while B has not yet started successfully (exit code 0); otherwise close Transitus and move `.transitus-update/rollback-G/` back over the program folder, keeping `data`, or rename the AppImage's `<file>.previous` to `<file>` ([Updates](../user/updates.md#go-back-to-an-older-version-by-hand)) |
   | Portable zip, tarball, AppImage installed by hand | Close Transitus, then extract the verified G archive over the program folder (keep `data`) or replace the AppImage |
   | deb | `sudo apt install --allow-downgrades ./transitus-G-linux-x86_64.deb` (apt refuses a downgrade without the flag; **unverified** on a clean machine) |
   | Flatpak | `flatpak install --user ./transitus-G-linux-x86_64.flatpak` over the newer one, which replaces it in place |

   Then confirm the version and that sessions and settings load; if they do not, restore the backup
6. **Suspected compromise** - treat every vB asset as untrusted: delete the release and its registry package files, and revoke and rotate `RELEASE_TOKEN` (`release-tagger`), `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD`. Installed clients trust both embedded keys and cannot revoke one, so if the primary key leaked, sign from now on with the rotation key `A5771C1D4CABF440` (clients already trust it) and ship a client release that drops the leaked key and embeds a fresh rotation key
7. **Communicate** - within the first hour, post a notice on the G release page and a README banner: affected versions, symptom, data risk, and what to do (stay on or reinstall G, or wait for the fix). Say that **Check for updates** will not move anyone down. Point admins to [deployment.md](../admin/deployment.md#upgrade-and-downgrade) for the MSI uninstall-first rule; the `UpdatesEnabled` = 0 policy pauses updates ([update check policy](../admin/update-check-policy.md)). Update the notice when the fix ships
8. **Afterwards** - write a short post-mortem (cause, window, affected versions) and add a regression test

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `sign-manifest: error: required variable MINISIGN_... is missing or empty` | Tag not protected, variable not protected, or environment scope not `release-signing` | Re-check settings 2, 3, 5 and 9 |
| `signature does not verify against packaging/keys/transitus.pub` | `MINISIGN_SECRET_KEY_B64` holds a different key than the committed public key | Re-encode the primary secret key (`23E96C26D7128E8C`) into the variable |
| `minisign could not sign ... (wrong password or corrupt key?)` | Password does not match the key, or the base64 value was truncated | Re-enter `MINISIGN_KEY_PASSWORD`, re-encode the key with `base64 -w0` |
| `tag-release: error: required variable RELEASE_TOKEN is missing or empty` | Token variable missing, unprotected, or not scoped to `release-tagging` | Re-check settings 4 and 9 |
| `tag-release` push fails with HTTP 401/403 | Token expired or revoked, or lacks Maintainer role on the `v*` protected tag | Rotate `release-tagger`, update `RELEASE_TOKEN` |
| `merge-sha256sums`: `no ... asset for kind(s)` | A package job produced no file matching its artifact path | Fix that package job; the release is intentionally blocked |
| A package job fails with `413 Request Entity Too Large` while uploading artifacts | The job's artifact archive is above the maximum artifacts size (100 MB by default; `package:linux` uploads about 300 MB, the project value is 1500 MB) | Check setting 13 of the one-time setup, then shrink the packages (see [build.md](build.md)) |
| `glab release create` returns 404 | `GITLAB_TOKEN` was set to `CI_JOB_TOKEN` | Leave `GITLAB_TOKEN` unset; the script uses `GLAB_ENABLE_CI_AUTOLOGIN=true` |
| Re-running `publish-release` fails at `glab release create` | The release already exists (`--no-update`) | Nothing to do if the release page is complete; otherwise delete the release and re-run |
| `publish-github: error: tag ... did not reach rwobig93/Transitus within 600s` | The mirror has not pushed the tag | Fix the mirror, then retry the job |
| `publish-github: error: tag ... names <sha>, not <sha>` | The mirror holds a different commit under the tag | Stop: do not publish; investigate the mirror before any retry |
| `publish-github: error: GitHub answered HTTP 401/403` | `WT_GITHUB_MIRROR_TOKEN` expired, revoked or lacks contents write on the mirror | Rotate the token and update the variable (scope `release-github`) |
| `publish-github: error: required variable WT_GITHUB_MIRROR_TOKEN is missing or empty` | Variable missing, unprotected or not scoped to `release-github` | Check the variable scope |
| `release:sources-agree`: `check_latest: error: GitHub's latest release is ...` | `publish-github` of the newest release failed or its release lacks the manifest, and clients ask GitHub first | Retry `publish-github`, or run `scripts/release/backfill-github.sh --only <tag>` |
| `release:sources-agree`: `check_latest: error: cannot read <url>` | GitHub or GitLab did not answer in 3 attempts (GitHub limits unauthenticated requests per address) | Retry the job |

## Sources

- Generic Package Registry upload with `CI_JOB_TOKEN`: <https://docs.gitlab.com/user/packages/generic_packages/>
- `glab release create` flags and CI auto-login: <https://docs.gitlab.com/cli/release/create/>, <https://docs.gitlab.com/cli/authentication/>
- Job token permissions: <https://docs.gitlab.com/ci/jobs/ci_job_token/>
- Environment-scoped variables and `action: prepare`: <https://docs.gitlab.com/ci/environments/>
- minisign: <https://jedisct1.github.io/minisign/>
- Merge methods (fast-forward merge): <https://docs.gitlab.com/user/project/merge_requests/methods/>
- `needs`, `resource_group`, `timeout` and `artifacts` keywords: <https://docs.gitlab.com/ci/yaml/>
