# CI security hardening

Audience: developers

This page records the security posture of the GitLab CI pipeline: the project settings the pipeline depends on, what the YAML enforces, and the risks that remain. It does not describe job logic. Release setup, verification commands and troubleshooting live in [release-process.md](release-process.md)

GitLab-side settings cannot be read from a checkout. Each row names the command that verifies it and what a pass looks like

## GitLab-side settings

| Setting | Expected state | Verify | Status |
| --- | --- | --- | --- |
| Protected branch `main`, protected tags `v*` (Maintainers), `CI_JOB_TOKEN` allowlist, protected and masked release variables | See [One-time setup](release-process.md#one-time-setup) | [Verify the setup](release-process.md#verify-the-setup) | `done` (set by the owner, confirm with the commands) |
| Package registry enabled | `package_registry_access_level` is `enabled` | `glab api projects/:id \| jq '{package_registry_access_level}'` | `done` |
| Container registry enabled | `container_registry_access_level` is `enabled` | `glab api projects/:id \| jq '{container_registry_access_level}'` | `done` |
| Runners on protected refs | `general` and `windows` have `access_level` `not_protected`, since they run both merge request and protected-ref jobs | `glab api projects/:id/runners`, then `glab api runners/<id>` per runner | `done` |
| Generic package protection | A protection rule for package `transitus` (generic) with push level Maintainer or above, see [Release package protection](#release-package-protection) | `bash scripts/ci/check-package-protection.sh` | `done` (applied by the owner before release) |
| Duplicate generic packages | Group setting **Allow duplicates** off for the top-level group, no exception regex matching `transitus` | `bash scripts/ci/check-package-protection.sh` | `done` (applied by the owner before release) |
| Separate caches for protected branches | **Settings > CI/CD > General pipelines > Use separate caches for protected branches** is on (the default). It keeps a cache written by an unprotected ref out of protected-ref jobs, as defence in depth next to the YAML rule in [Cache separation](#cache-separation) | `glab api projects/:id | jq .ci_separated_caches` | `open`, confirm and record the date |
| `CI_LINUX_IMAGE` digest | A real digest, not the all-zero placeholder | `grep CI_LINUX_IMAGE: .gitlab-ci.yml` | `done` |
| Environment scopes | `RELEASE_TOKEN` scoped to `release-tagging`, `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` to `release-signing`, `WT_GITHUB_MIRROR_TOKEN` to `release-github` | `glab api projects/:id/variables \| jq '.[] \| {key, environment_scope}'` | `done` (applied by the owner before release; the secret canary below confirms it on the first protected tag) |
| Secret canary | Every package job starts with `xtask release-guard --secrets-only`, which fails when `MINISIGN_SECRET_KEY_B64`, `MINISIGN_KEY_PASSWORD`, `RELEASE_TOKEN` or `WT_GITHUB_MIRROR_TOKEN` is in the job environment and prints their names only | `package:windows:release` and `package:linux:release` of a protected `v*` tag pipeline log `release-guard: no release secret in the environment` | `open` until the first protected tag after the scopes are set |
| Daily advisory schedule | A pipeline schedule on `main` with a daily cron and the variable `SCHEDULE_KIND` = `advisories` | `glab api projects/:id/pipeline_schedules/<id>` shows it active with that variable | `open` |
| ggshield key (optional) | `GITGUARDIAN_API_KEY` masked, **not** protected (merge request branches are not) and scoped to the environment `secret-scan`. Without it `secret:ggshield` passes and contacts nothing. The ignores of `.gitguardian.yaml` are mirrored in the GitGuardian dashboard | `glab api projects/:id/variables \| jq '.[] \| {key, masked, protected, environment_scope}'` | `open`, optional |

### Hardening still to apply

- **Daily advisory schedule.** `deny:advisories` runs on merge requests and on every schedule pipeline, never on `main` or tags. A schedule object is what produces a schedule pipeline, so YAML alone cannot create one. The weekly `fuzz` schedule also runs `deny:advisories`, so without a daily one an advisory against `main` goes unnoticed for up to a week. Create it under **Settings > CI/CD > Schedules**

## What the YAML enforces

### Image pinning

Every Rust build job takes its image from the single `$CI_LINUX_IMAGE` variable in `.gitlab-ci.yml`: `.linux_job` in `ci/quality.yml` (used by the lint, test, deny, commit-lint, interop, `script-examples:lua-js`, `fuzz:scheduled`, package, `plan-release`, `release-notes`, `release-sbom` and `merge-sha256sums` jobs) and `.release_secret_job` in `ci/release.yml` (used by `tag-release`, `sign-manifest`, `publish-release` and `publish-github`). The other images (Semgrep, the bare Ubuntu 24.04 image of the `smoke:*` jobs (`CI_SMOKE_LINUX_IMAGE` in `ci/package.yml`, from `public.ecr.aws` to avoid Docker Hub pull limits), the Python image of the `script-examples:python` and `builtin-scripts:python` jobs, the ggshield image of `secret:ggshield`, the image-build tool, and the VNC and RDP service images) are pinned by digest in the `ci/*.yml` file that uses them. The pinning convention is described next to `CI_LINUX_IMAGE`

The `smoke:flatpak` jobs add to their pinned image what is not pinned: `flatpak` from Ubuntu and the runtime from Flathub, whose GPG key comes with the `.flatpakrepo` file the bundle names. These jobs publish nothing

The analyzer image of the GitLab-managed `Jobs/Secret-Detection.gitlab-ci.yml` template, included by `ci/quality.yml`, is the one exception. It follows a major version (`SECRETS_ANALYZER_VERSION: "7"`, set explicitly in `secret_detection`) instead of a digest. The value of a secret-detection analyzer is its current pattern database, and pinning an exact digest would stop it from catching newly published patterns. A build environment is the opposite case, where reproducibility matters most

### SAST

GitLab's Semgrep-based analyzer does not scan Rust (Rust is Advanced SAST only, an Ultimate-tier feature) and this pipeline assumes Free-tier features only. `ci/semgrep.yml` therefore defines one job, `sast:semgrep-rust`, and the GitLab SAST template is not included

- The job runs Semgrep OSS over the whole tree (Rust, the CI Dockerfiles, Python, JavaScript and secrets) with the image pinned by digest
- The rules come from the semgrep-rules repository at a pinned commit whose tarball SHA-256 is checked. The license of the rules rules out vendoring them, and a floating registry ruleset could change the result without a commit
- `--metrics=off` keeps source and telemetry on the runner
- `.semgrepignore` excludes `target/`, `vendor/`, fuzz corpora and `tests/`
- The job fails on any finding that is not in the triaged baseline `ci/semgrep-baseline.json`, explained in [ci/semgrep-baseline.md](../../ci/semgrep-baseline.md). It runs on merge requests only, so nothing changes without one
- It also fails on any scan error except a partial parse (parse, memory, rule, internal and timeout errors), because a finding may be hidden behind it. The optional `errors` list of the baseline accepts one by exact type and path, never a timeout. `scripts/semgrep.sh` runs the gate's unit tests before the scan
- `unsafe-usage` is informational: a new `unsafe` file is printed as a note, and review still requires a `SAFETY` comment on every block
- `scripts/semgrep.sh` is the single implementation. `scripts/semgrep.sh --docker` runs it on a host without Semgrep

To update a pin, change `CI_SEMGREP_IMAGE`, `SEMGREP_RULES_COMMIT` and `SEMGREP_RULES_SHA256` in `ci/semgrep.yml`, re-run the scan, triage what changed and update the baseline in the same commit

### ggshield secret scan

`secret:ggshield` (`ci/quality.yml`) scans the commits of a merge request with ggshield, and blocks the merge on a finding. It is optional: without `GITGUARDIAN_API_KEY` it prints `no GITGUARDIAN_API_KEY, scan skipped` and passes. With the key, **the file contents of the new commits are sent to GitGuardian**

The variable must be masked, unprotected and scoped to the environment `secret-scan`, which only this job declares. As it is unprotected, whoever can push a merge request branch can change the job and read the key, so use a key that only allows scanning

Developers can run the same check before a commit with `ggshield secret scan pre-commit`. It is not set up as a hook

### cargo-deny configuration

`deny.toml` sets the policy the `deny:*` jobs enforce:

- `[advisories]`: `yanked = "deny"`, `unmaintained = "all"` and `unused-ignored-advisory = "deny"`. Since cargo-deny 0.19 every vulnerability advisory is an error and `ignore` is the only escape hatch, so no severity fields exist. `unmaintained` is a scope (`all`, `workspace`, `transitive`, `none`) and is set explicitly so a future default change cannot loosen the policy
- `[bans]`: `wildcards = "deny"` rejects a `version = "*"` dependency, and `multiple-versions = "warn"`
- `[sources]`: `unknown-registry` and `unknown-git` are `deny`

The crates under `vendor/` are path patches without a registry source, so cargo-deny skips them. `cargo xtask deny` checks them itself after its advisory passes (also with `--only advisories`): it reads each vendored name and version, matches them against the advisory database cargo-deny fetched into `$CARGO_HOME/advisory-dbs`, and fails on any advisory that covers the version, `unmaintained` and `unsound` ones included. A missing or unreadable database fails too. The job log has one line per vendored crate. An id in `[advisories] ignore` is accepted, but when no registry crate matches it, cargo-deny reports `advisory-not-detected` and fails, so fix an advisory against a vendored crate by updating or patching that crate

### Supply-chain jobs and schedules

cargo-deny runs as two merge request jobs, and the pipeline sources are split so that nothing which can fail on time-dependent data runs after a merge

| Job | Command | Runs on | Why |
| --- | --- | --- | --- |
| `deny:policy` | `cargo xtask deny --only policy` | Merge requests | Bans, licenses and sources depend only on the lockfiles and `deny.toml`, so a passing merge request stays passing after the merge |
| `deny:advisories` | `cargo xtask deny --only advisories` | Merge requests and every schedule | The RustSec database changes without a push. A new advisory against `main` fails a scheduled pipeline instead of a merge or a release |
| `fuzz:scheduled` | `cargo xtask fuzz` (30 targets) | Schedules, unless the schedule sets `SCHEDULE_KIND=advisories` | Long-running and independent of any one change |
| `release:sources-agree` | `python3 scripts/release/check_latest.py` | Every schedule | Fails while the latest GitHub release differs from the latest GitLab release or lacks the signed manifest, once the GitLab release is 2 hours old. It needs no token or variable |

`main` push pipelines run only `plan-release` and `tag-release`. Every lint, test, interop, SAST, secret detection, cargo-deny and packaging job runs on the merge request pipeline. With fast-forward merges the merged tree is the tree that pipeline tested. The protected `v*` tag pipeline runs the same package scripts as `package:windows:release` and `package:linux:release` on the same runners, then the release jobs. The job matrix is in [release-process.md](release-process.md#pipelines)

### Secret reachability

Protected CI/CD variables reach every job that runs on a protected ref unless a matching `environment:` and a variable `environment_scope` narrow that. GitLab injects the variable into the job's process environment whether or not the script reads it. `ci/release.yml` restricts which pipeline each secret-holding job runs in (`tag-release` only on a `main` push, `sign-manifest` and `publish-github` only on a protected `v*` tag) and declares the environment each secret belongs to (`release-tagging`, `release-signing`, `release-github`). The required `environment_scope` of each variable is `release-tagging` for `RELEASE_TOKEN` and `release-signing` for `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD`, set on the GitLab side, see [GitLab-side settings](#gitlab-side-settings)

Without the scopes, every job in a `main` push pipeline (`plan-release`, `tag-release`) and in a protected `v*` tag pipeline (`package:windows:release`, `package:linux:release`, `merge-sha256sums`, `release-notes`, `sign-manifest`, `publish-release`, `publish-github`) has `RELEASE_TOKEN`, `WT_GITHUB_MIRROR_TOKEN`, `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` in its environment. Merge request pipelines run on unprotected refs, so protected variables never reach them. Only `tag-release` reads `RELEASE_TOKEN` , only `sign-manifest` reads the `MINISIGN_*` pair and only `publish-github` reads `WT_GITHUB_MIRROR_TOKEN`

With the scopes, only `tag-release` receives `RELEASE_TOKEN`, only `sign-manifest` receives the `MINISIGN_*` pair, only `publish-github` receives `WT_GITHUB_MIRROR_TOKEN`, and every other job, the package jobs included, receives none of them. That is the intended end state: the minisign key is reachable only from the protected-tag signing job

The repository proves the scope instead of trusting it. `xtask release-guard --secrets-only` ([`release_guard.rs`](../../xtask/src/commands/release_guard.rs)) is the first step of every package job and fails when any of the three variables is in its environment, printing the variable names and never a value. Merge request pipelines never receive protected variables, so there it always passes. On a protected tag it passes only when the scopes hold, and it fails before the package build runs any dependency's build script or proc-macro. The full `xtask release-guard` runs the same check first

Signing in CI stays a single point of trust: a compromised `sign-manifest` job, or the runner it runs on, can still sign any manifest. The longer-term option is to sign the manifest outside CI, offline or with a hardware security module, so the pipeline only produces `release-manifest.json` and a maintainer adds the signature. That is not planned yet

### Release builds on shared runners

Release packages are built on the same runners as merge request jobs: `package:windows:release` on the `windows` shell runner, and `package:linux:release` and the jobs of `ci/release.yml` on the `general` Docker runner. This is an accepted risk. A merge request job runs code nobody has reviewed yet: build scripts, proc-macros, tests and any dependency the merge request bumps. On the `windows` runner that code runs as `NT AUTHORITY\SYSTEM` on a persistent shell executor ([windows-runner.md](windows-runner.md)) with no per-job reset, so it can write persistent state on the host: the Cargo registry sources (cargo does not re-hash an extracted `registry/src`), the machine-wide Rust toolchain, the installed tools such as WiX, or the machine `PATH`. The `general` runner is a shared Docker runner whose cache and build volumes outlive a job ([linux-runner.md](linux-runner.md)). A later release build on the same host could compile that state into a package that `merge-sha256sums` hashes, `sign-manifest` signs and every installed client trusts as an update

These mitigations remain:

- **Protected `v*` tags.** Only Maintainers create release tags, and the package jobs of a tag pipeline run only on a protected `v*` tag, see [One-time setup](release-process.md#one-time-setup)
- **Review before merge.** Code reaches `main`, and so a release tag, only through a reviewed merge request whose pipeline passed. Review does not stop an unreviewed merge request from running code on a runner, which is the risk above
- **Environment-scoped secrets.** `RELEASE_TOKEN` reaches only `tag-release`, the `MINISIGN_*` pair only `sign-manifest` and `WT_GITHUB_MIRROR_TOKEN` only `publish-github`, and none of these jobs runs a build, see [Secret reachability](#secret-reachability)
- **Release-secret guard.** Every package job starts with `xtask release-guard --secrets-only` and fails when a release secret is in its environment, so code planted on a runner cannot read the signing key from a package job
- **Separate caches for protected refs.** Protected-ref jobs restore no cache archive a merge request job wrote: they set `cache: []`, and GitLab keeps separate caches for protected branches, see [Cache separation](#cache-separation)
- **Package protection.** Only Maintainers can push or replace release files in the Generic Package Registry, see [Release package protection](#release-package-protection)

The Flatpak is packed from the finished release build without `flatpak-builder`, so the release path needs no privileged runner. The `--disable-sandbox` option of its `flatpak build-export` step only turns off the sandbox around the check of our own icon

None of these stops state that a merge request left on a runner host from reaching the next release build. Keep the `windows` runner dedicated to this project, so only this project's merge requests can write to that host

#### Cache separation

`.linux_job` in `ci/quality.yml` restores and uploads a cache keyed on `Cargo.lock` (`.cargo/registry`, `.cargo/git`), and cargo trusts an extracted `registry/src` without re-hashing it. A protected-ref job that restored an archive a merge request job wrote would compile its implant into a signed package. `package:linux:release` and the secret-free jobs of `ci/release.yml` therefore set `cache: []`. `xtask lint` and `xtask pre-push` run the protected cache check ([`protected_cache.rs`](../../xtask/src/commands/lint/protected_cache.rs)): it fails when a job that can run on a protected ref (a rule that tests `CI_COMMIT_TAG`, `CI_COMMIT_BRANCH` or `CI_COMMIT_REF_PROTECTED == "true"`) uses a cache key that a job of a merge request pipeline also uses, or when a rule or cache cannot be evaluated. The Windows jobs use no `cache:` at all

### Release package protection

The release links point at the Generic Package Registry (`packages/generic/transitus/<version>/<file>`, written by [`publish-release.sh`](../../scripts/release/publish-release.sh)). By default GitLab accepts a second upload under an existing file name and lets any Developer, a merge request pipeline `CI_JOB_TOKEN` included, push and delete package files. Whether the link then serves the newest file was not tested, so treat it as possible: a replaced MSI, AppImage and `SHA256SUMS` would reach manual and first-time installs, while the auto-updater is not affected because it pins the SHA-256 of the signed manifest. Deleting the package denies updates

- **What the YAML enforces.** `publish-release.sh` fails before its first upload when the package already holds a file with the name of an asset
- **What GitLab must enforce.** A protected package rule for `transitus` (type generic) with push **Maintainer** and delete **Maintainer** or higher, and **Allow duplicates** off on the top-level group. `scripts/ci/check-package-protection.sh` reads both with `glab` and fails when either is missing; its evaluation is [`package_protection.rs`](../../xtask/src/commands/package_protection.rs)
- **Alternative.** Attach the assets from the artifacts of the protected-tag package jobs instead of copies in the registry, which needs no registry setting but keeps them only as long as the artifacts

### CI_DEBUG_TRACE

Do not enable `CI_DEBUG_TRACE` on release pipelines. Its output is not subject to the `[MASKED]` substitution, so the job log would print `MINISIGN_KEY_PASSWORD`, `RELEASE_TOKEN` and `WT_GITHUB_MIRROR_TOKEN` in cleartext whatever their `masked` flag says. Restricting who can view a debug-trace log controls visibility, not whether the variable prints

No job sets `CI_DEBUG_TRACE`. Never add it as a project or group CI/CD variable or to a `variables:` block of `ci/release.yml`. When a non-release job needs it for troubleshooting, set it as a job-level override in a throwaway merge request, confirm the job holds no secret, and remove it afterwards

### Interruptible jobs and resource groups

Merge request jobs set `interruptible: true` (`.mr_job` in `ci/quality.yml`, the package and image-build jobs), so a newer pipeline of the same merge request cancels the older one. None of them holds a secret or publishes anything a later job relies on. `.release_secret_job` sets `interruptible: false`, so signing and publishing are never cancelled midway. `plan-release`, `release-notes` and `merge-sha256sums` keep GitLab's default of `false`

`resource_group: release-tagging` on `tag-release` is the security-relevant one: it serializes concurrent taggers so two quick pushes to `main` cannot race for the same tag. The `linux-lint`, `linux-test` and `linux-package` groups only limit runner load, see "Heavy Linux compiles" in [`ci/quality.yml`](../../ci/quality.yml). `sign-manifest`, `publish-release` and `publish-github` need no group: re-signing the same manifest is idempotent, `publish-release.sh` uses `glab release create --no-update`, so a second concurrent run fails instead of corrupting a published release, and `publish-github.sh` publishes a draft only after its assets match, so a concurrent run fails on a duplicate asset name or a missing draft

## Findings against the security model

The supply-chain and CI rules of the threat model are in [security-model.md](security-model.md#supply-chain-and-ci). This table records how the pipeline meets each one

| Rule | How the pipeline meets it | Status |
| --- | --- | --- |
| cargo-deny (advisories, licenses, bans, sources) | `deny:policy` and `deny:advisories` on every merge request, `deny:advisories` also on schedules, never on `main` or tags. cargo-vet is not adopted | `done` |
| Pin the toolchain, commit `Cargo.lock`, pin images by digest | `rust-toolchain.toml` is checked against the CI image and scripts by `xtask lint`, `Cargo.lock` is tracked, every image is pinned by digest except the Secret Detection analyzer, see [Image pinning](#image-pinning) | `accepted risk` for the analyzer, `done` otherwise |
| `CI_JOB_TOKEN` allowlist, protected and masked variables | Set by the owner, see [GitLab-side settings](#gitlab-side-settings) | `done` |
| Minisign key only in the protected release job | Holds for which pipeline runs `sign-manifest`. For environment reachability the required scopes are `release-signing` for the `MINISIGN_*` pair , `release-tagging` for `RELEASE_TOKEN` and `release-github` for `WT_GITHUB_MIRROR_TOKEN`, and the secret canary fails any package job that still receives one, see [Secret reachability](#secret-reachability) | `open` until the scopes are confirmed |
| SAST that covers Rust | `sast:semgrep-rust` with a triaged baseline covers Rust, Python and JavaScript, see [SAST](#sast) | `done` |
| Secret detection on merge requests | `secret_detection` from the GitLab template, merge requests only, on the `general` runner. The template job is `allow_failure: true` and writes a report only (the Free tier has no merge request widget), so the blocking check is the `secrets` rules of `sast:semgrep-rust` | `done` |
| Optional secret scan of merge request commits | `secret:ggshield` runs `ggshield secret scan ci` and blocks on a finding once `GITGUARDIAN_API_KEY` is set, see [ggshield](#ggshield-secret-scan) | `open`, optional |
| cargo-fuzz for the VT parser, protocol framing and importers | `fuzz:scheduled` runs all 30 targets of `fuzz/` on the weekly schedule (`ci/fuzz.yml`) | `done` |
| Shared runner state between merge requests and releases | Release packages build on the `windows` and `general` runners that also run merge request jobs, with the mitigations in [Release builds on shared runners](#release-builds-on-shared-runners) | `accepted risk` |

## Sources

- cargo-deny `[advisories]` config: <https://embarkstudios.github.io/cargo-deny/checks/advisories/cfg.html>
- cargo-deny `[bans]` config: <https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html>
- GitLab Secret Detection analyzer versioning: <https://docs.gitlab.com/user/application_security/secret_detection/pipeline/configure/>
- ggshield in GitLab pipelines: <https://docs.gitguardian.com/ggshield-docs/integrations/cicd-integrations/gitlab-pipelines>
- GitLab SAST language support: <https://docs.gitlab.com/user/application_security/sast/>
- Semgrep CLI (`--metrics`, `--config` with local rule directories): <https://semgrep.dev/docs/cli-reference>, <https://semgrep.dev/docs/metrics>; rules: <https://github.com/semgrep/semgrep-rules>
- GitLab `CI_DEBUG_TRACE` risk: <https://gitlab.com/gitlab-org/gitlab/-/issues/21833>, <https://docs.gitlab.com/ci/variables/>
- GitLab project registry fields: <https://docs.gitlab.com/api/projects/>
- GitLab Pipeline Schedules API: <https://docs.gitlab.com/api/pipeline_schedules/>
- CI/CD variable precedence (a schedule variable overrides the YAML default of `SCHEDULE_KIND`): <https://docs.gitlab.com/ci/variables/#cicd-variable-precedence>
- Environment-scoped variables: <https://docs.gitlab.com/ci/environments/>
