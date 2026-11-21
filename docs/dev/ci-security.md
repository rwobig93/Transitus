# CI security hardening

Audience: maintainers

This page records the security posture of the GitLab CI pipeline: the project settings the pipeline depends on, what the YAML enforces, and the risks that remain. It does not describe job logic. Release setup, verification commands and troubleshooting live in [release-process.md](release-process.md)

GitLab-side settings cannot be read from a checkout. Each row names the command that verifies it and what a pass looks like

## GitLab-side settings

| Setting | Expected state | Verify | Status |
| --- | --- | --- | --- |
| Protected branch `main`, protected tags `v*` (Maintainers), `CI_JOB_TOKEN` allowlist, protected and masked release variables | See [One-time setup](release-process.md#one-time-setup) | [Verify the setup](release-process.md#verify-the-setup) | `done` (set by the owner, confirm with the commands) |
| Package registry enabled | `package_registry_access_level` is `enabled` | `glab api projects/:id \| jq '{package_registry_access_level}'` | `done` |
| Container registry enabled | `container_registry_access_level` is `enabled` | `glab api projects/:id \| jq '{container_registry_access_level}'` | `done` |
| Merge request runners | `general` and `windows` run merge request and schedule jobs only; neither carries a release tag | `glab api projects/:id/runners`, then `glab api runners/<id>` per runner | `done` |
| Release runners | A `windows-release` runner and a `linux-release` runner, each with that one tag only, `access_level` `ref_protected`, `run_untagged` `false` and `locked` `true`, on hosts that never run a `general` or `windows` job, see [Release runner isolation](#release-runner-isolation) | `glab api runners/<id>` per release runner shows those four fields | `decided`, to apply: until both are online, every protected tag and `main` pipeline waits for a runner |
| Release cross-check (optional) | A third runner tagged `windows-release-verify` with the same settings on another host, and the project variable `RELEASE_CROSSCHECK` = `true` | A protected `vX.Y.Z` tag pipeline contains `package:windows:crosscheck` and it passes | `open`, needs a reproducible Windows build first |
| Generic package protection | A protection rule for package `transitus` (generic) with push level Maintainer or above, see [Release package protection](#release-package-protection) | `bash scripts/ci/check-package-protection.sh` | `decided`, to apply |
| Duplicate generic packages | Group setting **Allow duplicates** off for the top-level group, no exception regex matching `transitus` | `bash scripts/ci/check-package-protection.sh` | `decided`, to apply |
| Separate caches for protected branches | **Settings > CI/CD > General pipelines > Use separate caches for protected branches** is on (the default). It keeps a cache written by an unprotected ref out of protected-ref jobs, as defence in depth next to the YAML rule in [Cache separation](#cache-separation) | `glab api projects/:id | jq .ci_separated_caches` | `open`, confirm and record the date |
| `CI_LINUX_IMAGE` digest | A real digest, not the all-zero placeholder | `grep CI_LINUX_IMAGE: .gitlab-ci.yml` | `done` |
| Environment scopes | `RELEASE_TOKEN` scoped to `release-tagging`, `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` to `release-signing` | `glab api projects/:id/variables \| jq '.[] \| {key, environment_scope}'` | `decided`, not yet confirmed: once the canary below passes, record the date here (`confirmed YYYY-MM-DD`) |
| Secret canary | Every package job starts with `xtask release-guard --secrets-only`, which fails when `MINISIGN_SECRET_KEY_B64`, `MINISIGN_KEY_PASSWORD` or `RELEASE_TOKEN` is in the job environment and prints their names only | `package:windows:release` and `package:linux:release` of a protected `v*` tag pipeline log `release-guard: no release secret in the environment` | `open` until the first protected tag after the scopes are set |
| Daily advisory schedule | A pipeline schedule on `main` with a daily cron and the variable `SCHEDULE_KIND` = `advisories` | `glab api projects/:id/pipeline_schedules/<id>` shows it active with that variable | `open` |

### Hardening still to apply

- **Environment scopes.** Without them every job on a protected ref receives all three release secrets in its environment, see [Secret reachability](#secret-reachability). Set `RELEASE_TOKEN` to the environment scope `release-tagging` and `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` to `release-signing` under **Settings > CI/CD > Variables** (edit each variable, **Environments**). Until then the secret canary fails the package jobs of every protected tag pipeline, so no release builds with the key in reach
- **Release runners.** Register the `windows-release` and `linux-release` runners as described in [windows-runner.md](windows-runner.md#release-runner) and [linux-runner.md](linux-runner.md#release-runner). The protected-ref jobs already target them, so a release waits for them
- **Daily advisory schedule.** `deny:advisories` runs on merge requests and on every schedule pipeline, never on `main` or tags. A schedule object is what produces a schedule pipeline, so YAML alone cannot create one. The weekly `fuzz` schedule also runs `deny:advisories`, so without a daily one an advisory against `main` goes unnoticed for up to a week. Create it under **Settings > CI/CD > Schedules**

## What the YAML enforces

### Image pinning

Every Rust build job takes its image from the single `$CI_LINUX_IMAGE` variable in `.gitlab-ci.yml`: `.linux_job` in `ci/quality.yml` (used by the lint, test, deny, commit-lint, interop, `script-examples:lua-js`, `fuzz:scheduled`, package, `plan-release`, `release-notes` and `merge-sha256sums` jobs) and `.release_secret_job` in `ci/release.yml` (used by `tag-release`, `sign-manifest` and `publish-release`). The other images (Semgrep, the Python image of the `script-examples:python` and `builtin-scripts:python` jobs, the image-build tool, and the VNC and RDP service images) are pinned by digest in the `ci/*.yml` file that uses them. The pinning convention is described next to `CI_LINUX_IMAGE`

The analyzer image of the GitLab-managed `Jobs/Secret-Detection.gitlab-ci.yml` template, included by `ci/quality.yml`, is the one exception. It follows a major version (`SECRETS_ANALYZER_VERSION: "7"`, set explicitly in `secret_detection`) instead of a digest. The value of a secret-detection analyzer is its current pattern database, and pinning an exact digest would stop it from catching newly published patterns. A build environment is the opposite case, where reproducibility matters most

### SAST

GitLab's Semgrep-based analyzer does not scan Rust (Rust is Advanced SAST only, an Ultimate-tier feature) and this pipeline assumes Free-tier features only. `ci/semgrep.yml` therefore defines one job, `sast:semgrep-rust`, and the GitLab SAST template is not included

- The job runs Semgrep OSS over the whole tree (Rust, the CI Dockerfiles, Python, JavaScript and secrets) with the image pinned by digest
- The rules come from the semgrep-rules repository at a pinned commit whose tarball SHA-256 is checked. The license of the rules rules out vendoring them, and a floating registry ruleset could change the result without a commit
- `--metrics=off` keeps source and telemetry on the runner
- `.semgrepignore` excludes `target/`, `vendor/`, fuzz corpora and `tests/`
- The job fails on any finding that is not in the triaged baseline `ci/semgrep-baseline.json`, explained in [ci/semgrep-baseline.md](../../ci/semgrep-baseline.md). It runs on merge requests only, so nothing changes without one
- `unsafe-usage` is informational: a new `unsafe` file is printed as a note, and review still requires a `SAFETY` comment on every block
- `scripts/semgrep.sh` is the single implementation. `scripts/semgrep.sh --docker` runs it on a host without Semgrep

To update a pin, change `CI_SEMGREP_IMAGE`, `SEMGREP_RULES_COMMIT` and `SEMGREP_RULES_SHA256` in `ci/semgrep.yml`, re-run the scan, triage what changed and update the baseline in the same commit

### cargo-deny configuration

`deny.toml` sets the policy the `deny:*` jobs enforce:

- `[advisories]`: `yanked = "deny"`, `unmaintained = "all"` and `unused-ignored-advisory = "deny"`. Since cargo-deny 0.19 every vulnerability advisory is an error and `ignore` is the only escape hatch, so no severity fields exist. `unmaintained` is a scope (`all`, `workspace`, `transitive`, `none`) and is set explicitly so a future default change cannot loosen the policy
- `[bans]`: `wildcards = "deny"` rejects a `version = "*"` dependency, and `multiple-versions = "warn"`
- `[sources]`: `unknown-registry` and `unknown-git` are `deny`

### Supply-chain jobs and schedules

cargo-deny runs as two merge request jobs, and the pipeline sources are split so that nothing which can fail on time-dependent data runs after a merge

| Job | Command | Runs on | Why |
| --- | --- | --- | --- |
| `deny:policy` | `cargo xtask deny --only policy` | Merge requests | Bans, licenses and sources depend only on the lockfiles and `deny.toml`, so a passing merge request stays passing after the merge |
| `deny:advisories` | `cargo xtask deny --only advisories` | Merge requests and every schedule | The RustSec database changes without a push. A new advisory against `main` fails a scheduled pipeline instead of a merge or a release |
| `fuzz:scheduled` | `cargo xtask fuzz` (24 targets) | Schedules, unless the schedule sets `SCHEDULE_KIND=advisories` | Long-running and independent of any one change |

`main` push pipelines run only `plan-release` and `tag-release`. Every lint, test, interop, SAST, secret detection, cargo-deny and packaging job runs on the merge request pipeline. With fast-forward merges the merged tree is the tree that pipeline tested. The protected `v*` tag pipeline runs the same package scripts as `package:windows:release` and `package:linux:release` on the release runners, then the release jobs. The job matrix is in [release-process.md](release-process.md#pipelines)

### Secret reachability

Protected CI/CD variables reach every job that runs on a protected ref unless a matching `environment:` and a variable `environment_scope` narrow that. GitLab injects the variable into the job's process environment whether or not the script reads it. `ci/release.yml` restricts which pipeline each secret-holding job runs in (`tag-release` only on a `main` push, `sign-manifest` only on a protected `v*` tag) and declares the environment each secret belongs to (`release-tagging`, `release-signing`). The required `environment_scope` of each variable is `release-tagging` for `RELEASE_TOKEN` and `release-signing` for `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD`, set on the GitLab side, see [GitLab-side settings](#gitlab-side-settings)

Without the scopes, every job in a `main` push pipeline (`plan-release`, `tag-release`) and in a protected `v*` tag pipeline (`package:windows:release`, `package:linux:release`, `merge-sha256sums`, `release-notes`, `sign-manifest`, `publish-release`) has `RELEASE_TOKEN`, `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` in its environment. Merge request pipelines run on unprotected refs, so protected variables never reach them. Only `tag-release` reads `RELEASE_TOKEN` and only `sign-manifest` reads the `MINISIGN_*` pair

With the scopes, only `tag-release` receives `RELEASE_TOKEN` and only `sign-manifest` receives the `MINISIGN_*` pair, and every other job, the package jobs on both release runners included, receives none of them. That is the intended end state: the minisign key is reachable only from the protected-tag signing job

The repository proves the scope instead of trusting it. `xtask release-guard --secrets-only` ([`release_guard.rs`](../../xtask/src/commands/release_guard.rs)) is the first step of every package job and fails when any of the three variables is in its environment, printing the variable names and never a value. Merge request pipelines never receive protected variables, so there it always passes. On a protected tag it passes only when the scopes hold, and it fails before the package build runs any dependency's build script or proc-macro. The full `xtask release-guard` runs the same check first

Signing in CI stays a single point of trust: a compromised `sign-manifest` job, or the runner it runs on, can still sign any manifest. The longer-term option is to sign the manifest outside CI, offline or with a hardware security module, so the pipeline only produces `release-manifest.json` and a maintainer adds the signature. That is not planned yet

### Release runner isolation

The threat is release integrity, not only secret exposure. A merge request job runs code nobody has reviewed yet: build scripts, proc-macros, tests and any dependency the merge request bumps. On the `windows` runner that code runs as `NT AUTHORITY\SYSTEM` on a persistent shell executor ([windows-runner.md](windows-runner.md)) with no per-job reset, so it can change the Cargo registry sources (cargo does not re-hash an extracted `registry/src`), the machine-wide Rust toolchain, the WiX tool folder or the machine `PATH`. The `general` runner is a shared Docker runner whose cache and build volumes outlive a job ([linux-runner.md](linux-runner.md)). If the next release build ran on the same host, it would compile that implant into a package that `merge-sha256sums` hashes, `sign-manifest` signs and every installed client trusts as an update

The pipeline therefore keeps two sets of runners apart:

| Runners | Tags | Jobs |
| --- | --- | --- |
| Merge request | `general`, `windows` | Every merge request job, including `package:windows` and `package:linux`, plus the schedule jobs |
| Release | `linux-release`, `windows-release`, `windows-release-verify` | Every job of a protected ref: `package:windows:release`, `package:linux:release`, `package:windows:crosscheck` and all of `ci/release.yml` (`plan-release` and `tag-release` on `main`, the tag jobs) |

- **What the YAML enforces.** The `:release` package jobs share their script with the merge request jobs through `.package_windows` and `.package_linux` in [`ci/package.yml`](../../ci/package.yml) and differ only in rules and runner tags. `xtask lint` and `xtask pre-push` run the runner isolation check ([`runner_isolation.rs`](../../xtask/src/commands/lint/runner_isolation.rs)): it fails when a job that can run on a protected ref (a rule that tests `CI_COMMIT_TAG`, `CI_COMMIT_BRANCH` or `CI_COMMIT_REF_PROTECTED == "true"`) shares a runner tag with a job that can run in a merge request pipeline, when such a job has no runner tag or a variable one, or when a rule cannot be evaluated
- **What GitLab must enforce.** Each release runner is a project runner with `access_level` `ref_protected` (it takes jobs of protected branches and tags only), `run_untagged` `false`, locked to this project, and carries its release tag only. A `ref_protected` runner is what stops a merge request job that names a release tag from running there
- **Host state.** A release runner never runs a merge request job, so only protected-ref code, which went through a merge request pipeline and review, reaches its disk. Prefer a release host that starts every job from a clean image: an ephemeral VM, or a VM snapshot restored before each release. A persistent release host is acceptable while it is dedicated, but then its toolchain and Cargo registry are only as trustworthy as every past protected-ref job
- **Unprotected `v*` tags** run no job at all, because no release runner would take them. `v*` tags are protected, see [One-time setup](release-process.md#one-time-setup)

#### Cache separation

`.linux_job` in `ci/quality.yml` restores and uploads a cache keyed on `Cargo.lock` (`.cargo/registry`, `.cargo/git`), and cargo trusts an extracted `registry/src` without re-hashing it. A protected-ref job that restored an archive a merge request job wrote would compile its implant into a signed package. `package:linux:release` and the secret-free jobs of `ci/release.yml` therefore set `cache: []`, and the same runner isolation check fails when a protected-ref job uses a cache key that a merge request job also uses ([`runner_isolation.rs`](../../xtask/src/commands/lint/runner_isolation.rs)). The Windows jobs use no `cache:` at all

#### Release cross-check

`package:windows:crosscheck` rebuilds the Windows zip on a second release host (tag `windows-release-verify`) from the same commit and version stamp, and fails when its `SHA256SUMS.zip` line differs from the one `package:windows:release` produced. `sign-manifest` waits for it whenever it is in the pipeline (`needs: optional`), so an implant on one release host cannot reach a signature unnoticed. Both hosts would have to be compromised the same way. It does not catch a compromised dependency in `Cargo.lock`, which both hosts build alike

The job runs only when the project variable `RELEASE_CROSSCHECK` is `true`, and it is off for now because two conditions do not hold yet:

- A second Windows release host with the `windows-release-verify` tag, registered like the first
- A zip that is byte-for-byte identical across two hosts. The release build is version-stamped, but nothing makes it reproducible yet: without the linker's `/Brepro` option the MSVC linker writes a link time stamp into each executable, and panic locations of crates.io dependencies carry the absolute Cargo home path, so two hosts with different Cargo homes give different hashes until the build also remaps that path

Before enabling it, build the zip twice on different hosts from the same tag and compare `SHA256SUMS.zip`; enable the variable only when they match

### Release package protection

The release links point at the Generic Package Registry (`packages/generic/transitus/<version>/<file>`, written by [`publish-release.sh`](../../scripts/release/publish-release.sh)). By default GitLab accepts a second upload under an existing file name and lets any Developer, a merge request pipeline `CI_JOB_TOKEN` included, push and delete package files. Whether the link then serves the newest file was not tested, so treat it as possible: a replaced MSI, AppImage and `SHA256SUMS` would reach manual and first-time installs, while the auto-updater is not affected because it pins the SHA-256 of the signed manifest. Deleting the package denies updates

- **What the YAML enforces.** `publish-release.sh` fails before its first upload when the package already holds a file with the name of an asset
- **What GitLab must enforce.** A protected package rule for `transitus` (type generic) with push **Maintainer** and delete **Maintainer** or higher, and **Allow duplicates** off on the top-level group. `scripts/ci/check-package-protection.sh` reads both with `glab` and fails when either is missing; its evaluation is [`package_protection.rs`](../../xtask/src/commands/package_protection.rs)
- **Alternative.** Attach the assets from the artifacts of the protected-tag package jobs instead of copies in the registry, which needs no registry setting but keeps them only as long as the artifacts

### CI_DEBUG_TRACE

Do not enable `CI_DEBUG_TRACE` on release pipelines. Its output is not subject to the `[MASKED]` substitution, so the job log would print `MINISIGN_KEY_PASSWORD` and `RELEASE_TOKEN` in cleartext whatever their `masked` flag says. Restricting who can view a debug-trace log controls visibility, not whether the variable prints

No job sets `CI_DEBUG_TRACE`. Never add it as a project or group CI/CD variable or to a `variables:` block of `ci/release.yml`. When a non-release job needs it for troubleshooting, set it as a job-level override in a throwaway merge request, confirm the job holds no secret, and remove it afterwards

### Interruptible jobs and resource groups

Merge request jobs set `interruptible: true` (`.mr_job` in `ci/quality.yml`, the package and image-build jobs), so a newer pipeline of the same merge request cancels the older one. None of them holds a secret or publishes anything a later job relies on. `.release_secret_job` sets `interruptible: false`, so signing and publishing are never cancelled midway. `plan-release`, `release-notes` and `merge-sha256sums` keep GitLab's default of `false`

`resource_group: release-tagging` on `tag-release` is the security-relevant one: it serializes concurrent taggers so two quick pushes to `main` cannot race for the same tag. The `linux-lint`, `linux-test` and `linux-package` groups only limit runner load, see "Heavy Linux compiles" in [`ci/quality.yml`](../../ci/quality.yml). `sign-manifest` and `publish-release` need no group: re-signing the same manifest is idempotent, and `publish-release.sh` uses `glab release create --no-update`, so a second concurrent run fails instead of corrupting a published release

## Findings against the security model

The supply-chain and CI rules of the threat model are in [security-model.md](security-model.md#supply-chain-and-ci). This table records how the pipeline meets each one

| Rule | How the pipeline meets it | Status |
| --- | --- | --- |
| cargo-deny (advisories, licenses, bans, sources) | `deny:policy` and `deny:advisories` on every merge request, `deny:advisories` also on schedules, never on `main` or tags. cargo-vet is not adopted | `done` |
| Pin the toolchain, commit `Cargo.lock`, pin images by digest | `rust-toolchain.toml` is checked against the CI image and scripts by `xtask lint`, `Cargo.lock` is tracked, every image is pinned by digest except the Secret Detection analyzer, see [Image pinning](#image-pinning) | `accepted risk` for the analyzer, `done` otherwise |
| `CI_JOB_TOKEN` allowlist, protected and masked variables | Set by the owner, see [GitLab-side settings](#gitlab-side-settings) | `done` |
| Minisign key only in the protected release job | Holds for which pipeline runs `sign-manifest`. For environment reachability the required scopes are `release-signing` for the `MINISIGN_*` pair and `release-tagging` for `RELEASE_TOKEN`, and the secret canary fails any package job that still receives one, see [Secret reachability](#secret-reachability) | `open` until the scopes are confirmed |
| SAST that covers Rust | `sast:semgrep-rust` with a triaged baseline covers Rust, Python and JavaScript, see [SAST](#sast) | `done` |
| Secret detection on merge requests | `secret_detection` from the GitLab template, merge requests only, on the `general` runner. The template job is `allow_failure: true` and writes a report only (the Free tier has no merge request widget), so the blocking check is the `secrets` rules of `sast:semgrep-rust` | `done` |
| cargo-fuzz for the VT parser, protocol framing and importers | `fuzz:scheduled` runs all 24 targets of `fuzz/` on the weekly schedule (`ci/fuzz.yml`) | `done` |
| Release builds never share a runner with merge request code | Protected-ref jobs run on the `windows-release` and `linux-release` runners and `xtask lint` fails when they share a tag with a merge request job, see [Release runner isolation](#release-runner-isolation). The optional [release cross-check](#release-cross-check) needs a reproducible Windows build first | `open` until the release runners are registered |

## Sources

- cargo-deny `[advisories]` config: <https://embarkstudios.github.io/cargo-deny/checks/advisories/cfg.html>
- cargo-deny `[bans]` config: <https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html>
- GitLab Secret Detection analyzer versioning: <https://docs.gitlab.com/user/application_security/secret_detection/pipeline/configure/>
- GitLab SAST language support: <https://docs.gitlab.com/user/application_security/sast/>
- Semgrep CLI (`--metrics`, `--config` with local rule directories): <https://semgrep.dev/docs/cli-reference>, <https://semgrep.dev/docs/metrics>; rules: <https://github.com/semgrep/semgrep-rules>
- GitLab `CI_DEBUG_TRACE` risk: <https://gitlab.com/gitlab-org/gitlab/-/issues/21833>, <https://docs.gitlab.com/ci/variables/>
- GitLab project registry fields: <https://docs.gitlab.com/api/projects/>
- GitLab Pipeline Schedules API: <https://docs.gitlab.com/api/pipeline_schedules/>
- CI/CD variable precedence (a schedule variable overrides the YAML default of `SCHEDULE_KIND`): <https://docs.gitlab.com/ci/variables/#cicd-variable-precedence>
- Environment-scoped variables: <https://docs.gitlab.com/ci/environments/>
