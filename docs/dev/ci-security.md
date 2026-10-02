# CI security hardening

Audience: maintainers auditing, extending or troubleshooting the security posture of Transitus's GitLab CI pipeline

This is the item 1-9 audit: it checks what 1-1 (`deny.toml`, toolchain pin), 1-3 (CI image), 1-4 (quality pipeline, nightly rule), 1-7 (packaging) and 1-8 (release/signing) built, plus the GitLab project settings the human completed on 2026-09-28, and lists every gap still open. It does not re-implement job logic. Release-specific setup, verification commands and troubleshooting already live in [release-process.md](release-process.md) and are linked here, not repeated

No `glab` and no GitLab API token were available while writing this audit, so no GitLab-side setting below was verified directly - each is marked with how to verify it and what a pass looks like, not with a claim that it was checked

## GitLab UI/API-only settings

### Completed by the human, 2026-09-28 - release-specific

Protected branch `main`, protected tags `v*` (Maintainers only), the `CI_JOB_TOKEN` allowlist, and `RELEASE_TOKEN`/`MINISIGN_SECRET_KEY_B64`/`MINISIGN_KEY_PASSWORD` being protected + masked are all covered, with exact verification commands, in release-process.md's [One-time setup](release-process.md#one-time-setup) and [Verify the setup](release-process.md#verify-the-setup) tables. Status for all of them: completed by human 2026-09-28 per brief - not verified

### Completed by the human, 2026-09-28 - not release-specific

Two settings named in this item's brief are project-wide, not release-specific, so they are recorded here rather than in release-process.md

| Setting | Expected state | Verification | Status |
|---|---|---|---|
| Package registry enabled | `package_registry_access_level` enabled (GitLab deprecated the older boolean `packages_enabled` in its favour) | `glab api projects/:id \| jq '{packages_enabled, package_registry_access_level}'` - pass when enabled/`enabled` | Completed by human 2026-09-28 per brief - not verified |
| Container registry enabled | `container_registry_access_level` enabled (deprecated boolean: `container_registry_enabled`) | `glab api projects/:id \| jq '{container_registry_enabled, container_registry_access_level}'` - pass when enabled/`enabled` | Completed by human 2026-09-28 per brief - not verified |
| Runners allowed on protected refs | `general` and `windows` runners both `access_level: not_protected` or `ref_protected` | Same command as release-process.md row 7: `glab api projects/:id/runners` then `glab api runners/<id>` per runner | Completed by human 2026-09-28 per brief - not verified |

### Outstanding - still required

| # | Setting | Why it matters | How to complete / verify | Status |
|---|---|---|---|---|
| 1 | Environment scopes: `RELEASE_TOKEN` -> `release-tagging`, `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` -> `release-signing` | Without this, every job on a protected ref receives all three secrets in its environment - see "Secret reachability" below, this is the single biggest residual risk in the pipeline today | See release-process.md [setup step 9](release-process.md#one-time-setup) and its verification row | **Required - not yet done** (release-process.md) |
| 2 | `CI_LINUX_IMAGE` real digest | `.gitlab-ci.yml` currently holds the placeholder all-zero digest; every Linux-tagged job fails to pull an image until it is replaced | See release-process.md [setup step 10](release-process.md#one-time-setup) and [ci/linux/build-image.md](../../ci/linux/build-image.md) | **Required - not yet done** (release-process.md) |
| 3 | Nightly Pipeline Schedule | `ci/quality.yml`'s `.rules_mr_main_schedule` rule (used by `deny:linux` and `audit:linux`) only fires on a pipeline whose `$CI_PIPELINE_SOURCE == "schedule"`. A GitLab Pipeline Schedule object is what produces that pipeline source; YAML alone cannot create one, so without it the "nightly" advisory scan never runs | Create: **Settings > CI/CD > Schedules > New schedule**, target `main`, cron e.g. `0 6 * * *`. API: `glab api -X POST projects/:id/pipeline_schedules -f description="nightly cargo-deny/audit" -f ref="main" -f cron="0 6 * * *" -f cron_timezone="UTC"`. Verify: `glab api projects/:id/pipeline_schedules` - pass when an active schedule targeting `main` exists | **Outstanding - not yet done** |

## Enforced by YAML in this repo (verified 2026-09-28 by grep / YAML parse, not by any GitLab UI access)

### Image pinning

`grep -n "image:" .gitlab-ci.yml ci/*.yml` shows every Linux-tagged job's image comes from the single `$CI_LINUX_IMAGE` pipeline variable: `ci/quality.yml`'s `.linux_job` (used by `lint:linux`, `test:linux`, `deny:linux`, `audit:linux`, `build:linux`, and by `ci/package.yml`'s `package:deb`/`package:appimage`/`package:tarball` via `extends`) and `ci/release.yml`'s `.release_secret_job` (used by `tag-release`, `sign-manifest`, `publish-release`). `.gitlab-ci.yml` documents the digest-pinning convention in a comment next to `CI_LINUX_IMAGE`. Zero floating-tag image references exist anywhere in this repo's own job definitions - the only open issue is that the pinned value is still the placeholder digest (outstanding item 2 above)

The GitLab-managed `Jobs/Secret-Detection.gitlab-ci.yml` template, included by `ci/quality.yml`, is the one image in the pipeline that is not `$CI_LINUX_IMAGE`. Confirmed 2026-09-28 against the template source on gitlab.com/gitlab-org/gitlab and <https://docs.gitlab.com/user/application_security/secret_detection/pipeline/configure/>: its analyzer image is built from `$SECURE_ANALYZERS_PREFIX/secrets:$SECRETS_ANALYZER_VERSION`, and `SECRETS_ANALYZER_VERSION` defaults to major-version tracking (`"7"`), not a digest. This is a deliberate exception to the digest-pinning convention above, not an oversight: a secret-detection analyzer's value comes from its up-to-date pattern database, so pinning it to an exact digest would silently stop catching newly published secret patterns, where `$CI_LINUX_IMAGE` is a build environment where reproducibility is the priority. `ci/quality.yml`'s `secret_detection` job now sets `SECRETS_ANALYZER_VERSION: "7"` explicitly (matching the template's own current default) so the choice is a visible, reviewed line in this repo rather than an implicit template default. The GitLab SAST template's `semgrep-sast` analyzer is the same kind of exception (major-version tag `6`); the Semgrep OSS job `sast:semgrep-rust` is not - its results are compared with a baseline, so it is pinned by digest (see [SAST](#sast-item-12-6))

### SAST (item 12-6)

Two jobs, because GitLab's Semgrep-based analyzer does not route `.rs` files (Rust is GitLab Advanced SAST only, an Ultimate-tier beta, re-confirmed 2026-10-01 at <https://docs.gitlab.com/user/application_security/sast/>) and this pipeline assumes Free-tier features only. `ci/quality.yml` includes `Jobs/SAST.gitlab-ci.yml`, whose `semgrep-sast` job scans the Python client (`examples/python`) and the JavaScript examples on the `general` runner, in merge request pipelines too (`AST_ENABLE_MR_PIPELINES`); it is `allow_failure: true` by template design, so its findings show in the merge request security widget without blocking, and its analyzer image tracks the major version (`semgrep:6`), the same deliberate exception as Secret Detection above. `ci/semgrep.yml` adds `sast:semgrep-rust`, which runs Semgrep OSS 1.178.0 (image pinned by digest) over the whole tree - Rust, the CI Dockerfiles, Python, JavaScript and secrets - with the semgrep-rules repository at a pinned commit (tarball SHA-256 checked, never a floating registry ruleset) and `--metrics=off`, so no source or telemetry leaves the runner; the semgrep-rules license rules out vendoring them into this repository. `.semgrepignore` excludes `target/`, `vendor/`, fuzz corpora and `tests/`. The job fails on any finding that is not in the triaged baseline `ci/semgrep-baseline.json` (explained in [ci/semgrep-baseline.md](../../ci/semgrep-baseline.md)) and runs on merge requests, `main` and the nightly schedule; `unsafe-usage` is informational (a new `unsafe` file is printed as a note, and review still requires a SAFETY comment on every block). `scripts/semgrep.sh` is the single implementation; `scripts/semgrep.sh --docker` runs it on a host without Semgrep (about five minutes on Windows). Updating a pin is a deliberate commit: change `CI_SEMGREP_IMAGE`, `SEMGREP_RULES_COMMIT` and `SEMGREP_RULES_SHA256` in `ci/semgrep.yml`, re-run, triage what changed and update the baseline. Neither job has run in a GitLab pipeline yet (CI is not enabled); the first pipeline run is the remaining check, and the baseline was produced and verified locally through the Docker mode

### `deny.toml`

Changed 2026-09-28. `[advisories]` was previously just `ignore = []`; `[sources]` and `[bans]` were already reasonably strict from 1-1 (`unknown-registry`/`unknown-git = "deny"`, `multiple-versions = "warn"`)

- `[advisories] yanked = "deny"`, `unmaintained = "all"`, `unused-ignored-advisory = "deny"` added. Checked against <https://embarkstudios.github.io/cargo-deny/checks/advisories/cfg.html> for the installed `cargo-deny 0.20.2` (matches `ci/linux/Dockerfile`'s `CARGO_DENY_VERSION`): the 0.19+ schema removed `vulnerability`, `unsound` (as a severity), `notice` and `severity-threshold` - every vulnerability advisory now unconditionally errors, with `ignore` as the only escape hatch, so none of those fields exist to set. `unmaintained` is no longer a severity either; it is a scope (`all`/`workspace`/`transitive`/`none`) whose documented default is already `all`. The brief's suggested `unmaintained = "warn"` is invalid syntax under this schema; `all` is set explicitly instead so a future cargo-deny upgrade cannot silently loosen the policy by changing its default. The `version` field is documented as "no longer used" in 0.20.x and is intentionally not set
- `[bans] wildcards = "deny"` added - no `version = "*"` dependency exists in the workspace (grepped 2026-09-28), so this closes the door on one being added silently, per <https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html>
- No exceptions were needed: `cargo deny check` (and `cargo xtask deny`) pass on the current workspace with only pre-existing, unrelated warnings (`license-not-encountered` notes for allowed-but-unused licenses, and a `warn`-level `multiple-versions` note for `syn` 2.x/3.x coexisting) - none newly introduced by this change

### Secret reachability (protected-ref jobs, current state)

Protected CI/CD variables reach every job that runs on a protected ref unless a matching `environment:` + variable `environment_scope` pair narrows that - GitLab injects the variable into the job's process environment regardless of whether the job's script reads it. `ci/release.yml` already restricts *which pipeline* each secret-holding job runs in (`tag-release` only on a `main` push, `sign-manifest` only on a protected `v*` tag) and already declares the `environment:` each secret should be scoped to (`release-tagging`, `release-signing`) - that part is 1-8's YAML work and is unchanged by this item. What is still outstanding is the GitLab-side half: setting `environment_scope` on the three variables themselves (item 1 above)

**Today, with that step outstanding**, every job in a `main` push pipeline (`lint:linux`, `lint:windows`, `test:linux`, `test:windows`, `deny:linux`, `audit:linux`, `secret_detection`, `semgrep-sast`, `sast:semgrep-rust`, `build:linux`, `build:windows`, `package:msi`, `package:zip`, `package:deb`, `package:appimage`, `package:tarball`, `plan-release`, `tag-release`) and every job in a protected `v*` tag pipeline (`package:*`, `merge-sha256sums`, `release-notes`, `sign-manifest`, `publish-release`) has `RELEASE_TOKEN`, `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` present in its environment - including the Windows shell-executor `package:msi`/`package:zip` jobs and the Linux `package:deb`/`package:appimage`/`package:tarball` jobs, none of which need or read any of the three. Only `tag-release`'s script reads `RELEASE_TOKEN` and only `sign-manifest`'s script reads the `MINISIGN_*` pair, but nothing today stops another job in the same pipeline from reading them too

**Once item 1 is completed**, only `tag-release` (declares `environment: name: release-tagging`) receives `RELEASE_TOKEN`, and only `sign-manifest` (declares `environment: name: release-signing`) receives `MINISIGN_SECRET_KEY_B64`/`MINISIGN_KEY_PASSWORD`; every other job, including all `package:*` jobs on both runners, receives none of the three. This is 1-8's acceptance criterion ("minisign key only reachable from protected-tag jobs") and it does not fully hold until item 1 is done - flagged here rather than assumed closed

### Windows shell-executor risk

Confirmed by grep (`grep -n "windows_job\|environment:\|MINISIGN\|RELEASE_TOKEN" ci/*.yml`): no `windows`-tagged job (`lint:windows`, `test:windows`, `build:windows`, `package:msi`, `package:zip`) declares an `environment:` or is reachable from `.release_secret_job`, so none of them is a *scoping* target for the release secrets regardless of item 1's status

That does not remove all risk. [windows-runner.md](windows-runner.md) documents the `windows` runner as a persistent shell executor, not a container - there is no per-job filesystem reset, and the Cargo registry cache/`target/` directory are deliberately left on disk between pipeline runs. Unlike the Docker executor, a job on this host can leave files, planted PATH entries, or a compromised toolchain binary behind for a later job on the same host to pick up, and (until item 1 is fixed) a later job on that host inside a `main` push pipeline can currently read `RELEASE_TOKEN` and both `MINISIGN_*` variables from its own environment even without any planted persistence. This residual shared-host-state risk cannot be closed by CI YAML alone; it is bounded by keeping the `windows` runner dedicated to this project (not shared with unrelated pipelines) and by completing item 1 so a compromised `package:msi`/`package:zip` job at least cannot read the release secrets even if it reads its own environment

### `CI_DEBUG_TRACE`

release-process.md already states the rule for release jobs: "Do not enable `CI_DEBUG_TRACE` on release pipelines: it dumps job variables into the log." Additional detail checked 2026-09-28 against docs.gitlab.com/ci/variables/ and gitlab.com/gitlab-org/gitlab/-/issues/21833: `CI_DEBUG_TRACE` output is **not** subject to the normal `[MASKED]` substitution - masking is a log-scrubbing feature and does not know to scrub a variable dumped as part of the raw debug trace, so enabling it on `sign-manifest` or `tag-release` would print `MINISIGN_KEY_PASSWORD`/`RELEASE_TOKEN` in cleartext to the job log regardless of their `masked: true` flag. Viewing a debug-trace log is restricted to users with the Developer, Maintainer or Owner role by default, but that is a job-log-visibility control, not a control on *whether* the variable prints - once printed, anyone who can view that job's log at all can read it

No job in this pipeline sets `CI_DEBUG_TRACE` today (grepped `ci/*.yml` and `.gitlab-ci.yml`), so there is nothing to fix. The recommendation is process, not YAML: never add `CI_DEBUG_TRACE` as a project- or group-level CI/CD variable, and never add it to `ci/release.yml`'s `variables:` blocks; if a non-release job genuinely needs it for troubleshooting, set it as a one-off job-level `variables:` override in a throwaway MR, confirm the job holds no secret, and remove it again immediately after use

### `interruptible` / `resource_group`

No `default:` block sets `interruptible` at the pipeline level, so every job defaults to GitLab's own default of `interruptible: false` (a running job is not auto-cancelled by a newer pipeline) unless it opts in. `ci/release.yml`'s `.release_secret_job` (used by `tag-release`, `sign-manifest`, `publish-release`) sets `interruptible: false` explicitly - redundant given the default, kept so the "never auto-cancelled mid-signing" intent is visible in the file rather than relying on an implicit default that a later job could accidentally override. No job in the pipeline sets `interruptible: true`, so there is no gap to close here

`resource_group: release-tagging` on `tag-release` is the only `resource_group` in the pipeline, serializing concurrent taggers so two quick pushes to `main` cannot race for the same tag. `sign-manifest` and `publish-release` were reviewed and do not need one: re-signing the same manifest is idempotent, and `publish-release.sh` uses `glab release create --no-update`, so a second concurrent run fails loudly instead of corrupting a published release

## Cross-check against `temp/research/security.md` section 9

| Section 9 item | Status |
|---|---|
| cargo-deny (advisories, licenses, bans, sources) every pipeline | `deny:linux` runs on every MR/main/schedule pipeline via `.rules_mr_main_schedule` (verified by YAML); `deny.toml` strengthened this item. cargo-vet is named as an optional supplement, not adopted - out of scope for this item |
| Pin toolchain (`rust-toolchain.toml`), commit `Cargo.lock`, pin images/components by digest | `rust-toolchain.toml` exists (1-1); `Cargo.lock` is tracked in git (verified `git ls-files`); image digest-pinning convention is in place in YAML but blocked on the placeholder `CI_LINUX_IMAGE` value (outstanding item 2) |
| `CI_JOB_TOKEN` allowlist scoped; variables protected + masked; minisign key only in the protected release job | Allowlist and protected+masked flags: completed by human 2026-09-28 per brief - not verified (release-process.md). "Minisign key only in the protected release job" holds for *which pipeline* runs `sign-manifest` (YAML-verified) but not yet for *environment reachability within that pipeline* until item 1 is done - see "Secret reachability" above |
| GitLab SAST (Semgrep) supports Rust - confirm ruleset coverage at implementation | It does not (Rust is Advanced SAST only, Ultimate tier). Closed by 12-6: GitLab SAST covers Python and JavaScript, and a Semgrep OSS job with a triaged baseline covers Rust - see "SAST (item 12-6)" above |
| Secret Detection on MRs (free tier) | Included via `Jobs/Secret-Detection.gitlab-ci.yml`, pinned to the `general` runner (verified by YAML); analyzer image pinning decision documented above |
| cargo-fuzz for VT parser, protocol framing, import parsers | Not applicable to phase 1 - no terminal/protocol/import code exists yet; correctly deferred to the phases that add it |

## Unverifiable without direct GitLab admin/API access

Every row in "GitLab UI/API-only settings" above (both "completed by human" and "outstanding") - protected branch/tag configuration, `CI_JOB_TOKEN` allowlist contents, variable `protected`/`masked`/`environment_scope` flags, runner online status and protected-ref access level, package/container registry enablement, and whether a Pipeline Schedule object exists - none of it can be confirmed from this checkout. Each row above names the exact `glab api`/`curl` command and the expected passing result; running them (or requesting the equivalent UI screenshots per release-process.md) is the next step before treating any of them as closed

## Sources

- cargo-deny `[advisories]` config: <https://embarkstudios.github.io/cargo-deny/checks/advisories/cfg.html>
- cargo-deny `[bans]` config: <https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html>
- GitLab Secret Detection analyzer versioning: <https://docs.gitlab.com/user/application_security/secret_detection/pipeline/configure/>
- GitLab SAST template and variables: <https://docs.gitlab.com/user/application_security/sast/>, <https://gitlab.com/gitlab-org/gitlab/-/blob/master/lib/gitlab/ci/templates/Jobs/SAST.gitlab-ci.yml>
- Semgrep CLI (`--metrics`, `--config` with local rule directories): <https://semgrep.dev/docs/cli-reference>, <https://semgrep.dev/docs/metrics>; rules: <https://github.com/semgrep/semgrep-rules>
- GitLab `CI_DEBUG_TRACE` risk: <https://gitlab.com/gitlab-org/gitlab/-/issues/21833>, <https://docs.gitlab.com/ci/variables/>
- GitLab project registry fields: <https://docs.gitlab.com/api/projects/>
- GitLab Pipeline Schedules API: <https://docs.gitlab.com/api/pipeline_schedules/>
- Environment-scoped variables: <https://docs.gitlab.com/ci/environments/>
