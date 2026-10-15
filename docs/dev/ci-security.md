# CI security hardening

Audience: maintainers auditing, extending or troubleshooting the security posture of Transitus's GitLab CI pipeline

This is the item 1-9 audit: it checks what 1-1 (`deny.toml`, toolchain pin), 1-3 (CI image), 1-4 (quality pipeline, schedule rule), 1-7 (packaging) and 1-8 (release/signing) built, plus the GitLab project settings the human completed on 2026-09-28, and lists every gap still open. It does not re-implement job logic. Release-specific setup, verification commands and troubleshooting already live in [release-process.md](release-process.md) and are linked here, not repeated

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
| 2 | `CI_LINUX_IMAGE` real digest | Every Linux build job pulls this image | `grep CI_LINUX_IMAGE: .gitlab-ci.yml` - pass when the digest is not the all-zero placeholder | Done - pinned to the image built 2026-10-02 (tag `1.98.1-2026-10-02`) |
| 3 | Daily advisory schedule | `deny:advisories` runs on merge requests and on every schedule pipeline, never on `main` or tags (see [Supply-chain jobs and schedules](#supply-chain-jobs-and-schedules)). A GitLab Pipeline Schedule object is what produces a schedule pipeline; YAML alone cannot create one. The weekly `fuzz` schedule (Sundays 03:00 America/Chicago, confirmed with `glab api` on 2026-10-14) also runs `deny:advisories`, so without the daily one an advisory against `main` can go unnoticed for up to a week | Create: **Settings > CI/CD > Schedules > New schedule**, target `main`, a daily cron, variable `SCHEDULE_KIND` = `advisories` (it skips `fuzz:scheduled`). Verify: `glab api projects/:id/pipeline_schedules/<id>` shows the schedule active with that variable | **Outstanding - not yet done** |

## Enforced by YAML in this repo (verified 2026-09-28 by grep / YAML parse, not by any GitLab UI access)

### Image pinning

`grep -n "image:" .gitlab-ci.yml ci/*.yml` shows every Rust build job's image comes from the single `$CI_LINUX_IMAGE` pipeline variable: `ci/quality.yml`'s `.linux_job` (used by `lint:linux`, `test:linux`, `deny:policy`, `deny:advisories`, `commit-lint:linux`, the interop jobs, `script-examples:lua-js`, `fuzz:scheduled`, `package:linux`, `plan-release`, `release-notes` and `merge-sha256sums`) and `ci/release.yml`'s `.release_secret_job` (used by `tag-release`, `sign-manifest`, `publish-release`). The other images - Semgrep, the Python image of `script-examples:python`, buildah for the test-server image builds and the VNC/RDP service images - are each pinned by digest in the `ci/*.yml` file that uses them. `.gitlab-ci.yml` documents the digest-pinning convention in a comment next to `CI_LINUX_IMAGE`

The GitLab-managed `Jobs/Secret-Detection.gitlab-ci.yml` template, included by `ci/quality.yml`, is the one image in the pipeline that is not `$CI_LINUX_IMAGE`. Confirmed 2026-09-28 against the template source on gitlab.com/gitlab-org/gitlab and <https://docs.gitlab.com/user/application_security/secret_detection/pipeline/configure/>: its analyzer image is built from `$SECURE_ANALYZERS_PREFIX/secrets:$SECRETS_ANALYZER_VERSION`, and `SECRETS_ANALYZER_VERSION` defaults to major-version tracking (`"7"`), not a digest. This is a deliberate exception to the digest-pinning convention above, not an oversight: a secret-detection analyzer's value comes from its up-to-date pattern database, so pinning it to an exact digest would silently stop catching newly published secret patterns, where `$CI_LINUX_IMAGE` is a build environment where reproducibility is the priority. `ci/quality.yml`'s `secret_detection` job now sets `SECRETS_ANALYZER_VERSION: "7"` explicitly (matching the template's own current default) so the choice is a visible, reviewed line in this repo rather than an implicit template default. The Semgrep OSS job `sast:semgrep-rust` is not such an exception - its results are compared with a baseline, so it is pinned by digest (see [SAST](#sast-item-12-6))

### SAST (item 12-6)

One job. GitLab's Semgrep-based analyzer does not route `.rs` files (Rust is GitLab Advanced SAST only, an Ultimate-tier beta, re-confirmed 2026-10-01 at <https://docs.gitlab.com/user/application_security/sast/>) and this pipeline assumes Free-tier features only, so `ci/semgrep.yml` defines `sast:semgrep-rust`. The GitLab SAST template (`Jobs/SAST.gitlab-ci.yml`, its `semgrep-sast` job over the Python client and the JavaScript examples) was removed in 16-1: its Python and JavaScript coverage is a subset of what `sast:semgrep-rust` scans (the `python` and `javascript` semgrep-rules directories), it was `allow_failure: true` and its analyzer image tracked a major version instead of a digest. `sast:semgrep-rust` runs Semgrep OSS 1.178.0 (image pinned by digest) over the whole tree - Rust, the CI Dockerfiles, Python, JavaScript and secrets - with the semgrep-rules repository at a pinned commit (tarball SHA-256 checked, never a floating registry ruleset) and `--metrics=off`, so no source or telemetry leaves the runner; the semgrep-rules license rules out vendoring them into this repository. `.semgrepignore` excludes `target/`, `vendor/`, fuzz corpora and `tests/`. The job fails on any finding that is not in the triaged baseline `ci/semgrep-baseline.json` (explained in [ci/semgrep-baseline.md](../../ci/semgrep-baseline.md)) and runs on every merge request (not on `main`, tags or schedules: nothing changes without a merge request); `unsafe-usage` is informational (a new `unsafe` file is printed as a note, and review still requires a SAFETY comment on every block). `scripts/semgrep.sh` is the single implementation; `scripts/semgrep.sh --docker` runs it on a host without Semgrep (about five minutes on Windows). Updating a pin is a deliberate commit: change `CI_SEMGREP_IMAGE`, `SEMGREP_RULES_COMMIT` and `SEMGREP_RULES_SHA256` in `ci/semgrep.yml`, re-run, triage what changed and update the baseline. The job has passed in GitLab pipelines since 2026-10 (for example pipeline 946); the baseline was produced and verified locally through the Docker mode

### `deny.toml`

Changed 2026-09-28. `[advisories]` was previously just `ignore = []`; `[sources]` and `[bans]` were already reasonably strict from 1-1 (`unknown-registry`/`unknown-git = "deny"`, `multiple-versions = "warn"`)

- `[advisories] yanked = "deny"`, `unmaintained = "all"`, `unused-ignored-advisory = "deny"` added. Checked against <https://embarkstudios.github.io/cargo-deny/checks/advisories/cfg.html> for the installed `cargo-deny 0.20.2` (matches `ci/linux/Dockerfile`'s `CARGO_DENY_VERSION`): the 0.19+ schema removed `vulnerability`, `unsound` (as a severity), `notice` and `severity-threshold` - every vulnerability advisory now unconditionally errors, with `ignore` as the only escape hatch, so none of those fields exist to set. `unmaintained` is no longer a severity either; it is a scope (`all`/`workspace`/`transitive`/`none`) whose documented default is already `all`. The brief's suggested `unmaintained = "warn"` is invalid syntax under this schema; `all` is set explicitly instead so a future cargo-deny upgrade cannot silently loosen the policy by changing its default. The `version` field is documented as "no longer used" in 0.20.x and is intentionally not set
- `[bans] wildcards = "deny"` added - no `version = "*"` dependency exists in the workspace (grepped 2026-09-28), so this closes the door on one being added silently, per <https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html>
- No exceptions were needed: `cargo deny check` (and `cargo xtask deny`) pass on the current workspace with only pre-existing, unrelated warnings (`license-not-encountered` notes for allowed-but-unused licenses, and a `warn`-level `multiple-versions` note for `syn` 2.x/3.x coexisting) - none newly introduced by this change

### Supply-chain jobs and schedules

Changed 2026-10-14. cargo-deny runs as two merge request jobs, and the pipeline sources are split so that nothing which can fail runs after a merge (main pipeline 951 failed in `deny:linux` on advisories published between its MR pipeline and the merge)

| Job | Command | Runs on | Why |
|---|---|---|---|
| `deny:policy` | `cargo xtask deny --only policy` | Merge requests | Bans, licenses and sources depend only on the lockfiles and `deny.toml`, so a passing MR stays passing after the merge |
| `deny:advisories` | `cargo xtask deny --only advisories` | Merge requests and every schedule | The RustSec database changes without a push; a new advisory against `main` fails a scheduled pipeline instead of a merge or a release |
| `fuzz:scheduled` | `cargo xtask fuzz` (21 targets) | Schedules, unless the schedule sets `SCHEDULE_KIND=advisories` | Long-running and independent of any one change |

`cargo-audit` is no longer run: it checked the same RustSec database as `cargo deny check advisories`. It is still installed in the CI image and can be dropped from `ci/linux/Dockerfile` on the next image rebuild

`main` push pipelines run only `plan-release` and `tag-release`; every lint, test, interop, SAST, secret detection, cargo-deny and packaging job runs on the merge request pipeline instead. With fast-forward merges the merged tree is the tree the MR pipeline tested. The `v*` tag pipeline runs the same `package:windows` and `package:linux` jobs every MR ran, then the release jobs. The job matrix is in [release-process.md](release-process.md#pipelines)

### Secret reachability (protected-ref jobs, current state)

Protected CI/CD variables reach every job that runs on a protected ref unless a matching `environment:` + variable `environment_scope` pair narrows that - GitLab injects the variable into the job's process environment regardless of whether the job's script reads it. `ci/release.yml` already restricts *which pipeline* each secret-holding job runs in (`tag-release` only on a `main` push, `sign-manifest` only on a protected `v*` tag) and already declares the `environment:` each secret should be scoped to (`release-tagging`, `release-signing`) - that part is 1-8's YAML work and is unchanged by this item. What is still outstanding is the GitLab-side half: setting `environment_scope` on the three variables themselves (item 1 above)

**Today, with that step outstanding**, every job in a `main` push pipeline (`plan-release`, `tag-release`) and every job in a protected `v*` tag pipeline (`package:windows`, `package:linux`, `merge-sha256sums`, `release-notes`, `sign-manifest`, `publish-release`) has `RELEASE_TOKEN`, `MINISIGN_SECRET_KEY_B64` and `MINISIGN_KEY_PASSWORD` present in its environment - including the Windows shell-executor `package:windows` job and the Linux `package:linux` job, none of which need or read any of the three. Merge request pipelines run on unprotected refs, so protected variables never reach them. Only `tag-release`'s script reads `RELEASE_TOKEN` and only `sign-manifest`'s script reads the `MINISIGN_*` pair, but nothing today stops another job in the same pipeline from reading them too

**Once item 1 is completed**, only `tag-release` (declares `environment: name: release-tagging`) receives `RELEASE_TOKEN`, and only `sign-manifest` (declares `environment: name: release-signing`) receives `MINISIGN_SECRET_KEY_B64`/`MINISIGN_KEY_PASSWORD`; every other job, including all package jobs on both runners, receives none of the three. This is 1-8's acceptance criterion ("minisign key only reachable from protected-tag jobs") and it does not fully hold until item 1 is done - flagged here rather than assumed closed

### Windows shell-executor risk

Confirmed by grep (`grep -n "windows_job\|environment:\|MINISIGN\|RELEASE_TOKEN" ci/*.yml`): no `windows`-tagged job (`lint:windows`, `test:windows`, `package:windows`) declares an `environment:` or is reachable from `.release_secret_job`, so none of them is a *scoping* target for the release secrets regardless of item 1's status

That does not remove all risk. [windows-runner.md](windows-runner.md) documents the `windows` runner as a persistent shell executor, not a container - there is no per-job filesystem reset, and the Cargo registry cache/`target/` directory are deliberately left on disk between pipeline runs. Unlike the Docker executor, a job on this host can leave files, planted PATH entries, or a compromised toolchain binary behind for a later job on the same host to pick up, and (until item 1 is fixed) `package:windows` in a protected tag pipeline can read `RELEASE_TOKEN` and both `MINISIGN_*` variables from its own environment even without any planted persistence; no Windows job runs in `main` push pipelines any more. This residual shared-host-state risk cannot be closed by CI YAML alone; it is bounded by keeping the `windows` runner dedicated to this project (not shared with unrelated pipelines) and by completing item 1 so a compromised `package:windows` job at least cannot read the release secrets even if it reads its own environment

### `CI_DEBUG_TRACE`

release-process.md already states the rule for release jobs: "Do not enable `CI_DEBUG_TRACE` on release pipelines: it dumps job variables into the log." Additional detail checked 2026-09-28 against docs.gitlab.com/ci/variables/ and gitlab.com/gitlab-org/gitlab/-/issues/21833: `CI_DEBUG_TRACE` output is **not** subject to the normal `[MASKED]` substitution - masking is a log-scrubbing feature and does not know to scrub a variable dumped as part of the raw debug trace, so enabling it on `sign-manifest` or `tag-release` would print `MINISIGN_KEY_PASSWORD`/`RELEASE_TOKEN` in cleartext to the job log regardless of their `masked: true` flag. Viewing a debug-trace log is restricted to users with the Developer, Maintainer or Owner role by default, but that is a job-log-visibility control, not a control on *whether* the variable prints - once printed, anyone who can view that job's log at all can read it

No job in this pipeline sets `CI_DEBUG_TRACE` today (grepped `ci/*.yml` and `.gitlab-ci.yml`), so there is nothing to fix. The recommendation is process, not YAML: never add `CI_DEBUG_TRACE` as a project- or group-level CI/CD variable, and never add it to `ci/release.yml`'s `variables:` blocks; if a non-release job genuinely needs it for troubleshooting, set it as a one-off job-level `variables:` override in a throwaway MR, confirm the job holds no secret, and remove it again immediately after use

### `interruptible` / `resource_group`

Every merge request job sets `interruptible: true` (`.mr_job` in `ci/quality.yml`, the package and test-server image jobs), so a newer pipeline of the same MR cancels the older one instead of competing for the runners; none of them holds a secret or publishes anything a later job relies on. On a tag the package jobs are interruptible too, which has no effect there: no newer pipeline runs on the same tag. `ci/release.yml`'s `.release_secret_job` (used by `tag-release`, `sign-manifest`, `publish-release`) sets `interruptible: false` explicitly, so signing and publishing are never auto-cancelled midway; `plan-release`, `release-notes` and `merge-sha256sums` keep GitLab's default `interruptible: false`

`resource_group: release-tagging` on `tag-release` is the only security-relevant `resource_group` in the pipeline, serializing concurrent taggers so two quick pushes to `main` cannot race for the same tag; `linux-lint`, `linux-test` and `linux-package` only limit runner load (see "Heavy Linux compiles" in `ci/quality.yml`). `sign-manifest` and `publish-release` were reviewed and do not need one: re-signing the same manifest is idempotent, and `publish-release.sh` uses `glab release create --no-update`, so a second concurrent run fails loudly instead of corrupting a published release

## Cross-check against the security model

The supply-chain and CI rules of the threat model are listed in [security-model.md](security-model.md#supply-chain-and-ci); this table records how the pipeline meets each one

| Rule | Status |
|---|---|
| cargo-deny (advisories, licenses, bans, sources) | `deny:policy` (bans, licenses, sources) and `deny:advisories` on every merge request, `deny:advisories` also on every schedule; not on `main` or tags, where a time-dependent advisory would fail a merged tree (see [Supply-chain jobs and schedules](#supply-chain-jobs-and-schedules)). cargo-vet is an optional supplement, not adopted |
| Pin toolchain (`rust-toolchain.toml`), commit `Cargo.lock`, pin images/components by digest | `rust-toolchain.toml` exists (1-1, checked against the CI image and scripts by `xtask lint`); `Cargo.lock` is tracked in git; every image is pinned by digest except the Secret Detection analyzer (see [Image pinning](#image-pinning)) |
| `CI_JOB_TOKEN` allowlist scoped; variables protected + masked; minisign key only in the protected release job | Allowlist and protected+masked flags: completed by human 2026-09-28 per brief - not verified (release-process.md). "Minisign key only in the protected release job" holds for *which pipeline* runs `sign-manifest` (YAML-verified) but not yet for *environment reachability within that pipeline* until item 1 is done - see "Secret reachability" above |
| GitLab SAST (Semgrep) supports Rust - confirm ruleset coverage at implementation | It does not (Rust is Advanced SAST only, Ultimate tier). Closed by 12-6: a Semgrep OSS job with a triaged baseline covers Rust, Python and JavaScript (the GitLab SAST template was dropped in 16-1) - see "SAST (item 12-6)" above |
| Secret Detection on MRs (free tier) | `secret_detection` from `Jobs/Secret-Detection.gitlab-ci.yml`, merge requests only, pinned to the `general` runner. The template job is `allow_failure: true` and writes a report only (no merge request widget on the free tier), so the blocking secret check is the `secrets` rules of `sast:semgrep-rust` |
| cargo-fuzz for VT parser, protocol framing, import parsers | `fuzz:scheduled` runs all 21 targets of `fuzz/` on the weekly schedule (`ci/fuzz.yml`) |

## Unverifiable without direct GitLab admin/API access

Every row in "GitLab UI/API-only settings" above (both "completed by human" and "outstanding") - protected branch/tag configuration, `CI_JOB_TOKEN` allowlist contents, variable `protected`/`masked`/`environment_scope` flags, runner online status and protected-ref access level, package/container registry enablement, and whether a Pipeline Schedule object exists - none of it can be confirmed from this checkout. Each row above names the exact `glab api`/`curl` command and the expected passing result; running them (or requesting the equivalent UI screenshots per release-process.md) is the next step before treating any of them as closed

## Sources

- cargo-deny `[advisories]` config: <https://embarkstudios.github.io/cargo-deny/checks/advisories/cfg.html>
- cargo-deny `[bans]` config: <https://embarkstudios.github.io/cargo-deny/checks/bans/cfg.html>
- GitLab Secret Detection analyzer versioning: <https://docs.gitlab.com/user/application_security/secret_detection/pipeline/configure/>
- GitLab SAST language support (why Rust is not covered): <https://docs.gitlab.com/user/application_security/sast/>
- Semgrep CLI (`--metrics`, `--config` with local rule directories): <https://semgrep.dev/docs/cli-reference>, <https://semgrep.dev/docs/metrics>; rules: <https://github.com/semgrep/semgrep-rules>
- GitLab `CI_DEBUG_TRACE` risk: <https://gitlab.com/gitlab-org/gitlab/-/issues/21833>, <https://docs.gitlab.com/ci/variables/>
- GitLab project registry fields: <https://docs.gitlab.com/api/projects/>
- GitLab Pipeline Schedules API: <https://docs.gitlab.com/api/pipeline_schedules/>
- CI/CD variable precedence (a schedule variable overrides the YAML default of `SCHEDULE_KIND`): <https://docs.gitlab.com/ci/variables/#cicd-variable-precedence>
- Environment-scoped variables: <https://docs.gitlab.com/ci/environments/>
