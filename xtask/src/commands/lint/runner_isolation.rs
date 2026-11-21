//! Keeps the jobs of protected refs (release tags, the default branch) off every runner that
//! runs merge request code. A merge request job runs untrusted code on its runner; on a shell
//! runner, or any runner whose state outlives a job, it can plant a toolchain or registry
//! implant that the next release build on the same runner compiles into a signed package. The
//! same holds for a cache archive a merge request job wrote: a protected-ref job must not restore
//! one, so it shares no cache key with a merge request job.

use super::ci_config::{CiConfig, CiJob, CiRule};
use anyhow::{Result, bail};
use std::path::Path;

/// The pipelines one rule (or a whole job) can add the job to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Reach {
    merge_requests: bool,
    protected_refs: bool,
}

impl Reach {
    fn union(self, other: Self) -> Self {
        Self {
            merge_requests: self.merge_requests || other.merge_requests,
            protected_refs: self.protected_refs || other.protected_refs,
        }
    }

    /// Where a job runs: every pipeline without `rules`, else the union of its rules.
    fn of_job(job: &CiJob) -> Result<Self> {
        let Some(rules) = &job.rules else {
            return Ok(Self::everywhere());
        };
        rules.iter().try_fold(Self::default(), |reach, rule| {
            Ok(reach.union(
                Self::of_rule(rule).map_err(|error| {
                    error.context(format!("job `{}` in `{}`", job.name, job.file))
                })?,
            ))
        })
    }

    fn everywhere() -> Self {
        Self {
            merge_requests: true,
            protected_refs: true,
        }
    }

    /// A rule's `if:` read as `||` of `&&` conditions. A part matches merge requests unless one
    /// of its conditions rules them out, and protected refs when one of them requires a tag, a
    /// branch or a protected ref. Anything not recognised counts as matching merge requests,
    /// so an unknown condition makes the rule stricter, never weaker.
    fn of_rule(rule: &CiRule) -> Result<Self> {
        if rule.never {
            return Ok(Self::default());
        }
        let Some(condition) = &rule.condition else {
            return Ok(Self::everywhere());
        };
        if condition.contains(['(', ')']) {
            bail!(
                "rule `{condition}` uses parentheses, which this check cannot evaluate; split it into one rule per case"
            );
        }
        Ok(condition
            .split("||")
            .map(|part| {
                let atoms: Vec<Atom> = part.split("&&").map(|atom| Atom(atom.trim())).collect();
                Self {
                    merge_requests: !atoms.iter().any(Atom::excludes_merge_requests),
                    protected_refs: atoms.iter().any(Atom::requires_protected_ref),
                }
            })
            .fold(Self::default(), Self::union))
    }
}

/// One comparison of a rule condition, such as `$CI_COMMIT_TAG =~ /^v/`.
struct Atom<'a>(&'a str);

impl Atom<'_> {
    /// The operator and operand after `variable`, when the atom tests exactly that variable.
    fn test_of(&self, variable: &str) -> Option<&str> {
        let rest = self.0.strip_prefix(variable)?;
        if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        Some(rest.trim())
    }

    /// True when the atom only holds while `variable` is set: `$X`, `$X =~ ...`,
    /// `$X == <value>` or `$X != null`.
    fn requires_set(&self, variable: &str) -> bool {
        let Some(test) = self.test_of(variable) else {
            return false;
        };
        if test.is_empty() || test.starts_with("=~") {
            return true;
        }
        if let Some(operand) = test.strip_prefix("==") {
            return operand.trim() != "null";
        }
        test.strip_prefix("!=")
            .is_some_and(|operand| operand.trim() == "null")
    }

    /// The operand of `variable == "operand"`.
    fn equals(&self, variable: &str) -> Option<&str> {
        let operand = self.test_of(variable)?.strip_prefix("==")?.trim();
        Some(operand.trim_matches(|c| c == '"' || c == '\''))
    }

    fn requires_protected_ref(&self) -> bool {
        self.equals("$CI_COMMIT_REF_PROTECTED") == Some("true")
            || self.requires_set("$CI_COMMIT_TAG")
            || self.requires_set("$CI_COMMIT_BRANCH")
    }

    /// Merge request pipelines have no commit tag or branch, run on an unprotected ref and
    /// have the source `merge_request_event`.
    fn excludes_merge_requests(&self) -> bool {
        self.requires_protected_ref()
            || self
                .equals("$CI_PIPELINE_SOURCE")
                .is_some_and(|source| source != "merge_request_event")
    }
}

/// Fails when a job that runs on protected refs shares a runner tag with a job that runs on
/// merge requests, when such a job has no runner tag, when a runner tag cannot be checked, or
/// when it uses a cache key a merge request job also uses.
pub struct RunnerIsolationCheck {
    jobs: Vec<(CiJob, Reach)>,
}

impl RunnerIsolationCheck {
    /// Reads `.gitlab-ci.yml` and its local includes below `workspace_root`.
    pub fn from_workspace(workspace_root: &Path) -> Result<Self> {
        Self::from_config(&CiConfig::from_workspace(workspace_root)?)
    }

    pub fn from_config(config: &CiConfig) -> Result<Self> {
        let jobs = config
            .jobs()?
            .into_iter()
            .map(|job| Reach::of_job(&job).map(|reach| (job, reach)))
            .collect::<Result<_>>()?;
        Ok(Self { jobs })
    }

    /// One message per problem, in job name order.
    pub fn violations(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let protected = self.jobs.iter().filter(|(_, reach)| reach.protected_refs);
        let merge_request: Vec<&CiJob> = self
            .jobs
            .iter()
            .filter(|(_, reach)| reach.merge_requests)
            .map(|(job, _)| job)
            .collect();
        for (job, reach) in &self.jobs {
            if !(reach.protected_refs || reach.merge_requests) {
                continue;
            }
            for tag in job.tags.iter().filter(|tag| tag.contains('$')) {
                problems.push(format!(
                    "`{}` ({}): runner tag `{tag}` is a variable, so its runner cannot be checked",
                    job.name, job.file
                ));
            }
        }
        for (job, _) in protected {
            for key in &job.cache {
                let users: Vec<String> = merge_request
                    .iter()
                    .filter(|other| other.name != job.name && other.cache.contains(key))
                    .map(|other| format!("`{}` ({})", other.name, other.file))
                    .collect();
                let shared_with_itself = merge_request.iter().any(|other| other.name == job.name);
                if shared_with_itself || !users.is_empty() {
                    let mut sharers = users;
                    if shared_with_itself {
                        sharers.push("itself on merge requests".to_string());
                    }
                    problems.push(format!(
                        "`{}` ({}) runs on protected refs with cache key `{key}`, which merge \
                         request jobs also write: {}; use `cache: []` or a key of its own",
                        job.name,
                        job.file,
                        sharers.join(", ")
                    ));
                }
            }
            if job.tags.is_empty() {
                problems.push(format!(
                    "`{}` ({}) runs on protected refs without a runner tag, so any runner that \
                     takes untagged jobs can run it",
                    job.name, job.file
                ));
            }
            for tag in &job.tags {
                let users: Vec<&CiJob> = merge_request
                    .iter()
                    .copied()
                    .filter(|other| other.tags.contains(tag))
                    .collect();
                if users.iter().any(|other| other.name == job.name) {
                    problems.push(format!(
                        "`{}` ({}) runs on merge requests and on protected refs, on runner tag \
                         `{tag}`",
                        job.name, job.file
                    ));
                }
                let others: Vec<String> = users
                    .iter()
                    .filter(|other| other.name != job.name)
                    .map(|other| format!("`{}` ({})", other.name, other.file))
                    .collect();
                if !others.is_empty() {
                    problems.push(format!(
                        "`{}` ({}) runs on protected refs on runner tag `{tag}`, which merge \
                         request jobs also use: {}",
                        job.name,
                        job.file,
                        others.join(", ")
                    ));
                }
            }
        }
        problems
    }

    pub fn check(&self) -> Result<()> {
        let problems = self.violations();
        if !problems.is_empty() {
            bail!(
                "protected-ref jobs must run on runners no merge request job uses \
                 (docs/dev/ci-security.md):\n{}",
                problems.join("\n")
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::RunnerIsolationCheck;
    use crate::commands::lint::ci_config::CiConfig;

    const TEMPLATES: &str = "\
.windows_job:
  tags:
    - windows
.cached:
  cache:
    key:
      files:
        - Cargo.lock
    paths:
      - .cargo/registry
.mr_job:
  rules:
    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"
lint:windows:
  extends:
    - .windows_job
    - .mr_job
    - .cached
fuzz:scheduled:
  tags: [windows]
  rules:
    - if: $CI_PIPELINE_SOURCE == \"schedule\"
";

    fn violations(jobs: &str) -> Vec<String> {
        let config =
            CiConfig::from_files(&[("quality.yml", TEMPLATES), ("package.yml", jobs)]).unwrap();
        RunnerIsolationCheck::from_config(&config)
            .unwrap()
            .violations()
    }

    #[test]
    fn a_tag_job_on_the_runner_of_a_merge_request_job_fails() {
        let problems = violations(
            "\
package:windows:
  extends: .windows_job
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/
",
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("`package:windows` (package.yml)"));
        assert!(problems[0].contains("`windows`"));
        assert!(problems[0].contains("`lint:windows` (quality.yml)"));
    }

    #[test]
    fn a_tag_job_on_its_own_runner_tag_passes() {
        let problems = violations(
            "\
package:windows:release:
  extends: .windows_job
  tags:
    - windows-release
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/ && $CI_COMMIT_REF_PROTECTED == \"true\"
plan-release:
  tags: [linux-release]
  rules:
    - if: $CI_PIPELINE_SOURCE == \"push\" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
",
        );
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn a_job_on_both_merge_requests_and_tags_fails_on_its_own_tag() {
        let problems = violations(
            "\
package:windows:
  extends: .windows_job
  tags: [windows-release]
  rules:
    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"
    - if: $CI_COMMIT_TAG =~ /^v/
",
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("runs on merge requests and on protected refs"));
    }

    #[test]
    fn a_job_without_rules_runs_everywhere() {
        let problems = violations("publish:\n  tags: [windows]\n");
        assert!(problems.iter().any(|p| {
            p.contains("`publish` (package.yml) runs on merge requests and on protected refs")
        }));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("merge request jobs also use: `lint:windows`"))
        );
    }

    #[test]
    fn a_rule_that_never_runs_does_not_count() {
        let problems = violations(
            "\
package:windows:
  extends: .windows_job
  rules:
    - if: $CI_COMMIT_TAG
      when: never
    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"
",
        );
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn an_untagged_or_variable_tagged_protected_job_fails() {
        let problems = violations(
            "\
sign:
  rules:
    - if: $CI_COMMIT_REF_PROTECTED == \"true\"
publish:
  tags: [$RUNNER]
  rules:
    - if: $CI_COMMIT_TAG
",
        );
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(
            problems
                .iter()
                .any(|p| p.contains("`sign`") && p.contains("without a runner tag"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("`$RUNNER` is a variable"))
        );
    }

    #[test]
    fn an_unknown_condition_counts_as_a_merge_request_rule() {
        let problems = violations(
            "\
release:
  tags: [windows-release]
  rules:
    - if: $CI_COMMIT_TAG
build:
  tags: [windows-release]
  rules:
    - if: $SOME_FLAG == \"1\" || $CI_COMMIT_TAG_MESSAGE
",
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("also use: `build`"));
    }

    #[test]
    fn a_condition_with_parentheses_is_an_error() {
        let config = CiConfig::from_files(&[(
            "ci.yml",
            "job:\n  tags: [x]\n  rules:\n    - if: ($A || $B) && $CI_COMMIT_TAG\n",
        )])
        .unwrap();
        assert!(RunnerIsolationCheck::from_config(&config).is_err());
    }

    #[test]
    fn a_tag_job_restoring_the_cache_of_a_merge_request_job_fails() {
        let problems = violations(
            "\
package:windows:release:
  extends:
    - .windows_job
    - .cached
  tags: [windows-release]
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/
",
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("`package:windows:release` (package.yml)"));
        assert!(
            problems[0].contains("merge request jobs also write: `lint:windows` (quality.yml)")
        );
    }

    #[test]
    fn a_tag_job_without_the_shared_cache_passes() {
        let problems = violations(
            "\
package:windows:release:
  extends:
    - .windows_job
    - .cached
  tags: [windows-release]
  cache: []
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/
publish:
  extends: .windows_job
  tags: [windows-release]
  cache:
    key: release-only
    policy: pull
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/
",
        );
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn a_cache_that_cannot_be_evaluated_is_an_error() {
        let result =
            CiConfig::from_files(&[("ci.yml", "job:\n  cache:\n    - key: a\n      paths: [x]\n")])
                .and_then(|config| config.jobs());
        assert!(result.is_err());
    }

    #[test]
    fn the_workspace_pipeline_keeps_release_runners_apart() {
        RunnerIsolationCheck::from_workspace(&crate::commands::workspace_root())
            .unwrap()
            .check()
            .unwrap();
    }
}
