//! Keeps the cache archives of merge request jobs out of the jobs of protected refs (release
//! tags, the default branch). A merge request job runs code nobody has reviewed yet and uploads
//! the cache it ends with, and cargo trusts an extracted `registry/src` without re-hashing it, so
//! a protected-ref job that restored that archive would compile whatever the merge request left
//! in it into a release. A job that can run on a protected ref therefore shares no cache key with
//! a job that can run in a merge request pipeline, itself included.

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

/// Fails when a job that runs on protected refs uses a cache key that a job running on merge
/// requests also uses.
pub struct ProtectedCacheCheck {
    jobs: Vec<(CiJob, Reach)>,
}

impl ProtectedCacheCheck {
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

    /// One message per shared cache key, in job name order.
    pub fn violations(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let merge_request: Vec<&CiJob> = self
            .jobs
            .iter()
            .filter(|(_, reach)| reach.merge_requests)
            .map(|(job, _)| job)
            .collect();
        for (job, _) in self.jobs.iter().filter(|(_, reach)| reach.protected_refs) {
            for key in &job.cache {
                let mut sharers: Vec<String> = merge_request
                    .iter()
                    .filter(|other| other.name != job.name && other.cache.contains(key))
                    .map(|other| format!("`{}` ({})", other.name, other.file))
                    .collect();
                if merge_request.iter().any(|other| other.name == job.name) {
                    sharers.push("itself on merge requests".to_string());
                }
                if !sharers.is_empty() {
                    problems.push(format!(
                        "`{}` ({}) runs on protected refs with cache key `{key}`, which merge \
                         request jobs also write: {}; use `cache: []` or a key of its own",
                        job.name,
                        job.file,
                        sharers.join(", ")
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
                "protected-ref jobs must not restore a cache that merge request jobs write \
                 (docs/dev/ci-security.md):\n{}",
                problems.join("\n")
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ProtectedCacheCheck;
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
  extends: .cached
  rules:
    - if: $CI_PIPELINE_SOURCE == \"schedule\"
";

    fn violations(jobs: &str) -> Vec<String> {
        let config =
            CiConfig::from_files(&[("quality.yml", TEMPLATES), ("package.yml", jobs)]).unwrap();
        ProtectedCacheCheck::from_config(&config)
            .unwrap()
            .violations()
    }

    #[test]
    fn a_tag_job_restoring_the_cache_of_a_merge_request_job_fails() {
        let problems = violations(
            "\
package:windows:release:
  extends:
    - .windows_job
    - .cached
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/
",
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("`package:windows:release` (package.yml)"));
        assert!(
            problems[0].contains("merge request jobs also write: `lint:windows` (quality.yml)")
        );
        assert!(!problems[0].contains("fuzz:scheduled"));
    }

    #[test]
    fn a_protected_job_without_the_shared_cache_passes() {
        let problems = violations(
            "\
package:windows:release:
  extends:
    - .windows_job
    - .cached
  cache: []
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/ && $CI_COMMIT_REF_PROTECTED == \"true\"
publish:
  extends: .windows_job
  cache:
    key: release-only
    policy: pull
  rules:
    - if: $CI_COMMIT_TAG =~ /^v/
plan-release:
  extends: .cached
  cache: []
  rules:
    - if: $CI_PIPELINE_SOURCE == \"push\" && $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
",
        );
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn a_job_on_both_merge_requests_and_tags_shares_its_own_cache() {
        let problems = violations(
            "\
package:windows:
  extends: .windows_job
  cache:
    key: package
  rules:
    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"
    - if: $CI_COMMIT_TAG =~ /^v/
",
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("also write: itself on merge requests"));
    }

    #[test]
    fn a_job_without_rules_runs_everywhere() {
        let problems = violations("publish:\n  extends: .cached\n");
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("`publish` (package.yml) runs on protected refs"));
        assert!(problems[0].contains("`lint:windows` (quality.yml), itself on merge requests"));
    }

    #[test]
    fn a_rule_that_never_runs_does_not_count() {
        let problems = violations(
            "\
package:windows:
  extends:
    - .windows_job
    - .cached
  rules:
    - if: $CI_COMMIT_TAG
      when: never
    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"
",
        );
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn an_unknown_condition_counts_as_a_merge_request_rule() {
        let problems = violations(
            "\
release:
  cache:
    key: shared
  rules:
    - if: $CI_COMMIT_TAG
build:
  cache:
    key: shared
  rules:
    - if: $SOME_FLAG == \"1\" || $CI_COMMIT_TAG_MESSAGE
",
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("also write: `build`"));
    }

    #[test]
    fn a_condition_with_parentheses_is_an_error() {
        let config = CiConfig::from_files(&[(
            "ci.yml",
            "job:\n  rules:\n    - if: ($A || $B) && $CI_COMMIT_TAG\n",
        )])
        .unwrap();
        assert!(ProtectedCacheCheck::from_config(&config).is_err());
    }

    #[test]
    fn a_cache_that_cannot_be_evaluated_is_an_error() {
        let result =
            CiConfig::from_files(&[("ci.yml", "job:\n  cache:\n    - key: a\n      paths: [x]\n")])
                .and_then(|config| config.jobs());
        assert!(result.is_err());
    }

    #[test]
    fn the_workspace_pipeline_keeps_merge_request_caches_out_of_protected_jobs() {
        ProtectedCacheCheck::from_workspace(&crate::commands::workspace_root())
            .unwrap()
            .check()
            .unwrap();
    }
}
