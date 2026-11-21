//! `xtask package-protection`: evaluates the GitLab API answers that say whether the generic
//! release package can be replaced or deleted. `scripts/ci/check-package-protection.sh` fetches
//! the two documents; the evaluation lives here so a fixture can prove it fails closed.

use super::XtaskCommand;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

/// One entry of `GET /projects/:id/packages/protection/rules`.
#[derive(Debug, Deserialize)]
struct ProtectionRule {
    package_name_pattern: String,
    package_type: String,
    minimum_access_level_for_push: Option<String>,
    minimum_access_level_for_delete: Option<String>,
}

impl ProtectionRule {
    /// A pattern is the package name with `*` as the only wildcard.
    fn covers(&self, package: &str) -> bool {
        let pattern = self
            .package_name_pattern
            .split('*')
            .map(regex::escape)
            .collect::<Vec<_>>()
            .join(".*");
        Regex::new(&format!("^{pattern}$")).is_ok_and(|regex| regex.is_match(package))
    }

    /// True when only maintainers or above can push; no level means developers can.
    fn restricts_push(&self) -> bool {
        matches!(
            self.minimum_access_level_for_push.as_deref(),
            Some("maintainer" | "owner" | "admin")
        )
    }

    /// True when developers cannot delete. GitLab's default without a level is maintainer.
    fn restricts_delete(&self) -> bool {
        matches!(
            self.minimum_access_level_for_delete.as_deref(),
            None | Some("maintainer" | "owner" | "admin")
        )
    }
}

#[derive(Debug, Deserialize)]
struct SettingsAnswer {
    data: SettingsData,
}

#[derive(Debug, Deserialize)]
struct SettingsData {
    group: Option<SettingsGroup>,
}

#[derive(Debug, Deserialize)]
struct SettingsGroup {
    #[serde(rename = "packageSettings")]
    package_settings: Option<PackageSettings>,
}

#[derive(Debug, Deserialize)]
struct PackageSettings {
    #[serde(rename = "genericDuplicatesAllowed")]
    generic_duplicates_allowed: bool,
    #[serde(rename = "genericDuplicateExceptionRegex")]
    generic_duplicate_exception_regex: Option<String>,
}

/// Fails unless `package` is protected against developer pushes and deletes and the group
/// refuses duplicate uploads of it.
pub struct PackageProtectionCheck {
    package: String,
    rules: Vec<ProtectionRule>,
    settings: PackageSettings,
}

impl PackageProtectionCheck {
    /// Parses the rules list and the GraphQL answer for the group's package settings.
    pub fn parse(package: &str, rules_json: &str, settings_json: &str) -> Result<Self> {
        let rules = serde_json::from_str(rules_json)
            .context("the protection rules are not a JSON list of rules")?;
        let answer: SettingsAnswer = serde_json::from_str(settings_json)
            .context("the package settings answer is not the expected JSON")?;
        let settings = answer
            .data
            .group
            .and_then(|group| group.package_settings)
            .context("the answer has no group package settings (unknown group or no access)")?;
        Ok(Self {
            package: package.to_string(),
            rules,
            settings,
        })
    }

    /// One message per setting that is missing or too weak.
    pub fn violations(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let package = &self.package;
        let covering: Vec<&ProtectionRule> = self
            .rules
            .iter()
            .filter(|rule| rule.package_type == "generic" && rule.covers(package))
            .collect();
        if !covering.iter().any(|rule| rule.restricts_push()) {
            problems.push(format!(
                "no generic package protection rule covers `{package}` with a push level of \
                 maintainer or above, so any Developer or merge request job token can upload to it"
            ));
        }
        if !covering.iter().any(|rule| rule.restricts_delete()) {
            problems.push(format!(
                "no generic package protection rule covers `{package}` with a delete level, so \
                 any Developer can delete its files"
            ));
        }
        if self.settings.generic_duplicates_allowed {
            problems.push(
                "the group allows duplicate generic packages, so an upload with the name of a \
                 release asset is added next to it"
                    .to_string(),
            );
        } else if let Some(exception) = self
            .settings
            .generic_duplicate_exception_regex
            .as_deref()
            .filter(|exception| !exception.is_empty())
        {
            match Regex::new(exception) {
                Ok(regex) if !regex.is_match(package) => {}
                _ => problems.push(format!(
                    "the group's duplicate exception regex `{exception}` allows duplicates of \
                     `{package}` or cannot be read"
                )),
            }
        }
        problems
    }

    pub fn check(&self) -> Result<()> {
        let problems = self.violations();
        if !problems.is_empty() {
            bail!(
                "the `{}` release package is not protected (docs/dev/ci-security.md):\n{}",
                self.package,
                problems.join("\n")
            );
        }
        Ok(())
    }
}

/// Reads the two API answers from files and runs [`PackageProtectionCheck`].
pub struct PackageProtectionCommand {
    pub package: String,
    pub rules: PathBuf,
    pub settings: PathBuf,
}

impl XtaskCommand for PackageProtectionCommand {
    fn name(&self) -> &'static str {
        "package-protection"
    }

    fn run(&self) -> Result<()> {
        let read = |path: &PathBuf| {
            fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))
        };
        PackageProtectionCheck::parse(&self.package, &read(&self.rules)?, &read(&self.settings)?)?
            .check()?;
        println!("package-protection: `{}` is protected", self.package);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::PackageProtectionCheck;

    const LOCKED: &str = r#"{"data":{"group":{"packageSettings":{"genericDuplicatesAllowed":false,"genericDuplicateExceptionRegex":""}}}}"#;
    const RULE: &str = r#"[{"id":1,"project_id":7,"package_name_pattern":"transitus","package_type":"generic","minimum_access_level_for_push":"maintainer","minimum_access_level_for_delete":"maintainer"}]"#;

    fn violations(rules: &str, settings: &str) -> Vec<String> {
        PackageProtectionCheck::parse("transitus", rules, settings)
            .unwrap()
            .violations()
    }

    #[test]
    fn a_protected_package_without_duplicates_passes() {
        assert!(violations(RULE, LOCKED).is_empty());
    }

    #[test]
    fn a_package_without_a_rule_fails() {
        let problems = violations("[]", LOCKED);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("push level"));
    }

    #[test]
    fn a_rule_for_another_package_or_type_fails() {
        for rule in [
            RULE.replace("\"transitus\"", "\"other\""),
            RULE.replace("generic", "npm"),
        ] {
            assert!(!violations(&rule, LOCKED).is_empty(), "{rule}");
        }
    }

    #[test]
    fn a_wildcard_pattern_covers_the_package() {
        let rule = RULE.replace("\"transitus\"", "\"trans*\"");
        assert!(violations(&rule, LOCKED).is_empty());
    }

    #[test]
    fn a_rule_without_a_push_level_fails() {
        let rule = RULE.replace(
            "\"maintainer\",\"minimum_access_level_for_delete\"",
            "null,\"minimum_access_level_for_delete\"",
        );
        let problems = violations(&rule, LOCKED);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("push level"));
    }

    #[test]
    fn allowed_duplicates_fail() {
        let settings = LOCKED.replace("false", "true");
        let problems = violations(RULE, &settings);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("duplicate"));
    }

    #[test]
    fn an_exception_regex_matching_the_package_fails() {
        let settings = LOCKED.replace("\"\"", "\"^trans\"");
        assert_eq!(violations(RULE, &settings).len(), 1);
        let unrelated = LOCKED.replace("\"\"", "\"^other$\"");
        assert!(violations(RULE, &unrelated).is_empty());
    }

    #[test]
    fn an_answer_without_group_settings_is_an_error() {
        assert!(
            PackageProtectionCheck::parse("transitus", RULE, r#"{"data":{"group":null}}"#).is_err()
        );
    }
}
