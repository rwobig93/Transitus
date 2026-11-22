//! A reader for the subset of GitLab CI YAML the repository's pipeline files use: top-level
//! blocks at column 0, two-space indentation, block lists, `- local:` includes. It resolves the
//! keys the CI lint rules need (`extends`, `rules`, `cache`) and fails on constructs it cannot
//! evaluate (`!reference`, anchors, `only`/`except`, parenthesised conditions) instead of
//! guessing, so a rule built on it fails closed.

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Top-level keys that configure the pipeline instead of defining a job.
const GLOBAL_KEYS: [&str; 10] = [
    "workflow",
    "stages",
    "variables",
    "include",
    "default",
    "image",
    "services",
    "cache",
    "before_script",
    "after_script",
];

/// GitLab's own nesting limit for `extends`.
const MAX_EXTENDS_DEPTH: usize = 11;

/// One line of a file with its comment removed.
struct Line<'a> {
    number: usize,
    indent: usize,
    text: &'a str,
}

impl<'a> Line<'a> {
    /// The non-blank, non-comment lines of `text`, each without a trailing ` #` comment.
    fn all(text: &'a str) -> Vec<Self> {
        text.lines()
            .enumerate()
            .filter_map(|(index, raw)| {
                let content = raw.trim_start();
                if content.is_empty() || content.starts_with('#') {
                    return None;
                }
                let content = content.find(" #").map_or(content, |end| &content[..end]);
                Some(Line {
                    number: index + 1,
                    indent: raw.len() - raw.trim_start().len(),
                    text: content.trim_end(),
                })
            })
            .collect()
    }

    /// `key` and the inline value of this `key: value` or `key:` line.
    fn key_value(&self) -> Option<(&'a str, &'a str)> {
        split_key_value(self.text)
    }

    /// The item of a `- item` line.
    fn list_item(&self) -> Option<&'a str> {
        self.text.strip_prefix("- ").map(str::trim)
    }
}

/// `key` and the inline value of a `key: value` or `key:` text.
fn split_key_value(text: &str) -> Option<(&str, &str)> {
    if let Some(key) = text.strip_suffix(':') {
        return Some((key, ""));
    }
    text.split_once(": ")
        .map(|(key, value)| (key, value.trim()))
}

/// A scalar without its surrounding quotes.
fn unquote(value: &str) -> &str {
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    value
}

/// One entry of a job's `rules:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiRule {
    /// The `if:` expression; `None` matches every pipeline.
    pub condition: Option<String>,
    /// `when: never`: the rule removes the job instead of adding it.
    pub never: bool,
}

/// The keys of one top-level block that the CI lint rules read, as written (before `extends`).
#[derive(Debug, Default, Clone)]
pub struct CiBlock {
    pub file: String,
    pub extends: Vec<String>,
    pub rules: Option<Vec<CiRule>>,
    /// The key of each cache of a `cache:` map (empty for `cache: []`).
    pub cache: Option<Vec<String>>,
}

impl CiBlock {
    /// Parses the body lines of one top-level block.
    fn parse(file: &str, body: &[Line]) -> Result<Self> {
        let mut block = CiBlock {
            file: file.to_string(),
            ..CiBlock::default()
        };
        let Some(key_indent) = body.first().map(|line| line.indent) else {
            return Ok(block);
        };
        let mut index = 0;
        while index < body.len() {
            let line = &body[index];
            let end = body[index + 1..]
                .iter()
                .position(|next| next.indent <= key_indent)
                .map_or(body.len(), |offset| index + 1 + offset);
            let children = &body[index + 1..end];
            let at = || format!("{file}:{}", line.number);
            if line.indent != key_indent {
                bail!("{}: unexpected indentation", at());
            }
            let (key, value) = line
                .key_value()
                .with_context(|| format!("{}: expected `key: value`", at()))?;
            if value.starts_with('&') || value.starts_with('*') || key == "<<" {
                bail!("{}: YAML anchors and aliases are not supported", at());
            }
            match key {
                "extends" => block.extends = Self::list(value, children).with_context(at)?,
                "rules" => block.rules = Some(Self::rules(value, children).with_context(at)?),
                "cache" => block.cache = Some(Self::cache(value, children).with_context(at)?),
                "only" | "except" => bail!("{}: `{key}` is not supported, use `rules`", at()),
                _ => {}
            }
            index = end;
        }
        Ok(block)
    }

    /// A list written inline (`[a, b]` or a single scalar) or as `- item` lines.
    fn list(value: &str, children: &[Line]) -> Result<Vec<String>> {
        let items: Vec<&str> = if let Some(inner) = value
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            inner
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .collect()
        } else if !value.is_empty() {
            vec![value]
        } else {
            children
                .iter()
                .map(|line| line.list_item().context("expected a `- item` list"))
                .collect::<Result<_>>()?
        };
        items
            .into_iter()
            .map(|item| {
                if item.starts_with('!') || item.starts_with('*') {
                    bail!("`{item}` cannot be evaluated, list the values");
                }
                Ok(unquote(item).to_string())
            })
            .collect()
    }

    /// The key of a `cache:` written as `[]` or as one map. Two caches that share a key share
    /// an archive, so the key is all the lint rules compare: `key: <text>`, or `key:` with
    /// `files:` and `prefix:`, or `default` (GitLab's key) when the map names none.
    fn cache(value: &str, children: &[Line]) -> Result<Vec<String>> {
        if value == "[]" {
            return Ok(Vec::new());
        }
        if !value.is_empty()
            || children
                .first()
                .is_some_and(|line| line.list_item().is_some())
        {
            bail!("`cache:` must be `[]` or one map, a list of caches cannot be evaluated");
        }
        let Some(key_indent) = children.first().map(|line| line.indent) else {
            bail!("`cache:` has no entries");
        };
        let mut key = "default".to_string();
        for (index, line) in children.iter().enumerate() {
            if line.indent != key_indent {
                continue;
            }
            let Some(("key", value)) = line.key_value() else {
                continue;
            };
            if value.starts_with('{') || value.starts_with('!') {
                bail!("line {}: `cache:key` cannot be evaluated", line.number);
            }
            if !value.is_empty() {
                key = unquote(value).to_string();
                continue;
            }
            let parts = children[index + 1..]
                .iter()
                .take_while(|part| part.indent > key_indent)
                .map(|part| part.text)
                .collect::<Vec<_>>();
            key = parts.join(" ");
        }
        Ok(vec![key])
    }

    /// `- if: ...` entries, each with an optional `when:`.
    fn rules(value: &str, children: &[Line]) -> Result<Vec<CiRule>> {
        if !value.is_empty() {
            bail!("an inline `rules:` value cannot be evaluated, write one `- if:` per line");
        }
        let Some(item_indent) = children.first().map(|line| line.indent) else {
            bail!("`rules:` has no entries");
        };
        let mut rules = Vec::new();
        for line in children {
            if line.indent < item_indent {
                bail!("line {}: unexpected indentation", line.number);
            }
            let entry_text = if line.indent == item_indent {
                let item = line
                    .list_item()
                    .with_context(|| format!("line {}: expected a `- ` rule", line.number))?;
                if item.starts_with('!') {
                    bail!("line {}: `{item}` cannot be evaluated", line.number);
                }
                rules.push(CiRule {
                    condition: None,
                    never: false,
                });
                item
            } else if line.indent == item_indent + 2 {
                line.text
            } else {
                continue;
            };
            let rule = rules.last_mut().expect("a rule was started");
            let Some((key, value)) = split_key_value(entry_text) else {
                continue;
            };
            match key {
                "if" => rule.condition = Some(unquote(value).to_string()),
                "when" => rule.never = unquote(value) == "never",
                _ => {}
            }
        }
        Ok(rules)
    }
}

/// A job after `extends` is applied: the keys the CI lint rules read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiJob {
    pub name: String,
    pub file: String,
    /// `None` when neither the job nor a template sets `rules`: the job runs in every pipeline.
    pub rules: Option<Vec<CiRule>>,
    /// Cache keys; empty when neither the job, its templates nor `default:` set a cache, or
    /// the first of them that does sets `cache: []`.
    pub cache: Vec<String>,
}

/// Every top-level block of the root CI file and its `- local:` includes.
#[derive(Debug, Default)]
pub struct CiConfig {
    blocks: BTreeMap<String, CiBlock>,
}

impl CiConfig {
    /// The root file of the pipeline.
    const ROOT: &'static str = ".gitlab-ci.yml";

    /// Reads `.gitlab-ci.yml` below `workspace_root` and every file it includes with `- local:`.
    pub fn from_workspace(workspace_root: &Path) -> Result<Self> {
        let mut config = CiConfig::default();
        let mut pending = vec![Self::ROOT.to_string()];
        let mut seen = Vec::new();
        while let Some(path) = pending.pop() {
            if seen.contains(&path) {
                continue;
            }
            let text = fs::read_to_string(workspace_root.join(&path))
                .with_context(|| format!("failed to read `{path}`"))?;
            pending.extend(config.add_file(&path, &text)?);
            seen.push(path);
        }
        Ok(config)
    }

    /// Parses the given `(path, text)` files without following their includes.
    #[cfg(test)]
    pub fn from_files(files: &[(&str, &str)]) -> Result<Self> {
        let mut config = CiConfig::default();
        for (path, text) in files {
            config.add_file(path, text)?;
        }
        Ok(config)
    }

    /// Adds the blocks of one file and returns its `- local:` includes.
    fn add_file(&mut self, path: &str, text: &str) -> Result<Vec<String>> {
        let lines = Line::all(text);
        let mut includes = Vec::new();
        let mut index = 0;
        while index < lines.len() {
            let header = &lines[index];
            let end = lines[index + 1..]
                .iter()
                .position(|line| line.indent == 0)
                .map_or(lines.len(), |offset| index + 1 + offset);
            let body = &lines[index + 1..end];
            index = end;
            let at = format!("{path}:{}", header.number);
            if header.indent != 0 || header.text.starts_with('-') {
                bail!("{at}: expected a top-level key");
            }
            // Job names contain colons (`lint:linux:`): the key of a block header ends at its
            // last `:`, the key of an inline `key: value` line at its first `: `.
            let (key, _) = header
                .key_value()
                .with_context(|| format!("{at}: expected `key:`"))?;
            let key = unquote(key);
            if key == "include" {
                includes.extend(
                    body.iter()
                        .filter_map(|line| line.list_item())
                        .filter_map(|item| item.strip_prefix("local:"))
                        .map(|local| unquote(local.trim()).to_string()),
                );
                continue;
            }
            if GLOBAL_KEYS.contains(&key) && key != "default" {
                continue;
            }
            let block = CiBlock::parse(path, body)?;
            if let Some(previous) = self.blocks.insert(key.to_string(), block)
                && key != "default"
            {
                bail!("{at}: `{key}` is also defined in `{}`", previous.file);
            }
        }
        Ok(includes)
    }

    /// Every job that runs (not hidden, not a global keyword), with `extends` applied.
    pub fn jobs(&self) -> Result<Vec<CiJob>> {
        self.blocks
            .iter()
            .filter(|(name, _)| !name.starts_with('.') && !GLOBAL_KEYS.contains(&name.as_str()))
            .map(|(name, block)| {
                let cache = match self.resolve(name, 0, |block| block.cache.clone())? {
                    Some(cache) => cache,
                    None => self
                        .blocks
                        .get("default")
                        .and_then(|default| default.cache.clone())
                        .unwrap_or_default(),
                };
                Ok(CiJob {
                    name: name.clone(),
                    file: block.file.clone(),
                    rules: self.resolve(name, 0, |block| block.rules.clone())?,
                    cache,
                })
            })
            .collect()
    }

    /// The value `key` reads from block `name`, from the block itself or, as GitLab merges
    /// `extends`, from the last template that sets it.
    fn resolve<T>(
        &self,
        name: &str,
        depth: usize,
        key: impl Fn(&CiBlock) -> Option<T> + Copy,
    ) -> Result<Option<T>> {
        if depth > MAX_EXTENDS_DEPTH {
            bail!("`extends` of `{name}` nests deeper than {MAX_EXTENDS_DEPTH} levels");
        }
        let block = self
            .blocks
            .get(name)
            .with_context(|| format!("`extends` names `{name}`, which is not defined"))?;
        if let Some(value) = key(block) {
            return Ok(Some(value));
        }
        for parent in block.extends.iter().rev() {
            if let Some(value) = self.resolve(parent, depth + 1, key)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::{CiConfig, CiRule};

    fn job(config: &str, name: &str) -> super::CiJob {
        CiConfig::from_files(&[("ci.yml", config)])
            .unwrap()
            .jobs()
            .unwrap()
            .into_iter()
            .find(|job| job.name == name)
            .unwrap()
    }

    #[test]
    fn extends_takes_each_key_from_the_last_template_that_sets_it() {
        let config = "\
.linux:
  cache:
    key: shared
.mr:
  rules:
    - if: $CI_PIPELINE_SOURCE == \"merge_request_event\"
.release:
  extends: .linux
  cache:
    key: release
build:linux:
  extends:
    - .release
    - .mr
  script:
    - make # comment
";
        let build = job(config, "build:linux");
        assert_eq!(build.cache, ["release"]);
        assert_eq!(
            build.rules,
            Some(vec![CiRule {
                condition: Some("$CI_PIPELINE_SOURCE == \"merge_request_event\"".into()),
                never: false,
            }])
        );
    }

    #[test]
    fn a_job_key_overrides_its_templates_and_when_never_is_kept() {
        let config = "\
.linux:
  cache:
    key:
      files:
        - Cargo.lock
    paths:
      - .cargo/registry
inherits:
  extends: .linux
deploy:
  extends: .linux
  cache: []
  rules:
    - if: '$CI_COMMIT_TAG =~ /^v/'
      when: never
      changes:
        - a
    - when: manual
";
        assert_eq!(job(config, "inherits").cache, ["files: - Cargo.lock"]);
        let deploy = job(config, "deploy");
        assert!(deploy.cache.is_empty());
        assert_eq!(
            deploy.rules,
            Some(vec![
                CiRule {
                    condition: Some("$CI_COMMIT_TAG =~ /^v/".into()),
                    never: true,
                },
                CiRule {
                    condition: None,
                    never: false,
                },
            ])
        );
    }

    #[test]
    fn a_default_cache_applies_to_jobs_that_set_none() {
        let config = "\
default:
  cache:
    key: everyone
plain:
  script: [x]
own:
  cache: []
";
        assert_eq!(job(config, "plain").cache, ["everyone"]);
        assert!(job(config, "own").cache.is_empty());
    }

    #[test]
    fn hidden_and_global_blocks_are_not_jobs() {
        let config = "\
variables:
  A: b
stages:
  - build
.template:
  stage: build
job:
  stage: build
";
        let names: Vec<_> = CiConfig::from_files(&[("ci.yml", config)])
            .unwrap()
            .jobs()
            .unwrap()
            .into_iter()
            .map(|job| job.name)
            .collect();
        assert_eq!(names, ["job"]);
    }

    #[test]
    fn constructs_that_cannot_be_evaluated_are_errors() {
        for config in [
            "job:\n  rules:\n    - !reference [.a, rules]\n",
            "job:\n  cache: !reference [.a, cache]\n",
            "job:\n  only:\n    - tags\n",
            "job:\n  <<: *base\n",
            "job:\n  extends: .missing\n",
        ] {
            let result = CiConfig::from_files(&[("ci.yml", config)]).and_then(|c| c.jobs());
            assert!(result.is_err(), "accepted:\n{config}");
        }
    }

    #[test]
    fn a_job_defined_twice_is_an_error() {
        let result = CiConfig::from_files(&[
            ("a.yml", "job:\n  stage: x\n"),
            ("b.yml", "job:\n  stage: y\n"),
        ]);
        assert!(format!("{:#}", result.unwrap_err()).contains("also defined in `a.yml`"));
    }

    #[test]
    fn the_workspace_pipeline_is_readable() {
        let config = CiConfig::from_workspace(&crate::commands::workspace_root()).unwrap();
        let jobs = config.jobs().unwrap();
        assert!(jobs.iter().any(|job| job.name == "sign-manifest"));
        assert!(jobs.iter().any(|job| job.name == "lint:linux"));
    }
}
