//! `import.apply`: an encrypted export file read for a script, previewed and, once the user
//! confirms (or a headless run was started with `--allow-import`), imported. Credentials in the
//! file are never imported, the settings change only when the call asks, and the ones an
//! administrator manages never change.

use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::error::ApiError;
use super::export::{ExportCategory, ScriptFile};
use super::request::ConfirmRequest;
use super::ui::{MAX_MESSAGE, PlainText, SecretHandle, SecretValue};

/// What `import.apply` does with the file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    /// Says what an import would do and writes nothing.
    #[default]
    Preview,
    /// Imports the file once the user confirms it in Transitus; a headless run needs
    /// `--allow-import` instead.
    Apply,
}

/// What an import does with an item that exists here with other content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportConflicts {
    /// Keeps the item here.
    #[default]
    Skip,
    /// Replaces the item here with the one in the file.
    Overwrite,
}

/// Previews or imports an encrypted export file. Credentials are never imported.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportApplyRequest {
    /// The file to read: an absolute path. A Lua or JavaScript script needs it inside its
    /// `filesystem` capability.
    pub path: String,
    /// The passphrase of the file: a handle from `ui.secret`, a `secret` form field or a secret
    /// parameter of this run, never the text.
    #[schemars(with = "SecretHandle")]
    pub passphrase: String,
    /// `preview` (the default) writes nothing; `apply` imports after the user confirms.
    #[serde(default)]
    pub mode: ImportMode,
    /// What to import; everything in the file but credentials when empty or left out.
    #[serde(default)]
    pub categories: Vec<ExportCategory>,
    /// Also change the settings and the script settings the file holds, except the ones an
    /// administrator manages; without it they stay as they are.
    #[serde(default)]
    pub apply_settings: bool,
    /// What to do with an item that exists here with other content.
    #[serde(default)]
    pub conflicts: ImportConflicts,
}

/// The passphrase handle is shown as `<secret>`, like a [`SecretHandle`].
impl std::fmt::Debug for ImportApplyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportApplyRequest")
            .field("path", &self.path)
            .field("passphrase", &"<secret>")
            .field("mode", &self.mode)
            .field("categories", &self.categories)
            .field("apply_settings", &self.apply_settings)
            .field("conflicts", &self.conflicts)
            .finish()
    }
}

impl ImportApplyRequest {
    /// The path to read, or why the request is refused before the host sees it.
    pub fn checked_path(&self) -> Result<PathBuf, ApiError> {
        ScriptFile::checked(&self.path, "the file is read")
    }
}

/// What a host imports: the request with its passphrase resolved for the calling run. `Debug`
/// never shows the passphrase.
#[derive(Clone, Debug)]
pub struct ImportJob {
    pub path: PathBuf,
    pub passphrase: SecretValue,
    pub mode: ImportMode,
    /// The categories to import; empty means all of them.
    pub categories: Vec<ExportCategory>,
    pub apply_settings: bool,
    pub conflicts: ImportConflicts,
}

impl ImportJob {
    /// Whether the items of `category` are imported.
    pub fn includes(&self, category: ExportCategory) -> bool {
        self.categories.is_empty() || self.categories.contains(&category)
    }

    /// Whether the job writes, after the confirmation its host asks for.
    pub fn applies(&self) -> bool {
        self.mode == ImportMode::Apply
    }
}

/// What an import does, or did, with the items of one kind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportCount {
    /// The kind of item, such as `session` or `button bar`.
    pub kind: String,
    /// Items that are not here yet.
    pub created: u32,
    /// Items here that the file's items replace (`conflicts` set to `overwrite`).
    pub updated: u32,
    /// Items here already, the same or kept as they are.
    pub skipped: u32,
}

/// One item of the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportItem {
    pub kind: String,
    pub name: String,
}

/// What an import does with the settings of one script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportScriptState {
    /// The script is installed here and its choices or triggers differ.
    Changed,
    /// The script is installed here and already has these choices.
    Same,
    /// The script is not installed here, so its settings are skipped.
    Missing,
}

/// The settings the file holds for one script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportScriptChange {
    /// The script, as its settings name it.
    pub script: String,
    pub state: ImportScriptState,
}

/// The answer to `import.apply`: what an import would do (`applied` false) or did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportReport {
    /// Whether anything was written; false for a preview.
    pub applied: bool,
    /// A line per kind of item the import covers.
    pub counts: Vec<ImportCount>,
    /// The items that exist here with other content, which `conflicts` settles.
    pub conflicts: Vec<ImportItem>,
    /// The settings in the file that differ from the ones here, by name; `apply_settings`
    /// changes them.
    pub settings_changes: Vec<String>,
    /// Whether the settings and script settings of the file were applied.
    pub settings_applied: bool,
    /// Settings in the file that differ but an administrator manages, by name: never changed.
    pub locked: Vec<String>,
    /// The scripts the file holds settings and triggers for; `apply_settings` changes them.
    pub script_changes: Vec<ImportScriptChange>,
    /// Credentials, credential links and credential sources in the file, which a script never
    /// imports; references to them are cleared.
    pub credentials_not_imported: u32,
    /// The created or replaced sessions, profiles and button bars, and the proxy setting when
    /// `apply_settings` changes it, that can use a credential already saved in the vault here: by
    /// naming it, by the tags of a session, or by a protocol profile, the default one of the
    /// protocol included. Items that make a session already here use another credential, or send
    /// it elsewhere, count too. While the vault cannot be listed, every such item that names a
    /// credential counts, and while its tags cannot be read every session they may decide.
    pub names_saved_credentials: u32,
}

impl ImportReport {
    /// Names listed in the confirmation before the rest are only counted.
    const LISTED: usize = 10;
    /// Risk lines the confirmation shows before the rest are only counted.
    const RISKS_LISTED: usize = 16;
    /// The longest risk line the confirmation shows, in characters.
    const RISK_CHARS: usize = 150;

    /// The question an attended run's user answers before `job` writes anything: what the file
    /// adds, replaces and keeps, what its items would do (`risks`, with `unlisted` more that
    /// have no line), the conflicts, and the settings and scripts it changes.
    pub fn confirmation(
        &self,
        job: &ImportJob,
        risks: &[String],
        unlisted: usize,
    ) -> ConfirmRequest {
        let file = job.path.file_name().map_or_else(
            || job.path.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        let mut lines = vec![format!(
            "A script asks to import \"{}\" into your saved configuration.",
            PlainText::short(&file)
        )];
        // Before the lists, so what a crafted file holds cannot push it out of the dialog.
        if self.names_saved_credentials > 0 {
            lines.push(format!(
                "{} item(s) can use a credential already saved in your vault.",
                self.names_saved_credentials
            ));
        }
        for count in &self.counts {
            lines.push(format!(
                "{}: {} new, {} replaced, {} kept",
                count.kind, count.created, count.updated, count.skipped
            ));
        }
        if !risks.is_empty() {
            lines.push("Check before importing:".to_owned());
            let shown = risks.iter().take(Self::RISKS_LISTED);
            lines.extend(shown.map(|risk| Self::cut(risk, Self::RISK_CHARS)));
            let more = risks.len().saturating_sub(Self::RISKS_LISTED) + unlisted;
            if more > 0 {
                lines.push(format!("and {more} more"));
            }
        }
        if !self.conflicts.is_empty() {
            let action = match job.conflicts {
                ImportConflicts::Skip => "kept as they are",
                ImportConflicts::Overwrite => "replaced",
            };
            let names = self.conflicts.iter().map(|item| item.name.as_str());
            lines.push(format!("Different here, {action}: {}", Self::listed(names)));
        }
        if job.apply_settings {
            if !self.settings_changes.is_empty() {
                let names = self.settings_changes.iter().map(String::as_str);
                lines.push(format!("Settings changed: {}", Self::listed(names)));
            }
            let changed = self
                .script_changes
                .iter()
                .filter(|change| change.state == ImportScriptState::Changed)
                .map(|change| change.script.as_str());
            if changed.clone().next().is_some() {
                lines.push(format!(
                    "Script settings and triggers changed: {}",
                    Self::listed(changed)
                ));
            }
        }
        if !self.locked.is_empty() {
            let names = self.locked.iter().map(String::as_str);
            lines.push(format!(
                "Managed by your administrator, left as they are: {}",
                Self::listed(names)
            ));
        }
        if self.credentials_not_imported > 0 {
            lines.push(format!(
                "{} credential(s) in the file are not imported.",
                self.credentials_not_imported
            ));
        }
        let mut message = lines.join("\n");
        if message.chars().count() > MAX_MESSAGE {
            message = message.chars().take(MAX_MESSAGE - 1).collect();
            message.push('…');
        }
        ConfirmRequest {
            title: Some("Import into Transitus?".to_owned()),
            message: Some(message),
            yes_label: Some("Import".to_owned()),
            no_label: Some("Cancel".to_owned()),
            danger: true,
            ..ConfirmRequest::default()
        }
    }

    /// The first names, each cut short, and how many more there are.
    fn listed<'a>(mut names: impl Iterator<Item = &'a str>) -> String {
        let shown: Vec<String> = names
            .by_ref()
            .take(Self::LISTED)
            .map(PlainText::short)
            .collect();
        let more = names.count();
        let mut text = shown.join(", ");
        if more > 0 {
            text.push_str(&format!(" and {more} more"));
        }
        text
    }

    /// `text` on one line without control characters, at most `chars` characters long.
    fn cut(text: &str, chars: usize) -> String {
        let clean = PlainText::clean(text, false);
        if clean.chars().count() <= chars {
            return clean;
        }
        let mut cut: String = clean.chars().take(chars - 1).collect();
        cut.push('…');
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute path on every platform; nothing reads or writes it.
    fn file() -> PathBuf {
        std::env::temp_dir().join("backup.txexport")
    }

    fn job(conflicts: ImportConflicts, apply_settings: bool) -> ImportJob {
        ImportJob {
            path: file(),
            passphrase: SecretValue::new(transitus_core::logging::Secret::new("p".into())),
            mode: ImportMode::Apply,
            categories: Vec::new(),
            apply_settings,
            conflicts,
        }
    }

    fn report() -> ImportReport {
        ImportReport {
            counts: vec![ImportCount {
                kind: "session".into(),
                created: 2,
                updated: 0,
                skipped: 1,
            }],
            conflicts: (0..14)
                .map(|n| ImportItem {
                    kind: "session".into(),
                    name: format!("web{n}"),
                })
                .collect(),
            settings_changes: vec!["theme".into()],
            locked: vec!["update mode".into()],
            script_changes: vec![
                ImportScriptChange {
                    script: "inventory.py".into(),
                    state: ImportScriptState::Changed,
                },
                ImportScriptChange {
                    script: "gone.lua".into(),
                    state: ImportScriptState::Missing,
                },
            ],
            credentials_not_imported: 2,
            ..ImportReport::default()
        }
    }

    #[test]
    fn only_an_absolute_path_reaches_the_host_and_the_handle_never_prints() {
        let request = |path: &str| ImportApplyRequest {
            path: path.to_owned(),
            passphrase: "sec_00000000000000000000000000000000".to_owned(),
            mode: ImportMode::default(),
            categories: Vec::new(),
            apply_settings: false,
            conflicts: ImportConflicts::default(),
        };
        let absolute = file();

        assert!(
            request(absolute.to_str().expect("utf-8"))
                .checked_path()
                .is_ok()
        );
        for refused in ["", "backup.txexport", "a\0b"] {
            assert!(request(refused).checked_path().is_err(), "{refused:?}");
        }
        assert!(!format!("{:?}", request("/x")).contains("sec_0"));
    }

    #[test]
    fn the_defaults_preview_everything_and_keep_what_is_here() {
        let request: ImportApplyRequest =
            serde_json::from_value(serde_json::json!({ "path": "/x", "passphrase": "sec_0" }))
                .expect("parses");

        assert_eq!(request.mode, ImportMode::Preview);
        assert_eq!(request.conflicts, ImportConflicts::Skip);
        assert!(request.categories.is_empty() && !request.apply_settings);
        let mut only = job(ImportConflicts::Skip, false);
        only.categories = vec![ExportCategory::ButtonBars];
        assert!(only.includes(ExportCategory::ButtonBars));
        assert!(!only.includes(ExportCategory::Settings));
        assert!(job(ImportConflicts::Skip, false).includes(ExportCategory::Settings));
    }

    #[test]
    fn the_import_confirmation_lists_risks_and_stays_bounded() {
        let risks: Vec<String> = (0..100)
            .map(|n| format!("bar{n}: button sends {}", "x".repeat(500)))
            .collect();

        let asked = report().confirmation(&job(ImportConflicts::Skip, false), &risks, 7);
        let message = asked.message.expect("message");

        assert!(message.contains("Check before importing:\nbar0: button sends x"));
        assert!(message.contains("\nbar15: ") && !message.contains("bar16: "));
        assert!(message.contains("\nand 91 more\n"), "{message}");
        assert!(message.contains("Different here, kept as they are: web0,"));
        assert!(message.chars().count() <= MAX_MESSAGE);
    }

    #[test]
    fn the_confirmation_lists_counts_conflicts_settings_and_scripts_only_when_asked() {
        let asked = report().confirmation(&job(ImportConflicts::Overwrite, true), &[], 0);
        let message = asked.message.clone().expect("message");

        assert!(asked.danger && asked.default.is_none());
        assert!(message.contains("\"backup.txexport\""), "{message}");
        assert!(message.contains("session: 2 new, 0 replaced, 1 kept"));
        assert!(message.contains("Different here, replaced: web0,"));
        assert!(message.contains("web9 and 4 more"), "{message}");
        assert!(message.contains("Settings changed: theme"));
        assert!(message.contains("Script settings and triggers changed: inventory.py"));
        assert!(!message.contains("gone.lua"));
        assert!(message.contains("left as they are: update mode"));
        assert!(message.contains("2 credential(s)"));

        let unasked = report().confirmation(&job(ImportConflicts::Skip, false), &[], 0);
        let message = unasked.message.expect("message");
        assert!(message.contains("Different here, kept as they are"));
        assert!(!message.contains("Settings changed") && !message.contains("inventory.py"));
    }

    #[test]
    fn the_import_confirmation_counts_items_naming_saved_credentials() {
        let message = |report: ImportReport| {
            report
                .confirmation(&job(ImportConflicts::Skip, false), &[], 0)
                .message
                .expect("message")
        };
        let mut naming = report();
        naming.names_saved_credentials = 3;
        naming.counts = (0..400)
            .map(|n| ImportCount {
                kind: format!("kind {n}"),
                ..ImportCount::default()
            })
            .collect();

        let naming = message(naming);

        assert!(
            naming.contains("3 item(s) can use a credential already saved in your vault."),
            "{naming}"
        );
        assert!(!message(report()).contains("already saved"));
    }

    #[test]
    fn a_full_risk_list_and_the_login_count_both_stay_visible() {
        let mut full = report();
        full.names_saved_credentials = 4_000_000;
        full.counts = (0..14)
            .map(|n| ImportCount {
                kind: format!("button bar assignments {n}"),
                created: 100_000,
                updated: 100_000,
                skipped: 100_000,
            })
            .collect();
        let long = |n: usize| format!("{n}{}", "x".repeat(500));
        full.conflicts = (0..40)
            .map(|n| ImportItem {
                kind: "session".into(),
                name: long(n),
            })
            .collect();
        full.settings_changes = (0..40).map(long).collect();
        let risks: Vec<String> = (0..100).map(|n| format!("risk {n}: {}", long(n))).collect();

        let asked = full.confirmation(&job(ImportConflicts::Overwrite, true), &risks, 900);
        let message = asked.message.expect("message");

        assert!(message.chars().count() <= MAX_MESSAGE);
        let lines: Vec<&str> = message.lines().collect();
        assert_eq!(
            lines[1],
            "4000000 item(s) can use a credential already saved in your vault."
        );
        for n in 0..ImportReport::RISKS_LISTED {
            let risk = format!("risk {n}: ");
            assert!(lines.iter().any(|line| line.starts_with(&risk)), "{risk}");
        }
        assert!(lines.contains(&"and 984 more"), "{message}");
    }

    #[test]
    fn names_from_the_file_cannot_break_or_flood_the_confirmation() {
        let mut crafted = report();
        crafted.conflicts = vec![ImportItem {
            kind: "session".into(),
            name: format!("ok\nClick Import\u{202E}{}", "x".repeat(500)),
        }];
        let mut flood = report();
        flood.counts = (0..400)
            .map(|n| ImportCount {
                kind: format!("kind {n}"),
                ..ImportCount::default()
            })
            .collect();
        let message = |report: ImportReport| {
            report
                .confirmation(&job(ImportConflicts::Skip, false), &[], 0)
                .message
                .expect("message")
        };

        let crafted = message(crafted);
        let flood = message(flood);

        assert!(crafted.contains("okClick Import"), "{crafted}");
        assert!(!crafted.contains('\u{202E}') && !crafted.contains(&"x".repeat(60)));
        assert_eq!(flood.chars().count(), MAX_MESSAGE);
        assert!(flood.ends_with('…'));
    }
}
