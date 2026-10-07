//! The settings screen: a first slice of the settings (theme, OSC 52 clipboard write, PKCS#11
//! module path) plus the read-only escape-sequence rows, showing what an administrator policy
//! controls.
//!
//! Values come from `settings::load_effective` (`policy > user > default`). A field the policy
//! locks is shown as text with a lock badge and cannot be edited; policy values that were
//! present but invalid are listed under [`strings::SECTION_POLICY_ISSUES`].
//!
//! The lock here is a courtesy, not the security boundary: `EffectiveSettings` already holds
//! the policy value whatever the UI does, and [`SettingsModel::update`] refuses edits to locked
//! fields as a second guard. Nothing else may assume a greyed-out control means a setting is
//! protected.
//!
//! Screen state is [`SettingsModel`]; [`SettingsModel::rows`] turns it into plain [`Row`] values
//! that [`SettingsModel::view`] renders and the tests inspect, so the locking rules are tested
//! without a window.

use std::path::{Path, PathBuf};

use iced::widget::{column, container, row, scrollable, text, text_input};
use iced::{Element, Length};
use transitus_core::settings::{
    self, AdminPolicy, EffectiveSettings, LockedFields, Osc52Policy, PolicyIssue, SettingsError,
    ThemeChoice, UserSettings, WindowMode,
};
use transitus_core::storage::Loaded;
use transitus_term::gate::{ClipboardRead, Query, TitleKind, Verdict};
use transitus_term::osc::Hyperlink;
use transitus_term::security_gate::EscapePolicy;

use crate::strings;
use crate::theme::{ThemeCatalog, secondary_text};
use crate::widgets::key_button::key_button;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;

/// `admin_strict` for [`EscapePolicy::from_settings`]: no admin strict-mode policy field exists
/// yet, so it is always off.
const ADMIN_STRICT: bool = false;

/// One row of the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowId {
    Theme,
    WindowMode,
    Osc52Write,
    Osc52Read,
    TitleReport,
    TerminalReplies,
    Hyperlinks,
    Pkcs11Module,
    LocalApi,
}

/// Whether and why a row cannot be edited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowState {
    Editable,
    /// An administrator policy sets this value.
    AdminLocked,
    /// Not configurable at all, shown for information.
    Fixed,
}

/// What the screen shows for one setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: RowId,
    pub label: &'static str,
    pub value: String,
    pub state: RowState,
    /// Explains the state, for example that an administrator enforces the value.
    pub note: Option<&'static str>,
}

/// A user change to one setting.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Edit {
    Theme(ThemeChoice),
    WindowMode(WindowMode),
    Osc52(Osc52Policy),
    Pkcs11(Option<PathBuf>),
    LocalApi(bool),
}

impl Edit {
    fn row(&self) -> RowId {
        match self {
            Edit::Theme(_) => RowId::Theme,
            Edit::WindowMode(_) => RowId::WindowMode,
            Edit::Osc52(_) => RowId::Osc52Write,
            Edit::Pkcs11(_) => RowId::Pkcs11Module,
            Edit::LocalApi(_) => RowId::LocalApi,
        }
    }

    fn apply_to(&self, user: &mut UserSettings) {
        match self {
            Edit::Theme(theme) => user.theme = *theme,
            Edit::WindowMode(mode) => user.window_mode = *mode,
            Edit::Osc52(policy) => user.osc52_policy = *policy,
            Edit::Pkcs11(path) => user.pkcs11_module_path = path.clone(),
            Edit::LocalApi(enabled) => user.local_api_enabled = *enabled,
        }
    }
}

/// Messages of the settings screen.
#[derive(Clone, Debug)]
pub enum Message {
    ThemeSelected(ThemeChoice),
    /// A window mode was picked. Not saved here: the app may first ask the user to confirm
    /// (see [`SettingsModel::take_window_mode_request`]).
    WindowModeSelected(WindowMode),
    Osc52Selected(Osc52Policy),
    Pkcs11Edited(String),
    Pkcs11Submitted,
    /// The local automation API switch; the app starts or stops the server to match.
    LocalApiToggled(bool),
}

/// A pick-list option: a value with the label shown for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Choice<T> {
    value: T,
    label: &'static str,
}

impl<T> std::fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label)
    }
}

/// State of the settings screen.
pub struct SettingsModel {
    config_dir: PathBuf,
    effective: EffectiveSettings,
    locked: LockedFields,
    policy_issues: Vec<PolicyIssue>,
    /// Set when the settings could not be loaded; every field is then read-only, so a save
    /// cannot overwrite a file that was only unreadable.
    load_error: Option<String>,
    save_error: Option<String>,
    pkcs11_draft: String,
    /// A window mode the user picked that the app has not handled yet.
    window_mode_request: Option<WindowMode>,
}

impl SettingsModel {
    /// Loads the settings for `config_dir`.
    pub fn load(config_dir: &Path) -> Self {
        match settings::load_effective(config_dir) {
            Ok((effective, locked, issues)) => {
                Self::from_resolved(config_dir.to_owned(), effective, locked, issues)
            }
            Err(err) => {
                tracing::error!(error = %err, "settings could not be loaded");
                let mut model = Self::from_resolved(
                    config_dir.to_owned(),
                    resolve_defaults(),
                    LockedFields::default(),
                    Vec::new(),
                );
                model.load_error = Some(err.to_string());
                model
            }
        }
    }

    /// Builds the model from already resolved settings.
    pub fn from_resolved(
        config_dir: PathBuf,
        effective: EffectiveSettings,
        locked: LockedFields,
        policy_issues: Vec<PolicyIssue>,
    ) -> Self {
        let pkcs11_draft = path_text(effective.pkcs11_module_path.as_deref());
        Self {
            config_dir,
            effective,
            locked,
            policy_issues,
            load_error: None,
            save_error: None,
            pkcs11_draft,
            window_mode_request: None,
        }
    }

    /// Takes the window mode the user picked, if any. Switching modes may close tabs, so the
    /// app decides (and may ask) before calling [`save_window_mode`](Self::save_window_mode).
    /// A locked or unchanged mode is never requested.
    pub fn take_window_mode_request(&mut self) -> Option<WindowMode> {
        self.window_mode_request.take()
    }

    /// Saves the window mode; true when the effective mode is now `mode` (false when the row
    /// is locked or the save failed, see the save error).
    pub fn save_window_mode(&mut self, mode: WindowMode) -> bool {
        self.apply(Edit::WindowMode(mode));
        self.effective.window_mode == mode
    }

    pub fn effective(&self) -> &EffectiveSettings {
        &self.effective
    }

    /// Which settings an administrator policy locks, for features that follow the same policy
    /// (the session editor's locked fields).
    pub fn locked(&self) -> &LockedFields {
        &self.locked
    }

    /// The escape-sequence policy for the current settings; the terminals' shared policy is
    /// updated from this after every change.
    pub fn escape_policy(&self) -> EscapePolicy {
        EscapePolicy::from_settings(&self.effective, &self.locked, ADMIN_STRICT)
    }

    fn is_editable(&self, row: RowId) -> bool {
        self.row_state(row) == RowState::Editable
    }

    fn row_state(&self, row: RowId) -> RowState {
        let locked = match row {
            RowId::Theme => self.locked.theme,
            RowId::WindowMode => self.locked.window_mode,
            RowId::Osc52Write => {
                self.locked.osc52_policy || self.escape_policy().is_osc52_enforced_deny()
            }
            RowId::Pkcs11Module => self.locked.pkcs11_module_path,
            RowId::LocalApi => self.locked.local_api_enabled,
            RowId::Osc52Read | RowId::TitleReport | RowId::TerminalReplies | RowId::Hyperlinks => {
                return RowState::Fixed;
            }
        };
        if locked {
            RowState::AdminLocked
        } else if self.load_error.is_some() {
            RowState::Fixed
        } else {
            RowState::Editable
        }
    }

    /// Everything the screen lists, in display order.
    pub fn rows(&self) -> Vec<Row> {
        let policy = self.escape_policy();
        let note_for = |state: RowState, locked_note: &'static str| match state {
            RowState::AdminLocked => Some(locked_note),
            RowState::Fixed | RowState::Editable => None,
        };
        let row = |id, label, value: String, note: Option<&'static str>| Row {
            id,
            label,
            value,
            state: self.row_state(id),
            note,
        };

        let osc52_state = self.row_state(RowId::Osc52Write);
        let read = policy.clipboard_read_verdict(&ClipboardRead {
            targets: String::new(),
        });
        let title_report_allowed =
            policy.reply_allowed(&Query::TitleReport(TitleKind::Window), &[]);
        let hyperlink = policy.hyperlink_verdict(&Hyperlink {
            id: None,
            uri: String::new(),
        });

        vec![
            row(
                RowId::Theme,
                strings::LABEL_THEME,
                strings::theme_choice_label(self.effective.theme).to_owned(),
                note_for(self.row_state(RowId::Theme), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::WindowMode,
                strings::LABEL_WINDOW_MODE,
                strings::window_mode_label(self.effective.window_mode).to_owned(),
                note_for(self.row_state(RowId::WindowMode), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::Osc52Write,
                strings::LABEL_OSC52_WRITE,
                strings::osc52_policy_label(policy.osc52_write_policy()).to_owned(),
                note_for(osc52_state, strings::ENFORCED_BY_ADMINISTRATOR),
            ),
            row(
                RowId::Osc52Read,
                strings::LABEL_OSC52_READ,
                strings::verdict_label(read).to_owned(),
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::TitleReport,
                strings::LABEL_TITLE_REPORT,
                strings::verdict_label(if title_report_allowed {
                    Verdict::Allow
                } else {
                    Verdict::Deny
                })
                .to_owned(),
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::TerminalReplies,
                strings::LABEL_TERMINAL_REPLIES,
                if policy.is_strict() {
                    strings::verdict_label(Verdict::Deny).to_owned()
                } else {
                    strings::REPLIES_VALIDATED.to_owned()
                },
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::Hyperlinks,
                strings::LABEL_HYPERLINKS,
                strings::verdict_label(hyperlink).to_owned(),
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::Pkcs11Module,
                strings::LABEL_PKCS11_MODULE,
                if self.effective.pkcs11_module_path.is_some() {
                    path_text(self.effective.pkcs11_module_path.as_deref())
                } else {
                    strings::PKCS11_PLACEHOLDER.to_owned()
                },
                note_for(
                    self.row_state(RowId::Pkcs11Module),
                    strings::LOCKED_BY_POLICY,
                ),
            ),
            row(
                RowId::LocalApi,
                strings::LABEL_LOCAL_API,
                strings::on_off_label(self.effective.local_api_enabled).to_owned(),
                note_for(self.row_state(RowId::LocalApi), strings::LOCKED_BY_POLICY),
            ),
        ]
    }

    pub fn update(&mut self, message: Message) {
        let edit = match message {
            Message::ThemeSelected(theme) => Edit::Theme(theme),
            Message::WindowModeSelected(mode) => {
                if self.is_editable(RowId::WindowMode) && mode != self.effective.window_mode {
                    self.window_mode_request = Some(mode);
                }
                return;
            }
            Message::Osc52Selected(policy) => Edit::Osc52(policy),
            Message::Pkcs11Edited(draft) => {
                if self.is_editable(RowId::Pkcs11Module) {
                    self.pkcs11_draft = draft;
                }
                return;
            }
            Message::Pkcs11Submitted => {
                let path = self.pkcs11_draft.trim();
                Edit::Pkcs11((!path.is_empty()).then(|| PathBuf::from(path)))
            }
            Message::LocalApiToggled(enabled) => Edit::LocalApi(enabled),
        };
        self.apply(edit);
    }

    /// Saves `edit` unless its row cannot be edited, then reloads the resolved settings.
    fn apply(&mut self, edit: Edit) {
        if !self.is_editable(edit.row()) {
            tracing::warn!(row = ?edit.row(), "ignored an edit of a read-only setting");
            return;
        }
        match self.persist(&edit) {
            Ok(()) => self.save_error = None,
            Err(err) => {
                tracing::error!(error = %err, "settings could not be saved");
                self.save_error = Some(err.to_string());
            }
        }
    }

    fn persist(&mut self, edit: &Edit) -> Result<(), SettingsError> {
        settings::open_store(&self.config_dir)?.update::<(), SettingsError, _>(|current| {
            let mut user = current.map(Loaded::into_value).unwrap_or_default();
            edit.apply_to(&mut user);
            Ok((user, ()))
        })?;
        let (effective, locked, issues) = settings::load_effective(&self.config_dir)?;
        self.pkcs11_draft = path_text(effective.pkcs11_module_path.as_deref());
        self.effective = effective;
        self.locked = locked;
        self.policy_issues = issues;
        Ok(())
    }

    pub fn view<'a>(&'a self, themes: &'a ThemeCatalog) -> Element<'a, Message> {
        let mut content = column![text(strings::SETTINGS_TITLE).size(24)].spacing(12);

        if let Some(reason) = &self.load_error {
            content = content.push(text(strings::settings_load_failed(reason)).style(text::danger));
        }
        if let Some(reason) = &self.save_error {
            content = content.push(text(strings::settings_save_failed(reason)).style(text::danger));
        }
        if !self.policy_issues.is_empty() {
            content = content.push(text(strings::SECTION_POLICY_ISSUES).size(18));
            for issue in &self.policy_issues {
                content = content.push(text(strings::policy_issue(issue)).style(text::warning));
            }
        }

        let rows = self.rows();
        let section = |title: &'static str, ids: &[RowId]| {
            let mut section = column![text(title).size(18)].spacing(8);
            for row in rows.iter().filter(|r| ids.contains(&r.id)) {
                section = section.push(self.row_view(row));
            }
            section
        };
        content = content
            .push(section(
                strings::SECTION_APPEARANCE,
                &[RowId::Theme, RowId::WindowMode],
            ))
            .push(section(
                strings::SECTION_SECURITY,
                &[
                    RowId::Osc52Write,
                    RowId::Osc52Read,
                    RowId::TitleReport,
                    RowId::TerminalReplies,
                    RowId::Hyperlinks,
                ],
            ))
            .push(section(strings::SECTION_SMART_CARD, &[RowId::Pkcs11Module]))
            .push(section(strings::SECTION_AUTOMATION, &[RowId::LocalApi]));

        content = content.push(text(strings::SECTION_CUSTOM_THEMES).size(18));
        if themes.errors.is_empty() {
            content = content.push(text(strings::NO_CUSTOM_THEMES).style(secondary_text));
        }
        for failure in &themes.errors {
            content = content.push(
                text(strings::theme_load_failed(&failure.path, &failure.error)).style(text::danger),
            );
        }

        scrollable(container(content).padding(16).width(Length::Fill)).into()
    }

    fn row_view<'a>(&'a self, row: &Row) -> Element<'a, Message> {
        let editable = row.state == RowState::Editable;
        let control: Element<'a, Message> = match (row.id, editable) {
            (RowId::Theme, true) => {
                let options = ThemeChoice::ALL.map(|value| Choice {
                    value,
                    label: strings::theme_choice_label(value),
                });
                let selected = Choice {
                    value: self.effective.theme,
                    label: strings::theme_choice_label(self.effective.theme),
                };
                key_select(options, Some(selected), |c| Message::ThemeSelected(c.value)).into()
            }
            (RowId::WindowMode, true) => {
                let options = [WindowMode::Central, WindowMode::SessionList].map(|value| Choice {
                    value,
                    label: strings::window_mode_label(value),
                });
                let selected = Choice {
                    value: self.effective.window_mode,
                    label: strings::window_mode_label(self.effective.window_mode),
                };
                key_select(options, Some(selected), |c| {
                    Message::WindowModeSelected(c.value)
                })
                .into()
            }
            (RowId::Osc52Write, true) => {
                let options =
                    [Osc52Policy::Allow, Osc52Policy::Prompt, Osc52Policy::Deny].map(|value| {
                        Choice {
                            value,
                            label: strings::osc52_policy_label(value),
                        }
                    });
                let selected = Choice {
                    value: self.effective.osc52_policy,
                    label: strings::osc52_policy_label(self.effective.osc52_policy),
                };
                key_select(options, Some(selected), |c| Message::Osc52Selected(c.value)).into()
            }
            (RowId::Pkcs11Module, true) => row![
                text_input(strings::PKCS11_PLACEHOLDER, &self.pkcs11_draft)
                    .on_input(Message::Pkcs11Edited)
                    .on_submit(Message::Pkcs11Submitted)
                    .width(Length::Fill),
                key_button(text(strings::BUTTON_APPLY)).on_press(Message::Pkcs11Submitted),
            ]
            .spacing(8)
            .into(),
            (RowId::LocalApi, true) => key_check(self.effective.local_api_enabled)
                .label(strings::LOCAL_API_ENABLE)
                .on_toggle(Message::LocalApiToggled)
                .into(),
            _ => text(row.value.clone()).into(),
        };

        let mut line = row![text(row.label).width(260), control].spacing(12);
        if row.state == RowState::AdminLocked {
            line = line.push(text(strings::LOCKED_BADGE).style(text::warning));
        }
        let mut cell = column![line].spacing(2);
        if let Some(note) = row.note {
            cell = cell.push(text(note).size(12).style(secondary_text));
        }
        cell.into()
    }
}

fn path_text(path: Option<&Path>) -> String {
    path.map(|p| p.display().to_string()).unwrap_or_default()
}

/// Resolved settings when nothing could be loaded: the schema defaults, no policy.
fn resolve_defaults() -> EffectiveSettings {
    let default = UserSettings::default();
    settings::resolve_settings(&AdminPolicy::default(), None, &default).0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model_with(locked: LockedFields) -> (SettingsModel, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let model = SettingsModel::from_resolved(
            dir.path().to_owned(),
            resolve_defaults(),
            locked,
            Vec::new(),
        );
        (model, dir)
    }

    fn find(model: &SettingsModel, id: RowId) -> Row {
        model.rows().into_iter().find(|r| r.id == id).expect("row")
    }

    #[test]
    fn unlocked_editable_rows_have_no_lock_note() {
        let (model, _dir) = model_with(LockedFields::default());

        for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
            let row = find(&model, id);
            assert_eq!(row.state, RowState::Editable, "{id:?}");
            assert_eq!(row.note, None, "{id:?}");
        }
    }

    #[test]
    fn each_locked_field_makes_only_its_own_row_read_only() {
        let cases = [
            (
                LockedFields {
                    theme: true,
                    ..LockedFields::default()
                },
                RowId::Theme,
                strings::LOCKED_BY_POLICY,
            ),
            (
                LockedFields {
                    pkcs11_module_path: true,
                    ..LockedFields::default()
                },
                RowId::Pkcs11Module,
                strings::LOCKED_BY_POLICY,
            ),
            (
                LockedFields {
                    osc52_policy: true,
                    ..LockedFields::default()
                },
                RowId::Osc52Write,
                strings::ENFORCED_BY_ADMINISTRATOR,
            ),
        ];
        for (locked, locked_row, note) in cases {
            let (model, _dir) = model_with(locked);

            for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
                let row = find(&model, id);
                if id == locked_row {
                    assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
                    assert_eq!(row.note, Some(note), "{id:?}");
                } else {
                    assert_eq!(row.state, RowState::Editable, "{id:?}");
                }
            }
        }
    }

    #[test]
    fn the_local_api_row_is_a_toggle_that_the_policy_lock_freezes() {
        let (mut model, _dir) = model_with(LockedFields::default());
        assert_eq!(find(&model, RowId::LocalApi).state, RowState::Editable);
        assert!(model.effective().local_api_enabled);

        model.update(Message::LocalApiToggled(false));

        assert!(!model.effective().local_api_enabled);
        let (mut locked, _dir) = model_with(LockedFields {
            local_api_enabled: true,
            ..LockedFields::default()
        });
        let row = find(&locked, RowId::LocalApi);
        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.note, Some(strings::LOCKED_BY_POLICY));

        locked.update(Message::LocalApiToggled(false));

        assert!(locked.effective().local_api_enabled);
    }

    #[test]
    fn a_locked_field_ignores_edits_and_keeps_its_file_untouched() {
        let (mut model, dir) = model_with(LockedFields {
            theme: true,
            ..LockedFields::default()
        });

        model.update(Message::ThemeSelected(ThemeChoice::Light));

        assert_eq!(model.effective().theme, ThemeChoice::Dark);
        assert!(
            !dir.path().join(settings::SETTINGS_FILE_NAME).exists(),
            "a rejected edit must not create a settings file"
        );
    }

    #[test]
    fn osc52_shows_enforced_by_administrator_for_an_enforced_deny() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.effective.osc52_policy = Osc52Policy::Deny;
        assert_eq!(
            find(&model, RowId::Osc52Write).state,
            RowState::Editable,
            "a user's own Deny is not an administrator decision"
        );

        model.locked.osc52_policy = true;
        let row = find(&model, RowId::Osc52Write);

        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.note, Some(strings::ENFORCED_BY_ADMINISTRATOR));
        assert_eq!(row.value, strings::osc52_policy_label(Osc52Policy::Deny));
    }

    #[test]
    fn fixed_escape_rows_reflect_the_gate_and_are_never_editable() {
        let (model, _dir) = model_with(LockedFields::default());

        let expect = [
            (RowId::Osc52Read, strings::verdict_label(Verdict::Deny)),
            (RowId::TitleReport, strings::verdict_label(Verdict::Deny)),
            (RowId::TerminalReplies, strings::REPLIES_VALIDATED),
            (RowId::Hyperlinks, strings::verdict_label(Verdict::Confirm)),
        ];
        for (id, value) in expect {
            let row = find(&model, id);
            assert_eq!(row.state, RowState::Fixed, "{id:?}");
            assert_eq!(row.value, value, "{id:?}");
            assert!(!model.is_editable(id));
        }
    }

    #[test]
    fn the_escape_policy_follows_the_effective_settings() {
        let (mut model, _dir) = model_with(LockedFields::default());
        assert_eq!(
            model.escape_policy().osc52_write_policy(),
            Osc52Policy::Allow
        );

        model.effective.osc52_policy = Osc52Policy::Prompt;
        assert_eq!(
            model.escape_policy().osc52_write_policy(),
            Osc52Policy::Prompt
        );
        assert!(!model.escape_policy().is_osc52_enforced_deny());

        model.effective.osc52_policy = Osc52Policy::Deny;
        model.locked.osc52_policy = true;
        assert!(model.escape_policy().is_osc52_enforced_deny());
    }

    #[test]
    fn an_unreadable_settings_file_disables_every_field_and_reports_why() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(settings::SETTINGS_FILE_NAME),
            "not toml = = =",
        )
        .expect("write");

        let model = SettingsModel::load(dir.path());

        assert!(model.load_error.is_some());
        for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
            assert_eq!(find(&model, id).state, RowState::Fixed, "{id:?}");
        }
    }

    #[test]
    fn an_edit_is_saved_and_reflected_in_the_effective_settings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());
        assert_eq!(model.effective().theme, ThemeChoice::Dark);

        model.update(Message::ThemeSelected(ThemeChoice::Light));
        model.update(Message::Pkcs11Edited("/opt/module.so".to_owned()));
        model.update(Message::Pkcs11Submitted);

        assert!(model.save_error.is_none());
        assert_eq!(model.effective().theme, ThemeChoice::Light);
        assert_eq!(
            model.effective().pkcs11_module_path,
            Some(PathBuf::from("/opt/module.so"))
        );
        // A fresh load sees the same values, so they reached the disk.
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(reloaded.effective().theme, ThemeChoice::Light);
    }

    #[test]
    fn every_theme_choice_is_offered_saved_and_reloaded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());

        for choice in ThemeChoice::ALL {
            model.update(Message::ThemeSelected(choice));

            assert!(model.save_error.is_none(), "{choice:?}");
            assert_eq!(model.effective().theme, choice);
            assert_eq!(
                SettingsModel::load(dir.path()).effective().theme,
                choice,
                "{choice:?} reached the disk"
            );
        }
    }

    #[test]
    fn a_locked_theme_rejects_the_high_contrast_choices() {
        let (mut model, _dir) = model_with(LockedFields {
            theme: true,
            ..LockedFields::default()
        });

        for choice in ThemeChoice::ALL {
            model.update(Message::ThemeSelected(choice));
        }

        assert_eq!(model.effective().theme, ThemeChoice::Dark);
    }

    #[test]
    fn submitting_an_empty_path_clears_the_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());
        model.update(Message::Pkcs11Edited("/opt/module.so".to_owned()));
        model.update(Message::Pkcs11Submitted);

        model.update(Message::Pkcs11Edited("  ".to_owned()));
        model.update(Message::Pkcs11Submitted);

        assert_eq!(model.effective().pkcs11_module_path, None);
        assert_eq!(
            find(&model, RowId::Pkcs11Module).value,
            strings::PKCS11_PLACEHOLDER
        );
    }

    #[test]
    fn picking_a_window_mode_requests_it_without_saving() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());

        model.update(Message::WindowModeSelected(WindowMode::Central));
        assert_eq!(model.take_window_mode_request(), None, "unchanged");

        model.update(Message::WindowModeSelected(WindowMode::SessionList));
        assert_eq!(model.effective().window_mode, WindowMode::Central);
        assert!(!dir.path().join(settings::SETTINGS_FILE_NAME).exists());
        assert_eq!(
            model.take_window_mode_request(),
            Some(WindowMode::SessionList)
        );
        assert_eq!(model.take_window_mode_request(), None, "taken once");

        assert!(model.save_window_mode(WindowMode::SessionList));
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(reloaded.effective().window_mode, WindowMode::SessionList);
    }

    #[test]
    fn a_locked_window_mode_is_neither_requested_nor_saved() {
        let (mut model, dir) = model_with(LockedFields {
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(find(&model, RowId::WindowMode).state, RowState::AdminLocked);

        model.update(Message::WindowModeSelected(WindowMode::SessionList));
        assert_eq!(model.take_window_mode_request(), None);
        assert!(!model.save_window_mode(WindowMode::SessionList));
        assert!(!dir.path().join(settings::SETTINGS_FILE_NAME).exists());
    }

    #[test]
    fn the_view_builds_for_locked_issue_and_error_states() {
        let (mut model, _dir) = model_with(LockedFields {
            theme: true,
            osc52_policy: true,
            pkcs11_module_path: true,
            ..LockedFields::default()
        });
        model.policy_issues.push(PolicyIssue {
            source: "registry".to_owned(),
            key: "Theme".to_owned(),
            value: "Neon".to_owned(),
            reason: "unknown".to_owned(),
        });
        model.save_error = Some("disk full".to_owned());
        let themes = ThemeCatalog::builtin();

        let view = model.view(&themes);

        drop(view);
    }

    /// The keyboard traversal of the screen (12-59): Tab reaches every editable control in
    /// visual order and each answers its own keys. A control that is not focusable lowers the
    /// count and shifts every later position, so this fails for it.
    mod keyboard {
        use iced::keyboard::key::Named;

        use super::*;
        use crate::panels::focus_probe::Probe;

        /// Theme, window mode and OSC 52 lists, the PKCS#11 field, its Apply button, the switch.
        const CONTROLS: usize = 6;

        /// A model whose three lists start on their first option, so Down always has a target.
        fn first_options() -> (SettingsModel, tempfile::TempDir) {
            let (mut model, dir) = model_with(LockedFields::default());
            model.effective.theme = ThemeChoice::ALL[0];
            model.effective.window_mode = WindowMode::Central;
            model.effective.osc52_policy = Osc52Policy::Allow;
            (model, dir)
        }

        fn tap_each(model: &SettingsModel, key: Named) -> Vec<Vec<Message>> {
            let themes = ThemeCatalog::builtin();
            let mut probe = Probe::new(model.view(&themes));
            assert_eq!(
                probe.focusable_count(),
                CONTROLS,
                "every control takes focus"
            );
            probe.activate_each(key)
        }

        #[test]
        fn tab_reaches_every_control_in_order_and_each_list_steps_with_down() {
            let (model, _dir) = first_options();

            let messages = tap_each(&model, Named::ArrowDown);

            assert!(
                matches!(messages[0][..], [Message::ThemeSelected(_)]),
                "{:?}",
                messages[0]
            );
            assert!(
                matches!(
                    messages[1][..],
                    [Message::WindowModeSelected(WindowMode::SessionList)]
                ),
                "{:?}",
                messages[1]
            );
            assert!(
                matches!(
                    messages[2][..],
                    [Message::Osc52Selected(Osc52Policy::Prompt)]
                ),
                "{:?}",
                messages[2]
            );
            for (at, sent) in messages.iter().enumerate().skip(3) {
                assert!(
                    sent.is_empty(),
                    "Down does nothing on control {at}: {sent:?}"
                );
            }
        }

        #[test]
        fn space_applies_the_field_and_flips_the_switch() {
            let (model, _dir) = first_options();

            let messages = tap_each(&model, Named::Space);

            assert!(
                matches!(messages[4][..], [Message::Pkcs11Submitted]),
                "{:?}",
                messages[4]
            );
            assert!(
                matches!(messages[5][..], [Message::LocalApiToggled(false)]),
                "{:?}",
                messages[5]
            );
        }

        #[test]
        fn a_policy_locked_control_is_not_a_tab_stop() {
            let (model, _dir) = model_with(LockedFields {
                theme: true,
                local_api_enabled: true,
                ..LockedFields::default()
            });
            let themes = ThemeCatalog::builtin();

            let mut probe = Probe::new(model.view(&themes));

            assert_eq!(probe.focusable_count(), CONTROLS - 2);
        }
    }
}
