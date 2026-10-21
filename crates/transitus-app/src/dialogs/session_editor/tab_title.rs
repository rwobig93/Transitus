//! The Tab text group of the General tab: what the session's tab shows (its name, its name and
//! the title the host sets, the host title, or a template), for every protocol.
//!
//! [`TabTitleForm`] is the draft of `Session::terminal.tab_title`, an inheritable unit: while its
//! mode is `Inherit` nothing is stored and the row shows what the session inherits; a mode set
//! here keeps its template while another mode is chosen, and "Reset to inherited" takes the unit
//! back. RDP and VNC have no host title, so they offer the session name and a template only. A
//! template that does not parse blocks Save; no administrator policy governs the choice.

use iced::Element;
use iced::widget::{column, text};
use transitus_core::model::{Session, TabTitle, TabTitleMode};
use transitus_core::tab_title::{MAX_TEMPLATE_CHARS, TabTitleTemplate, TemplateError};

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP, UnitState};
use super::form::{Edit, FieldId};
use super::protocol_tabs::ProtocolKind;
use super::store::EditorContext;
use crate::strings;

/// One edit of the tab text choice.
#[derive(Clone, Debug, PartialEq)]
pub enum TabTitleEdit {
    Mode(TabTitleMode),
    Template(String),
}

impl TabTitleEdit {
    pub fn field(&self) -> FieldId {
        match self {
            Self::Mode(_) => FieldId::TabTitle,
            Self::Template(_) => FieldId::TabTitleTemplate,
        }
    }
}

/// The draft of a session's tab text choice.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TabTitleForm {
    choice: TabTitle,
}

impl TabTitleForm {
    pub fn from_session(session: &Session) -> Self {
        Self {
            choice: session.terminal.tab_title.clone(),
        }
    }

    pub fn choice(&self) -> &TabTitle {
        &self.choice
    }

    /// The modes a session of `kind` can pick: a remote desktop or file session has no host
    /// title.
    pub fn modes(kind: ProtocolKind) -> &'static [TabTitleMode] {
        match kind {
            ProtocolKind::Rdp
            | ProtocolKind::Vnc
            | ProtocolKind::Sftp
            | ProtocolKind::Scp
            | ProtocolKind::Ftp => &[
                TabTitleMode::Inherit,
                TabTitleMode::Name,
                TabTitleMode::Template,
            ],
            ProtocolKind::Ssh | ProtocolKind::Telnet | ProtocolKind::Serial => &TabTitleMode::ALL,
        }
    }

    pub fn edit(&mut self, edit: TabTitleEdit) {
        match edit {
            TabTitleEdit::Mode(mode) => self.choice.mode = mode,
            TabTitleEdit::Template(template) => {
                self.choice.template = template.chars().take(MAX_TEMPLATE_CHARS).collect();
            }
        }
    }

    /// What is wrong with the template; only a template in use is checked.
    pub fn template_error(&self) -> Option<TemplateError> {
        (self.choice.mode == TabTitleMode::Template)
            .then(|| TabTitleTemplate::parse(&self.choice.template).err())
            .flatten()
    }

    /// Takes the choice back to inheriting, which also drops the template kept for it.
    pub fn reset(&mut self) {
        self.choice = TabTitle::default();
    }

    /// Writes the choice into `session`. A mode the protocol cannot offer (chosen before the
    /// protocol of a new session changed) is stored as the session name; a choice the session
    /// already has is left as it is.
    pub fn apply(&self, session: &mut Session, kind: ProtocolKind) {
        if session.terminal.tab_title == self.choice {
            return;
        }
        let mut choice = self.choice.clone();
        if !Self::modes(kind).contains(&choice.mode) {
            choice.mode = TabTitleMode::Name;
        }
        session.terminal.tab_title = choice;
    }
}

/// The modes a session of `kind` can pick, with their labels; "App default" names the
/// app's choice.
pub fn mode_options(kind: ProtocolKind, app: &TabTitle) -> Vec<Choice<TabTitleMode>> {
    let app_mode = app.resolve(app).mode;
    TabTitleForm::modes(kind)
        .iter()
        .map(|&value| Choice {
            value,
            label: match value {
                TabTitleMode::Inherit => strings::tab_title_inherit_label(app_mode),
                other => strings::tab_title_mode_label(other).to_owned(),
            },
        })
        .collect()
}

/// The modes every one of `kinds` can pick: what a bulk edit of mixed protocols offers.
pub fn shared_mode_options(kinds: &[ProtocolKind], app: &TabTitle) -> Vec<Choice<TabTitleMode>> {
    let mut options = kinds
        .first()
        .map_or_else(Vec::new, |&kind| mode_options(kind, app));
    options.retain(|option| {
        kinds
            .iter()
            .all(|&kind| TabTitleForm::modes(kind).contains(&option.value))
    });
    options
}

/// The modes a session of `kind` can set; leaving the choice to what it inherits is the row's
/// reset button.
pub fn set_mode_options(kind: ProtocolKind) -> Vec<Choice<TabTitleMode>> {
    TabTitleForm::modes(kind)
        .iter()
        .filter(|&&mode| mode != TabTitleMode::Inherit)
        .map(|&value| Choice {
            value,
            label: strings::tab_title_mode_label(value).to_owned(),
        })
        .collect()
}

pub fn view<'a>(fields: &FieldView<'_>, context: &EditorContext) -> Element<'a, Message> {
    let form = &fields.form.general().tab_title;
    let mode = form.choice().mode;
    let on_mode = |value| Message::Edit(Edit::TabTitle(TabTitleEdit::Mode(value)));
    let mode_row = match fields.bulk {
        Some(bulk) => {
            let options = shared_mode_options(bulk.kinds(), &context.app_tab_title);
            let shown = options
                .iter()
                .find(|choice| choice.value == mode)
                .map(|choice| choice.label.clone())
                .unwrap_or_default();
            fields.row(
                FieldId::TabTitle,
                strings::EDITOR_LABEL_TAB_TITLE,
                shown,
                move || fields.choice(FieldId::TabTitle, options, Some(&mode), on_mode),
            )
        }
        None => {
            let inherited = fields.form.resolution().tab_title();
            let current = if mode == TabTitleMode::Inherit {
                inherited.value.mode
            } else {
                mode
            };
            let state = UnitState::new(mode != TabTitleMode::Inherit, || {
                strings::editor_inherited_caption(
                    &strings::editor_tab_title_value(
                        inherited.value.mode,
                        &inherited.value.template,
                    ),
                    &inherited.source,
                )
            });
            fields.unit_row(
                FieldId::TabTitle,
                strings::EDITOR_LABEL_TAB_TITLE,
                &state,
                strings::tab_title_mode_label(current).to_owned(),
                move || {
                    fields.choice(
                        FieldId::TabTitle,
                        set_mode_options(fields.form.kind()),
                        Some(&current),
                        on_mode,
                    )
                },
            )
        }
    };
    let mut group = column![text(strings::EDITOR_GROUP_TAB_TITLE), mode_row].spacing(ROW_GAP);
    if mode == TabTitleMode::Template && !fields.unchanged(FieldId::TabTitle) {
        let template = form.choice().template.clone();
        group = group.push(fields.noted_row(
            FieldId::TabTitleTemplate,
            strings::EDITOR_LABEL_TAB_TITLE_TEMPLATE,
            template.clone(),
            &[strings::TAB_TITLE_TEMPLATE_HELP],
            move || {
                fields
                    .input(
                        FieldId::TabTitleTemplate,
                        strings::TAB_TITLE_TEMPLATE_PLACEHOLDER,
                        &template,
                    )
                    .on_input(|value| Message::Edit(Edit::TabTitle(TabTitleEdit::Template(value))))
                    .into()
            },
        ));
        if let Some(error) = form.template_error()
            && !form.choice().template.trim().is_empty()
        {
            group = group.push(
                text(strings::tab_title_template_error(&error))
                    .size(12)
                    .style(text::danger),
            );
        }
    }
    group.into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        FolderId, ProtocolConfig, SessionId, SshSessionConfig, TelnetSessionConfig,
        TerminalSettings,
    };
    use transitus_core::tab_title::TemplateProblem;

    use super::*;
    use crate::dialogs::session_editor::form::{ErrorKind, FieldPolicy, SessionForm};
    use crate::dialogs::session_editor::protocol_tabs::blank_config;
    use crate::dialogs::session_editor::store::References;

    fn session(protocol: ProtocolConfig, tab_title: TabTitle) -> Session {
        Session {
            id: SessionId::random(),
            name: "sw".to_owned(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol,
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings {
                tab_title,
                ..TerminalSettings::default()
            },
            order: None,
        }
    }

    fn protocols() -> Vec<(ProtocolKind, ProtocolConfig)> {
        vec![
            (
                ProtocolKind::Ssh,
                ProtocolConfig::Ssh(SshSessionConfig {
                    host: "h".to_owned(),
                    ..Default::default()
                }),
            ),
            (
                ProtocolKind::Telnet,
                ProtocolConfig::Telnet(TelnetSessionConfig {
                    host: "h".to_owned(),
                    port: Some(23),
                    terminal_type: Some("xterm".to_owned()),
                    credential: None,
                    proxy: None,
                    allow_cleartext_credential: None,
                }),
            ),
            (ProtocolKind::Serial, blank_config(ProtocolKind::Serial)),
            (ProtocolKind::Rdp, blank_config(ProtocolKind::Rdp)),
            (ProtocolKind::Vnc, blank_config(ProtocolKind::Vnc)),
        ]
    }

    fn template(source: &str) -> TabTitle {
        TabTitle {
            mode: TabTitleMode::Template,
            template: source.to_owned(),
        }
    }

    struct Refs(FolderId);

    impl References for Refs {
        fn has_folder(&self, id: FolderId) -> bool {
            id == self.0
        }
        fn has_session(&self, _: SessionId) -> bool {
            false
        }
        fn jump_of(&self, _: SessionId) -> Option<SessionId> {
            None
        }
    }

    #[test]
    fn every_protocol_round_trips_the_choice() {
        for (kind, protocol) in protocols() {
            let stored = session(protocol.clone(), template("{user}@{host}:{port}"));
            let form = SessionForm::from_session(&stored, FieldPolicy::default());
            assert_eq!(
                form.general().tab_title.choice(),
                &stored.terminal.tab_title
            );

            let mut saved = session(protocol, TabTitle::default());
            form.apply_to(&mut saved);

            assert_eq!(
                saved.terminal.tab_title, stored.terminal.tab_title,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn choosing_the_app_setting_stores_no_override() {
        for (kind, protocol) in protocols() {
            let mut stored = session(protocol, TabTitle::default());
            let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
            form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Name)))
                .expect("editable");
            form.apply_to(&mut stored);
            assert_eq!(
                stored.terminal.tab_title.mode,
                TabTitleMode::Name,
                "{kind:?}"
            );

            form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Inherit)))
                .expect("editable");
            form.apply_to(&mut stored);

            assert_eq!(stored.terminal, TerminalSettings::default(), "{kind:?}");
        }
    }

    #[test]
    fn a_remote_desktop_offers_three_modes_and_a_terminal_five() {
        let app = TabTitle::app_default();
        let labels = |kind| -> Vec<String> {
            mode_options(kind, &app)
                .into_iter()
                .map(|choice| choice.label)
                .collect()
        };

        for kind in [ProtocolKind::Rdp, ProtocolKind::Vnc] {
            assert_eq!(
                labels(kind),
                [
                    "App default (Name + host title)",
                    "Session name",
                    "Template"
                ]
            );
        }
        for kind in [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
        ] {
            assert_eq!(
                labels(kind),
                [
                    "App default (Name + host title)",
                    "Session name",
                    "Name + host title",
                    "Host title",
                    "Template"
                ]
            );
        }
    }

    #[test]
    fn the_app_setting_entry_names_the_app_choice() {
        let app = TabTitle {
            mode: TabTitleMode::Host,
            template: String::new(),
        };

        let options = mode_options(ProtocolKind::Ssh, &app);

        assert_eq!(options[0].label, "App default (Host title)");
        let unset = mode_options(ProtocolKind::Ssh, &TabTitle::default());
        assert_eq!(unset[0].label, "App default (Name + host title)");
    }

    #[test]
    fn a_mode_the_protocol_cannot_offer_is_stored_as_the_name() {
        let folder = FolderId::random();
        let mut form = SessionForm::new_session(Some(folder), FieldPolicy::default());
        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Host)))
            .expect("editable");
        form.edit(Edit::Kind(ProtocolKind::Rdp)).expect("kind");

        let record = form.new_session_record();

        assert_eq!(record.terminal.tab_title.mode, TabTitleMode::Name);
    }

    #[test]
    fn an_invalid_template_fails_validation_and_a_valid_one_does_not() {
        let folder = FolderId::random();
        let mut form = SessionForm::new_session(Some(folder), FieldPolicy::default());
        form.edit(Edit::Name("core".to_owned())).expect("name");
        form.edit(Edit::Host("10.0.0.1".to_owned())).expect("host");
        let tab_errors = |form: &SessionForm| -> Vec<_> {
            form.validate(&Refs(folder))
                .into_iter()
                .filter(|error| error.field == FieldId::TabTitleTemplate)
                .collect()
        };
        let set = |form: &mut SessionForm, source: &str| {
            form.edit(Edit::TabTitle(TabTitleEdit::Template(source.to_owned())))
                .expect("editable");
        };

        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Template)))
            .expect("mode");
        let empty = tab_errors(&form);
        assert_eq!(empty.len(), 1);
        assert_eq!(
            empty[0].kind,
            ErrorKind::TabTitleTemplate(TemplateProblem::Empty)
        );

        for (source, problem) in [
            (
                "{vault:00000000-0000-0000-0000-000000000000}",
                TemplateProblem::Unknown,
            ),
            ("{prompt:A}", TemplateProblem::Unknown),
            ("{host", TemplateProblem::Braces),
        ] {
            set(&mut form, source);
            let errors = tab_errors(&form);
            assert_eq!(errors.len(), 1, "{source}");
            assert_eq!(
                errors[0].kind,
                ErrorKind::TabTitleTemplate(problem),
                "{source}"
            );
        }

        set(&mut form, "{user}@{host}:{port}");
        assert!(tab_errors(&form).is_empty());
    }

    #[test]
    fn a_kept_bad_template_is_not_checked_while_another_mode_is_chosen() {
        let folder = FolderId::random();
        let mut form = SessionForm::new_session(Some(folder), FieldPolicy::default());
        form.edit(Edit::TabTitle(TabTitleEdit::Template("{date}".to_owned())))
            .expect("template");
        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Name)))
            .expect("mode");

        assert!(
            form.validate(&Refs(folder))
                .iter()
                .all(|error| error.field != FieldId::TabTitleTemplate)
        );
        assert_eq!(form.general().tab_title.choice().template, "{date}");
    }

    #[test]
    fn the_template_is_kept_while_the_mode_is_name_and_across_unrelated_edits() {
        let (_, protocol) = protocols().remove(0);
        let mut stored = session(protocol, template("{session} ({title})"));
        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());

        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Name)))
            .expect("mode");
        form.edit(Edit::Name("renamed".to_owned())).expect("name");
        form.apply_to(&mut stored);

        assert_eq!(stored.name, "renamed");
        assert_eq!(
            stored.terminal.tab_title,
            TabTitle {
                mode: TabTitleMode::Name,
                template: "{session} ({title})".to_owned(),
            }
        );

        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());
        form.edit(Edit::Host("other".to_owned())).expect("host");
        form.apply_to(&mut stored);
        assert_eq!(stored.terminal.tab_title.template, "{session} ({title})");
    }

    #[test]
    fn a_template_is_capped_at_the_template_limit() {
        let mut form = TabTitleForm::default();

        form.edit(TabTitleEdit::Template("a".repeat(MAX_TEMPLATE_CHARS + 50)));

        assert_eq!(form.choice().template.chars().count(), MAX_TEMPLATE_CHARS);
    }

    fn tab_stops(form: &SessionForm) -> usize {
        use crate::dialogs::keys::harness::Ui;

        let errors = form.validate(&Refs(FolderId::random()));
        let fields = FieldView::new(form, &errors);
        Ui::new(view(&fields, &EditorContext::default()))
            .focusables()
            .len()
    }

    #[test]
    fn the_template_field_shows_only_for_the_template_mode_in_every_protocol() {
        for (kind, _) in protocols() {
            let mut form = SessionForm::new_session(None, FieldPolicy::default());
            form.edit(Edit::Kind(kind)).ok();
            form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Name)))
                .expect("mode");
            assert_eq!(
                tab_stops(&form),
                2,
                "{kind:?}: the mode list and its reset button"
            );

            form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Template)))
                .expect("mode");
            assert_eq!(tab_stops(&form), 3, "{kind:?}: and the template field");

            form.edit(Edit::TabTitle(TabTitleEdit::Template(
                "{vault:x}".to_owned(),
            )))
            .expect("template");
            assert_eq!(tab_stops(&form), 3, "{kind:?}: the error adds no stop");
        }
    }

    #[test]
    fn the_general_tab_of_a_remote_desktop_shows_the_group_too() {
        use crate::dialogs::keys::harness::Ui;
        use crate::dialogs::session_editor::EditorIds;

        for kind in [ProtocolKind::Rdp, ProtocolKind::Vnc] {
            let stops = |mode| {
                let mut form = SessionForm::new_session(None, FieldPolicy::default());
                form.edit(Edit::Kind(kind)).expect("kind");
                form.edit(Edit::TabTitle(TabTitleEdit::Mode(mode)))
                    .expect("mode");
                let fields = FieldView::new(&form, &[]);
                Ui::new(crate::dialogs::session_editor::general::view(
                    &fields,
                    &EditorContext::default(),
                    "",
                    &EditorIds::default(),
                    None,
                ))
                .focusables()
                .len()
            };

            assert_eq!(
                stops(TabTitleMode::Template),
                stops(TabTitleMode::Name) + 1,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn choosing_a_mode_marks_the_form_as_changed() {
        let mut form = SessionForm::new_session(None, FieldPolicy::default());
        assert!(!form.is_dirty());

        form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Host)))
            .expect("mode");

        assert!(form.is_dirty());
    }
}
