//! The button bar tab: bars are created, renamed, duplicated, deleted and made the default here;
//! their buttons are listed but not edited yet.
//!
//! The shell owns the name, the list, "Duplicate", delete and "Set as default" (the default bar
//! and the sessions' overrides live in the bar assignments, see `kind::BarUsage` and
//! `defaults::BarDefaults`). What is left for this editor is the read-only summary of the
//! buttons, which a save writes back unchanged.

use std::convert::Infallible;

use iced::Element;
use iced::widget::{column, text};
use transitus_core::button_bar::ButtonAction;
use transitus_core::model::{Button, ButtonBar};

use super::shell::ProfileEditor;
use crate::strings;
use crate::theme::secondary_text;

/// The draft of a bar: its buttons, shown as they are.
pub struct ButtonBarEditor {
    buttons: Vec<Button>,
}

impl ProfileEditor for ButtonBarEditor {
    type Profile = ButtonBar;
    /// Nothing in the view changes the draft.
    type Edit = Infallible;

    fn new_profile_name() -> &'static str {
        strings::BAR_NEW_NAME
    }

    fn open(profile: &ButtonBar) -> Self {
        Self {
            buttons: profile.buttons.clone(),
        }
    }

    fn edit(&mut self, edit: Infallible) {
        match edit {}
    }

    fn build(&self, base: &ButtonBar) -> Result<ButtonBar, Vec<String>> {
        Ok(base.clone())
    }

    fn is_dirty(&self) -> bool {
        false
    }

    fn mark_saved(&mut self, saved: &ButtonBar) {
        self.buttons.clone_from(&saved.buttons);
    }

    fn view(&self) -> Element<'_, Infallible> {
        let mut list = column![text(strings::BAR_BUTTONS_HEADING)].spacing(4);
        if self.buttons.is_empty() {
            list = list.push(text(strings::BUTTON_BARS_EMPTY_BAR).style(secondary_text));
        }
        for button in &self.buttons {
            let kind = match button.action {
                ButtonAction::SendString(_) => strings::BAR_ACTION_SENDS_TEXT,
                ButtonAction::RunScriptHook(_) => strings::BAR_ACTION_RUNS_SCRIPT,
            };
            list = list.push(text(strings::bar_button_summary(&button.label, kind)));
        }
        list.push(text(strings::BAR_BUTTONS_READ_ONLY).style(secondary_text))
            .into()
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::button_bar::{EscapedString, ScriptHookId};

    use super::super::kind::ProfileKind;
    use super::*;

    fn sample() -> ButtonBar {
        let mut bar = ButtonBar::blank("Ops".to_owned());
        bar.buttons = vec![
            Button {
                label: "Version".to_owned(),
                action: ButtonAction::SendString(
                    EscapedString::parse("show version\\r").expect("parse"),
                ),
            },
            Button {
                label: "Backup".to_owned(),
                action: ButtonAction::RunScriptHook(ScriptHookId("backup.lua".to_owned())),
            },
        ];
        bar
    }

    #[test]
    fn a_save_keeps_the_buttons_of_the_bar() {
        let bar = sample();
        let editor = ButtonBarEditor::open(&bar);

        assert!(!editor.is_dirty());
        assert_eq!(editor.build(&bar).expect("build"), bar);
    }

    #[test]
    fn the_view_builds_for_a_bar_with_and_without_buttons() {
        drop(ButtonBarEditor::open(&sample()).view());
        drop(ButtonBarEditor::open(&ButtonBar::blank("Empty".to_owned())).view());
    }

    mod through_the_dialog_shell {
        use transitus_core::button_bar::BarAssignments;
        use transitus_core::model::{
            ButtonBarId, FolderId, ProtocolConfig, Session, SessionId, SshSessionConfig,
            TerminalSettings,
        };
        use transitus_core::storage::{SingletonStore, TypedStore};

        use super::super::super::kind::{DeleteError, ProfileStore};
        use super::super::super::shell::{Env, Notice, Outcome, Shell, ShellMessage};
        use super::*;

        type Msg = ShellMessage<ButtonBarId, Infallible>;

        struct Fixture {
            dir: tempfile::TempDir,
            env: Env<ButtonBar>,
            shell: Shell<ButtonBarEditor>,
        }

        fn fixture() -> Fixture {
            let dir = tempfile::tempdir().expect("tempdir");
            let env = Env::open(dir.path()).expect("env");
            let shell = Shell::open(&env);
            Fixture { dir, env, shell }
        }

        impl Fixture {
            fn send(&mut self, message: Msg) -> Outcome {
                self.shell.update(message, &mut self.env)
            }

            fn stored(&self) -> Vec<ButtonBar> {
                let store = ProfileStore::<ButtonBar>::open(self.dir.path()).expect("open");
                store
                    .list()
                    .expect("list")
                    .into_iter()
                    .map(|entry| store.load(entry.id).expect("stored"))
                    .collect()
            }

            fn assignments_store(&self) -> SingletonStore<BarAssignments> {
                SingletonStore::open(self.dir.path(), BarAssignments::FILE_NAME, 3)
                    .expect("assignments")
            }

            fn assignments(&self) -> BarAssignments {
                self.assignments_store()
                    .load()
                    .map(|loaded| loaded.into_value())
                    .unwrap_or_else(|_| BarAssignments::new())
            }

            /// Saves a bar with `name` through the shell and returns it.
            fn create(&mut self, name: &str) -> ButtonBar {
                self.send(ShellMessage::New);
                self.send(ShellMessage::Name(name.to_owned()));
                self.send(ShellMessage::Save);
                self.stored()
                    .into_iter()
                    .find(|bar| bar.name == name)
                    .expect("created")
            }

            fn session(&self, name: &str) -> SessionId {
                let session = Session {
                    id: SessionId::random(),
                    name: name.to_owned(),
                    folder: FolderId::random(),
                    tags: Vec::new(),
                    protocol: ProtocolConfig::Ssh(SshSessionConfig::default()),
                    schema_version: Session::SCHEMA_VERSION,
                    terminal: TerminalSettings::default(),
                    order: None,
                };
                TypedStore::<Session>::open(self.dir.path(), 3)
                    .expect("sessions")
                    .save(&session)
                    .expect("save session");
                session.id
            }

            fn assign(&self, edit: impl FnOnce(&mut BarAssignments)) {
                let mut assignments = self.assignments();
                edit(&mut assignments);
                self.assignments_store()
                    .save(&assignments)
                    .expect("save assignments");
            }
        }

        #[test]
        fn a_bar_is_created_renamed_and_persisted() {
            let mut f = fixture();

            let bar = f.create("Ops");
            assert!(bar.buttons.is_empty());
            f.send(ShellMessage::Select(bar.id));
            f.send(ShellMessage::Name("Operations".to_owned()));
            f.send(ShellMessage::Save);

            let stored = f.stored();
            assert_eq!(stored.len(), 1, "renamed, not added");
            assert_eq!(stored[0].id, bar.id);
            assert_eq!(stored[0].name, "Operations");
        }

        #[test]
        fn a_new_bar_has_a_name_that_saves_as_it_is() {
            let mut f = fixture();
            f.send(ShellMessage::New);
            assert_eq!(f.shell.name(), Some(strings::BAR_NEW_NAME));

            f.send(ShellMessage::Save);

            assert_eq!(f.stored().len(), 1);
            assert!(f.shell.problems().is_empty());
        }

        #[test]
        fn a_duplicate_is_an_unsaved_copy_with_a_fresh_id_and_the_same_buttons() {
            let mut f = fixture();
            let mut original = sample();
            original.name = "Ops".to_owned();
            ProfileStore::<ButtonBar>::open(f.dir.path())
                .expect("open")
                .save(&original)
                .expect("save");
            f.shell = Shell::open(&f.env);
            f.send(ShellMessage::Select(original.id));

            f.send(ShellMessage::Duplicate);

            assert!(f.shell.is_new(), "not stored until saved");
            assert_eq!(f.shell.name(), Some("Ops copy"));
            assert_eq!(f.stored().len(), 1);
            f.send(ShellMessage::Save);
            let mut stored = f.stored();
            stored.sort_by_key(|bar| bar.name.clone());
            assert_eq!(stored.len(), 2);
            assert_eq!(stored[1].name, "Ops copy");
            assert_ne!(stored[1].id, original.id);
            assert_eq!(stored[1].buttons, original.buttons);
            assert_eq!(stored[0], original, "the original is untouched");
        }

        #[test]
        fn a_second_duplicate_gets_a_number_instead_of_a_taken_name() {
            let mut f = fixture();
            let bar = f.create("Ops");
            f.send(ShellMessage::Select(bar.id));
            f.send(ShellMessage::Duplicate);
            f.send(ShellMessage::Save);
            f.send(ShellMessage::Select(bar.id));

            f.send(ShellMessage::Duplicate);

            assert_eq!(f.shell.name(), Some("Ops copy 2"));
        }

        #[test]
        fn duplicating_with_unsaved_changes_asks_first_and_a_new_bar_cannot_be_duplicated() {
            let mut f = fixture();
            let bar = f.create("Ops");
            f.send(ShellMessage::Select(bar.id));
            f.send(ShellMessage::Name("Edited".to_owned()));

            f.send(ShellMessage::Duplicate);
            assert!(f.shell.is_confirming_discard());
            assert!(!f.shell.is_new());

            f.send(ShellMessage::Discard);
            assert!(f.shell.is_new());
            assert_eq!(
                f.shell.name(),
                Some("Ops copy"),
                "copied from what is stored"
            );

            f.send(ShellMessage::Duplicate);
            assert_eq!(
                f.shell.name(),
                Some("Ops copy"),
                "a draft is not duplicated"
            );
        }

        #[test]
        fn set_as_default_writes_the_assignments_and_keeps_the_overrides() {
            let mut f = fixture();
            let (ops, lab) = (f.create("Ops"), f.create("Lab"));
            let session = f.session("web");
            f.assign(|a| a.set_override(session, lab.id));
            f.send(ShellMessage::Select(ops.id));

            f.send(ShellMessage::ToggleDefault);

            assert_eq!(f.shell.default_id(), Some(ops.id));
            let saved = f.assignments();
            assert_eq!(saved.default_bar, Some(ops.id));
            assert_eq!(saved.bar_for(Some(session)), Some(lab.id), "override kept");

            f.send(ShellMessage::ToggleDefault);

            assert_eq!(f.assignments().default_bar, None);
            assert_eq!(f.assignments().bar_for(Some(session)), Some(lab.id));
        }

        #[test]
        fn a_default_set_elsewhere_is_shown_when_the_dialog_opens() {
            let mut f = fixture();
            let bar = f.create("Ops");
            f.assign(|a| a.default_bar = Some(bar.id));

            let shell = Shell::<ButtonBarEditor>::open(&f.env);

            assert_eq!(shell.default_id(), Some(bar.id));
        }

        #[test]
        fn deleting_a_bar_no_session_uses_clears_the_default_and_stale_overrides() {
            let mut f = fixture();
            let (ops, lab) = (f.create("Ops"), f.create("Lab"));
            let gone = SessionId::random();
            let kept = f.session("kept");
            f.assign(|a| {
                a.default_bar = Some(ops.id);
                a.set_override(gone, ops.id);
                a.set_override(kept, lab.id);
            });
            f.send(ShellMessage::Select(ops.id));

            f.send(ShellMessage::Delete);
            assert_eq!(
                f.shell.delete_question().map(|(users, _)| users.len()),
                Some(0),
                "an override of a session that no longer exists is not a user"
            );
            f.send(ShellMessage::ConfirmDelete);

            assert_eq!(f.stored().len(), 1);
            let saved = f.assignments();
            assert_eq!(saved.default_bar, None, "the default moves to none");
            assert_eq!(
                saved.bar_for(Some(gone)),
                None,
                "the stale override is gone"
            );
            assert_eq!(saved.bar_for(Some(kept)), Some(lab.id), "others are kept");
            assert_eq!(f.shell.notice(), Some(&Notice::Deleted));
        }

        #[test]
        fn a_bar_that_sessions_use_names_them_and_is_deleted_only_after_a_choice() {
            let mut f = fixture();
            let (ops, lab) = (f.create("Ops"), f.create("Lab"));
            let (web, db) = (f.session("web"), f.session("db"));
            f.assign(|a| {
                a.set_override(web, ops.id);
                a.set_override(db, ops.id);
            });
            f.send(ShellMessage::Select(ops.id));

            f.send(ShellMessage::Delete);
            let (users, choice) = f.shell.delete_question().expect("asked");
            let names: Vec<&str> = users.iter().map(|user| user.name.as_str()).collect();
            assert_eq!(names, ["db", "web"]);
            assert_eq!(choice, None);

            f.send(ShellMessage::ConfirmDelete);
            assert_eq!(f.stored().len(), 2, "blocked until the sessions get a bar");

            f.send(ShellMessage::Replacement(None));
            f.send(ShellMessage::ConfirmDelete);

            assert_eq!(f.stored(), vec![lab]);
            assert!(f.assignments().overrides.is_empty(), "back to the default");
        }

        #[test]
        fn the_sessions_of_a_deleted_bar_can_get_another_bar() {
            let mut f = fixture();
            let (ops, lab) = (f.create("Ops"), f.create("Lab"));
            let web = f.session("web");
            f.assign(|a| a.set_override(web, ops.id));
            f.send(ShellMessage::Select(ops.id));
            f.send(ShellMessage::Delete);

            f.send(ShellMessage::Replacement(Some(lab.id)));
            f.send(ShellMessage::ConfirmDelete);

            assert_eq!(f.assignments().bar_for(Some(web)), Some(lab.id));
            assert_eq!(f.stored().len(), 1);
        }

        #[test]
        fn a_replacement_that_is_gone_stops_the_delete_and_changes_nothing() {
            let f = fixture();
            let store = ProfileStore::<ButtonBar>::open(f.dir.path()).expect("open");
            let (ops, lab) = (
                ButtonBar::blank("Ops".to_owned()),
                ButtonBar::blank("Lab".to_owned()),
            );
            store.save(&ops).expect("save");
            let web = f.session("web");
            f.assign(|a| a.set_override(web, ops.id));

            let result = store.delete(ops.id, Some(Some(lab.id)));

            assert_eq!(result, Err(DeleteError::ReplacementInvalid));
            assert_eq!(f.assignments().bar_for(Some(web)), Some(ops.id));
            assert_eq!(store.list().expect("list").len(), 1);
        }
    }
}
