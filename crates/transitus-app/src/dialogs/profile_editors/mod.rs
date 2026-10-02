//! The profile editors dialog: create, edit, rename, delete and set the default of the profiles
//! sessions can pick ("use default" or one by name), one tab per profile type.
//!
//! # Layout of the code
//!
//! - [`kind`] is what the shell needs to know about a profile type ([`kind::ProfileKind`]) and
//!   the store it reads and writes, including the delete guard;
//! - [`defaults`] is which profile of each type is the default (a small trait, and a file behind
//!   it until `UserSettings` has the fields; see that module's docs);
//! - [`shell`] is the state and view shared by every type: the list, name, save, delete,
//!   set-as-default and the unsaved-changes prompt, generic over [`shell::ProfileEditor`];
//! - [`color`], [`highlight`], [`keepalive`] and [`ssh_config`] are the per-type editors;
//!   [`color_import`] reads scheme files for [`color`];
//! - this file is the thin iced shell: [`ProfileEditors`] owns the open dialog and draws it as a
//!   modal over the app.
//!
//! # How the app uses it
//!
//! `App::view` draws [`toolbar`] next to the navigation buttons and wraps the whole window with
//! [`ProfileEditors::overlay`]; the dialog's messages come back through
//! `Message::ProfileEditors`. Saving needs no message elsewhere: the stores are the hand-off.
//!
//! # Adding a profile type (as the SSH algorithm profile, 5-15, did)
//!
//! 1. Implement [`kind::ProfileKind`] for the type (`SshConfigProfile` has it, including the
//!    session reference the delete guard follows).
//! 2. Write an editor implementing [`shell::ProfileEditor`] in its own file, declare it here.
//! 3. Add one line to the `profile_types!` list below, and the strings the compiler asks for
//!    (`strings::profile_type_label` matches on [`ProfileType`] without a wildcard).
//!
//! # Not in the dialog
//!
//! The rendering of colors and highlights in sessions (4-2, 3-4, 5-11), which read the defaults
//! chosen here; per-session profile selectors (4-8), which only offer what is stored here.

pub mod color;
pub mod color_import;
pub mod defaults;
pub mod highlight;
pub mod keepalive;
pub mod kind;
pub mod shell;
pub mod ssh_config;

use std::io;
use std::path::{Path, PathBuf};

use iced::Element;
use iced::widget::{button, column, container, row, space, text};

use self::shell::{MessageOf, Outcome, Pane, ShellMessage};
use crate::strings;

/// The dialog's width.
const DIALOG_WIDTH: f32 = 980.0;
const PADDING: f32 = 16.0;

/// Declares the profile types the dialog offers, once: each line is a type's name and its
/// editor. It generates [`ProfileType`], the dialog's [`Message`] with a variant per type, and
/// the dispatch to the open type's [`Shell`].
macro_rules! profile_types {
    ($($variant:ident => $editor:ty),+ $(,)?) => {
        /// A kind of profile the dialog edits.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ProfileType {
            $($variant),+
        }

        impl ProfileType {
            /// Every type, in tab order.
            pub const ALL: &'static [ProfileType] = &[$(ProfileType::$variant),+];
        }

        /// Messages of the profile editors dialog.
        #[derive(Clone, Debug)]
        pub enum Message {
            /// Opens the dialog on a type.
            Open(ProfileType),
            /// A tab was clicked (asks first when the open profile has unsaved changes).
            Switch(ProfileType),
            /// Close the dialog (asks first when the open profile has unsaved changes).
            Close,
            $($variant(MessageOf<$editor>)),+
        }

        impl Message {
            fn is_discard(&self) -> bool {
                match self {
                    $(Message::$variant(message) => matches!(message, ShellMessage::Discard),)+
                    _ => false,
                }
            }
        }

        /// The open type's shell with its stores.
        enum Open {
            $($variant(Box<Pane<$editor>>)),+
        }

        impl Open {
            fn new(ty: ProfileType, data_dir: &Path) -> io::Result<Self> {
                match ty {
                    $(ProfileType::$variant => Ok(Self::$variant(Box::new(Pane::open(data_dir)?))),)+
                }
            }

            fn ty(&self) -> ProfileType {
                match self {
                    $(Self::$variant(_) => ProfileType::$variant,)+
                }
            }

            fn view(&self) -> Element<'_, Message> {
                match self {
                    $(Self::$variant(pane) => pane.shell.view().map(Message::$variant),)+
                }
            }

            /// Applies `message` if it is for this type (a late message of another is dropped).
            fn update(&mut self, message: Message) -> Outcome {
                match (self, message) {
                    $((Self::$variant(pane), Message::$variant(message)) => pane.update(message),)+
                    _ => Outcome::Stay,
                }
            }

            /// Asks to leave, which prompts first when there are unsaved changes.
            fn request_leave(&mut self) -> Outcome {
                match self {
                    $(Self::$variant(pane) => pane.request_leave(),)+
                }
            }
        }
    };
}

profile_types! {
    Color => color::ColorEditor,
    Highlight => highlight::HighlightEditor,
    Keepalive => keepalive::KeepaliveEditor,
    SshConfig => ssh_config::SshConfigEditor,
}

enum State {
    Ready(Open),
    Failed(String),
}

struct Dialog {
    state: State,
    /// The tab the user clicked while the open profile had unsaved changes; opened when they
    /// choose to discard.
    pending_switch: Option<ProfileType>,
}

/// Owns the profile editors dialog, if one is open.
#[derive(Default)]
pub struct ProfileEditors {
    data_dir: Option<PathBuf>,
    dialog: Option<Dialog>,
}

impl ProfileEditors {
    /// Tells the dialog where the stores are; until then opening it shows an error.
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    fn open_type(&self, ty: ProfileType) -> State {
        let Some(dir) = self.data_dir.as_deref() else {
            return State::Failed(strings::PROFILES_STORE_UNAVAILABLE.to_owned());
        };
        match Open::new(ty, dir) {
            Ok(open) => State::Ready(open),
            Err(reason) => State::Failed(strings::profile_store_unavailable(&reason.to_string())),
        }
    }

    pub fn update(&mut self, message: Message) {
        match message {
            Message::Open(ty) => {
                self.dialog = Some(Dialog {
                    state: self.open_type(ty),
                    pending_switch: None,
                });
            }
            Message::Switch(ty) => {
                if let Some(Dialog {
                    state: State::Ready(open),
                    ..
                }) = &self.dialog
                    && open.ty() == ty
                {
                    return;
                }
                self.leave(Some(ty));
            }
            Message::Close => self.leave(None),
            message => self.forward(message),
        }
    }

    /// Asks the open shell to leave; when it does, opens `switch_to` or closes the dialog.
    fn leave(&mut self, switch_to: Option<ProfileType>) {
        let outcome = match self.dialog.as_mut() {
            Some(Dialog {
                state: State::Ready(open),
                pending_switch,
            }) => {
                *pending_switch = switch_to;
                open.request_leave()
            }
            // Nothing to lose while failed or not open.
            _ => Outcome::Leave,
        };
        if outcome == Outcome::Leave {
            self.finish_leave(switch_to);
        }
    }

    fn finish_leave(&mut self, switch_to: Option<ProfileType>) {
        self.dialog = switch_to.map(|ty| Dialog {
            state: self.open_type(ty),
            pending_switch: None,
        });
    }

    /// Hands a per-type message to the open shell.
    fn forward(&mut self, message: Message) {
        let keeps_pending = message.is_discard();
        let Some(Dialog {
            state: State::Ready(open),
            pending_switch,
        }) = self.dialog.as_mut()
        else {
            return;
        };
        if !keeps_pending {
            // Any other answer (keep editing, another list click) drops the tab switch.
            *pending_switch = None;
        }
        let switch_to = *pending_switch;
        if open.update(message) == Outcome::Leave {
            self.finish_leave(switch_to);
        }
    }

    /// Draws the dialog over `base` when one is open, otherwise `base` alone.
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Element<'a, M> {
        match &self.dialog {
            Some(dialog) => super::modal(base, dialog.view().map(wrap)),
            None => base,
        }
    }

    #[cfg(test)]
    fn open(&self) -> Option<&Open> {
        match &self.dialog.as_ref()?.state {
            State::Ready(open) => Some(open),
            State::Failed(_) => None,
        }
    }

    /// Whether the dialog is open (a modal over the main window).
    pub fn is_open(&self) -> bool {
        self.dialog.is_some()
    }
}

impl Dialog {
    fn view(&self) -> Element<'_, Message> {
        let (tabs, body): (Element<'_, Message>, Element<'_, Message>) = match &self.state {
            State::Ready(open) => {
                let current = open.ty();
                let tabs = row(ProfileType::ALL.iter().map(|ty| {
                    button(text(strings::profile_type_label(*ty)))
                        .on_press(Message::Switch(*ty))
                        .style(if *ty == current {
                            button::primary
                        } else {
                            button::secondary
                        })
                        .into()
                }))
                .spacing(6);
                (tabs.into(), open.view())
            }
            State::Failed(reason) => (
                space::horizontal().into(),
                text(reason).style(text::danger).into(),
            ),
        };
        container(
            column![
                text(strings::PROFILES_TITLE).size(20),
                tabs,
                body,
                row![
                    space::horizontal(),
                    button(text(strings::EDITOR_CLOSE))
                        .on_press(Message::Close)
                        .style(button::secondary),
                ],
            ]
            .spacing(12),
        )
        .padding(PADDING)
        .width(DIALOG_WIDTH)
        .style(container::rounded_box)
        .into()
    }
}

/// The toolbar button that opens the dialog.
pub fn toolbar<'a>() -> Element<'a, Message> {
    container(button(text(strings::PROFILES_TOOLBAR)).on_press(Message::Open(ProfileType::Color)))
        .padding(6)
        .into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{ColorProfile, HighlightProfile, KeepaliveProfile};

    use super::color::{self as color_editor, Slot};
    use super::defaults::{DefaultProfiles, FileDefaults};
    use super::kind::ProfileStore;
    use super::*;

    fn dialog(dir: &tempfile::TempDir) -> ProfileEditors {
        let mut editors = ProfileEditors::default();
        editors.set_data_dir(dir.path());
        editors
    }

    fn color_shell(editors: &ProfileEditors) -> &shell::Shell<color::ColorEditor> {
        match editors.open() {
            Some(Open::Color(pane)) => &pane.shell,
            _ => panic!("the color tab is not open"),
        }
    }

    fn send_color(editors: &mut ProfileEditors, message: MessageOf<color::ColorEditor>) {
        editors.update(Message::Color(message));
    }

    #[test]
    fn a_color_profile_is_created_edited_saved_and_persisted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.update(Message::Open(ProfileType::Color));

        send_color(&mut editors, ShellMessage::New);
        send_color(&mut editors, ShellMessage::Name("Solarized".to_owned()));
        send_color(
            &mut editors,
            ShellMessage::Edit(color_editor::Edit::Hex(Slot::Ansi(1), "#dc322f".to_owned())),
        );
        // The preview shows the edit before the profile is saved.
        let editor = color_shell(&editors).editor().expect("open profile");
        assert_eq!(editor.preview_color(Slot::Ansi(1)).r, 0xdc);
        assert!(color_shell(&editors).entries().is_empty(), "not saved yet");
        send_color(&mut editors, ShellMessage::Save);

        let store = ProfileStore::<ColorProfile>::open(dir.path()).expect("open");
        let listed = store.list().expect("list");
        assert_eq!(listed.len(), 1);
        let stored = store.load(listed[0].id).expect("stored");
        assert_eq!(stored.name, "Solarized");
        assert_eq!(stored.palette[1].r, 0xdc);
    }

    #[test]
    fn set_as_default_is_read_back_from_the_defaults_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.update(Message::Open(ProfileType::Keepalive));
        editors.update(Message::Keepalive(ShellMessage::New));
        editors.update(Message::Keepalive(ShellMessage::Save));
        editors.update(Message::Keepalive(ShellMessage::ToggleDefault));

        let store = ProfileStore::<KeepaliveProfile>::open(dir.path()).expect("open");
        let id = store.list().expect("list")[0].id;
        let defaults = FileDefaults::open(dir.path()).expect("defaults");
        assert_eq!(defaults.default_id::<KeepaliveProfile>(), Some(id));
        assert_eq!(defaults.default_id::<ColorProfile>(), None);
    }

    #[test]
    fn a_highlight_profile_with_a_bad_rule_is_not_saved_and_the_dialog_stays_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.update(Message::Open(ProfileType::Highlight));
        editors.update(Message::Highlight(ShellMessage::New));
        editors.update(Message::Highlight(ShellMessage::Edit(
            highlight::Edit::AddRule,
        )));
        editors.update(Message::Highlight(ShellMessage::Edit(
            highlight::Edit::Pattern(0, "(oops".to_owned()),
        )));

        editors.update(Message::Highlight(ShellMessage::Save));

        assert!(editors.is_open());
        let store = ProfileStore::<HighlightProfile>::open(dir.path()).expect("open");
        assert!(store.list().expect("list").is_empty());
        let Some(Open::Highlight(pane)) = editors.open() else {
            panic!("highlight tab");
        };
        assert!(!pane.shell.problems().is_empty());
    }

    #[test]
    fn switching_tabs_with_unsaved_changes_asks_and_only_a_discard_switches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        editors.update(Message::Switch(ProfileType::Keepalive));
        assert!(
            matches!(editors.open(), Some(Open::Color(_))),
            "still on color"
        );
        assert!(color_shell(&editors).is_confirming_discard());

        send_color(&mut editors, ShellMessage::KeepEditing);
        assert!(!color_shell(&editors).is_confirming_discard());

        // Asking again and discarding switches.
        editors.update(Message::Switch(ProfileType::Keepalive));
        send_color(&mut editors, ShellMessage::Discard);
        assert!(matches!(editors.open(), Some(Open::Keepalive(_))));
    }

    #[test]
    fn a_dropped_tab_switch_does_not_come_back_on_a_later_close() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        editors.update(Message::Switch(ProfileType::Highlight));
        send_color(&mut editors, ShellMessage::KeepEditing);

        editors.update(Message::Close);
        send_color(&mut editors, ShellMessage::Discard);

        assert!(
            !editors.is_open(),
            "closed, not switched to the highlight tab"
        );
    }

    #[test]
    fn closing_a_clean_dialog_closes_and_a_dirty_one_asks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.update(Message::Open(ProfileType::Color));
        editors.update(Message::Close);
        assert!(!editors.is_open());

        editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        editors.update(Message::Close);
        assert!(editors.is_open());
        send_color(&mut editors, ShellMessage::Discard);
        assert!(!editors.is_open());
    }

    #[test]
    fn switching_to_the_open_tab_does_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        editors.update(Message::Switch(ProfileType::Color));

        assert!(!color_shell(&editors).is_confirming_discard());
        assert!(color_shell(&editors).is_new());
    }

    #[test]
    fn without_a_data_dir_the_dialog_reports_the_store_as_unavailable_and_closes() {
        let mut editors = ProfileEditors::default();

        editors.update(Message::Open(ProfileType::Color));
        assert!(editors.is_open());
        assert!(editors.open().is_none());
        drop(editors.dialog.as_ref().expect("open").view());

        editors.update(Message::Close);
        assert!(!editors.is_open());
    }

    #[test]
    fn every_type_opens_and_builds_its_view() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        for ty in ProfileType::ALL {
            editors.update(Message::Open(*ty));
            let dialog = editors.dialog.as_ref().expect("open");
            drop(dialog.view());
        }
        drop(toolbar());
    }

    #[test]
    fn a_message_for_another_type_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.update(Message::Open(ProfileType::Color));

        editors.update(Message::Keepalive(ShellMessage::New));

        assert!(!color_shell(&editors).is_new());
    }
}
