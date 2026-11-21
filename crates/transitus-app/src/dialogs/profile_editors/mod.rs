//! The profile editors dialog: create, edit, rename, delete and set the default of the profiles
//! sessions can pick ("use default" or one by name), one tab per profile type.
//!
//! # Layout of the code
//!
//! - [`kind`] and [`defaults`] re-export `transitus_core::profiles`, where the profile types
//!   ([`kind::ProfileKind`]), their store with the delete guard and the default of each type
//!   live, so the automation API works on the same code;
//! - [`shell`] is the state and view shared by every type: the list, name, save, delete,
//!   set-as-default and the unsaved-changes prompt, generic over [`shell::ProfileEditor`];
//! - [`color`], [`highlight`], [`keepalive`], [`ssh_config`] and [`button_bar`] are the per-type
//!   editors; [`color_import`] reads scheme files for [`color`];
//! - [`protocol`] is the Protocols tab: a protocol selector over one shell per protocol profile
//!   kind, whose editor is the session editor's form in profile mode;
//! - this file is the thin iced shell: [`ProfileEditors`] owns the open editors and draws them as
//!   the content of the window the app opens for them; each tab is a [`shell::TabPane`].
//!
//! # How the app uses it
//!
//! `App::view` draws [`toolbar`] next to the navigation buttons. The editors are a window of
//! their own (`child_window::ChildKind::Profiles`, at most one) that [`ProfileEditors::view`]
//! fills; their messages come back through `Message::ProfileEditors`. The app opens the window
//! on [`Message::Open`] or [`Message::Show`] and closes it once [`ProfileEditors::is_open`] is
//! false; the window's close button sends [`Message::Close`], which asks first when the open
//! profile has unsaved changes. Saving needs no message elsewhere: the stores are the hand-off,
//! except that the app asks [`ProfileEditors::take_changes`] after each message to apply the
//! profiles again to the open tabs.
//! Just before it sends `Message::Open`, the app gives the editors the names of the script
//! library ([`ProfileEditors::refresh_scripts`]), which the button bar editor checks hooks
//! against, and the vault's credential names ([`ProfileEditors::refresh_credentials`]) it offers
//! in a picker; it repeats both while the editors are open (when their window gains focus, and
//! on a vault state change for the credentials). With them it hands over the session fields the
//! administrator locks ([`ProfileEditors::set_field_policy`]), which the protocol profile forms
//! follow. [`ProfileEditors::take_changes`] reports that a color or highlight profile or a
//! protocol profile or default was saved, deleted or made the default.
//!
//! # Keyboard
//!
//! The editors follow the contract in `dialogs`: the open type's tab is focused when they open,
//! Tab walks the tabs, the list, the fields and the buttons and stays inside the window, Escape
//! closes (asking first when the open profile has unsaved changes, and answering that question
//! or the delete question with "keep editing"), and Enter saves the open profile. Enter never
//! discards, deletes or says yes to a question. The questions (discard, delete, and on the
//! Protocols tab the save confirmation and the cleartext opt-in) are `dialogs::popup` popups
//! over the window, with their safe answer focused first.
//!
//! # Adding a profile type (as the SSH algorithm profile, a new profile type, did)
//!
//! 1. Implement [`kind::ProfileKind`] for the type in `transitus_core::profiles` (`SshConfigProfile`
//!    has it, including the session reference the delete guard follows).
//! 2. Write an editor implementing [`shell::ProfileEditor`] in its own file, declare it here.
//! 3. Add one line `Type => Pane<editor>` to the `profile_types!` list below, and the strings the
//!    compiler asks for (`strings::profile_type_label` matches on [`ProfileType`] without a
//!    wildcard).
//!
//! # Not in the editors
//!
//! The rendering of colors and highlights in sessions, which read the defaults
//! chosen here; per-session profile selectors, which only offer what is stored here.

pub mod button_bar;
pub mod color;
pub mod color_import;
pub mod defaults;
pub mod highlight;
pub mod keepalive;
pub mod kind;
pub mod protocol;
pub mod send_options;
pub mod shell;
pub mod ssh_config;

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iced::advanced::widget::Id;
use iced::widget::{column, container, text};
use iced::{Element, Length, Task, window};
use transitus_core::model::ButtonBarId;

pub use self::protocol::ProtocolChange;
use self::shell::{Outcome, Pane, PaneOffers, TabPane};
use super::ModalKeys;
use super::popup::{self, Popup};
use super::session_editor::{FieldPolicy, ScriptOffer};
use crate::automation::parameters::ScriptParams;
use crate::import_export::picker::{FilePicker, NativePicker};
use crate::layout;
use crate::session_lock::CredentialName;
use crate::strings;
use crate::widgets::icon::Icon;
use crate::widgets::tab_strip::{tab_pane, tab_strip};
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

const PADDING: f32 = 16.0;

/// The tab button of the open type: focused when the editors open (it is the first control).
const TAB_ID: &str = "profile-editors-tab";
/// The Close button of editors that failed to open: their only control, focused on open.
const CLOSE_ID: &str = "profile-editors-close";
/// The row holding Close, at the bottom edge of the window.
const FOOTER_ID: &str = "profile-editors-footer";
/// The toolbar button that opens the editors.
const TOOLBAR_ID: &str = "toolbar-profile-editors";

/// Declares the profile types the dialog offers, once: each line is a type's name and its
/// [`TabPane`] (a [`Pane`] over the type's editor, or a pane over several kinds). It generates
/// [`ProfileType`], the dialog's [`Message`] with a variant per type, and the dispatch to the
/// open type's pane.
macro_rules! profile_types {
    ($($variant:ident => $pane:ty),+ $(,)?) => {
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
            /// Opens the editors on a type.
            Open(ProfileType),
            /// Opens the editors on the color type unless they are open (the toolbar button
            /// and its chord, which must not drop what is being edited).
            Show,
            /// A tab was clicked (asks first when the open profile has unsaved changes).
            Switch(ProfileType),
            /// Close the editors (asks first when the open profile has unsaved changes).
            Close,
            /// Opens the editors on the button bar tab with that bar selected. Over another tab
            /// with unsaved changes it asks first, and a discard then shows the tab and the bar.
            EditBar(ButtonBarId),
            $($variant(<$pane as TabPane>::Message)),+
        }

        impl Message {
            fn is_discard(&self) -> bool {
                match self {
                    $(Message::$variant(message) => <$pane as TabPane>::is_discard(message),)+
                    _ => false,
                }
            }
        }

        /// The open type's pane with its stores.
        enum Open {
            $($variant(Box<$pane>)),+
        }

        impl Open {
            fn new(ty: ProfileType, data_dir: &Path, offers: &PaneOffers) -> io::Result<Self> {
                match ty {
                    $(ProfileType::$variant => Ok(Self::$variant(Box::new(
                        <$pane as TabPane>::open(data_dir, offers)?,
                    ))),)+
                }
            }

            /// Hands the open editor the library's scripts again.
            fn set_scripts(&mut self, scripts: &Option<Arc<[String]>>) {
                match self {
                    $(Self::$variant(pane) => TabPane::set_scripts(pane.as_mut(), scripts.clone()),)+
                }
            }

            /// Hands the open editor the scripts a profile may name without their being listed.
            fn set_hidden_scripts(&mut self, hidden: &Arc<[String]>) {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::set_hidden_scripts(pane.as_mut(), Arc::clone(hidden));
                    })+
                }
            }

            /// Hands the open editor the parameters the library scripts declare again.
            fn set_script_params(&mut self, params: &Arc<ScriptParams>) {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::set_script_params(pane.as_mut(), Arc::clone(params));
                    })+
                }
            }

            /// Hands the open editor the vault's credentials again.
            fn set_credentials(&mut self, credentials: &Arc<[CredentialName]>) {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::set_credentials(pane.as_mut(), Arc::clone(credentials));
                    })+
                }
            }

            /// The control the open editor wants focused after the last edit, once.
            fn take_focus(&mut self) -> Option<Id> {
                match self {
                    $(Self::$variant(pane) => TabPane::take_focus(pane.as_mut()),)+
                }
            }

            /// Runs the work the last message asked for: shows the file dialog the open editor
            /// asked for and maps its answer to the edit the editor named, or reads off the UI
            /// thread.
            fn task(&mut self, picker: &dyn FilePicker, parent: Option<window::Id>) -> Task<Message> {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::task(pane.as_mut(), picker, parent).map(Message::$variant)
                    })+
                }
            }

            /// Whether the open type's stores changed since the last call.
            fn take_stored_change(&mut self) -> bool {
                match self {
                    $(Self::$variant(pane) => TabPane::take_stored_change(pane.as_mut()),)+
                }
            }

            /// The profile list's share of the window once a resize finished, once.
            fn take_list_split(&mut self) -> Option<f32> {
                match self {
                    $(Self::$variant(pane) => TabPane::take_list_split(pane.as_mut()),)+
                }
            }

            fn ty(&self) -> ProfileType {
                match self {
                    $(Self::$variant(_) => ProfileType::$variant,)+
                }
            }

            fn view(&self) -> Element<'_, Message> {
                match self {
                    $(Self::$variant(pane) => TabPane::view(pane.as_ref()).map(Message::$variant),)+
                }
            }

            /// The open question, if any.
            fn question(&self) -> Option<Popup<'_, Message>> {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::question(pane.as_ref()).map(|popup| popup.map(Message::$variant))
                    })+
                }
            }

            /// Applies `message` if it is for this type (a late message of another is dropped).
            fn update(&mut self, message: Message) -> Outcome {
                match (self, message) {
                    $((Self::$variant(pane), Message::$variant(message)) => {
                        TabPane::update(pane.as_mut(), message)
                    })+
                    _ => Outcome::Stay,
                }
            }

            /// Asks to leave, which prompts first when there are unsaved changes.
            fn request_leave(&mut self) -> Outcome {
                match self {
                    $(Self::$variant(pane) => TabPane::request_leave(pane.as_mut()),)+
                }
            }

            /// Whether the open profile has changes that are not saved.
            fn is_dirty(&self) -> bool {
                match self {
                    $(Self::$variant(pane) => TabPane::is_dirty(pane.as_ref()),)+
                }
            }

            /// Whether a question is waiting.
            fn is_confirming(&self) -> bool {
                match self {
                    $(Self::$variant(pane) => TabPane::is_confirming(pane.as_ref()),)+
                }
            }

            /// What Escape sends: the safe answer to an open question, otherwise close.
            fn escape(&self) -> Message {
                match self {
                    $(Self::$variant(pane) => TabPane::escape_message(pane.as_ref())
                        .map_or(Message::Close, Message::$variant),)+
                }
            }

            /// What Enter sends when no control took it (see `Shell::default_message`).
            fn default_action(&self) -> Option<Message> {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::default_message(pane.as_ref()).map(Message::$variant)
                    })+
                }
            }
        }
    };
}

profile_types! {
    Color => Pane<color::ColorEditor>,
    Highlight => Pane<highlight::HighlightEditor>,
    Keepalive => Pane<keepalive::KeepaliveEditor>,
    SshConfig => Pane<ssh_config::SshConfigEditor>,
    ButtonBar => Pane<button_bar::ButtonBarEditor>,
    Protocols => protocol::ProtocolPane,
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
    /// The button bar to select once `pending_switch` opens its tab.
    pending_bar: Option<ButtonBarId>,
}

/// Owns the profile editors, if they are open.
pub struct ProfileEditors {
    data_dir: Option<PathBuf>,
    /// The names of the library scripts a button can run, as of the last
    /// [`Self::refresh_scripts`]; `None` while the library cannot be read.
    scripts: Option<Arc<[String]>>,
    /// The scripts a button may run although the pickers do not list them, as of the last
    /// [`Self::refresh_hidden_scripts`].
    hidden_scripts: Arc<[String]>,
    /// The parameters those scripts declare, as of the last [`Self::refresh_script_params`].
    script_params: Arc<ScriptParams>,
    /// The scripts whose parameters get defaults per session or protocol profile.
    scoped_scripts: Option<ScriptOffer>,
    /// The vault's credentials a button can name, as of the last [`Self::refresh_credentials`].
    credentials: Arc<[CredentialName]>,
    dialog: Option<Dialog>,
    /// Shows the file dialogs editors ask for.
    picker: Arc<dyn FilePicker>,
    /// The window the editors are drawn in, which owns those dialogs.
    window: Option<window::Id>,
    /// A color or highlight profile was saved or deleted since the last
    /// [`Self::take_changes`].
    appearance_changed: bool,
    /// The session fields the administrator locks, for the protocol profile forms opened from
    /// now on.
    policy: FieldPolicy,
    /// What the Protocols tab wrote since the last [`Self::take_changes`].
    protocol_changes: Vec<ProtocolChange>,
    /// The send button the options window inserts into.
    options_target: Option<OptionsTarget>,
    /// The profile list's share of the window's width, as the app last saved it; `None` until
    /// the user resized it.
    list_split: Option<f32>,
    /// A share a finished resize left, until [`Self::take_list_split`].
    list_split_done: Option<f32>,
}

/// A send button of a bar, named so a button of another bar that happens to have the same uid
/// is not mistaken for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OptionsTarget {
    bar: ButtonBarId,
    uid: u64,
}

/// What the editors wrote that open tabs show: the app applies the profiles to them again.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProfileChanges {
    /// A color or highlight profile was saved or deleted (their defaults are units of the
    /// protocol default profiles, reported in `protocols`).
    pub appearance: bool,
    /// The protocol profiles and defaults the Protocols tab wrote, oldest first.
    pub protocols: Vec<ProtocolChange>,
}

impl ProfileChanges {
    pub fn is_empty(&self) -> bool {
        !self.appearance && self.protocols.is_empty()
    }
}

impl Default for ProfileEditors {
    fn default() -> Self {
        Self::with_picker(NativePicker::shared())
    }
}

impl ProfileEditors {
    pub fn with_picker(picker: Arc<dyn FilePicker>) -> Self {
        Self {
            data_dir: None,
            scripts: None,
            hidden_scripts: Arc::default(),
            script_params: Arc::default(),
            scoped_scripts: None,
            credentials: Arc::default(),
            dialog: None,
            picker,
            window: None,
            appearance_changed: false,
            policy: FieldPolicy::default(),
            protocol_changes: Vec::new(),
            options_target: None,
            list_split: None,
            list_split_done: None,
        }
    }

    /// Sets the profile list's share of the window's width for the tabs opened from now on.
    pub fn set_list_split(&mut self, share: Option<f32>) {
        self.list_split = share;
    }

    /// The share a finished resize of the profile list left since the last call; the app saves
    /// it.
    pub fn take_list_split(&mut self) -> Option<f32> {
        self.list_split_done.take()
    }

    /// Sets the session fields the administrator locks; the protocol profile forms opened from
    /// now on lock the same rows and refuse a save that turns a locked feature on.
    pub fn set_field_policy(&mut self, policy: FieldPolicy) {
        self.policy = policy;
    }

    /// Which protocol profiles were saved or deleted and which protocol defaults changed since
    /// the last call, oldest first.
    pub fn take_protocol_changes(&mut self) -> Vec<ProtocolChange> {
        std::mem::take(&mut self.protocol_changes)
    }

    /// Whether the open protocol profile asked for the credential manager since the last call;
    /// the app opens it over the editors.
    pub fn take_credential_request(&mut self) -> bool {
        match self.dialog.as_mut() {
            Some(Dialog {
                state: State::Ready(Open::Protocols(pane)),
                ..
            }) => pane.take_credential_request(),
            _ => false,
        }
    }

    /// The open button bar tab, when it is the one shown.
    fn bar_pane(&self) -> Option<&Pane<button_bar::ButtonBarEditor>> {
        match &self.dialog {
            Some(Dialog {
                state: State::Ready(Open::ButtonBar(pane)),
                ..
            }) => Some(pane),
            _ => None,
        }
    }

    /// Whether a send button's Options button was pressed since the last call; that button
    /// becomes the one the options window inserts into, and the app opens the window.
    pub fn take_options_request(&mut self) -> bool {
        let Some(Dialog {
            state: State::Ready(Open::ButtonBar(pane)),
            ..
        }) = self.dialog.as_mut()
        else {
            return false;
        };
        let Some(bar) = pane.shell.current_id() else {
            return false;
        };
        let Some(uid) = pane
            .shell
            .editor_mut()
            .and_then(button_bar::ButtonBarEditor::take_options_request)
        else {
            return false;
        };
        self.options_target = Some(OptionsTarget { bar, uid });
        true
    }

    /// The target of the options window while its button is still in the open bar of the open
    /// button bar tab.
    fn live_options_target(&self) -> Option<OptionsTarget> {
        let target = self.options_target?;
        let pane = self.bar_pane()?;
        (pane.shell.current_id() == Some(target.bar)
            && pane.shell.editor()?.has_send_button(target.uid))
        .then_some(target)
    }

    /// The label of the button the options window inserts into; `None` once the button, its
    /// bar or the tab is gone, which is when the app closes the window.
    pub fn options_target_name(&self) -> Option<String> {
        let target = self.live_options_target()?;
        self.bar_pane()?
            .shell
            .editor()?
            .send_button_name(target.uid)
    }

    /// Forgets the button the options window inserts into.
    pub fn clear_options_target(&mut self) {
        self.options_target = None;
    }

    /// Types `text` into the text box of the options target, at its caret or at the end when it
    /// was never clicked. Nothing is typed when the target is gone, the bar cannot be changed or
    /// a question is open; whether it was typed.
    pub fn insert_into_button_text(&mut self, text: &str) -> bool {
        let Some(target) = self.live_options_target() else {
            return false;
        };
        if self.is_asking()
            || self
                .bar_pane()
                .is_some_and(|pane| pane.shell.is_read_only())
        {
            return false;
        }
        self.forward(Message::ButtonBar(shell::ShellMessage::Edit(
            button_bar::Edit::InsertText(target.uid, text.to_owned()),
        )));
        true
    }

    /// What was saved, deleted or made the default since the last call; the app then applies
    /// the profiles again to the open tabs.
    pub fn take_changes(&mut self) -> ProfileChanges {
        ProfileChanges {
            appearance: std::mem::take(&mut self.appearance_changed),
            protocols: self.take_protocol_changes(),
        }
    }

    /// Tells the dialog which window it is drawn in, so file dialogs open in front of it.
    pub fn set_window(&mut self, window: Option<window::Id>) {
        self.window = window;
    }

    /// Tells the dialog where the stores are; until then opening it shows an error.
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// Sets the names of the library scripts a button bar may run (`None` while the library
    /// cannot be read) for the open editor and the types opened from now on; the app calls it
    /// just before it opens the dialog and whenever the library may have changed.
    pub fn refresh_scripts(&mut self, names: Option<Arc<[String]>>) {
        if let Some(Dialog {
            state: State::Ready(open),
            ..
        }) = self.dialog.as_mut()
        {
            open.set_scripts(&names);
        }
        self.scripts = names;
    }

    /// Sets the scripts a button bar may name although the pickers do not list them (the
    /// built-in ones while they are turned off); called with [`Self::refresh_scripts`].
    pub fn refresh_hidden_scripts(&mut self, hidden: Arc<[String]>) {
        if let Some(Dialog {
            state: State::Ready(open),
            ..
        }) = self.dialog.as_mut()
        {
            open.set_hidden_scripts(&hidden);
        }
        self.hidden_scripts = hidden;
    }

    /// Sets the scripts whose parameter defaults the protocol profile editors offer, for the
    /// editors opened from now on.
    pub fn set_scoped_scripts(&mut self, scripts: Option<ScriptOffer>) {
        self.scoped_scripts = scripts;
    }

    /// Sets what the library scripts declare as parameters, which a button bar offers as
    /// argument names and values; called with [`Self::refresh_scripts`].
    pub fn refresh_script_params(&mut self, params: Arc<ScriptParams>) {
        if let Some(Dialog {
            state: State::Ready(open),
            ..
        }) = self.dialog.as_mut()
        {
            open.set_script_params(&params);
        }
        self.script_params = params;
    }

    /// Sets the vault credentials (names only) a button bar may pick, for the open editor and
    /// the types opened from now on; the app calls it just before it opens the dialog and
    /// whenever the vault's credentials or state change.
    pub fn refresh_credentials(&mut self, credentials: Vec<CredentialName>) {
        self.credentials = credentials.into();
        if let Some(Dialog {
            state: State::Ready(open),
            ..
        }) = self.dialog.as_mut()
        {
            open.set_credentials(&self.credentials);
        }
    }

    /// The names the open button bar editor's credential picker shows; `None` unless that
    /// editor is open.
    #[cfg(test)]
    pub(crate) fn button_bar_credentials(&self) -> Option<Vec<String>> {
        match &self.dialog {
            Some(Dialog {
                state: State::Ready(Open::ButtonBar(pane)),
                ..
            }) => Some(pane.shell.editor()?.credential_names()),
            _ => None,
        }
    }

    /// What each button of the open button bar editor sends; `None` unless that editor is open.
    #[cfg(test)]
    pub(crate) fn button_bar_texts(&self) -> Option<Vec<String>> {
        Some(self.bar_pane()?.shell.editor()?.texts())
    }

    /// The id of the bar the open button bar editor holds; `None` unless that editor is open.
    #[cfg(test)]
    pub(crate) fn button_bar_shown(&self) -> Option<transitus_core::model::ButtonBarId> {
        match &self.dialog {
            Some(Dialog {
                state: State::Ready(Open::ButtonBar(pane)),
                ..
            }) => pane.shell.current_id(),
            _ => None,
        }
    }

    fn open_type(&self, ty: ProfileType) -> State {
        let Some(dir) = self.data_dir.as_deref() else {
            return State::Failed(strings::PROFILES_STORE_UNAVAILABLE.to_owned());
        };
        let offers = PaneOffers {
            scripts: self.scripts.clone(),
            hidden_scripts: Arc::clone(&self.hidden_scripts),
            script_params: Arc::clone(&self.script_params),
            scoped_scripts: self.scoped_scripts.clone(),
            credentials: Arc::clone(&self.credentials),
            policy: self.policy.clone(),
            provided: transitus_core::settings::ProvidedProfiles::installed(),
            list_split: self.list_split,
        };
        match Open::new(ty, dir, &offers) {
            Ok(open) => State::Ready(open),
            Err(reason) => State::Failed(strings::profile_store_unavailable(&reason.to_string())),
        }
    }

    /// Applies `message`; the task puts keyboard focus where the editors' state calls for it
    /// (the tab strip when they open, the safe button of a question).
    pub fn update(&mut self, message: Message) -> Task<Message> {
        let was_open = self.dialog.is_some();
        let was_asking = self.is_asking();
        let mut focus = Task::none();
        let mut work = Task::none();
        match message {
            Message::Open(ty) => {
                self.dialog = Some(Dialog {
                    state: self.open_type(ty),
                    pending_switch: None,
                    pending_bar: None,
                });
                return Task::batch([self.initial_focus(), self.edit_task()]);
            }
            Message::EditBar(bar) => {
                let ty = ProfileType::ButtonBar;
                let select = Message::ButtonBar(shell::ShellMessage::Select(bar));
                if self.is_showing(ty) {
                    return self.update(select);
                }
                if !was_open {
                    let open = self.update(Message::Open(ty));
                    return Task::batch([open, self.update(select)]);
                }
                self.leave(Some(ty), Some(bar));
            }
            Message::Show if was_open => return Task::none(),
            Message::Show => return self.update(Message::Open(ProfileType::Color)),
            Message::Switch(ty) => {
                if let Some(Dialog {
                    state: State::Ready(open),
                    ..
                }) = &self.dialog
                    && open.ty() == ty
                {
                    return Task::none();
                }
                self.leave(Some(ty), None);
                work = self.edit_task();
            }
            Message::Close => self.leave(None, None),
            message => {
                self.forward(message);
                focus = self.edit_focus();
                work = self.edit_task();
            }
        }
        if was_open && self.dialog.is_none() {
            return Task::none();
        }
        let asking = self.is_asking();
        if asking && !was_asking {
            // The question's safe answer takes focus; discarding needs a deliberate move.
            focus = popup::focus(shell::QUESTION_POPUP);
        } else if was_asking && !asking {
            focus = iced::widget::operation::focus(shell::SAVE_ID);
        }
        Task::batch([focus, work])
    }

    /// Focuses the control the open editor asked for after its last edit (a button bar row that
    /// moved).
    fn edit_focus(&mut self) -> Task<Message> {
        match self.dialog.as_mut() {
            Some(Dialog {
                state: State::Ready(open),
                ..
            }) => open
                .take_focus()
                .map_or_else(Task::none, iced::widget::operation::focus),
            _ => Task::none(),
        }
    }

    /// Runs the work the open editor asked for after its last edit: a file dialog, or a read
    /// off the UI thread.
    fn edit_task(&mut self) -> Task<Message> {
        match self.dialog.as_mut() {
            Some(Dialog {
                state: State::Ready(open),
                ..
            }) => open.task(self.picker.as_ref(), self.window),
            _ => Task::none(),
        }
    }

    /// Whether the open type shows a question.
    pub fn is_asking(&self) -> bool {
        matches!(
            &self.dialog,
            Some(Dialog { state: State::Ready(open), .. }) if open.is_confirming()
        )
    }

    /// The control the editors start with: the open type's tab (the first control), or Close
    /// when they could not open.
    fn initial_focus(&self) -> Task<Message> {
        match &self.dialog {
            Some(Dialog {
                state: State::Failed(_),
                ..
            }) => iced::widget::operation::focus(CLOSE_ID),
            Some(_) => iced::widget::operation::focus(TAB_ID),
            None => Task::none(),
        }
    }

    /// Asks the open shell to leave; when it does, opens `switch_to` (and selects `bar` there)
    /// or closes the editors.
    fn leave(&mut self, switch_to: Option<ProfileType>, bar: Option<ButtonBarId>) {
        let outcome = match self.dialog.as_mut() {
            Some(Dialog {
                state: State::Ready(open),
                pending_switch,
                pending_bar,
            }) => {
                *pending_switch = switch_to;
                *pending_bar = bar;
                open.request_leave()
            }
            // Nothing to lose while failed or not open.
            _ => Outcome::Leave,
        };
        if outcome == Outcome::Leave {
            self.finish_leave(switch_to, bar);
        }
    }

    fn finish_leave(&mut self, switch_to: Option<ProfileType>, bar: Option<ButtonBarId>) {
        self.dialog = switch_to.map(|ty| Dialog {
            state: self.open_type(ty),
            pending_switch: None,
            pending_bar: None,
        });
        if let Some(bar) = bar {
            self.forward(Message::ButtonBar(shell::ShellMessage::Select(bar)));
        }
    }

    /// Hands a per-type message to the open shell.
    fn forward(&mut self, message: Message) {
        let keeps_pending = message.is_discard();
        let Some(Dialog {
            state: State::Ready(open),
            pending_switch,
            pending_bar,
        }) = self.dialog.as_mut()
        else {
            return;
        };
        if !keeps_pending {
            // Any other answer (keep editing, another list click) drops the tab switch.
            *pending_switch = None;
            *pending_bar = None;
        }
        let (switch_to, bar) = (*pending_switch, *pending_bar);
        let outcome = open.update(message);
        if open.take_stored_change()
            && matches!(open.ty(), ProfileType::Color | ProfileType::Highlight)
        {
            self.appearance_changed = true;
        }
        if let Open::Protocols(pane) = open {
            self.protocol_changes.extend(pane.take_changes());
        }
        if let Some(share) = open.take_list_split() {
            self.list_split = Some(share);
            self.list_split_done = Some(share);
        }
        if outcome == Outcome::Leave {
            self.finish_leave(switch_to, bar);
        }
    }

    /// The window's content while the editors are open.
    pub fn view(&self) -> Option<Element<'_, Message>> {
        self.dialog.as_ref().map(Dialog::view)
    }

    /// Closes the editors, dropping whatever was being edited: their window is gone.
    pub fn close(&mut self) {
        self.dialog = None;
        self.options_target = None;
    }

    #[cfg(test)]
    fn open(&self) -> Option<&Open> {
        match &self.dialog.as_ref()?.state {
            State::Ready(open) => Some(open),
            State::Failed(_) => None,
        }
    }

    /// The tab the open editors show.
    #[cfg(test)]
    pub(crate) fn shown_type(&self) -> Option<ProfileType> {
        self.open().map(Open::ty)
    }

    /// Whether the editors are open (the app keeps a window for them while they are).
    pub fn is_open(&self) -> bool {
        self.dialog.is_some()
    }

    /// Whether the editors are open on the tab `ty`.
    pub fn is_showing(&self, ty: ProfileType) -> bool {
        matches!(
            &self.dialog,
            Some(Dialog { state: State::Ready(open), .. }) if open.ty() == ty
        )
    }

    /// How many open editors (zero or one) hold changes that are not saved.
    pub fn dirty_count(&self) -> usize {
        usize::from(matches!(
            &self.dialog,
            Some(Dialog { state: State::Ready(open), .. }) if open.is_dirty()
        ))
    }
}

impl Dialog {
    /// What Escape and Enter do now. Escape backs out: it answers an open question with "keep
    /// editing", otherwise closes (asking first when there are unsaved changes). Enter saves
    /// the open profile and never discards or deletes; editors that failed to open close.
    fn keys(&self) -> ModalKeys<Message> {
        let keys = ModalKeys::new("profile-editors");
        match &self.state {
            State::Ready(open) => keys
                .cancel(open.escape())
                .default_action_maybe(open.default_action()),
            State::Failed(_) => keys.cancel(Message::Close).default_action(Message::Close),
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let body: Element<'_, Message> = match &self.state {
            State::Ready(open) => {
                let tabs = tab_strip(
                    ProfileType::ALL
                        .iter()
                        .map(|ty| (*ty, strings::profile_type_label(*ty).to_owned())),
                    open.ty(),
                    Message::Switch,
                )
                .selected_id(TAB_ID);
                tab_pane(tabs, open.view())
            }
            State::Failed(reason) => container(text(reason).style(text::danger))
                .height(Length::Fill)
                .into(),
        };
        let dialog = container(
            column![
                WindowHeader::new(strings::PROFILES_TITLE),
                body,
                container(
                    ButtonRow::new().push(
                        ButtonKind::Secondary
                            .button(strings::EDITOR_CLOSE)
                            .id(CLOSE_ID)
                            .on_press(Message::Close),
                    )
                )
                .id(FOOTER_ID),
            ]
            .spacing(12),
        )
        .padding(PADDING)
        .width(Length::Fill)
        .height(Length::Fill)
        .into();
        let question = match &self.state {
            State::Ready(open) => open.question(),
            State::Failed(_) => None,
        };
        let dialog = match question {
            Some(popup) => popup::over(dialog, popup),
            None => dialog,
        };
        self.keys().with_tab_traversal().wrap(dialog)
    }
}

/// The toolbar button that opens the editors.
pub fn toolbar<'a>() -> Element<'a, Message> {
    layout::toolbar_icon(Icon::Sliders, strings::PROFILES_TOOLBAR, Message::Show)
        .id(TOOLBAR_ID)
        .into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{ButtonBar, ColorProfile, HighlightProfile, KeepaliveProfile};

    use super::color::{self as color_editor, Slot};
    use super::kind::ProfileStore;
    use super::shell::{MessageOf, ShellMessage};
    use super::*;
    use crate::dialogs::session_editor;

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
        let _ = editors.update(Message::Color(message));
    }

    #[test]
    fn a_finished_list_resize_is_taken_once_and_the_next_tab_opens_with_it() {
        use crate::widgets::split::SplitChange;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        let resize = |editors: &mut ProfileEditors, fraction, finished| {
            send_color(
                editors,
                ShellMessage::ListSplit(SplitChange { fraction, finished }),
            );
        };

        resize(&mut editors, 0.3, false);
        assert_eq!(editors.take_list_split(), None, "a drag is not over yet");
        resize(&mut editors, 0.31, true);
        assert_eq!(editors.take_list_split(), Some(0.31));
        assert_eq!(editors.take_list_split(), None, "taken once");

        let _ = editors.update(Message::Switch(ProfileType::Highlight));
        match editors.open() {
            Some(Open::Highlight(pane)) => assert_eq!(pane.shell.list_split(), 0.31),
            _ => panic!("the highlight tab is not open"),
        }
    }

    #[test]
    fn a_color_profile_is_created_edited_saved_and_persisted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));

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
    fn only_color_and_highlight_profile_changes_are_reported_and_each_is_reported_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);

        let _ = editors.update(Message::Open(ProfileType::Keepalive));
        let _ = editors.update(Message::Keepalive(ShellMessage::New));
        let _ = editors.update(Message::Keepalive(ShellMessage::Save));
        let _ = editors.update(Message::Keepalive(ShellMessage::ToggleDefault));
        assert!(editors.take_changes().is_empty(), "keepalive applies later");

        let _ = editors.update(Message::Open(ProfileType::Highlight));
        let _ = editors.update(Message::Highlight(ShellMessage::New));
        assert!(editors.take_changes().is_empty(), "a draft is not stored");
        let _ = editors.update(Message::Highlight(ShellMessage::Save));
        assert!(editors.take_changes().appearance, "the highlight save");
        let _ = editors.update(Message::Highlight(ShellMessage::ToggleDefault));
        assert!(editors.take_changes().is_empty(), "no highlight default");

        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        assert!(editors.take_changes().is_empty(), "a draft is not stored");
        send_color(&mut editors, ShellMessage::Save);
        assert!(editors.take_changes().appearance);
        assert!(editors.take_changes().is_empty(), "reported once");

        send_color(&mut editors, ShellMessage::ToggleDefault);
        assert!(editors.take_changes().is_empty(), "no color default");
        send_color(&mut editors, ShellMessage::Delete);
        assert!(editors.take_changes().is_empty(), "asking changes nothing");
        send_color(&mut editors, ShellMessage::ConfirmDelete);
        assert!(editors.take_changes().appearance, "the delete");
    }

    #[test]
    fn a_keepalive_profile_has_no_default_of_its_own() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Keepalive));
        let _ = editors.update(Message::Keepalive(ShellMessage::New));
        let _ = editors.update(Message::Keepalive(ShellMessage::Save));
        let _ = editors.update(Message::Keepalive(ShellMessage::ToggleDefault));

        let profiles = transitus_core::profiles::Profiles::<KeepaliveProfile>::open(dir.path());
        assert_eq!(profiles.expect("open").default_id(), None);
        assert!(!dir.path().join("profiles").join("defaults.toml").exists());
    }

    #[test]
    fn a_highlight_profile_with_a_bad_rule_is_not_saved_and_the_dialog_stays_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Highlight));
        let _ = editors.update(Message::Highlight(ShellMessage::New));
        let _ = editors.update(Message::Highlight(ShellMessage::Edit(
            highlight::Edit::AddRule,
        )));
        let _ = editors.update(Message::Highlight(ShellMessage::Edit(
            highlight::Edit::Pattern(0, "(oops".to_owned()),
        )));

        let _ = editors.update(Message::Highlight(ShellMessage::Save));

        assert!(editors.is_open());
        let store = ProfileStore::<HighlightProfile>::open(dir.path()).expect("open");
        assert!(
            store
                .list()
                .expect("list")
                .iter()
                .all(|entry| entry.builtin)
        );
        let Some(Open::Highlight(pane)) = editors.open() else {
            panic!("highlight tab");
        };
        assert!(!pane.shell.problems().is_empty());
    }

    #[test]
    fn switching_tabs_with_unsaved_changes_asks_and_only_a_discard_switches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        let _ = editors.update(Message::Switch(ProfileType::Keepalive));
        assert!(
            matches!(editors.open(), Some(Open::Color(_))),
            "still on color"
        );
        assert!(color_shell(&editors).is_confirming_discard());

        send_color(&mut editors, ShellMessage::KeepEditing);
        assert!(!color_shell(&editors).is_confirming_discard());

        // Asking again and discarding switches.
        let _ = editors.update(Message::Switch(ProfileType::Keepalive));
        send_color(&mut editors, ShellMessage::Discard);
        assert!(matches!(editors.open(), Some(Open::Keepalive(_))));
    }

    /// Saves two button bars in `dir` and leaves the editors closed.
    fn two_saved_bars(dir: &tempfile::TempDir) -> [transitus_core::model::ButtonBarId; 2] {
        let mut editors = dialog(dir);
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        for name in ["First", "Second"] {
            let _ = editors.update(Message::ButtonBar(ShellMessage::New));
            let _ = editors.update(Message::ButtonBar(ShellMessage::Name(name.to_owned())));
            let _ = editors.update(Message::ButtonBar(ShellMessage::Save));
        }
        let listed = ProfileStore::<ButtonBar>::open(dir.path())
            .expect("open")
            .list()
            .expect("list");
        let [first, second] = &listed[..] else {
            panic!("two bars");
        };
        let _ = editors.update(Message::Close);
        [first.id, second.id]
    }

    #[test]
    fn edit_bar_selects_the_bar_when_the_editors_are_closed_or_already_on_the_bar_tab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let [first, second] = two_saved_bars(&dir);
        let mut editors = dialog(&dir);

        let _ = editors.update(Message::EditBar(second));
        assert_eq!(editors.shown_type(), Some(ProfileType::ButtonBar));
        assert_eq!(editors.button_bar_shown(), Some(second));

        let _ = editors.update(Message::EditBar(first));
        assert_eq!(editors.button_bar_shown(), Some(first));
    }

    #[test]
    fn edit_bar_over_another_tab_with_unsaved_changes_asks_and_a_discard_shows_the_bar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let [_, bar] = two_saved_bars(&dir);
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        let _ = editors.update(Message::EditBar(bar));
        assert!(
            matches!(editors.open(), Some(Open::Color(_))),
            "still on color"
        );
        assert!(color_shell(&editors).is_confirming_discard());

        send_color(&mut editors, ShellMessage::Discard);
        assert_eq!(editors.shown_type(), Some(ProfileType::ButtonBar));
        assert_eq!(editors.button_bar_shown(), Some(bar));
    }

    #[test]
    fn edit_bar_over_a_clean_tab_switches_at_once_and_selects_the_bar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let [_, bar] = two_saved_bars(&dir);
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));

        let _ = editors.update(Message::EditBar(bar));

        assert_eq!(editors.button_bar_shown(), Some(bar));
    }

    #[test]
    fn keeping_the_unsaved_changes_drops_the_bar_with_the_tab_switch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let [_, bar] = two_saved_bars(&dir);
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        let _ = editors.update(Message::EditBar(bar));

        send_color(&mut editors, ShellMessage::KeepEditing);
        assert!(
            matches!(editors.open(), Some(Open::Color(_))),
            "stays on color"
        );
        assert!(!color_shell(&editors).is_confirming_discard());

        let _ = editors.update(Message::Close);
        send_color(&mut editors, ShellMessage::Discard);
        assert!(
            !editors.is_open(),
            "closed: neither the tab nor the bar come back"
        );
    }

    #[test]
    fn a_dropped_tab_switch_does_not_come_back_on_a_later_close() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        let _ = editors.update(Message::Switch(ProfileType::Highlight));
        send_color(&mut editors, ShellMessage::KeepEditing);

        let _ = editors.update(Message::Close);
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
        let _ = editors.update(Message::Open(ProfileType::Color));
        let _ = editors.update(Message::Close);
        assert!(!editors.is_open());

        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        let _ = editors.update(Message::Close);
        assert!(editors.is_open());
        send_color(&mut editors, ShellMessage::Discard);
        assert!(!editors.is_open());
    }

    #[test]
    fn only_an_open_editor_with_unsaved_changes_counts_as_dirty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        assert_eq!(editors.dirty_count(), 0, "closed");

        let _ = editors.update(Message::Open(ProfileType::Color));
        assert_eq!(editors.dirty_count(), 0, "opened and untouched");

        send_color(&mut editors, ShellMessage::New);
        assert_eq!(editors.dirty_count(), 1, "a new profile is unsaved");

        let _ = editors.update(Message::Close);
        send_color(&mut editors, ShellMessage::Discard);
        assert_eq!(editors.dirty_count(), 0, "discarded and closed");
    }

    #[test]
    fn switching_to_the_open_tab_does_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        let _ = editors.update(Message::Switch(ProfileType::Color));

        assert!(!color_shell(&editors).is_confirming_discard());
        assert!(color_shell(&editors).is_new());
    }

    #[test]
    fn without_a_data_dir_the_dialog_reports_the_store_as_unavailable_and_closes() {
        let mut editors = ProfileEditors::default();

        let _ = editors.update(Message::Open(ProfileType::Color));
        assert!(editors.is_open());
        assert!(editors.open().is_none());
        drop(editors.dialog.as_ref().expect("open").view());

        let _ = editors.update(Message::Close);
        assert!(!editors.is_open());
    }

    #[test]
    fn every_type_opens_and_builds_its_view() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        for ty in ProfileType::ALL {
            let _ = editors.update(Message::Open(*ty));
            let dialog = editors.dialog.as_ref().expect("open");
            drop(dialog.view());
        }
        drop(toolbar());
    }

    #[test]
    fn the_open_type_tab_has_a_marker_and_an_underline_the_others_lack() {
        use crate::widgets::selection_cue::{Shape, probe::flags};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        for (index, ty) in ProfileType::ALL.iter().enumerate() {
            let _ = editors.update(Message::Open(*ty));
            let expected: Vec<bool> = (0..ProfileType::ALL.len())
                .map(|other| other == index)
                .collect();
            let dialog = editors.dialog.as_ref().expect("open");

            // No profile is stored; the list holds only unselected built-ins, which have a
            // marker slot but no bar.
            let mut markers = expected.clone();
            if *ty == ProfileType::Highlight {
                markers.extend(
                    transitus_core::profiles::builtin::all()
                        .iter()
                        .map(|_| false),
                );
            }
            if *ty == ProfileType::Protocols {
                // The built-in profile of the protocol shown first.
                markers.push(false);
            }
            assert_eq!(flags(dialog.view(), Shape::Marker), markers, "{ty:?}");
            assert_eq!(flags(dialog.view(), Shape::Bar), expected, "{ty:?}");
        }
    }

    #[test]
    fn a_message_for_another_type_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));

        let _ = editors.update(Message::Keepalive(ShellMessage::New));

        assert!(!color_shell(&editors).is_new());
    }

    /// A new bar named "Ops" with one button that runs `backup.lua`, saved.
    fn save_script_bar(editors: &mut ProfileEditors) {
        use button_bar::{Edit, Kind};

        for message in [
            ShellMessage::New,
            ShellMessage::Name("Ops".to_owned()),
            ShellMessage::Edit(Edit::AddButton),
            ShellMessage::Edit(Edit::Label(0, "Backup".to_owned())),
            ShellMessage::Edit(Edit::Kind(0, Kind::Script)),
            ShellMessage::Edit(Edit::Hook(0, "backup.lua".to_owned())),
            ShellMessage::Save,
        ] {
            let _ = editors.update(Message::ButtonBar(message));
        }
    }

    fn stored_bars(dir: &tempfile::TempDir) -> usize {
        ProfileStore::<ButtonBar>::open(dir.path())
            .expect("open")
            .list()
            .expect("list")
            .len()
    }

    #[test]
    fn the_scripts_given_before_opening_decide_which_hooks_a_bar_may_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.refresh_scripts(Some(Arc::default()));
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        save_script_bar(&mut editors);
        assert_eq!(stored_bars(&dir), 0, "the library had no such script");

        editors.refresh_scripts(Some(vec!["backup.lua".to_owned()].into()));
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        save_script_bar(&mut editors);
        assert_eq!(stored_bars(&dir), 1);
    }

    #[test]
    fn a_library_refreshed_while_the_editor_is_open_applies_without_reopening() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.refresh_scripts(Some(Arc::default()));
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        save_script_bar(&mut editors);
        assert_eq!(stored_bars(&dir), 0, "the library had no such script");

        editors.refresh_scripts(Some(vec!["backup.lua".to_owned()].into()));
        let _ = editors.update(Message::ButtonBar(ShellMessage::Save));

        assert_eq!(stored_bars(&dir), 1, "the same open editor now saves");
    }

    #[test]
    fn hidden_scripts_let_a_hook_save_whether_given_before_or_while_the_editor_is_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let hidden: Arc<[String]> = vec!["backup.lua".to_owned()].into();
        editors.refresh_scripts(Some(Arc::default()));
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        save_script_bar(&mut editors);
        assert_eq!(stored_bars(&dir), 0, "no one knows the script");

        editors.refresh_hidden_scripts(Arc::clone(&hidden));
        let _ = editors.update(Message::ButtonBar(ShellMessage::Save));
        assert_eq!(stored_bars(&dir), 1, "the open editor was told");

        let later = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&later);
        editors.refresh_scripts(Some(Arc::default()));
        editors.refresh_hidden_scripts(hidden);
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        save_script_bar(&mut editors);
        assert_eq!(stored_bars(&later), 1, "an editor opened later is told too");
    }

    #[test]
    fn an_unreadable_library_does_not_block_saving_a_script_bar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        editors.refresh_scripts(None);
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));

        save_script_bar(&mut editors);

        assert_eq!(stored_bars(&dir), 1, "saved with a warning");
    }

    #[test]
    fn refreshed_credentials_reach_the_open_button_bar_editor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let id = transitus_core::model::CredentialRef::random();
        editors.refresh_credentials(vec![CredentialName::new(id, None)]);
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        let _ = editors.update(Message::ButtonBar(ShellMessage::New));
        assert_eq!(
            editors.button_bar_credentials().expect("open"),
            [strings::credential_label(id)]
        );

        editors.refresh_credentials(vec![CredentialName::new(id, Some("prod".to_owned()))]);

        assert_eq!(editors.button_bar_credentials().expect("open"), ["prod"]);
    }

    #[test]
    fn an_edit_that_moves_a_button_row_asks_for_focus_and_typing_does_not() {
        use button_bar::Edit;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        let _ = editors.update(Message::ButtonBar(ShellMessage::New));
        let mut edit = |edit| editors.update(Message::ButtonBar(ShellMessage::Edit(edit)));

        assert_eq!(edit(Edit::AddButton).units(), 1, "the new label");
        assert_eq!(edit(Edit::AddButton).units(), 1);
        assert_eq!(edit(Edit::Label(1, "x".to_owned())).units(), 0);
        assert_eq!(edit(Edit::MoveUp(1)).units(), 1, "the moved row");
        assert_eq!(edit(Edit::RemoveButton(0)).units(), 1);
    }

    // ---- keyboard ----

    use iced::keyboard::key::Named;

    use crate::dialogs::keys::harness::{Ui, press};

    /// The messages as the names they debug-print to.
    fn names(messages: &[Message]) -> Vec<String> {
        messages.iter().map(|m| format!("{m:?}")).collect()
    }

    fn view(editors: &ProfileEditors) -> Ui<'_, Message> {
        Ui::new(editors.dialog.as_ref().expect("open").view())
    }

    fn apply(editors: &mut ProfileEditors, messages: Vec<Message>) {
        for message in messages {
            let _ = editors.update(message);
        }
    }

    #[test]
    fn the_dialog_opens_on_its_tab_and_the_toolbar_button_opens_it_from_the_keyboard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);

        let mut toolbar = Ui::new(toolbar());
        toolbar.focus(TOOLBAR_ID);
        assert_eq!(names(&toolbar.tap(Named::Enter)), ["Show"]);
        assert_eq!(names(&toolbar.tap(Named::Space)), ["Show"]);

        let task = editors.update(Message::Show);
        assert_eq!(task.units(), 1, "focus the tab");
        assert!(matches!(editors.open(), Some(Open::Color(_))));
        let mut ui = view(&editors);
        let tabs = ui
            .focusables()
            .into_iter()
            .filter(|(id, _)| *id == Some(Ui::<Message>::named(TAB_ID)))
            .count();
        assert_eq!(tabs, 1, "one tab button is the way in");
        ui.focus(TAB_ID);
        assert_eq!(ui.focused(), Some(Ui::<Message>::named(TAB_ID)));
    }

    #[test]
    fn the_window_is_headed_by_one_window_title() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));

        let parts = collect::<Part, _>(editors.dialog.as_ref().expect("open").view());

        assert_eq!(
            parts
                .iter()
                .filter(|part| matches!(part, Part::WindowTitle(_)))
                .collect::<Vec<_>>(),
            [&Part::WindowTitle(strings::PROFILES_TITLE.to_owned())]
        );
    }

    #[test]
    fn escape_closes_a_clean_dialog_and_asks_before_dropping_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        let sent = view(&editors).send(&[press(Named::Escape, false)], None);
        assert_eq!(names(&sent), ["Close"]);
        apply(&mut editors, sent);
        assert!(!editors.is_open());

        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        let sent = view(&editors).send(&[press(Named::Escape, false)], None);
        assert_eq!(names(&sent), ["Close"]);
        let asked = editors.update(sent.into_iter().next().expect("close"));
        assert!(color_shell(&editors).is_confirming_discard());
        assert_eq!(asked.units(), 1, "the safe answer takes focus");

        // Escape and Enter answer the question with "keep editing"; discarding needs focus on
        // its button and a press.
        assert_eq!(
            names(&view(&editors).send(&[press(Named::Escape, false)], None)),
            ["Color(KeepEditing)"]
        );
        assert_eq!(
            names(&view(&editors).tap(Named::Enter)),
            ["Color(KeepEditing)"]
        );
        {
            let mut ui = view(&editors);
            ui.focus(popup::focus_id(shell::QUESTION_POPUP));
            assert_eq!(names(&ui.tap(Named::Enter)), ["Color(KeepEditing)"]);
            let mut ui = view(&editors);
            ui.focus(popup::focus_id(shell::QUESTION_POPUP));
            ui.tab();
            assert_eq!(names(&ui.tap(Named::Enter)), ["Color(Discard)"]);
        }
        assert!(editors.is_open(), "none of that closed the dialog");

        let answered = editors.update(Message::Color(ShellMessage::KeepEditing));
        assert_eq!(answered.units(), 1, "Save gets focus back");
        assert!(editors.is_open());
    }

    #[test]
    fn enter_saves_the_open_profile_and_does_nothing_with_none_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        assert!(
            view(&editors).tap(Named::Enter).is_empty(),
            "no profile open: nothing to save"
        );

        send_color(&mut editors, ShellMessage::New);
        let sent = view(&editors).tap(Named::Enter);
        assert_eq!(names(&sent), ["Color(Save)"]);
        apply(&mut editors, sent);

        let store = ProfileStore::<ColorProfile>::open(dir.path()).expect("open");
        assert_eq!(
            store.list().expect("list").len(),
            1,
            "saved from the keyboard"
        );
    }

    #[test]
    fn enter_never_deletes_and_answers_the_delete_question_with_keep_editing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        send_color(&mut editors, ShellMessage::Save);
        send_color(&mut editors, ShellMessage::Delete);
        assert!(color_shell(&editors).delete_question().is_some());

        assert_eq!(
            names(&view(&editors).tap(Named::Enter)),
            ["Color(KeepEditing)"]
        );
        assert_eq!(
            names(&view(&editors).send(&[press(Named::Escape, false)], None)),
            ["Color(KeepEditing)"]
        );
        let store = ProfileStore::<ColorProfile>::open(dir.path()).expect("open");
        assert_eq!(store.list().expect("list").len(), 1, "still stored");
    }

    #[test]
    fn a_dialog_that_could_not_open_closes_with_enter_or_escape() {
        let mut editors = ProfileEditors::default();
        let task = editors.update(Message::Open(ProfileType::Color));
        assert_eq!(task.units(), 1, "Close gets the focus");
        assert!(editors.open().is_none());

        let mut ui = view(&editors);
        ui.focus(CLOSE_ID);
        assert_eq!(ui.focused(), Some(Ui::<Message>::named(CLOSE_ID)));
        assert_eq!(names(&ui.tap(Named::Enter)), ["Close"]);
        assert_eq!(names(&view(&editors).tap(Named::Enter)), ["Close"]);
        assert_eq!(
            names(&view(&editors).send(&[press(Named::Escape, false)], None)),
            ["Close"]
        );
    }

    #[test]
    fn show_opens_the_color_tab_and_leaves_open_editors_as_they_are() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        assert!(editors.view().is_none(), "nothing to draw while closed");

        let _ = editors.update(Message::Show);
        assert!(matches!(editors.open(), Some(Open::Color(_))));
        assert!(editors.view().is_some());

        send_color(&mut editors, ShellMessage::New);

        let task = editors.update(Message::Show);
        assert_eq!(task.units(), 0);
        assert!(matches!(editors.open(), Some(Open::Color(_))));
        assert!(
            color_shell(&editors).is_new(),
            "the new profile is still there"
        );
    }

    #[test]
    fn close_drops_the_open_editors_without_asking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        editors.close();

        assert!(!editors.is_open());
        assert!(editors.view().is_none());
    }

    #[test]
    fn the_editors_fill_the_window_and_keep_close_at_its_bottom_right() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        // The harness window is 900x700; the editors have no width or height of their own.
        let footer = Ui::new(editors.view().expect("open"))
            .bounds_of(FOOTER_ID)
            .expect("laid out");
        assert_eq!(footer.x + footer.width, 900.0 - PADDING);
        assert!(
            (footer.y + footer.height - (700.0 - PADDING)).abs() < 0.5,
            "{footer:?}"
        );

        let mut failed = ProfileEditors::default();
        let _ = failed.update(Message::Open(ProfileType::Color));
        let footer = Ui::new(failed.view().expect("open"))
            .bounds_of(FOOTER_ID)
            .expect("laid out");
        assert!(
            (footer.y + footer.height - (700.0 - PADDING)).abs() < 0.5,
            "{footer:?}"
        );
    }

    #[test]
    fn the_button_bar_tab_creates_a_bar_and_enter_saves_it_from_the_keyboard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        assert!(matches!(editors.open(), Some(Open::ButtonBar(_))));
        assert!(
            view(&editors).tap(Named::Enter).is_empty(),
            "no bar open: nothing to save"
        );

        let _ = editors.update(Message::ButtonBar(ShellMessage::New));
        let sent = view(&editors).tap(Named::Enter);
        assert_eq!(names(&sent), ["ButtonBar(Save)"]);
        apply(&mut editors, sent);

        let store = ProfileStore::<ButtonBar>::open(dir.path()).expect("open");
        assert_eq!(
            store.list().expect("list").len(),
            1,
            "saved from the keyboard"
        );
    }

    #[test]
    fn on_the_button_bar_tab_tab_reaches_duplicate_between_set_as_default_and_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::ButtonBar));
        let _ = editors.update(Message::ButtonBar(ShellMessage::New));
        let _ = editors.update(Message::ButtonBar(ShellMessage::Save));
        let id = ProfileStore::<ButtonBar>::open(dir.path())
            .expect("open")
            .list()
            .expect("list")[0]
            .id;
        let _ = editors.update(Message::ButtonBar(ShellMessage::Select(id)));
        let mut ui = view(&editors);

        let count = ui.focusables().len();
        // 5 tabs, "New", one list entry, the name field, Save, set-as-default, Duplicate,
        // Delete, Close.
        assert!(count >= 13, "found {count} focusable controls");
        let mut seen = Vec::new();
        for _ in 0..count {
            ui.tab();
            seen.push(ui.focused_position().expect("something has focus"));
        }
        assert_eq!(
            seen,
            (0..count).collect::<Vec<_>>(),
            "in order, none skipped"
        );
    }

    fn a_scheme_file(dir: &tempfile::TempDir) -> PathBuf {
        let file = dir.path().join("scheme.yaml");
        let mut yaml = String::from("scheme: \"Tiny\"\n");
        for n in 0..16 {
            yaml.push_str(&format!("base{n:02X}: \"{n:02x}{n:02x}{n:02x}\"\n"));
        }
        std::fs::write(&file, yaml).expect("write");
        file
    }

    fn color_edit(editors: &mut ProfileEditors, edit: color_editor::Edit) {
        send_color(editors, ShellMessage::Edit(edit));
    }

    #[test]
    fn browse_asks_the_picker_once_and_the_picked_file_imports() {
        use crate::import_export::picker::PickKind;
        use crate::import_export::picker::test_support::RecordingPicker;

        let dir = tempfile::tempdir().expect("tempdir");
        let file = a_scheme_file(&dir);
        let picker = RecordingPicker::default();
        let mut editors = ProfileEditors::with_picker(Arc::new(picker.clone()));
        editors.set_data_dir(dir.path());
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        color_edit(&mut editors, color_editor::Edit::Browse);

        let requests = picker.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].kind, PickKind::OpenFile);
        let names: Vec<_> = requests[0].filters.iter().map(|f| f.extensions).collect();
        assert_eq!(names[0], ["itermcolors", "json", "yaml", "yml"]);
        assert_eq!(names[1], ["*"]);
        color_edit(
            &mut editors,
            color_editor::Edit::ImportPath("typed".to_owned()),
        );
        assert_eq!(picker.requests().len(), 1, "other edits ask for nothing");

        color_edit(&mut editors, color_editor::Edit::Picked(Some(file)));
        color_edit(&mut editors, color_editor::Edit::Import);

        let editor = color_shell(&editors).editor().expect("open profile");
        assert_eq!(
            editor.import_status(),
            Some(&color_editor::ImportStatus::Imported(Some(
                "Tiny".to_owned()
            )))
        );
        assert_eq!(editor.draft_color(Slot::Ansi(1)).r, 8);
    }

    #[test]
    fn a_cancelled_dialog_keeps_the_typed_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = a_scheme_file(&dir);
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);

        color_edit(
            &mut editors,
            color_editor::Edit::ImportPath(file.display().to_string()),
        );
        color_edit(&mut editors, color_editor::Edit::Picked(None));
        color_edit(&mut editors, color_editor::Edit::Import);

        let editor = color_shell(&editors).editor().expect("open profile");
        assert_eq!(
            editor.import_status(),
            Some(&color_editor::ImportStatus::Imported(Some(
                "Tiny".to_owned()
            )))
        );
    }

    #[test]
    fn tab_reaches_the_tabs_the_list_and_the_buttons() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Color));
        send_color(&mut editors, ShellMessage::New);
        let mut ui = view(&editors);

        let count = ui.focusables().len();
        // 4 tabs, "New", the name field, import field and button, the hex fields, Save,
        // set-as-default is disabled for a new profile, Delete, Close.
        assert!(count >= 4 + 1 + 1 + 4, "found {count} focusable controls");
        let mut seen = Vec::new();
        for _ in 0..count {
            ui.tab();
            seen.push(ui.focused_position().expect("something has focus"));
        }
        assert_eq!(
            seen,
            (0..count).collect::<Vec<_>>(),
            "in order, none skipped"
        );
    }

    // ---- the Protocols tab ----

    use protocol::{FormEdit, ProtocolMessage};
    use transitus_core::model::{ProfileProtocol, SshProtocolProfile, VncProtocolProfile};

    fn send_ssh(
        editors: &mut ProfileEditors,
        message: MessageOf<protocol::ProtocolEditor<SshProtocolProfile>>,
    ) -> Task<Message> {
        editors.update(Message::Protocols(ProtocolMessage::Ssh(message)))
    }

    fn protocol_pane(editors: &ProfileEditors) -> &protocol::ProtocolPane {
        match editors.open() {
            Some(Open::Protocols(pane)) => pane,
            _ => panic!("the protocols tab is not open"),
        }
    }

    #[test]
    fn the_protocols_tab_creates_a_profile_and_enter_saves_it_from_the_keyboard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Protocols));
        assert!(
            view(&editors).tap(Named::Enter).is_empty(),
            "no profile open: nothing to save"
        );

        let _ = send_ssh(&mut editors, ShellMessage::New);
        let sent = view(&editors).tap(Named::Enter);
        assert_eq!(names(&sent), ["Protocols(Ssh(Save))"]);
        apply(&mut editors, sent);

        let stored = ProfileStore::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .list()
            .expect("list");
        assert_eq!(
            stored.iter().filter(|entry| !entry.builtin).count(),
            1,
            "saved from the keyboard"
        );
        let changes = editors.take_protocol_changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].protocol, ProfileProtocol::Ssh);
        assert!(editors.take_protocol_changes().is_empty(), "reported once");
    }

    #[test]
    fn escape_on_the_protocols_tab_closes_a_clean_tab_and_asks_before_dropping_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Protocols));
        assert_eq!(
            names(&view(&editors).send(&[press(Named::Escape, false)], None)),
            ["Close"]
        );

        let _ = send_ssh(&mut editors, ShellMessage::New);
        let asked = editors.update(Message::Close);
        assert!(editors.is_asking());
        assert_eq!(asked.units(), 1, "the safe answer takes focus");
        assert_eq!(
            names(&view(&editors).send(&[press(Named::Escape, false)], None)),
            ["Protocols(Ssh(KeepEditing))"]
        );
        assert_eq!(
            names(&view(&editors).tap(Named::Enter)),
            ["Protocols(Ssh(KeepEditing))"]
        );
        let _ = send_ssh(&mut editors, ShellMessage::Discard);
        assert!(!editors.is_open());
    }

    #[test]
    fn opening_the_protocols_tab_reads_its_stores_in_a_task_and_other_tabs_ask_for_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);

        let color = editors.update(Message::Open(ProfileType::Color));
        let protocols = editors.update(Message::Open(ProfileType::Protocols));

        assert_eq!(color.units(), 1, "the focus only");
        assert_eq!(protocols.units(), 2, "the focus and the read of the stores");
        let switched = editors.update(Message::Switch(ProfileType::Color));
        let back = editors.update(Message::Switch(ProfileType::Protocols));
        assert_eq!(switched.units(), 0);
        assert_eq!(back.units(), 1, "switching back reads the stores again");
    }

    #[test]
    fn escape_and_enter_answer_the_cleartext_question_with_cancel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Protocols));
        let _ = editors.update(Message::Protocols(ProtocolMessage::Protocol(
            ProfileProtocol::Vnc,
        )));
        let vnc = |message| Message::Protocols(ProtocolMessage::Vnc(message));
        let _ = editors.update(vnc(ShellMessage::New));

        let asked = editors.update(vnc(ShellMessage::Edit(FormEdit::Form(
            session_editor::Message::AskCleartext,
        ))));
        assert!(editors.is_asking());
        assert_eq!(asked.units(), 1, "Cancel takes focus");
        let cancel = "Protocols(Vnc(Edit(Form(CleartextAnswered(false)))))";
        assert_eq!(
            names(&view(&editors).send(&[press(Named::Escape, false)], None)),
            [cancel]
        );
        assert_eq!(names(&view(&editors).tap(Named::Enter)), [cancel]);
        let mut ui = view(&editors);
        ui.focus(popup::focus_id(shell::QUESTION_POPUP));
        ui.tab();
        assert_eq!(
            names(&ui.tap(Named::Enter)),
            ["Protocols(Vnc(Edit(Form(CleartextAnswered(true)))))"],
            "turning it on needs a deliberate move"
        );
        let _ = VncProtocolProfile::empty(String::new());
    }

    #[test]
    fn switching_from_the_protocols_tab_with_unsaved_changes_asks_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Protocols));
        let _ = send_ssh(&mut editors, ShellMessage::New);

        let _ = editors.update(Message::Protocols(ProtocolMessage::Protocol(
            ProfileProtocol::Telnet,
        )));
        assert!(editors.is_asking(), "the protocol switch asks");
        let _ = send_ssh(&mut editors, ShellMessage::KeepEditing);

        let _ = editors.update(Message::Switch(ProfileType::Color));
        assert!(matches!(editors.open(), Some(Open::Protocols(_))));
        let _ = send_ssh(&mut editors, ShellMessage::Discard);
        assert!(
            matches!(editors.open(), Some(Open::Color(_))),
            "the tab switch, not the dropped protocol switch"
        );
    }

    #[test]
    fn tab_walks_the_protocols_tab_in_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut editors = dialog(&dir);
        let _ = editors.update(Message::Open(ProfileType::Protocols));
        let _ = send_ssh(&mut editors, ShellMessage::New);
        assert_eq!(protocol_pane(&editors).protocol(), ProfileProtocol::Ssh);
        let mut ui = view(&editors);

        let count = ui.focusables().len();
        // 6 tabs, the protocol selector, "New", the built-in entry, the name field, the form's
        // two tabs and rows, Save, set-as-default (disabled), Duplicate (disabled), Delete,
        // Close.
        assert!(
            count >= 6 + 1 + 1 + 1 + 1 + 2 + 2,
            "found {count} focusable controls"
        );
        let mut seen = Vec::new();
        for _ in 0..count {
            ui.tab();
            seen.push(ui.focused_position().expect("something has focus"));
        }
        assert_eq!(
            seen,
            (0..count).collect::<Vec<_>>(),
            "in order, none skipped"
        );
    }
}
