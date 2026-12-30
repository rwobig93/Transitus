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
//! - [`color`], [`highlight`], [`keepalive`], [`key_mapping`], [`ssh_config`] and [`button_bar`] are the per-type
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
pub mod key_mapping;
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
    KeyMapping => Pane<key_mapping::KeyMappingEditor>,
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
    /// The vault could not be opened, which the editors opened from now on say.
    vault_unopened: bool,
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
            vault_unopened: false,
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

    /// Says that the vault could not be opened; the app calls it once, before any dialog opens.
    pub fn set_vault_unopened(&mut self, unopened: bool) {
        self.vault_unopened = unopened;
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
            vault_unopened: self.vault_unopened,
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
mod tests;
