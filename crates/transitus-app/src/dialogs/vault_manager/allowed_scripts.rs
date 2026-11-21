//! The "Allowed scripts" part of the script secret form: the scripts that may read the secret,
//! named the way the script host names the script it runs ([`ScriptIdentity`]).
//!
//! A script is added from the script library through a searchable picker (a library name or
//! `builtin:<path>`, exactly as the library lists it) or by the path of any script file, which
//! the host's own [`ScriptIdentities`] turns into the identity it will derive when that file
//! runs: a file inside the library or the built-in folder gets that identity, any other file
//! `file:<canonical path>`. An entry whose script is no longer found is marked so a stale entry
//! after a rename or move is easy to spot and remove.
//!
//! The editor changes a copy of the list; the form writes it with the secret.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iced::advanced::widget::Id;
use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length, Task, window};
use transitus_core::model::ScriptIdentity;
use transitus_script::host::ScriptIdentities;
use transitus_vault::MAX_ALLOWED_SCRIPTS;

use crate::import_export::picker::{FileFilter, FilePicker, FileRequest, NativePicker, PickKind};
use crate::strings;
use crate::style;
use crate::widgets::filter_select::{contains_ignore_case, filter_select};
use crate::widgets::ui::{ButtonKind, SectionHeader};

pub const QUERY_ID: &str = "vault-manager-allowed-query";
pub const PATH_ID: &str = "vault-manager-allowed-path";
pub const BROWSE_ID: &str = "vault-manager-allowed-browse";
pub const ADD_ID: &str = "vault-manager-allowed-add";

/// The extensions of the scripts the host runs.
const SCRIPT_EXTENSIONS: &[&str] = &["lua", "luau", "js", "mjs", "py"];

fn remove_id(index: usize) -> Id {
    Id::from(format!("vault-manager-allowed-remove-{index}"))
}

/// What the editor offers to allow and how it finds out whether a listed script still exists.
#[derive(Clone, Default)]
pub struct ScriptOffers {
    /// The library names and `builtin:<path>` names the host lists; `None` while there is no
    /// library or script host.
    names: Option<Arc<[String]>>,
    identities: Option<ScriptIdentities>,
}

impl ScriptOffers {
    pub fn new(names: Option<Arc<[String]>>, identities: Option<ScriptIdentities>) -> Self {
        Self { names, identities }
    }

    /// Whether the script `identity` names still exists; a library script is taken as found
    /// while the library cannot be listed.
    fn found(&self, identity: &ScriptIdentity) -> bool {
        match (
            &self.names,
            identity.as_str().strip_prefix(ScriptIdentity::FILE_PREFIX),
        ) {
            (_, Some(path)) => Path::new(path).exists(),
            (Some(names), None) => names.iter().any(|name| name == identity.as_str()),
            (None, None) => true,
        }
    }

    /// The listed scripts not yet in `list` that contain `query`.
    pub(super) fn options(&self, list: &[ScriptIdentity], query: &str) -> Vec<String> {
        self.names
            .iter()
            .flat_map(|names| names.iter())
            .filter(|name| !list.iter().any(|listed| listed.as_str() == name.as_str()))
            .filter(|name| contains_ignore_case(name, query))
            .cloned()
            .collect()
    }

    fn identify(&self, path: &Path) -> Option<ScriptIdentity> {
        match &self.identities {
            Some(identities) => identities.identify(path),
            None => ScriptIdentity::file(&fs::canonicalize(path).ok()?).ok(),
        }
    }
}

/// Asks for a script file, in front of the window that owns the editor.
#[derive(Clone)]
pub struct Browse {
    picker: Arc<dyn FilePicker>,
    parent: Option<window::Id>,
}

impl Browse {
    pub fn native() -> Self {
        Self::with_picker(NativePicker::shared())
    }

    pub fn with_picker(picker: Arc<dyn FilePicker>) -> Self {
        Self {
            picker,
            parent: None,
        }
    }

    pub fn set_parent(&mut self, parent: Option<window::Id>) {
        self.parent = parent;
    }

    /// Shows the dialog `request` describes in front of the window.
    pub(super) fn request(&self, request: FileRequest) -> Task<Option<PathBuf>> {
        self.picker.pick(self.parent, request)
    }

    fn pick(&self) -> Task<Message> {
        let request = FileRequest::new(PickKind::OpenFile, strings::ALLOWED_SCRIPTS_BROWSE_TITLE)
            .filter(FileFilter {
                name: strings::ALLOWED_SCRIPTS_FILTER_NAME,
                extensions: SCRIPT_EXTENSIONS,
            });
        self.picker.pick(self.parent, request).map(Message::Browsed)
    }
}

/// Messages of the editor. Typed text is never printed (see `Debug`).
#[derive(Clone)]
pub enum Message {
    Query(String),
    /// A script of the library, by its listed name.
    Pick(String),
    /// Enter in the picker: adds the first script it still offers.
    SubmitQuery,
    Path(String),
    Browse,
    Browsed(Option<PathBuf>),
    Add,
    Remove(usize),
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Remove(index) => return write!(f, "Remove({index})"),
            Self::Query(_) => "Query(<redacted>)",
            Self::Pick(_) => "Pick(<redacted>)",
            Self::SubmitQuery => "SubmitQuery",
            Self::Path(_) => "Path(<redacted>)",
            Self::Browse => "Browse",
            Self::Browsed(_) => "Browsed(<redacted>)",
            Self::Add => "Add",
        };
        f.write_str(name)
    }
}

/// Why the last add did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Note {
    MissingFile,
    UnusablePath,
    Duplicate,
    Limit,
}

impl Note {
    fn text(self) -> String {
        match self {
            Self::MissingFile => strings::ALLOWED_SCRIPTS_MISSING_FILE.to_owned(),
            Self::UnusablePath => strings::ALLOWED_SCRIPTS_UNUSABLE_PATH.to_owned(),
            Self::Duplicate => strings::ALLOWED_SCRIPTS_DUPLICATE.to_owned(),
            Self::Limit => strings::allowed_scripts_limit(),
        }
    }
}

/// The allowed scripts of one secret as the form edits them.
pub struct AllowedScripts {
    list: Vec<ScriptIdentity>,
    original: Vec<ScriptIdentity>,
    query: String,
    path: String,
    note: Option<Note>,
}

impl AllowedScripts {
    pub fn new(list: Vec<ScriptIdentity>) -> Self {
        Self {
            original: list.clone(),
            list,
            query: String::new(),
            path: String::new(),
            note: None,
        }
    }

    pub fn list(&self) -> &[ScriptIdentity] {
        &self.list
    }

    /// Whether the list differs from the one the form opened with.
    pub fn is_changed(&self) -> bool {
        self.list != self.original
    }

    pub fn update(
        &mut self,
        message: Message,
        offers: &ScriptOffers,
        browse: &Browse,
    ) -> Task<Message> {
        match message {
            Message::Query(query) => {
                self.query = query;
                self.note = None;
            }
            Message::Pick(name) => {
                match ScriptIdentity::parse(&name) {
                    Ok(identity) => self.insert(identity),
                    Err(_) => self.note = Some(Note::UnusablePath),
                }
                self.query.clear();
            }
            Message::SubmitQuery => {
                let first = offers.options(&self.list, &self.query).into_iter().next();
                if let Some(name) = first {
                    return self.update(Message::Pick(name), offers, browse);
                }
            }
            Message::Path(path) => {
                self.path = path;
                self.note = None;
            }
            Message::Browse => return browse.pick(),
            Message::Browsed(Some(path)) => {
                self.path = path.display().to_string();
                self.add_path(offers);
            }
            Message::Browsed(None) => {}
            Message::Add => self.add_path(offers),
            Message::Remove(index) if index < self.list.len() => {
                self.list.remove(index);
                self.note = None;
            }
            Message::Remove(_) => {}
        }
        Task::none()
    }

    /// Adds the script file at the typed path under the identity the host will derive for it.
    fn add_path(&mut self, offers: &ScriptOffers) {
        let typed = self.path.trim();
        if typed.is_empty() {
            return;
        }
        let path = Path::new(typed);
        if !path.is_file() {
            self.note = Some(Note::MissingFile);
            return;
        }
        match offers.identify(path) {
            Some(identity) => {
                self.insert(identity);
                if self.note != Some(Note::Limit) {
                    self.path.clear();
                }
            }
            None => self.note = Some(Note::UnusablePath),
        }
    }

    fn insert(&mut self, identity: ScriptIdentity) {
        if self.list.contains(&identity) {
            self.note = Some(Note::Duplicate);
        } else if self.list.len() >= MAX_ALLOWED_SCRIPTS {
            self.note = Some(Note::Limit);
        } else {
            self.list.push(identity);
            self.note = None;
        }
    }

    fn at_limit(&self) -> bool {
        self.list.len() >= MAX_ALLOWED_SCRIPTS
    }

    /// The editor under `heading`, saying `empty` while the list is empty. `wrap` lifts its
    /// messages into the form's, and `save` is what Enter sends in a field with nothing typed
    /// to add.
    pub fn view<'a, M: Clone + 'a>(
        &'a self,
        offers: &'a ScriptOffers,
        heading: &'static str,
        empty: &'static str,
        wrap: fn(Message) -> M,
        save: &M,
    ) -> Element<'a, M> {
        let mut content = column![SectionHeader::new(heading)].spacing(8);
        if self.list.is_empty() {
            content = content.push(quiet(empty.to_owned()));
        }
        for (index, identity) in self.list.iter().enumerate() {
            content = content.push(Self::entry_row(
                index,
                identity,
                offers.found(identity),
                wrap,
            ));
        }
        content = content.push(Self::labelled(
            strings::ALLOWED_SCRIPTS_LIBRARY_LABEL,
            self.picker(offers, wrap, save),
        ));
        content = content.push(Self::labelled(
            strings::ALLOWED_SCRIPTS_PATH_LABEL,
            self.path_row(wrap, save),
        ));
        if self.at_limit() {
            content = content.push(quiet(Note::Limit.text()));
        } else if let Some(note) = self.note {
            content = content.push(text(note.text()).size(style::TEXT_SM).style(text::danger));
        }
        content.into()
    }

    fn labelled<'a, M: 'a>(
        label: &'static str,
        control: impl Into<Element<'a, M>>,
    ) -> Element<'a, M> {
        row![text(label).width(150), control.into()]
            .spacing(12)
            .into()
    }

    fn entry_row<'a, M: Clone + 'a>(
        index: usize,
        identity: &'a ScriptIdentity,
        found: bool,
        wrap: fn(Message) -> M,
    ) -> Element<'a, M> {
        let whole = identity.as_str();
        let (label, builtin) = match whole.strip_prefix(ScriptIdentity::BUILTIN_PREFIX) {
            Some(path) => (path, true),
            None => (
                whole
                    .strip_prefix(ScriptIdentity::FILE_PREFIX)
                    .unwrap_or(whole),
                false,
            ),
        };
        let mut line = row![text(label)].spacing(8).align_y(Alignment::Center);
        if builtin {
            line = line.push(quiet(strings::ALLOWED_SCRIPTS_BUILTIN_TAG.to_owned()));
        }
        if !found {
            line = line.push(quiet(strings::ALLOWED_SCRIPTS_NOT_FOUND.to_owned()));
        }
        row![
            container(line).width(Length::Fill),
            ButtonKind::Secondary
                .button(strings::ALLOWED_SCRIPTS_REMOVE)
                .id(remove_id(index))
                .on_press(wrap(Message::Remove(index))),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    }

    fn picker<'a, M: Clone + 'a>(
        &'a self,
        offers: &'a ScriptOffers,
        wrap: fn(Message) -> M,
        save: &M,
    ) -> Element<'a, M> {
        if offers.names.is_none() {
            return quiet(strings::ALLOWED_SCRIPTS_NO_LIBRARY.to_owned());
        }
        let submit = if self.query.trim().is_empty() {
            save.clone()
        } else {
            wrap(Message::SubmitQuery)
        };
        filter_select(
            offers.options(&self.list, &self.query),
            &self.query,
            move |query| wrap(Message::Query(query)),
            move |name| wrap(Message::Pick(name)),
        )
        .id(QUERY_ID)
        .placeholder(strings::ALLOWED_SCRIPTS_LIBRARY_PLACEHOLDER)
        .empty_text(strings::ALLOWED_SCRIPTS_LIBRARY_EMPTY)
        .on_submit(submit)
        .into()
    }

    fn path_row<'a, M: Clone + 'a>(&'a self, wrap: fn(Message) -> M, save: &M) -> Element<'a, M> {
        let submit = if self.path.trim().is_empty() {
            save.clone()
        } else {
            wrap(Message::Add)
        };
        row![
            style::text_field(strings::ALLOWED_SCRIPTS_PATH_PLACEHOLDER, &self.path)
                .id(PATH_ID)
                .on_input(move |path| wrap(Message::Path(path)))
                .on_submit(submit),
            ButtonKind::Secondary
                .button(strings::ALLOWED_SCRIPTS_BROWSE)
                .id(BROWSE_ID)
                .on_press(wrap(Message::Browse)),
            ButtonKind::Secondary
                .button(strings::ALLOWED_SCRIPTS_ADD)
                .id(ADD_ID)
                .on_press_maybe(
                    (!self.at_limit() && !self.path.trim().is_empty())
                        .then_some(wrap(Message::Add))
                ),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    }
}

/// Small text in the secondary color.
fn quiet<'a, M: 'a>(content: String) -> Element<'a, M> {
    text(content)
        .size(style::TEXT_SM)
        .style(crate::theme::secondary_text)
        .into()
}
