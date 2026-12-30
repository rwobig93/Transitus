//! The Export mode: category checkboxes, a preview of what the file will hold, the passphrase
//! and the save.
//!
//! Every category starts ticked. The preview is worked out off the UI thread after each change,
//! from the selection closed over what it needs, so it shows profiles an unticked category
//! still brings along. Export checks the passphrase, asks where to save (a native dialog,
//! `.txexport`) and writes the file in the background; a cancelled dialog changes nothing.
//! Credentials go in only while the vault is unlocked: a locked vault offers Unlock, and
//! without a vault the box says why it is unavailable.

use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;

use iced::widget::{Column, column, container, row, space, text};
use iced::{Element, Length, Task};
use transitus_import::{ImportError, ItemKind, MIN_CREDENTIAL_PASSPHRASE_CHARS, Passphrase};
use zeroize::Zeroize;

use super::picker::{FileFilter, FilePicker, FileRequest, PickKind};
use super::service::{
    Cancel, Categories, Category, EXPORT_EXTENSION, ExportJob, ExportPlan, Exported, ImportExport,
    Preview, with_export_extension,
};
use crate::dialogs::secret_field::{Reveal, SecretField};
use crate::session_lock::VaultState;
use crate::strings;
use crate::style;
use crate::theme::secondary_text;
use crate::widgets::hold_reveal::hold_reveal;
use crate::widgets::key_check::key_check;
use crate::widgets::section_card::SectionCard;
use crate::widgets::ui::{ButtonKind, ButtonRow};

/// The widget id of the first category checkbox, focused when the mode opens.
pub const FIRST_ID: &str = "export-first-category";
const PASSPHRASE_ID: &str = "export-passphrase";
const CONFIRM_ID: &str = "export-confirm";
const SHOW_ID: &str = "export-show";
const EXPORT_ID: &str = "export-start";

/// Width of the category column.
const CATEGORY_WIDTH: f32 = 300.0;

/// Messages of the Export mode.
#[derive(Clone)]
pub enum Message {
    CategoryToggled(Category, bool),
    /// A preview group's header: shows or hides its names.
    GroupToggled(ItemKind),
    /// The Unlock button next to a locked vault's credentials.
    Unlock,
    /// The passphrase field changed (a secret: never printed, see `Debug`).
    Passphrase(String),
    /// The confirmation field changed (a secret, likewise).
    Confirm(String),
    RevealToggled(bool),
    /// The showing that began as this generation timed out.
    RevealExpired(u64),
    /// The Export button: checks, then asks where to save.
    Export,
    /// The save dialog closed with a path, or `None` when cancelled.
    SavePicked(Option<PathBuf>),
    /// The preview asked for as this generation is ready.
    Previewed(u64, Result<Preview, String>),
    /// The export ended.
    Finished(Result<Exported, String>),
    /// Back to the choices after a finished export.
    ExportAnother,
    /// The Close button; the window handles it.
    Close,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CategoryToggled(category, on) => write!(f, "CategoryToggled({category:?}, {on})"),
            Self::GroupToggled(kind) => write!(f, "GroupToggled({kind:?})"),
            Self::Unlock => f.write_str("Unlock"),
            Self::Passphrase(_) => f.write_str("Passphrase(<redacted>)"),
            Self::Confirm(_) => f.write_str("Confirm(<redacted>)"),
            Self::RevealToggled(on) => write!(f, "RevealToggled({on})"),
            Self::RevealExpired(generation) => write!(f, "RevealExpired({generation})"),
            Self::Export => f.write_str("Export"),
            Self::SavePicked(path) => write!(f, "SavePicked({path:?})"),
            Self::Previewed(generation, result) => write!(f, "Previewed({generation}, {result:?})"),
            Self::Finished(result) => write!(f, "Finished({result:?})"),
            Self::ExportAnother => f.write_str("ExportAnother"),
            Self::Close => f.write_str("Close"),
        }
    }
}

impl Message {
    /// Wipes typed text the message carries, for a message nobody takes.
    pub fn wipe(self) {
        if let Self::Passphrase(mut typed) | Self::Confirm(mut typed) = self {
            typed.zeroize();
        }
    }
}

/// What the Export mode needs from its window.
pub struct Env<'a> {
    pub service: &'a ImportExport,
    pub picker: &'a dyn FilePicker,
    /// The window the save dialog belongs to.
    pub window: Option<iced::window::Id>,
}

/// What the Export mode asks the app for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Show the vault unlock dialog.
    UnlockVault,
    /// An import changed something the app follows: `settings` says it changed the settings
    /// file (read it again), `profiles` that it wrote profiles (open tabs resolve them again).
    ImportApplied { settings: bool, profiles: bool },
}

/// The preview as far as it is known.
#[derive(Debug)]
enum PreviewState {
    Loading,
    Ready(Preview),
    Failed(String),
}

/// Where the export is.
#[derive(Debug)]
enum Phase {
    /// Choosing categories and typing the passphrase.
    Editing,
    /// The save dialog is open.
    Picking,
    /// The file is being written; the window asks before it closes.
    Exporting(Cancel),
    Done(Exported),
}

/// The Export mode's state.
#[derive(Debug)]
pub struct ExportState {
    categories: Categories,
    vault: VaultState,
    preview: PreviewState,
    /// Counts preview requests, so an answer to an older one is dropped.
    generation: u64,
    expanded: HashSet<ItemKind>,
    passphrase: SecretField,
    confirm: SecretField,
    reveal: Reveal,
    phase: Phase,
    /// Why the last Export did not go ahead.
    error: Option<String>,
}

impl ExportState {
    /// The mode with every category ticked; the task works out the first preview.
    pub fn new(vault: VaultState, service: &ImportExport) -> (Self, Task<Message>) {
        let mut state = Self {
            categories: Categories::default(),
            vault,
            preview: PreviewState::Loading,
            generation: 0,
            expanded: HashSet::new(),
            passphrase: SecretField::default(),
            confirm: SecretField::default(),
            reveal: Reveal::default(),
            phase: Phase::Editing,
            error: None,
        };
        let task = state.refresh(service);
        (state, task)
    }

    /// The categories and whether ticked credentials can go in now.
    pub fn plan(&self) -> ExportPlan {
        ExportPlan {
            categories: self.categories,
            credentials_available: self.vault == VaultState::Unlocked,
        }
    }

    /// Whether an export is being written.
    pub fn is_busy(&self) -> bool {
        matches!(self.phase, Phase::Exporting(_))
    }

    /// Stops a running export before it writes its file; the window is closing.
    pub fn cancel(&self) {
        if let Phase::Exporting(cancel) = &self.phase {
            cancel.cancel();
        }
    }

    /// Takes the vault's state; a change that adds or drops credentials refreshes the preview.
    pub fn set_vault(&mut self, vault: VaultState, service: &ImportExport) -> Task<Message> {
        let before = self.plan().includes_credentials();
        self.vault = vault;
        if self.plan().includes_credentials() == before {
            Task::none()
        } else {
            self.refresh(service)
        }
    }

    fn refresh(&mut self, service: &ImportExport) -> Task<Message> {
        self.generation += 1;
        self.preview = PreviewState::Loading;
        let generation = self.generation;
        service.preview_task(self.plan()).map(move |result| {
            Message::Previewed(
                generation,
                result.map_err(|error| error.text(strings::EXPORT_INTERRUPTED)),
            )
        })
    }

    fn can_edit(&self) -> bool {
        matches!(self.phase, Phase::Editing)
    }

    /// Why Export cannot start now, or `None` when it can. [`Passphrase::new`] checks an empty
    /// passphrase again when the export starts.
    fn problem(&self) -> Option<String> {
        let problem = match &self.preview {
            PreviewState::Ready(preview) if preview.total() == 0 => {
                strings::EXPORT_NOTHING_SELECTED
            }
            PreviewState::Loading => strings::EXPORT_PREVIEW_PENDING,
            // The data could not be read; the export would fail the same way.
            PreviewState::Failed(error) => return Some(error.clone()),
            PreviewState::Ready(_) if self.passphrase.is_empty() => {
                strings::EXPORT_PASSPHRASE_EMPTY
            }
            PreviewState::Ready(_)
                if self.plan().includes_credentials()
                    && self.passphrase.chars() < MIN_CREDENTIAL_PASSPHRASE_CHARS =>
            {
                return Some(strings::export_passphrase_too_short(
                    self.passphrase.chars(),
                ));
            }
            PreviewState::Ready(_) if !self.passphrase.matches(&self.confirm) => {
                strings::EXPORT_PASSPHRASE_MISMATCH
            }
            PreviewState::Ready(_) => return None,
        };
        Some(problem.to_owned())
    }

    pub fn update(&mut self, message: Message, env: &Env<'_>) -> (Task<Message>, Option<Request>) {
        let task = match message {
            Message::CategoryToggled(category, on) => {
                if !self.can_edit() || self.categories.contains(category) == on {
                    return (Task::none(), None);
                }
                self.categories.set(category, on);
                self.error = None;
                self.refresh(env.service)
            }
            Message::GroupToggled(kind) => {
                if !self.expanded.remove(&kind) {
                    self.expanded.insert(kind);
                }
                Task::none()
            }
            Message::Unlock => {
                let request = (self.vault == VaultState::Locked).then_some(Request::UnlockVault);
                return (Task::none(), request);
            }
            Message::Passphrase(typed) => {
                self.passphrase.set(typed);
                self.error = None;
                Task::none()
            }
            Message::Confirm(typed) => {
                self.confirm.set(typed);
                self.error = None;
                Task::none()
            }
            Message::RevealToggled(show) => self.reveal.toggle(show, Message::RevealExpired),
            Message::RevealExpired(generation) => {
                self.reveal.expire(generation);
                Task::none()
            }
            Message::Export => self.ask_where(env),
            Message::SavePicked(path) => self.start(path, env.service),
            Message::Previewed(generation, result) => {
                if generation == self.generation {
                    self.preview = match result {
                        Ok(preview) => PreviewState::Ready(preview),
                        Err(error) => PreviewState::Failed(error),
                    };
                }
                Task::none()
            }
            Message::Finished(result) => {
                if self.is_busy() {
                    match result {
                        Ok(exported) => {
                            self.passphrase.clear();
                            self.confirm.clear();
                            self.phase = Phase::Done(exported);
                        }
                        Err(error) => {
                            self.error = Some(error);
                            self.phase = Phase::Editing;
                        }
                    }
                }
                Task::none()
            }
            Message::ExportAnother => {
                if matches!(self.phase, Phase::Done(_)) {
                    self.phase = Phase::Editing;
                    return (self.refresh(env.service), None);
                }
                Task::none()
            }
            Message::Close => Task::none(),
        };
        (task, None)
    }

    /// Checks what Export needs and opens the save dialog.
    fn ask_where(&mut self, env: &Env<'_>) -> Task<Message> {
        if !self.can_edit() {
            return Task::none();
        }
        self.error = self.problem();
        if self.error.is_some() {
            return Task::none();
        }
        self.reveal.hide();
        self.phase = Phase::Picking;
        let request = FileRequest::new(PickKind::SaveFile, strings::EXPORT_SAVE_TITLE)
            .file_name(strings::EXPORT_FILE_NAME)
            .filter(FileFilter {
                name: strings::EXPORT_FILE_FILTER,
                extensions: &[EXPORT_EXTENSION],
            });
        env.picker
            .pick(env.window, request)
            .map(Message::SavePicked)
    }

    /// Starts writing to `path`; a cancelled dialog (`None`) goes back to the choices.
    fn start(&mut self, path: Option<PathBuf>, service: &ImportExport) -> Task<Message> {
        if !matches!(self.phase, Phase::Picking) {
            return Task::none();
        }
        self.phase = Phase::Editing;
        let Some(path) = path else {
            return Task::none();
        };
        let passphrase = match Passphrase::new_for_export(
            self.passphrase.to_secret(),
            self.plan().includes_credentials(),
        ) {
            Ok(passphrase) => passphrase,
            Err(ImportError::PassphraseTooShort { .. }) => {
                self.error = Some(strings::export_passphrase_too_short(
                    self.passphrase.chars(),
                ));
                return Task::none();
            }
            Err(_) => {
                self.error = Some(strings::EXPORT_PASSPHRASE_EMPTY.to_owned());
                return Task::none();
            }
        };
        let cancel = Cancel::default();
        self.phase = Phase::Exporting(cancel.clone());
        service
            .export_task(ExportJob {
                plan: self.plan(),
                passphrase,
                path: with_export_extension(path),
                cancel,
            })
            .map(|result| {
                Message::Finished(result.map_err(|error| error.text(strings::EXPORT_INTERRUPTED)))
            })
    }

    /// The mode's content, filling the window below the mode tabs.
    pub fn view(&self) -> Element<'_, Message> {
        if let Phase::Done(exported) = &self.phase {
            return self.done_view(exported);
        }
        let choices = row![
            container(self.categories_card()).width(CATEGORY_WIDTH),
            self.preview_card(),
        ]
        .spacing(style::SPACE_MD);
        let scrolled = style::scroll_form(
            column![
                text(strings::EXPORT_INTRO).style(secondary_text),
                choices,
                self.passphrase_card(),
            ]
            .spacing(style::SPACE_MD)
            .padding([0.0, style::SPACE_SM]),
        )
        .height(Length::Fill);
        let mut notes = column![].spacing(style::SPACE_XS);
        if let Some(error) = &self.error {
            notes = notes.push(text(error).style(text::danger));
        }
        match self.phase {
            Phase::Picking => notes = notes.push(text(strings::EXPORT_PICKING)),
            Phase::Exporting(_) => notes = notes.push(text(strings::EXPORT_RUNNING)),
            Phase::Editing | Phase::Done(_) => {}
        }
        let buttons = ButtonRow::new().push(close_button()).push(
            ButtonKind::Primary
                .button(strings::EXPORT_BUTTON)
                .id(EXPORT_ID)
                .on_press_maybe(self.can_edit().then_some(Message::Export)),
        );
        column![scrolled, notes, buttons]
            .spacing(style::SPACE_MD)
            .height(Length::Fill)
            .into()
    }

    fn categories_card(&self) -> Element<'_, Message> {
        let editable = self.can_edit();
        let mut card = SectionCard::new(strings::EXPORT_CATEGORIES);
        for category in Category::ALL {
            if category == Category::Credentials {
                card = card.push(self.credentials_row(editable));
                continue;
            }
            let check = key_check(self.categories.contains(category))
                .label(strings::export_category(category))
                .on_toggle_maybe(
                    editable.then_some(move |on| Message::CategoryToggled(category, on)),
                );
            let check = if category == Category::ALL[0] {
                check.id(FIRST_ID)
            } else {
                check
            };
            card = card.push(check);
            if category == Category::ProtocolProfiles && !self.categories.contains(category) {
                card = card.push(
                    text(strings::EXPORT_PROTOCOL_PROFILES_NOTE)
                        .size(style::TEXT_SM)
                        .style(secondary_text),
                );
            }
        }
        card.into_element()
    }

    /// Credentials: the user's choice while the vault is unlocked, otherwise an unticked box
    /// that says why, with Unlock for a locked vault.
    fn credentials_row(&self, editable: bool) -> Element<'_, Message> {
        let label = strings::export_category(Category::Credentials);
        let note = |note: &'static str| text(note).size(style::TEXT_SM).style(secondary_text);
        match self.vault {
            VaultState::Unlocked => {
                column![
                    key_check(self.categories.contains(Category::Credentials))
                        .label(label)
                        .on_toggle_maybe(editable.then_some(|on| {
                            Message::CategoryToggled(Category::Credentials, on)
                        })),
                    note(strings::EXPORT_CREDENTIALS_NOTE),
                ]
            }
            VaultState::Locked => column![
                key_check(false).label(label),
                row![
                    note(strings::EXPORT_CREDENTIALS_LOCKED).width(Length::Fill),
                    ButtonKind::Secondary
                        .button(strings::EXPORT_UNLOCK)
                        .on_press_maybe(editable.then_some(Message::Unlock)),
                ]
                .spacing(style::SPACE_SM)
                .align_y(iced::Alignment::Center),
            ],
            VaultState::Missing => column![
                key_check(false).label(label),
                note(strings::EXPORT_CREDENTIALS_NO_VAULT),
            ],
            VaultState::Unopened => column![
                key_check(false).label(label),
                note(strings::EXPORT_CREDENTIALS_UNOPENED),
            ],
        }
        .spacing(style::SPACE_XS)
        .into()
    }

    fn preview_card(&self) -> Element<'_, Message> {
        let card = SectionCard::new(strings::EXPORT_PREVIEW);
        let card = match &self.preview {
            PreviewState::Loading => card.push(text(strings::EXPORT_PREVIEW_LOADING)),
            PreviewState::Failed(error) => card.push(text(error).style(text::danger)),
            PreviewState::Ready(preview) if preview.total() == 0 => {
                card.push(text(strings::EXPORT_PREVIEW_EMPTY).style(secondary_text))
            }
            PreviewState::Ready(preview) => {
                let mut card = card;
                for group in preview.groups().iter().filter(|g| !g.names.is_empty()) {
                    let expanded = self.expanded.contains(&group.kind);
                    card = card.push(
                        ButtonKind::Ghost
                            .button(strings::export_group(
                                group.kind,
                                group.names.len(),
                                expanded,
                            ))
                            .on_press(Message::GroupToggled(group.kind)),
                    );
                    if group.referenced {
                        card = card.push(
                            text(strings::EXPORT_REFERENCED)
                                .size(style::TEXT_SM)
                                .style(secondary_text),
                        );
                    }
                    if expanded {
                        let names = Column::with_children(
                            group
                                .names
                                .iter()
                                .map(|name| text(name.as_str()).size(style::TEXT_SM).into()),
                        )
                        .spacing(2)
                        .padding([0.0, style::SPACE_MD]);
                        card = card.push(names);
                    }
                }
                card
            }
        };
        container(card.into_element()).width(Length::Fill).into()
    }

    fn passphrase_card(&self) -> Element<'_, Message> {
        let editable = self.can_edit();
        SectionCard::new(strings::EXPORT_PASSPHRASE)
            .push(
                text(strings::EXPORT_PASSPHRASE_NOTE)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            )
            .push(
                self.passphrase
                    .input(
                        PASSPHRASE_ID,
                        strings::EXPORT_PASSPHRASE_PLACEHOLDER,
                        &self.reveal,
                    )
                    .on_input_maybe(editable.then_some(Message::Passphrase))
                    .on_submit_maybe(editable.then_some(Message::Export)),
            )
            .push(
                self.confirm
                    .input(
                        CONFIRM_ID,
                        strings::EXPORT_CONFIRM_PLACEHOLDER,
                        &self.reveal,
                    )
                    .on_input_maybe(editable.then_some(Message::Confirm))
                    .on_submit_maybe(editable.then_some(Message::Export)),
            )
            .push(
                hold_reveal(self.reveal.is_shown())
                    .id(SHOW_ID)
                    .on_hold_maybe(editable.then_some(Message::RevealToggled)),
            )
            .into_element()
    }

    fn done_view<'a>(&'a self, exported: &'a Exported) -> Element<'a, Message> {
        let mut card = SectionCard::new(strings::EXPORT_DONE).push(text(strings::export_done(
            &exported.path,
            exported.preview.total(),
        )));
        for group in exported
            .preview
            .groups()
            .iter()
            .filter(|g| !g.names.is_empty())
        {
            card = card.push(
                text(strings::export_group_count(group.kind, group.names.len()))
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        }
        column![
            card.into_element(),
            space::vertical(),
            ButtonRow::new().push(close_button()).push(
                ButtonKind::Primary
                    .button(strings::EXPORT_ANOTHER)
                    .id(EXPORT_ID)
                    .on_press(Message::ExportAnother),
            ),
        ]
        .spacing(style::SPACE_MD)
        .height(Length::Fill)
        .into()
    }

    #[cfg(test)]
    pub fn categories(&self) -> Categories {
        self.categories
    }

    #[cfg(test)]
    pub fn preview(&self) -> Option<&Preview> {
        match &self.preview {
            PreviewState::Ready(preview) => Some(preview),
            PreviewState::Loading | PreviewState::Failed(_) => None,
        }
    }

    #[cfg(test)]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    #[cfg(test)]
    pub fn exported(&self) -> Option<&Exported> {
        match &self.phase {
            Phase::Done(exported) => Some(exported),
            _ => None,
        }
    }

    #[cfg(test)]
    pub fn is_picking(&self) -> bool {
        matches!(self.phase, Phase::Picking)
    }

    #[cfg(test)]
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// The window's Close button; the window asks first while an export runs.
fn close_button<'a>() -> Element<'a, Message> {
    ButtonKind::Secondary
        .button(strings::IMPORT_EXPORT_CLOSE)
        .on_press(Message::Close)
        .into()
}
