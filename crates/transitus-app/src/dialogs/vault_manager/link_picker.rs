//! "Add from source": searches an unlocked credential source for an item and adds a credential
//! that links to it. Only the item's title (as the credential's label), user name and host are
//! copied into the vault; the secret stays in the source and is read from it each time the
//! credential is used.
//!
//! The search runs the source's `browse` on the blocking pool, so a slow `bw` call never holds
//! the window or the vault. An answer that belongs to an earlier search is dropped.

use std::fmt;
use std::sync::Mutex;

use iced::advanced::widget::Id;
use iced::widget::{Column, column, container, row, text};
use iced::{Alignment, Length, Task};
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_vault::{
    EntryHost, EntryLabel, EntryUsername, ExternalItem, ExternalKind, ExternalLink, LinkEntry,
    SourceError, SourceId, Vault, VaultError,
};

use super::sources::SourcesEnv;
use super::{Message as Top, guard};
use crate::dialogs::form_rows;
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::key_select::key_select;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::tab_strip::TAB_PADDING;
use crate::widgets::ui::{ButtonKind, ButtonRow};

pub const SOURCE_ID: &str = "vault-manager-link-source";
pub const QUERY_ID: &str = "vault-manager-link-query";
pub const SEARCH_ID: &str = "vault-manager-link-search";
pub const UNLOCK_ID: &str = "vault-manager-link-unlock";
pub const ADD_ID: &str = "vault-manager-link-add";

/// The most items one search lists.
const LIMIT: usize = 50;

fn row_id(index: usize) -> Id {
    Id::from(format!("vault-manager-link-{index}"))
}

/// A source the picker can search.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceChoice {
    id: SourceId,
    name: String,
}

impl fmt::Display for SourceChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// Why a search failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    Locked,
    Other(String),
}

impl Failure {
    fn of(err: &VaultError) -> Self {
        match err {
            VaultError::Locked
            | VaultError::Source {
                error: SourceError::Locked,
                ..
            } => Self::Locked,
            other => Self::Other(other.to_string()),
        }
    }
}

/// Messages of the picker. Typed text is never printed (see `Debug`).
#[derive(Clone)]
pub enum Message {
    Source(SourceChoice),
    Query(String),
    Search,
    /// The answer of search number `.0`.
    Found(u64, Result<Vec<ExternalItem>, Failure>),
    Select(usize),
    Add,
    Unlock,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Select(index) => return write!(f, "Select({index})"),
            Self::Found(generation, _) => return write!(f, "Found({generation}, <redacted>)"),
            Self::Source(_) => "Source(<redacted>)",
            Self::Query(_) => "Query(<redacted>)",
            Self::Search => "Search",
            Self::Add => "Add",
            Self::Unlock => "Unlock",
        };
        f.write_str(name)
    }
}

/// What a message did beyond changing the picker.
pub enum Done {
    /// The credential that links to the chosen item was added.
    Added(CredentialRef),
    /// The user asked to unlock the searched source.
    Unlock(SourceId),
}

/// The picker's state.
pub struct LinkPicker {
    sources: Vec<SourceChoice>,
    source: Option<SourceChoice>,
    query: String,
    results: Vec<ExternalItem>,
    selected: Option<usize>,
    generation: u64,
    searching: bool,
    locked: bool,
    error: Option<String>,
}

impl LinkPicker {
    /// A picker over the sources attached to `vault`.
    pub fn new(vault: &Vault, env: Option<&SourcesEnv>) -> Self {
        let mut sources: Vec<SourceChoice> = vault
            .sources()
            .handles()
            .iter()
            .map(|handle| {
                let id = handle.id();
                let name = env
                    .and_then(|env| env.external.config(id))
                    .map_or_else(|| id.to_string(), |config| config.name);
                SourceChoice { id, name }
            })
            .collect();
        sources.sort_by_cached_key(|source| source.name.to_lowercase());
        Self {
            source: sources.first().cloned(),
            sources,
            query: String::new(),
            results: Vec::new(),
            selected: None,
            generation: 0,
            searching: false,
            locked: false,
            error: None,
        }
    }

    /// Runs the first search for the first source.
    pub fn start(&mut self, vault: &Mutex<Vault>) -> Task<Top> {
        self.search(vault)
    }

    /// Searches the chosen source for the typed query.
    fn search(&mut self, vault: &Mutex<Vault>) -> Task<Top> {
        let Some(source) = &self.source else {
            return Task::none();
        };
        self.generation += 1;
        self.error = None;
        self.locked = false;
        self.selected = None;
        let Some(handle) = guard(vault).sources().get(source.id) else {
            self.results.clear();
            self.error = Some(strings::link_picker_failed(strings::SOURCE_UNLOCK_GONE));
            return Task::none();
        };
        self.searching = true;
        let (generation, query) = (self.generation, self.query.clone());
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    handle
                        .browse(&query, LIMIT)
                        .map_err(|err| Failure::of(&err))
                })
                .await
                .unwrap_or_else(|_| {
                    Err(Failure::Other(
                        strings::SOURCE_UNLOCK_INTERRUPTED.to_owned(),
                    ))
                })
            },
            move |found| Top::Picker(Message::Found(generation, found)),
        )
    }

    /// The search number of the latest search.
    #[cfg(test)]
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub fn update(&mut self, message: Message, vault: &Mutex<Vault>) -> (Task<Top>, Option<Done>) {
        match message {
            Message::Source(source) => {
                self.source = Some(source);
                self.results.clear();
                return (self.search(vault), None);
            }
            Message::Query(typed) => self.query = typed,
            Message::Search => return (self.search(vault), None),
            Message::Found(generation, found) if generation == self.generation => {
                self.searching = false;
                match found {
                    Ok(items) => {
                        self.selected = (!items.is_empty()).then_some(0);
                        self.results = items;
                    }
                    Err(Failure::Locked) => {
                        self.results.clear();
                        self.locked = true;
                    }
                    Err(Failure::Other(reason)) => {
                        self.results.clear();
                        self.error = Some(strings::link_picker_failed(&reason));
                    }
                }
            }
            Message::Select(index) if index < self.results.len() => self.selected = Some(index),
            Message::Add => return (Task::none(), self.add(vault)),
            Message::Unlock => {
                return (
                    Task::none(),
                    self.source.as_ref().map(|source| Done::Unlock(source.id)),
                );
            }
            Message::Found(..) | Message::Select(_) => {}
        }
        (Task::none(), None)
    }

    /// Adds the credential for the selected item, labelled with its title and with its user
    /// name filled in.
    fn add(&mut self, vault: &Mutex<Vault>) -> Option<Done> {
        let source = self.source.as_ref()?;
        let item = self.results.get(self.selected?)?;
        let mut link = LinkEntry::new(ExternalLink {
            source: source.id,
            item: item.id,
            expects: ExternalKind::Password,
        });
        link.label = EntryLabel::lossy(&item.title);
        link.username = item
            .username
            .as_deref()
            .and_then(|username| EntryUsername::parse(username).ok())
            .map(Secret::new);
        link.host = item
            .host
            .as_deref()
            .and_then(|host| EntryHost::parse(host).ok());
        let id = link.id;
        match guard(vault).put_link(&link) {
            Ok(()) => Some(Done::Added(id)),
            Err(err) => {
                self.error = Some(strings::vault_change_failed(&err));
                None
            }
        }
    }

    pub fn view(&self) -> Column<'_, Top> {
        let mut content = column![form_rows::note(strings::LINK_PICKER_NOTE)].spacing(10);
        if self.sources.is_empty() {
            return content
                .push(container(text(strings::LINK_PICKER_NO_SOURCES)).height(Length::Fill))
                .push(Self::buttons(false));
        }
        content = content
            .push(form_rows::labelled(
                strings::LINK_PICKER_SOURCE,
                key_select(self.sources.clone(), self.source.clone(), |source| {
                    Top::Picker(Message::Source(source))
                })
                .id(SOURCE_ID),
            ))
            .push(form_rows::labelled(
                strings::LINK_PICKER_QUERY,
                row![
                    style::text_field(strings::LINK_PICKER_QUERY_PLACEHOLDER, &self.query)
                        .id(QUERY_ID)
                        .on_input(|typed| Top::Picker(Message::Query(typed)))
                        .on_submit(Top::Picker(Message::Search)),
                    ButtonKind::Secondary
                        .button(strings::LINK_PICKER_SEARCH)
                        .id(SEARCH_ID)
                        .on_press(Top::Picker(Message::Search)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ));
        content = content.push(self.results_view());
        if self.locked {
            content = content.push(
                row![
                    text(strings::LINK_PICKER_LOCKED).width(Length::Fill),
                    ButtonKind::Secondary
                        .button(strings::SOURCES_UNLOCK)
                        .id(UNLOCK_ID)
                        .on_press(Top::Picker(Message::Unlock)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        if let Some(error) = &self.error {
            content = content.push(text(error.as_str()).style(text::danger));
        }
        content.push(Self::buttons(self.selected.is_some()))
    }

    fn results_view(&self) -> iced::Element<'_, Top> {
        if self.searching {
            return container(text(strings::LINK_PICKER_SEARCHING))
                .height(Length::Fill)
                .into();
        }
        if self.results.is_empty() {
            let note = if self.locked || self.error.is_some() {
                ""
            } else {
                strings::LINK_PICKER_NO_RESULTS
            };
            return container(text(note)).height(Length::Fill).into();
        }
        let rows = self.results.iter().enumerate().map(|(index, item)| {
            let selected = self.selected == Some(index);
            let line = strings::link_picker_item(&item.title, item.username.as_deref());
            key_button(marked(text(line), selected, DEFAULT_TEXT_SIZE))
                .id(row_id(index))
                .width(Length::Fill)
                .padding(TAB_PADDING)
                .style(move |theme, status| style::nav_item(theme, status, selected))
                .on_press(Top::Picker(Message::Select(index)))
                .into()
        });
        container(style::scroll_form(column(rows).spacing(2)))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn buttons<'a>(can_add: bool) -> iced::Element<'a, Top> {
        ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_BACK)
                    .id(super::BACK_ID)
                    .on_press(Top::Back),
            )
            .push(
                ButtonKind::Primary
                    .button(strings::VAULT_MANAGER_ADD)
                    .id(ADD_ID)
                    .on_press_maybe(can_add.then_some(Top::Picker(Message::Add))),
            )
            .into()
    }
}
