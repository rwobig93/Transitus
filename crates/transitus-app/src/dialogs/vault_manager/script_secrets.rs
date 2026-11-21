//! The "Script secrets" tab of the credential manager: the named values scripts read with
//! `secrets.get`, kept apart from the credentials. The list shows names and how many scripts
//! each allows, never a value. New, Edit, Rename and Delete follow the credentials tab: a
//! stored value is never shown or put in a field, so an edit with an empty value keeps it, and
//! a form closes only after its one vault write (`save_script_secret` writes the name, a typed
//! value and the allowed scripts together) or when it is discarded.
//!
//! Every read and write needs the unlocked vault, which the manager only opens with. The
//! `ForbidScriptSecrets` policy does not block this tab: it only adds a note, because scripts,
//! not the person at the keyboard, are what it refuses.

use std::sync::Mutex;

use iced::advanced::widget::Id;
use iced::widget::{Column, column, container, row, space, text};
use iced::{Alignment, Element, Length, Task};
use transitus_core::model::{ScriptIdentity, ScriptSecretName};
use transitus_vault::{Vault, VaultError};
use zeroize::Zeroizing;

use super::allowed_scripts::{self, AllowedScripts, Browse, ScriptOffers};
use super::{DELETE_POPUP, Message as Top, VaultManager, focus, guard};
use crate::dialogs::popup::{Popup, PopupButton};
use crate::dialogs::secret_field::{Reveal, SecretField};
use crate::strings;
use crate::style;
use crate::widgets::field_filter::{FieldFilter, search_bar};
use crate::widgets::hold_reveal::hold_reveal;
use crate::widgets::key_button::key_button;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::tab_strip::TAB_PADDING;
use crate::widgets::ui::ButtonKind;

pub const NEW_ID: &str = "vault-manager-secret-new";
pub const SEARCH_ID: &str = "vault-manager-secret-search";
pub const EDIT_ID: &str = "vault-manager-secret-edit";
pub const RENAME_ID: &str = "vault-manager-secret-rename";
pub const DELETE_ID: &str = "vault-manager-secret-delete";
pub const NAME_ID: &str = "vault-manager-secret-name";
pub const VALUE_ID: &str = "vault-manager-secret-value";
pub const SHOW_ID: &str = "vault-manager-secret-show";

fn row_id(index: usize) -> Id {
    Id::from(format!("vault-manager-secret-{index}"))
}

/// Messages of the tab. Typed text is never printed (see `Debug`).
#[derive(Clone)]
pub enum Message {
    Select(ScriptSecretName),
    SearchChanged(String),
    SearchCleared,
    /// Ctrl+F: focus the search box.
    FocusSearch,
    New,
    Edit,
    Rename,
    Delete,
    Name(String),
    Value(String),
    Show(bool),
    /// The showing that began as this generation timed out.
    Hide(u64),
    Allowed(allowed_scripts::Message),
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Select(name) => return write!(f, "Select({name:?})"),
            Self::Show(show) => return write!(f, "Show({show})"),
            Self::Hide(generation) => return write!(f, "Hide({generation})"),
            Self::Allowed(message) => return write!(f, "Allowed({message:?})"),
            Self::SearchChanged(_) => "SearchChanged(<redacted>)",
            Self::SearchCleared => "SearchCleared",
            Self::FocusSearch => "FocusSearch",
            Self::New => "New",
            Self::Edit => "Edit",
            Self::Rename => "Rename",
            Self::Delete => "Delete",
            Self::Name(_) => "Name(<redacted>)",
            Self::Value(_) => "Value(<redacted>)",
        };
        f.write_str(name)
    }
}

/// A stored secret as the list knows it: its name and the scripts it allows.
pub(super) struct Stored {
    pub(super) name: ScriptSecretName,
    pub(super) allowed: Vec<ScriptIdentity>,
}

impl Stored {
    /// Whether `filter` admits the secret: its name or the scripts it allows. The value is
    /// never looked at.
    pub(super) fn matches(&self, filter: &FieldFilter) -> bool {
        let mut texts = vec![self.name.as_str()];
        texts.extend(self.allowed.iter().map(ScriptIdentity::as_str));
        filter.admits_any(&texts)
    }
}

/// The add or edit form.
pub(super) struct SecretForm {
    /// `None`: a new secret. An existing one keeps its name here; renaming is its own action.
    target: Option<ScriptSecretName>,
    pub(super) name: String,
    pub(super) value: SecretField,
    reveal: Reveal,
    pub(super) allowed: AllowedScripts,
}

impl SecretForm {
    pub(super) fn new() -> Self {
        Self::with(None, String::new(), Vec::new())
    }

    fn edit(stored: &Stored) -> Self {
        Self::with(
            Some(stored.name.clone()),
            stored.name.to_string(),
            stored.allowed.clone(),
        )
    }

    fn with(target: Option<ScriptSecretName>, name: String, allowed: Vec<ScriptIdentity>) -> Self {
        Self {
            target,
            name,
            value: SecretField::default(),
            reveal: Reveal::default(),
            allowed: AllowedScripts::new(allowed),
        }
    }

    fn is_dirty(&self) -> bool {
        (self.target.is_none() && !self.name.is_empty())
            || !self.value.is_empty()
            || self.allowed.is_changed()
    }

    /// Writes the form into the vault in one call. On failure nothing is written and the form
    /// is kept.
    fn save(&self, vault: &mut Vault) -> Result<(), String> {
        let name = match &self.target {
            Some(name) => name.clone(),
            None => ScriptSecretName::parse(&self.name)
                .map_err(|_| strings::SCRIPT_SECRETS_NAME_RULE.to_owned())?,
        };
        let value = (!self.value.is_empty()).then(|| self.value.to_secret());
        match (&self.target, &value) {
            (None, None) => return Err(strings::SCRIPT_SECRETS_VALUE_REQUIRED.to_owned()),
            (Some(_), None) if !self.allowed.is_changed() => return Ok(()),
            _ => {}
        }
        if self.target.is_none() {
            let taken = vault
                .script_secret_names()
                .map_err(|err| strings::vault_change_failed(&err))?
                .contains(&name);
            if taken {
                return Err(strings::vault_change_failed(
                    &VaultError::ScriptSecretNameTaken,
                ));
            }
        }
        vault
            .save_script_secret(&name, value, self.allowed.list().to_vec())
            .map(|_created| ())
            .map_err(|err| strings::vault_change_failed(&err))
    }
}

/// What the tab shows.
pub(super) enum SecretsView {
    List,
    Form(Box<SecretForm>),
    Rename {
        from: ScriptSecretName,
        name: String,
    },
    Delete(ScriptSecretName),
}

/// The tab's state.
pub struct ScriptSecrets {
    pub(super) entries: Vec<Stored>,
    selected: Option<ScriptSecretName>,
    /// The search; view-only and never saved.
    filter: FieldFilter,
    pub(super) view: SecretsView,
    pub(super) error: Option<String>,
    /// The administrator forbids scripts to use script secrets.
    forbidden: bool,
    offers: ScriptOffers,
}

impl ScriptSecrets {
    pub fn new(offers: ScriptOffers, forbidden: bool) -> Self {
        Self {
            entries: Vec::new(),
            selected: None,
            filter: FieldFilter::default(),
            view: SecretsView::List,
            error: None,
            forbidden,
            offers,
        }
    }

    pub fn set_offers(&mut self, offers: ScriptOffers) {
        self.offers = offers;
    }

    /// What the allowed lists offer, which the entry form's list of scripts offers too.
    pub(super) fn offers(&self) -> &ScriptOffers {
        &self.offers
    }

    /// The scripts the allowed lists offer for `query`.
    #[cfg(test)]
    pub(super) fn offered(&self, query: &str) -> Vec<String> {
        self.offers.options(&[], query)
    }

    pub fn set_forbidden(&mut self, forbidden: bool) {
        self.forbidden = forbidden;
    }

    /// Reads the names and allowed scripts again; keeps the selection while the secret exists.
    /// A secret whose allowed list cannot be read is left out, so it cannot be edited into an
    /// empty list.
    pub fn refresh(&mut self, vault: &Vault) {
        match vault.script_secrets_with_allowed() {
            Ok(secrets) => {
                self.entries = secrets
                    .into_iter()
                    .filter_map(|(name, allowed)| match allowed {
                        Ok(allowed) => Some(Stored { name, allowed }),
                        Err(err) => {
                            self.error =
                                Some(strings::script_secrets_list_failed(&err.to_string()));
                            None
                        }
                    })
                    .collect();
            }
            Err(err) => self.error = Some(strings::script_secrets_list_failed(&err.to_string())),
        }
        if !self
            .entries
            .iter()
            .any(|stored| Some(&stored.name) == self.selected.as_ref())
        {
            self.selected = None;
        }
    }

    pub fn is_list(&self) -> bool {
        matches!(self.view, SecretsView::List)
    }

    /// Whether the delete question is up.
    pub fn is_question(&self) -> bool {
        matches!(self.view, SecretsView::Delete(_))
    }

    /// Whether a form or the rename field is shown.
    pub fn is_editing(&self) -> bool {
        matches!(self.view, SecretsView::Form(_) | SecretsView::Rename { .. })
    }

    pub fn is_dirty(&self) -> bool {
        match &self.view {
            SecretsView::Form(form) => form.is_dirty(),
            SecretsView::Rename { from, name } => name != from.as_str(),
            SecretsView::List | SecretsView::Delete(_) => false,
        }
    }

    /// Back to the list; whatever the form held is wiped as it is dropped.
    pub fn reset(&mut self) {
        self.view = SecretsView::List;
        self.error = None;
    }

    /// The list again after a write, focused once the new names are read.
    fn show_list(&mut self) -> Task<Top> {
        self.view = SecretsView::List;
        self.focus_list()
    }

    pub fn focus_list(&self) -> Task<Top> {
        if self.visible().next().is_none() {
            focus(NEW_ID)
        } else {
            focus(row_id(0))
        }
    }

    /// The first field of the form or the rename field.
    pub fn focus_form(&self) -> Task<Top> {
        match &self.view {
            SecretsView::Form(form) if form.target.is_some() => focus(VALUE_ID),
            _ => focus(NAME_ID),
        }
    }

    fn selected(&self) -> Option<&Stored> {
        let name = self.selected.as_ref()?;
        self.entries.iter().find(|stored| &stored.name == name)
    }

    /// The secrets the search admits, in list order.
    fn visible(&self) -> impl Iterator<Item = &Stored> {
        self.entries
            .iter()
            .filter(|stored| stored.matches(&self.filter))
    }

    /// Applies a new search text. A selected secret the search hides is deselected, so Edit,
    /// Rename and Delete cannot act on a row that is not shown.
    fn set_search(&mut self, text: String) {
        self.filter.set(text);
        let hidden = self
            .selected()
            .is_some_and(|stored| !stored.matches(&self.filter));
        if hidden {
            self.selected = None;
        }
    }

    fn show(&mut self, view: SecretsView) -> Task<Top> {
        self.error = None;
        self.view = view;
        match &self.view {
            SecretsView::Delete(_) => crate::dialogs::popup::focus(DELETE_POPUP),
            _ => self.focus_form(),
        }
    }

    /// Handles the tab's own messages: the list's actions, typing and the allowed scripts.
    pub fn update(&mut self, message: Message, browse: &Browse) -> Task<Top> {
        let in_list = self.is_list();
        match message {
            Message::Select(name) if in_list => self.selected = Some(name),
            Message::SearchChanged(text) if in_list => self.set_search(text),
            Message::SearchCleared if in_list => self.filter.clear(),
            Message::FocusSearch if in_list => return focus(SEARCH_ID),
            Message::New if in_list => {
                return self.show(SecretsView::Form(Box::new(SecretForm::new())));
            }
            Message::Edit if in_list => {
                if let Some(stored) = self.selected() {
                    let form = SecretForm::edit(stored);
                    return self.show(SecretsView::Form(Box::new(form)));
                }
            }
            Message::Rename if in_list => {
                if let Some(stored) = self.selected() {
                    let (from, name) = (stored.name.clone(), stored.name.to_string());
                    return self.show(SecretsView::Rename { from, name });
                }
            }
            Message::Delete if in_list => {
                if let Some(stored) = self.selected() {
                    let name = stored.name.clone();
                    return self.show(SecretsView::Delete(name));
                }
            }
            Message::Name(typed) => match &mut self.view {
                SecretsView::Form(form) if form.target.is_none() => form.name = typed,
                SecretsView::Rename { name, .. } => *name = typed,
                _ => {}
            },
            Message::Value(typed) => match &mut self.view {
                SecretsView::Form(form) => form.value.set(typed),
                _ => drop(Zeroizing::new(typed)),
            },
            Message::Show(show) => {
                if let SecretsView::Form(form) = &mut self.view {
                    return form
                        .reveal
                        .toggle(show, |generation| Top::Secrets(Message::Hide(generation)));
                }
            }
            Message::Hide(generation) => {
                if let SecretsView::Form(form) = &mut self.view {
                    form.reveal.expire(generation);
                }
            }
            Message::Allowed(message) => {
                if let SecretsView::Form(form) = &mut self.view {
                    return form
                        .allowed
                        .update(message, &self.offers, browse)
                        .map(|message| Top::Secrets(Message::Allowed(message)));
                }
            }
            Message::Select(_)
            | Message::SearchChanged(_)
            | Message::SearchCleared
            | Message::FocusSearch
            | Message::New
            | Message::Edit
            | Message::Rename
            | Message::Delete => {}
        }
        Task::none()
    }

    /// Saves the form or the new name, returning to the list when the vault took it.
    pub fn save(&mut self, vault: &Mutex<Vault>) -> Task<Top> {
        let result = match &mut self.view {
            SecretsView::Form(form) => {
                form.reveal.hide();
                form.save(&mut guard(vault))
            }
            SecretsView::Rename { from, name } => Self::rename(from, name, &mut guard(vault)),
            SecretsView::List | SecretsView::Delete(_) => return Task::none(),
        };
        match result {
            Ok(()) => {
                self.error = None;
                self.refresh(&guard(vault));
                self.show_list()
            }
            Err(error) => {
                self.error = Some(error);
                Task::none()
            }
        }
    }

    fn rename(from: &ScriptSecretName, name: &str, vault: &mut Vault) -> Result<(), String> {
        let new = ScriptSecretName::parse(name)
            .map_err(|_| strings::SCRIPT_SECRETS_NAME_RULE.to_owned())?;
        if &new == from {
            return Ok(());
        }
        vault
            .rename_script_secret(from, &new)
            .map_err(|err| strings::vault_change_failed(&err))
    }

    pub fn confirm_delete(&mut self, vault: &Mutex<Vault>) -> Task<Top> {
        let SecretsView::Delete(name) = &self.view else {
            return Task::none();
        };
        let mut vault = guard(vault);
        let failure = match vault.delete_script_secret(name) {
            Ok(()) => {
                tracing::info!("script secret deleted");
                None
            }
            Err(err) => Some(strings::vault_change_failed(&err)),
        };
        self.error = failure;
        self.refresh(&vault);
        self.show_list()
    }

    /// The window title of the page.
    pub fn title(&self) -> &'static str {
        match &self.view {
            SecretsView::List | SecretsView::Delete(_) => strings::VAULT_MANAGER_TITLE,
            SecretsView::Form(form) if form.target.is_some() => strings::SCRIPT_SECRETS_EDIT_TITLE,
            SecretsView::Form(_) => strings::SCRIPT_SECRETS_NEW_TITLE,
            SecretsView::Rename { .. } => strings::SCRIPT_SECRETS_RENAME_TITLE,
        }
    }

    /// The page under the title and the tab strip.
    pub fn body(&self) -> Column<'_, Top> {
        let content = match &self.view {
            SecretsView::List | SecretsView::Delete(_) => self.list_view(),
            SecretsView::Form(form) => self.form_view(form),
            SecretsView::Rename { name, .. } => Self::rename_view(name),
        };
        match &self.error {
            Some(error) => content.push(text(error.as_str()).style(text::danger)),
            None => content,
        }
    }

    /// The delete question over the list; "Keep" is the safe answer.
    pub fn question(&self) -> Option<Popup<'_, Top>> {
        let SecretsView::Delete(name) = &self.view else {
            return None;
        };
        Some(
            Popup::new(
                DELETE_POPUP,
                strings::SCRIPT_SECRETS_DELETE_TITLE,
                Top::Back,
            )
            .text(strings::script_secrets_delete_question(name.as_str()))
            .button(PopupButton::new(strings::VAULT_MANAGER_KEEP, Top::Back).safe())
            .button(PopupButton::new(strings::VAULT_MANAGER_DELETE, Top::ConfirmDelete).danger()),
        )
    }

    fn list_view(&self) -> Column<'_, Top> {
        let mut content = column![].spacing(10).height(Length::Fill);
        if self.entries.is_empty() {
            content =
                content.push(container(text(strings::SCRIPT_SECRETS_EMPTY)).height(Length::Fill));
        } else {
            content = content.push(search_bar(
                strings::SCRIPT_SECRETS_SEARCH,
                self.filter.query(),
                SEARCH_ID.into(),
                strings::VAULT_MANAGER_CLEAR_SEARCH,
                |text| Top::Secrets(Message::SearchChanged(text)),
                Top::Secrets(Message::SearchCleared),
            ));
            let rows: Vec<Element<'_, Top>> = self
                .visible()
                .enumerate()
                .map(|(index, stored)| {
                    let selected = self.selected.as_ref() == Some(&stored.name);
                    key_button(marked(
                        Self::list_row(stored, selected),
                        selected,
                        DEFAULT_TEXT_SIZE,
                    ))
                    .id(row_id(index))
                    .width(Length::Fill)
                    .padding(TAB_PADDING)
                    .style(move |theme, status| style::list_item(theme, status, selected))
                    .on_press(Top::Secrets(Message::Select(stored.name.clone())))
                    .on_double_click(Top::Secrets(Message::Edit))
                    .into()
                })
                .collect();
            content = content.push(if rows.is_empty() {
                container(text(strings::SCRIPT_SECRETS_NO_MATCHES)).height(Length::Fill)
            } else {
                container(style::scroll(column(rows).spacing(4)))
                    .width(Length::Fill)
                    .height(Length::Fill)
            });
        }
        let chosen = self.selected.is_some();
        let pick = |label, id, message| {
            ButtonKind::Secondary
                .button(label)
                .id(id)
                .on_press_maybe(chosen.then_some(Top::Secrets(message)))
        };
        content = content.push(
            row![
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_NEW)
                    .id(NEW_ID)
                    .on_press(Top::Secrets(Message::New)),
                pick(strings::VAULT_MANAGER_EDIT, EDIT_ID, Message::Edit),
                pick(strings::VAULT_MANAGER_RENAME, RENAME_ID, Message::Rename),
                pick(strings::VAULT_MANAGER_DELETE, DELETE_ID, Message::Delete),
                space::horizontal(),
                ButtonKind::Secondary
                    .button(strings::VAULT_LOCK_BUTTON)
                    .id(super::LOCK_ID)
                    .on_press(Top::Lock),
                ButtonKind::Secondary
                    .button(strings::VAULT_UNLOCK_CLOSE)
                    .id(super::CLOSE_ID)
                    .on_press(Top::Close),
            ]
            .spacing(8),
        );
        content = content.push(VaultManager::note(strings::SCRIPT_SECRETS_NOTE));
        if self.forbidden {
            content = content.push(text(strings::SCRIPT_SECRETS_FORBIDDEN));
        }
        content
    }

    /// A name with how many scripts the secret allows; none allowed stands out, since no
    /// script can read the secret then.
    fn list_row(stored: &Stored, selected: bool) -> Element<'_, Top> {
        let count = match stored.allowed.len() {
            0 => text(strings::SCRIPT_SECRETS_NONE_ALLOWED).size(style::TEXT_SM),
            count => text(strings::script_secrets_allowed_count(count)).size(style::TEXT_SM),
        };
        // The selected row's fill sets its own text color, which a style here would override.
        let count = match (stored.allowed.is_empty(), selected) {
            (_, true) => count,
            (true, false) => count.style(text::warning),
            (false, false) => count.style(crate::theme::secondary_text),
        };
        row![text(stored.name.as_str()), space::horizontal(), count,]
            .spacing(8)
            .align_y(Alignment::Center)
            .into()
    }

    fn labelled<'a>(label: &'static str, control: impl Into<Element<'a, Top>>) -> Element<'a, Top> {
        row![text(label).width(150), control.into()]
            .spacing(12)
            .into()
    }

    fn name_problem<'a>(name: &str) -> Option<Element<'a, Top>> {
        (!name.is_empty() && ScriptSecretName::parse(name).is_err()).then(|| {
            text(strings::SCRIPT_SECRETS_NAME_RULE)
                .size(style::TEXT_SM)
                .style(text::danger)
                .into()
        })
    }

    fn form_view<'a>(&'a self, form: &'a SecretForm) -> Column<'a, Top> {
        let editing = form.target.is_some();
        let name: Element<'a, Top> = match &form.target {
            Some(name) => text(name.as_str()).into(),
            None => style::text_field(strings::SCRIPT_SECRETS_NAME_PLACEHOLDER, &form.name)
                .id(NAME_ID)
                .on_input(|typed| Top::Secrets(Message::Name(typed)))
                .on_submit(Top::Save)
                .into(),
        };
        let mut content =
            column![Self::labelled(strings::SCRIPT_SECRETS_NAME_LABEL, name)].spacing(10);
        content = content.extend(Self::name_problem(&form.name).filter(|_| !editing));
        content = content.push(Self::labelled(
            if editing {
                strings::SCRIPT_SECRETS_NEW_VALUE_LABEL
            } else {
                strings::SCRIPT_SECRETS_VALUE_LABEL
            },
            form.value
                .input(VALUE_ID, "", &form.reveal)
                .on_input(|typed| Top::Secrets(Message::Value(typed)))
                .on_submit(Top::Save),
        ));
        if editing {
            content = content.push(VaultManager::note(strings::SCRIPT_SECRETS_KEEP_VALUE));
        }
        content = content.push(
            hold_reveal(form.reveal.is_shown())
                .id(SHOW_ID)
                .on_hold(|show| Top::Secrets(Message::Show(show))),
        );
        let heading = if editing && !form.value.is_empty() {
            strings::ALLOWED_SCRIPTS_NEW_VALUE_HEADING
        } else {
            strings::ALLOWED_SCRIPTS_HEADING
        };
        content
            .push(form.allowed.view(
                &self.offers,
                heading,
                strings::ALLOWED_SCRIPTS_NONE,
                |message| Top::Secrets(Message::Allowed(message)),
                &Top::Save,
            ))
            .push(VaultManager::editing_buttons())
    }

    fn rename_view(name: &str) -> Column<'_, Top> {
        column![
            Self::labelled(
                strings::SCRIPT_SECRETS_NAME_LABEL,
                style::text_field(strings::SCRIPT_SECRETS_NAME_PLACEHOLDER, name)
                    .id(NAME_ID)
                    .on_input(|typed| Top::Secrets(Message::Name(typed)))
                    .on_submit(Top::Save),
            ),
            VaultManager::note(strings::SCRIPT_SECRETS_RENAME_NOTE),
        ]
        .extend(Self::name_problem(name))
        .push(VaultManager::editing_buttons())
        .spacing(10)
    }
}
