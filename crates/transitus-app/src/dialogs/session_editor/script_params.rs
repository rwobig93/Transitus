//! The Script parameters section of the General tab of a session or protocol profile: the
//! default values the scripts' parameters take for runs on that session or profile.
//!
//! The section lists the scripts that have defaults for the target and offers the others in an
//! Add script list. It edits the same `[[script.scope]]` data as the Script Properties window,
//! through [`ScopeDraft`]: a control shows the value a run would start with when the target has
//! none, and Use default goes back to it. Secrets are never offered here; they are bound per script.

use std::fmt;
use std::sync::Arc;

use iced::widget::tooltip::Position;
use iced::widget::{column, container, row, text};
use iced::{Element, Font, Length};
use transitus_core::model::{ScopeTarget, ScriptIdentity};
use transitus_script::api::{FormField, FormFieldType};

use super::Message;
use super::fields::{framed, note};
use crate::automation::panel::ScriptDetails;
use crate::automation::prompt::Edit as ValueEdit;
use crate::automation::prompt::field::{self, FocusSlot};
use crate::automation::script_windows::draft::{ParamSource, ScopeDraft, ScopeStore, VaultPick};
use crate::automation::script_windows::param_header::ParamHeader;
use crate::automation::script_windows::properties::FieldChoice;
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::named_button::with_reason;
use crate::widgets::ui::ButtonKind;

/// A script whose parameters the section can set defaults for.
#[derive(Clone, Debug)]
pub struct OfferedScript {
    pub identity: ScriptIdentity,
    pub name: String,
    /// The declared parameters.
    pub fields: Vec<FormField>,
}

impl OfferedScript {
    /// The script `details` describes; `None` when its parameters are not known, it has no
    /// settings identity or all its parameters are secrets.
    pub fn of(details: &ScriptDetails) -> Option<Self> {
        let caps = &details.caps;
        let identity = caps.identity.clone().filter(|_| !caps.pending)?;
        let fields: Vec<FormField> = caps
            .parameters
            .iter()
            .map(|parameter| parameter.field.clone())
            .collect();
        (caps.error.is_none()
            && fields
                .iter()
                .any(|field| field.field_type != FormFieldType::Secret))
        .then(|| Self {
            identity,
            name: details.display_name.clone(),
            fields,
        })
    }
}

/// What the section offers an editor: the scripts, and where their scopes are saved.
#[derive(Clone)]
pub struct ScriptOffer {
    pub scripts: Vec<OfferedScript>,
    pub store: Arc<dyn ScopeStore>,
}

/// One edit of the section.
#[derive(Clone, Debug)]
pub enum ParamsEdit {
    /// List the script, so its parameters can be given defaults.
    Add(ScriptIdentity),
    /// An edit of the Default value control of a parameter.
    Set(ScriptIdentity, String, ValueEdit),
    /// Use default turned on: drop the target's default of a parameter.
    Clear(ScriptIdentity, String),
    /// Use default turned off: the target gets its own default of a parameter.
    Override(ScriptIdentity, String),
    /// Drop the target's choice for a parameter the script does not declare any more.
    Remove(ScriptIdentity, String),
    /// Drop every default of the script for the target.
    RemoveScript(ScriptIdentity),
}

/// A script in the Add script list.
#[derive(Clone, PartialEq, Eq)]
struct AddChoice {
    identity: ScriptIdentity,
    name: String,
}

impl fmt::Display for AddChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

struct Row {
    script: OfferedScript,
    draft: ScopeDraft,
    /// Shown with its parameters: it has defaults for the target, or was added.
    listed: bool,
}

/// The defaults of every offered script for one target, being edited.
pub struct ScriptParams {
    target: ScopeTarget,
    store: Arc<dyn ScopeStore>,
    rows: Vec<Row>,
}

impl ScriptParams {
    pub fn new(offer: &ScriptOffer, target: ScopeTarget) -> Self {
        let settings = offer.store.read();
        let rows = offer
            .scripts
            .iter()
            .map(|script| {
                let entry = settings.for_script(&script.identity);
                let saved = entry.scope(target);
                Row {
                    draft: ScopeDraft::new(target, &script.fields, saved, &entry),
                    listed: saved.is_some_and(|scope| !scope.is_empty()),
                    script: script.clone(),
                }
            })
            .collect();
        Self {
            target,
            store: Arc::clone(&offer.store),
            rows,
        }
    }

    pub fn apply(&mut self, edit: ParamsEdit) {
        match edit {
            ParamsEdit::Add(identity) => {
                if let Some(row) = self.row_mut(&identity) {
                    row.listed = true;
                }
            }
            ParamsEdit::Set(identity, name, edit) => {
                if let Some(row) = self.row_mut(&identity) {
                    row.draft.edit_default(&name, edit);
                }
            }
            ParamsEdit::Clear(identity, name) => {
                if let Some(row) = self.row_mut(&identity) {
                    row.draft.clear_default(&name);
                }
            }
            ParamsEdit::Override(identity, name) => {
                if let Some(row) = self.row_mut(&identity) {
                    row.draft.start_override(&name);
                }
            }
            ParamsEdit::Remove(identity, name) => {
                if let Some(row) = self.row_mut(&identity) {
                    row.draft.remove_param(&name);
                }
            }
            ParamsEdit::RemoveScript(identity) => {
                if let Some(row) = self.row_mut(&identity) {
                    row.draft.clear_all();
                    row.listed = false;
                }
            }
        }
    }

    fn row_mut(&mut self, identity: &ScriptIdentity) -> Option<&mut Row> {
        self.rows
            .iter_mut()
            .find(|row| &row.script.identity == identity)
    }

    /// Whether saving would change a script's scope.
    pub fn is_dirty(&self) -> bool {
        self.rows.iter().any(|row| row.draft.is_dirty())
    }

    /// Why the defaults cannot be saved, naming the script.
    pub fn problem(&self) -> Option<String> {
        self.rows.iter().find_map(|row| {
            row.draft
                .error()
                .map(|error| strings::editor_script_param_invalid(&row.script.name, &error))
        })
    }

    /// Writes the scope of every script that changed; stops at the first that cannot be written.
    pub fn save(&mut self) -> Result<(), String> {
        for row in &mut self.rows {
            if !row.draft.is_dirty() {
                continue;
            }
            let scope = row
                .draft
                .to_scope()
                .map_err(|error| strings::editor_script_param_invalid(&row.script.name, &error))?;
            self.store
                .save_scope(&row.script.identity, self.target, scope.clone())
                .map_err(|error| {
                    strings::editor_script_params_not_saved(&row.script.name, &error)
                })?;
            row.listed = scope.is_some();
            row.draft.saved(scope);
        }
        Ok(())
    }

    /// The section: a card per listed script, then the Add script list.
    ///
    /// `credentials` name the vault entries a parameter is bound to; `vault_unopened` says
    /// why one is not among them.
    pub fn view<'a>(
        &'a self,
        credentials: &[CredentialName],
        vault_unopened: bool,
    ) -> Element<'a, Message> {
        let explained = match self.target {
            ScopeTarget::Session(_) => strings::EDITOR_SCRIPT_PARAMS_SESSION_NOTE,
            ScopeTarget::Profile(_) => strings::EDITOR_SCRIPT_PARAMS_PROFILE_NOTE,
        };
        let mut body = column![note(explained)].spacing(style::SPACE_SM);
        for row in self.rows.iter().filter(|row| row.listed) {
            body = body.push(Self::card(row, credentials, vault_unopened));
        }
        let unlisted: Vec<AddChoice> = self
            .rows
            .iter()
            .filter(|row| !row.listed)
            .map(|row| AddChoice {
                identity: row.script.identity.clone(),
                name: row.script.name.clone(),
            })
            .collect();
        if !unlisted.is_empty() {
            body = body.push(
                key_select(unlisted, None::<AddChoice>, |choice: AddChoice| {
                    Message::ScriptParams(ParamsEdit::Add(choice.identity))
                })
                .placeholder(strings::EDITOR_SCRIPT_PARAMS_ADD)
                .width(Length::Fixed(320.0)),
            );
        }
        body.into()
    }

    /// The Remove override button of a parameter, enabled while there is an override to remove.
    fn remove_button(has_override: bool, message: ParamsEdit) -> Element<'static, Message> {
        with_reason(
            ButtonKind::Secondary
                .compact(strings::EDITOR_SCRIPT_PARAMS_REMOVE)
                .on_press_maybe(has_override.then(|| Message::ScriptParams(message))),
            Some(strings::EDITOR_SCRIPT_PARAMS_REMOVE_TIP),
            Position::Bottom,
        )
    }

    /// How the vault field a parameter reads its value from is named, `credentials` naming
    /// the entry.
    fn vault_line(pick: &VaultPick, credentials: &[CredentialName], unopened: bool) -> String {
        let (Some(entry), Some(field)) = (pick.entry, &pick.field) else {
            return strings::SCRIPT_PROPS_VAULT_INCOMPLETE.to_owned();
        };
        let entry = credentials
            .iter()
            .find(|name| name.id == entry)
            .map_or_else(
                || {
                    if unopened {
                        strings::credential_unopened_label(entry)
                    } else {
                        strings::credential_unavailable_label(entry)
                    }
                },
                CredentialName::display,
            );
        strings::editor_script_param_vault(&entry, &FieldChoice::label_of(field))
    }

    fn card<'a>(
        row: &'a Row,
        credentials: &[CredentialName],
        vault_unopened: bool,
    ) -> Element<'a, Message> {
        let header = iced::widget::row![
            text(row.script.name.as_str())
                .size(style::TEXT_BASE)
                .font(Font::MONOSPACE)
                .width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::EDITOR_SCRIPT_PARAMS_REMOVE_SCRIPT)
                .on_press(Message::ScriptParams(ParamsEdit::RemoveScript(
                    row.script.identity.clone()
                ))),
        ]
        .spacing(style::SPACE_SM);
        let mut card = column![header].spacing(style::SPACE_XS);
        for field in &row.script.fields {
            let Some(param) = row.draft.param(&field.name) else {
                continue;
            };
            let Some(input) = param.default_input() else {
                continue;
            };
            let (identity, name) = (row.script.identity.clone(), field.name.clone());
            let mut entry = column![ParamHeader::of(field).view()].spacing(style::SPACE_XS);
            if let Some(description) = field.description.as_deref() {
                entry = entry.push(note(description));
            }
            let overriding = param.is_overriding();
            entry = entry.push(
                key_check(!overriding)
                    .label(strings::SCRIPT_PROPS_USE_DEFAULT)
                    .on_toggle({
                        let (identity, name) = (identity.clone(), name.clone());
                        move |on| {
                            Message::ScriptParams(if on {
                                ParamsEdit::Clear(identity.clone(), name.clone())
                            } else {
                                ParamsEdit::Override(identity.clone(), name.clone())
                            })
                        }
                    }),
            );
            if !overriding {
                let shown = input.inherited_text().filter(|shown| !shown.is_empty());
                card = card.push(entry.push(note(
                    shown.unwrap_or_else(|| strings::SCRIPT_PROPS_NO_DEFAULT.to_owned()),
                )));
                continue;
            }
            if param.source() == ParamSource::Vault {
                entry = entry.push(note(Self::vault_line(
                    param.vault(),
                    credentials,
                    vault_unopened,
                )));
            } else {
                let on_edit = {
                    let (identity, name) = (identity.clone(), name.clone());
                    move |edit| {
                        Message::ScriptParams(ParamsEdit::Set(identity.clone(), name.clone(), edit))
                    }
                };
                let label = field::labelled(field.label.as_deref(), &field.name);
                entry = entry.push(field::control(
                    input.field(),
                    input.entry(),
                    label,
                    on_edit,
                    &mut FocusSlot::none(),
                ));
            }
            if let Some(error) = param.error() {
                entry = entry.push(text(error).style(text::danger));
            }
            card = card.push(entry);
        }
        for name in row.draft.undeclared() {
            card = card.push(
                row![
                    column![
                        text(name).font(Font::MONOSPACE),
                        note(strings::EDITOR_SCRIPT_PARAMS_UNDECLARED),
                    ]
                    .width(Length::Fill),
                    Self::remove_button(
                        true,
                        ParamsEdit::Remove(row.script.identity.clone(), name.to_owned()),
                    ),
                ]
                .spacing(style::SPACE_SM),
            );
        }
        framed(container(card).width(Length::Fill))
    }
}

#[cfg(test)]
mod tests;
