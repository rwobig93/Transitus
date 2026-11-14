//! The Script parameters section of the General tab of a session or protocol profile: the
//! default values the scripts' parameters take for runs on that session or profile.
//!
//! The section lists the scripts that have defaults for the target and offers the others in an
//! Add script list. It edits the same `[[script.scope]]` data as the Script Properties window,
//! through [`ScopeDraft`]: a control shows the value a run would start with when the target has
//! none, and Clear goes back to it. Secrets are never offered here; they are bound per script.

use std::fmt;
use std::sync::Arc;

use iced::widget::{column, container, row, text};
use iced::{Element, Font, Length};
use transitus_core::model::{ScopeTarget, ScriptIdentity};
use transitus_script::api::{FormField, FormFieldType};

use super::Message;
use super::fields::{framed, note};
use crate::automation::panel::ScriptDetails;
use crate::automation::prompt::Edit as ValueEdit;
use crate::automation::prompt::field::{self, FocusSlot};
use crate::automation::script_windows::draft::{ScopeDraft, ScopeStore};
use crate::strings;
use crate::style;
use crate::widgets::key_select::key_select;
use crate::widgets::ui::{ButtonKind, SectionHeader};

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
    /// Drop the target's default of a parameter.
    Clear(ScriptIdentity, String),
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
    pub fn view(&self) -> Element<'_, Message> {
        let explained = match self.target {
            ScopeTarget::Session(_) => strings::EDITOR_SCRIPT_PARAMS_SESSION_NOTE,
            ScopeTarget::Profile(_) => strings::EDITOR_SCRIPT_PARAMS_PROFILE_NOTE,
        };
        let mut body = column![
            SectionHeader::new(strings::EDITOR_SCRIPT_PARAMS),
            note(explained),
        ]
        .spacing(style::SPACE_SM);
        for row in self.rows.iter().filter(|row| row.listed) {
            body = body.push(Self::card(row));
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

    fn card(row: &Row) -> Element<'_, Message> {
        let mut card = column![
            text(row.script.name.as_str())
                .size(style::TEXT_BASE)
                .font(Font::MONOSPACE)
        ]
        .spacing(style::SPACE_XS);
        for field in &row.script.fields {
            let Some(param) = row.draft.param(&field.name) else {
                continue;
            };
            let Some(input) = param.default_input() else {
                continue;
            };
            let (identity, name) = (row.script.identity.clone(), field.name.clone());
            let on_edit = {
                let (identity, name) = (identity.clone(), name.clone());
                move |edit| {
                    Message::ScriptParams(ParamsEdit::Set(identity.clone(), name.clone(), edit))
                }
            };
            let label = field::labelled(field.label.as_deref(), &field.name);
            let control = field::control(
                input.field(),
                input.entry(),
                label,
                on_edit,
                &mut FocusSlot::none(),
            );
            let clear = ButtonKind::Secondary
                .compact(strings::SCRIPT_PROPS_CLEAR_DEFAULT)
                .on_press_maybe(
                    param
                        .has_default()
                        .then(|| Message::ScriptParams(ParamsEdit::Clear(identity, name))),
                );
            card = card.push(row![control, clear].spacing(style::SPACE_SM));
            if let Some(error) = param.error() {
                card = card.push(text(error).style(text::danger));
            }
        }
        framed(container(card).width(Length::Fill))
    }
}

#[cfg(test)]
mod tests;
