//! The Telnet tab: its draft, edits and view.

use iced::widget::column;

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub enum TelnetEdit {
    TerminalType(String),
}

impl TelnetEdit {
    pub(super) fn field(&self) -> FieldId {
        match self {
            Self::TerminalType(_) => FieldId::TelnetTerminalType,
        }
    }
}

/// The longest terminal type name Telnet's terminal-type option carries.
pub(super) const MAX_TERMINAL_TYPE_CHARS: usize = 40;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TelnetForm {
    pub terminal_type: Unit<String>,
}

impl TelnetForm {
    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        if field != FieldId::TelnetTerminalType {
            return false;
        }
        self.terminal_type.clone_from(&from.terminal_type);
        true
    }

    pub(super) fn from_config(config: &TelnetSessionConfig) -> Self {
        Self {
            terminal_type: Unit::new(config.terminal_type.clone()),
        }
    }

    pub(super) fn edit(&mut self, edit: TelnetEdit) {
        match edit {
            TelnetEdit::TerminalType(value) => self.terminal_type.set(value),
        }
    }

    pub(super) fn reset(&mut self, field: FieldId) {
        if field == FieldId::TelnetTerminalType {
            self.terminal_type.reset();
        }
    }

    pub(super) fn apply(&self, config: &mut TelnetSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::TelnetTerminalType) {
            config.terminal_type = self.terminal_type.get().map(|name| name.trim().to_owned());
        }
    }

    pub(super) fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if !policy.allows(FieldId::TelnetTerminalType) {
            return;
        }
        let Some(name) = self.terminal_type.get().map(|name| name.trim()) else {
            return;
        };
        if name.is_empty()
            || name.chars().count() > MAX_TERMINAL_TYPE_CHARS
            || !name.chars().all(|c| c.is_ascii_graphic())
        {
            errors.push(FormError::new(
                FieldId::TelnetTerminalType,
                ErrorKind::TerminalTypeInvalid,
            ));
        }
    }
}

pub(super) fn telnet_view<'a>(fields: &FieldView<'_>, form: &TelnetForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let terminal = rows.inherited(
        fields.form.resolution().effective().telnet.as_ref(),
        TelnetSettings::builtin,
        |s| &s.terminal_type,
        |r| r.terminal_type,
    );
    column![
        protocol_warning(fields, strings::EDITOR_TELNET_WARNING),
        rows.text(
            FieldId::TelnetTerminalType,
            strings::EDITOR_LABEL_TELNET_TERMINAL,
            strings::EDITOR_PLACEHOLDER_TERMINAL_TYPE,
            &form.terminal_type,
            &terminal,
            strings::EDITOR_INHERIT_NONE,
            |value| ProtocolEdit::Telnet(TelnetEdit::TerminalType(value)),
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}
