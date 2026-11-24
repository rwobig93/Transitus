//! The connect timeout and attempts rows of every protocol that dials out, and their draft.
//!
//! One draft serves the protocols, since a session has one protocol at a time: it is loaded from
//! the stored config and written back into whichever config is saved. The rows show the inherited
//! value, from the protocol profile or the built-in baseline of the protocol, until the session
//! sets its own.

use iced::Element;
use iced::widget::column;
use transitus_core::model::ConnectAttemptsSettings;
use transitus_core::profiles::protocol::FieldSource;

use super::Message;
use super::fields::{FieldView, ROW_GAP};
use super::form::{ErrorKind, FieldId, FieldPolicy, FormError};
use super::inherit::{Inherited, profile_protocol};
use super::protocol_tabs::{ProtocolEdit, ProtocolKind};
use super::unit::{Unit, UnitRows};
use crate::strings;

/// One edit of the connect rows.
#[derive(Clone, Debug, PartialEq)]
pub enum ConnectEdit {
    Timeout(String),
    Attempts(String),
}

impl ConnectEdit {
    pub fn field(&self) -> FieldId {
        match self {
            Self::Timeout(_) => FieldId::ConnectTimeout,
            Self::Attempts(_) => FieldId::ConnectAttempts,
        }
    }
}

/// The units as typed; an empty draft inherits.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnectForm {
    pub timeout: Unit<String>,
    pub attempts: Unit<String>,
}

impl ConnectForm {
    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        match field {
            FieldId::ConnectTimeout => self.timeout.clone_from(&from.timeout),
            FieldId::ConnectAttempts => self.attempts.clone_from(&from.attempts),
            _ => return false,
        }
        true
    }

    /// The draft of a config that stores `timeout_secs` and `attempts`.
    pub fn from_units(timeout_secs: Option<u16>, attempts: Option<u8>) -> Self {
        Self {
            timeout: Unit::new(timeout_secs.map(|secs| secs.to_string())),
            attempts: Unit::new(attempts.map(|count| count.to_string())),
        }
    }

    pub fn edit(&mut self, edit: ConnectEdit) {
        match edit {
            ConnectEdit::Timeout(text) => self.timeout.set(text),
            ConnectEdit::Attempts(text) => self.attempts.set(text),
        }
    }

    pub fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::ConnectTimeout => self.timeout.reset(),
            FieldId::ConnectAttempts => self.attempts.reset(),
            _ => {}
        }
    }

    /// The seconds the draft sets: `Ok(None)` while it inherits, `Err` outside the allowed range.
    fn timeout_secs(&self) -> Result<Option<u16>, ()> {
        self.timeout.get().map_or(Ok(None), |text| {
            text.trim()
                .parse::<u16>()
                .ok()
                .filter(|secs| ConnectAttemptsSettings::TIMEOUT_SECS.contains(secs))
                .map(Some)
                .ok_or(())
        })
    }

    /// The attempts the draft sets: `Ok(None)` while it inherits, `Err` outside the allowed range.
    fn attempts(&self) -> Result<Option<u8>, ()> {
        self.attempts.get().map_or(Ok(None), |text| {
            text.trim()
                .parse::<u8>()
                .ok()
                .filter(|count| ConnectAttemptsSettings::ATTEMPTS.contains(count))
                .map(Some)
                .ok_or(())
        })
    }

    /// Writes the draft into the stored units; a unit that is invalid or that `policy` leaves
    /// alone stays as it is.
    pub fn apply(
        &self,
        timeout_secs: &mut Option<u16>,
        attempts: &mut Option<u8>,
        policy: &FieldPolicy,
    ) {
        if policy.allows(FieldId::ConnectTimeout)
            && let Ok(secs) = self.timeout_secs()
        {
            *timeout_secs = secs;
        }
        if policy.allows(FieldId::ConnectAttempts)
            && let Ok(count) = self.attempts()
        {
            *attempts = count;
        }
    }

    pub fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::ConnectTimeout) && self.timeout_secs().is_err() {
            errors.push(FormError::new(
                FieldId::ConnectTimeout,
                ErrorKind::ConnectTimeoutInvalid,
            ));
        }
        if policy.allows(FieldId::ConnectAttempts) && self.attempts().is_err() {
            errors.push(FormError::new(
                FieldId::ConnectAttempts,
                ErrorKind::ConnectAttemptsInvalid,
            ));
        }
    }
}

/// Whether the attempts of `kind` also bound the reconnects after a lost connection.
const fn reconnects(kind: ProtocolKind) -> bool {
    matches!(kind, ProtocolKind::Rdp | ProtocolKind::Vnc)
}

/// The two rows for a session of `kind`; nothing for a protocol that never dials out.
pub fn rows<'a>(
    fields: &FieldView<'_>,
    form: &ConnectForm,
    kind: ProtocolKind,
) -> Element<'a, Message> {
    let Some(baseline) = ConnectAttemptsSettings::for_protocol(profile_protocol(kind)) else {
        return column![].into();
    };
    let rows = UnitRows::new(fields);
    let resolution = fields.form.resolution();
    let (timeout, attempts) = match resolution.effective().connect.as_ref() {
        Some(resolved) => (
            resolution.inherited(
                &resolved.settings.timeout_secs.to_string(),
                resolved.sources.timeout_secs,
            ),
            resolution.inherited(
                &resolved.settings.attempts.to_string(),
                resolved.sources.attempts,
            ),
        ),
        None => (
            Inherited {
                value: baseline.timeout_secs.to_string(),
                source: FieldSource::BuiltIn,
            },
            Inherited {
                value: baseline.attempts.to_string(),
                source: FieldSource::BuiltIn,
            },
        ),
    };
    let attempts_note = if reconnects(kind) {
        strings::EDITOR_CONNECT_ATTEMPTS_RECONNECT_NOTE
    } else {
        strings::EDITOR_CONNECT_ATTEMPTS_NOTE
    };
    column![
        rows.noted_text(
            FieldId::ConnectTimeout,
            strings::EDITOR_CONNECT_TIMEOUT,
            &[strings::EDITOR_CONNECT_TIMEOUT_NOTE],
            strings::EDITOR_CONNECT_TIMEOUT_PLACEHOLDER,
            &form.timeout,
            &timeout,
            strings::EDITOR_INHERIT_NONE,
            |text| ProtocolEdit::Connect(ConnectEdit::Timeout(text)),
        ),
        rows.noted_text(
            FieldId::ConnectAttempts,
            strings::EDITOR_CONNECT_ATTEMPTS,
            &[attempts_note],
            strings::EDITOR_CONNECT_ATTEMPTS_PLACEHOLDER,
            &form.attempts,
            &attempts,
            strings::EDITOR_INHERIT_NONE,
            |text| ProtocolEdit::Connect(ConnectEdit::Attempts(text)),
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}
