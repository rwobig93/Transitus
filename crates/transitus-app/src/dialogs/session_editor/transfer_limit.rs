//! The transfers-at-once row of the SSH, SFTP, SCP and FTP tabs, and its draft.
//!
//! One draft serves the protocols, since a session has one protocol at a time: it is loaded from
//! the stored config and written back into whichever config is saved.

use iced::Element;
use transitus_core::model::{TransferLimit, TransferSettings};

use super::Message;
use super::fields::FieldView;
use super::form::{FieldId, FieldPolicy};
use super::protocol_tabs::ProtocolEdit;
use super::unit::{Unit, UnitRows};
use crate::strings;

/// The limit as chosen; unset inherits.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TransferForm {
    pub limit: Unit<TransferLimit>,
}

impl TransferForm {
    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        match field {
            FieldId::TransferLimit => self.limit = from.limit,
            _ => return false,
        }
        true
    }

    pub fn from_stored(limit: Option<TransferLimit>) -> Self {
        Self {
            limit: Unit::new(limit),
        }
    }

    pub fn edit(&mut self, limit: TransferLimit) {
        self.limit.set(limit);
    }

    pub fn reset(&mut self, field: FieldId) {
        if field == FieldId::TransferLimit {
            self.limit.reset();
        }
    }

    /// Writes the draft into the stored unit unless `policy` leaves it alone.
    pub fn apply(&self, slot: &mut Option<TransferLimit>, policy: &FieldPolicy) {
        if policy.allows(FieldId::TransferLimit) {
            *slot = self.limit.stored();
        }
    }
}

/// Every choice of the list: 1 to 64 transfers, then no limit.
fn choices() -> impl Iterator<Item = TransferLimit> {
    (TransferLimit::MIN..=TransferLimit::MAX)
        .filter_map(TransferLimit::limited)
        .chain([TransferLimit::Unlimited])
}

pub fn row<'a>(fields: &FieldView<'_>, form: &TransferForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let limit = rows.inherited(
        fields.form.resolution().effective().transfer.as_ref(),
        TransferSettings::builtin,
        |s| &s.transfer_limit,
        |r| r.transfer_limit,
    );
    rows.pick(
        FieldId::TransferLimit,
        strings::EDITOR_LABEL_TRANSFER_LIMIT,
        &[strings::EDITOR_TRANSFER_LIMIT_NOTE],
        &form.limit,
        &limit,
        choices(),
        strings::transfer_limit_label,
        ProtocolEdit::Transfer,
    )
}
