//! The smart card key row of the SSH tab: which key on which card the session signs in with.
//!
//! The choice is `SshSessionOptions::smartcard_key`, a unit the session may leave to its protocol
//! profile: while it sets no key the row shows the inherited one and where it comes from, and
//! "Reset to inherited" drops a key the session picked. With no key anywhere, every key on the
//! cards is tried in turn. The keys are read on demand ("Choose key...", then "Refresh keys") on a
//! blocking thread, from the configured PKCS#11 module and the Windows certificate store, and kept
//! in [`KeyListing`] for the life of the dialog. Reading the cards never asks for a PIN, and a
//! stored choice whose card is not in the list stays selectable, shown as not present.
//!
//! Some cards list their keys only after the PIN, so the picker cannot show them. For those the
//! key id (hex `CKA_ID`) and label can be typed under the picker; the connection then logs in
//! and looks the key up. Typing drops a picked key's fingerprint, which would keep such a key
//! out.

use std::path::{Path, PathBuf};

use iced::widget::{column, row, text};
use iced::{Alignment, Element, Length};
use transitus_core::model::{
    SmartCardKey, SmartCardKeyChoice, SmartCardKeyId, SmartCardKeyIdError,
};
use transitus_ssh::smartcard::{
    CardKeyInfo, KeyFilter, MAX_LISTED_KEYS, SmartCardError, SmartCardSigner,
};

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP, UnitState};
use super::form::{Edit, FieldId};
use super::protocol_tabs::{ProtocolEdit, SshEdit};
use super::unit::Unit;
use crate::settings_screen::RowState;
use crate::strings;
use crate::style;
use crate::widgets::ui::ButtonKind;

/// What the dialog knows about the keys on the cards.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum KeyListing {
    /// Not asked for yet.
    #[default]
    NotListed,
    Listing,
    Listed(Vec<CardKeyInfo>),
    /// The cards could not be read; the reason is shown as is.
    Failed(String),
}

impl KeyListing {
    pub fn of(result: Result<Vec<CardKeyInfo>, String>) -> Self {
        match result {
            Ok(keys) => Self::Listed(keys),
            Err(reason) => Self::Failed(reason),
        }
    }

    pub fn is_listing(&self) -> bool {
        matches!(self, Self::Listing)
    }

    fn keys(&self) -> &[CardKeyInfo] {
        match self {
            Self::Listed(keys) => keys,
            Self::NotListed | Self::Listing | Self::Failed(_) => &[],
        }
    }
}

/// Reads the keys on the cards (tests replace it): `module` is the configured PKCS#11 module.
type ListKeys = fn(Option<&Path>) -> Result<Vec<CardKeyInfo>, String>;

#[derive(Clone, Copy)]
pub struct KeyLister(ListKeys);

impl Default for KeyLister {
    fn default() -> Self {
        Self(list_system_keys)
    }
}

impl KeyLister {
    #[cfg(test)]
    pub fn with(list: ListKeys) -> Self {
        Self(list)
    }

    /// The keys, read on a blocking thread: the card services can take a while to answer.
    pub async fn list(self, module: Option<PathBuf>) -> Result<Vec<CardKeyInfo>, String> {
        tokio::task::spawn_blocking(move || (self.0)(module.as_deref()))
            .await
            .unwrap_or_else(|err| Err(err.to_string()))
    }
}

/// The keys of the signers a connection would use: the configured PKCS#11 module and, on
/// Windows, the certificate store. Only when no signer can be read is it an error.
fn list_system_keys(module: Option<&Path>) -> Result<Vec<CardKeyInfo>, String> {
    let mut signers = Vec::new();
    let mut failure = None;
    match module.map(|module| SmartCardSigner::pkcs11(Some(module))) {
        Some(Ok(signer)) => signers.push(signer),
        Some(Err(err)) => failure = Some(err.to_string()),
        // The certificate store needs no module.
        None if cfg!(windows) => {}
        None => failure = Some(SmartCardError::NoModule.to_string()),
    }
    #[cfg(windows)]
    signers.push(SmartCardSigner::windows_cng());

    let runtime = tokio::runtime::Handle::current();
    let mut keys = Vec::new();
    for signer in &signers {
        match runtime.block_on(signer.list_keys()) {
            Ok(listed) => keys.extend(listed),
            Err(err) => failure = Some(err.to_string()),
        }
    }
    keys.truncate(MAX_LISTED_KEYS);
    match failure {
        Some(reason) if keys.is_empty() => Err(reason),
        _ => Ok(keys),
    }
}

/// The picker's choices: any key, each listed key, and the stored choice when it is not one of
/// them (marked as not present once the cards were read).
pub fn choices(
    listing: &KeyListing,
    current: Option<&SmartCardKeyChoice>,
) -> Vec<Choice<Option<SmartCardKeyChoice>>> {
    let mut choices = vec![Choice {
        label: strings::EDITOR_SSH_SMARTCARD_ANY.to_owned(),
        value: None,
    }];
    choices.extend(listing.keys().iter().map(|info| Choice {
        label: strings::editor_ssh_smartcard_key(
            Some(&info.token),
            Some(&info.label),
            None,
            Some(&info.fingerprint),
        ),
        value: Some(info.choice()),
    }));
    if let Some(current) = current
        && !listing.keys().iter().any(|info| info.choice() == *current)
    {
        let label = describe(current);
        let filter = KeyFilter::from(current);
        let present = listing.keys().iter().any(|info| filter.matches_info(info));
        choices.push(Choice {
            label: match listing {
                KeyListing::Listed(_) if present => label,
                // A typed key the listing does not show may be on a card that hides its keys
                // until the PIN is entered.
                KeyListing::Listed(_) if current.searched_after_login() => {
                    strings::editor_ssh_smartcard_after_pin(&label)
                }
                KeyListing::Listed(_) => strings::editor_ssh_smartcard_missing(&label),
                _ => label,
            },
            value: Some(current.clone()),
        });
    }
    choices
}

fn describe(choice: &SmartCardKeyChoice) -> String {
    strings::editor_ssh_smartcard_key(
        choice.token_label.as_deref(),
        choice.key_label.as_deref(),
        choice.key_id.as_deref(),
        choice.fingerprint.as_deref(),
    )
}

/// The row: the picker with its "Choose key..." button, and what the last reading found. While
/// the session sets no key the row shows the key it inherits and where that comes from; "Any
/// key" picked over an inherited key is the session's own choice.
pub fn view<'a>(
    fields: &FieldView<'_>,
    current: &Unit<SmartCardKey>,
    listing: &KeyListing,
) -> Element<'a, Message> {
    let inherited = fields.form.resolution().smartcard_key();
    let set = fields.is_bulk() || current.is_set() || inherited.is_none();
    let shown_choice = if set {
        current.get().and_then(SmartCardKey::choice).cloned()
    } else {
        inherited
            .as_ref()
            .and_then(|inherited| inherited.value.choice().cloned())
    };
    let current = &shown_choice;
    let label = |choice: Option<&SmartCardKeyChoice>| {
        choice.map_or_else(|| strings::EDITOR_SSH_SMARTCARD_ANY.to_owned(), describe)
    };
    let unit = UnitState::new(set, || {
        inherited
            .as_ref()
            .map(|inherited| {
                strings::editor_inherited_caption(
                    &label(inherited.value.choice()),
                    &inherited.source,
                )
            })
            .unwrap_or_default()
    });
    let choices = choices(listing, current.as_ref());
    let shown = label(current.as_ref());
    let button = match listing {
        KeyListing::NotListed => strings::EDITOR_SSH_SMARTCARD_CHOOSE,
        _ => strings::EDITOR_SSH_SMARTCARD_REFRESH,
    };
    let idle = !listing.is_listing();
    let selected = current.clone();
    let mut notes = Vec::new();
    match listing {
        KeyListing::Listing => notes.push(strings::EDITOR_SSH_SMARTCARD_LISTING),
        KeyListing::Listed(keys) if keys.is_empty() => {
            notes.push(strings::EDITOR_SSH_SMARTCARD_EMPTY);
        }
        _ => {}
    }
    notes.push(strings::EDITOR_SSH_SMARTCARD_NOTE);
    notes.push(strings::EDITOR_SSH_SMARTCARD_TYPED_NOTE);
    let typed = TypedKey::of(current.as_ref());
    let mut rows = column![fields.noted_unit_row(
        FieldId::SshSmartCardKey,
        strings::EDITOR_LABEL_SSH_SMARTCARD_KEY,
        &notes,
        &unit,
        shown,
        move || {
            column![
                row![
                    fields.choice(
                        FieldId::SshSmartCardKey,
                        choices,
                        Some(&selected),
                        |choice| ssh(SshEdit::SmartCardKey(choice))
                    ),
                    ButtonKind::Secondary
                        .button(button)
                        .on_press_maybe(idle.then_some(Message::ListCardKeys)),
                ]
                .spacing(8),
                typed.view(fields),
            ]
            .spacing(8)
            .into()
        },
    )]
    .spacing(ROW_GAP);
    if let KeyListing::Failed(reason) = listing
        && fields.row_shown()
    {
        rows = rows.push(
            text(reason.clone())
                .size(style::TEXT_SM)
                .style(text::danger),
        );
    }
    // Checked as the id is typed; once a save was tried the row shows the same error itself.
    let shown_on_row = fields
        .errors
        .iter()
        .any(|error| error.field == FieldId::SshSmartCardKey);
    if let Some(problem) = key_id_problem(current.as_ref())
        && !shown_on_row
        && fields.row_shown()
        && fields.form.field_state(FieldId::SshSmartCardKey) == RowState::Editable
    {
        rows = rows.push(
            text(strings::smartcard_key_id_error(problem))
                .size(style::TEXT_SM)
                .style(text::danger),
        );
    }
    rows.into()
}

fn ssh(edit: SshEdit) -> Message {
    Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(edit)))
}

/// What is wrong with the typed key id of `choice`, if anything.
pub fn key_id_problem(choice: Option<&SmartCardKeyChoice>) -> Option<SmartCardKeyIdError> {
    SmartCardKeyId::parse(choice?.key_id.as_deref()?).err()
}

/// The typed token, key id and key label of the current choice, for a card that lists its
/// keys only after the PIN.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TypedKey {
    token: String,
    id: String,
    label: String,
}

impl TypedKey {
    fn of(choice: Option<&SmartCardKeyChoice>) -> Self {
        let text = |field: fn(&SmartCardKeyChoice) -> &Option<String>| {
            choice.and_then(|c| field(c).clone()).unwrap_or_default()
        };
        Self {
            token: text(|c| &c.token_label),
            id: text(|c| &c.key_id),
            label: text(|c| &c.key_label),
        }
    }

    fn view<'a>(&self, fields: &FieldView<'_>) -> Element<'a, Message> {
        row![
            text(strings::EDITOR_SSH_SMARTCARD_TYPED).size(13),
            fields
                .input(
                    FieldId::SshSmartCardKey,
                    strings::EDITOR_SSH_SMARTCARD_TOKEN_PLACEHOLDER,
                    &self.token,
                )
                .on_input(|token| ssh(SshEdit::SmartCardToken(token)))
                .width(Length::FillPortion(2)),
            fields
                .input(
                    FieldId::SshSmartCardKey,
                    strings::EDITOR_SSH_SMARTCARD_ID_PLACEHOLDER,
                    &self.id,
                )
                .on_input(|id| ssh(SshEdit::SmartCardKeyId(id)))
                .width(Length::FillPortion(1)),
            fields
                .input(
                    FieldId::SshSmartCardKey,
                    strings::EDITOR_SSH_SMARTCARD_LABEL_PLACEHOLDER,
                    &self.label,
                )
                .on_input(|label| ssh(SshEdit::SmartCardKeyLabel(label)))
                .width(Length::FillPortion(2)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(token: &str, label: &str, fingerprint: &str) -> CardKeyInfo {
        CardKeyInfo {
            token: token.into(),
            label: label.into(),
            id: "01".into(),
            fingerprint: fingerprint.into(),
            algorithm: "ecdsa-sha2-nistp256".into(),
        }
    }

    fn listed() -> KeyListing {
        KeyListing::Listed(vec![
            info("work card", "PIV AUTH", "SHA256:abcdefgh1234567890"),
            info("work card", "SIGN", "SHA256:zyxwvuts0987654321"),
        ])
    }

    fn labels(choices: &[Choice<Option<SmartCardKeyChoice>>]) -> Vec<&str> {
        choices.iter().map(|choice| choice.label.as_str()).collect()
    }

    #[test]
    fn the_picker_starts_with_any_key_then_each_listed_key() {
        let choices = choices(&listed(), None);
        assert_eq!(
            labels(&choices),
            [
                "Any key",
                "work card - PIV AUTH - SHA256:abcdefgh...",
                "work card - SIGN - SHA256:zyxwvuts...",
            ]
        );
        assert_eq!(choices[0].value, None);
        assert_eq!(
            choices[1].value,
            Some(info("work card", "PIV AUTH", "SHA256:abcdefgh1234567890").choice())
        );
        assert_eq!(
            labels(&super::choices(&KeyListing::NotListed, None)),
            ["Any key"]
        );
    }

    #[test]
    fn a_listed_key_that_is_stored_adds_no_entry() {
        let stored = info("work card", "SIGN", "SHA256:zyxwvuts0987654321").choice();
        assert_eq!(choices(&listed(), Some(&stored)).len(), 3);
    }

    #[test]
    fn a_stored_key_whose_card_is_absent_stays_selectable_and_is_marked() {
        let stored = info("old card", "PIV AUTH", "SHA256:0000000000000000").choice();

        let read = choices(&listed(), Some(&stored));
        assert_eq!(read.len(), 4);
        assert_eq!(
            read[3].label,
            "old card - PIV AUTH - SHA256:00000000... (not present)"
        );
        assert_eq!(read[3].value, Some(stored.clone()));

        // Before the cards were read nothing is known to be missing.
        let unread = choices(&KeyListing::NotListed, Some(&stored));
        assert_eq!(unread[1].label, "old card - PIV AUTH - SHA256:00000000...");
        let failed = choices(&KeyListing::Failed("no module".into()), Some(&stored));
        assert!(!failed[1].label.contains("not present"));
    }

    #[test]
    fn a_partial_stored_choice_that_a_listed_key_satisfies_is_not_marked_missing() {
        let stored = SmartCardKeyChoice {
            key_label: Some("SIGN".into()),
            ..SmartCardKeyChoice::default()
        };
        let choices = choices(&listed(), Some(&stored));
        assert_eq!(choices[3].label, "SIGN");
    }

    #[test]
    fn a_typed_key_the_listing_does_not_show_is_looked_up_after_the_pin() {
        let typed = SmartCardKeyChoice {
            token_label: Some("work card".into()),
            key_id: Some("0A".into()),
            ..SmartCardKeyChoice::default()
        };
        let read = choices(&listed(), Some(&typed));
        assert_eq!(read[3].label, "work card - id 0A (looked up after the PIN)");
        // The listed keys have id 01: a typed id they carry is simply present.
        let present = SmartCardKeyChoice {
            key_id: Some("01".into()),
            ..typed.clone()
        };
        assert_eq!(
            choices(&listed(), Some(&present))[3].label,
            "work card - id 01"
        );
        assert_eq!(key_id_problem(Some(&typed)), None);
        assert_eq!(
            key_id_problem(Some(&SmartCardKeyChoice {
                key_id: Some("0".into()),
                ..typed
            })),
            Some(SmartCardKeyIdError::OddLength)
        );
        assert_eq!(key_id_problem(None), None);
    }

    #[test]
    fn the_typed_fields_show_the_choice_id_and_label() {
        assert_eq!(TypedKey::of(None), TypedKey::default());
        let picked = info("work card", "PIV AUTH", "SHA256:x").choice();
        assert_eq!(
            TypedKey::of(Some(&picked)),
            TypedKey {
                token: "work card".into(),
                id: String::new(),
                label: "PIV AUTH".into()
            }
        );
    }

    #[test]
    fn listing_keeps_what_was_read_or_why_not() {
        assert_eq!(
            KeyListing::of(Ok(Vec::new())),
            KeyListing::Listed(Vec::new())
        );
        assert_eq!(
            KeyListing::of(Err("no module".into())),
            KeyListing::Failed("no module".into())
        );
        assert!(KeyListing::Listing.is_listing() && !KeyListing::NotListed.is_listing());
    }
}
