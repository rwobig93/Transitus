//! The smart card key row of the SSH tab: which key on which card the session signs in with.
//!
//! The choice is `SshSessionOptions::smartcard_key`; unset, every key on the cards is tried in
//! turn. The keys are read on demand ("Choose key...", then "Refresh keys") on a blocking
//! thread, from the configured PKCS#11 module and the Windows certificate store, and kept in
//! [`KeyListing`] for the life of the dialog. Reading the cards never asks for a PIN, and a
//! stored choice whose card is not in the list stays selectable, shown as not present.

use std::path::{Path, PathBuf};

use iced::Element;
use iced::widget::{column, row, text};
use transitus_core::model::SmartCardKeyChoice;
use transitus_ssh::smartcard::{
    CardKeyInfo, KeyFilter, MAX_LISTED_KEYS, SmartCardError, SmartCardSigner,
};

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP};
use super::form::{Edit, FieldId};
use super::protocol_tabs::{ProtocolEdit, SshEdit};
use crate::strings;
use crate::widgets::key_button::key_button;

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
            label: if matches!(listing, KeyListing::Listed(_)) && !present {
                strings::editor_ssh_smartcard_missing(&label)
            } else {
                label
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
        choice.fingerprint.as_deref(),
    )
}

/// The row: the picker with its "Choose key..." button, and what the last reading found.
pub fn view<'a>(
    fields: &FieldView<'_>,
    current: &Option<SmartCardKeyChoice>,
    listing: &KeyListing,
) -> Element<'a, Message> {
    let choices = choices(listing, current.as_ref());
    let shown = current
        .as_ref()
        .map_or_else(|| strings::EDITOR_SSH_SMARTCARD_ANY.to_owned(), describe);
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
    let mut rows = column![fields.noted_row(
        FieldId::SshSmartCardKey,
        strings::EDITOR_LABEL_SSH_SMARTCARD_KEY,
        shown,
        &notes,
        move || {
            row![
                fields.choice(
                    FieldId::SshSmartCardKey,
                    choices,
                    Some(&selected),
                    |choice| Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(
                        SshEdit::SmartCardKey(choice)
                    )))
                ),
                key_button(text(button)).on_press_maybe(idle.then_some(Message::ListCardKeys)),
            ]
            .spacing(8)
            .into()
        },
    )]
    .spacing(ROW_GAP);
    if let KeyListing::Failed(reason) = listing {
        rows = rows.push(text(reason.clone()).size(12).style(text::danger));
    }
    rows.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(token: &str, label: &str, fingerprint: &str) -> CardKeyInfo {
        CardKeyInfo {
            token: token.into(),
            label: label.into(),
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
