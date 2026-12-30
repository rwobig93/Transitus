//! The Import mode's content, one view per [`Step`]: the source fields, the preview with its
//! conflict resolutions, the running import and its result.

use iced::widget::{Column, column, row, space, text};
use iced::{Alignment, Element, Length};

use super::import_wizard::{
    ALL_ID, BACK_ID, CLOSE_ID, Choice, DEFAULTS_ID, FIRST_ID, Field, Group, HOST_KEYS_ID,
    IMPORT_ID, ImportWizard, MAX_LISTED, Message, ORIGIN_ID, Origin, OriginChoice, PASSPHRASE_ID,
    PATH_ID, PREF_ID, Review, SCRIPTS_ID, SETTINGS_ID, SourceKind, Step,
};
use super::service::ImportOutcome;
use crate::session_lock::VaultState;
use crate::strings;
use crate::style;
use crate::theme::secondary_text;
use crate::widgets::hold_reveal::hold_reveal;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::section_card::SectionCard;
use crate::widgets::ui::{ButtonKind, ButtonRow};

const SHOW_ID: &str = "import-show";
const PASSWORDS_ID: &str = "import-passwords";
const USERNAMES_ID: &str = "import-usernames";
/// Width of the labels in front of the source lists.
const LABEL_WIDTH: f32 = 140.0;

impl ImportWizard {
    /// The mode's content, filling the window below the mode tabs.
    pub fn view(&self) -> Element<'_, Message> {
        match &self.step {
            Step::Source | Step::Reading => self.source_view(),
            Step::Preview(review) => self.preview_view(review),
            Step::Applying(_) => column![
                text(strings::IMPORT_APPLYING),
                space::vertical(),
                ButtonRow::new().push(close_button()),
            ]
            .spacing(style::SPACE_MD)
            .height(Length::Fill)
            .into(),
            Step::Done(outcome) => done_view(outcome),
            Step::Failed(error) => column![
                SectionCard::new(strings::IMPORT_FAILED_TITLE)
                    .push(text(error.as_str()).style(text::danger))
                    .into_element(),
                space::vertical(),
                ButtonRow::new().push(back_button()).push(close_button()),
            ]
            .spacing(style::SPACE_MD)
            .height(Length::Fill)
            .into(),
        }
    }

    fn source_view(&self) -> Element<'_, Message> {
        let editable = self.can_edit();
        let mut card = SectionCard::new(strings::IMPORT_SOURCE).push(labelled(
            strings::IMPORT_FROM,
            key_select(SourceKind::ALL, Some(self.kind), Message::Kind)
                .width(Length::Fill)
                .id(FIRST_ID),
        ));
        let origins = self.kind.origins();
        if origins.len() > 1 {
            let kind = self.kind;
            let choices: Vec<OriginChoice> = origins
                .iter()
                .map(|&origin| OriginChoice { kind, origin })
                .collect();
            card = card.push(labelled(
                strings::IMPORT_READ,
                key_select(
                    choices,
                    Some(OriginChoice {
                        kind,
                        origin: self.origin,
                    }),
                    Message::Origin,
                )
                .width(Length::Fill)
                .id(ORIGIN_ID),
            ));
        }
        if self.origin != Origin::Registry {
            card = card.push(path_row(
                PATH_ID,
                &self.path,
                strings::import_path_placeholder(self.origin),
                Field::Source,
                editable,
            ));
        }
        card = card.push(note(strings::import_source_note(self.kind, self.origin)));
        match self.kind {
            SourceKind::Transitus => {
                card = card
                    .push(
                        self.passphrase
                            .input(PASSPHRASE_ID, strings::IMPORT_PASSPHRASE, &self.reveal)
                            .on_input_maybe(editable.then_some(Message::Passphrase))
                            .on_submit_maybe(editable.then_some(Message::Preview)),
                    )
                    .push(
                        hold_reveal(self.reveal.is_shown())
                            .id(SHOW_ID)
                            .on_hold_maybe(editable.then_some(Message::RevealToggled)),
                    );
            }
            SourceKind::Remmina => {
                card = card.push(
                    key_check(self.passwords)
                        .label(strings::IMPORT_REMMINA_PASSWORDS)
                        .id(PASSWORDS_ID)
                        .on_toggle_maybe(editable.then_some(Message::Passwords)),
                );
                if self.passwords {
                    card = card
                        .push(path_row(
                            PREF_ID,
                            &self.pref,
                            strings::IMPORT_PREF_PLACEHOLDER,
                            Field::Pref,
                            editable,
                        ))
                        .push(note(strings::IMPORT_REMMINA_PASSWORDS_NOTE));
                }
            }
            SourceKind::SecureCrt | SourceKind::Putty | SourceKind::SshConfig => {}
        }
        if self.kind.has_usernames() {
            card = card
                .push(
                    key_check(self.usernames)
                        .label(strings::IMPORT_USERNAMES)
                        .id(USERNAMES_ID)
                        .on_toggle_maybe(editable.then_some(Message::Usernames)),
                )
                .push(note(strings::IMPORT_USERNAMES_NOTE));
        }
        let mut notes = column![].spacing(style::SPACE_XS);
        if let Some(error) = &self.error {
            notes = notes.push(text(error).style(text::danger));
        }
        if matches!(self.step, Step::Reading) {
            notes = notes.push(text(strings::IMPORT_READING));
        } else if self.picking {
            notes = notes.push(text(strings::IMPORT_PICKING));
        }
        let preview = ButtonKind::Primary
            .button(strings::IMPORT_PREVIEW_BUTTON)
            .id(IMPORT_ID)
            .on_press_maybe(editable.then_some(Message::Preview));
        column![
            style::scroll_form(
                column![
                    text(strings::IMPORT_INTRO).style(secondary_text),
                    card.into_element()
                ]
                .spacing(style::SPACE_MD)
                .padding([0.0, style::SPACE_SM]),
            )
            .height(Length::Fill),
            notes,
            ButtonRow::new().push(close_button()).push(preview),
        ]
        .spacing(style::SPACE_MD)
        .height(Length::Fill)
        .into()
    }

    fn preview_view<'a>(&'a self, review: &'a Review) -> Element<'a, Message> {
        let mut parts = column![text(strings::import_summary(
            review.new.len(),
            review.identical.len(),
            review.conflicts.len(),
        ))]
        .spacing(style::SPACE_MD)
        .padding([0.0, style::SPACE_SM]);
        if review.waiting_credentials() > 0 {
            parts = parts.push(self.credentials_card(review.waiting_credentials()));
        }
        if review.has_defaults {
            parts = parts.push(defaults_card(review));
        }
        if !review.risks.is_empty() {
            parts = parts.push(risks_card(review));
        }
        if review.has_settings {
            parts = parts.push(settings_card(review));
        }
        if review.has_scripts {
            parts = parts.push(scripts_card(review));
        }
        if !review.conflicts.is_empty() {
            parts = parts.push(conflicts_card(review));
        }
        if review.items().is_empty() {
            parts = parts.push(text(strings::IMPORT_NOTHING).style(secondary_text));
        }
        let mut items = SectionCard::new(strings::IMPORT_ITEMS);
        let mut any = false;
        for (group, names) in [
            (Group::New, &review.new),
            (Group::Identical, &review.identical),
        ] {
            if !names.is_empty() {
                any = true;
                items = self.group(items, group, names.len(), names.iter().map(String::as_str));
            }
        }
        if any {
            parts = parts.push(items.into_element());
        }
        if !review.unmapped.is_empty() {
            let card = SectionCard::new(strings::IMPORT_UNMAPPED)
                .push(note(strings::IMPORT_UNMAPPED_NOTE));
            let lines: Vec<String> = review
                .unmapped
                .iter()
                .map(|(field, count)| strings::import_unmapped_field(field, *count))
                .collect();
            let card = self.owned_group(card, Group::Unmapped, lines);
            parts = parts.push(card.into_element());
        }
        if !review.host_keys.is_empty() {
            let card = SectionCard::new(strings::IMPORT_HOST_KEYS)
                .push(note(strings::IMPORT_HOST_KEYS_NOTE))
                .push(
                    key_check(review.trust_host_keys)
                        .label(strings::IMPORT_TRUST_HOST_KEYS)
                        .id(HOST_KEYS_ID)
                        .on_toggle(Message::TrustHostKeys),
                )
                .push(note(strings::IMPORT_TRUST_HOST_KEYS_NOTE));
            let card = self.group(
                card,
                Group::HostKeys,
                review.host_keys.len(),
                review.host_keys.iter().map(String::as_str),
            );
            parts = parts.push(card.into_element());
        }
        let mut notes = column![].spacing(style::SPACE_XS);
        let unresolved = review.unresolved();
        if unresolved > 0 {
            notes = notes.push(text(strings::import_unresolved(unresolved)).style(text::danger));
        }
        let import = ButtonKind::Primary
            .button(strings::IMPORT_BUTTON)
            .id(IMPORT_ID)
            .on_press_maybe(review.can_import().then_some(Message::Import));
        column![
            style::scroll_form(parts).height(Length::Fill),
            notes,
            ButtonRow::new()
                .push(back_button())
                .push(close_button())
                .push(import),
        ]
        .spacing(style::SPACE_MD)
        .height(Length::Fill)
        .into()
    }

    /// Credentials that wait for the vault: Unlock (a locked vault) or go on without them.
    fn credentials_card(&self, waiting: usize) -> Element<'_, Message> {
        let reason = match self.vault {
            VaultState::Missing => strings::IMPORT_CREDENTIALS_NO_VAULT,
            VaultState::Unopened => strings::IMPORT_CREDENTIALS_UNOPENED,
            VaultState::Locked | VaultState::Unlocked => strings::IMPORT_CREDENTIALS_LOCKED,
        };
        let mut actions = ButtonRow::new();
        if self.vault == VaultState::Locked {
            actions = actions.push(
                ButtonKind::Secondary
                    .button(strings::EXPORT_UNLOCK)
                    .on_press(Message::Unlock),
            );
        }
        actions = actions.push(
            ButtonKind::Secondary
                .button(strings::IMPORT_WITHOUT_CREDENTIALS)
                .on_press(Message::WithoutCredentials),
        );
        SectionCard::new(strings::IMPORT_CREDENTIALS)
            .push(text(strings::import_credentials_waiting(waiting)))
            .push(note(reason))
            .push(actions)
            .into_element()
    }

    /// A group header that shows or hides its names, at most [`MAX_LISTED`] of them.
    fn group<'a>(
        &self,
        card: SectionCard<'a, Message>,
        group: Group,
        count: usize,
        names: impl Iterator<Item = &'a str>,
    ) -> SectionCard<'a, Message> {
        let expanded = self.expanded.contains(&group);
        let card = card.push(
            ButtonKind::Ghost
                .button(strings::import_group(group, count, expanded))
                .on_press(Message::GroupToggled(group)),
        );
        if !expanded {
            return card;
        }
        card.push(listing(
            names
                .take(MAX_LISTED)
                .map(|name| text(name).size(style::TEXT_SM).into()),
            count,
        ))
    }

    fn owned_group<'a>(
        &self,
        card: SectionCard<'a, Message>,
        group: Group,
        lines: Vec<String>,
    ) -> SectionCard<'a, Message> {
        let expanded = self.expanded.contains(&group);
        let count = lines.len();
        let card = card.push(
            ButtonKind::Ghost
                .button(strings::import_group(group, count, expanded))
                .on_press(Message::GroupToggled(group)),
        );
        if !expanded {
            return card;
        }
        card.push(listing(
            lines
                .into_iter()
                .take(MAX_LISTED)
                .map(|line| text(line).size(style::TEXT_SM).into()),
            count,
        ))
    }
}

/// The default profiles the source names, adopted only when ticked.
fn defaults_card(review: &Review) -> Element<'_, Message> {
    SectionCard::new(strings::IMPORT_DEFAULTS)
        .push(
            key_check(review.make_defaults)
                .label(strings::IMPORT_DEFAULTS_OPTION)
                .id(DEFAULTS_ID)
                .on_toggle(Message::MakeDefaults),
        )
        .push(note(strings::IMPORT_DEFAULTS_NOTE))
        .into_element()
}

/// The settings the source holds, applied only when ticked; each differing setting with its old
/// and new value, and the ones an administrator manages marked as left alone.
fn settings_card(review: &Review) -> Element<'_, Message> {
    let mut card = SectionCard::new(strings::IMPORT_SETTINGS)
        .push(
            key_check(review.apply_settings)
                .label(strings::IMPORT_SETTINGS_OPTION)
                .id(SETTINGS_ID)
                .on_toggle(Message::ApplySettings),
        )
        .push(note(strings::IMPORT_SETTINGS_NOTE));
    if review.settings.is_empty() {
        card = card.push(note(strings::IMPORT_SETTINGS_SAME));
    }
    card.push(listing(
        review
            .settings
            .iter()
            .map(|line| text(line.as_str()).size(style::TEXT_SM).into()),
        review.settings.len(),
    ))
    .into_element()
}

/// What the items the import would write send, run, forward, route or share.
fn risks_card(review: &Review) -> Element<'_, Message> {
    let mut card = SectionCard::new(strings::IMPORT_RISKS)
        .push(note(strings::IMPORT_RISKS_NOTE))
        .push(listing(
            review
                .risks
                .lines()
                .map(|line| text(line).size(style::TEXT_SM).into()),
            review.risks.listed.len(),
        ));
    if review.risks.more > 0 {
        card = card.push(note(strings::import_more(review.risks.more)));
    }
    card.into_element()
}

/// The script settings and triggers the source holds, applied only when ticked.
fn scripts_card(review: &Review) -> Element<'_, Message> {
    SectionCard::new(strings::IMPORT_SCRIPTS)
        .push(
            key_check(review.apply_scripts)
                .label(strings::IMPORT_SCRIPTS_OPTION)
                .id(SCRIPTS_ID)
                .on_toggle(Message::ApplyScripts),
        )
        .push(note(strings::IMPORT_SCRIPTS_NOTE))
        .push(listing(
            review
                .scripts
                .iter()
                .take(MAX_LISTED)
                .map(|line| text(line.as_str()).size(style::TEXT_SM).into()),
            review.scripts.len(),
        ))
        .into_element()
}

/// The conflicts: Apply to all, then each listed conflict with its own resolution.
fn conflicts_card(review: &Review) -> Element<'_, Message> {
    let mut card = SectionCard::new(strings::IMPORT_CONFLICTS)
        .push(note(strings::IMPORT_CONFLICTS_NOTE))
        .push(labelled(
            strings::IMPORT_ALL,
            key_select(Choice::ALL, review.all, Message::ResolveAll)
                .placeholder(strings::IMPORT_CHOOSE)
                .width(Length::Fill)
                .id(ALL_ID),
        ));
    for conflict in review.conflicts.iter().take(MAX_LISTED) {
        let item = conflict.item;
        card = card.push(
            row![
                text(conflict.name.as_str()).width(Length::Fill),
                key_select(
                    Choice::options(item.kind),
                    review.resolution(item),
                    move |choice| Message::Resolve(item, choice),
                )
                .placeholder(strings::IMPORT_CHOOSE)
                .width(160),
            ]
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center),
        );
    }
    if review.conflicts.len() > MAX_LISTED {
        card = card.push(note(strings::import_more_conflicts(
            review.conflicts.len() - MAX_LISTED,
        )));
    }
    card.into_element()
}

fn done_view(outcome: &ImportOutcome) -> Element<'_, Message> {
    let report = &outcome.report;
    let counts = [
        (strings::IMPORT_ADDED, report.added.len()),
        (strings::IMPORT_OVERWRITTEN, report.overwritten.len()),
        (strings::IMPORT_RENAMED, report.renamed.len()),
        (strings::IMPORT_SKIPPED, report.skipped.len()),
        (strings::IMPORT_NOT_IMPORTED, report.unmapped.len()),
    ];
    let mut card = SectionCard::new(strings::IMPORT_DONE);
    for (label, count) in counts {
        card = card.push(text(strings::import_count(label, count)));
    }
    for (label, keys) in [
        (strings::IMPORT_SETTINGS_APPLIED, &report.settings_applied),
        (strings::IMPORT_SETTINGS_LOCKED, &report.settings_locked),
    ] {
        if !keys.is_empty() {
            let names: Vec<&str> = keys
                .iter()
                .map(|&key| strings::setting_label(key))
                .collect();
            card = card.push(text(strings::import_settings_line(label, &names)));
        }
    }
    for (label, ids) in [
        (strings::IMPORT_SCRIPTS_APPLIED, &report.scripts_applied),
        (strings::IMPORT_SCRIPTS_MISSING, &report.scripts_missing),
    ] {
        if !ids.is_empty() {
            let names: Vec<&str> = ids.iter().map(|id| id.as_str()).collect();
            card = card.push(text(strings::import_settings_line(label, &names)));
        }
    }
    if let Some(host_keys) = &outcome.host_keys {
        card = card.push(text(strings::import_host_keys_result(host_keys)));
    }
    card = card.push(note(strings::IMPORT_DONE_NOTE));
    column![
        card.into_element(),
        space::vertical(),
        ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::IMPORT_MORE)
                    .id(BACK_ID)
                    .on_press(Message::Back),
            )
            .push(close_button()),
    ]
    .spacing(style::SPACE_MD)
    .height(Length::Fill)
    .into()
}

/// Names under an expanded header, with how many more there are than are listed.
fn listing<'a>(
    names: impl Iterator<Item = Element<'a, Message>>,
    count: usize,
) -> Element<'a, Message> {
    let mut list = Column::with_children(names)
        .spacing(2)
        .padding([0.0, style::SPACE_MD]);
    if count > MAX_LISTED {
        list = list.push(note(strings::import_more(count - MAX_LISTED)));
    }
    list.into()
}

/// A path field with its Browse button.
fn path_row<'a>(
    id: &'static str,
    value: &'a str,
    placeholder: &'a str,
    field: Field,
    editable: bool,
) -> Element<'a, Message> {
    let on_input = move |typed| match field {
        Field::Source => Message::Path(typed),
        Field::Pref => Message::Pref(typed),
    };
    row![
        style::text_field(placeholder, value)
            .id(id)
            .on_input_maybe(editable.then_some(on_input))
            .on_submit_maybe(editable.then_some(Message::Preview)),
        ButtonKind::Secondary
            .button(strings::IMPORT_BROWSE)
            .on_press_maybe(editable.then_some(Message::Browse(field))),
    ]
    .spacing(style::SPACE_SM)
    .align_y(Alignment::Center)
    .into()
}

fn labelled<'a>(label: &'a str, control: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    row![text(label).width(LABEL_WIDTH), control.into()]
        .spacing(style::SPACE_SM)
        .align_y(Alignment::Center)
        .into()
}

fn note<'a>(note: impl text::IntoFragment<'a>) -> iced::widget::Text<'a> {
    text(note).size(style::TEXT_SM).style(secondary_text)
}

/// The window's Close button; the window asks first while an import runs.
fn close_button<'a>() -> Element<'a, Message> {
    ButtonKind::Secondary
        .button(strings::IMPORT_EXPORT_CLOSE)
        .id(CLOSE_ID)
        .on_press(Message::Close)
        .into()
}

fn back_button<'a>() -> Element<'a, Message> {
    ButtonKind::Secondary
        .button(strings::IMPORT_BACK)
        .id(BACK_ID)
        .on_press(Message::Back)
        .into()
}
