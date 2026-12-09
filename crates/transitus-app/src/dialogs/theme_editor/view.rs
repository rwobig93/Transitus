//! Drawing the theme editor: the fields, a sample of the draft and the terminal preview.
//!
//! The sample is drawn with `themer` in the draft's own theme, so every style function it uses
//! derives from the draft palette exactly as the app would. The window around it keeps the app's
//! theme.

use iced::widget::{button, column, container, row, text, themer};
use iced::{Background, Element, Length};

use super::form::{ANSI_COUNT, Field, Key};
use super::{Edit, Message, NAME_ID, SAVE_ID, ThemeEditor};
use crate::dialogs::focus::inert;
use crate::strings;
use crate::style;
use crate::theme::{Derived, secondary_text};
use crate::widgets::color_field::color_field;
use crate::widgets::key_check::key_check;
use crate::widgets::section_card::SectionCard;
use crate::widgets::ui::{ButtonKind, ButtonRow, Pill, PillKind};

const PADDING: f32 = 16.0;
const PREVIEW_HEIGHT: f32 = 190.0;
/// The ANSI colors listed in each of the two columns.
const ANSI_PER_COLUMN: u8 = (ANSI_COUNT / 2) as u8;

impl ThemeEditor {
    /// The editor filling its window.
    pub(super) fn view(&self) -> Element<'_, Message> {
        let scrolled = style::scroll_form(
            column![
                self.details(),
                row![self.colors(), self.preview()].spacing(style::SPACE_MD),
                self.ansi(),
            ]
            .spacing(style::SPACE_MD)
            .padding([0.0, style::SPACE_SM]),
        )
        .height(Length::Fill);

        let mut notes = column![].spacing(style::SPACE_XS);
        for error in &self.errors {
            notes = notes.push(text(error).style(text::danger));
        }
        let buttons = ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::EDITOR_CANCEL)
                    .on_press(Message::Cancel),
            )
            .push(
                ButtonKind::Primary
                    .button(strings::EDITOR_SAVE)
                    .id(SAVE_ID)
                    .on_press(Message::Save),
            );

        let form: Element<'_, Message> = container(
            column![scrolled, notes, buttons]
                .spacing(style::SPACE_MD)
                .height(Length::Fill),
        )
        .padding(PADDING)
        .width(Length::Fill)
        .height(Length::Fill)
        .into();
        let form = match self.question_popup() {
            Some(popup) => crate::dialogs::popup::over(form, popup),
            None => form,
        };
        self.keys().wrap(form)
    }

    /// The name, and for a stored theme the id its file keeps.
    fn details(&self) -> Element<'_, Message> {
        let mut card = SectionCard::new(strings::THEME_EDITOR_DETAILS).push(
            style::text_field(strings::THEME_EDITOR_NAME_PLACEHOLDER, self.form.name())
                .id(NAME_ID)
                .on_input(|name| Message::Edit(Edit::Name(name)))
                .width(Length::Fill),
        );
        if self.form.name_is_blank() {
            card = card.push(
                text(strings::THEME_EDITOR_NAME_BLANK)
                    .size(style::TEXT_SM)
                    .style(text::danger),
            );
        }
        if let Some(id) = self.form.id() {
            card = card.push(
                text(strings::theme_editor_id(id))
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        }
        if self.form.is_new() && self.can_use {
            card = card.push(
                key_check(self.use_it)
                    .label(strings::THEME_EDITOR_USE_THIS)
                    .on_toggle(|on| Message::Edit(Edit::UseToggled(on))),
            );
        }
        card.into_element()
    }

    /// The eight palette colors.
    fn colors(&self) -> Element<'_, Message> {
        let mut card = SectionCard::new(strings::THEME_EDITOR_COLORS);
        for key in Key::ALL {
            card = card.push(self.field(Field::Palette(key)));
        }
        card.into_element()
    }

    /// The optional terminal colors: a switch and, when on, the 16 colors.
    fn ansi(&self) -> Element<'_, Message> {
        let mut card = SectionCard::new(strings::THEME_EDITOR_ANSI)
            .push(
                key_check(self.form.ansi_enabled())
                    .label(strings::THEME_EDITOR_ANSI_TOGGLE)
                    .on_toggle(|on| Message::Edit(Edit::AnsiToggled(on))),
            )
            .push(
                text(strings::THEME_EDITOR_ANSI_HINT)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        if self.form.ansi_enabled() {
            let half = |range: std::ops::Range<u8>| {
                column(range.map(|n| self.field(Field::Ansi(n)))).spacing(style::SPACE_XS)
            };
            card = card.push(
                row![
                    half(0..ANSI_PER_COLUMN),
                    half(ANSI_PER_COLUMN..2 * ANSI_PER_COLUMN)
                ]
                .spacing(style::SPACE_MD * 2.0),
            );
        }
        card.into_element()
    }

    fn field(&self, field: Field) -> Element<'_, Message> {
        color_field(
            self.form.swatch(field),
            field.label(),
            self.form.text(field),
            self.form.is_invalid(field),
            move |typed| Message::Edit(Edit::Hex(field, typed)),
        )
    }

    /// The sample, the terminal and the contrast advice.
    fn preview(&self) -> Element<'_, Message> {
        let terminal = container(inert(
            self.preview
                .terminal
                .view(self.preview.terminal_theme)
                .map(|message| Message::Edit(Edit::Preview(message))),
        ))
        .height(PREVIEW_HEIGHT)
        .width(Length::Fill)
        .style(style::card);

        let mut card = SectionCard::new(strings::THEME_EDITOR_PREVIEW)
            .push(sample(&self.preview.theme))
            .push(terminal);
        if !self.preview.advice.is_empty() {
            let mut advice = column![
                text(strings::theme_contrast_advice(self.preview.advice.len()))
                    .style(text::warning),
                text(strings::THEME_CONTRAST_NOTE)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            ]
            .spacing(style::SPACE_XS);
            for line in &self.preview.advice {
                advice = advice.push(text(line).size(style::TEXT_SM));
            }
            card = card.push(advice);
        }
        card.into_element()
    }
}

/// A section card with the controls the app draws most, in `theme`. Pressing them does nothing.
fn sample<'a>(theme: &iced::Theme) -> Element<'a, Message> {
    let tap = Message::Edit(Edit::Sample);
    let tab = |label: &'static str, active: bool| {
        container(text(label).size(style::TEXT_BASE))
            .padding([style::SPACE_XS, style::SPACE_MD])
            .style(move |theme: &iced::Theme| style::tab(theme, active, false))
    };
    let card = SectionCard::new(strings::THEME_SAMPLE_TITLE)
        .push(text(strings::THEME_SAMPLE_BODY))
        .push(
            text(strings::THEME_SAMPLE_SECONDARY)
                .size(style::TEXT_SM)
                .style(secondary_text),
        )
        .push(
            row![
                text(strings::THEME_SAMPLE_SUCCESS).style(text::success),
                text(strings::THEME_SAMPLE_WARNING).style(text::warning),
                text(strings::THEME_SAMPLE_DANGER).style(text::danger),
            ]
            .spacing(style::SPACE_MD),
        )
        .push(
            row![
                Pill::new(PillKind::Success, strings::THEME_SAMPLE_SUCCESS),
                Pill::new(PillKind::Danger, strings::THEME_SAMPLE_DANGER),
                Pill::new(PillKind::Warning, strings::THEME_SAMPLE_WARNING),
                Pill::new(PillKind::Running, strings::THEME_SAMPLE_RUNNING),
                Pill::new(PillKind::Inactive, strings::THEME_SAMPLE_INACTIVE),
            ]
            .spacing(style::SPACE_SM),
        )
        .push(
            container(text(strings::THEME_SAMPLE_SELECTED))
                .padding([style::SPACE_XS, style::SPACE_SM])
                .width(Length::Fill)
                .style(selected_row),
        )
        .push(
            row![
                button(text(strings::THEME_SAMPLE_PRIMARY).size(style::TEXT_BASE))
                    .style(ButtonKind::Primary.style())
                    .on_press(tap.clone()),
                button(text(strings::THEME_SAMPLE_SECONDARY_BUTTON).size(style::TEXT_BASE))
                    .style(ButtonKind::Secondary.style())
                    .on_press(tap),
            ]
            .spacing(style::SPACE_SM),
        )
        .push(
            row![
                tab(strings::THEME_SAMPLE_TAB_ACTIVE, true),
                tab(strings::THEME_SAMPLE_TAB, false)
            ]
            .spacing(style::SPACE_XS),
        )
        .into_element();
    themer(
        Some(theme.clone()),
        container(card).padding(style::SPACE_MD),
    )
    .background(|theme| Background::Color(theme.palette().background))
    .text_color(|theme| theme.palette().text)
    .into()
}

/// The fill and text of a selected row in the theme drawing it.
fn selected_row(theme: &iced::Theme) -> container::Style {
    let pair = Derived::selected_row(theme);
    container::Style {
        text_color: Some(pair.text),
        background: Some(Background::Color(pair.color)),
        ..container::Style::default()
    }
}
