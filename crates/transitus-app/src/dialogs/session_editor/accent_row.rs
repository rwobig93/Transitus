//! The Color row of the General tab: one button per palette color, one for a custom color and one
//! for none. The custom color is typed as hex in a field with the color picker under the row.

use iced::widget::{column, container, row, space, text};
use iced::{Alignment, Border, Color, Element, Length, border};
use transitus_core::model::{Rgb, SessionAccent};

use super::general::GeneralForm;
use super::{Edit, Message};
use crate::strings;
use crate::style;
use crate::theme::Derived;
use crate::widgets::color_field::color_field;
use crate::widgets::key_button::key_button;
use crate::widgets::ui::ButtonKind;

const SWATCH: f32 = 14.0;

/// A round chip in the color `accent` is drawn in on the current theme.
fn swatch<'a>(accent: SessionAccent) -> Element<'a, Message> {
    container(space())
        .width(Length::Fixed(SWATCH))
        .height(Length::Fixed(SWATCH))
        .style(move |theme| container::Style {
            background: Some(Derived::session_accent(theme, accent).into()),
            border: Border {
                color: theme.palette().text,
                width: 1.0,
                radius: border::radius(SWATCH / 2.0),
            },
            ..container::Style::default()
        })
        .into()
}

/// What the Color row shows: the chosen color and the hex typed for the Custom choice.
#[derive(Clone, Debug)]
pub struct AccentDraft {
    current: Option<SessionAccent>,
    custom: bool,
    hex: String,
}

impl AccentDraft {
    pub fn of(general: &GeneralForm) -> Self {
        Self {
            current: general.accent,
            custom: general.accent_is_custom(),
            hex: general.accent_hex().to_owned(),
        }
    }

    /// The choices as a wrapping row of buttons, each named in text so the chip is never the
    /// only cue; the chosen one is filled and leads with a text marker. The marker is plain
    /// text: the shared selection cues are counted per dialog tab by the editor's tests. The
    /// chips show the color as it is drawn, which the theme may adjust for contrast. While the
    /// Custom choice is picked, its hex field follows.
    pub fn view<'a>(self) -> Element<'a, Message> {
        let mut buttons = vec![self.button(None)];
        buttons.extend(
            SessionAccent::ALL
                .into_iter()
                .map(|accent| self.button(Some(accent))),
        );
        buttons.push(self.custom_button());
        let choices = row(buttons)
            .spacing(style::SPACE_XS)
            .wrap()
            .vertical_spacing(style::SPACE_XS);
        if !self.custom {
            return choices.into();
        }
        let typed = Rgb::parse_hex(&self.hex);
        let field = color_field(
            typed.map_or(Color::from_rgb8(0x80, 0x80, 0x80), |rgb| {
                Color::from_rgb8(rgb.r, rgb.g, rgb.b)
            }),
            strings::EDITOR_ACCENT_CUSTOM_HEX.to_owned(),
            &self.hex,
            typed.is_none(),
            |text| Message::Edit(Edit::AccentCustomText(text)),
        );
        let mut column = column![choices, field].spacing(style::SPACE_XS);
        if let Some(rgb) = typed {
            column = column.push(
                row![
                    swatch(SessionAccent::Custom(rgb)),
                    text(strings::EDITOR_ACCENT_DRAWN).size(style::TEXT_SM)
                ]
                .spacing(style::SPACE_XS)
                .align_y(Alignment::Center),
            );
        }
        column.into()
    }

    fn button<'a>(&self, accent: Option<SessionAccent>) -> Element<'a, Message> {
        let label: Element<'a, Message> = match accent {
            Some(accent) => row![
                swatch(accent),
                text(strings::session_accent_label(accent)).size(style::TEXT_SM)
            ]
            .spacing(style::SPACE_XS)
            .align_y(Alignment::Center)
            .into(),
            None => text(strings::EDITOR_ACCENT_NONE)
                .size(style::TEXT_SM)
                .into(),
        };
        let chosen = !self.custom && accent == self.current;
        Self::choice(chosen, label, Message::Edit(Edit::Accent(accent)))
    }

    fn custom_button<'a>(&self) -> Element<'a, Message> {
        let shown = match (Rgb::parse_hex(&self.hex), self.current) {
            (Some(rgb), _) => Some(SessionAccent::Custom(rgb)),
            (None, Some(custom @ SessionAccent::Custom(_))) => Some(custom),
            _ => None,
        };
        let name = text(strings::EDITOR_ACCENT_CUSTOM).size(style::TEXT_SM);
        let label: Element<'a, Message> = match shown {
            Some(accent) => row![swatch(accent), name]
                .spacing(style::SPACE_XS)
                .align_y(Alignment::Center)
                .into(),
            None => name.into(),
        };
        Self::choice(self.custom, label, Message::Edit(Edit::AccentCustom))
    }

    fn choice<'a>(
        chosen: bool,
        label: Element<'a, Message>,
        press: Message,
    ) -> Element<'a, Message> {
        let kind = if chosen {
            ButtonKind::Primary
        } else {
            ButtonKind::Secondary
        };
        let face: Element<'a, Message> = if chosen {
            row![text(strings::SELECTED_MARKER).size(style::TEXT_SM), label]
                .align_y(Alignment::Center)
                .into()
        } else {
            label
        };
        key_button(face)
            .padding([2.0, 6.0])
            .style(kind.style())
            .on_press(press)
            .into()
    }
}
