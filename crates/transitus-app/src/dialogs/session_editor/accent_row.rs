//! The Color row of the General tab: one button per palette color and one for none.

use iced::widget::{container, row, space, text};
use iced::{Alignment, Border, Element, Length, border};
use transitus_core::model::SessionAccent;

use super::{Edit, Message};
use crate::strings;
use crate::style;
use crate::theme::Derived;
use crate::widgets::key_button::key_button;
use crate::widgets::ui::ButtonKind;

const SWATCH: f32 = 14.0;

/// A round chip in the color `accent` has on the current theme.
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

/// The choices as a wrapping row of buttons, each named in text so the chip is never the only
/// cue; the chosen one is filled and leads with a text marker. The marker is plain text: the
/// shared selection cues are counted per dialog tab by the editor's tests.
pub fn accent_choices<'a>(current: Option<SessionAccent>) -> Element<'a, Message> {
    let button = |accent: Option<SessionAccent>| {
        let chosen = accent == current;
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
            .on_press(Message::Edit(Edit::Accent(accent)))
    };
    row(std::iter::once(None)
        .chain(SessionAccent::ALL.into_iter().map(Some))
        .map(|accent| button(accent).into()))
    .spacing(style::SPACE_XS)
    .wrap()
    .vertical_spacing(style::SPACE_XS)
    .into()
}
