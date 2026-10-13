//! One editable color: a swatch of the color in force, its name and a `#rrggbb` text field,
//! with "Not a color" beside the field while its text does not parse. Shared by the color
//! profile editor and the custom theme editor so both look the same.

use iced::widget::{container, row, space, text};
use iced::{Alignment, Background, Border, Color, Element};

use crate::strings;
use crate::style;

const SWATCH_SIZE: f32 = 20.0;
const LABEL_WIDTH: f32 = 110.0;
const FIELD_WIDTH: f32 = 100.0;

/// The row of one color. `swatch` is the color in force (the last valid one while `value` is
/// mid-edit), `invalid` marks `value` as not a color.
pub fn color_field<'a, M: Clone + 'a>(
    swatch: Color,
    label: String,
    value: &str,
    invalid: bool,
    on_input: impl Fn(String) -> M + 'a,
) -> Element<'a, M> {
    let swatch = container(space())
        .width(SWATCH_SIZE)
        .height(SWATCH_SIZE)
        .style(move |_theme| container::Style {
            background: Some(Background::Color(swatch)),
            border: Border {
                color: Color::from_rgb(0.5, 0.5, 0.5),
                width: 1.0,
                radius: 3.0.into(),
            },
            ..container::Style::default()
        });
    let mut line = row![
        swatch,
        text(label).width(LABEL_WIDTH),
        style::text_field(strings::COLOR_PLACEHOLDER_HEX, value)
            .on_input(on_input)
            .width(FIELD_WIDTH),
    ]
    .spacing(8)
    .align_y(Alignment::Center);
    if invalid {
        line = line.push(
            text(strings::COLOR_HEX_INVALID)
                .size(12)
                .style(text::danger),
        );
    }
    line.into()
}
