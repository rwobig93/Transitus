//! Row helpers the dialogs' forms share: a labelled control and a small explanatory line.

use iced::Element;
use iced::widget::text::IntoFragment;
use iced::widget::{row, text};

use crate::style;

/// Width of the label column of a [`labelled`] row.
const LABEL_WIDTH: f32 = 150.0;

/// `control` on a row after `label`, the label in a column of [`LABEL_WIDTH`].
pub fn labelled<'a, M: 'a>(
    label: &'static str,
    control: impl Into<Element<'a, M>>,
) -> Element<'a, M> {
    labelled_in(LABEL_WIDTH, label, control)
}

/// [`labelled`] with a label column of `width`.
pub fn labelled_in<'a, M: 'a>(
    width: f32,
    label: &'static str,
    control: impl Into<Element<'a, M>>,
) -> Element<'a, M> {
    row![text(label).width(width), control.into()]
        .spacing(style::SPACE_MD)
        .into()
}

/// A small explanatory line under a row.
pub fn note<'a, M: 'a>(content: impl IntoFragment<'a>) -> Element<'a, M> {
    text(content)
        .size(style::TEXT_SM)
        .style(crate::theme::secondary_text)
        .into()
}
