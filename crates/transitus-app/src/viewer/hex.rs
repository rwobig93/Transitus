//! The hex view: offset, hex bytes and ASCII columns, drawn only for the rows in view.
//!
//! Every row has the same height, so the rows to draw follow from the scroll offset
//! ([`HexScroll::visible`]); empty spacers stand in for the rows above and below and keep the
//! scroll bar the size of the whole dump.

use std::ops::Range;

use iced::widget::scrollable::Viewport;
use iced::widget::text::LineHeight;
use iced::widget::{column, row, scrollable, space, text};
use iced::{Element, Font, Length, Pixels};

use crate::style;
use crate::theme;

/// Bytes in a row.
pub const ROW_BYTES: usize = 16;
/// Height of a row in logical pixels.
const ROW_HEIGHT: f32 = 18.0;
/// Rows drawn beyond each edge of the viewport, so a scroll step shows no gap.
const OVERSCAN: usize = 24;
/// The viewport height assumed until the scrollable reports one, and the least ever assumed
/// (the window may have grown since the last scroll event).
const MIN_VIEWPORT: f32 = 1600.0;

/// One row of the dump.
pub struct HexRow<'a> {
    offset: usize,
    bytes: &'a [u8],
}

impl<'a> HexRow<'a> {
    /// The row at row number `index` of `data`; empty past the end.
    pub fn of(data: &'a [u8], index: usize) -> Self {
        let offset = index.saturating_mul(ROW_BYTES);
        let end = offset.saturating_add(ROW_BYTES).min(data.len());
        Self {
            offset,
            bytes: data.get(offset..end).unwrap_or_default(),
        }
    }

    /// The offset of the first byte, as 8 hex digits.
    pub fn offset_text(&self) -> String {
        format!("{:08x}", self.offset)
    }

    /// The bytes as two hex digits each, with an extra gap in the middle; a short row is padded
    /// so the next column lines up.
    pub fn hex_text(&self) -> String {
        let mut out = String::with_capacity(ROW_BYTES * 3 + 1);
        for slot in 0..ROW_BYTES {
            if slot == ROW_BYTES / 2 {
                out.push(' ');
            }
            match self.bytes.get(slot) {
                Some(byte) => out.push_str(&format!("{byte:02x} ")),
                None => out.push_str("   "),
            }
        }
        out
    }

    /// The bytes as characters, with `.` for anything that is not printable ASCII.
    pub fn ascii_text(&self) -> String {
        self.bytes
            .iter()
            .map(|&byte| {
                if byte.is_ascii_graphic() || byte == b' ' {
                    char::from(byte)
                } else {
                    '.'
                }
            })
            .collect()
    }
}

/// Number of rows `len` bytes make.
pub fn rows(len: usize) -> usize {
    len.div_ceil(ROW_BYTES)
}

/// Where the hex view is scrolled to, as last reported.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HexScroll {
    top: f32,
    height: f32,
}

impl HexScroll {
    pub fn new(top: f32, height: f32) -> Self {
        Self { top, height }
    }

    pub fn of(viewport: Viewport) -> Self {
        Self::new(viewport.absolute_offset().y, viewport.bounds().height)
    }

    /// The rows to draw out of `total`: those in view plus the overscan.
    pub fn visible(self, total: usize) -> Range<usize> {
        let height = self.height.max(MIN_VIEWPORT);
        let first = (self.top.max(0.0) / ROW_HEIGHT) as usize;
        let last = ((self.top.max(0.0) + height) / ROW_HEIGHT).ceil() as usize;
        let start = first.saturating_sub(OVERSCAN).min(total);
        let end = last.saturating_add(OVERSCAN).min(total);
        start..end
    }
}

/// The dump of `data` as a scrollable that reports its position through `on_scroll`.
pub fn view<'a, M: Clone + 'a>(
    data: &'a [u8],
    scroll: HexScroll,
    on_scroll: impl Fn(HexScroll) -> M + 'a,
) -> Element<'a, M> {
    let total = rows(data.len());
    let shown = scroll.visible(total);
    let mut lines = column![].width(Length::Fill);
    lines = lines.push(space().height(shown.start as f32 * ROW_HEIGHT));
    for index in shown.clone() {
        lines = lines.push(row_view(&HexRow::of(data, index)));
    }
    lines = lines.push(space().height((total - shown.end) as f32 * ROW_HEIGHT));
    scrollable(lines)
        .on_scroll(move |viewport| on_scroll(HexScroll::of(viewport)))
        .direction(scrollable::Direction::Vertical(
            scrollable::Scrollbar::default(),
        ))
        .style(style::scrollbar)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn row_view<'a, M: 'a>(hex_row: &HexRow<'_>) -> Element<'a, M> {
    let cell = |content: String| {
        text(content)
            .font(Font::MONOSPACE)
            .size(style::TEXT_SM)
            .line_height(LineHeight::Absolute(Pixels(ROW_HEIGHT)))
            .height(ROW_HEIGHT)
    };
    row![
        cell(hex_row.offset_text()).style(theme::secondary_text),
        cell(hex_row.hex_text()),
        cell(hex_row.ascii_text()).style(theme::secondary_text),
    ]
    .spacing(style::SPACE_MD)
    .padding([0.0, style::SPACE_MD])
    .height(ROW_HEIGHT)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_row_has_offset_hex_and_ascii_columns() {
        let data: Vec<u8> = (0x40..0x60).collect();
        let row = HexRow::of(&data, 1);
        assert_eq!(row.offset_text(), "00000010");
        assert_eq!(
            row.hex_text(),
            "50 51 52 53 54 55 56 57  58 59 5a 5b 5c 5d 5e 5f "
        );
        assert_eq!(row.ascii_text(), "PQRSTUVWXYZ[\\]^_");
    }

    #[test]
    fn a_short_last_row_is_padded_so_the_columns_line_up() {
        let data = b"Hello\x00\xff!";
        let row = HexRow::of(data, 0);
        let full = HexRow::of(&[0u8; 16], 0);
        assert_eq!(row.hex_text().len(), full.hex_text().len());
        assert!(row.hex_text().starts_with("48 65 6c 6c 6f 00 ff 21 "));
        assert!(row.hex_text().ends_with("   "));
        assert_eq!(row.ascii_text(), "Hello..!");
    }

    #[test]
    fn a_row_past_the_end_is_empty() {
        let row = HexRow::of(b"abc", 5);
        assert_eq!(row.ascii_text(), "");
        assert_eq!(rows(0), 0);
        assert_eq!(rows(16), 1);
        assert_eq!(rows(17), 2);
    }

    #[test]
    fn only_the_rows_in_view_and_the_overscan_are_drawn() {
        let total = rows(1024 * 1024);
        assert_eq!(total, 65_536);

        let top = HexScroll::new(0.0, 700.0).visible(total);
        assert_eq!(top.start, 0);
        assert!(top.end >= (1600.0 / ROW_HEIGHT) as usize && top.end < 200);

        let middle = HexScroll::new(ROW_HEIGHT * 10_000.0, 700.0).visible(total);
        assert!(middle.start <= 10_000 && 10_000 - middle.start <= OVERSCAN);
        assert!(middle.len() < 200, "{middle:?}");

        let bottom = HexScroll::new(ROW_HEIGHT * 1.0e7, 700.0).visible(total);
        assert_eq!(bottom, total..total, "past the end draws nothing");

        let small = HexScroll::default().visible(3);
        assert_eq!(small, 0..3);
    }
}
