//! Cues that mark a list row or a drop target by shape and text, not only by fill (12-53).
//!
//! The session tree and the SFTP lists tint selected rows and drop targets. A tint alone fails
//! on a monochrome display and for color blindness (accepted and refused drops differ by hue
//! only), so each tint has a second cue:
//!
//! | State | Fill | Second cue |
//! | --- | --- | --- |
//! | selected row | `Derived::selected_row` | [`selection_bar`]: a [`SELECTION_BAR_WIDTH`] px solid bar in the row's text color at the row's left edge |
//! | accepted drop | `success.weak` | the text [`strings::TREE_DROP_ACCEPT`] after the row's label |
//! | refused drop | `danger.weak` | the text [`strings::TREE_DROP_REFUSE`] after the row's label |
//! | SFTP drop pane | `success.weak` | [`strings::SFTP_DROP_HERE`] in the pane's status line |
//!
//! The selection bar is a solid block inside the row, so it cannot be confused with the *current
//! row* frame (a 2 px outline around the row, `session_tree/keys.rs`) or the panel's `> ` title
//! marker (`view.rs`): selected and current are independent states and each shows on its own.
//! The bar slot is always laid out (transparent when unselected), so a row keeps its shape when
//! it is selected.

use iced::widget::{container, space};
use iced::{Color, Element, Length, Theme};

use crate::strings;
use crate::theme;

/// Width of the selected-row bar, in logical pixels.
pub const SELECTION_BAR_WIDTH: f32 = 4.0;

/// The color of the selected-row bar: the text color the selected row is paired with, so it
/// contrasts with the row fill.
pub fn selection_bar_color(theme: &Theme) -> Color {
    theme::Derived::selected_row(theme).text
}

/// The style of the bar slot: solid in [`selection_bar_color`] when `selected`, empty otherwise.
pub fn selection_bar_style(theme: &Theme, selected: bool) -> container::Style {
    container::Style {
        background: selected.then(|| iced::Background::Color(selection_bar_color(theme))),
        ..container::Style::default()
    }
}

/// The bar slot at the left edge of a row: as tall as the row, [`SELECTION_BAR_WIDTH`] wide.
pub fn selection_bar<'a, Message: 'a>(selected: bool) -> Element<'a, Message> {
    container(space::horizontal())
        .width(SELECTION_BAR_WIDTH)
        .height(Length::Fill)
        .style(move |theme: &Theme| selection_bar_style(theme, selected))
        .into()
}

/// The words that go with a drop hint: `Some(true)` is an accepted drop, `Some(false)` a
/// refused one, `None` shows nothing. The two texts differ, so the outcome reads without color.
pub fn drop_label(hint: Option<bool>) -> Option<&'static str> {
    match hint {
        Some(true) => Some(strings::TREE_DROP_ACCEPT),
        Some(false) => Some(strings::TREE_DROP_REFUSE),
        None => None,
    }
}

/// The words shown in an SFTP pane while it is the target of a drag, none otherwise.
pub fn pane_drop_label(target: bool) -> Option<&'static str> {
    target.then_some(strings::SFTP_DROP_HERE)
}

/// Software rendering of a view into pixels, for tests that must see what is drawn.
#[cfg(test)]
pub(crate) mod paint {
    use iced::advanced::renderer::Headless;
    use iced::{Color, Element, Font, Pixels, Size, Theme, mouse};
    use iced_runtime::user_interface::{Cache, UserInterface};

    /// An RGBA image.
    pub struct Image {
        pub width: u32,
        pub rgba: Vec<u8>,
    }

    impl Image {
        /// The pixel at `x`, `y` as straight 8-bit RGB.
        pub fn rgb(&self, x: u32, y: u32) -> [u8; 3] {
            let at = ((y * self.width + x) * 4) as usize;
            [self.rgba[at], self.rgba[at + 1], self.rgba[at + 2]]
        }
    }

    /// `color` as the 8-bit RGB the renderer paints it with.
    pub fn rgb8(color: Color) -> [u8; 3] {
        let [r, g, b, _] = color.into_rgba8();
        [r, g, b]
    }

    /// Draws `view` at `size` on the software renderer, over `background`.
    pub fn render<'a, M: 'a>(
        view: Element<'a, M, Theme, iced::Renderer>,
        theme: &Theme,
        size: Size<u32>,
        background: Color,
    ) -> Image {
        // Asking for the software backend finishes without waiting on anything.
        let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
            Font::default(),
            Pixels(16.0),
            Some("tiny-skia"),
        ));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let mut renderer = match creating.poll(&mut context) {
            std::task::Poll::Ready(renderer) => renderer.expect("the software renderer"),
            std::task::Poll::Pending => panic!("the software renderer waited on something"),
        };
        let mut ui = UserInterface::build(
            view,
            Size::new(size.width as f32, size.height as f32),
            Cache::default(),
            &mut renderer,
        );
        ui.draw(
            &mut renderer,
            theme,
            &iced::advanced::renderer::Style::default(),
            mouse::Cursor::Unavailable,
        );
        let rgba = renderer.screenshot(size, 1.0, background);
        Image {
            width: size.width,
            rgba,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::paint::{render, rgb8};
    use super::*;
    use crate::theme::ThemeCatalog;
    use iced::Size;

    #[test]
    fn accepted_and_refused_drops_are_told_apart_by_words() {
        let accepted = drop_label(Some(true)).expect("an accepted drop has words");
        let refused = drop_label(Some(false)).expect("a refused drop has words");
        assert_ne!(accepted, refused);
        assert!(!accepted.trim().is_empty() && !refused.trim().is_empty());
        assert_eq!(drop_label(None), None, "no drag over the row, no words");
    }

    #[test]
    fn a_pane_under_a_drag_says_so() {
        let words = pane_drop_label(true).expect("the drop pane has words");
        assert!(!words.trim().is_empty());
        assert_eq!(pane_drop_label(false), None);
    }

    #[test]
    fn only_a_selected_row_gets_a_filled_bar_that_contrasts_with_its_fill() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();
            assert!(
                selection_bar_style(&theme, false).background.is_none(),
                "{}: an unselected row has an empty slot",
                app_theme.id
            );
            let Some(iced::Background::Color(bar)) = selection_bar_style(&theme, true).background
            else {
                panic!("{}: a selected row has a solid bar", app_theme.id);
            };
            let fill = theme::Derived::selected_row(&theme).color;
            let ratio = bar.relative_contrast(fill);
            assert!(
                ratio >= 3.0,
                "{}: bar against the selection fill {ratio:.2}",
                app_theme.id
            );
        }
    }

    #[test]
    fn the_bar_is_painted_solid_when_selected_and_not_otherwise() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();
            let background = theme.palette().background;
            let draw = |selected| {
                let view: Element<'_, (), Theme, iced::Renderer> =
                    container(selection_bar(selected))
                        .width(40.0)
                        .height(24.0)
                        .into();
                render(view, &theme, Size::new(40, 24), background)
            };
            let selected = draw(true);
            let plain = draw(false);
            let bar = rgb8(selection_bar_color(&theme));
            for y in [0, 12, 23] {
                for x in 0..SELECTION_BAR_WIDTH as u32 {
                    assert_eq!(
                        selected.rgb(x, y),
                        bar,
                        "{}: bar pixel {x},{y}",
                        app_theme.id
                    );
                    assert_ne!(
                        plain.rgb(x, y),
                        bar,
                        "{}: no bar when unselected",
                        app_theme.id
                    );
                }
                assert_ne!(
                    selected.rgb(SELECTION_BAR_WIDTH as u32 + 2, y),
                    bar,
                    "{}: the bar is only {SELECTION_BAR_WIDTH} px wide",
                    app_theme.id
                );
            }
        }
    }
}
