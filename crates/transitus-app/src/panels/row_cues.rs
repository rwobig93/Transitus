//! Cues that mark a list row or a drop target by shape and text, not only by fill.
//!
//! The session tree and the SFTP lists tint selected rows and drop targets. A tint alone fails
//! on a monochrome display and for color blindness (accepted and refused drops differ by hue
//! only), so each tint has a second cue:
//!
//! | State | Fill | Second cue |
//! | --- | --- | --- |
//! | selected row | `Derived::selected_row` | [`selection_bar`]: a [`SELECTION_BAR_WIDTH`] px solid bar in the row's text color at the row's left edge |
//! | selected row kept while the window is away | `Derived::hover_fill` | [`quiet_selection_bar`]: the same bar in the body text color |
//! | accepted drop | `Derived::drop_fill` (`success.weak`, darkened where body text needs it) | the text [`strings::TREE_DROP_ACCEPT`] after the row's label |
//! | refused drop | `Derived::drop_fill` (`danger.weak`) | the text [`strings::TREE_DROP_REFUSE`] after the row's label |
//! | accepted insertion above or below a row | none | [`insertion_line`]: a [`INSERTION_LINE_HEIGHT`] px line in the text color along that edge, and the text [`strings::TREE_DROP_ABOVE`] or [`strings::TREE_DROP_BELOW`] after the label |
//! | SFTP drop pane | `Derived::drop_fill` | [`strings::SFTP_DROP_HERE`] in the pane's status line |
//! | tab dragged out of a window | `Derived::drop_fill` behind the label | [`window_drop_cue`]: the label words where the tab would go, and an outline around the workspace of the window it would move into |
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

/// The bar slot of a row whose selection is kept while the list is not in use (the window went
/// away): solid in the body text color, which contrasts with the hover fill such a row is drawn
/// on, so the kept selection still reads by shape.
pub fn quiet_selection_bar<'a, Message: 'a>() -> Element<'a, Message> {
    container(space::horizontal())
        .width(SELECTION_BAR_WIDTH)
        .height(Length::Fill)
        .style(|theme: &Theme| container::Style {
            background: Some(iced::Background::Color(theme.palette().text)),
            ..container::Style::default()
        })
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

/// Which edge of a row a drag would insert at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropEdge {
    Above,
    Below,
}

/// The words that go with a drop hint at a row's `edge`: an accepted drop says where it
/// inserts, a refused one says so, `None` shows nothing.
pub fn edge_drop_label(edge: DropEdge, hint: Option<bool>) -> Option<&'static str> {
    match (hint, edge) {
        (Some(true), DropEdge::Above) => Some(strings::TREE_DROP_ABOVE),
        (Some(true), DropEdge::Below) => Some(strings::TREE_DROP_BELOW),
        (Some(false), _) => Some(strings::TREE_DROP_REFUSE),
        (None, _) => None,
    }
}

/// Height of the insertion line, in logical pixels.
pub const INSERTION_LINE_HEIGHT: f32 = 2.0;

/// The color of the insertion line: the page's text color, so it contrasts with the row.
pub fn insertion_line_color(theme: &Theme) -> Color {
    theme.extended_palette().background.base.text
}

/// A layer as large as the row it covers, drawing an [`INSERTION_LINE_HEIGHT`] px line along
/// `edge` and nothing when `edge` is `None`. The layer is always there, so a row keeps its
/// widget tree while a drag moves over it.
pub fn insertion_line<'a, Message: 'a>(edge: Option<DropEdge>) -> Element<'a, Message> {
    let line: Element<'a, Message> = match edge {
        Some(_) => container(space::horizontal())
            .width(Length::Fill)
            .height(INSERTION_LINE_HEIGHT)
            .style(|theme: &Theme| container::Style {
                background: Some(iced::Background::Color(insertion_line_color(theme))),
                ..container::Style::default()
            })
            .into(),
        None => space::horizontal().into(),
    };
    container(line)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_y(match edge {
            Some(DropEdge::Below) => iced::alignment::Vertical::Bottom,
            _ => iced::alignment::Vertical::Top,
        })
        .into()
}

/// The words shown in an SFTP pane while it is the target of a drag, none otherwise.
pub fn pane_drop_label(target: bool) -> Option<&'static str> {
    target.then_some(strings::SFTP_DROP_HERE)
}

/// Width of the outline around the workspace a tab dragged from another window would land in,
/// in logical pixels.
pub const WINDOW_DROP_OUTLINE: f32 = 3.0;

/// A layer over a window's workspace while a tab is dragged between windows: `label` in an
/// accepted-drop chip at the top and, when `outlined` (the window the tab would land in), a
/// [`WINDOW_DROP_OUTLINE`] px outline in the text color around the area. Nothing is drawn
/// without a label. The layer takes no pointer input, so the workspace under it keeps it.
pub fn window_drop_cue<'a, Message: 'a>(
    label: Option<&'a str>,
    outlined: bool,
) -> Element<'a, Message> {
    let Some(label) = label else {
        return space().into();
    };
    let chip = container(iced::widget::text(label).size(13))
        .padding([4, 10])
        .style(|theme: &Theme| container::Style {
            background: Some(iced::Background::Color(theme::Derived::drop_fill(
                theme, true,
            ))),
            text_color: Some(theme.palette().text),
            border: iced::Border {
                color: insertion_line_color(theme),
                width: 1.0,
                radius: 4.0.into(),
            },
            ..container::Style::default()
        });
    container(chip)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(8)
        .align_x(iced::alignment::Horizontal::Center)
        .align_y(iced::alignment::Vertical::Top)
        .style(move |theme: &Theme| container::Style {
            border: iced::Border {
                color: if outlined {
                    insertion_line_color(theme)
                } else {
                    Color::TRANSPARENT
                },
                width: if outlined { WINDOW_DROP_OUTLINE } else { 0.0 },
                radius: 0.0.into(),
            },
            ..container::Style::default()
        })
        .into()
}

/// Software rendering of a view into pixels, for tests that must see what is drawn.
#[cfg(test)]
pub(crate) mod paint {
    use iced::advanced::renderer::Headless;
    use iced::{Color, Element, Pixels, Rectangle, Size, Theme, mouse};
    use iced_runtime::user_interface::{Cache, UserInterface};

    /// The scale at which text tests render, so a glyph stroke covers whole pixels.
    pub const GLYPH_SCALE: f32 = 4.0;

    /// An RGBA image.
    pub struct Image {
        pub width: u32,
        pub rgba: Vec<u8>,
    }

    /// The pixels of an [`Image`] that differ from the fill under them, which is where text
    /// was drawn.
    pub struct Ink {
        pub pixels: Vec<(u32, u32)>,
        /// The highest contrast ratio any of them has against the fill.
        pub contrast: f32,
    }

    impl Image {
        /// The pixel at `x`, `y` as straight 8-bit RGB.
        pub fn rgb(&self, x: u32, y: u32) -> [u8; 3] {
            let at = ((y * self.width + x) * 4) as usize;
            [self.rgba[at], self.rgba[at + 1], self.rgba[at + 2]]
        }

        /// The pixels from column `from` on that are not `fill`, the colour the image is painted
        /// over. A bordered container's corner is its border, so the caller passes the fill.
        pub fn ink(&self, from: u32, fill: [u8; 3]) -> Ink {
            let color = |rgb: [u8; 3]| Color::from_rgb8(rgb[0], rgb[1], rgb[2]);
            let height = self.rgba.len() as u32 / 4 / self.width;
            let mut ink = Ink {
                pixels: Vec::new(),
                contrast: 1.0,
            };
            for y in 0..height {
                for x in from..self.width {
                    let pixel = self.rgb(x, y);
                    if pixel != fill {
                        ink.pixels.push((x, y));
                        ink.contrast = ink
                            .contrast
                            .max(color(pixel).relative_contrast(color(fill)));
                    }
                }
            }
            ink
        }
    }

    /// `color` as the 8-bit RGB the renderer paints it with.
    pub fn rgb8(color: Color) -> [u8; 3] {
        let [r, g, b, _] = color.into_rgba8();
        [r, g, b]
    }

    fn software_renderer() -> iced::Renderer {
        // Asking for the software backend finishes without waiting on anything.
        let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
            crate::theme::MONO_FONT,
            Pixels(16.0),
            Some("tiny-skia"),
        ));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let renderer = match creating.poll(&mut context) {
            std::task::Poll::Ready(renderer) => renderer.expect("the software renderer"),
            std::task::Poll::Pending => panic!("the software renderer waited on something"),
        };
        {
            let mut fonts = iced::advanced::graphics::text::font_system()
                .write()
                .expect("the font system");
            for font in crate::theme::FONT_FILES {
                fonts.load_font(font.into());
            }
        }
        renderer
    }

    /// The messages `view` publishes when the pointer moves to `at` (in the view's own
    /// coordinates) inside a window of `size`.
    pub fn pointer_moved<'a, M: 'a>(
        view: Element<'a, M, Theme, iced::Renderer>,
        size: Size<u32>,
        at: iced::Point,
    ) -> Vec<M> {
        let moved = iced::Event::Mouse(mouse::Event::CursorMoved { position: at });
        pointer_events(view, size, at, &[moved]).0
    }

    /// The messages `view` publishes for `events` with the pointer resting at `at`, and whether
    /// it asked for a redraw.
    pub fn pointer_events<'a, M: 'a>(
        view: Element<'a, M, Theme, iced::Renderer>,
        size: Size<u32>,
        at: iced::Point,
        events: &[iced::Event],
    ) -> (Vec<M>, bool) {
        let mut renderer = software_renderer();
        let mut ui = UserInterface::build(
            view,
            Size::new(size.width as f32, size.height as f32),
            Cache::default(),
            &mut renderer,
        );
        let mut messages = Vec::new();
        let (state, _) = ui.update(
            events,
            mouse::Cursor::Available(at),
            &mut renderer,
            &mut iced::advanced::clipboard::Null,
            &mut messages,
        );
        let redraw = matches!(
            state,
            iced_runtime::user_interface::State::Updated {
                redraw_request: iced::window::RedrawRequest::NextFrame,
                ..
            }
        );
        (messages, redraw)
    }

    /// The height `view` takes when laid out in `width` logical pixels.
    pub fn laid_out_height<'a, M: 'a>(
        mut view: Element<'a, M, Theme, iced::Renderer>,
        width: f32,
    ) -> f32 {
        let renderer = software_renderer();
        let mut tree = iced::advanced::widget::Tree::new(&view);
        let limits = iced::advanced::layout::Limits::new(Size::ZERO, Size::new(width, 10_000.0));
        view.as_widget_mut()
            .layout(&mut tree, &renderer, &limits)
            .size()
            .height
    }

    /// [`render_scaled`] at one pixel per logical pixel.
    pub fn render<'a, M: 'a>(
        view: Element<'a, M, Theme, iced::Renderer>,
        theme: &Theme,
        size: Size<u32>,
        background: Color,
    ) -> Image {
        render_scaled(view, theme, size, 1.0, background)
    }

    /// Draws `view` at `size` logical pixels, `scale` pixels each, on the software renderer,
    /// over `background`, in the bundled font and the theme's text color, as the running app
    /// does, overlays included. A scale above 1 gives thin glyph strokes whole pixels at full color, so a pixel
    /// can reach the text color.
    pub fn render_scaled<'a, M: 'a>(
        view: Element<'a, M, Theme, iced::Renderer>,
        theme: &Theme,
        size: Size<u32>,
        scale: f32,
        background: Color,
    ) -> Image {
        render_with_pointer(view, theme, size, scale, background, None)
    }

    /// [`render_scaled`] with the pointer resting at `pointer` (the view's own coordinates), so
    /// hover tips are open in the picture.
    pub fn render_with_pointer<'a, M: 'a>(
        view: Element<'a, M, Theme, iced::Renderer>,
        theme: &Theme,
        size: Size<u32>,
        scale: f32,
        background: Color,
        pointer: Option<iced::Point>,
    ) -> Image {
        let physical = Size::new(
            (size.width as f32 * scale) as u32,
            (size.height as f32 * scale) as u32,
        );
        let rgba = drawn(view, theme, size, pointer, false, |renderer| {
            renderer.screenshot(physical, scale, background)
        });
        Image {
            width: physical.width,
            rgba,
        }
    }

    /// [`render_with_pointer`] at one pixel per logical pixel after the update the runtime runs
    /// before it draws a frame: iced's `button` takes its status from that `RedrawRequested` and
    /// draws as disabled until it has had one, so this is how a window looks at rest or hovered.
    pub fn render_settled<'a, M: 'a>(
        view: Element<'a, M, Theme, iced::Renderer>,
        theme: &Theme,
        size: Size<u32>,
        background: Color,
        pointer: Option<iced::Point>,
    ) -> Image {
        let rgba = drawn(view, theme, size, pointer, true, |renderer| {
            renderer.screenshot(size, 1.0, background)
        });
        Image {
            width: size.width,
            rgba,
        }
    }

    /// What one layer of a drawn view holds, in the order the renderer draws the layers.
    #[derive(Clone, Debug)]
    pub struct LayerContent {
        pub bounds: Rectangle,
        pub quads: usize,
        pub meshes: usize,
        pub images: usize,
        /// The visible bounds of each text.
        pub text: Vec<Rectangle>,
    }

    /// The layers of `view` drawn as [`render_settled`] draws it, before any merging.
    pub fn layers_settled<'a, M: 'a>(
        view: Element<'a, M, Theme, iced::Renderer>,
        theme: &Theme,
        size: Size<u32>,
        pointer: Option<iced::Point>,
    ) -> Vec<LayerContent> {
        drawn(view, theme, size, pointer, true, |renderer| {
            let iced::Renderer::Secondary(software) = renderer else {
                unreachable!("the test renderer is the software one");
            };
            software
                .layers()
                .iter()
                .map(|layer| LayerContent {
                    bounds: layer.bounds,
                    quads: layer.quads.len(),
                    meshes: layer.primitives.len(),
                    images: layer.images.len(),
                    text: layer
                        .text
                        .iter()
                        .flat_map(|item| item.as_slice())
                        .filter_map(iced::advanced::graphics::text::Text::visible_bounds)
                        .collect(),
                })
                .collect()
        })
    }

    /// `view` laid out at `size` and drawn on the software renderer, with the pointer at
    /// `pointer`, then handed to `inspect`; `settled` runs the `RedrawRequested` update the
    /// runtime runs before a frame. The drawn text only holds weak references to the
    /// paragraphs in the widget tree, so `inspect` runs while the tree is still alive.
    fn drawn<'a, M: 'a, T>(
        view: Element<'a, M, Theme, iced::Renderer>,
        theme: &Theme,
        size: Size<u32>,
        pointer: Option<iced::Point>,
        settled: bool,
        inspect: impl FnOnce(&mut iced::Renderer) -> T,
    ) -> T {
        let mut renderer = software_renderer();
        let mut ui = UserInterface::build(
            view,
            Size::new(size.width as f32, size.height as f32),
            Cache::default(),
            &mut renderer,
        );
        let cursor = pointer.map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available);
        let moved: Vec<_> = pointer
            .map(|position| iced::Event::Mouse(mouse::Event::CursorMoved { position }))
            .into_iter()
            .collect();
        let frame: Vec<_> = settled
            .then(|| {
                iced::Event::Window(iced::window::Event::RedrawRequested(
                    std::time::Instant::now(),
                ))
            })
            .into_iter()
            .collect();
        // The runtime lays overlays out in an update and draws only those, so run one first
        // (two with a pointer: the first opens the tip, the second lays it out).
        for events in [&moved[..], &frame[..]] {
            ui.update(
                events,
                cursor,
                &mut renderer,
                &mut iced::advanced::clipboard::Null,
                &mut Vec::new(),
            );
        }
        ui.draw(
            &mut renderer,
            theme,
            &iced::advanced::renderer::Style {
                text_color: theme.palette().text,
            },
            cursor,
        );
        let inspected = inspect(&mut renderer);
        drop(ui);
        inspected
    }
}

#[cfg(test)]
mod tests {
    use super::paint::{render, render_scaled, rgb8};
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
    fn an_insertion_says_which_edge_and_a_refusal_says_no() {
        let above = edge_drop_label(DropEdge::Above, Some(true)).expect("words");
        let below = edge_drop_label(DropEdge::Below, Some(true)).expect("words");
        let refused = edge_drop_label(DropEdge::Above, Some(false)).expect("words");
        assert_ne!(above, below);
        assert_ne!(above, refused);
        assert_eq!(
            refused,
            edge_drop_label(DropEdge::Below, Some(false)).unwrap()
        );
        assert_eq!(edge_drop_label(DropEdge::Above, None), None);
    }

    #[test]
    fn the_window_drop_cue_draws_its_outline_and_words_only_while_on() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();
            let background = theme.palette().background;
            let draw = |label: Option<&str>, outlined| {
                let view: Element<'_, (), Theme, iced::Renderer> =
                    container(window_drop_cue(label, outlined))
                        .width(240.0)
                        .height(80.0)
                        .into();
                render(view, &theme, Size::new(240, 80), background)
            };
            let (page, line) = (rgb8(background), rgb8(insertion_line_color(&theme)));
            let fill = rgb8(theme::Derived::drop_fill(&theme, true));
            // Pixels that are neither page, chip fill nor line: the anti-aliased glyphs.
            let words = |image: &paint::Image| {
                (0..80)
                    .flat_map(|y| (0..240).map(move |x| (x, y)))
                    .filter(|&(x, y)| ![page, fill, line].contains(&image.rgb(x, y)))
                    .count()
            };
            let id = &app_theme.id;

            let target = draw(Some(strings::TAB_DROP_HERE), true);
            for (x, y) in [(0, 40), (2, 40), (239, 40), (120, 79), (120, 0)] {
                assert_eq!(target.rgb(x, y), line, "{id}: outline at {x},{y}");
            }
            assert_ne!(target.rgb(120, 60), line, "{id}: the inside is open");
            assert!(words(&target) > 20, "{id}: the target shows its words");

            let source = draw(Some(strings::TAB_DROP_NEW_WINDOW), false);
            assert_eq!(source.rgb(0, 40), page, "{id}: the source has no outline");
            assert_eq!(source.rgb(239, 40), page, "{id}: the source has no outline");
            assert!(words(&source) > 20, "{id}: the source shows its words");

            let off = draw(None, true);
            assert!(
                off.ink(0, page).pixels.is_empty(),
                "{id}: nothing drawn while off"
            );
        }
    }

    #[test]
    fn the_insertion_line_is_painted_along_its_edge_only() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();
            let background = theme.palette().background;
            let draw = |edge| {
                let view: Element<'_, (), Theme, iced::Renderer> = container(insertion_line(edge))
                    .width(40.0)
                    .height(24.0)
                    .into();
                render(view, &theme, Size::new(40, 24), background)
            };
            let line = rgb8(insertion_line_color(&theme));
            let last = 23;
            let above = draw(Some(DropEdge::Above));
            let below = draw(Some(DropEdge::Below));
            let none = draw(None);
            for x in [0, 20, 39] {
                assert_eq!(above.rgb(x, 0), line, "{}: above, top", app_theme.id);
                assert_eq!(above.rgb(x, 1), line, "{}: above, 2 px", app_theme.id);
                assert_ne!(above.rgb(x, 12), line, "{}: above, middle", app_theme.id);
                assert_ne!(above.rgb(x, last), line, "{}: above, bottom", app_theme.id);
                assert_eq!(below.rgb(x, last), line, "{}: below, bottom", app_theme.id);
                assert_eq!(
                    below.rgb(x, last - 1),
                    line,
                    "{}: below, 2 px",
                    app_theme.id
                );
                assert_ne!(below.rgb(x, 0), line, "{}: below, top", app_theme.id);
                assert_ne!(none.rgb(x, 0), line, "{}: no line", app_theme.id);
                assert_ne!(none.rgb(x, last), line, "{}: no line", app_theme.id);
            }
            assert!(
                line_contrast(&theme) >= 3.0,
                "{}: the line against the page",
                app_theme.id
            );
        }
    }

    #[test]
    fn ink_is_judged_against_the_fill_it_is_given_not_the_corner() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();
            let (fill, border) = (theme.palette().background, theme.palette().text);
            let (width, scale) = (2.0, 2.0);
            let view: Element<'_, (), Theme, iced::Renderer> = container(space())
                .width(40.0)
                .height(24.0)
                .style(move |_: &Theme| container::Style {
                    background: Some(iced::Background::Color(fill)),
                    border: iced::Border {
                        color: border,
                        width,
                        ..iced::Border::default()
                    },
                    ..container::Style::default()
                })
                .into();
            let image = render_scaled(view, &theme, Size::new(40, 24), scale, fill);
            let (w, h) = (image.width, image.rgba.len() as u32 / 4 / image.width);
            // The border, then two pixels of anti-aliasing at each edge.
            let band = (width * scale) as u32 + 2;
            let inside = |x: u32, y: u32| x >= band && x + band <= w && y >= band && y + band <= h;

            let ink = image.ink(0, image.rgb(w / 2, h / 2));
            assert!(
                !ink.pixels.is_empty(),
                "{}: the border is drawn",
                app_theme.id
            );
            for &(x, y) in &ink.pixels {
                assert!(
                    !inside(x, y),
                    "{}: ink at {x},{y} is inside the border",
                    app_theme.id
                );
            }

            let corner = image.rgb(w - 1, 0);
            assert!(
                image
                    .ink(0, corner)
                    .pixels
                    .iter()
                    .any(|&(x, y)| inside(x, y)),
                "{}: the corner is the border, so the fill inside reads as ink",
                app_theme.id
            );
        }
    }

    fn line_contrast(theme: &Theme) -> f32 {
        insertion_line_color(theme).relative_contrast(theme.palette().background)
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
