//! Draws a view on the software renderer and reads back its pixels and messages.

use iced::advanced::renderer::Headless;
use iced::{Color, Element, Rectangle, Size, Theme, mouse};
use iced_runtime::user_interface::{Cache, UserInterface};

use super::renderer_with;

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
    let renderer = renderer_with(crate::theme::MONO_FONT);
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
