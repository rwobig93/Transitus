//! The main window drawn on the software renderer with the session list hover-opened over the
//! workspace and the graphics probe stacked over everything, as `App::view` builds it.

use iced::Theme;

use super::*;
use crate::panels::row_cues::paint::render_settled;
use crate::title_bar::probe::{Caption, GLYPH_CONTRAST, SIZE, rest_fill, same_color};

fn picture(app: &App, theme: &Theme) -> crate::panels::row_cues::paint::Image {
    let main = app.windows.main_window();
    render_settled(
        app.view(main),
        theme,
        SIZE,
        theme.palette().background,
        None,
    )
}

fn maximize(app: &mut App, maximized: bool) {
    let main = app.windows.main_window();
    let _ = app.update(Message::Windows(window_modes::Message::Window(
        windows::Message::Maximized(main, maximized),
    )));
    assert_eq!(app.windows.registry().is_maximized(main), maximized);
}

#[test]
fn the_caption_buttons_are_drawn_over_a_hover_opened_session_list_in_every_theme() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_hover_opened_session_list(&dir);
    let tree = SessionTree::panel_id();
    for maximized in [false, true] {
        maximize(&mut app, maximized);
        let caption = Caption {
            role: WindowRole::Main,
            maximized,
        };
        for theme in ThemeCatalog::builtin().themes() {
            let (id, theme) = (&theme.id, theme.iced());
            let image = picture(&app, &theme);
            for index in 0..3 {
                let case = format!("{id} maximized {maximized} button {index}");
                assert!(
                    same_color(caption.fill(&image, index), rest_fill(&theme)),
                    "{case}: rests on the bar fill"
                );
                let glyph = caption.glyph_contrast(&image, index, rest_fill(&theme));
                assert!(glyph >= GLYPH_CONTRAST, "{case}: the glyph ({glyph})");
            }
        }
    }

    // The overlay is part of what was drawn: closing it changes the workspace area.
    let theme = ThemeCatalog::builtin().themes()[0].iced();
    let open = picture(&app, &theme);
    let _ = app.update(Message::Panels(panels::Message::OverlayLeft));
    assert_eq!(app.panels.dock().overlay(), None);
    let closed = picture(&app, &theme);
    assert_ne!(open.rgba, closed.rgba, "{tree:?} is drawn as the overlay");
}
