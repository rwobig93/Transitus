//! Contrast checks shared by every theme test and the custom theme
//! editor's advice.
//!
//! [`checks`] measures the pairs the UI actually draws (body, secondary, state text; selected
//! row, tab and disabled fills) for one theme; `assert_floors` fails a test, naming every pair
//! that is below its floor. A high-contrast theme reuses both with its own [`Floors`].
//! [`advice`] lists the pairs a theme under edit falls short on, against the floors that apply
//! to it ([`Floors::of`]).
//!
//! Ratios are WCAG 2.1 (`iced::Color::relative_contrast`) computed from iced's extended palette
//! plus [`Derived`], not measured from pixels.

use iced::theme::palette::Pair;
use iced::widget::{button, checkbox, text_editor, text_input};
use iced::{Background, Color, Theme};

use crate::style;
use crate::theme::{AppTheme, Derived, TabStatus, floor};

/// The color of a fill the widget styles set as a plain color.
fn fill_color(background: Background) -> Color {
    match background {
        Background::Color(color) => color,
        other => panic!("expected a color fill, got {other:?}"),
    }
}

/// The minimum ratio each kind of pair must reach.
#[derive(Clone, Copy, Debug)]
pub struct Floors {
    pub text: f32,
    pub selection: f32,
    /// Body text on the selected row's fill.
    pub selected_text: f32,
    pub tab: f32,
    pub disabled: f32,
    /// The 1 px divider against the page.
    pub border: f32,
}

impl Floors {
    /// The floors the built-in themes are held to (WCAG 2.1 AA).
    pub const BUILT_IN: Self = Self {
        text: floor::TEXT,
        selection: floor::SELECTION,
        selected_text: floor::SELECTION,
        tab: floor::TAB,
        // Disabled text is exempt from WCAG but should stay legible.
        disabled: floor::DISABLED,
        border: floor::BORDER,
    };

    /// The floors the high-contrast themes are held to, chosen before measuring: text at WCAG
    /// AAA (7), the selected row and focus ring at the 3:1 non-text level but with text on the
    /// selected fill at AA (4.5, the most a pure black or white body color can keep on a fill
    /// that is itself 3:1 from the page), an inverted active tab. Disabled text stays at 3:1:
    /// WCAG exempts it and it is meant to read as dimmer than the body text.
    pub const HIGH_CONTRAST: Self = Self {
        text: floor::HIGH_TEXT,
        selection: floor::SELECTION,
        selected_text: floor::TEXT,
        tab: floor::HIGH_TAB,
        disabled: floor::DISABLED,
        // A high-contrast divider is held to the non-text level.
        border: floor::SELECTION,
    };

    /// The floors that apply to `theme`: the high-contrast ones when its body text reaches
    /// [`floor::HIGH_BODY_RATIO`] on its page (the rule the app applies to its own derived
    /// colors), the built-in ones otherwise.
    pub fn of(theme: &Theme) -> Self {
        let palette = theme.palette();
        if palette.text.relative_contrast(palette.background) >= floor::HIGH_BODY_RATIO {
            Self::HIGH_CONTRAST
        } else {
            Self::BUILT_IN
        }
    }
}

/// One measured pair: what it is, its ratio and the lowest ratio it may have.
#[derive(Clone, Debug)]
pub struct Check {
    pub name: &'static str,
    pub ratio: f32,
    pub min: f32,
}

impl Check {
    pub fn passes(&self) -> bool {
        self.ratio >= self.min
    }
}

/// Every pair of `theme`, measured against `floors`.
pub fn checks(theme: &Theme, floors: &Floors) -> Vec<Check> {
    let palette = theme.palette();
    let page = palette.background;
    let on_page = |name, color: Color, min| Check {
        name,
        ratio: color.relative_contrast(page),
        min,
    };
    let selected = Derived::selected_row(theme);
    let (inactive, active) = (
        Derived::tab_fill(theme, false),
        Derived::tab_fill(theme, true),
    );
    let text_on = |name, fill: Color| Check {
        name,
        ratio: palette.text.relative_contrast(fill),
        min: floors.text,
    };
    let primary_fill = theme.extended_palette().primary.base.color;
    let inactive_pill = Derived::inactive(theme, false);
    let hovered_inactive_pill = Derived::inactive(theme, true);
    let running_pill = Derived::running(theme, false);
    let hovered_running_pill = Derived::running(theme, true);
    let secondary = Derived::secondary_text(theme);
    let secondary_on = |name, fill: Color| Check {
        name,
        ratio: secondary.relative_contrast(fill),
        min: floors.text,
    };
    // iced picks the pair text itself, so the AA minimum applies even in a high-contrast theme.
    let pill_contrast = |name, pair: Pair| Check {
        name,
        ratio: pair.text.relative_contrast(pair.color),
        min: floor::TEXT,
    };
    let disabled_surface = Derived::disabled_surface(theme);
    let status = |name, kind| {
        let color = Derived::tab_status(theme, kind);
        [
            Check {
                name,
                ratio: color.relative_contrast(inactive.color),
                min: floors.selection,
            },
            Check {
                name,
                ratio: color.relative_contrast(active.color),
                min: floors.selection,
            },
        ]
    };
    let editor = style::text_editor(theme, text_editor::Status::Active);
    let editor_fill = fill_color(editor.background);
    let editor_pair = |name, color: Color, min| Check {
        name,
        ratio: color.relative_contrast(editor_fill),
        min,
    };
    let check_on = style::check(theme, checkbox::Status::Active { is_checked: true });
    let check_off = style::check(theme, checkbox::Status::Active { is_checked: false });
    let danger_card = style::card_danger(theme);
    let danger_fill = fill_color(danger_card.background.expect("a danger card has a fill"));
    let danger_text = danger_card.text_color.expect("a danger card has text");
    let drawer_tab = style::drawer_tab(theme, button::Status::Active, true);
    let drawer_fill = fill_color(
        drawer_tab
            .background
            .expect("an active drawer tab has a fill"),
    );
    let mut checks = vec![
        on_page("body text", palette.text, floors.text),
        on_page("primary text", palette.primary, floors.text),
        on_page(
            "secondary text",
            Derived::secondary_text(theme),
            floors.text,
        ),
        on_page("success text", palette.success, floors.text),
        on_page("warning text", palette.warning, floors.text),
        on_page("failure text", palette.danger, floors.text),
        pill_contrast(
            "text on success pill",
            theme.extended_palette().success.base,
        ),
        pill_contrast("text on failure pill", theme.extended_palette().danger.base),
        pill_contrast(
            "text on warning pill",
            theme.extended_palette().warning.base,
        ),
        pill_contrast(
            "text on hovered success pill",
            Derived::readable_pill(theme.extended_palette().success.strong),
        ),
        pill_contrast(
            "text on hovered failure pill",
            Derived::readable_pill(theme.extended_palette().danger.strong),
        ),
        pill_contrast(
            "text on hovered warning pill",
            Derived::readable_pill(theme.extended_palette().warning.strong),
        ),
        pill_contrast("text on active pill", theme.extended_palette().primary.base),
        pill_contrast(
            "text on hovered active pill",
            Derived::readable_pill(theme.extended_palette().primary.strong),
        ),
        on_page(
            "focus ring",
            theme.extended_palette().primary.strong.color,
            floors.selection,
        ),
        on_page("selected row fill", selected.color, floors.selection),
        Check {
            name: "text on selected row",
            ratio: selected.text.relative_contrast(selected.color),
            min: floors.selected_text,
        },
        Check {
            name: "text on accepted drop fill",
            ratio: palette
                .text
                .relative_contrast(Derived::drop_fill(theme, true)),
            min: floors.text,
        },
        Check {
            name: "text on refused drop fill",
            ratio: palette
                .text
                .relative_contrast(Derived::drop_fill(theme, false)),
            min: floors.text,
        },
        Check {
            name: "text on active drawer tab",
            ratio: drawer_tab.text_color.relative_contrast(drawer_fill),
            min: floor::TEXT,
        },
        on_page("active drawer tab fill", drawer_fill, floors.selection),
        Check {
            name: "active vs inactive tab fill",
            ratio: active.color.relative_contrast(inactive.color),
            min: floors.tab,
        },
        text_on("text on inactive pill", inactive_pill.color),
        text_on("text on hovered inactive pill", hovered_inactive_pill.color),
        Check {
            name: "active vs inactive pill fill",
            ratio: primary_fill.relative_contrast(inactive_pill.color),
            min: floors.tab,
        },
        text_on("text on running pill", running_pill.color),
        text_on("text on hovered running pill", hovered_running_pill.color),
        Check {
            name: "active vs running pill fill",
            ratio: primary_fill.relative_contrast(running_pill.color),
            min: floors.tab,
        },
        Check {
            name: "text on active tab",
            ratio: active.text.relative_contrast(active.color),
            min: floors.text,
        },
        text_on("text on panel fill", Derived::panel_fill(theme)),
        text_on("text on raised fill", Derived::raised_fill(theme)),
        text_on("text on hover fill", Derived::hover_fill(theme)),
        Check {
            name: "text on section title bar",
            ratio: Derived::section_title(theme).weakest_ratio(),
            min: floors.text,
        },
        secondary_on("secondary text on panel fill", Derived::panel_fill(theme)),
        secondary_on("secondary text on raised fill", Derived::raised_fill(theme)),
        secondary_on("secondary text on hover fill", Derived::hover_fill(theme)),
        Check {
            name: "disabled text on disabled surface",
            ratio: Derived::disabled_text(theme).relative_contrast(disabled_surface),
            min: floors.disabled,
        },
        on_page("border", Derived::border(theme), floors.border),
        editor_pair("editor text", editor.value, floors.text),
        editor_pair("editor placeholder", editor.placeholder, floors.text),
        editor_pair("editor selection fill", editor.selection, floors.selection),
        Check {
            name: "editor text on selection",
            ratio: editor.value.relative_contrast(editor.selection),
            min: floors.selected_text,
        },
        Check {
            name: "input text on selection",
            ratio: palette
                .text
                .relative_contrast(style::input(theme, text_input::Status::Active).selection),
            min: floors.selected_text,
        },
        editor_pair("editor border", editor.border.color, floors.border),
        editor_pair(
            "editor focus outline",
            style::text_editor(theme, text_editor::Status::Focused { is_hovered: false })
                .border
                .color,
            floors.selection,
        ),
        on_page(
            "checked box fill",
            fill_color(check_on.background),
            floors.selection,
        ),
        // iced picks the mark for the accent fill, so the AA minimum applies in every theme.
        Check {
            name: "checked box mark",
            ratio: check_on
                .icon_color
                .relative_contrast(fill_color(check_on.background)),
            min: floor::TEXT,
        },
        on_page("clear box outline", check_off.border.color, floors.border),
        Check {
            name: "text on danger card",
            ratio: danger_text.relative_contrast(danger_fill),
            min: floors.text,
        },
        on_page(
            "danger card outline",
            danger_card.border.color,
            floors.border,
        ),
        Check {
            name: "update glow vs bar fill",
            ratio: Derived::update_glow(theme).relative_contrast(Derived::panel_fill(theme)),
            min: floors.selection,
        },
        Check {
            name: "update glow vs hover fill",
            ratio: Derived::update_glow(theme).relative_contrast(Derived::hover_fill(theme)),
            min: floors.selection,
        },
    ];
    for (name, kind) in [
        ("closed tab mark vs tab fill", TabStatus::Closed),
        ("active tab mark vs tab fill", TabStatus::Active),
        ("changed tab mark vs tab fill", TabStatus::Changed),
        ("waiting tab mark vs tab fill", TabStatus::Waiting),
        ("neutral tab mark vs tab fill", TabStatus::Neutral),
    ] {
        checks.extend(status(name, kind));
    }
    checks
}

/// The pairs of `theme` that are below their floor, as `name: ratio < min` lines.
pub fn failures(theme: &Theme, floors: &Floors) -> Vec<String> {
    checks(theme, floors)
        .iter()
        .filter(|check| !check.passes())
        .map(|check| format!("{}: {:.2} < {:.2}", check.name, check.ratio, check.min))
        .collect()
}

/// Panics, naming `label` and every pair below its floor, unless `theme` meets `floors`.
#[cfg(test)]
pub fn assert_floors(label: &str, theme: &Theme, floors: &Floors) {
    let failures = failures(theme, floors);
    assert!(
        failures.is_empty(),
        "{label} is below its contrast floors:\n  {}",
        failures.join("\n  ")
    );
}

/// The floor of ANSI red and blue on the dark page of an ordinary theme. They are also the
/// backgrounds of white text, which needs them darker than the text floor allows.
const DARK_PAGE_FILL_FLOOR: f32 = 3.0;

/// The ANSI colors of `theme` (when it sets any) that are below their floor against its page,
/// as `ansi N: ratio < min` lines. The floor is `floors.text`, except that on a dark page below
/// the high-contrast floors black is exempt and red and blue need [`DARK_PAGE_FILL_FLOOR`].
pub fn terminal_failures(theme: &AppTheme, floors: &Floors) -> Vec<String> {
    let palette = theme.iced().palette();
    let page = palette.background;
    let Some(ansi) = theme.ansi() else {
        return Vec::new();
    };
    let dark_page = floors.text < floor::HIGH_TEXT
        && page.relative_luminance() < palette.text.relative_luminance();
    ansi.iter()
        .enumerate()
        .filter_map(|(n, rgb)| {
            let min = match n {
                0 if dark_page => return None,
                1 | 4 if dark_page => DARK_PAGE_FILL_FLOOR,
                _ => floors.text,
            };
            let ratio = Color::from_rgb8(rgb.r, rgb.g, rgb.b).relative_contrast(page);
            (ratio < min).then(|| format!("ansi {n}: {ratio:.2} < {min:.2}"))
        })
        .collect()
}

/// Every pair of `theme`, and every ANSI color it sets, that falls short of the floors that
/// apply to it. Advice for the theme editor: nothing here blocks a save.
pub fn advice(theme: &AppTheme) -> Vec<String> {
    let iced = theme.iced();
    let floors = Floors::of(&iced);
    let mut lines = failures(&iced, &floors);
    lines.extend(terminal_failures(theme, &floors));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{HIGH_CONTRAST_DARK_ID, HIGH_CONTRAST_LIGHT_ID, ThemeCatalog};

    /// The built-in themes that are not high contrast.
    fn plain(catalog: &ThemeCatalog) -> impl Iterator<Item = &AppTheme> {
        catalog
            .themes()
            .iter()
            .filter(|t| !t.id.starts_with("high-contrast"))
    }

    fn high_contrast(catalog: &ThemeCatalog) -> impl Iterator<Item = &AppTheme> {
        catalog
            .themes()
            .iter()
            .filter(|t| t.id.starts_with("high-contrast"))
    }

    fn ratio(theme: &AppTheme, name: &str) -> f32 {
        checks(&theme.iced(), &Floors::HIGH_CONTRAST)
            .iter()
            .find(|check| check.name == name)
            .unwrap_or_else(|| panic!("no check named {name}"))
            .ratio
    }

    #[test]
    fn built_in_themes_meet_the_contrast_floors() {
        let catalog = ThemeCatalog::builtin();
        assert_eq!(
            catalog.themes().len(),
            4,
            "dark, light and two high contrast"
        );
        assert_eq!(plain(&catalog).count(), 2);
        for app_theme in plain(&catalog) {
            assert_floors(&app_theme.id, &app_theme.iced(), &Floors::BUILT_IN);
        }
    }

    /// An ordinary theme on `page` whose 16 ANSI colors are `color`, except those in `others`.
    fn terminal_theme_on(page: &str, text: &str, color: &str, others: &[usize]) -> AppTheme {
        let other = if page == "#000000" {
            "#ffffff"
        } else {
            "#000000"
        };
        let ansi: Vec<String> = (0..16)
            .map(|n| {
                let value = if others.contains(&n) { color } else { other };
                format!("\"{value}\"")
            })
            .collect();
        let toml = format!(
            "id = \"t\"\nname = \"T\"\n[palette]\nbackground = \"{page}\"\ntext = \"{text}\"\n\
             primary = \"{text}\"\nsuccess = \"{text}\"\nwarning = \"{text}\"\ndanger = \"{text}\"\n\
             [terminal]\nansi = [{}]\n",
            ansi.join(", ")
        );
        AppTheme::parse(&toml).expect("theme")
    }

    #[test]
    fn built_in_light_and_dark_terminal_colors_meet_the_text_floor() {
        for app_theme in plain(&ThemeCatalog::builtin()) {
            assert!(app_theme.ansi().is_some(), "{}", app_theme.id);
            let failures = terminal_failures(app_theme, &Floors::BUILT_IN);
            assert!(failures.is_empty(), "{}: {failures:?}", app_theme.id);
        }
    }

    #[test]
    fn black_is_exempt_only_on_a_dark_page_of_an_ordinary_theme() {
        let dark = terminal_theme_on("#000000", "#c0c0c0", "#000000", &[0]);
        let light = terminal_theme_on("#ffffff", "#404040", "#ffffff", &[0]);

        assert!(terminal_failures(&dark, &Floors::BUILT_IN).is_empty());
        assert_eq!(terminal_failures(&dark, &Floors::HIGH_CONTRAST).len(), 1);
        assert_eq!(terminal_failures(&light, &Floors::BUILT_IN).len(), 1);
    }

    #[test]
    fn red_and_blue_need_three_to_one_only_on_a_dark_page_of_an_ordinary_theme() {
        // 3.7:1 on black, and 3.6:1 on white.
        let between = "#6e6e6e";
        let passing = "#888888";
        let dark = terminal_theme_on("#000000", "#c0c0c0", between, &[1, 4]);
        let light = terminal_theme_on("#ffffff", "#404040", passing, &[1, 4]);

        assert!(terminal_failures(&dark, &Floors::BUILT_IN).is_empty());
        assert_eq!(terminal_failures(&dark, &Floors::HIGH_CONTRAST).len(), 2);
        assert_eq!(terminal_failures(&light, &Floors::BUILT_IN).len(), 2);
    }

    #[test]
    fn white_text_on_dark_red_and_blue_meets_the_text_floor() {
        let catalog = ThemeCatalog::builtin();
        let dark = catalog
            .themes()
            .iter()
            .find(|theme| theme.id == "dark")
            .expect("built-in theme");
        let ansi = dark.ansi().expect("ansi");
        let color = |n: usize| Color::from_rgb8(ansi[n].r, ansi[n].g, ansi[n].b);
        for white in [7, 15] {
            for fill in [1, 4] {
                let ratio = color(white).relative_contrast(color(fill));
                assert!(ratio >= floor::TEXT, "{white} on {fill}: {ratio:.2}");
            }
        }
    }

    #[test]
    fn high_contrast_themes_meet_the_stricter_floors_including_the_terminal_colors() {
        let catalog = ThemeCatalog::builtin();
        let ids: Vec<_> = high_contrast(&catalog).map(|t| t.id.as_str()).collect();
        assert_eq!(ids, [HIGH_CONTRAST_DARK_ID, HIGH_CONTRAST_LIGHT_ID]);

        for app_theme in high_contrast(&catalog) {
            assert_floors(&app_theme.id, &app_theme.iced(), &Floors::HIGH_CONTRAST);
            let failures = terminal_failures(app_theme, &Floors::HIGH_CONTRAST);
            assert!(failures.is_empty(), "{}: {failures:?}", app_theme.id);
            assert!(app_theme.ansi().is_some());
        }
    }

    /// The measured table for the high-contrast themes, pinned so a palette edit that weakens a
    /// pair shows up as a diff here and not only as a floor failure. Values are WCAG ratios
    /// against the page, rounded down to one decimal.
    #[test]
    fn high_contrast_ratio_table_is_reproduced() {
        let catalog = ThemeCatalog::builtin();
        let by_id = |id: &str| {
            catalog
                .themes()
                .iter()
                .find(|t| t.id == id)
                .expect("built-in theme")
        };
        let dark = by_id(HIGH_CONTRAST_DARK_ID);
        let light = by_id(HIGH_CONTRAST_LIGHT_ID);

        // Body text is the extreme: white on black and black on white.
        assert!((ratio(dark, "body text") - 21.0).abs() < 0.01);
        assert!((ratio(light, "body text") - 21.0).abs() < 0.01);
        // The inverted active tab is the body color on the page.
        assert!((ratio(dark, "text on active tab") - 21.0).abs() < 0.01);
        assert!((ratio(light, "text on active tab") - 21.0).abs() < 0.01);
        // Hues (palette and focus ring): each at or above its documented minimum.
        for (theme, name, min) in [
            (dark, "primary text", 9.7),
            (dark, "success text", 11.7),
            (dark, "warning text", 14.6),
            (dark, "failure text", 7.5),
            (light, "primary text", 8.9),
            (light, "success text", 7.4),
            (light, "warning text", 7.4),
            (light, "failure text", 7.3),
        ] {
            let measured = ratio(theme, name);
            assert!(
                measured >= min,
                "{} {name}: {measured:.2} < {min}",
                theme.id
            );
        }
        // Derived colors reach the stricter text level.
        for theme in [dark, light] {
            assert!(ratio(theme, "secondary text") >= 7.0, "{}", theme.id);
            assert!(ratio(theme, "selected row fill") >= 3.0, "{}", theme.id);
            assert!(ratio(theme, "text on selected row") >= 4.5, "{}", theme.id);
        }
    }

    #[test]
    fn the_danger_card_keeps_its_text_readable_and_its_outline_visible_in_every_theme() {
        let catalog = ThemeCatalog::builtin();
        for (themes, floors) in [
            (plain(&catalog).collect::<Vec<_>>(), Floors::BUILT_IN),
            (high_contrast(&catalog).collect(), Floors::HIGH_CONTRAST),
        ] {
            for app_theme in themes {
                let checked = checks(&app_theme.iced(), &floors);
                for (name, min) in [
                    ("text on danger card", floors.text),
                    ("danger card outline", floors.border),
                ] {
                    let check = checked
                        .iter()
                        .find(|check| check.name == name)
                        .unwrap_or_else(|| panic!("no check named {name}"));
                    assert_eq!(check.min, min, "{} {name}", app_theme.id);
                    assert!(
                        check.passes(),
                        "{} {name}: {:.2}",
                        app_theme.id,
                        check.ratio
                    );
                }
            }
        }
    }

    #[test]
    fn the_built_in_light_and_dark_themes_do_not_meet_the_high_contrast_floors() {
        // The stricter floors are not just the normal ones: they tell the themes apart.
        let catalog = ThemeCatalog::builtin();
        for app_theme in plain(&catalog) {
            assert!(
                !failures(&app_theme.iced(), &Floors::HIGH_CONTRAST).is_empty(),
                "{}",
                app_theme.id
            );
        }
    }

    #[test]
    fn a_weakened_high_contrast_palette_or_terminal_profile_is_caught() {
        // Dim grey text on black: far below 7:1 although a normal theme could use it.
        let dim = AppTheme::parse(
            "id = \"dim\"\nname = \"Dim\"\n[palette]\nbackground = \"#000000\"\n\
             text = \"#ffffff\"\nprimary = \"#6cb6ff\"\nsuccess = \"#3ddc84\"\n\
             warning = \"#ffd400\"\ndanger = \"#7a0000\"\n[terminal]\nansi = [\
             \"#111111\", \"#ff6b6b\", \"#3ddc84\", \"#ffd400\", \"#6cb6ff\", \"#ff80ff\", \
             \"#40e0e0\", \"#e6e6e6\", \"#b3b3b3\", \"#ff8c8c\", \"#7dffb0\", \"#ffe566\", \
             \"#9fd0ff\", \"#ffa6ff\", \"#80f0f0\", \"#ffffff\"]\n",
        )
        .expect("valid theme");

        let failures = failures(&dim.iced(), &Floors::HIGH_CONTRAST);
        assert!(
            failures.iter().any(|f| f.starts_with("failure text")),
            "{failures:?}"
        );
        let terminal = terminal_failures(&dim, &Floors::HIGH_CONTRAST);
        assert_eq!(terminal.len(), 1, "{terminal:?}");
        assert!(terminal[0].starts_with("ansi 0:"));
    }

    #[test]
    fn secondary_text_stays_dimmer_than_body_text_on_every_fill() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let palette = theme.palette();
            let (secondary, body) = (Derived::secondary_text(&theme), palette.text);
            for fill in [
                palette.background,
                Derived::panel_fill(&theme),
                Derived::raised_fill(&theme),
                Derived::hover_fill(&theme),
            ] {
                assert!(
                    secondary.relative_contrast(fill) < body.relative_contrast(fill),
                    "{}: secondary text is not dimmer than body text",
                    app_theme.id
                );
            }
        }
    }

    fn red_on(background: &str, text: &str) -> AppTheme {
        AppTheme::parse(&format!(
            "id = \"t\"\nname = \"T\"\n[palette]\nbackground = \"{background}\"\n\
             text = \"{text}\"\nprimary = \"#6cb6ff\"\nsuccess = \"#3ddc84\"\n\
             warning = \"#ffd400\"\ndanger = \"#ff0000\"\n"
        ))
        .expect("valid theme")
    }

    #[test]
    fn advice_holds_a_theme_to_the_floors_that_apply_to_it() {
        // Red is 4.8:1 on this page, over the 4.5 of a normal theme, and 5.3:1 on black, under
        // the 7 of a theme whose text and page are far enough apart to count as high contrast.
        let normal = red_on("#101010", "#e0e0e0");
        let high = red_on("#000000", "#ffffff");
        assert_eq!(Floors::of(&normal.iced()).text, floor::TEXT);
        assert_eq!(Floors::of(&high.iced()).text, floor::HIGH_TEXT);

        let lines = advice(&normal);
        assert!(
            !lines.iter().any(|line| line.starts_with("failure text")),
            "{lines:?}"
        );
        let lines = advice(&high);
        assert!(
            lines.iter().any(|line| line.starts_with("failure text")),
            "{lines:?}"
        );
    }

    #[test]
    fn advice_names_a_pill_whose_text_cannot_be_read_on_any_fill() {
        // Text one step from the page leaves no fill, floor moved or not, that it reads on.
        let flat = AppTheme::parse(
            "id = \"flat\"\nname = \"Flat\"\n[palette]\nbackground = \"#808080\"\n\
             text = \"#888888\"\nprimary = \"#6cb6ff\"\nsuccess = \"#3ddc84\"\n\
             warning = \"#ffd400\"\ndanger = \"#ff0000\"\n\
             inactive = \"#888888\"\nrunning = \"#888888\"\n",
        )
        .expect("valid theme");

        let lines = advice(&flat);

        for name in [
            "text on inactive pill",
            "text on hovered inactive pill",
            "text on running pill",
            "text on hovered running pill",
        ] {
            assert!(
                lines.iter().any(|line| line.starts_with(name)),
                "{name}: {lines:?}"
            );
        }
    }

    #[test]
    fn the_pill_checks_are_part_of_every_built_in_theme_check() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let floors = Floors::of(&app_theme.iced());
            let checked = checks(&app_theme.iced(), &floors);
            for name in [
                "text on warning pill",
                "text on hovered success pill",
                "text on hovered failure pill",
                "text on hovered warning pill",
                "text on active pill",
                "text on hovered active pill",
                "text on inactive pill",
                "text on hovered inactive pill",
                "active vs inactive pill fill",
                "text on running pill",
                "text on hovered running pill",
                "active vs running pill fill",
            ] {
                let check = checked
                    .iter()
                    .find(|check| check.name == name)
                    .unwrap_or_else(|| panic!("no check named {name}"));
                assert!(
                    check.passes(),
                    "{} {name}: {:.2}",
                    app_theme.id,
                    check.ratio
                );
            }
        }
    }

    #[test]
    fn advice_lists_nothing_for_the_built_in_themes() {
        for app_theme in ThemeCatalog::builtin().themes() {
            assert_eq!(advice(app_theme), Vec::<String>::new(), "{}", app_theme.id);
        }
    }

    #[test]
    fn a_pair_below_its_floor_is_reported_by_name() {
        // A palette whose text barely differs from its background cannot meet any floor.
        let palette = iced::theme::Palette {
            background: Color::from_rgb8(0x80, 0x80, 0x80),
            text: Color::from_rgb8(0x88, 0x88, 0x88),
            ..iced::theme::Palette::DARK
        };
        let theme = Theme::custom("flat", palette);

        let failures = failures(&theme, &Floors::BUILT_IN);

        assert!(
            failures.iter().any(|f| f.starts_with("body text")),
            "{failures:?}"
        );
    }

    #[test]
    fn raising_a_floor_fails_a_theme_that_met_the_lower_one() {
        let catalog = ThemeCatalog::builtin();
        let strict = Floors {
            text: 21.0,
            ..Floors::BUILT_IN
        };

        for app_theme in catalog.themes() {
            assert!(!failures(&app_theme.iced(), &strict).is_empty());
        }
    }
}
