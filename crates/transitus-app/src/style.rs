//! Design tokens and the widget style functions of the flat, near-black look: panels with a 1 px
//! border and 4-6 px corners, compact chips, one accent color and a subtle hover.
//!
//! Every function reads only the six palette colors and [`Derived`], so the light and
//! high-contrast themes get the same shapes in their own colors. Focus is not drawn here: the
//! key widgets (`key_button`, `key_check`, `key_select`) draw their own ring.
//!
//! Pass a function straight to a widget, for example `button(..).style(style::button_secondary)`
//! or `container(..).style(style::panel)`.

use iced::gradient::Linear;
use iced::overlay::menu;
use iced::theme::palette::{Extended, Pair};
use iced::widget::pick_list::{Status as ListStatus, Style as ListStyle};
use iced::widget::text_editor as editor;
use iced::widget::{Scrollable, TextInput, button, checkbox, container, scrollable, text_input};
use iced::{Background, Border, Color, Element, Gradient, Radians, Shadow, Theme, border};

use crate::theme::Derived;

pub const RADIUS_SM: f32 = 4.0;
pub const RADIUS_MD: f32 = 6.0;
/// Width of every border and divider.
pub const BORDER: f32 = 1.0;
pub const SPACE_XS: f32 = 4.0;
pub const SPACE_SM: f32 = 8.0;
pub const SPACE_MD: f32 = 12.0;
pub const TEXT_SM: f32 = 12.0;
pub const TEXT_BASE: f32 = 13.0;
pub const TEXT_CHIP: f32 = 11.0;
/// Width and height of the dot in front of the application name while an update waits.
pub const APP_NAME_DOT: f32 = 6.0;
/// Size of a window or dialog title.
pub const TEXT_TITLE: f32 = 18.0;
/// Size of a section heading, drawn bold.
pub const TEXT_HEADING: f32 = 14.0;
/// The default size of an icon button's glyph.
pub const ICON_SM: f32 = 14.0;
/// Padding of a small button in a panel, drawer or header.
pub const COMPACT_PADDING: [f32; 2] = [2.0, 6.0];
/// Padding inside a pill.
pub const PILL_PADDING: [f32; 2] = [0.0, 6.0];

fn fill(color: Color) -> Option<Background> {
    Some(Background::Color(color))
}

/// A top-to-bottom linear gradient from `top` to `bottom`.
fn vertical_gradient(top: Color, bottom: Color) -> Option<Background> {
    let linear = Linear::new(Radians::PI)
        .add_stop(0.0, top)
        .add_stop(1.0, bottom);
    Some(Background::Gradient(Gradient::Linear(linear)))
}

/// A 1 px outline in the theme's border color.
fn outline(theme: &Theme, radius: f32) -> Border {
    outlined(Derived::border(theme), radius)
}

fn outlined(color: Color, radius: f32) -> Border {
    Border {
        color,
        width: BORDER,
        radius: radius.into(),
    }
}

/// The width of a focus outline and the gap between it and the control it surrounds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FocusRing {
    pub width: f32,
    pub gap: f32,
}

impl FocusRing {
    /// The ring of the standard themes.
    pub const THIN: Self = Self {
        width: 1.0,
        gap: 1.0,
    };
    /// The ring of a high-contrast theme, thick enough to meet the 2 px perimeter of WCAG 2.4.13.
    pub const HIGH_CONTRAST: Self = Self {
        width: 2.0,
        gap: 2.0,
    };

    pub fn of(theme: &Theme) -> Self {
        if Derived::high_contrast(theme) {
            Self::HIGH_CONTRAST
        } else {
            Self::THIN
        }
    }
}

/// The flat body of a panel.
pub fn panel(theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(theme.palette().text),
        background: fill(Derived::panel_fill(theme)),
        border: outline(theme, RADIUS_MD),
        ..container::Style::default()
    }
}

/// A full-width strip such as the toolbar or status bar: the panel fill between 1 px dividers.
pub fn bar(theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(theme.palette().text),
        background: fill(Derived::panel_fill(theme)),
        border: outline(theme, 0.0),
        ..container::Style::default()
    }
}

/// The application name while an update waits: a faint fill, a 1 px ring and a soft halo in the
/// update glow color, with the body text color on top. `level` (0 to 1) scales the fill and the
/// halo; the ring does not change.
pub fn app_name_glow(theme: &Theme, level: f32) -> container::Style {
    let glow = Derived::update_glow(theme);
    container::Style {
        text_color: Some(theme.palette().text),
        background: fill(Color {
            a: 0.18 * level,
            ..glow
        }),
        border: outlined(glow, RADIUS_SM),
        shadow: Shadow {
            color: Color {
                a: 0.55 * level,
                ..glow
            },
            offset: iced::Vector::ZERO,
            blur_radius: 8.0,
        },
        ..container::Style::default()
    }
}

/// The filled dot in front of the glowing application name, a cue that does not rest on the
/// glow's color or softness.
pub fn app_name_dot(theme: &Theme) -> container::Style {
    container::Style {
        background: fill(Derived::update_glow(theme)),
        border: border::rounded(APP_NAME_DOT / 2.0),
        ..container::Style::default()
    }
}

/// A compact label pill, such as a panel header.
pub fn chip(theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(theme.palette().text),
        background: fill(Derived::raised_fill(theme)),
        border: outline(theme, RADIUS_SM),
        ..container::Style::default()
    }
}

/// The header strip above a list inside a panel: a raised fill with rounded top corners, so it
/// reads apart from the rows below it.
pub fn list_header(theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(theme.palette().text),
        background: fill(Derived::raised_fill(theme)),
        border: Border {
            radius: border::top(RADIUS_SM),
            ..outline(theme, 0.0)
        },
        ..container::Style::default()
    }
}

/// What a pill states, which decides its fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PillKind {
    Success,
    Danger,
    Warning,
    /// Work in progress.
    Running,
    /// The selected pill of a group.
    Active,
    /// An unselected pill of a group; the only kind with an outline.
    Inactive,
}

impl PillKind {
    /// The fill and text of the pill, or of the hovered pill when it can be clicked.
    fn pair(self, theme: &Theme, hovered: bool) -> Pair {
        let extended = theme.extended_palette();
        let pick = |base: Pair, strong: Pair| {
            if hovered {
                Derived::readable_pill(strong)
            } else {
                base
            }
        };
        match self {
            Self::Success => pick(extended.success.base, extended.success.strong),
            Self::Danger => pick(extended.danger.base, extended.danger.strong),
            Self::Warning => pick(extended.warning.base, extended.warning.strong),
            Self::Active => pick(extended.primary.base, extended.primary.strong),
            Self::Running => Derived::running(theme, hovered),
            Self::Inactive => Derived::inactive(theme, hovered),
        }
    }

    fn border(self, theme: &Theme) -> Border {
        match self {
            Self::Inactive => outline(theme, RADIUS_SM),
            _ => border::rounded(RADIUS_SM),
        }
    }
}

/// A compact pill filled for its `kind`.
pub fn pill(theme: &Theme, kind: PillKind) -> container::Style {
    let pair = kind.pair(theme, false);
    container::Style {
        text_color: Some(pair.text),
        background: fill(pair.color),
        border: kind.border(theme),
        ..container::Style::default()
    }
}

/// A clickable pill of `kind`: the hovered fill under the pointer.
pub fn pill_button(theme: &Theme, status: button::Status, kind: PillKind) -> button::Style {
    let pair = match status {
        button::Status::Active => kind.pair(theme, false),
        button::Status::Hovered | button::Status::Pressed => kind.pair(theme, true),
        button::Status::Disabled => return button_disabled(theme),
    };
    button::Style {
        background: fill(pair.color),
        text_color: pair.text,
        border: kind.border(theme),
        ..button::Style::default()
    }
}

/// A raised block on a panel.
pub fn card(theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(theme.palette().text),
        background: fill(Derived::raised_fill(theme)),
        border: outline(theme, RADIUS_MD),
        ..container::Style::default()
    }
}

/// A block grouped by a thin outline alone, with no fill.
pub fn outlined_box(theme: &Theme) -> container::Style {
    container::Style {
        border: outline(theme, RADIUS_MD),
        ..container::Style::default()
    }
}

/// The light scrim over a tab a script's run holds: the page color, thin enough that the
/// terminal stays readable behind it.
pub fn script_hold_scrim(theme: &Theme) -> container::Style {
    container::Style {
        background: fill(Color {
            a: 0.35,
            ..theme.palette().background
        }),
        ..container::Style::default()
    }
}

/// The dimming over a session that has disconnected, behind its failure panel: dark enough to
/// grey the stale output out while it stays legible. It is not interactive, so the output
/// under it can still be selected and scrolled.
pub fn failure_scrim(_theme: &Theme) -> container::Style {
    container::Style {
        background: fill(Color::from_rgba(0.0, 0.0, 0.0, 0.5)),
        ..container::Style::default()
    }
}

/// A card for an error or refusal: the theme's danger color tinted into the fill, with the body
/// text kept above the text floor on it, and a danger outline.
pub fn card_danger(theme: &Theme) -> container::Style {
    let pair = Derived::danger_card(theme);
    container::Style {
        text_color: Some(pair.text),
        background: fill(pair.color),
        border: outlined(Derived::danger_border(theme), RADIUS_MD),
        ..container::Style::default()
    }
}

/// The title bar across the top of a card: a translucent glass gradient over the card fill with
/// the body text, rounded to sit inside the card outline.
pub fn card_title(theme: &Theme) -> container::Style {
    let title = Derived::section_title(theme);
    container::Style {
        text_color: Some(title.text),
        background: vertical_gradient(title.start, title.end),
        border: Border {
            radius: border::top(RADIUS_MD - BORDER),
            ..Border::default()
        },
        ..container::Style::default()
    }
}

/// The 1 px line under a card title bar, in the border color, so the bar still reads where its
/// fill is close to the page.
pub fn card_divider(theme: &Theme) -> container::Style {
    container::Style {
        background: fill(Derived::border(theme)),
        ..container::Style::default()
    }
}

/// One setting row of a form: the raised fill and outline on the page, so neighbouring rows
/// read as separate blocks.
pub fn form_row(theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(theme.palette().text),
        background: fill(Derived::raised_fill(theme)),
        border: outline(theme, RADIUS_SM),
        ..container::Style::default()
    }
}

/// A button in its disabled look: the fixed disabled colors, since a custom style bypasses
/// iced's alpha halving of a disabled button. It has no border of its own: the key widgets
/// draw a dashed outline on its edge, which a solid border would fill in.
fn button_disabled(theme: &Theme) -> button::Style {
    button::Style {
        background: fill(Derived::disabled_surface(theme)),
        text_color: Derived::disabled_text(theme),
        border: border::rounded(RADIUS_SM),
        ..button::Style::default()
    }
}

/// The soft drop shadow of a raised button, so a filled button sits above the page instead of
/// reading as a flat iced default.
const BUTTON_SHADOW: Shadow = Shadow {
    color: Color {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 0.25,
    },
    offset: iced::Vector::new(0.0, 1.0),
    blur_radius: 2.0,
};

/// A button filled with one of the palette's accent pairs: a darker edge and a drop shadow at
/// rest, the stronger fill while hovered, and that fill with an edge in the text color and no
/// shadow while pressed.
fn button_accent(
    theme: &Theme,
    status: button::Status,
    pair: impl Fn(&Extended) -> (Pair, Pair),
) -> button::Style {
    let (base, strong) = pair(theme.extended_palette());
    let strong = Derived::readable_pill(strong);
    let (shown, edge, shadow) = match status {
        button::Status::Active => (base, strong.color, BUTTON_SHADOW),
        button::Status::Hovered => (strong, strong.color, BUTTON_SHADOW),
        button::Status::Pressed => (strong, strong.text, Shadow::default()),
        button::Status::Disabled => return button_disabled(theme),
    };
    button::Style {
        background: fill(shown.color),
        text_color: shown.text,
        border: outlined(edge, RADIUS_SM),
        shadow,
        ..button::Style::default()
    }
}

/// The main action: the accent color filled.
pub fn button_primary(theme: &Theme, status: button::Status) -> button::Style {
    button_accent(theme, status, |p| (p.primary.base, p.primary.strong))
}

/// A destructive action: the danger color filled.
pub fn button_danger(theme: &Theme, status: button::Status) -> button::Style {
    button_accent(theme, status, |p| (p.danger.base, p.danger.strong))
}

/// An ordinary action: a raised fill with a border; the border turns to the accent color while
/// hovered and the text color while pressed.
pub fn button_secondary(theme: &Theme, status: button::Status) -> button::Style {
    let (background, edge) = match status {
        button::Status::Active => (Derived::raised_fill(theme), Derived::border(theme)),
        button::Status::Hovered => (
            Derived::hover_fill(theme),
            theme.extended_palette().primary.strong.color,
        ),
        button::Status::Pressed => (Derived::hover_fill(theme), theme.palette().text),
        button::Status::Disabled => return button_disabled(theme),
    };
    button::Style {
        background: fill(background),
        text_color: theme.palette().text,
        border: outlined(edge, RADIUS_SM),
        ..button::Style::default()
    }
}

/// A quiet action: no fill or border until the pointer is over it.
pub fn button_ghost(theme: &Theme, status: button::Status) -> button::Style {
    let background = match status {
        button::Status::Active => None,
        button::Status::Hovered | button::Status::Pressed => fill(Derived::hover_fill(theme)),
        button::Status::Disabled => return button_disabled(theme),
    };
    button::Style {
        background,
        text_color: theme.palette().text,
        border: border::rounded(RADIUS_SM),
        ..button::Style::default()
    }
}

/// A compact action in a panel header: muted text and a thin border with no fill until the pointer
/// is over it, then the hover fill, the accent border and the body text color.
pub fn button_header(theme: &Theme, status: button::Status) -> button::Style {
    let (background, text, edge) = match status {
        button::Status::Active => (None, Derived::secondary_text(theme), Derived::border(theme)),
        button::Status::Hovered => (
            fill(Derived::hover_fill(theme)),
            theme.palette().text,
            theme.extended_palette().primary.strong.color,
        ),
        button::Status::Pressed => (
            fill(Derived::hover_fill(theme)),
            theme.palette().text,
            theme.palette().text,
        ),
        button::Status::Disabled => return button_disabled(theme),
    };
    button::Style {
        background,
        text_color: text,
        border: outlined(edge, RADIUS_SM),
        ..button::Style::default()
    }
}

/// A link: the accent text with no fill until the pointer is over it, then the hover fill.
pub fn button_link(theme: &Theme, status: button::Status) -> button::Style {
    let background = match status {
        button::Status::Active => None,
        button::Status::Hovered | button::Status::Pressed => fill(Derived::hover_fill(theme)),
        button::Status::Disabled => return button_disabled(theme),
    };
    button::Style {
        background,
        text_color: Derived::link_text(theme),
        border: border::rounded(RADIUS_SM),
        ..button::Style::default()
    }
}

/// A window caption button: the body text color on the bar's own fill at rest, so it stays
/// visible and never depends on text-only drawing, and the hover fill while the pointer is over it.
pub fn button_caption(theme: &Theme, status: button::Status) -> button::Style {
    let background = match status {
        button::Status::Active => fill(Derived::panel_fill(theme)),
        button::Status::Hovered | button::Status::Pressed => fill(Derived::hover_fill(theme)),
        button::Status::Disabled => return button_disabled(theme),
    };
    button::Style {
        background,
        text_color: theme.palette().text,
        border: border::rounded(RADIUS_SM),
        ..button::Style::default()
    }
}

/// A single-line text field.
pub fn input(theme: &Theme, status: text_input::Status) -> text_input::Style {
    let palette = theme.palette();
    let secondary = Derived::secondary_text(theme);
    let (background, outline_color, text) = match status {
        text_input::Status::Active => (palette.background, Derived::border(theme), palette.text),
        text_input::Status::Hovered => (
            palette.background,
            Derived::secondary_text(theme),
            palette.text,
        ),
        text_input::Status::Focused { .. } => (
            palette.background,
            theme.extended_palette().primary.strong.color,
            palette.text,
        ),
        text_input::Status::Disabled => (
            Derived::disabled_surface(theme),
            Derived::border(theme),
            Derived::disabled_text(theme),
        ),
    };
    let disabled = status == text_input::Status::Disabled;
    text_input::Style {
        background: Background::Color(background),
        border: outlined(outline_color, RADIUS_SM),
        icon: if disabled { text } else { secondary },
        placeholder: if disabled { text } else { secondary },
        value: text,
        selection: Derived::text_selection(theme),
    }
}

/// A single-line text field in the [`input`] look.
pub fn text_field<'a, Message: Clone + 'a>(
    placeholder: &str,
    value: &str,
) -> TextInput<'a, Message> {
    text_input(placeholder, value).style(input)
}

/// A multi-line text editor in the [`input`] look: the page fill, a 1 px outline that turns to
/// the accent while focused (thickening to the [`FocusRing`] width in a high-contrast theme), and
/// a fill that keeps the text readable as the selection.
pub fn text_editor(theme: &Theme, status: editor::Status) -> editor::Style {
    let palette = theme.palette();
    let secondary = Derived::secondary_text(theme);
    let (background, outline_color, width, text, placeholder) = match status {
        editor::Status::Active => (
            palette.background,
            Derived::border(theme),
            BORDER,
            palette.text,
            secondary,
        ),
        editor::Status::Hovered => (
            palette.background,
            secondary,
            BORDER,
            palette.text,
            secondary,
        ),
        editor::Status::Focused { .. } => (
            palette.background,
            theme.extended_palette().primary.strong.color,
            FocusRing::of(theme).width,
            palette.text,
            secondary,
        ),
        editor::Status::Disabled => {
            let dimmed = Derived::disabled_text(theme);
            (
                Derived::disabled_surface(theme),
                Derived::border(theme),
                BORDER,
                dimmed,
                dimmed,
            )
        }
    };
    editor::Style {
        background: Background::Color(background),
        border: Border {
            width,
            ..outlined(outline_color, RADIUS_SM)
        },
        placeholder,
        value: text,
        selection: Derived::text_selection(theme),
    }
}

/// A check box: the page fill and a 1 px outline when clear, the accent fill with a mark that
/// reads on it when checked, the disabled colors when disabled. The label keeps the body text
/// color; focus is drawn by `key_check`.
pub fn check(theme: &Theme, status: checkbox::Status) -> checkbox::Style {
    let palette = theme.palette();
    // The primary color already reads on the page, so the page color reads on it.
    let accent = palette.primary;
    let mark = palette.background;
    let (is_checked, hovered, disabled) = match status {
        checkbox::Status::Active { is_checked } => (is_checked, false, false),
        checkbox::Status::Hovered { is_checked } => (is_checked, true, false),
        checkbox::Status::Disabled { is_checked } => (is_checked, false, true),
    };
    let (background, outline_color, mark) = if disabled {
        (
            Derived::disabled_surface(theme),
            Derived::border(theme),
            Derived::disabled_text(theme),
        )
    } else if is_checked {
        let edge = if hovered { palette.text } else { accent };
        (accent, edge, mark)
    } else if hovered {
        (
            Derived::hover_fill(theme),
            Derived::secondary_text(theme),
            mark,
        )
    } else {
        (palette.background, Derived::border(theme), mark)
    };
    checkbox::Style {
        background: Background::Color(background),
        icon_color: mark,
        border: outlined(outline_color, RADIUS_SM),
        text_color: Some(palette.text),
    }
}

/// The closed face of a drop-down.
pub fn pick_list(theme: &Theme, status: ListStatus) -> ListStyle {
    let palette = theme.palette();
    let (background, outline_color) = match status {
        ListStatus::Active => (Derived::raised_fill(theme), Derived::border(theme)),
        ListStatus::Hovered => (Derived::hover_fill(theme), Derived::border(theme)),
        ListStatus::Opened { .. } => (
            Derived::raised_fill(theme),
            theme.extended_palette().primary.strong.color,
        ),
    };
    ListStyle {
        text_color: palette.text,
        placeholder_color: Derived::secondary_text(theme),
        handle_color: Derived::secondary_text(theme),
        background: Background::Color(background),
        border: outlined(outline_color, RADIUS_SM),
    }
}

/// The list a drop-down opens.
pub fn menu(theme: &Theme) -> menu::Style {
    let text = theme.palette().text;
    menu::Style {
        background: Background::Color(Derived::raised_fill(theme)),
        border: outline(theme, RADIUS_SM),
        text_color: text,
        selected_text_color: text,
        selected_background: Background::Color(Derived::hover_fill(theme)),
        shadow: Shadow::default(),
    }
}

/// A list row: the hover fill while the pointer is over it, no fill otherwise. A caller with its
/// own selected or drop colors puts them above this one.
pub fn row(theme: &Theme, hovered: bool) -> container::Style {
    container::Style {
        background: hovered.then(|| Background::Color(Derived::hover_fill(theme))),
        ..container::Style::default()
    }
}

/// One tab of a tab strip, rounded at the top; the active tab takes the accent tint and an
/// inactive tab under the pointer the hover fill.
pub fn tab(theme: &Theme, active: bool, hovered: bool) -> container::Style {
    let (background, text) = if active {
        let pair = Derived::tab_tint(theme);
        (pair.color, pair.text)
    } else if !hovered {
        let pair = Derived::tab_fill(theme, false);
        (pair.color, pair.text)
    } else {
        (Derived::hover_fill(theme), theme.palette().text)
    };
    container::Style {
        text_color: Some(text),
        background: fill(background),
        border: Border {
            radius: border::top(RADIUS_SM),
            ..Border::default()
        },
        ..container::Style::default()
    }
}

/// A [`tab`] on a button: the active tab filled, an inactive one taking the hover fill while the
/// pointer is over it.
pub fn tab_button(theme: &Theme, status: button::Status, active: bool) -> button::Style {
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    let tab = tab(theme, active, hovered);
    button::Style {
        background: tab.background,
        text_color: tab.text_color.unwrap_or(theme.palette().text),
        border: tab.border,
        ..button::Style::default()
    }
}

/// A tab of the bottom strip, a pill: the active one in the accent color, the others in the
/// inactive pill look. The pill fill is the only active cue, with no underline bar.
pub fn drawer_tab(theme: &Theme, status: button::Status, active: bool) -> button::Style {
    let kind = if active {
        PillKind::Active
    } else {
        PillKind::Inactive
    };
    pill_button(theme, status, kind)
}

/// One entry of a vertical section list: the selected entry filled like an active tab, the
/// others quiet until the pointer is over them. The selection also shows by shape (the marker
/// the caller adds), so it never rests on the fill alone.
pub fn nav_item(theme: &Theme, status: button::Status, selected: bool) -> button::Style {
    if selected && status != button::Status::Disabled {
        let pair = Derived::tab_fill(theme, true);
        return button::Style {
            background: fill(pair.color),
            text_color: pair.text,
            border: border::rounded(RADIUS_SM),
            ..button::Style::default()
        };
    }
    button_ghost(theme, status)
}

/// One row of a list of items: a `nav_item` with a thin outline so the start and end of each
/// row stay clear. The border sits on the button so it lines up with the focus ring.
pub fn list_item(theme: &Theme, status: button::Status, selected: bool) -> button::Style {
    let mut style = nav_item(theme, status, selected);
    if status != button::Status::Disabled {
        style.border = outline(theme, RADIUS_SM);
    }
    style
}

/// The pane under a tab strip: an outline with square top corners, whose top edge is the rule
/// under the tabs.
pub fn tab_pane(theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(theme.palette().text),
        border: Border {
            radius: border::bottom(RADIUS_MD),
            ..outline(theme, 0.0)
        },
        ..container::Style::default()
    }
}

/// A scrollable area with the [`scrollbar`] look.
pub fn scroll<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
) -> Scrollable<'a, Message> {
    scrollable(content).style(scrollbar)
}

/// A vertical scrollable area for forms and dialogs: the rail is embedded so it takes layout
/// space instead of floating over the rows.
pub fn scroll_form<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
) -> Scrollable<'a, Message> {
    scroll(content).spacing(SPACE_SM)
}

/// A scroll bar: a slim rail with a rounded thumb that takes the accent color under the pointer.
pub fn scrollbar(theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let thumb = |color: Color| scrollable::Rail {
        background: None,
        border: border::rounded(RADIUS_SM),
        scroller: scrollable::Scroller {
            background: Background::Color(color),
            border: border::rounded(RADIUS_SM),
        },
    };
    let idle = thumb(Derived::border(theme));
    let accent = thumb(theme.extended_palette().primary.strong.color);
    let (vertical, horizontal) = match status {
        scrollable::Status::Active { .. } => (idle, idle),
        scrollable::Status::Hovered {
            is_vertical_scrollbar_hovered,
            is_horizontal_scrollbar_hovered,
            ..
        } => (
            if is_vertical_scrollbar_hovered {
                accent
            } else {
                idle
            },
            if is_horizontal_scrollbar_hovered {
                accent
            } else {
                idle
            },
        ),
        scrollable::Status::Dragged {
            is_vertical_scrollbar_dragged,
            is_horizontal_scrollbar_dragged,
            ..
        } => (
            if is_vertical_scrollbar_dragged {
                accent
            } else {
                idle
            },
            if is_horizontal_scrollbar_dragged {
                accent
            } else {
                idle
            },
        ),
    };
    scrollable::Style {
        vertical_rail: vertical,
        horizontal_rail: horizontal,
        ..scrollable::default(theme, status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ThemeCatalog;

    fn themes() -> Vec<(String, Theme)> {
        ThemeCatalog::builtin()
            .themes()
            .iter()
            .map(|t| (t.id.clone(), t.iced()))
            .collect()
    }

    fn color_of(background: Option<Background>) -> Color {
        match background {
            Some(Background::Color(color)) => color,
            other => panic!("expected a color fill, got {other:?}"),
        }
    }

    #[test]
    fn containers_carry_the_radius_and_border_tokens() {
        for (id, theme) in themes() {
            for (name, style, radius) in [
                ("panel", panel(&theme), RADIUS_MD),
                ("card", card(&theme), RADIUS_MD),
                ("form row", form_row(&theme), RADIUS_SM),
                ("chip", chip(&theme), RADIUS_SM),
            ] {
                assert_eq!(style.border.width, BORDER, "{id} {name}");
                assert_eq!(style.border.radius, radius.into(), "{id} {name}");
                assert_eq!(style.border.color, Derived::border(&theme), "{id} {name}");
            }
        }
    }

    #[test]
    fn controls_carry_the_radius_and_border_tokens() {
        for (id, theme) in themes() {
            let secondary = button_secondary(&theme, button::Status::Active);
            assert_eq!(secondary.border.width, BORDER, "{id}");
            assert_eq!(secondary.border.radius, RADIUS_SM.into(), "{id}");
            let field = input(&theme, text_input::Status::Active);
            assert_eq!(field.border.width, BORDER, "{id}");
            assert_eq!(field.border.radius, RADIUS_SM.into(), "{id}");
            let list = pick_list(&theme, ListStatus::Active);
            assert_eq!(list.border.width, BORDER, "{id}");
            assert_eq!(list.border.radius, RADIUS_SM.into(), "{id}");
            assert_eq!(menu(&theme).border.radius, RADIUS_SM.into(), "{id}");
        }
    }

    #[test]
    fn every_button_uses_the_disabled_colors_when_disabled() {
        let styles: [fn(&Theme, button::Status) -> button::Style; 6] = [
            button_primary,
            button_secondary,
            button_ghost,
            button_danger,
            button_header,
            button_link,
        ];
        for (id, theme) in themes() {
            for style in styles {
                let disabled = style(&theme, button::Status::Disabled);
                assert_eq!(
                    color_of(disabled.background),
                    Derived::disabled_surface(&theme),
                    "{id}"
                );
                assert_eq!(disabled.text_color, Derived::disabled_text(&theme), "{id}");
                assert_eq!(
                    disabled.border.width, 0.0,
                    "{id}: the dashed outline needs a bare edge"
                );
                assert_ne!(
                    disabled.text_color,
                    style(&theme, button::Status::Active).text_color,
                    "{id}: a disabled button must not look enabled"
                );
            }
        }
    }

    #[test]
    fn filled_buttons_keep_their_text_readable_at_rest_hovered_and_pressed() {
        use crate::theme::floor;

        let styles: [fn(&Theme, button::Status) -> button::Style; 2] =
            [button_primary, button_danger];
        for (id, theme) in themes() {
            for style in styles {
                for status in [
                    button::Status::Active,
                    button::Status::Hovered,
                    button::Status::Pressed,
                ] {
                    let shown = style(&theme, status);
                    let ratio = shown
                        .text_color
                        .relative_contrast(color_of(shown.background));
                    assert!(ratio >= floor::TEXT, "{id} {status:?}: {ratio:.2}");
                }
            }
        }
    }

    #[test]
    fn buttons_are_edged_and_show_distinct_rest_hover_and_pressed_states() {
        let styles: [fn(&Theme, button::Status) -> button::Style; 3] =
            [button_primary, button_danger, button_secondary];
        for (id, theme) in themes() {
            for style in styles {
                let rest = style(&theme, button::Status::Active);
                let hovered = style(&theme, button::Status::Hovered);
                let pressed = style(&theme, button::Status::Pressed);
                for shown in [rest, hovered, pressed] {
                    assert_eq!(shown.border.width, BORDER, "{id}");
                    assert_eq!(shown.border.radius, RADIUS_SM.into(), "{id}");
                }
                assert_ne!(rest, hovered, "{id}");
                assert_ne!(hovered, pressed, "{id}");
            }
            let raised = button_primary(&theme, button::Status::Active);
            assert_eq!(
                raised.shadow, BUTTON_SHADOW,
                "{id}: a filled button is raised"
            );
            assert_ne!(
                raised.border.color,
                color_of(raised.background),
                "{id}: the edge is darker than the fill"
            );
            assert_eq!(
                button_primary(&theme, button::Status::Pressed).shadow,
                Shadow::default(),
                "{id}: a pressed button sits flat"
            );
        }
    }

    #[test]
    fn hover_uses_the_hover_fill() {
        for (id, theme) in themes() {
            let hover = Derived::hover_fill(&theme);
            let hovered = button::Status::Hovered;
            assert_eq!(
                color_of(button_secondary(&theme, hovered).background),
                hover,
                "{id}"
            );
            assert_eq!(
                color_of(button_ghost(&theme, hovered).background),
                hover,
                "{id}"
            );
            assert_eq!(
                color_of(button_header(&theme, hovered).background),
                hover,
                "{id}"
            );
            assert!(
                button_ghost(&theme, button::Status::Active)
                    .background
                    .is_none()
            );
            assert_eq!(color_of(tab(&theme, false, true).background), hover, "{id}");
        }
    }

    #[test]
    fn a_drawer_tab_is_an_active_pill_or_an_inactive_pill_that_reads_on_the_strip() {
        use crate::theme::floor;

        for (id, theme) in themes() {
            for status in [
                button::Status::Active,
                button::Status::Hovered,
                button::Status::Pressed,
            ] {
                let active = drawer_tab(&theme, status, true);
                let primary = button_primary(&theme, status);
                assert_eq!(
                    color_of(active.background),
                    color_of(primary.background),
                    "{id} {status:?}: the active tab keeps the primary fill"
                );
                assert_eq!(
                    active.border,
                    pill_button(&theme, status, PillKind::Active).border,
                    "{id}"
                );

                let inactive = drawer_tab(&theme, status, false);
                let pair = Derived::inactive(&theme, status != button::Status::Active);
                assert_eq!(color_of(inactive.background), pair.color, "{id} {status:?}");
                assert_eq!(inactive.border.width, BORDER, "{id}: an outline");
                // The hovered primary fill is the accent look every primary button already has.
                let readable = [(inactive, true), (active, status == button::Status::Active)];
                for (style, checked) in readable {
                    let fill = color_of(style.background);
                    let ratio = style.text_color.relative_contrast(fill);
                    assert!(
                        !checked || ratio >= floor::TEXT,
                        "{id} {status:?}: {ratio:.2}"
                    );
                }
            }
            assert_ne!(
                color_of(drawer_tab(&theme, button::Status::Active, false).background),
                Derived::panel_fill(&theme),
                "{id}: an inactive tab stands out from the strip"
            );
        }
    }

    #[test]
    fn a_header_button_is_edged_at_rest_and_takes_the_accent_edge_when_hovered() {
        for (id, theme) in themes() {
            let rest = button_header(&theme, button::Status::Active);
            let hovered = button_header(&theme, button::Status::Hovered);
            assert_eq!(rest.border.width, BORDER, "{id}");
            assert_eq!(rest.border.color, Derived::border(&theme), "{id}");
            assert_ne!(rest.border.color, Color::TRANSPARENT, "{id}");
            assert_eq!(
                hovered.border.color,
                theme.extended_palette().primary.strong.color,
                "{id}"
            );
            assert_eq!(hovered.border.width, BORDER, "{id}");
        }
    }

    #[test]
    fn the_header_button_text_reads_at_rest_and_under_the_pointer() {
        use crate::theme::floor;

        for (id, theme) in themes() {
            let at_rest = button_header(&theme, button::Status::Active);
            let hovered = button_header(&theme, button::Status::Hovered);
            for (state, style, fill) in [
                ("rest on the panel", at_rest, Derived::panel_fill(&theme)),
                ("rest on a chip", at_rest, Derived::raised_fill(&theme)),
                ("hover", hovered, Derived::hover_fill(&theme)),
            ] {
                let ratio = style.text_color.relative_contrast(fill);
                assert!(ratio >= floor::TEXT, "{id} {state}: {ratio:.2}");
            }
        }
    }

    #[test]
    fn a_selected_nav_item_is_filled_like_an_active_tab_and_the_others_stay_quiet() {
        use crate::theme::floor;

        for (id, theme) in themes() {
            let selected = nav_item(&theme, button::Status::Active, true);
            let pair = Derived::tab_fill(&theme, true);
            assert_eq!(color_of(selected.background), pair.color, "{id}");
            assert_eq!(selected.text_color, pair.text, "{id}");
            let ratio = selected.text_color.relative_contrast(pair.color);
            assert!(ratio >= floor::TEXT, "{id}: {ratio:.2}");

            let idle = nav_item(&theme, button::Status::Active, false);
            assert!(idle.background.is_none(), "{id}");
            assert_eq!(
                color_of(nav_item(&theme, button::Status::Hovered, false).background),
                Derived::hover_fill(&theme),
                "{id}"
            );
            for chosen in [true, false] {
                let disabled = nav_item(&theme, button::Status::Disabled, chosen);
                assert_eq!(disabled.text_color, Derived::disabled_text(&theme), "{id}");
            }
        }
    }

    #[test]
    fn every_list_item_has_a_thin_theme_border_and_a_selected_one_keeps_its_fill() {
        use crate::theme::floor;

        for (id, theme) in themes() {
            for status in [button::Status::Active, button::Status::Hovered] {
                for chosen in [true, false] {
                    let style = list_item(&theme, status, chosen);
                    assert_eq!(style.border.color, Derived::border(&theme), "{id}");
                    assert_eq!(style.border.width, BORDER, "{id}");
                }
            }
            let selected = list_item(&theme, button::Status::Active, true);
            let pair = Derived::tab_fill(&theme, true);
            assert_eq!(color_of(selected.background), pair.color, "{id}");
            let ratio = selected.text_color.relative_contrast(pair.color);
            assert!(ratio >= floor::TEXT, "{id}: {ratio:.2}");
            let idle = list_item(&theme, button::Status::Active, false);
            assert!(idle.background.is_none(), "{id}");
            let disabled = list_item(&theme, button::Status::Disabled, false);
            assert_eq!(disabled.border.width, 0.0, "{id}");
        }
    }

    #[test]
    fn the_caption_button_shows_the_body_text_at_rest() {
        use crate::theme::floor;

        for (id, theme) in themes() {
            let at_rest = button_caption(&theme, button::Status::Active);
            assert_eq!(
                color_of(at_rest.background),
                Derived::panel_fill(&theme),
                "{id}: an opaque bar-colored fill at rest"
            );
            assert_eq!(at_rest.text_color, theme.palette().text, "{id}");
            let ratio = at_rest
                .text_color
                .relative_contrast(Derived::panel_fill(&theme));
            assert!(ratio >= floor::TEXT, "{id}: {ratio:.2}");

            let hovered = button_caption(&theme, button::Status::Hovered);
            assert_eq!(
                color_of(hovered.background),
                Derived::hover_fill(&theme),
                "{id}"
            );
        }
    }

    #[test]
    fn a_bar_is_a_panel_fill_between_dividers_that_show_against_the_page() {
        for (id, theme) in themes() {
            let bar = bar(&theme);
            assert_eq!(
                color_of(bar.background),
                Derived::panel_fill(&theme),
                "{id}"
            );
            assert_eq!(bar.border.width, BORDER, "{id}");
            let page = theme.palette().background;
            assert!(
                bar.border.color.relative_contrast(page) >= crate::theme::floor::BORDER,
                "{id}"
            );
        }
    }

    #[test]
    fn a_focused_field_is_outlined_in_the_accent() {
        for (id, theme) in themes() {
            let focused = input(&theme, text_input::Status::Focused { is_hovered: false });
            assert_eq!(
                focused.border.color,
                theme.extended_palette().primary.strong.color,
                "{id}"
            );
            assert_ne!(
                focused.border.color,
                input(&theme, text_input::Status::Active).border.color,
                "{id}"
            );
        }
    }

    #[test]
    fn an_input_and_an_editor_select_in_the_same_fill() {
        for (id, theme) in themes() {
            let field = input(&theme, text_input::Status::Active);
            let editor = text_editor(&theme, editor::Status::Active);
            assert_eq!(field.selection, Derived::text_selection(&theme), "{id}");
            assert_eq!(field.selection, editor.selection, "{id}");
        }
    }

    #[test]
    fn the_focus_ring_is_thin_except_in_the_high_contrast_themes() {
        for (id, theme) in themes() {
            let high = id.starts_with("high-contrast");
            let ring = FocusRing::of(&theme);
            assert_eq!(
                ring,
                if high {
                    FocusRing::HIGH_CONTRAST
                } else {
                    FocusRing::THIN
                },
                "{id}"
            );
            assert_eq!(ring.width, if high { 2.0 } else { 1.0 }, "{id}");
        }
    }

    #[test]
    fn a_focused_editor_is_told_from_an_active_one_by_color_and_thickens_only_in_high_contrast() {
        use crate::theme::floor;

        for (id, theme) in themes() {
            let active = text_editor(&theme, editor::Status::Active);
            let focused = text_editor(&theme, editor::Status::Focused { is_hovered: false });
            assert_eq!(
                focused.border.color,
                theme.extended_palette().primary.strong.color,
                "{id}"
            );
            assert_ne!(focused.border.color, active.border.color, "{id}");
            assert!(
                focused
                    .border
                    .color
                    .relative_contrast(theme.palette().background)
                    >= floor::SELECTION,
                "{id}"
            );
            assert_eq!(focused.border.width, FocusRing::of(&theme).width, "{id}");
            if id.starts_with("high-contrast") {
                assert!(focused.border.width > active.border.width, "{id}");
            } else {
                assert_eq!(focused.border.width, active.border.width, "{id}");
            }
            assert_ne!(
                text_editor(&theme, editor::Status::Hovered).border.color,
                active.border.color,
                "{id}"
            );
        }
    }

    #[test]
    fn a_disabled_editor_and_check_use_the_disabled_colors() {
        for (id, theme) in themes() {
            let editor = text_editor(&theme, editor::Status::Disabled);
            assert_eq!(
                color_of(Some(editor.background)),
                Derived::disabled_surface(&theme),
                "{id}"
            );
            assert_eq!(editor.value, Derived::disabled_text(&theme), "{id}");
            for is_checked in [false, true] {
                let check = check(&theme, checkbox::Status::Disabled { is_checked });
                assert_eq!(
                    color_of(Some(check.background)),
                    Derived::disabled_surface(&theme),
                    "{id}"
                );
                assert_eq!(check.icon_color, Derived::disabled_text(&theme), "{id}");
            }
        }
    }

    #[test]
    fn a_checked_box_is_filled_in_the_accent_and_a_clear_one_is_not() {
        for (id, theme) in themes() {
            let accent = theme.palette().primary;
            let on = check(&theme, checkbox::Status::Active { is_checked: true });
            let off = check(&theme, checkbox::Status::Active { is_checked: false });
            assert_eq!(color_of(Some(on.background)), accent, "{id}");
            assert_ne!(on.icon_color, accent, "{id}: the mark shows on the fill");
            assert_eq!(
                color_of(Some(off.background)),
                theme.palette().background,
                "{id}"
            );
            assert_eq!(off.border.color, Derived::border(&theme), "{id}");
            assert_eq!(on.border.width, BORDER, "{id}");
            assert_eq!(on.border.radius, RADIUS_SM.into(), "{id}");
            for is_checked in [false, true] {
                assert_ne!(
                    check(&theme, checkbox::Status::Hovered { is_checked }),
                    check(&theme, checkbox::Status::Active { is_checked }),
                    "{id}"
                );
            }
        }
    }

    #[test]
    fn the_danger_card_is_tinted_apart_from_the_card_and_the_page_with_a_visible_outline() {
        for (id, theme) in themes() {
            let danger = card_danger(&theme);
            let fill = color_of(danger.background);

            assert_ne!(
                fill,
                color_of(card(&theme).background),
                "{id}: not the card"
            );
            assert_ne!(fill, theme.palette().background, "{id}: not the page");
            assert_eq!(danger.border.width, BORDER, "{id}");
            assert_eq!(danger.border.radius, RADIUS_MD.into(), "{id}");
            let min = crate::contrast::Floors::of(&theme).border;
            let ratio = danger
                .border
                .color
                .relative_contrast(theme.palette().background);
            assert!(ratio >= min, "{id}: outline {ratio:.2} < {min}");
            // The tint leans toward danger: closer to the danger color than the plain card is.
            let distance = |color: Color| {
                let danger = theme.palette().danger;
                (color.r - danger.r).abs() + (color.g - danger.g).abs() + (color.b - danger.b).abs()
            };
            assert!(
                distance(fill) < distance(color_of(card(&theme).background)),
                "{id}: tinted toward danger"
            );
        }
    }

    #[test]
    fn the_list_header_is_filled_apart_from_the_panel_and_the_page() {
        for (id, theme) in themes() {
            let header = list_header(&theme);
            let fill = color_of(header.background);

            assert_ne!(
                fill,
                color_of(panel(&theme).background),
                "{id}: not the panel"
            );
            assert_ne!(fill, theme.palette().background, "{id}: not the page");
            assert_eq!(header.border.radius, border::top(RADIUS_SM), "{id}");
            assert_eq!(header.text_color, Some(theme.palette().text), "{id}");
            let floor = crate::contrast::Floors::of(&theme).text;
            let ratio = theme.palette().text.relative_contrast(fill);
            assert!(ratio >= floor, "{id}: header text {ratio:.2} < {floor}");
        }
    }

    #[test]
    fn the_active_tab_differs_from_the_inactive_one() {
        for (id, theme) in themes() {
            assert_ne!(
                color_of(tab(&theme, true, false).background),
                color_of(tab(&theme, false, false).background),
                "{id}"
            );
        }
    }
}
