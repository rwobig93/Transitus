//! The headers shared by drawers and panels, windows and dialogs, and the groups inside them.

use std::borrow::Cow;

use iced::font::Weight;
use iced::widget::{container, row, text};
use iced::{Alignment, Color, Element, Font, Length, Theme};

use super::{ButtonKind, Part};
use crate::theme::Derived;
use crate::widgets::annotated::annotate;
use crate::widgets::icon::Icon;
use crate::widgets::key_check::key_check;
use crate::{strings, style};

/// Leading marker on the focused panel's title. A shape, so the focused panel is identifiable
/// without color (monochrome display, color blindness).
pub const FOCUS_MARKER: &str = "> ";

/// The header text of a panel: the title, led by [`FOCUS_MARKER`] while the panel has focus.
fn header_title(title: &str, focused: bool) -> String {
    if focused {
        format!("{FOCUS_MARKER}{title}")
    } else {
        title.to_owned()
    }
}

/// [`header_title`] as the chip shows it: uppercase, for display only.
fn chip_text(title: &str, focused: bool) -> String {
    header_title(title, focused).to_uppercase()
}

/// The color of a header title: the body text while the panel is focused, otherwise secondary
/// text. The accent is not used: it falls below the text floor on the chip in the light theme.
fn header_text_color(theme: &Theme, focused: bool) -> Color {
    if focused {
        theme.palette().text
    } else {
        Derived::secondary_text(theme)
    }
}

/// The header row of a drawer or docked panel: the title as an uppercase chip (marked and
/// colored while focused), a group of controls after it, a group on the right, the expand
/// button and the close button last. The chip, the right group and the last two buttons keep
/// their width; only the first group is clipped when the row is narrow.
pub struct DrawerHeader<'a, M> {
    title: &'a str,
    focused: bool,
    lead: Vec<Element<'a, M>>,
    trail: Vec<Element<'a, M>>,
    expand: Option<Element<'a, M>>,
    close: Option<Element<'a, M>>,
}

impl<'a, M: Clone + 'a> DrawerHeader<'a, M> {
    pub fn new(title: &'a str) -> Self {
        Self {
            title,
            focused: false,
            lead: Vec::new(),
            trail: Vec::new(),
            expand: None,
            close: None,
        }
    }

    #[must_use]
    pub fn focused(mut self, focused: bool) -> Self {
        self.focused = focused;
        self
    }

    /// A control right after the title, such as a refresh button.
    #[must_use]
    pub fn lead(mut self, control: impl Into<Element<'a, M>>) -> Self {
        self.lead.push(control.into());
        self
    }

    /// A control on the right, before the close button.
    #[must_use]
    pub fn trail(mut self, control: impl Into<Element<'a, M>>) -> Self {
        self.trail.push(control.into());
        self
    }

    /// A check box on the right, before the close button.
    #[must_use]
    pub fn toggle(self, label: &'a str, checked: bool, on_toggle: impl Fn(bool) -> M + 'a) -> Self {
        self.trail(
            key_check(checked)
                .label(label)
                .text_size(style::TEXT_SM)
                .on_toggle(on_toggle),
        )
    }

    /// The button that fills the window with the drawer, or restores its size once `expanded`,
    /// right before the close button.
    #[must_use]
    pub fn expand(mut self, expanded: bool, on_toggle: M) -> Self {
        let (icon, name) = if expanded {
            (Icon::Shrink, strings::DRAWER_COLLAPSE)
        } else {
            (Icon::Expand, strings::DRAWER_EXPAND)
        };
        self.expand = Some(ButtonKind::Header.icon(icon, name, Some(on_toggle)).into());
        self
    }

    /// The close button, always the last control.
    #[must_use]
    pub fn close(mut self, label: &'a str, on_close: M) -> Self {
        self.close = Some(ButtonKind::Header.compact(label).on_press(on_close).into());
        self
    }

    pub fn view(self) -> Element<'a, M> {
        let focused = self.focused;
        let title = text(chip_text(self.title, focused))
            .size(style::TEXT_CHIP)
            .style(move |theme: &Theme| text::Style {
                color: Some(header_text_color(theme, focused)),
            });
        let chip = container(title)
            .padding([1.0, style::SPACE_SM])
            .style(style::chip);
        let group = |controls: Vec<Element<'a, M>>| {
            row(controls)
                .spacing(style::SPACE_XS)
                .align_y(Alignment::Center)
        };
        let header = row![
            chip,
            container(group(self.lead)).width(Length::Fill).clip(true),
            group(self.trail)
        ]
        .extend(self.expand)
        .extend(self.close)
        .spacing(style::SPACE_XS)
        .padding(style::SPACE_XS)
        .align_y(Alignment::Center);
        annotate(header, Part::DrawerTitle(self.title.to_owned()))
    }
}

impl<'a, M: Clone + 'a> From<DrawerHeader<'a, M>> for Element<'a, M> {
    fn from(header: DrawerHeader<'a, M>) -> Self {
        header.view()
    }
}

/// The title row of a dialog card or child window body.
pub struct WindowHeader<'a, M> {
    title: Cow<'a, str>,
    danger: bool,
    trailing: Option<Element<'a, M>>,
}

impl<'a, M: 'a> WindowHeader<'a, M> {
    pub fn new(title: impl text::IntoFragment<'a>) -> Self {
        Self {
            title: title.into_fragment(),
            danger: false,
            trailing: None,
        }
    }

    /// Draws the title in the danger color.
    #[must_use]
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    /// A control after the title, such as a pill.
    #[must_use]
    pub fn trailing(mut self, control: impl Into<Element<'a, M>>) -> Self {
        self.trailing = Some(control.into());
        self
    }

    fn title_style(&self) -> fn(&Theme) -> text::Style {
        if self.danger {
            text::danger
        } else {
            text::base
        }
    }

    pub fn view(self) -> Element<'a, M> {
        let title_style = self.title_style();
        let part = Part::WindowTitle(self.title.to_string());
        let title = text(self.title).size(style::TEXT_TITLE).style(title_style);
        annotate(titled(title.into(), self.trailing), part)
    }
}

impl<'a, M: 'a> From<WindowHeader<'a, M>> for Element<'a, M> {
    fn from(header: WindowHeader<'a, M>) -> Self {
        header.view()
    }
}

/// The font of a heading.
pub(super) const HEADING_FONT: Font = Font {
    weight: Weight::Bold,
    ..Font::DEFAULT
};

/// The bold heading of a group inside a window or pane.
pub struct SectionHeader<'a, M> {
    title: Cow<'a, str>,
    trailing: Option<Element<'a, M>>,
}

impl<'a, M: 'a> SectionHeader<'a, M> {
    pub fn new(title: impl text::IntoFragment<'a>) -> Self {
        Self {
            title: title.into_fragment(),
            trailing: None,
        }
    }

    /// A control after the heading.
    #[must_use]
    pub fn trailing(mut self, control: impl Into<Element<'a, M>>) -> Self {
        self.trailing = Some(control.into());
        self
    }

    pub fn view(self) -> Element<'a, M> {
        let part = Part::SectionTitle(self.title.to_string());
        let title = text(self.title)
            .size(style::TEXT_HEADING)
            .font(HEADING_FONT);
        annotate(titled(title.into(), self.trailing), part)
    }
}

impl<'a, M: 'a> From<SectionHeader<'a, M>> for Element<'a, M> {
    fn from(header: SectionHeader<'a, M>) -> Self {
        header.view()
    }
}

/// The filled heading strip above a list inside a pane, with an optional control at its end.
pub struct PaneHeader<'a, M> {
    title: Cow<'a, str>,
    trailing: Option<Element<'a, M>>,
}

impl<'a, M: 'a> PaneHeader<'a, M> {
    pub fn new(title: impl text::IntoFragment<'a>) -> Self {
        Self {
            title: title.into_fragment(),
            trailing: None,
        }
    }

    /// A control at the end of the strip.
    #[must_use]
    pub fn trailing(mut self, control: impl Into<Element<'a, M>>) -> Self {
        self.trailing = Some(control.into());
        self
    }

    pub fn view(self) -> Element<'a, M> {
        let part = Part::PaneTitle(self.title.to_string());
        let title = text(self.title)
            .size(style::TEXT_HEADING)
            .font(HEADING_FONT)
            .width(Length::Fill);
        let strip = container(
            row![title]
                .extend(self.trailing)
                .spacing(style::SPACE_SM)
                .align_y(Alignment::Center),
        )
        .padding([style::SPACE_XS, style::SPACE_SM])
        .width(Length::Fill)
        .style(style::list_header);
        annotate(strip, part)
    }
}

impl<'a, M: 'a> From<PaneHeader<'a, M>> for Element<'a, M> {
    fn from(header: PaneHeader<'a, M>) -> Self {
        header.view()
    }
}

/// `title` alone, or followed by `trailing` on one line.
fn titled<'a, M: 'a>(title: Element<'a, M>, trailing: Option<Element<'a, M>>) -> Element<'a, M> {
    match trailing {
        Some(trailing) => row![title, trailing]
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center)
            .into(),
        None => title,
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::{Id, Operation};
    use iced::{Point, Rectangle, Size};

    use super::*;
    use crate::theme::{ThemeCatalog, floor};
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::test_support::focus_probe::Probe;

    /// Every text a view shows, in tree order.
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn texts(view: Element<'_, &'static str>) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        Probe::new(view).operate(&mut texts);
        texts.0
    }

    /// The bounds of the annotated component in `view`, in a window of `size`.
    fn bounds_of(view: Element<'_, &'static str>, size: Size) -> Rectangle {
        struct Found(Option<Rectangle>);

        impl Operation for Found {
            fn custom(&mut self, _: Option<&Id>, bounds: Rectangle, state: &mut dyn std::any::Any) {
                if state.is::<Part>() && self.0.is_none() {
                    self.0 = Some(bounds);
                }
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        let mut found = Found(None);
        Probe::sized(view, size).operate(&mut found);
        found.0.expect("an annotated component")
    }

    fn click() -> [iced::Event; 2] {
        [
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)),
            iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                iced::mouse::Button::Left,
            )),
        ]
    }

    #[test]
    fn the_drawer_header_reads_title_lead_trail_then_close() {
        let header = DrawerHeader::new("Log")
            .lead(text("lead"))
            .trail(text("trail"))
            .close("Close", "closed");

        assert_eq!(texts(header.view()), ["LOG", "lead", "trail", "Close"]);
    }

    #[test]
    fn a_toggle_is_a_check_box_on_the_right_before_close() {
        use iced::keyboard::key::Named;

        let header = DrawerHeader::new("Log")
            .lead(ButtonKind::Header.compact("lead").on_press("led"))
            .toggle("toggle", false, |_| "toggled")
            .close("Close", "closed");

        let pressed = Probe::new(header.view()).activate_each(Named::Space);

        assert_eq!(pressed, [["led"], ["toggled"], ["closed"]]);
    }

    #[test]
    fn the_expand_button_shows_the_shrink_icon_only_once_expanded() {
        use crate::widgets::named_button::ControlName;

        let face = |expanded| {
            let header = DrawerHeader::new("Log")
                .expand(expanded, "toggled")
                .close("Close", "closed");
            collect::<ControlName, &str>(header.view())
        };
        let named = |icon: Icon, name: &str| ControlName {
            glyph: icon.glyph().to_string(),
            name: name.to_owned(),
            labelled: false,
        };

        assert_eq!(face(false), [named(Icon::Expand, strings::DRAWER_EXPAND)]);
        assert_eq!(face(true), [named(Icon::Shrink, strings::DRAWER_COLLAPSE)]);
    }

    #[test]
    fn the_expand_button_sits_after_trail_and_before_close() {
        use iced::keyboard::key::Named;

        let header = DrawerHeader::new("Log")
            .trail(ButtonKind::Header.compact("trail").on_press("trailed"))
            .expand(false, "expanded")
            .close("Close", "closed");

        let pressed = Probe::new(header.view()).activate_each(Named::Space);

        assert_eq!(pressed, [["trailed"], ["expanded"], ["closed"]]);
    }

    #[test]
    fn the_close_button_stays_on_screen_when_the_lead_group_is_far_too_wide() {
        let header = DrawerHeader::new("Log")
            .lead(text("a very long run of controls ".repeat(12)))
            .close("Close", "closed");
        let mut window = Probe::sized(header.view(), Size::new(160.0, 40.0));

        let at = Point::new(154.0, 14.0);
        let messages = window.send_at(&click(), at);

        assert_eq!(messages, ["closed"]);
    }

    #[test]
    fn the_drawer_header_reports_its_title() {
        let header = DrawerHeader::<&str>::new("Log").close("Close", "closed");

        assert_eq!(
            collect::<Part, &str>(header.view()),
            [Part::DrawerTitle("Log".to_owned())]
        );
    }

    #[test]
    fn a_focused_header_differs_in_its_text_not_only_its_color() {
        assert_eq!(header_title("Commands", false), "Commands");
        assert_eq!(header_title("Commands", true), "> Commands");
        assert_eq!(
            texts(DrawerHeader::<&str>::new("Commands").focused(true).view()),
            ["> COMMANDS"]
        );
        assert_eq!(
            texts(DrawerHeader::<&str>::new("Commands").view()),
            ["COMMANDS"]
        );
    }

    #[test]
    fn the_chip_header_text_reads_on_the_chip_fill_in_every_built_in_theme() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let chip = style::chip(&theme);
            let Some(iced::Background::Color(fill)) = chip.background else {
                panic!("{}: the chip is a flat fill", app_theme.id);
            };
            let floor = if app_theme.id.starts_with("high-contrast") {
                floor::HIGH_TEXT
            } else {
                floor::TEXT
            };
            for focused in [false, true] {
                let ratio = header_text_color(&theme, focused).relative_contrast(fill);
                assert!(
                    ratio >= floor,
                    "{} focused={focused}: chip text contrast {ratio:.2}",
                    app_theme.id
                );
            }
        }
    }

    #[test]
    fn the_chip_shows_the_uppercase_title_while_header_title_keeps_its_casing() {
        assert_eq!(chip_text("Send to sessions", true), "> SEND TO SESSIONS");
        assert_eq!(chip_text("Send to sessions", false), "SEND TO SESSIONS");
        assert_eq!(header_title("Send to sessions", true), "> Send to sessions");
    }

    #[test]
    fn the_window_header_titles_in_the_danger_color_only_when_asked() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let danger = theme.extended_palette().danger.base.color;
            let plain = WindowHeader::<&str>::new("Title");
            let alarmed = WindowHeader::<&str>::new("Title").danger();

            assert_ne!((plain.title_style())(&theme).color, Some(danger));
            assert_eq!(
                (alarmed.title_style())(&theme).color,
                Some(danger),
                "{}",
                app_theme.id
            );
        }
    }

    #[test]
    fn the_window_header_puts_its_trailing_control_after_the_title() {
        let header = WindowHeader::new("Title").trailing(text("pill"));

        assert_eq!(texts(header.view()), ["Title", "pill"]);
    }

    #[test]
    fn the_section_header_is_bold_and_sized_for_a_heading() {
        const { assert!(matches!(HEADING_FONT.weight, Weight::Bold)) };
        let window = Size::new(400.0, 100.0);
        let measured = |size: f32| {
            bounds_of(
                annotate(
                    text("Heading").size(size),
                    Part::SectionTitle(String::new()),
                ),
                window,
            )
            .height
        };

        let heading = bounds_of(SectionHeader::new("Heading").view(), window).height;

        assert_eq!(heading, measured(style::TEXT_HEADING));
        assert_ne!(heading, measured(style::TEXT_TITLE));
    }

    #[test]
    fn the_window_header_is_title_sized() {
        let window = Size::new(400.0, 100.0);
        let plain = |size: f32| {
            bounds_of(
                annotate(text("Title").size(size), Part::SectionTitle(String::new())),
                window,
            )
            .height
        };

        let title = bounds_of(WindowHeader::new("Title").view(), window).height;

        assert_eq!(title, plain(style::TEXT_TITLE));
        assert_ne!(title, plain(style::TEXT_HEADING));
    }

    #[test]
    fn the_pane_header_shows_its_title_and_trailing_control_and_reports_its_part() {
        let header = PaneHeader::new("History").trailing(text("3 runs"));

        assert_eq!(texts(header.view()), ["History", "3 runs"]);
        assert_eq!(
            collect::<Part, &str>(PaneHeader::new("History").view()),
            [Part::PaneTitle("History".to_owned())]
        );
    }

    #[test]
    fn the_pane_header_fills_the_width_it_is_given() {
        let window = Size::new(300.0, 100.0);

        let bounds = bounds_of(PaneHeader::new("History").view(), window);

        assert_eq!(bounds.width, window.width);
    }

    #[test]
    fn each_header_reports_its_part() {
        assert_eq!(
            collect::<Part, &str>(WindowHeader::new("Window").view()),
            [Part::WindowTitle("Window".to_owned())]
        );
        assert_eq!(
            collect::<Part, &str>(SectionHeader::new("Section").view()),
            [Part::SectionTitle("Section".to_owned())]
        );
    }
}
