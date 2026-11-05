//! The button kinds of the app and the row that right-aligns a dialog's buttons.

use iced::widget::text::Wrapping;
use iced::widget::{button, rich_text, row, space, span, text};
use iced::{Element, Theme};

use super::Part;
use crate::style;
use crate::widgets::annotated::annotate;
use crate::widgets::icon::Icon;
use crate::widgets::key_button::{KeyButton, key_button};
use crate::widgets::named_button::{NamedButton, named_icon};

/// How a button looks and what it asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonKind {
    /// The main action.
    Primary,
    /// An ordinary action.
    Secondary,
    /// A destructive action.
    Danger,
    /// A quiet action, filled only under the pointer.
    Ghost,
    /// A small action in a panel or drawer header.
    Header,
    /// An action that reads as a link: accent text, underlined when built with [`Self::link`].
    Link,
}

impl ButtonKind {
    /// The style function of this kind.
    pub fn style(self) -> fn(&Theme, button::Status) -> button::Style {
        match self {
            Self::Primary => style::button_primary,
            Self::Secondary => style::button_secondary,
            Self::Danger => style::button_danger,
            Self::Ghost => style::button_ghost,
            Self::Header => style::button_header,
            Self::Link => style::button_link,
        }
    }

    /// A [`Self::Link`] button with an underlined text label at the small size; the label wraps
    /// at any glyph so a long path stays inside a narrow pane.
    pub fn link<'a, M: Clone + 'a>(label: impl text::IntoFragment<'a>) -> KeyButton<'a, M> {
        let label = label.into_fragment();
        let part = Part::Link(label.to_string());
        let text = rich_text::<(), M, Theme, iced::Renderer>([span(label).underline(true)])
            .size(style::TEXT_SM)
            .wrapping(Wrapping::WordOrGlyph);
        key_button(annotate(text, part))
            .padding(style::COMPACT_PADDING)
            .style(Self::Link.style())
    }

    /// A button with a text label at the regular size.
    pub fn button<'a, M: Clone + 'a>(self, label: impl text::IntoFragment<'a>) -> KeyButton<'a, M> {
        key_button(text(label).size(style::TEXT_BASE)).style(self.style())
    }

    /// A button with a text label at the small size, for panels, drawers and headers.
    pub fn compact<'a, M: Clone + 'a>(
        self,
        label: impl text::IntoFragment<'a>,
    ) -> KeyButton<'a, M> {
        key_button(text(label).size(style::TEXT_SM))
            .padding(style::COMPACT_PADDING)
            .style(self.style())
    }

    /// An icon button named `name`; chain `.size(style::ICON_MD)` for the larger glyph.
    pub fn icon<'a, M: Clone + 'a>(
        self,
        icon: Icon,
        name: &'a str,
        on_press: Option<M>,
    ) -> NamedButton<'a, M> {
        named_icon(icon, name, on_press)
            .size(style::ICON_SM)
            .style(self.style())
    }
}

/// The buttons at the foot of a dialog: pushed to the right edge, in the order they are added.
pub struct ButtonRow<'a, M> {
    buttons: Vec<Element<'a, M>>,
}

impl<'a, M: 'a> ButtonRow<'a, M> {
    pub fn new() -> Self {
        Self {
            buttons: Vec::new(),
        }
    }

    #[must_use]
    pub fn push(mut self, button: impl Into<Element<'a, M>>) -> Self {
        self.buttons.push(button.into());
        self
    }

    pub fn view(self) -> Element<'a, M> {
        row![space::horizontal()]
            .extend(self.buttons)
            .spacing(style::SPACE_SM)
            .into()
    }
}

impl<'a, M: 'a> Default for ButtonRow<'a, M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, M: 'a> From<ButtonRow<'a, M>> for Element<'a, M> {
    fn from(row: ButtonRow<'a, M>) -> Self {
        row.view()
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::operation::focusable::Focusable;
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::key::Named;
    use iced::{Point, Rectangle, Size};

    use super::*;
    use crate::panels::focus_probe::Probe;
    use crate::theme::ThemeCatalog;

    const KINDS: [ButtonKind; 6] = [
        ButtonKind::Primary,
        ButtonKind::Secondary,
        ButtonKind::Danger,
        ButtonKind::Ghost,
        ButtonKind::Header,
        ButtonKind::Link,
    ];

    fn click() -> [iced::Event; 2] {
        [
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)),
            iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
                iced::mouse::Button::Left,
            )),
        ]
    }

    /// The bounds of the one focusable in `view`.
    fn bounds_of(view: Element<'_, ()>) -> Rectangle {
        struct Found(Vec<Rectangle>);

        impl Operation for Found {
            fn focusable(&mut self, _: Option<&Id>, bounds: Rectangle, _: &mut dyn Focusable) {
                self.0.push(bounds);
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        let mut found = Found(Vec::new());
        Probe::new(view).operate(&mut found);
        assert_eq!(found.0.len(), 1);
        found.0[0]
    }

    #[test]
    fn every_kind_maps_to_its_style_function_in_every_state() {
        let expected: [fn(&Theme, button::Status) -> button::Style; 6] = [
            style::button_primary,
            style::button_secondary,
            style::button_danger,
            style::button_ghost,
            style::button_header,
            style::button_link,
        ];
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            for (kind, expected) in KINDS.into_iter().zip(expected) {
                for status in [
                    button::Status::Active,
                    button::Status::Hovered,
                    button::Status::Pressed,
                    button::Status::Disabled,
                ] {
                    assert_eq!(
                        (kind.style())(&theme, status),
                        expected(&theme, status),
                        "{} {kind:?} {status:?}",
                        app_theme.id
                    );
                }
            }
            assert_ne!(
                (ButtonKind::Primary.style())(&theme, button::Status::Active),
                (ButtonKind::Secondary.style())(&theme, button::Status::Active),
                "{}: the kinds look different",
                app_theme.id
            );
        }
    }

    #[test]
    fn a_compact_button_is_shorter_than_a_regular_one_with_the_same_label() {
        for kind in KINDS {
            let regular = bounds_of(kind.button("Label").on_press(()).into());
            let compact = bounds_of(kind.compact("Label").on_press(()).into());

            assert!(compact.height < regular.height, "{kind:?}");
            assert!(compact.width < regular.width, "{kind:?}");
        }
    }

    #[test]
    fn each_kind_is_one_focusable_and_a_missing_press_is_not_focusable() {
        for kind in KINDS {
            let regular = kind.button::<()>("Label").on_press(());
            assert_eq!(Probe::new(regular.into()).focusable_count(), 1, "{kind:?}");
            let compact = kind.compact::<()>("Label").on_press(());
            assert_eq!(Probe::new(compact.into()).focusable_count(), 1, "{kind:?}");
            let unpressable = kind.button::<()>("Label");
            assert_eq!(
                Probe::new(unpressable.into()).focusable_count(),
                0,
                "{kind:?}"
            );
            let icon = kind.icon(Icon::Close, "Close", Some(()));
            assert_eq!(Probe::new(icon.into()).focusable_count(), 1, "{kind:?}");
            let disabled = kind.icon::<()>(Icon::Close, "Close", None);
            assert_eq!(Probe::new(disabled.into()).focusable_count(), 0, "{kind:?}");
        }
    }

    #[test]
    fn a_link_is_one_focusable_that_presses_and_wraps_a_long_label_in_a_narrow_space() {
        let link = ButtonKind::link::<()>("folder").on_press(());
        assert_eq!(Probe::new(link.into()).focusable_count(), 1);
        assert_eq!(
            Probe::new(ButtonKind::link::<()>("folder").into()).focusable_count(),
            0
        );

        assert_eq!(
            crate::widgets::annotated::probe::collect::<Part, ()>(
                ButtonKind::link("folder").on_press(()).into()
            ),
            [Part::Link("folder".to_owned())]
        );

        let narrow = |label: &str| {
            bounds_of(
                iced::widget::container(ButtonKind::link::<()>(label.to_owned()).on_press(()))
                    .max_width(120.0)
                    .into(),
            )
        };
        let short = narrow("folder");
        let long = narrow(&"C:/Users/someone/scripts/".repeat(4));

        assert!(long.height > short.height, "{long:?} vs {short:?}");
        assert!(long.width <= 120.0, "{long:?}");
    }

    #[test]
    fn an_icon_button_is_drawn_at_the_small_icon_size_unless_asked_otherwise() {
        let small = ButtonKind::Ghost.icon(Icon::Close, "Close", Some(()));
        let large = ButtonKind::Ghost
            .icon(Icon::Close, "Close", Some(()))
            .size(style::ICON_MD);

        assert!(bounds_of(small.into()).height < bounds_of(large.into()).height);
    }

    /// Production code of a source file with comments, literal contents and test modules removed.
    struct ProductionSource(String);

    impl ProductionSource {
        fn new(source: &str) -> Self {
            let mut text = Self::without_comments_and_literals(source);
            while let Some(start) = text.find("#[cfg(test)]") {
                let end = Self::block_end(&text, start).unwrap_or(text.len());
                text.replace_range(start..end, "");
            }
            Self(text)
        }

        fn without_comments_and_literals(source: &str) -> String {
            let chars: Vec<char> = source.chars().collect();
            let mut out = String::new();
            let mut i = 0;
            while i < chars.len() {
                match chars[i] {
                    '/' if chars.get(i + 1) == Some(&'/') => {
                        while i < chars.len() && chars[i] != '\n' {
                            i += 1;
                        }
                    }
                    '"' => {
                        i += 1;
                        while i < chars.len() && chars[i] != '"' {
                            i += if chars[i] == '\\' { 2 } else { 1 };
                        }
                        i += 1;
                        out.push_str("\"\"");
                    }
                    '\'' if chars.get(i + 1) == Some(&'\\') => {
                        i += 2;
                        while i < chars.len() && chars[i] != '\'' {
                            i += 1;
                        }
                        i += 1;
                    }
                    '\'' if chars.get(i + 2) == Some(&'\'') => i += 3,
                    c => {
                        out.push(c);
                        i += 1;
                    }
                }
            }
            out
        }

        /// The offset just past the first balanced `{..}` block at or after `from`.
        fn block_end(text: &str, from: usize) -> Option<usize> {
            let mut depth = 0usize;
            for (offset, c) in text[from..].char_indices() {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return Some(from + offset + 1);
                        }
                    }
                    _ => {}
                }
            }
            None
        }

        /// The offset just past the balanced `(..)` group that starts at `open`.
        fn group_end(text: &str, open: usize) -> Option<usize> {
            let mut depth = 0usize;
            for (offset, c) in text[open..].char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(open + offset + 1);
                        }
                    }
                    _ => {}
                }
            }
            None
        }

        /// The names of the methods chained onto the call that ends at `end`.
        fn chain_after(&self, mut end: usize) -> Vec<&str> {
            let text = &self.0;
            let mut methods = Vec::new();
            loop {
                let rest = text[end..].trim_start();
                let Some(call) = rest.strip_prefix('.') else {
                    return methods;
                };
                let call_start = text.len() - call.len();
                let name_len = call
                    .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .unwrap_or(call.len());
                let after_name = call_start + name_len;
                // A turbofish or a field access ends the chain of plain calls.
                if !text[after_name..].starts_with('(') {
                    return methods;
                }
                methods.push(&text[call_start..after_name]);
                let Some(next) = Self::group_end(text, after_name) else {
                    return methods;
                };
                end = next;
            }
        }

        /// The line of every `key_button(` call that is not given a style in its builder chain.
        fn unstyled_buttons(&self) -> Vec<usize> {
            let mut lines = Vec::new();
            for (at, _) in self.0.match_indices("key_button(") {
                let open = at + "key_button".len();
                let styled = Self::group_end(&self.0, open)
                    .is_some_and(|end| self.chain_after(end).contains(&"style"));
                if !styled {
                    lines.push(self.0[..at].matches('\n').count() + 1);
                }
            }
            lines
        }
    }

    struct ThemedButtonGuard;

    impl ThemedButtonGuard {
        /// The source files in which every button must be themed.
        const FILES: [(&'static str, &'static str); 15] = [
            (
                "profile_editors/shell.rs",
                include_str!("../../dialogs/profile_editors/shell.rs"),
            ),
            (
                "profile_editors/button_bar.rs",
                include_str!("../../dialogs/profile_editors/button_bar.rs"),
            ),
            (
                "profile_editors/send_options.rs",
                include_str!("../../dialogs/profile_editors/send_options.rs"),
            ),
            (
                "profile_editors/highlight.rs",
                include_str!("../../dialogs/profile_editors/highlight.rs"),
            ),
            (
                "profile_editors/color.rs",
                include_str!("../../dialogs/profile_editors/color.rs"),
            ),
            (
                "profile_editors/ssh_config.rs",
                include_str!("../../dialogs/profile_editors/ssh_config.rs"),
            ),
            (
                "settings_screen.rs",
                include_str!("../../settings_screen.rs"),
            ),
            (
                "dialogs/vault_manager.rs",
                include_str!("../../dialogs/vault_manager.rs"),
            ),
            (
                "dialogs/vault_setup.rs",
                include_str!("../../dialogs/vault_setup.rs"),
            ),
            (
                "dialogs/vault_unlock.rs",
                include_str!("../../dialogs/vault_unlock.rs"),
            ),
            (
                "dialogs/vault_manager/script_secrets.rs",
                include_str!("../../dialogs/vault_manager/script_secrets.rs"),
            ),
            (
                "dialogs/vault_manager/allowed_scripts.rs",
                include_str!("../../dialogs/vault_manager/allowed_scripts.rs"),
            ),
            (
                "automation/script_windows/properties.rs",
                include_str!("../../automation/script_windows/properties.rs"),
            ),
            (
                "automation/prompt/field.rs",
                include_str!("../../automation/prompt/field.rs"),
            ),
            (
                "automation/script_windows/failures.rs",
                include_str!("../../automation/script_windows/failures.rs"),
            ),
        ];

        fn unthemed() -> Vec<String> {
            Self::FILES
                .iter()
                .flat_map(|(name, source)| {
                    ProductionSource::new(source)
                        .unstyled_buttons()
                        .into_iter()
                        .map(move |line| format!("{name} (line {line} of the production code)"))
                })
                .collect()
        }
    }

    #[test]
    fn every_button_of_the_guarded_files_carries_a_theme_style() {
        assert_eq!(ThemedButtonGuard::unthemed(), Vec::<String>::new());
    }

    #[test]
    fn the_guard_flags_a_bare_button_and_ignores_comments_strings_and_test_modules() {
        let source = r#"
            // key_button(text("a"))
            const NOTE: &str = "key_button(text(\"b\"))";
            fn view() {
                let bare = key_button(text("c")).width(1).on_press(());
                let styled = key_button(text("d"))
                    .width(1)
                    .style(move |t, s| themed(t, s))
                    .on_press(());
            }
            #[cfg(test)]
            mod tests {
                fn t() { key_button(text("e")); }
            }
        "#;

        assert_eq!(ProductionSource::new(source).unstyled_buttons(), [5]);
    }

    #[test]
    fn a_style_after_the_statement_ends_does_not_count() {
        let source = "fn a() { let b = key_button(text(\"x\")); other().style(1); }";

        assert_eq!(ProductionSource::new(source).unstyled_buttons().len(), 1);
    }

    #[test]
    fn a_button_row_sits_at_the_right_edge_in_push_order() {
        let row = ButtonRow::new()
            .push(ButtonKind::Secondary.button("Cancel").on_press("cancel"))
            .push(ButtonKind::Primary.button("Save").on_press("save"));
        let mut window = Probe::sized(row.into(), Size::new(400.0, 80.0));

        assert_eq!(
            window.activate_each(Named::Enter),
            [["cancel"], ["save"]],
            "focus order is push order"
        );
        let near_right = Point::new(392.0, 12.0);
        assert_eq!(window.send_at(&click(), near_right), ["save"]);
        let near_left = Point::new(8.0, 12.0);
        assert!(window.send_at(&click(), near_left).is_empty());
    }
}
