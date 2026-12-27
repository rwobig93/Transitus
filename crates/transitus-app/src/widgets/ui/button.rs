//! The button kinds of the app and the row that right-aligns a dialog's buttons.

use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::operation::{Focusable, TextInput};
use iced::advanced::widget::{Id, Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, overlay, renderer};
use iced::keyboard::key::Named;
use iced::widget::text::Wrapping;
use iced::widget::{button, rich_text, row, space, span, text};
use iced::{Element, Event, Length, Rectangle, Size, Theme, Vector, keyboard, mouse};

use super::Part;
use crate::style;
use crate::widgets::annotated::annotate;
use crate::widgets::icon::Icon;
use crate::widgets::key_button::{KeyButton, is_plain, key_button};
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

    /// An icon button named `name`; chain `.size(..)` for another glyph size.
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
/// With a button of the row focused, Left and Right move focus to the previous or next enabled
/// button of the row and stop at its ends; Tab still walks the whole dialog.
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
        let row = row![space::horizontal()]
            .extend(self.buttons)
            .spacing(style::SPACE_SM);
        Element::new(ArrowFocus {
            content: row.into(),
        })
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

/// Where focus sits among the focusable widgets of a row.
#[derive(Default)]
struct Locate {
    seen: usize,
    focused: Option<usize>,
    in_text_input: bool,
}

impl Operation for Locate {
    fn focusable(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn Focusable) {
        if state.is_focused() {
            self.focused = Some(self.seen);
        }
        self.seen += 1;
    }

    fn text_input(&mut self, _: Option<&Id>, _: Rectangle, _: &mut dyn TextInput) {
        // A text input reports itself right after its focus state: arrows belong to its caret.
        if self.seen > 0 && self.focused == Some(self.seen - 1) {
            self.in_text_input = true;
        }
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

/// Gives focus to the `target`th focusable widget and takes it from the others.
struct Place {
    target: usize,
    seen: usize,
}

impl Operation for Place {
    fn focusable(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn Focusable) {
        if self.seen == self.target {
            state.focus();
        } else {
            state.unfocus();
        }
        self.seen += 1;
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

/// The Left and Right arrows of a [`ButtonRow`]. A disabled button is not focusable, so the
/// move skips it without special care.
struct ArrowFocus<'a, M> {
    content: Element<'a, M>,
}

impl<M> ArrowFocus<'_, M> {
    /// The step an event asks for: -1 for Left, 1 for Right, on a press with no modifier.
    fn step(event: &Event) -> Option<isize> {
        let Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(key),
            modifiers,
            ..
        }) = event
        else {
            return None;
        };
        if !is_plain(*modifiers) || modifiers.shift() {
            return None;
        }
        match key {
            Named::ArrowLeft => Some(-1),
            Named::ArrowRight => Some(1),
            _ => None,
        }
    }
}

impl<M> Widget<M, Theme, iced::Renderer> for ArrowFocus<'_, M> {
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) {
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
        let Some(step) = Self::step(event) else {
            return;
        };
        if shell.is_event_captured() {
            return;
        }
        let mut here = Locate::default();
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, &mut here);
        let Some(focused) = here.focused.filter(|_| !here.in_text_input) else {
            return;
        };
        let target = focused
            .saturating_add_signed(step)
            .min(here.seen.saturating_sub(1));
        if target != focused {
            let mut place = Place { target, seen: 0 };
            self.content.as_widget_mut().operate(
                &mut tree.children[0],
                layout,
                renderer,
                &mut place,
            );
            shell.request_redraw();
        }
        shell.capture_event();
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, Theme, iced::Renderer>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::operation::focusable::Focusable;
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::key::Named;
    use iced::{Point, Rectangle, Size};

    use super::*;
    use crate::theme::ThemeCatalog;
    use crate::widgets::test_support::focus_probe::Probe;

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
            .size(style::ICON_SM + 2.0);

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
        /// Files whose `key_button(` calls need no `.style(`, and why.
        const ALLOWED: [(&'static str, &'static str); 1] = [(
            "widgets/color_picker/tests.rs",
            "test module whose buttons are invisible hit targets over a stack",
        )];

        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("read src dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    Self::rust_files(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }

        /// Every unstyled `key_button(` call of the files under `src` that are not allowed, as
        /// `file (line N of the production code)`.
        fn unthemed() -> Vec<String> {
            let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
            let mut files = Vec::new();
            Self::rust_files(&src, &mut files);
            files.sort();
            let mut found = Vec::new();
            for file in files {
                let name = file
                    .strip_prefix(&src)
                    .expect("under src")
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/");
                if Self::ALLOWED.iter().any(|(allowed, _)| *allowed == name)
                    || name.ends_with("tests.rs")
                {
                    continue;
                }
                let source = std::fs::read_to_string(&file).expect("readable source");
                for line in ProductionSource::new(&source).unstyled_buttons() {
                    found.push(format!("{name} (line {line} of the production code)"));
                }
            }
            found
        }
    }

    #[test]
    fn every_button_of_the_app_carries_a_theme_style_unless_its_file_is_allowed() {
        assert_eq!(ThemedButtonGuard::unthemed(), Vec::<String>::new());
    }

    #[test]
    fn every_allowed_file_still_has_an_unstyled_button() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for (name, reason) in ThemedButtonGuard::ALLOWED {
            let source = std::fs::read_to_string(src.join(name))
                .unwrap_or_else(|_| panic!("{name} ({reason}) no longer exists"));
            assert!(
                !ProductionSource::new(&source).unstyled_buttons().is_empty(),
                "{name} no longer needs its allow list entry"
            );
        }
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

    fn arrow(key: Named) -> iced::Event {
        crate::widgets::key_button::test_support::key_event(true, key, false)
    }

    #[test]
    fn arrows_move_focus_along_the_row_skip_disabled_buttons_and_stop_at_the_ends() {
        let row = ButtonRow::new()
            .push(ButtonKind::Secondary.button("A").on_press("a"))
            .push(ButtonKind::Secondary.button("B"))
            .push(ButtonKind::Secondary.button("C").on_press("c"))
            .push(ButtonKind::Secondary.button("D").on_press("d"));
        let mut window = Probe::sized(row.into(), Size::new(400.0, 80.0));

        window.send(&[arrow(Named::ArrowRight)]);
        assert_eq!(window.focused_position(), None, "nothing focused: no move");
        window.apply(iced::widget::operation::focus_next::<()>());
        assert_eq!(window.focused_position(), Some(0));
        window.send(&[arrow(Named::ArrowLeft)]);
        assert_eq!(window.focused_position(), Some(0), "no wrap at the start");
        window.send(&[arrow(Named::ArrowRight)]);
        assert_eq!(window.focused_position(), Some(1), "C: B is disabled");
        window.send(&[arrow(Named::ArrowRight), arrow(Named::ArrowRight)]);
        assert_eq!(window.focused_position(), Some(2), "no wrap at the end");
        window.send(&[arrow(Named::ArrowLeft)]);
        assert_eq!(window.focused_position(), Some(1));
    }

    #[test]
    fn a_text_input_in_the_row_keeps_its_arrows() {
        let row = ButtonRow::new()
            .push(iced::widget::text_input("", "abc").on_input(|_| "typed"))
            .push(ButtonKind::Secondary.button("Go").on_press("go"));
        let mut window = Probe::sized(row.into(), Size::new(400.0, 80.0));
        window.apply(iced::widget::operation::focus_next::<()>());
        assert_eq!(window.focused_position(), Some(0));

        window.send(&[arrow(Named::ArrowRight)]);

        assert_eq!(window.focused_position(), Some(0));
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
