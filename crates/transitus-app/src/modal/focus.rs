//! Tab and Shift+Tab focus traversal.
//!
//! iced 0.14 ships the `focus_next` and `focus_previous` operations but nothing triggers them:
//! `text_input` ignores Tab. [`FocusKeys`] maps the Tab key to a [`FocusMove`], and
//! [`FocusKeys::scope`] decides from the [`KeyboardOwner`] whether the key is ours at all.
//!
//! # Where Tab traversal applies
//!
//! | Owner of the keyboard | Tab |
//! |---|---|
//! | A modal dialog (session editor, profile editors, session or RDP prompts) | moves focus, in every window |
//! | A focused panel, toolbar control or connect prompt, or a file-manager tab in the main window | moves focus, in the main window only |
//! | A file-manager tab or a focused connect prompt in another workspace window | moves focus, in that window only |
//! | The workspace (terminal or remote display) | never ours: the host gets Tab |
//!
//! An event a widget already captured (a focused terminal sends Tab to the host and captures
//! it) is never turned into a focus move, and Ctrl, Alt or Logo with Tab stays free for
//! shortcuts (Ctrl+Tab switches workspace tabs).
//!
//! A modal also keeps focus operations away from what is under it: [`inert`] hides the base
//! layer's focusable widgets from `focus_next`/`focus_previous`, so Tab cannot walk out of a
//! dialog into a terminal or a text field it covers. [`covered`] also withholds key presses and
//! IME text, so a field under the dialog that kept focus gets nothing typed into it.

use iced::advanced::input_method;
use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Id, Operation, Tree, Widget, operation};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::{
    Element, Event, Length, Rectangle, Size, Subscription, Task, Theme, Vector, event, keyboard,
    mouse, window,
};

use crate::widgets::reveal_focused;
use crate::window_scope::{self, FromWindow};

/// Which way Tab moves keyboard focus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusMove {
    /// Tab.
    Next,
    /// Shift+Tab.
    Previous,
}

impl FocusMove {
    /// The iced operation that performs the move on the focusable widgets of the window, then
    /// scrolls the newly focused one into view.
    pub fn task<M: Send + 'static>(self) -> Task<M> {
        let moved: Task<M> = match self {
            Self::Next => iced::widget::operation::focus_next(),
            Self::Previous => iced::widget::operation::focus_previous(),
        };
        moved.chain(reveal_focused::task())
    }
}

/// Who currently owns the keyboard, from the app's point of view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyboardOwner {
    /// A modal dialog is open.
    Modal,
    /// A dockable panel has focus.
    Panel,
    /// A file-manager tab is the active tab, or a connect prompt has focus, in this workspace
    /// window, which has the keyboard and is not the main window (the main window's are
    /// [`Self::Panel`]).
    Window(window::Id),
    /// The workspace: a terminal or remote display receives the keys.
    Workspace,
}

/// Which windows' Tab key presses move focus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusScope {
    /// Every window (a prompt is drawn in one of them; the others are [`inert_when`] meanwhile).
    AnyWindow,
    /// The main window only.
    MainWindow,
    /// This window only (the others are [`inert_when`] meanwhile).
    Window(window::Id),
}

/// Key mapping for focus traversal.
pub struct FocusKeys;

impl FocusKeys {
    /// The move `event` asks for: plain Tab is next and Shift+Tab previous. Nothing when
    /// another widget captured the event or Ctrl, Alt or Logo is held.
    pub fn shortcut(event: &keyboard::Event, status: event::Status) -> Option<FocusMove> {
        if status == event::Status::Captured {
            return None;
        }
        let keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(Named::Tab),
            modifiers,
            ..
        } = event
        else {
            return None;
        };
        if modifiers.control() || modifiers.alt() || modifiers.logo() {
            return None;
        }
        Some(if modifiers.shift() {
            FocusMove::Previous
        } else {
            FocusMove::Next
        })
    }

    /// Whose Tab key presses move focus while `owner` has the keyboard; `None` when Tab
    /// belongs to the host (terminal, remote display).
    pub fn scope(owner: KeyboardOwner) -> Option<FocusScope> {
        match owner {
            KeyboardOwner::Modal => Some(FocusScope::AnyWindow),
            KeyboardOwner::Panel => Some(FocusScope::MainWindow),
            KeyboardOwner::Window(window) => Some(FocusScope::Window(window)),
            KeyboardOwner::Workspace => None,
        }
    }

    /// The Tab listener for `owner`: nothing while the workspace owns the keyboard, otherwise
    /// the key presses of the windows in [`FocusKeys::scope`] (`main` is the main window).
    pub fn subscription(owner: KeyboardOwner, main: window::Id) -> Subscription<FocusMove> {
        let keys = event::listen_with(key_event);
        match Self::scope(owner) {
            Some(FocusScope::AnyWindow) => keys.map(|(_, focus)| focus),
            Some(FocusScope::MainWindow) => {
                window_scope::scoped(keys, main).map(|(_, focus)| focus)
            }
            Some(FocusScope::Window(window)) => {
                window_scope::scoped(keys, window).map(|(_, focus)| focus)
            }
            None => Subscription::none(),
        }
    }
}

fn key_event(
    event: iced::Event,
    status: event::Status,
    window: window::Id,
) -> Option<FromWindow<FocusMove>> {
    match event {
        iced::Event::Keyboard(event) => {
            FocusKeys::shortcut(&event, status).map(|focus| (Some(window), focus))
        }
        _ => None,
    }
}

/// Hides the focusable widgets of `content` from focus operations. Everything else (layout,
/// drawing, events, other operations) passes through unchanged.
pub fn inert<'a, Message, Renderer>(
    content: Element<'a, Message, Theme, Renderer>,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    inert_when(content, true)
}

/// [`inert`] while `hidden` is true, a plain pass-through otherwise. The wrapper is always
/// there, so toggling `hidden` does not change the shape of the widget tree and drop the state
/// (scroll offsets, focus) of what is inside.
pub fn inert_when<'a, Message, Renderer>(
    content: Element<'a, Message, Theme, Renderer>,
    hidden: bool,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    Element::new(Inert {
        content,
        hide_focus: hidden,
        withhold_typing: false,
    })
}

/// Like [`inert`], and `content` also never sees key presses or IME text. Layer it under a
/// dialog: whatever the dialog did not take is not for the layer under it. Key releases and
/// modifier changes still pass so no held key or modifier is left stuck.
pub fn covered<'a, Message, Renderer>(
    content: Element<'a, Message, Theme, Renderer>,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    Element::new(Inert {
        content,
        hide_focus: true,
        withhold_typing: true,
    })
}

struct Inert<'a, Message, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    hide_focus: bool,
    withhold_typing: bool,
}

/// Whether `event` is the user typing: a key press or text from an input method.
fn is_typing(event: &Event) -> bool {
    matches!(
        event,
        Event::Keyboard(keyboard::Event::KeyPressed { .. })
            | Event::InputMethod(input_method::Event::Preedit(..) | input_method::Event::Commit(_))
    )
}

/// An operation that forwards everything but `focusable`.
struct SkipFocus<'a>(&'a mut dyn Operation);

impl Operation for SkipFocus<'_> {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        self.0.traverse(&mut |inner| operate(&mut SkipFocus(inner)));
    }

    fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
        self.0.container(id, bounds);
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        content_bounds: Rectangle,
        translation: Vector,
        state: &mut dyn operation::Scrollable,
    ) {
        self.0
            .scrollable(id, bounds, content_bounds, translation, state);
    }

    fn focusable(
        &mut self,
        _id: Option<&Id>,
        _bounds: Rectangle,
        _state: &mut dyn operation::Focusable,
    ) {
    }

    fn text_input(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        state: &mut dyn operation::TextInput,
    ) {
        self.0.text_input(id, bounds, state);
    }

    fn text(&mut self, id: Option<&Id>, bounds: Rectangle, text: &str) {
        self.0.text(id, bounds, text);
    }

    fn custom(&mut self, id: Option<&Id>, bounds: Rectangle, state: &mut dyn std::any::Any) {
        self.0.custom(id, bounds, state);
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for Inert<'_, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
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
        renderer: &Renderer,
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
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        let content = self.content.as_widget_mut();
        if self.hide_focus {
            content.operate(
                &mut tree.children[0],
                layout,
                renderer,
                &mut SkipFocus(operation),
            );
        } else {
            content.operate(&mut tree.children[0], layout, renderer, operation);
        }
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        if self.withhold_typing && is_typing(event) {
            return;
        }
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
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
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
        renderer: &Renderer,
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
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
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
    use iced::advanced::clipboard;
    use iced::advanced::widget::operation::{Outcome, focusable};
    use iced::keyboard::{Location, Modifiers, key};
    use iced::widget::{Space, column, stack, text_input};
    use iced_runtime::user_interface::{Cache, UserInterface};

    use super::*;
    use crate::modal::modal;
    use crate::widgets::key_button::key_button;
    use crate::widgets::key_button::test_support::Recorder;

    fn press(key: keyboard::Key, modifiers: Modifiers) -> keyboard::Event {
        keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        }
    }

    fn tab(modifiers: Modifiers) -> keyboard::Event {
        press(keyboard::Key::Named(Named::Tab), modifiers)
    }

    #[test]
    fn tab_moves_next_and_shift_tab_moves_previous() {
        let ignored = event::Status::Ignored;
        assert_eq!(
            FocusKeys::shortcut(&tab(Modifiers::empty()), ignored),
            Some(FocusMove::Next)
        );
        assert_eq!(
            FocusKeys::shortcut(&tab(Modifiers::SHIFT), ignored),
            Some(FocusMove::Previous)
        );
    }

    #[test]
    fn tab_is_left_alone_when_captured_or_chorded_or_not_tab() {
        let ignored = event::Status::Ignored;
        assert_eq!(
            FocusKeys::shortcut(&tab(Modifiers::empty()), event::Status::Captured),
            None,
            "a focused terminal captures Tab for the host"
        );
        for chord in [
            Modifiers::CTRL,
            Modifiers::CTRL | Modifiers::SHIFT,
            Modifiers::ALT,
            Modifiers::ALT | Modifiers::SHIFT,
            Modifiers::LOGO,
        ] {
            assert_eq!(FocusKeys::shortcut(&tab(chord), ignored), None, "{chord:?}");
        }
        let enter = press(keyboard::Key::Named(Named::Enter), Modifiers::empty());
        assert_eq!(FocusKeys::shortcut(&enter, ignored), None);
        let released = keyboard::Event::KeyReleased {
            key: keyboard::Key::Named(Named::Tab),
            modified_key: keyboard::Key::Named(Named::Tab),
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::empty(),
        };
        assert_eq!(FocusKeys::shortcut(&released, ignored), None);
    }

    #[test]
    fn the_workspace_keeps_tab_for_the_host() {
        assert_eq!(FocusKeys::scope(KeyboardOwner::Workspace), None);
        assert_eq!(
            FocusKeys::scope(KeyboardOwner::Modal),
            Some(FocusScope::AnyWindow),
            "a prompt can be in any window"
        );
        assert_eq!(
            FocusKeys::scope(KeyboardOwner::Panel),
            Some(FocusScope::MainWindow)
        );
        let second = window::Id::unique();
        assert_eq!(
            FocusKeys::scope(KeyboardOwner::Window(second)),
            Some(FocusScope::Window(second)),
            "a file-manager tab or connect prompt in a workspace window moves focus there"
        );
    }

    #[derive(Debug, Clone)]
    enum Msg {
        Press,
        Input,
        BaseInput,
    }

    type Ui<'a> = UserInterface<'a, Msg, Theme, Recorder>;

    fn input(id: &'static str) -> Element<'static, Msg, Theme, Recorder> {
        text_input::<Msg, Theme, Recorder>("", "")
            .id(id)
            .on_input(|_| Msg::Input)
            .into()
    }

    /// A base layer with a focusable button and field, as a terminal screen would have.
    fn base() -> Element<'static, Msg, Theme, Recorder> {
        let button = key_button(
            Space::new()
                .width(Length::Fixed(50.0))
                .height(Length::Fixed(20.0)),
        )
        .id("base-button")
        .on_press(Msg::Press);
        column![button, input("base-field")].into()
    }

    fn dialog() -> Element<'static, Msg, Theme, Recorder> {
        column![input("first"), input("second")].into()
    }

    #[derive(Default)]
    struct Probe {
        seen: Vec<(Option<Id>, bool)>,
    }

    impl Operation for Probe {
        fn focusable(
            &mut self,
            id: Option<&Id>,
            _: Rectangle,
            state: &mut dyn focusable::Focusable,
        ) {
            self.seen.push((id.cloned(), state.is_focused()));
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn build(view: Element<'static, Msg, Theme, Recorder>) -> Ui<'static> {
        UserInterface::build(
            view,
            Size::new(300.0, 300.0),
            Cache::default(),
            &mut Recorder::default(),
        )
    }

    fn focus_next(ui: &mut Ui<'_>) {
        let mut op: Box<dyn Operation> = Box::new(focusable::focus_next::<()>());
        loop {
            ui.operate(&Recorder::default(), op.as_mut());
            match op.finish() {
                Outcome::Chain(next) => op = next,
                _ => break,
            }
        }
    }

    fn focused(ui: &mut Ui<'_>) -> Option<String> {
        let mut probe = Probe::default();
        ui.operate(&Recorder::default(), &mut probe);
        probe
            .seen
            .iter()
            .find(|(_, focused)| *focused)
            .map(|(id, _)| format!("{:?}", id.as_ref().expect("id")))
    }

    fn named(id: &'static str) -> String {
        format!("{:?}", Id::new(id))
    }

    /// Tabs `count` times and returns what had focus after each.
    fn walk(ui: &mut Ui<'_>, count: usize) -> Vec<Option<String>> {
        (0..count)
            .map(|_| {
                focus_next(ui);
                focused(ui)
            })
            .collect()
    }

    #[test]
    fn without_inert_tab_would_walk_into_the_layer_under_a_dialog() {
        // The control: a plain stack reaches the covered layer, which is why `modal` hides it.
        let mut ui = build(stack![base(), dialog()].into());
        let visited = walk(&mut ui, 4);
        assert_eq!(
            visited,
            [
                Some(named("base-button")),
                Some(named("base-field")),
                Some(named("first")),
                Some(named("second")),
            ]
        );
    }

    #[test]
    fn a_modal_confines_tab_traversal_to_the_dialog() {
        let mut ui = build(modal(base(), dialog()));
        // first, second, then past the last (nothing), then the first again.
        let visited = walk(&mut ui, 4);
        assert_eq!(
            visited,
            [
                Some(named("first")),
                Some(named("second")),
                None,
                Some(named("first")),
            ]
        );
    }

    #[test]
    fn inert_still_passes_events_and_layout_through() {
        let mut ui = build(inert(base()));
        let mut messages = Vec::new();
        let click = [
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ];
        ui.update(
            &click,
            mouse::Cursor::Available(iced::Point::new(10.0, 10.0)),
            &mut Recorder::default(),
            &mut clipboard::Null,
            &mut messages,
        );
        assert!(
            messages.iter().any(|m| matches!(m, Msg::Press)),
            "the button under the inert wrapper still receives clicks"
        );
        assert_eq!(focused(&mut ui), None, "and no focus operation reaches it");
    }

    fn base_field() -> Element<'static, Msg, Theme, Recorder> {
        text_input::<Msg, Theme, Recorder>("", "")
            .id("base-field")
            .on_input(|_| Msg::BaseInput)
            .into()
    }

    fn buttons_only() -> Element<'static, Msg, Theme, Recorder> {
        key_button(
            Space::new()
                .width(Length::Fixed(50.0))
                .height(Length::Fixed(20.0)),
        )
        .id("decline")
        .on_press(Msg::Press)
        .into()
    }

    fn send(ui: &mut Ui<'_>, events: &[Event]) -> Vec<Msg> {
        let mut messages = Vec::new();
        ui.update(
            events,
            mouse::Cursor::Available(iced::Point::new(10.0, 10.0)),
            &mut Recorder::default(),
            &mut clipboard::Null,
            &mut messages,
        );
        messages
    }

    fn key_press(key: keyboard::Key, text: Option<&str>) -> Event {
        Event::Keyboard(keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::empty(),
            text: text.map(Into::into),
            repeat: false,
        })
    }

    fn typed(text: &str) -> Event {
        key_press(keyboard::Key::Character(text.into()), Some(text))
    }

    fn committed(text: &str) -> Event {
        Event::InputMethod(input_method::Event::Commit(text.to_owned()))
    }

    /// The base field focused by a click while nothing covers it, then `dialog` opened over it
    /// on the same widget state, as when a dialog appears over a field that kept focus.
    fn dialog_over_a_focused_base_field(
        dialog: Element<'static, Msg, Theme, Recorder>,
    ) -> Ui<'static> {
        let click = [
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ];
        let mut before = build(stack![inert(base_field()), Space::new()].into());
        send(&mut before, &click);
        let control = send(&mut before, &[typed("x"), committed("y")]);
        assert_eq!(
            control
                .iter()
                .filter(|m| matches!(m, Msg::BaseInput))
                .count(),
            2,
            "the control: an uncovered focused field takes typing and IME text, got {control:?}"
        );
        UserInterface::build(
            modal(base_field(), dialog),
            Size::new(300.0, 300.0),
            before.into_cache(),
            &mut Recorder::default(),
        )
    }

    #[test]
    fn a_modal_keeps_typing_away_from_a_field_that_kept_focus_under_it() {
        let mut ui = dialog_over_a_focused_base_field(buttons_only());

        let sent = send(
            &mut ui,
            &[
                typed("x"),
                Event::InputMethod(input_method::Event::Preedit("ni".to_owned(), None)),
                committed("y"),
                key_press(keyboard::Key::Named(Named::Backspace), None),
            ],
        );

        assert!(
            sent.is_empty(),
            "nothing reached the field under the dialog: {sent:?}"
        );
    }

    #[test]
    fn a_modal_still_gives_the_dialog_its_own_typing() {
        let mut ui = dialog_over_a_focused_base_field(dialog());
        walk(&mut ui, 1);
        assert_eq!(focused(&mut ui), Some(named("first")));

        let sent = send(&mut ui, &[typed("x")]);

        assert!(
            matches!(sent.as_slice(), [Msg::Input]),
            "the dialog's field, not the base: {sent:?}"
        );
    }

    #[test]
    fn covered_withholds_only_typing() {
        assert!(is_typing(&typed("x")));
        assert!(is_typing(&committed("y")));
        let released = keyboard::Event::KeyReleased {
            key: keyboard::Key::Character("x".into()),
            modified_key: keyboard::Key::Character("x".into()),
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::empty(),
        };
        assert!(!is_typing(&Event::Keyboard(released)));
        assert!(!is_typing(&Event::Keyboard(
            keyboard::Event::ModifiersChanged(Modifiers::SHIFT)
        )));
        assert!(!is_typing(&Event::InputMethod(input_method::Event::Closed)));
    }
}
