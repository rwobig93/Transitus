//! The in-window question: a blocking popup drawn over the window that owns the question, instead
//! of a bar that grows inside a panel or above the workspace.
//!
//! [`Popup`] is a stateless view builder: the owner keeps its pending state, builds the popup
//! each frame while the question is open and draws it with [`over`] (or returns it from
//! `PanelHost::popup`). It adopts the keyboard contract of [`super`]:
//!
//! - Escape sends the cancel message;
//! - focus starts on the first safe button (or the first button, or the control named by
//!   [`Popup::focus_on`]) when the owner runs [`focus`] after opening it;
//! - Enter presses the focused button; with nothing focused it runs the first safe button, and a
//!   popup without a safe button has no Enter default, so Enter alone never accepts;
//! - Tab moves between the popup's controls only, the window under it is inert ([`super::modal`]).
//!
//! Buttons are listed left to right; [`Popup::button_row`] adds a further row below, right
//! aligned, and Tab walks the rows in order. The default focus is decided over all rows in order,
//! so the first row's safe button wins.
//!
//! Popups always block: a click outside does not dismiss them.

#![allow(
    dead_code,
    reason = "the builder API is complete before every question uses it"
)]

use std::rc::Rc;

use iced::advanced::widget::Id;
use iced::widget::{column, container};
use iced::{Element, Length, Task};

use super::{ModalKeys, modal};
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

const DEFAULT_WIDTH: f32 = 500.0;
const PADDING: f32 = 16.0;
const SPACING: f32 = 12.0;

/// The widget id of the control a popup of kind `scope` focuses by default.
pub fn focus_id(scope: &'static str) -> Id {
    Id::from(format!("{scope}-focus"))
}

/// The task that focuses a popup's default control. The owner returns it when it opens the popup:
/// nothing is focused until a task asks.
pub fn focus<M: Send + 'static>(scope: &'static str) -> Task<M> {
    iced::widget::operation::focus(focus_id(scope))
}

/// Draws `popup` centred over `base`, which it dims and makes inert.
pub fn over<'a, M: Clone + 'a>(base: Element<'a, M>, popup: Popup<'a, M>) -> Element<'a, M> {
    modal(base, popup.view())
}

/// How a [`PopupButton`] looks and whether it may take the default focus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    /// The non-destructive answer: takes focus and is the Enter default.
    Safe,
    Primary,
    Danger,
}

impl Tone {
    fn kind(self) -> ButtonKind {
        match self {
            Self::Safe => ButtonKind::Secondary,
            Self::Primary => ButtonKind::Primary,
            Self::Danger => ButtonKind::Danger,
        }
    }
}

/// One answer of a [`Popup`].
#[derive(Clone, Debug)]
pub struct PopupButton<M> {
    label: String,
    message: M,
    tone: Tone,
    enabled: bool,
}

impl<M> PopupButton<M> {
    /// A primary button; change the look with [`Self::safe`] or [`Self::danger`].
    pub fn new(label: impl Into<String>, message: M) -> Self {
        Self {
            label: label.into(),
            message,
            tone: Tone::Primary,
            enabled: true,
        }
    }

    /// The non-destructive answer (Cancel, Keep): focused first and run by a bare Enter.
    #[must_use]
    pub fn safe(mut self) -> Self {
        self.tone = Tone::Safe;
        self
    }

    #[must_use]
    pub fn primary(mut self) -> Self {
        self.tone = Tone::Primary;
        self
    }

    /// An answer that destroys something.
    #[must_use]
    pub fn danger(mut self) -> Self {
        self.tone = Tone::Danger;
        self
    }

    /// A disabled button is drawn but cannot be pressed or focused.
    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    fn map<N>(self, f: &impl Fn(M) -> N) -> PopupButton<N> {
        PopupButton {
            label: self.label,
            message: f(self.message),
            tone: self.tone,
            enabled: self.enabled,
        }
    }
}

struct Check<'a, M> {
    label: String,
    checked: bool,
    on_toggle: Rc<dyn Fn(bool) -> M + 'a>,
}

/// A blocking question. See the module docs.
pub struct Popup<'a, M> {
    scope: &'static str,
    title: String,
    body: Option<Element<'a, M>>,
    check: Option<Check<'a, M>>,
    rows: Vec<Vec<PopupButton<M>>>,
    on_cancel: M,
    width: f32,
    focus: Option<Id>,
    in_tab: bool,
}

impl<'a, M: Clone + 'a> Popup<'a, M> {
    /// A popup of kind `scope` (widget state is reset when the kind changes). `on_cancel` is what
    /// Escape sends.
    pub fn new(scope: &'static str, title: impl Into<String>, on_cancel: M) -> Self {
        Self {
            scope,
            title: title.into(),
            body: None,
            check: None,
            rows: vec![Vec::new()],
            on_cancel,
            width: DEFAULT_WIDTH,
            focus: None,
            in_tab: false,
        }
    }

    /// Cancel (safe, focused, the Enter default) and a confirming danger button.
    pub fn confirm(
        scope: &'static str,
        title: impl Into<String>,
        text: impl Into<String>,
        confirm_label: impl Into<String>,
        on_confirm: M,
        on_cancel: M,
    ) -> Self {
        Self::new(scope, title, on_cancel.clone())
            .text(text)
            .button(PopupButton::new(strings::POPUP_CANCEL, on_cancel).safe())
            .button(PopupButton::new(confirm_label, on_confirm).danger())
    }

    /// Plain text as the body.
    #[must_use]
    pub fn text(self, text: impl Into<String>) -> Self {
        let body = iced::widget::text(text.into())
            .size(style::TEXT_BASE)
            .into();
        self.body(body)
    }

    /// A custom body, such as an editor or a pick list.
    #[must_use]
    pub fn body(mut self, body: Element<'a, M>) -> Self {
        self.body = Some(body);
        self
    }

    /// A checkbox row below the body.
    #[must_use]
    pub fn check(
        mut self,
        label: impl Into<String>,
        checked: bool,
        on_toggle: impl Fn(bool) -> M + 'a,
    ) -> Self {
        self.check = Some(Check {
            label: label.into(),
            checked,
            on_toggle: Rc::new(on_toggle),
        });
        self
    }

    /// Adds a button to the first row, after the ones already there.
    #[must_use]
    pub fn button(mut self, button: PopupButton<M>) -> Self {
        self.rows[0].push(button);
        self
    }

    /// Adds a further row of buttons below the earlier ones.
    #[must_use]
    pub fn button_row(mut self, buttons: Vec<PopupButton<M>>) -> Self {
        self.rows.push(buttons);
        self
    }

    #[must_use]
    pub fn width(mut self, width: f32) -> Self {
        self.width = width;
        self
    }

    /// Focuses `id`, a control of a custom body, instead of a button when the owner runs
    /// [`focus`].
    #[must_use]
    pub fn focus_on(mut self, id: impl Into<Id>) -> Self {
        self.focus = Some(id.into());
        self
    }

    /// Keeps Tab inside the popup, for a question drawn inside a tab where the app leaves Tab to
    /// the remote display.
    #[must_use]
    pub fn in_tab(mut self) -> Self {
        self.in_tab = true;
        self
    }

    /// The same popup with its messages turned into another type.
    pub fn map<N: Clone + 'a>(self, f: impl Fn(M) -> N + 'a) -> Popup<'a, N> {
        let f = Rc::new(f);
        let map_button = |buttons: Vec<PopupButton<M>>| -> Vec<PopupButton<N>> {
            buttons.into_iter().map(|b| b.map(&*f)).collect()
        };
        Popup {
            scope: self.scope,
            title: self.title,
            body: self.body.map(|body| {
                let f = Rc::clone(&f);
                body.map(move |message| f(message))
            }),
            check: self.check.map(|check| {
                let f = Rc::clone(&f);
                Check {
                    label: check.label,
                    checked: check.checked,
                    on_toggle: Rc::new(move |checked| f((check.on_toggle)(checked))),
                }
            }),
            rows: self.rows.into_iter().map(&map_button).collect(),
            on_cancel: f(self.on_cancel),
            width: self.width,
            focus: self.focus,
            in_tab: self.in_tab,
        }
    }

    /// The position (over all rows, in order) of the button that takes the default focus: the
    /// first enabled safe one, else the first enabled one.
    fn default_button(&self) -> Option<usize> {
        let buttons = || self.rows.iter().flatten().enumerate();
        buttons()
            .find(|(_, b)| b.enabled && b.tone == Tone::Safe)
            .or_else(|| buttons().find(|(_, b)| b.enabled))
            .map(|(index, _)| index)
    }

    /// What a bare Enter runs: the first enabled safe button, never an accepting one.
    fn enter_default(&self) -> Option<M> {
        self.rows
            .iter()
            .flatten()
            .find(|b| b.enabled && b.tone == Tone::Safe)
            .map(|b| b.message.clone())
    }

    /// The popup as an element, with its keyboard contract.
    pub fn view(self) -> Element<'a, M> {
        let focused = if self.focus.is_some() {
            None
        } else {
            self.default_button()
        };
        let keys = {
            let keys = ModalKeys::new(self.scope)
                .cancel(self.on_cancel.clone())
                .default_action_maybe(self.enter_default());
            if self.in_tab {
                keys.with_tab_traversal()
            } else {
                keys
            }
        };

        let mut content = column![WindowHeader::new(self.title)].spacing(SPACING);
        if let Some(body) = self.body {
            content = content.push(body);
        }
        if let Some(check) = self.check {
            let on_toggle = check.on_toggle;
            content = content.push(
                key_check(check.checked)
                    .label(check.label)
                    .on_toggle(move |checked| on_toggle(checked)),
            );
        }
        let mut index = 0;
        for buttons in self.rows {
            let mut line = ButtonRow::new();
            for popup_button in buttons {
                let mut widget = popup_button
                    .tone
                    .kind()
                    .button(popup_button.label)
                    .on_press_maybe(popup_button.enabled.then_some(popup_button.message));
                if focused == Some(index) {
                    widget = widget.id(focus_id(self.scope));
                }
                line = line.push(widget);
                index += 1;
            }
            content = content.push(line);
        }
        let card = container(content)
            .padding(PADDING)
            .width(Length::Fixed(self.width))
            .style(style::card);
        keys.wrap(card.into())
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use iced::widget::{column, text, text_input};

    use super::*;
    use crate::dialogs::keys::harness::{Ui, natural_height, press, release};
    use crate::widgets::key_button::key_button;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Msg {
        Cancel,
        Confirm,
        Replace,
        Rename,
        ReplaceAll,
        RenameAll,
        CancelAll,
        Toggled(bool),
        Base,
        Typed,
    }

    const SCOPE: &str = "test-popup";

    fn confirm() -> Popup<'static, Msg> {
        Popup::confirm(
            SCOPE,
            "Delete",
            "Sure?",
            "Delete",
            Msg::Confirm,
            Msg::Cancel,
        )
    }

    /// A window under a popup: a field and a button the popup must keep out of reach.
    fn base() -> Element<'static, Msg> {
        column![
            text_input("", "").id("base-field").on_input(|_| Msg::Typed),
            key_button(text("Base"))
                .id("base-button")
                .on_press(Msg::Base),
        ]
        .into()
    }

    fn open(popup: Popup<'static, Msg>) -> Ui<'static, Msg> {
        let mut ui = Ui::new(over(base(), popup));
        ui.focus(focus_id(SCOPE));
        ui
    }

    #[test]
    fn the_title_is_a_window_title() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        assert_eq!(
            collect::<Part, _>(over(base(), confirm())),
            [Part::WindowTitle("Delete".to_owned())]
        );
    }

    #[test]
    fn escape_sends_cancel() {
        let mut ui = open(confirm());

        assert_eq!(ui.send(&[press(Named::Escape, false)], None), [Msg::Cancel]);
    }

    #[test]
    fn the_safe_button_takes_focus_and_enter_presses_it_never_the_danger_one() {
        let mut ui = open(confirm());
        assert_eq!(ui.focused(), Some(format!("{:?}", focus_id(SCOPE))));
        assert_eq!(
            ui.focused_position(),
            Some(0),
            "Cancel is the first control"
        );

        assert_eq!(ui.tap(Named::Enter), [Msg::Cancel]);
        assert_eq!(ui.tap(Named::Space), [Msg::Cancel]);
    }

    #[test]
    fn enter_with_nothing_focused_runs_the_safe_button() {
        let mut ui = Ui::new(over(base(), confirm()));
        assert_eq!(ui.focused_position(), None);

        assert_eq!(ui.tap(Named::Enter), [Msg::Cancel]);
    }

    #[test]
    fn a_popup_without_a_safe_button_has_no_enter_default() {
        let popup = Popup::new(SCOPE, "Trust", Msg::Cancel)
            .button(PopupButton::new("Trust", Msg::Confirm))
            .button(PopupButton::new("Once", Msg::Replace));
        let mut ui = Ui::new(over(base(), popup));

        assert!(ui.tap(Named::Enter).is_empty());
        ui.focus(focus_id(SCOPE));
        assert_eq!(
            ui.focused_position(),
            Some(0),
            "the first button still takes focus"
        );
    }

    #[test]
    fn tab_stays_on_the_popup_and_the_window_under_it_is_inert() {
        let mut ui = Ui::new(over(base(), confirm()));
        assert_eq!(
            ui.focusables().len(),
            2,
            "Cancel and Delete, nothing of the base"
        );

        ui.tab();
        assert_eq!(ui.focused_position(), Some(0));
        ui.tab();
        assert_eq!(ui.focused_position(), Some(1));
        assert_eq!(ui.tap(Named::Space), [Msg::Confirm], "the second button");
    }

    #[test]
    fn the_checkbox_toggles_with_space() {
        let popup = confirm().check("Remember", false, Msg::Toggled);
        let mut ui = Ui::new(over(base(), popup));

        ui.tab();
        assert_eq!(
            ui.focused_position(),
            Some(0),
            "the box comes before the buttons"
        );
        assert_eq!(ui.tap(Named::Space), [Msg::Toggled(true)]);

        let popup = confirm().check("Remember", true, Msg::Toggled);
        let mut ui = Ui::new(over(base(), popup));
        ui.tab();
        assert_eq!(ui.tap(Named::Space), [Msg::Toggled(false)]);
    }

    fn two_rows() -> Popup<'static, Msg> {
        Popup::new(SCOPE, "Exists", Msg::Cancel)
            .button(PopupButton::new("Replace", Msg::Replace))
            .button(PopupButton::new("Rename", Msg::Rename))
            .button(PopupButton::new("Cancel", Msg::Cancel).safe())
            .button_row(vec![
                PopupButton::new("Replace all", Msg::ReplaceAll),
                PopupButton::new("Rename all", Msg::RenameAll),
                PopupButton::new("Cancel all", Msg::CancelAll).safe(),
            ])
    }

    #[test]
    fn with_a_second_row_the_default_focus_is_the_first_rows_safe_button() {
        let mut ui = open(two_rows());

        assert_eq!(
            ui.focused_position(),
            Some(2),
            "Cancel of row 1, not Cancel all"
        );
        assert_eq!(ui.tap(Named::Enter), [Msg::Cancel]);
    }

    #[test]
    fn tab_walks_the_first_row_then_the_second() {
        let mut ui = Ui::new(over(base(), two_rows()));
        let mut pressed = Vec::new();
        for _ in 0..6 {
            ui.tab();
            pressed.extend(ui.tap(Named::Space));
        }

        assert_eq!(
            pressed,
            [
                Msg::Replace,
                Msg::Rename,
                Msg::Cancel,
                Msg::ReplaceAll,
                Msg::RenameAll,
                Msg::CancelAll
            ]
        );
    }

    #[test]
    fn the_second_row_adds_height() {
        let one =
            Popup::new(SCOPE, "Exists", Msg::Cancel).button(PopupButton::new("One", Msg::Replace));
        let two = Popup::new(SCOPE, "Exists", Msg::Cancel)
            .button(PopupButton::new("One", Msg::Replace))
            .button_row(vec![PopupButton::new("Two", Msg::Rename)]);

        let (one, two) = (natural_height(one.view()), natural_height(two.view()));

        assert!(two > one, "{two} > {one}");
    }

    #[test]
    fn a_custom_focus_target_replaces_the_button_focus() {
        let body = text_input("", "")
            .id("custom")
            .on_input(|_| Msg::Typed)
            .into();
        let popup = confirm().body(body).focus_on("custom");
        let mut ui = Ui::new(over(base(), popup));

        ui.focus(focus_id(SCOPE));
        assert_eq!(ui.focused(), None, "no button carries the default id");
        ui.focus("custom");
        assert_eq!(ui.focused(), Some(Ui::<Msg>::named("custom")));
        assert_eq!(ui.send(&[press(Named::Escape, false)], None), [Msg::Cancel]);
    }

    #[test]
    fn a_disabled_safe_button_is_not_the_default() {
        let popup = Popup::new(SCOPE, "Wait", Msg::Cancel)
            .button(
                PopupButton::new("Cancel", Msg::Cancel)
                    .safe()
                    .enabled(false),
            )
            .button(PopupButton::new("Go", Msg::Confirm));
        let mut ui = Ui::new(over(base(), popup));

        assert!(ui.tap(Named::Enter).is_empty());
        ui.focus(focus_id(SCOPE));
        assert_eq!(ui.focused_position(), Some(0), "the only focusable control");
    }

    #[test]
    fn in_tab_makes_the_tab_key_move_focus_inside() {
        let popup = confirm().in_tab();
        let mut ui = Ui::new(popup.view());

        ui.send(&[press(Named::Tab, false)], None);
        assert_eq!(ui.focused_position(), Some(0));
        ui.send(&[release(Named::Tab)], None);
        ui.send(&[press(Named::Tab, false)], None);
        assert_eq!(ui.focused_position(), Some(1));
    }

    #[test]
    fn map_carries_every_message() {
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct Wrapped(Msg);

        let popup = confirm()
            .check("Remember", false, Msg::Toggled)
            .map(Wrapped);
        let mut ui = Ui::new(popup.view());

        assert_eq!(
            ui.send(&[press(Named::Escape, false)], None),
            [Wrapped(Msg::Cancel)]
        );
        ui.tab();
        assert_eq!(ui.tap(Named::Space), [Wrapped(Msg::Toggled(true))]);
        ui.tab();
        ui.tab();
        assert_eq!(ui.tap(Named::Space), [Wrapped(Msg::Confirm)]);
    }
}
