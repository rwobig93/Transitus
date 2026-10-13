//! The widgets the editor's tabs share: labelled field rows (each its own framed block) that
//! apply the settings screen's lock pattern, toggle rows with the box at the far right, and a
//! pick list over choices with owned labels.

use std::fmt;

use iced::widget::{Column, Row, column, container, row, text};
use iced::{Alignment, Element, Length};

use super::Message;
use super::form::{FieldId, FormError, SessionForm};
use crate::settings_screen::RowState;
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;

/// Width of the label column of a field row; the control takes the rest of the line.
pub const LABEL_WIDTH: f32 = 240.0;
/// Space between the blocks of a column of rows, enough to show each one's outline.
pub const ROW_GAP: f32 = style::SPACE_SM;
const LABEL_GAP: f32 = style::SPACE_MD;

/// A pick-list option: a value with the label shown for it. Two choices are equal when their
/// values are, whatever their labels.
#[derive(Clone, Debug)]
pub struct Choice<T> {
    pub value: T,
    pub label: String,
}

impl<T: PartialEq> PartialEq for Choice<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T> fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// A pick list of `options` with `current` selected (nothing when `None` or not offered).
pub fn choice_list<'a, T>(
    options: Vec<Choice<T>>,
    current: Option<&T>,
    on_select: impl Fn(T) -> Message + 'a,
) -> Element<'a, Message>
where
    T: Clone + PartialEq + 'a,
{
    let selected = current.and_then(|value| options.iter().find(|c| &c.value == value).cloned());
    key_select(options, selected, move |choice: Choice<T>| {
        on_select(choice.value)
    })
    .placeholder(strings::EDITOR_CHOOSE)
    .width(Length::Fill)
    .into()
}

/// A small explanatory line under a row.
pub fn note<'a>(content: &'static str) -> Element<'a, Message> {
    text(content)
        .size(12)
        .style(crate::theme::secondary_text)
        .into()
}

/// `content` as one separate block of the form: padded, on the raised fill with an outline.
pub fn framed<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding([style::SPACE_SM, style::SPACE_MD])
        .width(Length::Fill)
        .style(style::form_row)
        .into()
}

/// A full-width line with `label` on the left and its checkbox at the far right.
pub fn check_line<'a>(
    label: &'static str,
    on: bool,
    on_toggle: impl Fn(bool) -> Message + 'a,
) -> Element<'a, Message> {
    row![
        text(label).width(Length::Fill),
        key_check(on).on_toggle(on_toggle)
    ]
    .spacing(LABEL_GAP)
    .align_y(Alignment::Center)
    .into()
}

/// A [`check_line`] with `notes` under it, as one framed block.
pub fn check_block<'a>(
    label: &'static str,
    notes: &[&'static str],
    on: bool,
    on_toggle: impl Fn(bool) -> Message + 'a,
) -> Element<'a, Message> {
    let mut block = column![check_line(label, on, on_toggle)].spacing(2);
    for line in notes {
        block = block.push(note(line));
    }
    framed(block)
}

/// What the tabs need to draw a field: the form (its values and each field's lock state) and
/// the errors to show.
pub struct FieldView<'f> {
    pub form: &'f SessionForm,
    /// Empty until the user first tries to save.
    pub errors: &'f [FormError],
}

impl FieldView<'_> {
    /// One labelled row. An editable field shows `control()`; a locked or fixed one shows
    /// `shown` as plain text with no way to edit it, like the settings screen, and a locked one
    /// adds the lock badge and note.
    pub fn row<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        shown: String,
        control: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        self.noted_row(field, label, shown, &[], control)
    }

    /// A [`Self::row`] with `notes` inside its block, under the line.
    pub fn noted_row<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        shown: String,
        notes: &[&'static str],
        control: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        let state = self.form.field_state(field);
        let control = if state == RowState::Editable {
            control()
        } else {
            text(shown).into()
        };
        let line = row![
            text(label).width(LABEL_WIDTH),
            container(control).width(Length::Fill)
        ]
        .spacing(LABEL_GAP);
        self.block(field, state, line, notes)
    }

    /// A row for an on/off setting: `label` on the left and the checkbox at the far right. A
    /// locked or fixed field shows `shown_on` instead of the box, and a `None` `on_toggle`
    /// leaves the box disabled.
    pub fn toggle_row<'a>(
        &self,
        field: FieldId,
        label: &'static str,
        notes: &[&'static str],
        shown_on: String,
        on: bool,
        on_toggle: Option<impl Fn(bool) -> Message + 'a>,
    ) -> Element<'a, Message> {
        let state = self.form.field_state(field);
        let line = row![text(label).width(Length::Fill)]
            .spacing(LABEL_GAP)
            .align_y(Alignment::Center);
        let line = if state == RowState::Editable {
            line.push(key_check(on).on_toggle_maybe(on_toggle))
        } else {
            line.push(text(shown_on))
        };
        self.block(field, state, line, notes)
    }

    /// The framed block of one field: its `line` (with the lock badge when an administrator
    /// locked it), the `notes`, the lock note and the field's error.
    fn block<'a>(
        &self,
        field: FieldId,
        state: RowState,
        mut line: Row<'a, Message>,
        notes: &[&'static str],
    ) -> Element<'a, Message> {
        if state == RowState::AdminLocked {
            line = line.push(text(strings::LOCKED_BADGE).style(text::warning));
        }
        let mut cell: Column<'a, Message> = column![line].spacing(2);
        for line in notes {
            cell = cell.push(note(line));
        }
        if state == RowState::AdminLocked {
            cell = cell.push(
                text(strings::LOCKED_BY_POLICY)
                    .size(12)
                    .style(crate::theme::secondary_text),
            );
        }
        if let Some(error) = self.errors.iter().find(|error| error.field == field) {
            cell = cell.push(
                text(strings::form_error(error.kind))
                    .size(12)
                    .style(text::danger),
            );
        }
        framed(cell)
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::renderer::Headless;
    use iced::advanced::widget::operation::focusable;
    use iced::advanced::widget::{Id, Operation};
    use iced::widget::{column, space};
    use iced::{Font, Pixels, Rectangle, Size, Theme};
    use iced_runtime::user_interface::{Cache, UserInterface};

    use super::*;
    use crate::dialogs::session_editor::form::FieldPolicy;

    const VIEW_WIDTH: f32 = 900.0;

    /// The bounds of the containers and focusable widgets of a laid-out view, in tree order.
    #[derive(Default)]
    struct Bounds {
        containers: Vec<Rectangle>,
        focusables: Vec<Rectangle>,
    }

    impl Operation for Bounds {
        fn container(&mut self, _: Option<&Id>, bounds: Rectangle) {
            self.containers.push(bounds);
        }

        fn focusable(
            &mut self,
            _: Option<&Id>,
            bounds: Rectangle,
            _: &mut dyn focusable::Focusable,
        ) {
            self.focusables.push(bounds);
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    impl Bounds {
        fn of(view: Element<'_, Message>) -> Self {
            // The software renderer finishes at once, so one poll is enough.
            let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
                Font::default(),
                Pixels(16.0),
                Some("tiny-skia"),
            ));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            let mut renderer = match creating.poll(&mut context) {
                std::task::Poll::Ready(renderer) => renderer.expect("the software renderer"),
                std::task::Poll::Pending => panic!("the software renderer waited on something"),
            };
            let mut ui: UserInterface<'_, Message, Theme, iced::Renderer> = UserInterface::build(
                view,
                Size::new(VIEW_WIDTH, 700.0),
                Cache::default(),
                &mut renderer,
            );
            let mut bounds = Self::default();
            ui.operate(&renderer, &mut bounds);
            bounds
        }

        /// The row blocks: the innermost containers as wide as the view (a column of rows is
        /// as wide too, but holds them).
        fn frames(&self) -> Vec<Rectangle> {
            let wide: Vec<Rectangle> = self
                .containers
                .iter()
                .copied()
                .filter(|bounds| bounds.width == VIEW_WIDTH)
                .collect();
            wide.iter()
                .copied()
                .filter(|outer| {
                    !wide.iter().any(|inner| {
                        inner != outer
                            && inner.y >= outer.y
                            && inner.y + inner.height <= outer.y + outer.height
                    })
                })
                .collect()
        }
    }

    fn form(policy: FieldPolicy) -> SessionForm {
        SessionForm::new_session(None, policy)
    }

    fn marker<'a>() -> Element<'a, Message> {
        container(space::horizontal()).height(10).into()
    }

    #[test]
    fn a_row_gives_its_label_the_label_width_and_the_control_the_rest() {
        let form = form(FieldPolicy::default());
        let fields = FieldView {
            form: &form,
            errors: &[],
        };

        let bounds = Bounds::of(fields.row(FieldId::Name, "Name", String::new(), marker));

        let frame = bounds.frames()[0];
        let control = bounds
            .containers
            .iter()
            .copied()
            .find(|inner| inner.x > frame.x + style::SPACE_MD)
            .expect("the control column");
        assert_eq!(
            control.x,
            frame.x + style::SPACE_MD + LABEL_WIDTH + LABEL_GAP
        );
        assert_eq!(
            control.x + control.width,
            frame.x + frame.width - style::SPACE_MD
        );
    }

    #[test]
    fn a_toggle_row_puts_the_box_at_the_far_right_of_its_block() {
        let form = form(FieldPolicy::default());
        let fields = FieldView {
            form: &form,
            errors: &[],
        };

        let bounds = Bounds::of(fields.toggle_row(
            FieldId::AgentForwarding,
            "Forward the SSH agent",
            &["A note"],
            String::new(),
            true,
            Some(|_| Message::Save),
        ));

        let frame = bounds.frames()[0];
        let [check] = bounds.focusables[..] else {
            panic!("one checkbox, found {:?}", bounds.focusables);
        };
        assert_eq!(
            check.x + check.width,
            frame.x + frame.width - style::SPACE_MD
        );
        assert!(check.y < frame.y + frame.height / 2.0, "above the note");
    }

    #[test]
    fn a_check_block_puts_the_box_at_the_far_right_of_its_block() {
        let bounds = Bounds::of(check_block("Compression", &["A note"], false, |_| {
            Message::Save
        }));

        let frame = bounds.frames()[0];
        let [check] = bounds.focusables[..] else {
            panic!("one checkbox");
        };
        assert_eq!(
            check.x + check.width,
            frame.x + frame.width - style::SPACE_MD
        );
    }

    #[test]
    fn a_locked_toggle_row_shows_no_checkbox_and_a_disabled_one_cannot_be_focused() {
        let locked = form(FieldPolicy::locking([FieldId::AgentForwarding]));
        let open = form(FieldPolicy::default());
        let checkboxes = |form: &SessionForm, on_toggle: Option<fn(bool) -> Message>| {
            let fields = FieldView { form, errors: &[] };
            Bounds::of(fields.toggle_row(
                FieldId::AgentForwarding,
                "Forward the SSH agent",
                &[],
                "On".to_owned(),
                true,
                on_toggle,
            ))
            .focusables
            .len()
        };

        assert_eq!(checkboxes(&locked, Some(|_| Message::Save)), 0);
        assert_eq!(checkboxes(&open, Some(|_| Message::Save)), 1);
        assert_eq!(checkboxes(&open, None), 0);
    }

    #[test]
    fn stacked_rows_are_separate_blocks_with_a_gap() {
        let form = form(FieldPolicy::default());
        let fields = FieldView {
            form: &form,
            errors: &[],
        };
        let stacked = column![
            fields.row(FieldId::Name, "Name", String::new(), marker),
            fields.row(FieldId::Host, "Host", String::new(), marker),
        ]
        .spacing(ROW_GAP);

        let frames = Bounds::of(stacked.into()).frames();

        let [first, second] = frames[..] else {
            panic!("two blocks, found {frames:?}");
        };
        assert_ne!(first, second);
        assert_eq!(second.y - (first.y + first.height), ROW_GAP);
    }

    #[test]
    fn a_note_stays_inside_the_block_of_its_row() {
        let form = form(FieldPolicy::default());
        let fields = FieldView {
            form: &form,
            errors: &[],
        };
        let stacked = column![
            fields.noted_row(FieldId::Name, "Name", String::new(), &["A note"], marker),
            fields.row(FieldId::Host, "Host", String::new(), marker),
        ]
        .spacing(ROW_GAP);

        let frames = Bounds::of(stacked.into()).frames();

        let [noted, plain] = frames[..] else {
            panic!("two blocks, found {frames:?}");
        };
        assert!(noted.height > plain.height);
    }
}
