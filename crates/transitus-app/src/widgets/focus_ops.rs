//! Focus operations iced does not wrap as a `Task`.

use iced::Task;
use iced::advanced::widget::operation::focusable;

/// Takes keyboard focus away from every focusable widget, so keys go to whatever handles
/// them without a focused widget (the workspace's terminal) and not to a stale text field.
pub fn unfocus_all<M: Send + 'static>() -> Task<M> {
    iced::advanced::widget::operate(focusable::unfocus())
}
