//! The text a view shows, to check what a question or a panel says.

use iced::advanced::widget::{Id, Operation};
use iced::{Element, Rectangle};

use super::focus_probe::Probe;

struct Texts(Vec<String>);

impl Operation for Texts {
    fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
        self.0.push(text.to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

/// Every text `view` shows, in order.
pub fn texts<M>(view: Element<'_, M>) -> Vec<String> {
    let mut texts = Texts(Vec::new());
    Probe::new(view).operate(&mut texts);
    texts.0
}
