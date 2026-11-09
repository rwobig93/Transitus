//! The properties window loads its data off the UI thread and still starts with the name field
//! focused, whichever of the window and the data arrives first.

use iced::Rectangle;
use iced::advanced::widget::operation::focusable::Focusable;
use iced::advanced::widget::operation::text_input::TextInput;
use iced::advanced::widget::{Id, Operation};

use super::*;
use crate::panels::focus_probe::Probe;

/// The text of every text field that has keyboard focus.
#[derive(Default)]
struct FocusedText {
    focused: Vec<Id>,
    texts: Vec<(Id, String)>,
}

impl FocusedText {
    fn focused_texts(&self) -> Vec<&str> {
        self.texts
            .iter()
            .filter(|(id, _)| self.focused.contains(id))
            .map(|(_, text)| text.as_str())
            .collect()
    }
}

impl Operation for FocusedText {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn focusable(&mut self, id: Option<&Id>, _: Rectangle, state: &mut dyn Focusable) {
        if let (Some(id), true) = (id, state.is_focused()) {
            self.focused.push(id.clone());
        }
    }

    fn text_input(&mut self, id: Option<&Id>, _: Rectangle, state: &mut dyn TextInput) {
        if let Some(id) = id {
            self.texts.push((id.clone(), state.text().to_owned()));
        }
    }
}

/// What the focused text fields of the properties window hold after the window is shown and the
/// data is loaded in `shown_first` order, with the name typed.
fn focused_texts(shown_first: bool) -> Vec<String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    let window = properties_windows(&app)[0];
    let loaded = app.session_editors.loaded_message(window);
    let shown = session_editor::Message::Shown;
    let send = |app: &mut App, message| app.update(Message::SessionProperties(window, message));
    let last = if shown_first {
        let _ = send(&mut app, shown);
        send(&mut app, loaded)
    } else {
        let _ = send(&mut app, loaded);
        send(&mut app, shown)
    };
    app.session_editors.type_name(window, "alpha");

    let mut probe = Probe::new(app.view(window));
    assert!(probe.apply(last) >= 1, "the focus operation ran");
    let mut focused = FocusedText::default();
    probe.operate(&mut focused);
    focused
        .focused_texts()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_properties_name_field_has_focus_after_the_load_in_either_order() {
    assert_eq!(focused_texts(true), ["alpha"], "the window first");
    assert_eq!(focused_texts(false), ["alpha"], "the data first");
}
