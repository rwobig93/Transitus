//! The folder picker: a modal list of "/ (Root)" and every folder by path, to choose where
//! something moves to. It knows nothing of what moves; the host builds it from the folders it
//! offers and acts on the [`Outcome`].
//!
//! - one row per place, the root first, then the folders in the order given; the place the
//!   items already are in is shown but cannot be picked
//! - a filter field appears when there are more than [`FILTER_FROM`] folders
//! - a click or Enter on a row picks it; the Move button (or Enter with nothing focused) chooses
//!   the picked place, Escape or Cancel leaves without choosing
//!
//! The keyboard contract is the one in [`super`]: focus starts on the filter field, or on Cancel
//! when there is none, and goes back to where it was on close.

use iced::advanced::widget::Id;
use iced::widget::{column, container, text};
use iced::{Element, Length, Task, widget};
use transitus_core::model::FolderId;

use super::{FocusRestore, ModalKeys};
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

const FILTER_ID: widget::Id = widget::Id::new("folder-picker-filter");
const CANCEL_ID: widget::Id = widget::Id::new("folder-picker-cancel");
/// More folders than this get a filter field.
const FILTER_FROM: usize = 15;
const DIALOG_WIDTH: f32 = 500.0;
const LIST_HEIGHT: f32 = 280.0;
const PADDING: f32 = 16.0;
const SPACING: f32 = 12.0;
const ROW_SPACING: f32 = 4.0;

#[derive(Clone, Debug)]
pub enum Message {
    Filter(String),
    /// A place was picked: `None` is the root.
    Pick(Option<FolderId>),
    /// The Move button, or Enter with a place picked.
    Confirm,
    Cancel,
    /// What had focus when the dialog opened (see [`FocusRestore`]).
    Remembered(Id),
}

/// How the dialog stands after a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Open,
    /// The place to move to: `None` is the root.
    Chosen(Option<FolderId>),
    Cancelled,
}

struct Choice {
    folder: Option<FolderId>,
    label: String,
    /// Where the items already are: shown, not pickable.
    here: bool,
}

/// The dialog's state.
pub struct FolderPicker {
    subject: String,
    choices: Vec<Choice>,
    filter: String,
    selected: Option<Option<FolderId>>,
    restore: FocusRestore,
}

impl FolderPicker {
    /// A picker asking `subject` (for example `Move "alpha" to`) over the root and
    /// `folders` (id and path), in that order. `here` is the place everything is in already, if
    /// they share one (`Some(None)` is the root).
    pub fn new(
        subject: &str,
        folders: &[(FolderId, String)],
        here: Option<Option<FolderId>>,
    ) -> Self {
        let top = std::iter::once((None, strings::FOLDER_ROOT.to_owned()));
        let choices = top
            .chain(folders.iter().map(|(id, path)| (Some(*id), path.clone())))
            .map(|(folder, label)| Choice {
                here: here == Some(folder),
                folder,
                label,
            })
            .collect();
        Self {
            subject: subject.to_owned(),
            choices,
            filter: String::new(),
            selected: None,
            restore: FocusRestore::default(),
        }
    }

    /// The task to run when the dialog opens: remember what has focus, then focus the first
    /// control.
    pub fn opening(&self) -> Task<Message> {
        let first = if self.shows_filter() {
            FILTER_ID
        } else {
            CANCEL_ID
        };
        FocusRestore::capture()
            .map(Message::Remembered)
            .chain(widget::operation::focus(first))
    }

    pub fn update(&mut self, message: Message) -> (Outcome, Task<Message>) {
        match message {
            Message::Filter(text) => self.filter = text,
            Message::Pick(folder) => {
                if self
                    .choices
                    .iter()
                    .any(|choice| choice.folder == folder && !choice.here)
                {
                    self.selected = Some(folder);
                }
            }
            Message::Confirm => {
                if let Some(folder) = self.selected {
                    return (Outcome::Chosen(folder), self.restore.restore());
                }
            }
            Message::Cancel => return (Outcome::Cancelled, self.restore.restore()),
            Message::Remembered(id) => self.restore.remember(id),
        }
        (Outcome::Open, Task::none())
    }

    fn shows_filter(&self) -> bool {
        self.choices.len() > FILTER_FROM + 1
    }

    fn shown(&self) -> impl Iterator<Item = &Choice> {
        let needle = self.filter.trim().to_lowercase();
        self.choices
            .iter()
            .filter(move |choice| choice.label.to_lowercase().contains(&needle))
    }

    fn keys(&self) -> ModalKeys<Message> {
        ModalKeys::new("folder-picker")
            .cancel(Message::Cancel)
            .default_action_maybe(self.selected.map(|_| Message::Confirm))
    }

    pub fn view(&self) -> Element<'_, Message> {
        let mut content = column![WindowHeader::new(self.subject.as_str())].spacing(SPACING);
        if self.shows_filter() {
            content = content.push(
                style::text_field(strings::FOLDER_PICKER_FILTER_PLACEHOLDER, &self.filter)
                    .id(FILTER_ID)
                    .on_input(Message::Filter),
            );
        }
        let rows: Vec<Element<'_, Message>> = self.shown().map(|c| self.choice_view(c)).collect();
        let list: Element<'_, Message> = if rows.is_empty() {
            text(strings::FOLDER_PICKER_NO_MATCHES).into()
        } else {
            column(rows).spacing(ROW_SPACING).width(Length::Fill).into()
        };
        content = content.push(container(style::scroll_form(list)).max_height(LIST_HEIGHT));
        content = content.push(
            ButtonRow::new()
                .push(
                    ButtonKind::Primary
                        .button(strings::FOLDER_PICKER_MOVE)
                        .on_press_maybe(self.selected.map(|_| Message::Confirm)),
                )
                .push(
                    ButtonKind::Secondary
                        .button(strings::FOLDER_PICKER_CANCEL)
                        .id(CANCEL_ID)
                        .on_press(Message::Cancel),
                ),
        );
        let dialog = container(content)
            .padding(PADDING)
            .width(DIALOG_WIDTH)
            .style(style::card);
        self.keys().wrap(dialog.into())
    }

    fn choice_view(&self, choice: &Choice) -> Element<'_, Message> {
        let picked = self.selected == Some(choice.folder);
        let label = if choice.here {
            format!("{}{}", choice.label, strings::FOLDER_PICKER_CURRENT)
        } else {
            choice.label.clone()
        };
        key_button(marked(text(label), picked, DEFAULT_TEXT_SIZE))
            .width(Length::Fill)
            .on_press_maybe((!choice.here).then_some(Message::Pick(choice.folder)))
            .style(
                if picked {
                    ButtonKind::Primary
                } else {
                    ButtonKind::Secondary
                }
                .style(),
            )
            .into()
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::*;
    use crate::dialogs::keys::harness::Ui;

    fn folders(names: &[&str]) -> Vec<(FolderId, String)> {
        names
            .iter()
            .map(|name| (FolderId::random(), (*name).to_owned()))
            .collect()
    }

    fn labels(picker: &FolderPicker) -> Vec<&str> {
        picker.shown().map(|c| c.label.as_str()).collect()
    }

    #[test]
    fn the_root_comes_first_then_every_folder_by_path() {
        let list = folders(&["/Lab", "/Lab/Core", "/Other"]);

        let picker = FolderPicker::new("Move", &list, None);

        assert_eq!(labels(&picker), ["/ (Root)", "/Lab", "/Lab/Core", "/Other"]);
        assert!(!picker.shows_filter(), "a short list needs no filter");
    }

    #[test]
    fn picking_a_place_then_confirming_chooses_it() {
        let list = folders(&["Lab", "Other"]);
        let mut picker = FolderPicker::new("Move", &list, None);

        let (outcome, _) = picker.update(Message::Confirm);
        assert_eq!(outcome, Outcome::Open, "nothing is picked yet");

        let _ = picker.update(Message::Pick(Some(list[1].0)));
        let (outcome, _) = picker.update(Message::Confirm);

        assert_eq!(outcome, Outcome::Chosen(Some(list[1].0)));
    }

    #[test]
    fn the_root_can_be_chosen() {
        let mut picker = FolderPicker::new("Move", &folders(&["Lab"]), None);
        let _ = picker.update(Message::Pick(None));

        let (outcome, _) = picker.update(Message::Confirm);

        assert_eq!(outcome, Outcome::Chosen(None));
    }

    #[test]
    fn the_current_location_cannot_be_picked() {
        let list = folders(&["Lab", "Other"]);
        let mut picker = FolderPicker::new("Move", &list, Some(Some(list[0].0)));
        let _ = picker.update(Message::Pick(Some(list[0].0)));

        let (outcome, _) = picker.update(Message::Confirm);

        assert_eq!(outcome, Outcome::Open, "still nothing picked");
        let here: Vec<bool> = picker.choices.iter().map(|c| c.here).collect();
        assert_eq!(here, [false, true, false]);
    }

    #[test]
    fn the_root_is_the_current_location_when_the_items_are_there() {
        let picker = FolderPicker::new("Move", &folders(&["Lab"]), Some(None));

        assert!(picker.choices[0].here);
        assert!(!picker.choices[1].here);
    }

    #[test]
    fn a_long_list_gets_a_filter_that_keeps_matching_paths() {
        let names: Vec<String> = (0..16).map(|i| format!("/Site {i:02}/Rack")).collect();
        let list = folders(&names.iter().map(String::as_str).collect::<Vec<_>>());
        let mut picker = FolderPicker::new("Move", &list, None);
        assert!(picker.shows_filter());

        let _ = picker.update(Message::Filter(" site 07".to_owned()));
        assert_eq!(labels(&picker), ["/Site 07/Rack"]);

        let _ = picker.update(Message::Filter("nothing like it".to_owned()));
        assert!(labels(&picker).is_empty());
    }

    #[test]
    fn cancel_leaves_without_a_choice() {
        let list = folders(&["Lab"]);
        let mut picker = FolderPicker::new("Move", &list, None);
        let _ = picker.update(Message::Pick(Some(list[0].0)));

        let (outcome, _) = picker.update(Message::Cancel);

        assert_eq!(outcome, Outcome::Cancelled);
    }

    #[test]
    fn escape_cancels_and_enter_chooses_only_once_something_is_picked() {
        let list = folders(&["Lab"]);
        let mut picker = FolderPicker::new("Move", &list, None);

        let mut ui = Ui::new(picker.view());
        let messages = ui.tap(Named::Escape);
        assert!(
            matches!(messages.as_slice(), [Message::Cancel]),
            "{messages:?}"
        );
        drop(ui);

        let mut ui = Ui::new(picker.view());
        assert!(ui.tap(Named::Enter).is_empty(), "nothing to choose yet");
        drop(ui);

        let _ = picker.update(Message::Pick(Some(list[0].0)));
        let mut ui = Ui::new(picker.view());
        let messages = ui.tap(Named::Enter);
        assert!(
            matches!(messages.as_slice(), [Message::Confirm]),
            "{messages:?}"
        );
    }

    #[test]
    fn the_subject_is_the_window_title() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        let picker = FolderPicker::new("Move", &folders(&["Lab"]), None);

        assert_eq!(
            collect::<Part, _>(picker.view()),
            [Part::WindowTitle("Move".to_owned())]
        );
    }

    #[test]
    fn opening_focuses_the_cancel_button_or_the_filter() {
        let short = FolderPicker::new("Move", &folders(&["Lab"]), None);
        let mut ui = Ui::new(short.view());
        ui.focus(CANCEL_ID);
        assert_eq!(
            ui.focused(),
            Some(Ui::<Message>::named("folder-picker-cancel"))
        );

        let names: Vec<String> = (0..16).map(|i| format!("F{i}")).collect();
        let long = FolderPicker::new(
            "Move",
            &folders(&names.iter().map(String::as_str).collect::<Vec<_>>()),
            None,
        );
        let mut ui = Ui::new(long.view());
        ui.focus(FILTER_ID);
        assert_eq!(
            ui.focused(),
            Some(Ui::<Message>::named("folder-picker-filter"))
        );
    }
}
