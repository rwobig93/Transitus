//! The windows of the Scripts drawer: the properties of one script, the result of one run and the
//! settings of several scripts at once.
//!
//! [`ScriptWindows`] is the owner the app keeps, one state per
//! [`WindowRole::ScriptProperties`](crate::windows::WindowRole) or
//! [`WindowRole::ScriptRun`](crate::windows::WindowRole) or
//! [`WindowRole::ScriptBulk`](crate::windows::WindowRole) window. A script, a run or the bulk
//! editor has at most one window: asking again brings it forward (`windows_for`, `show`).
//!
//! A properties window shows a snapshot taken when it opened; a run window keeps only the run's
//! id and reads the live record from the [`ScriptsPanel`], so its output and state keep
//! updating while it is open.

use std::collections::HashMap;

use iced::widget::space;
use iced::{Element, Task, window};

use self::bulk::BulkWindow;
use self::properties::PropertiesWindow;
use self::run::RunWindow;
use super::panel::{RunId, ScriptsPanel};
use crate::dialogs::popup::{Popup, PopupButton};
use crate::strings;

pub mod bulk;
pub mod draft;
pub mod failures;
pub mod param_header;
pub mod properties;
pub mod run;
pub mod schedule;
pub mod secrets;
mod text;

/// What a window shows, which is what makes a second request for it reuse the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// The library script of this name (a built-in one with its `builtin:` prefix).
    Script(String),
    Run(RunId),
    /// The window that edits several scripts at once.
    Bulk,
}

/// A message of one script window.
#[derive(Clone, Debug)]
pub enum Message {
    Properties(properties::Message),
    Run(run::Message),
    Bulk(bulk::Message),
}

/// What one window's update did.
pub struct Update<M> {
    pub task: Task<M>,
    /// The window should close.
    pub closed: bool,
    /// A properties window saved the user's choices for its script or recorded the consent to
    /// its risky grants: what the Scripts panel read of the script settings or consents is out
    /// of date.
    pub settings_saved: bool,
}

impl<M: 'static> Update<M> {
    /// Nothing happens.
    pub fn none() -> Self {
        Self::task(Task::none())
    }

    /// `task` runs and the window stays.
    pub fn task(task: Task<M>) -> Self {
        Self {
            task,
            closed: false,
            settings_saved: false,
        }
    }

    /// The window closes.
    pub fn close() -> Self {
        Self {
            closed: true,
            ..Self::none()
        }
    }

    fn map<N: Send + 'static>(self, wrap: impl Fn(M) -> N + Send + 'static) -> Update<N>
    where
        M: Send,
    {
        Update {
            task: self.task.map(wrap),
            closed: self.closed,
            settings_saved: self.settings_saved,
        }
    }
}

/// The question before a window drops unsaved changes, as a popup of kind `scope`. Keeping them
/// is the safe answer: focused first and what Enter and Escape do.
fn discard_question<'a, M: Clone + 'a>(
    scope: &'static str,
    keep_editing: M,
    discard: M,
) -> Popup<'a, M> {
    Popup::new(scope, strings::EDITOR_DISCARD_TITLE, keep_editing.clone())
        .text(strings::EDITOR_DISCARD_PROMPT)
        .button(PopupButton::new(strings::EDITOR_KEEP_EDITING, keep_editing).safe())
        .button(PopupButton::new(strings::EDITOR_DISCARD, discard).danger())
}

/// One open script window.
pub enum ScriptWindow {
    Properties(Box<PropertiesWindow>),
    Run(Box<RunWindow>),
    Bulk(Box<BulkWindow>),
}

impl ScriptWindow {
    fn subject(&self) -> Subject {
        match self {
            Self::Properties(window) => Subject::Script(window.script().to_owned()),
            Self::Run(window) => Subject::Run(window.id()),
            Self::Bulk(_) => Subject::Bulk,
        }
    }

    fn is_dirty(&self) -> bool {
        match self {
            Self::Properties(window) => window.is_dirty(),
            Self::Run(_) => false,
            Self::Bulk(window) => window.is_dirty(),
        }
    }
}

/// The script windows, one state per window.
#[derive(Default)]
pub struct ScriptWindows {
    open: HashMap<window::Id, ScriptWindow>,
}

impl ScriptWindows {
    /// Starts showing `shown` in `window`.
    pub fn open(&mut self, window: window::Id, shown: ScriptWindow) {
        self.open.insert(window, shown);
    }

    /// The windows showing `subject`.
    pub fn windows_for<'a>(
        &'a self,
        subject: &'a Subject,
    ) -> impl Iterator<Item = window::Id> + 'a {
        self.open
            .iter()
            .filter(move |(_, shown)| shown.subject() == *subject)
            .map(|(&window, _)| window)
    }

    /// Shows `shown` in `window`, which already shows the same subject: a properties window
    /// takes the newer snapshot, a run window reads the live record anyway.
    pub fn show(&mut self, window: window::Id, shown: ScriptWindow) {
        match (self.open.get_mut(&window), shown) {
            (Some(ScriptWindow::Properties(old)), ScriptWindow::Properties(new)) => {
                old.refresh(*new);
            }
            (Some(ScriptWindow::Run(_)), ScriptWindow::Run(_)) => {}
            (Some(ScriptWindow::Bulk(old)), ScriptWindow::Bulk(new)) => old.refresh(*new),
            (_, shown) => self.open(window, shown),
        }
    }

    pub fn update(&mut self, window: window::Id, message: Message) -> Update<Message> {
        match (self.open.get_mut(&window), message) {
            (Some(ScriptWindow::Properties(shown)), Message::Properties(message)) => {
                shown.update(message).map(Message::Properties)
            }
            (Some(ScriptWindow::Run(shown)), Message::Run(message)) => {
                shown.update(message).map(Message::Run)
            }
            (Some(ScriptWindow::Bulk(shown)), Message::Bulk(message)) => {
                shown.update(message).map(Message::Bulk)
            }
            _ => Update::none(),
        }
    }

    /// The content of `window`; empty for a window that shows nothing (closing).
    pub fn view(&self, window: window::Id) -> Element<'_, Message> {
        match self.open.get(&window) {
            Some(ScriptWindow::Properties(shown)) => shown.view().map(Message::Properties),
            Some(ScriptWindow::Run(shown)) => shown.view().map(Message::Run),
            Some(ScriptWindow::Bulk(shown)) => shown.view().map(Message::Bulk),
            None => space().into(),
        }
    }

    /// The title of `window`.
    pub fn title(&self, window: window::Id) -> String {
        match self.open.get(&window) {
            Some(ScriptWindow::Properties(shown)) => shown.title(),
            Some(ScriptWindow::Run(shown)) => shown.title(),
            Some(ScriptWindow::Bulk(shown)) => shown.title(),
            None => strings::secondary_window_title(None),
        }
    }

    /// Reads every open run's record from `panel`, so the run windows show its latest state.
    pub fn sync_runs(&mut self, panel: &ScriptsPanel) {
        for shown in self.open.values_mut() {
            if let ScriptWindow::Run(window) = shown {
                window.sync(panel);
            }
        }
    }

    /// Whether a run window is open, which shows a clock that must keep moving.
    pub fn has_run_windows(&self) -> bool {
        self.open
            .values()
            .any(|shown| matches!(shown, ScriptWindow::Run(_)))
    }

    /// How many windows hold changes that are not saved.
    pub fn dirty_count(&self) -> usize {
        self.open.values().filter(|shown| shown.is_dirty()).count()
    }

    /// Drops the windows `is_open` says are gone.
    pub fn retain_open(&mut self, is_open: impl Fn(window::Id) -> bool) {
        self.open.retain(|&window, _| is_open(window));
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use transitus_script::api::EngineId;

    use super::*;
    use crate::automation::caps::ScriptCaps;
    use crate::automation::panel::{Location, ScriptDetails};
    use crate::dialogs::keys::harness::Ui;

    fn details(name: &str) -> ScriptDetails {
        ScriptDetails {
            display_name: name.to_owned(),
            path: std::path::PathBuf::from(name),
            location: Location::Library,
            engine: EngineId::Lua,
            caps: ScriptCaps::pending().details(),
        }
    }

    fn properties(name: &str) -> ScriptWindow {
        ScriptWindow::Properties(Box::new(PropertiesWindow::new(
            name.to_owned(),
            details(name),
        )))
    }

    #[test]
    fn a_window_is_found_by_its_script_or_its_run() {
        let mut windows = ScriptWindows::default();
        let (script, run) = (window::Id::unique(), window::Id::unique());
        windows.open(script, properties("a.lua"));
        windows.open(run, ScriptWindow::Run(Box::new(RunWindow::new(RunId(4)))));

        let by = |windows: &ScriptWindows, subject: Subject| {
            windows.windows_for(&subject).collect::<Vec<_>>()
        };
        assert_eq!(by(&windows, Subject::Script("a.lua".to_owned())), [script]);
        assert_eq!(by(&windows, Subject::Run(RunId(4))), [run]);
        assert!(by(&windows, Subject::Script("b.lua".to_owned())).is_empty());
        assert!(by(&windows, Subject::Run(RunId(5))).is_empty());

        windows.retain_open(|id| id == run);
        assert!(by(&windows, Subject::Script("a.lua".to_owned())).is_empty());
        assert_eq!(windows.title(script), strings::secondary_window_title(None));
    }

    #[test]
    fn only_a_run_window_counts_as_showing_a_clock() {
        let mut windows = ScriptWindows::default();
        windows.open(window::Id::unique(), properties("a.lua"));
        assert!(!windows.has_run_windows());

        let run = window::Id::unique();
        windows.open(run, ScriptWindow::Run(Box::new(RunWindow::new(RunId(4)))));
        assert!(windows.has_run_windows());

        windows.retain_open(|id| id != run);
        assert!(!windows.has_run_windows());
    }

    #[test]
    fn showing_a_script_again_takes_the_newer_snapshot() {
        let mut windows = ScriptWindows::default();
        let window = window::Id::unique();
        windows.open(window, properties("a.lua"));
        let mut newer = details("a.lua");
        newer.display_name = "renamed".to_owned();
        windows.show(
            window,
            ScriptWindow::Properties(Box::new(PropertiesWindow::new("a.lua".to_owned(), newer))),
        );
        assert_eq!(
            windows.title(window),
            strings::script_properties_title("renamed")
        );
    }

    #[test]
    fn escape_and_close_end_either_window_and_a_stray_message_does_nothing() {
        let mut windows = ScriptWindows::default();
        let (script, run) = (window::Id::unique(), window::Id::unique());
        windows.open(script, properties("a.lua"));
        windows.open(run, ScriptWindow::Run(Box::new(RunWindow::new(RunId(4)))));

        let closes = |windows: &mut ScriptWindows, id, message| windows.update(id, message).closed;
        let cancel = Message::Properties(properties::Message::Cancel);
        let close = Message::Run(run::Message::Close);
        assert!(closes(&mut windows, script, cancel.clone()));
        assert!(closes(&mut windows, run, close.clone()));
        assert!(
            !closes(&mut windows, run, cancel),
            "a message for the other kind"
        );
        assert!(
            !closes(&mut windows, window::Id::unique(), close),
            "an unknown window"
        );

        for (id, expected) in [(script, "Properties(Cancel)"), (run, "Run(Cancel)")] {
            let mut ui = Ui::new(windows.view(id));
            assert_eq!(
                format!("{:?}", ui.tap(Named::Escape)),
                format!("[{expected}]")
            );
        }
    }
}
