//! What a call into a session integration asks the app to run.

use iced::Task;

use super::Message;

/// What the app has to run after a call into a session integration (terminal, RDP, VNC, file
/// manager): the integration's own task, a task of the windows (a tab opened in its own window
/// in Session-list mode), and the notices to show (what could not be opened or restored).
#[must_use]
pub struct Effects<M> {
    pub task: Task<M>,
    pub windows: Task<Message>,
    pub notices: Vec<String>,
}

impl<M> Effects<M> {
    pub fn new(task: Task<M>, windows: Task<Message>) -> Self {
        Self {
            task,
            windows,
            notices: Vec::new(),
        }
    }

    pub fn none() -> Self {
        Self::task(Task::none())
    }

    pub fn task(task: Task<M>) -> Self {
        Self::new(task, Task::none())
    }

    /// These effects and `other`'s, both run.
    pub fn and(mut self, other: Self) -> Self
    where
        M: Send + 'static,
    {
        self.notices.extend(other.notices);
        Self {
            task: Task::batch([self.task, other.task]),
            windows: Task::batch([self.windows, other.windows]),
            notices: self.notices,
        }
    }

    pub fn with_notice(mut self, notice: String) -> Self {
        self.notices.push(notice);
        self
    }
}
