//! The dialogs of the script `ui.*` calls (`confirm`, `select`, `choose`, `checklist`, `input`,
//! `form` and `secret`), drawn by the app as modal dialogs.
//!
//! # Two halves
//!
//! - [`GuiHost::ui`](super::host::GuiHost) sends each call to the UI thread as a
//!   [`HostCall::Ui`](super::host::HostCall) with a one-shot reply, and tells the UI thread when
//!   the call stops waiting ([`HostCall::UiWithdrawn`](super::host::HostCall)): the script was
//!   cancelled, its `timeout_ms` passed, or the RPC client went away. Dropping the host future
//!   is all that takes.
//! - [`ScriptPrompts`] is the UI state: the pending dialogs in arrival order, the first one
//!   shown through `dialogs::modal` in the window of its [`DialogOwner`] (the window holding the
//!   request's `tab`, else the one used last). A dialog whose reply is closed is removed.
//!
//! # Security
//!
//! A dialog must not be mistaken for one of the app's own. Its first line is a banner naming the
//! script, "Script <name> asks", from the run's trusted origin and never from the request (a
//! caller without a name gets "A script asks"); the request's title and message come below it
//! and are plain text with control and bidi characters removed. No dialog of the app has such a
//! banner, and no script dialog has the host key or vault wording of the app's own. Nothing is
//! answered on the user's behalf. A script cannot flood the screen: 4 open dialogs per run and
//! 16 in all, the next call fails `unavailable`.
//!
//! A secret (`ui.secret`, a `secret` form field) is typed into a field that is always masked,
//! with no Show toggle, held only by the dialog's draft (wiped as it changes and when the dialog
//! goes) and sent once in the answer, which the API keeps for the run and hands the script a
//! handle for. The dialog says so; no message of it prints the text.
//!
//! # Keyboard
//!
//! The contract of `dialogs` applies. Focus starts on the first input, or on the safest button;
//! Tab covers every control; Escape answers like Cancel; Enter presses only the focused button
//! and never accepts on its own (not even from a text field). Choosing and accepting is ignored
//! for [`ARMING_DELAY`] after a dialog first appears, so a key the user was typing elsewhere
//! cannot press anything.

mod draft;
pub(crate) mod field;
mod view;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::Element;
use transitus_script::api::{ApiError, CallOrigin, ErrorKind, RunKey, UiAnswer, UiPrompt};

use self::draft::Draft;
pub use self::draft::Edit;
pub(crate) use self::draft::{Entry, Standing};
use super::host::Answer;
use crate::dialogs::{self, home::DialogOwner};
use crate::strings;

/// Open dialogs one run may have.
pub const MAX_PER_ORIGIN: usize = 4;
/// Open dialogs in all.
pub const MAX_TOTAL: usize = 16;
/// How long after a dialog first appears choosing and accepting are ignored.
pub const ARMING_DELAY: Duration = Duration::from_millis(400);
/// Id of the control a dialog starts with focus on.
pub const FOCUS_ID: &str = "script-prompt-focus";

/// Identifies one call that waits for a dialog.
pub type PromptId = u64;

/// Where the dialogs get the time from, so the arming delay is testable.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

/// The real time.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// What a message of the dialog on screen asks for.
#[derive(Clone, Debug)]
pub enum Message {
    /// Yes, on a confirm.
    Yes,
    /// The button of a choose dialog with this value.
    Choose(String),
    /// The filter box of a selection.
    Filter(String),
    /// A row of a selection.
    Pick(String),
    /// Up (`false`) or down (`true`) in a selection.
    Step(bool),
    /// Option `index` of a checklist.
    Toggle(usize, bool),
    /// Select all or none of a checklist.
    CheckAll(bool),
    /// An edit of the input, or of field `index` of a form.
    Edit(usize, Edit),
    /// OK.
    Submit,
    /// Cancel, No, Escape.
    Cancel,
}

impl Message {
    /// Whether the message chooses or accepts, which is ignored while a dialog is new.
    fn needs_arming(&self) -> bool {
        match self {
            Self::Cancel | Self::Filter(_) => false,
            Self::Edit(_, edit) => !edit.is_typing(),
            _ => true,
        }
    }
}

/// What the owner of the queue has to do after a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Nothing,
    /// A new first dialog is on screen: focus [`FOCUS_ID`].
    Focus,
}

/// What the queue limits count per: the run, or for a caller without one its name.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Run(RunKey),
    Label(String),
}

impl Source {
    fn of(origin: &CallOrigin) -> Self {
        origin.run().map_or_else(
            || Self::Label(origin.label().to_owned()),
            |run| Self::Run(run.clone()),
        )
    }
}

/// One dialog that waits.
struct Item {
    id: PromptId,
    origin: CallOrigin,
    owner: DialogOwner,
    prompt: UiPrompt,
    draft: Draft,
    reply: Answer<UiAnswer>,
    /// When it first became the dialog on screen.
    shown_at: Option<Instant>,
}

impl Item {
    fn is_stale(&self) -> bool {
        self.reply.is_closed()
    }

    fn is_armed(&self, now: Instant) -> bool {
        self.shown_at
            .is_some_and(|shown| now.saturating_duration_since(shown) >= ARMING_DELAY)
    }
}

impl Drop for Item {
    fn drop(&mut self) {
        // A dialog going away unanswered is a dismissal, never a script left waiting.
        self.reply.send(Ok(UiAnswer::Dismissed));
    }
}

/// The pending dialogs, the first shown. See the module docs.
pub struct ScriptPrompts {
    items: VecDeque<Item>,
    clock: Arc<dyn Clock>,
}

impl Default for ScriptPrompts {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

impl ScriptPrompts {
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            items: VecDeque::new(),
            clock,
        }
    }

    /// Whether a dialog somebody waits for is open.
    pub fn has_prompt(&self) -> bool {
        self.front().is_some()
    }

    /// The dialogs somebody waits for.
    pub fn len(&self) -> usize {
        self.items.iter().filter(|item| !item.is_stale()).count()
    }

    /// Who the dialog on screen is for.
    pub fn dialog_owner(&self) -> Option<DialogOwner> {
        self.front().map(|item| item.owner)
    }

    fn front(&self) -> Option<&Item> {
        self.items.iter().find(|item| !item.is_stale())
    }

    /// Takes in a call. Past the limits the call fails at once.
    pub fn push(
        &mut self,
        id: PromptId,
        origin: CallOrigin,
        owner: DialogOwner,
        prompt: UiPrompt,
        reply: Answer<UiAnswer>,
    ) -> Outcome {
        self.prune();
        let source = Source::of(&origin);
        let of_origin = self
            .items
            .iter()
            .filter(|item| Source::of(&item.origin) == source)
            .count();
        if of_origin >= MAX_PER_ORIGIN || self.items.len() >= MAX_TOTAL {
            reply.send(Err(ApiError::new(
                ErrorKind::Unavailable,
                strings::SCRIPT_PROMPT_TOO_MANY,
            )));
            return Outcome::Nothing;
        }
        let before = self.front_id();
        self.items.push_back(Item {
            id,
            origin,
            owner,
            draft: Draft::of(&prompt),
            prompt,
            reply,
            shown_at: None,
        });
        self.settle(before)
    }

    /// The call `id` stopped waiting: its dialog goes.
    pub fn withdraw(&mut self, id: PromptId) -> Outcome {
        let before = self.front_id();
        self.items.retain(|item| item.id != id);
        self.settle(before)
    }

    /// Applies a message to the dialog on screen.
    pub fn update(&mut self, message: Message) -> Outcome {
        let before = self.front_id();
        self.prune();
        let now = self.clock.now();
        let Some(front) = self.items.iter_mut().find(|item| !item.is_stale()) else {
            return Outcome::Nothing;
        };
        if message.needs_arming() && !front.is_armed(now) {
            return self.settle(before);
        }
        let done = Self::apply(front, message);
        if let Some(answer) = done {
            front.reply.send(Ok(answer));
            let id = front.id;
            self.items.retain(|item| item.id != id);
        }
        self.settle(before)
    }

    /// Applies `message` to `item`; the answer when it ends the dialog.
    fn apply(item: &mut Item, message: Message) -> Option<UiAnswer> {
        let prompt = &item.prompt;
        match message {
            Message::Cancel => return Some(UiAnswer::Dismissed),
            Message::Yes if matches!(prompt, UiPrompt::Confirm(_)) => {
                return Some(UiAnswer::Confirm(true));
            }
            Message::Choose(value) => {
                if let UiPrompt::Choose(request) = prompt
                    && request.buttons.iter().any(|button| button.value == value)
                {
                    return Some(UiAnswer::Choose(value));
                }
            }
            Message::Submit => return item.draft.answer(prompt),
            Message::Filter(text) => item.draft.set_filter(prompt, text),
            Message::Pick(value) => item.draft.pick(prompt, &value),
            Message::Step(forward) => item.draft.step(prompt, forward),
            Message::Toggle(index, checked) => item.draft.toggle(prompt, index, checked),
            Message::CheckAll(checked) => item.draft.check_all(prompt, checked),
            Message::Edit(index, edit) => item.draft.edit(index, edit),
            Message::Yes => {}
        }
        None
    }

    /// Drops dialogs nobody waits for any more.
    fn prune(&mut self) {
        self.items.retain(|item| !item.is_stale());
    }

    fn front_id(&self) -> Option<PromptId> {
        self.front().map(|item| item.id)
    }

    /// Notes when the dialog on screen first appeared; `Focus` when it is not the one that was.
    fn settle(&mut self, before: Option<PromptId>) -> Outcome {
        self.prune();
        let now = self.clock.now();
        let Some(front) = self.items.front_mut() else {
            return Outcome::Nothing;
        };
        front.shown_at.get_or_insert(now);
        if Some(front.id) == before {
            Outcome::Nothing
        } else {
            Outcome::Focus
        }
    }

    /// The dialog on screen.
    pub fn view(&self) -> Option<Element<'_, Message>> {
        let front = self.front()?;
        Some(view::dialog(front, self.len() - 1))
    }

    /// Draws the dialog on screen over `base`; the caller picks the window
    /// ([`Self::dialog_owner`]).
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Element<'a, M> {
        match self.view() {
            Some(dialog) => dialogs::modal(base, dialog.map(wrap)),
            None => base,
        }
    }
}

/// A clock the tests move by hand.
#[cfg(test)]
pub struct ManualClock {
    start: Instant,
    elapsed: std::sync::Mutex<Duration>,
}

#[cfg(test)]
impl ManualClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            elapsed: std::sync::Mutex::new(Duration::ZERO),
        })
    }

    pub fn advance(&self, by: Duration) {
        *self.elapsed.lock().expect("lock") += by;
    }
}

#[cfg(test)]
impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.start + *self.elapsed.lock().expect("lock")
    }
}

#[cfg(test)]
impl ScriptPrompts {
    /// The banner of the dialog on screen.
    pub fn front_banner(&self) -> Option<String> {
        self.front().map(|item| view::banner_text(&item.origin))
    }
}
