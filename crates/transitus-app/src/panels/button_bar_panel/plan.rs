//! The tab a click acts on and the plan of a send: what is left to write, to whom, and why a
//! step stopped.

use super::*;

/// The tab a click acts on, pushed by the app whenever tabs or connections change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSession {
    pub tab: TabId,
    pub focus: FocusKind,
    /// The saved session, `None` for a quick connect.
    pub session: Option<SessionId>,
    /// A VNC tab that is view-only counts as connected: the write says why it is refused.
    pub connected: bool,
    /// What built-in variables resolve against (its clock is set at click time).
    pub context: SessionContext,
}

impl ActiveSession {
    /// The tab the user is working in: the active tab of the window that has focus, else of the
    /// window used most recently, whatever it shows.
    pub fn follow(windows: &WindowModes, sessions: &Sessions) -> Option<Self> {
        SendTabs::new(windows, sessions).session(Self::follow_tab(windows)?)
    }

    pub(super) fn follow_tab(windows: &WindowModes) -> Option<TabId> {
        windows
            .registry()
            .recent_first()
            .into_iter()
            .filter_map(|window| windows.workspace(window))
            .find_map(|workspace| workspace.active_tab())
            .map(|tab| tab.id())
    }

    /// The session behind `tab`, or `None` when the tab is not a session tab.
    pub fn from_sessions(tab: TabId, sessions: &Sessions) -> Option<Self> {
        let spec = sessions.spec(tab)?;
        let (host, port) = match spec.host_port() {
            Some((host, port)) => (Some(host.to_owned()), Some(port)),
            None => (None, None),
        };
        Some(Self {
            tab,
            focus: FocusKind::of_protocol(spec.protocol()),
            session: match spec.key {
                SessionKey::Saved(id) => Some(id),
                SessionKey::Quick(_) => None,
            },
            connected: sessions.is_connected(tab),
            context: SessionContext {
                session: spec.title.clone(),
                host,
                port,
                user: spec.username().map(str::to_owned),
                now: DateTime::now(),
            },
        })
    }

    /// The session of VNC tab `tab`, connected from the saved session `session` if any.
    pub fn from_vnc(tab: &Tab, vnc: &VncTab, session: Option<SessionId>) -> Self {
        let (host, port) = vnc.host_port();
        Self {
            tab: tab.id(),
            focus: FocusKind::Vnc,
            session,
            connected: vnc.refusal() != Some(Refusal::NotConnected),
            context: SessionContext {
                session: tab.title().to_owned(),
                host: Some(host.to_owned()),
                port: Some(port),
                user: None,
                now: DateTime::now(),
            },
        }
    }
}

/// A string being sent: what is left to write after any pauses. Its `Debug` leaves out the
/// prompt answers, which may be sensitive.
#[derive(Clone)]
pub struct SendPlan {
    pub(super) tab: TabId,
    pub(super) kind: TabKind,
    pub(super) context: SessionContext,
    pub(super) answers: PromptAnswers,
    pub(super) text: EscapedString,
    /// Index of the next chunk (see [`EscapedString::chunks`]).
    pub(super) next: usize,
    /// Set once the user was asked to unlock the vault for this plan: a vault that is locked
    /// again after that fails the send instead of asking a second time.
    pub(super) asked_unlock: bool,
    /// Who sends: a click, or the automation API, which is never asked anything.
    pub(super) reader: Reader,
    /// The linked credentials read for chunk `next`, kept only until it is written.
    pub(super) links: Option<Arc<ChunkLinks>>,
}

impl SendPlan {
    /// A send of `text` to `session`, written as `kind`, every prompt at its default and the
    /// clock read now.
    pub(super) fn new(session: &ActiveSession, kind: TabKind, text: EscapedString) -> Self {
        let mut context = session.context.clone();
        context.now = DateTime::now();
        Self {
            tab: session.tab,
            kind,
            context,
            answers: PromptAnswers::defaults(&text.prompts()),
            text,
            next: 0,
            asked_unlock: false,
            reader: Reader::Attended,
            links: None,
        }
    }

    /// The plan going on at chunk `next` with nothing read for it yet.
    pub(super) fn at(&self, next: usize) -> Self {
        Self {
            next,
            links: None,
            ..self.clone()
        }
    }

    /// The plan with the prompts `given` answers set, no dialog involved. A label the string
    /// does not ask is refused; a prompt left out keeps its default only when `given` allows
    /// it. No `given` is no answers and no defaults.
    pub(super) fn scripted(mut self, given: Option<&ButtonAnswers>) -> Result<Self, InvokeError> {
        let none = ButtonAnswers::default();
        let given = given.unwrap_or(&none);
        let prompts = self.text.prompts();
        if let Some(label) = given
            .labels()
            .find(|label| prompts.iter().all(|prompt| prompt.label != *label))
        {
            return Err(InvokeError::UnknownAnswer(label.to_owned()));
        }
        let unanswered: Vec<String> = prompts
            .iter()
            .filter(|prompt| given.get(&prompt.label).is_none())
            .map(|prompt| prompt.label.clone())
            .collect();
        if !unanswered.is_empty() && !given.use_defaults() {
            return Err(InvokeError::MissingAnswers(unanswered));
        }
        for prompt in &prompts {
            if let Some(value) = given.get(&prompt.label) {
                self.answers.set(&prompt.label, value);
            }
        }
        Ok(self)
    }
}

#[cfg(test)]
impl SendPlan {
    /// `text` to `session` as it resumes after the delay before chunk `next`.
    pub fn resuming(session: &ActiveSession, text: &str, next: usize) -> Self {
        let text = EscapedString::parse(text).expect("parses");
        let kind = session.focus.text_kind().expect("a tab that takes text");
        Self {
            next,
            ..Self::new(session, kind, text)
        }
    }
}

impl std::fmt::Debug for SendPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendPlan")
            .field("tab", &self.tab)
            .field("text", &self.text)
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

/// Why a send step stopped.
pub(super) enum SendError {
    /// The notice to show.
    Failed(String),
    /// The vault is locked: the plan, set to resume at the chunk that needs it (the chunks
    /// before it were already written), can go on once the vault is unlocked.
    VaultLocked(Box<SendPlan>),
    /// The chunk the plan resumes at reads linked credentials: it goes on once the future has
    /// read them off the UI thread ([`ButtonBarPanel::after_fetch`]).
    Fetch(Box<SendPlan>, BoxFuture<'static, ChunkLinks>),
}

impl SendError {
    /// The notice for a caller that does not ask to unlock; a fetch is never one.
    pub(super) fn into_notice(self) -> String {
        match self {
            Self::Failed(notice) => notice,
            Self::VaultLocked(_) | Self::Fetch(..) => strings::BUTTON_BARS_VAULT_LOCKED.to_owned(),
        }
    }
}

/// One string going to several sessions: a plan per connected target, resolved against that
/// target's own session.
#[derive(Debug)]
pub struct GroupSend {
    pub(super) plans: Vec<SendPlan>,
    /// The names of the targets that were skipped for not being connected.
    pub(super) not_connected: Vec<String>,
    /// The names of the targets that were skipped for taking no text.
    pub(super) no_text: Vec<String>,
}

impl GroupSend {
    /// The sends to `targets`; `no_text` names the tabs of the group that take none, which
    /// the notice reports.
    pub fn plan(text: &EscapedString, targets: &[ActiveSession], no_text: Vec<String>) -> Self {
        let mut send = Self {
            plans: Vec::new(),
            not_connected: Vec::new(),
            no_text,
        };
        for target in targets {
            match target.text_kind() {
                Ok(kind) => send.plans.push(SendPlan::new(target, kind, text.clone())),
                Err(Reason::NotConnected) => {
                    send.not_connected.push(target.context.session.clone());
                }
                Err(_) => send.no_text.push(target.context.session.clone()),
            }
        }
        send
    }

    /// Whether the send reaches more sessions than the send panel lets through unasked.
    pub(super) fn needs_confirmation(&self, prefs: &BroadcastPrefs) -> bool {
        prefs.needs_confirmation(self.plans.len())
    }

    /// How many of the sessions are VNC or RDP tabs.
    pub(super) fn desktops(&self) -> usize {
        self.plans
            .iter()
            .filter(|plan| plan.kind != TabKind::Terminal)
            .count()
    }

    /// Whether the click is worth a notice: a single connected target needs none.
    pub(super) fn is_reported(&self) -> bool {
        self.plans.len() != 1 || !self.not_connected.is_empty() || !self.no_text.is_empty()
    }
}

/// What one send step did: the task that carries the rest after a delay, and how many characters
/// had no key on a VNC tab.
pub(super) struct Written {
    pub(super) task: Task<Message>,
    pub(super) skipped: usize,
}

/// Why [`ButtonBarPanel::invoke`] did not run the button.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvokeError {
    NoSuchBar,
    NoSuchButton,
    NoSuchTab,
    /// The tab cannot take the button.
    Refused(Reason),
    /// Prompts of the button the call neither answered nor left to their defaults, by label.
    MissingAnswers(Vec<String>),
    /// The call answered a label the button does not ask.
    UnknownAnswer(String),
    /// The string types a vault entry the caller has no grant for.
    VaultDenied,
    /// The string types a vault entry whose allowed scripts do not name the caller's script, or
    /// whose list cannot be read.
    EntryScripts(ApiError),
    Failed(String),
}
