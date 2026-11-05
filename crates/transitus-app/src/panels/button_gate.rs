//! Which button bar buttons the tab the bar acts on can take, and why when it cannot.
//!
//! The bar acts on the visible focused tab of any kind. A text button needs a connected
//! terminal, local shell, VNC or RDP tab. A script button is refused only when the script acts on its
//! own tab (see [`ScriptTabNeeds`]) and the focused tab cannot serve it; a script that needs no
//! tab, may use any tab or whose needs are unknown is never refused here, since a run still
//! reports what it cannot do. [`ButtonGate`] is the one rule behind the greyed-out buttons, a
//! click and the automation API's `button_bars.invoke`.

use transitus_core::button_bar::{ButtonAction, ScriptHookId};
use transitus_core::model::SessionId;
use transitus_core::variables::{DateTime, SessionContext};

use super::button_bar_panel::ActiveSession;
use super::send_sink::{SendTabs, TabKind};
use crate::automation::tab_needs::{ScriptTabNeeds, TabNeeds};
use crate::rdp_session::tab::RdpTab;
use crate::session::status_bar::Protocol;
use crate::window_modes::WindowModes;
use crate::workspace::{Content, Tab};

/// What the tab the bar acts on is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FocusKind {
    /// SSH, Telnet and serial: bytes.
    Terminal,
    /// The user's shell on this computer: bytes, but scripts need `tabs:local` to act on it.
    LocalShell,
    /// A VNC desktop: key events.
    Vnc,
    /// An RDP desktop: input events, but no script commands.
    Rdp,
    /// A file manager.
    Files,
    /// A tab that is not a session.
    Other,
}

impl FocusKind {
    /// How text is written to a tab of this kind, `None` for a kind that takes none.
    pub fn text_kind(self) -> Option<TabKind> {
        match self {
            Self::Terminal | Self::LocalShell => Some(TabKind::Terminal),
            Self::Vnc => Some(TabKind::Vnc),
            Self::Rdp => Some(TabKind::Rdp),
            Self::Files | Self::Other => None,
        }
    }

    /// The kind of a terminal session of `protocol`.
    pub fn of_protocol(protocol: Protocol) -> Self {
        match protocol {
            Protocol::LocalShell => Self::LocalShell,
            Protocol::Ssh | Protocol::Telnet | Protocol::Serial | Protocol::Ftp => Self::Terminal,
        }
    }

    /// The kind of a tab that is no terminal session and no VNC desktop.
    fn of_content(content: &Content) -> Self {
        match content {
            Content::RemoteDisplay(_) => Self::Rdp,
            Content::Files(_) => Self::Files,
            Content::Terminal(_) | Content::Placeholder { .. } => Self::Other,
        }
    }
}

/// Why a button cannot act on the focused tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// No tab is open.
    NoTab,
    NotConnected,
    Rdp,
    Files,
    Other,
    /// A script that acts on its own tab lacks `tabs:local` for a local shell.
    LocalShell,
    /// The chosen group has no open session.
    GroupNotOpen,
    /// The chosen group has open tabs, none of which takes text.
    GroupTakesNoText,
}

/// What a click on a group reaches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupReach {
    /// Open sessions of the group that take text.
    pub takes: usize,
    /// Open tabs of the group that take none.
    pub skipped: usize,
}

impl ActiveSession {
    /// The tab `tab` as the bar's target, for a tab that is no terminal session and no desktop
    /// with its own state; `session` is the saved session it was connected from.
    pub fn of_tab(tab: &Tab, session: Option<SessionId>) -> Self {
        Self {
            tab: tab.id(),
            focus: FocusKind::of_content(tab.content()),
            session,
            connected: false,
            context: SessionContext {
                session: tab.title().to_owned(),
                host: None,
                port: None,
                user: None,
                now: DateTime::now(),
            },
        }
    }

    /// The RDP tab `tab` as the bar's target; connected while it takes typed input.
    pub fn from_rdp(tab: &Tab, rdp: &RdpTab, session: Option<SessionId>) -> Self {
        Self {
            connected: rdp.refusal().is_none(),
            ..Self::of_tab(tab, session)
        }
    }

    /// How text is written to the tab, or why it cannot be now.
    pub fn text_kind(&self) -> Result<TabKind, Reason> {
        let kind = self.focus.text_kind().ok_or(match self.focus {
            FocusKind::Files => Reason::Files,
            _ => Reason::Other,
        })?;
        if self.connected {
            Ok(kind)
        } else {
            Err(Reason::NotConnected)
        }
    }
}

/// The rule that decides whether a button can act now.
pub struct ButtonGate<'a> {
    focused: Option<&'a ActiveSession>,
    needs: &'a TabNeeds,
    group: Option<GroupReach>,
}

impl<'a> ButtonGate<'a> {
    pub fn new(focused: Option<&'a ActiveSession>, needs: &'a TabNeeds) -> Self {
        Self {
            focused,
            needs,
            group: None,
        }
    }

    /// The same rule for a click whose text goes to a group instead of the focused tab.
    #[must_use]
    pub fn sending_to(mut self, group: Option<GroupReach>) -> Self {
        self.group = group;
        self
    }

    pub fn check(&self, action: &ButtonAction) -> Result<(), Reason> {
        match action {
            ButtonAction::SendString(_) => self.text(),
            ButtonAction::RunScriptHook(hook) => self.script(hook),
        }
    }

    fn text(&self) -> Result<(), Reason> {
        match self.group {
            Some(reach) if reach.takes > 0 => Ok(()),
            Some(reach) if reach.skipped > 0 => Err(Reason::GroupTakesNoText),
            Some(_) => Err(Reason::GroupNotOpen),
            None => self.focused.ok_or(Reason::NoTab)?.text_kind().map(|_| ()),
        }
    }

    fn script(&self, hook: &ScriptHookId) -> Result<(), Reason> {
        let Some(ScriptTabNeeds::Bound { local }) = self.needs.of(&hook.0) else {
            return Ok(());
        };
        let focused = self.focused.ok_or(Reason::NoTab)?;
        match focused.focus {
            FocusKind::Rdp => Err(Reason::Rdp),
            FocusKind::Files => Err(Reason::Files),
            FocusKind::Other => Err(Reason::Other),
            FocusKind::LocalShell if !local => Err(Reason::LocalShell),
            FocusKind::Terminal | FocusKind::LocalShell | FocusKind::Vnc if focused.connected => {
                Ok(())
            }
            FocusKind::Terminal | FocusKind::LocalShell | FocusKind::Vnc => {
                Err(Reason::NotConnected)
            }
        }
    }
}

/// An open tab that takes no text, with the saved session it was connected from: a group member
/// a click on a group skips.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoTextTab {
    pub title: String,
    pub session: SessionId,
}

impl NoTextTab {
    /// The open tabs with a saved session that take no text, among the tabs the send panel's
    /// groups resolve against: the main window's, else every session window's.
    pub fn collect(windows: &WindowModes, sessions: &crate::session::Sessions) -> Vec<Self> {
        let workspaces: Vec<_> = match windows.main_workspace() {
            Some(main) => vec![main],
            None => windows
                .workspaces()
                .map(|(_, workspace)| workspace)
                .collect(),
        };
        let tabs = SendTabs::new(windows, sessions);
        workspaces
            .iter()
            .flat_map(|workspace| workspace.tabs())
            .filter(|tab| tabs.classify(tab).is_none())
            .filter_map(|tab| {
                Some(Self {
                    title: tab.title().to_owned(),
                    session: tabs.saved_session(tab)?,
                })
            })
            .collect()
    }
}
