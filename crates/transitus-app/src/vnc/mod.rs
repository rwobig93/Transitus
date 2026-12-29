//! VNC sessions: `transitus-rfb` connections shown in the remote display, one
//! workspace tab each.
//!
//! # Layout of the code
//!
//! - [`connect`] resolves what to connect ([`connect::VncTarget`]: saved session or quick
//!   connect, jump chain, security preference) and how ([`connect::Recipe`]: TCP or tunnel,
//!   vault credential, pins, the framebuffer sink);
//! - [`tab`] is the tab's chrome: connection, bar, clipboard
//!   and view-only; the display itself is the workspace tab's generic `Content::RemoteDisplay`,
//!   shared with RDP;
//! - [`prompt`] holds the connect questions (server identity, password) as dialogs drawn over
//!   the asking tab's window, like RDP's and SSH's;
//! - [`input`] maps display input to RFB keysyms, QEMU key codes and pointer masks;
//! - [`pins`] is the on-disk store of trusted server certificates and RA2 keys;
//! - [`retry`] makes a saved session's automatic reconnects read the session again;
//! - [`multimonitor`] splits a tab's desktop into one window per remote screen, shown
//!   through the shared monitor windows;
//! - this file is the registry, [`VncSessions`]: it opens tabs and routes connection events
//!   (which arrive on one hub, tagged with the tab) to them.
//!
//! # Lifecycle
//!
//! Connect (session tree, quick connect) -> [`VncSessions::connect_saved`] or
//! [`VncSessions::connect_quick`] opens a tab through `WindowModes::open_session_as` -> the tab
//! starts an `RfbConnection` (reconnects with backoff after a transient loss; a saved session's
//! tab reads the session again before each, [`Message::Retargeted`]) -> its events come
//! back as [`Message`]s -> the tab closes (any path) and is dropped, which aborts the
//! connection task and closes the socket or tunnel.
//!
//! The tab carries a [`VncKey`] (a session id or `host:port`, never a credential) as its session
//! key, so a saved layout can bring it back: the restored tab is a placeholder until
//! [`VncSessions::restore`] rebuilds the target, swaps the placeholder for the display in place
//! and connects it with the usual identity and password questions. A restored tab behind another
//! waits for its first showing (its display's first size, or [`VncSessions::update`] of a
//! [`Message::StartDue`] while it is shown) so its questions are not asked unseen.
//!
//! # Security
//!
//! Credentials come from the vault by reference (or are typed into the password dialog, used for
//! that connection only and kept in memory, zeroized); nothing here logs them. An unencrypted or legacy-crypto session
//! shows a warning in the status bar pill for the session's life, with no dismiss. Unknown server identities
//! are asked about in a dialog and pinned in `<data>/vnc/known_servers`; a changed one is asked
//! about too (both fingerprints side by side, Close first) and only "Update and connect"
//! replaces the pin - Close, a timeout or a closed tab keeps it and never reconnects.
//! Clipboard directions are off unless the session enables them, and view-only sends nothing.
//!
//! # Gaps (see the module docs of `tab` and `connect`)
//!
//! VNC tabs are not in the terminal status bar; a restored layout reconnects its VNC tabs but
//! not their monitor windows; SetDesktopSize is sent only by "Fit remote to monitors"
//! ([`multimonitor`]), never for a window resize. The send panel and button bars type into
//! connected, interactive VNC tabs as key events ([`input::KeyStrokes`]).

pub mod connect;
pub mod input;
pub mod multimonitor;
pub mod pins;
pub mod prompt;
pub mod retry;
pub mod tab;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use iced::{Element, Task, window};
use transitus_core::model::{ProfileProtocol, SessionId};
use transitus_core::settings::ProxyMode;
use transitus_display::{ClipboardError, Monitor};
use transitus_rfb::security::{
    Fingerprint, PinStore, PresentedIdentity, TrustDecision, UnverifiedLogin,
};
use transitus_rfb::session::{LinkState, ReconnectPolicy, SessionEvent};
use transitus_ssh::jump::ChainConnector;
use transitus_vault::Vault;

use self::connect::{Follow, Recipe, Stored, VncTarget};
use self::multimonitor::{Request, Resync, SplitPlan, SplitSource, VncSplits, fit_to_monitors};
use self::pins::FilePinStore;
use self::prompt::{IdentityAsk, LoginAsk, LoginConsent, Outcome, PromptQueue};
use self::tab::{TabState, Taken, VncTab};
use crate::credential_origin::InheritedUse;
use crate::dialogs::{self, home::DialogOwner};
use crate::hub::HubReader;
use crate::monitor_windows::MonitorGroup;
use crate::monitors::MonitorSignature;
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::rdp_session::START_FALLBACK;
use crate::remote_profiles::{ProfileInputs, QuickProfile};
pub use crate::remote_prompt::Reply;
use crate::session::ChainSource;
use crate::session::prompt::SavedCredentials;
use crate::session::spec::{OneTimePlan, PlanTarget, SavedResolver, remote_key};
use crate::session_lock::ExternalSources;
use crate::strings;
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::window_modes::{self, WindowModes};
use crate::workspace::{self, Content, TabId, TitleRule};

remote_key! {
    /// The key a VNC tab carries as its session key.
    VncKey: QuickProtocol::Vnc
}

/// Where every VNC connection reports: one channel for all tabs, read by one iced task.
pub type Hub = crate::hub::Hub<Message>;

/// What the app has to run after a VNC call; a notice tells of a tab that could not be opened
/// or restored.
pub type Effects = window_modes::Effects<Message>;

/// Connection events for the tabs. Routed by `App::update` to [`VncSessions::update`].
#[derive(Clone, Debug)]
pub enum Message {
    /// An event of `tab`'s connection number `generation`.
    Session {
        tab: TabId,
        generation: u64,
        event: SessionEvent,
    },
    /// The server's identity is unknown or changed; a dialog asks the user. `previous` is the
    /// pinned fingerprint of a changed identity.
    Identity {
        tab: TabId,
        generation: u64,
        identity: Box<PresentedIdentity>,
        previous: Option<Fingerprint>,
        reply: Reply<TrustDecision>,
    },
    /// The connection is about to send the password over a security type that does not check
    /// the server's identity; a dialog asks the user first.
    UnverifiedLogin {
        tab: TabId,
        generation: u64,
        login: Box<UnverifiedLogin>,
        reply: Reply<LoginConsent>,
    },
    /// The server's clipboard text arrived (or its transfer failed or timed out).
    ClipboardReceived {
        tab: TabId,
        generation: u64,
        result: Result<String, ClipboardError>,
    },
    /// The tab's bar asked to split, span or fit its monitor windows.
    Monitors { tab: TabId, request: Request },
    /// The tab's bar or failure panel asked to connect again; the app reads the saved session
    /// and asks to unlock the vault first when it needs a stored credential.
    Reconnect { tab: TabId },
    /// The tab's capture pill asked the display to hold the keyboard (`claim`) or not; the app
    /// answers it, as the workspace is its to route.
    SetKeyboard { tab: TabId, claim: bool },
    /// The wait of a restored tab behind another is over: it connects now if it is shown, else
    /// at its first showing.
    StartDue { tab: TabId },
    /// An automatic reconnect of `tab`'s connection number `generation` read the saved session
    /// again and connects as `recipe` says now; the tab follows it and titles itself by `rule`.
    Retargeted {
        tab: TabId,
        generation: u64,
        recipe: Arc<Recipe>,
        rule: Box<TitleRule>,
    },
    /// The stored password of `tab`'s connection number `generation` was fetched from its
    /// credential source off the UI thread; the connection starts with it.
    StoredRead {
        tab: TabId,
        generation: u64,
        stored: Arc<Stored>,
    },
    /// The dialog on screen ([`prompt`]) was answered or typed into.
    Prompt(prompt::Message),
}

impl Message {
    /// The tab whose remote display frame this message announces.
    pub fn traffic_tab(&self) -> Option<TabId> {
        match self {
            Self::Session {
                tab,
                event: SessionEvent::Redraw,
                ..
            } => Some(*tab),
            _ => None,
        }
    }
}

/// What connecting needs from the rest of the app, read at connect time.
pub struct ConnectEnv<'a> {
    pub data_dir: Option<&'a Path>,
    pub vault: Option<Arc<Mutex<Vault>>>,
    /// The rules link entries of the vault are read by.
    pub sources: ExternalSources,
    pub proxy: &'a ProxyMode,
    /// The admin policy locks the proxy: a session's own jump host is ignored.
    pub locked_proxy: bool,
    /// Admin policy: the trust layer refuses a changed server identity and the prompt
    /// offers no update.
    pub forbid_changed_identity_update: bool,
    /// What protocol profiles resolve over.
    pub profiles: ProfileInputs,
    /// Opens proxy chaining chains with the terminal sessions' verifier and prompts, given the username
    /// the SSH hops log in with and the tab their prompts are asked for.
    pub chains: &'a dyn Fn(&str, Option<TabId>) -> Option<ChainConnector>,
    /// The same chain connectors for an automatic reconnect, which outlives this borrow.
    pub chain_source: Option<ChainSource>,
}

/// The VNC session registry. See the module docs.
pub struct VncSessions {
    hub: Hub,
    /// Read by the task the first connect starts.
    hub_rx: HubReader<Message>,
    pins: HashMap<PathBuf, Arc<FilePinStore>>,
    policy: ReconnectPolicy,
    /// The splits of tabs shown on monitor windows.
    monitors: VncSplits,
    /// Lists the local monitors (the platform's; tests replace it).
    monitor_source: fn() -> Vec<Monitor>,
    /// Restored tabs that were split when the layout was saved, with the monitors they were
    /// split over; each splits again once it is shown and connected, if the monitors are
    /// still those.
    resplit: HashMap<TabId, MonitorSignature>,
    /// The questions of the tabs' connections, as dialogs.
    prompts: PromptQueue,
    /// The tabs last told a question waits on them.
    asking: HashSet<TabId>,
    /// The identity question line of each session key whose connection signs in with a login
    /// inherited from a profile.
    sign_in_notes: HashMap<String, String>,
}

impl Default for VncSessions {
    fn default() -> Self {
        let (hub, hub_rx) = Hub::new();
        Self {
            hub,
            hub_rx,
            pins: HashMap::new(),
            policy: ReconnectPolicy::default(),
            monitors: VncSplits::default(),
            monitor_source: crate::monitors::local_monitors,
            resplit: HashMap::new(),
            prompts: PromptQueue::default(),
            asking: HashSet::new(),
            sign_in_notes: HashMap::new(),
        }
    }
}

impl fmt::Debug for VncSessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VncSessions").finish_non_exhaustive()
    }
}

impl VncSessions {
    /// Opens saved session `id` in a new tab when it is a VNC session; `None` otherwise (the
    /// terminal sessions handle it).
    pub fn connect_saved(
        &mut self,
        id: SessionId,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Option<Effects> {
        let target = Self::saved_target(id, env)?;
        Some(self.open(target, env, windows))
    }

    /// [`Self::connect_saved`] for a script or the local API: a session whose tag credential, or
    /// a jump host's, is not known before the vault's first unlock is refused. The reconnects of
    /// a session that was connected are those of any other.
    pub fn connect_unattended(
        &mut self,
        id: SessionId,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Option<Effects> {
        let target = env.profiles.unattended().saved_target(
            env.data_dir,
            id,
            env.proxy,
            env.locked_proxy,
        )?;
        Some(self.open(target, env, windows))
    }

    /// The target of saved session `id`; `None` when it is missing, unreadable or not VNC.
    fn saved_target(id: SessionId, env: &ConnectEnv<'_>) -> Option<Result<VncTarget, String>> {
        env.profiles
            .saved_target(env.data_dir, id, env.proxy, env.locked_proxy)
    }

    /// Opens a quick-connect request in a new tab when it is VNC; `None` otherwise.
    pub fn connect_quick(
        &mut self,
        request: &QuickConnect,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Option<Effects> {
        if request.protocol != QuickProtocol::Vnc {
            return None;
        }
        let target = Self::quick_target(request, request.port_typed, env)?;
        Some(self.open(target, env, windows))
    }

    /// Opens a one-time connect resolved to `plan` in a new tab when it opens VNC; `None`
    /// otherwise. The saved session is connected as stored, another protocol's session like a
    /// quick connect (`spec::one_time`).
    pub fn connect_one_time(
        &mut self,
        plan: &OneTimePlan,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Option<Effects> {
        if plan.protocol() != ProfileProtocol::Vnc {
            return None;
        }
        let target = match &plan.target {
            PlanTarget::Session(session) => env.profiles.one_time_target(
                env.data_dir,
                session.id,
                &plan.login,
                env.proxy,
                env.locked_proxy,
            ),
            PlanTarget::Quick { request, .. } => {
                Self::quick_target(request, request.port_typed, env)
            }
        }?;
        let login = plan.login.clone();
        Some(self.open(
            target.map(|target| target.with_one_time(login)),
            env,
            windows,
        ))
    }

    /// The target of a quick connect over the default profile as it is now.
    fn quick_target(
        request: &QuickConnect,
        port_typed: bool,
        env: &ConnectEnv<'_>,
    ) -> Option<Result<VncTarget, String>> {
        let profiles = env.profiles.load(env.data_dir);
        let defaults = QuickProfile::new(&profiles, ProfileProtocol::Vnc, port_typed);
        VncTarget::quick(request, &defaults, env.proxy)
    }

    fn pins(&mut self, data_dir: Option<&Path>) -> Arc<dyn PinStore> {
        match data_dir {
            Some(dir) => self
                .pins
                .entry(dir.to_owned())
                .or_insert_with(|| Arc::new(FilePinStore::new(FilePinStore::default_path(dir))))
                .clone(),
            // No data directory (tests, broken setups): trust decisions last one connection.
            None => Arc::new(transitus_rfb::security::MemoryPinStore::new()),
        }
    }

    /// Opens a tab for `target` and starts connecting it.
    pub fn open(
        &mut self,
        target: Result<VncTarget, String>,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Effects {
        let target = match target {
            Ok(target) => target,
            Err(error) => return Effects::none().with_notice(error),
        };
        let (title, key) = (target.title.clone(), target.key.to_string());
        let rule = target.title_rule(env.vault.as_deref());
        let transient = target.is_transient();
        let (mut vnc, display) = self.new_tab(target, env, None);
        let content = Content::RemoteDisplay(Box::new(display));
        let (placement, window_task) =
            windows.open_session_as(title, Some(key), content, transient);
        // The tab exists only now: its jump chain asks its prompts for it.
        vnc.bind_chains(|recipe| Self::chains(recipe, env, placement.tab));
        windows.set_tab_title_rule(placement.tab, rule);
        Self::start_tab(placement.tab, vnc, false, windows);
        Effects::new(self.hub_rx.listen(), window_task)
    }

    /// The tab and display connecting `target` (for `tab`, see [`recipe`](Self::recipe)); a
    /// remote display tab like RDP's, the tab is its chrome.
    fn new_tab(
        &mut self,
        target: VncTarget,
        env: &ConnectEnv<'_>,
        tab: Option<TabId>,
    ) -> (VncTab, remote_display::RemoteDisplay) {
        let recipe = self.recipe(target, env, tab);
        VncTab::new(Arc::new(recipe), self.hub.clone())
    }

    /// How to connect `target`, with the chain it needs opened through `env` for `tab`; a tab
    /// not open yet binds its chain later (`VncTab::bind_chains`).
    fn recipe(&mut self, target: VncTarget, env: &ConnectEnv<'_>, tab: Option<TabId>) -> Recipe {
        self.note_login(&target);
        // Each connect a user starts says once what happens to an inherited login.
        if let Some(notice) = InheritedUse::notice_of(target.inherited_login.as_ref()) {
            self.prompts.notice(notice);
        }
        let mut recipe = Recipe {
            vault: env.vault.clone(),
            sources: env.sources.clone(),
            pins: self.pins(env.data_dir),
            forbid_changed_identity_update: env.forbid_changed_identity_update,
            chains: None,
            policy: self.policy,
            // A one-time connect keeps the target it connected with.
            follow: target
                .one_time
                .is_none()
                .then(|| Self::follow(&target.key, env))
                .flatten(),
            target,
        };
        if let Some(tab) = tab {
            recipe.chains = Self::chains(&recipe, env, tab);
        }
        recipe
    }

    /// What the automatic reconnects of a tab under `key` read its saved session with; `None`
    /// for a quick tab.
    fn follow(key: &VncKey, env: &ConnectEnv<'_>) -> Option<Follow> {
        SavedResolver::for_key(env.data_dir, &key.to_string()).map(|saved| Follow {
            saved,
            proxy: env.proxy.clone(),
            locked_proxy: env.locked_proxy,
            profiles: env.profiles.clone(),
            chains: env.chain_source.clone(),
        })
    }

    /// Makes VNC tab `tab` the tab of saved session `id` without reconnecting: its reconnects,
    /// manual and automatic, read the saved session from now on. Returns whether `tab` is a
    /// VNC tab.
    pub fn rebind(
        &mut self,
        tab: TabId,
        id: SessionId,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> bool {
        let old = windows
            .tab(tab)
            .and_then(|tab| tab.session().map(str::to_owned));
        let key = VncKey::Saved(id);
        let follow = Self::follow(&key, env);
        let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
            return false;
        };
        vnc.rebind(key.clone(), follow);
        if let Some(note) = old.and_then(|old| self.sign_in_notes.remove(&old)) {
            self.sign_in_notes.insert(key.to_string(), note);
        }
        true
    }

    /// Keeps the identity question line of `target`'s inherited login for its session key.
    fn note_login(&mut self, target: &VncTarget) {
        let key = target.key.to_string();
        match InheritedUse::note_of(target.inherited_login.as_ref()) {
            Some(note) => {
                self.sign_in_notes.insert(key, note);
            }
            None => {
                self.sign_in_notes.remove(&key);
            }
        }
    }

    /// The identity question line of the connection of `tab`, if it signs in with a login
    /// inherited from a profile.
    fn sign_in_note(&self, windows: &WindowModes, tab: TabId) -> Option<String> {
        let key = windows.tab(tab)?.session()?;
        self.sign_in_notes.get(key).cloned()
    }

    /// The connector of `recipe`'s jump chain, whose prompts are asked for `tab`; `None`
    /// without a chain.
    fn chains(recipe: &Recipe, env: &ConnectEnv<'_>, tab: TabId) -> Option<ChainConnector> {
        recipe.target.chain.as_ref()?;
        let username = recipe.target.hop_username(recipe.stored_username());
        (env.chains)(&username, Some(tab))
    }

    /// Connects VNC tab `tab` again. A tab of a saved session reads the session again first, so
    /// edits made since the tab opened apply; a quick or one-time tab keeps its target, and so
    /// does a tab whose session was deleted. Returns what to tell the user: that, or why the
    /// saved session cannot be connected (the tab then stays as it is).
    pub fn reconnect(
        &mut self,
        tab: TabId,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Option<String> {
        let one_time = windows
            .tab(tab)
            .and_then(|tab| tab.chrome_as::<VncTab>())
            .is_some_and(VncTab::is_one_time);
        let saved = match windows.session_key(tab) {
            Some(VncKey::Saved(id)) if !one_time => Some(id),
            _ => None,
        };
        let mut notice = None;
        let mut recipe = None;
        let mut rule = None;
        if let Some(id) = saved {
            match Self::saved_target(id, env) {
                Some(Ok(target)) => {
                    rule = Some(target.title_rule(env.vault.as_deref()));
                    recipe = Some(Arc::new(self.recipe(target, env, Some(tab))));
                }
                Some(Err(error)) => return Some(error),
                // Without a data directory there is no store to have lost the session from.
                None if env.data_dir.is_some() => {
                    notice = Some(strings::TAB_MENU_SESSION_GONE.to_owned());
                }
                None => {}
            }
        }
        let (display, vnc) = windows.display_tab_mut::<VncTab>(tab)?;
        if let Some(recipe) = recipe {
            vnc.use_recipe(recipe, display);
        }
        vnc.reconnect();
        if let Some(rule) = rule {
            windows.set_tab_title_rule(tab, rule);
        }
        notice
    }

    /// Gives every open VNC tab what its profiles hold now (a protocol profile was saved,
    /// deleted or made the default): the remote action bar and the tab title. A saved session
    /// is read again from the store, a quick tab resolves over the default profile; a tab whose
    /// saved session is gone keeps what it has. Tabs that did not change are not touched and
    /// nothing reconnects: connection units apply on the next connect.
    pub fn reapply_profiles(&self, env: &ConnectEnv<'_>, windows: &mut WindowModes) {
        let tabs: Vec<(TabId, VncKey)> = windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .filter_map(|tab| Some((tab.id(), tab.session()?.parse().ok()?)))
            .collect();
        for (tab, key) in tabs {
            let saved = match key {
                VncKey::Saved(id) => Some(id),
                VncKey::Quick { .. } => None,
            };
            let Some(look) = env.profiles.look(env.data_dir, saved, ProfileProtocol::Vnc) else {
                continue;
            };
            let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
                continue;
            };
            let change = vnc.set_look(look);
            let rule = change.title.then(|| vnc.title_rule(env.vault.as_deref()));
            if change.action_bar {
                let bar = vnc.action_bar();
                if let Some(group) = self.monitors.group_of(tab) {
                    windows.set_monitor_action_bar(group, bar);
                }
            }
            if let Some(rule) = rule {
                windows.set_tab_title_rule(tab, rule);
            }
        }
    }

    /// Puts `vnc` on workspace tab `tab` (which already shows its display) and connects it, or
    /// leaves it waiting for its first showing when `deferred`.
    fn start_tab(tab: TabId, vnc: VncTab, deferred: bool, windows: &mut WindowModes) {
        if windows.attach_chrome(tab, Box::new(vnc))
            && let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab)
        {
            if deferred {
                vnc.defer_start(tab);
            } else {
                vnc.start(tab);
            }
        }
    }

    /// Whether `tab` is the active tab of a tile, so its display is drawn and reports its size.
    fn is_shown(windows: &WindowModes, tab: TabId) -> bool {
        windows
            .find_tab(tab)
            .and_then(|window| windows.workspace(window))
            .is_some_and(|workspace| workspace.visible_tabs().any(|shown| shown.id() == tab))
    }

    /// Reconnects the restored VNC tabs of `window` in place: each placeholder becomes the
    /// display of its session, which connects with the usual identity and password questions,
    /// asked for its own tab. A tab whose session is gone, is no longer VNC or cannot be resolved
    /// stays a placeholder and adds a notice.
    pub fn restore(
        &mut self,
        window: window::Id,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Effects {
        let keys: Vec<(TabId, String, VncKey)> = windows
            .workspace(window)
            .map(|workspace| {
                workspace
                    .tabs()
                    .filter(|tab| tab.kind() == tab::KIND)
                    .filter_map(|tab| {
                        Some((
                            tab.id(),
                            tab.title().to_owned(),
                            tab.session()?.parse().ok()?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut notices = Vec::new();
        let mut restored = false;
        let mut waiting = Vec::new();
        for (tab, title, key) in keys {
            let target = match key {
                VncKey::Saved(id) => Self::saved_target(id, env),
                VncKey::Quick {
                    host,
                    port,
                    username,
                } => Self::quick_target(
                    &QuickConnect {
                        protocol: QuickProtocol::Vnc,
                        username,
                        host,
                        port,
                        port_typed: true,
                    },
                    true,
                    env,
                ),
            };
            let target = match target {
                Some(Ok(target)) => target,
                Some(Err(error)) => {
                    notices.push(strings::vnc_restore_failed(&title, &error));
                    continue;
                }
                None => {
                    notices.push(strings::vnc_restore_missing(&title));
                    continue;
                }
            };
            let rule = target.title_rule(env.vault.as_deref());
            let (vnc, display) = self.new_tab(target, env, Some(tab));
            let content = Content::RemoteDisplay(Box::new(display));
            if windows.replace_placeholder(tab, content) {
                windows.set_tab_title_rule(tab, rule);
                let split_over = MonitorSignature::from_saved(&windows.tab_split_monitors(tab));
                if !split_over.is_empty() {
                    self.resplit.insert(tab, split_over);
                }
                // A tab behind another reports no size, so it would connect unseen and ask
                // its questions there: it waits for its first showing.
                let deferred = !Self::is_shown(windows, tab);
                Self::start_tab(tab, vnc, deferred, windows);
                if deferred {
                    waiting.push(tab);
                }
                restored = true;
            }
        }
        // A shown tab whose display never reports a size connects after the fallback.
        let due = waiting.into_iter().map(|tab| {
            // The timer is created when iced runs the task (on its runtime), not here.
            let wait = async { tokio::time::sleep(START_FALLBACK).await };
            Task::perform(wait, move |()| Message::StartDue { tab })
        });
        let task = if restored {
            Task::batch(std::iter::once(self.hub_rx.listen()).chain(due))
        } else {
            Task::none()
        };
        Effects {
            task,
            windows: Task::none(),
            notices,
        }
    }

    /// Connects the waiting tab `tab` when it is shown now; a hidden one keeps waiting for its
    /// first size.
    fn start_due(tab: TabId, windows: &mut WindowModes) {
        if !Self::is_shown(windows, tab) {
            return;
        }
        if let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab)
            && vnc.start_pending()
        {
            vnc.start(tab);
        }
    }

    /// What the windows' workspaces report about VNC tabs: the display's input goes to the
    /// server (the same event RDP tabs raise; full screen is `WindowModes`'). A monitor
    /// window's display is reported as its VNC tab's; a closed tab takes its monitor
    /// windows with it.
    pub fn on_workspace_event(
        &mut self,
        event: &workspace::Event,
        windows: &mut WindowModes,
    ) -> Task<Message> {
        let (tab, event) = match event {
            workspace::Event::RemoteDisplay { tab, event } => (*tab, event),
            workspace::Event::TabClosed { tab, .. } => return self.tab_closed(*tab, windows),
            _ => return Task::none(),
        };
        let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
            return Task::none();
        };
        vnc.on_display_event(event.clone());
        Task::none()
    }

    fn tab_closed(&mut self, tab: TabId, windows: &mut WindowModes) -> Task<Message> {
        self.resplit.remove(&tab);
        let task = self.monitors.close(tab, windows);
        // Its questions go with it.
        self.sync_prompts(windows);
        task
    }

    /// The monitor windows of `groups` are gone: their tabs span again and stay. A tab
    /// closed with the app takes its windows with it first and is not found here, so its saved
    /// split survives a shutdown.
    pub fn monitor_groups_closed(&mut self, groups: &[MonitorGroup], windows: &mut WindowModes) {
        for tab in self.monitors.groups_closed(groups) {
            if let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) {
                vnc.set_split(SplitSource::Inferred, Vec::new());
            }
            self.forget_split(tab, windows);
        }
    }

    /// The tab is not split any more: a restore must not split it again.
    fn forget_split(&mut self, tab: TabId, windows: &mut WindowModes) {
        self.resplit.remove(&tab);
        windows.set_tab_split_monitors(tab, Vec::new());
    }

    /// Splits restored tab `tab` again over the monitors it was saved split over, once it is
    /// shown and connected and its framebuffer has the server's size (the session sizes the
    /// placeholder only after it reports the connect, and no split fits a placeholder). Other
    /// monitors end the wait; a plan that cannot be made yet is tried again until the first
    /// redraw.
    fn resplit(&mut self, tab: TabId, redraw: bool, windows: &mut WindowModes) -> Task<Message> {
        let Some(saved) = self.resplit.get(&tab) else {
            return Task::none();
        };
        let Some(sized) = windows
            .display_tab_mut::<VncTab>(tab)
            .filter(|(_, vnc)| *vnc.state() == TabState::Connected)
            .map(|(_, vnc)| redraw || vnc.has_server_size())
        else {
            return Task::none();
        };
        if !Self::is_shown(windows, tab) {
            return Task::none();
        }
        if !saved.matches(&(self.monitor_source)()) {
            self.resplit.remove(&tab);
            return Task::none();
        }
        if !sized {
            return Task::none();
        }
        let task = self.monitors_request(tab, Request::Split, windows);
        if redraw || self.monitors.group_of(tab).is_some() {
            self.resplit.remove(&tab);
        }
        task
    }

    /// Split, span or fit the monitor windows of VNC tab `tab`.
    fn monitors_request(
        &mut self,
        tab: TabId,
        request: Request,
        windows: &mut WindowModes,
    ) -> Task<Message> {
        let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
            return Task::none();
        };
        match request {
            Request::Split => {
                let size = vnc.desktop_size();
                let Some(plan) = SplitPlan::new(vnc.layout(), size) else {
                    return Task::none();
                };
                let scale = vnc.scale_mode();
                let action_bar = vnc.action_bar();
                let cursor = vnc.last_cursor().cloned();
                let monitors = (self.monitor_source)();
                let (targets, task) = self
                    .monitors
                    .open(tab, &plan, size, scale, &monitors, windows);
                if let Some(group) = self.monitors.group_of(tab) {
                    windows.set_monitor_action_bar(group, action_bar);
                }
                // The new windows show the pointer shape now, not at the server's next change.
                if let (Some(image), Some(group)) = (cursor, self.monitors.group_of(tab)) {
                    for display in windows.monitor_displays_mut(group) {
                        display.set_cursor(image.clone());
                    }
                }
                if let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) {
                    vnc.set_split(plan.source, targets);
                }
                if self.monitors.group_of(tab).is_some() {
                    windows.set_tab_split_monitors(tab, MonitorSignature::of(&monitors).to_saved());
                }
                task
            }
            Request::Span => {
                vnc.set_split(SplitSource::Inferred, Vec::new());
                self.forget_split(tab, windows);
                self.monitors.close(tab, windows)
            }
            Request::FitToMonitors => {
                let sizes = self.monitors.monitor_sizes(tab);
                if let (false, Some((_, vnc))) =
                    (sizes.is_empty(), windows.display_tab_mut::<VncTab>(tab))
                {
                    vnc.request_layout(fit_to_monitors(&sizes));
                }
                Task::none()
            }
        }
    }

    /// Keeps a split tab's windows on its screens after a layout or size change.
    fn follow_layout(
        &mut self,
        tab: TabId,
        layout_changed: bool,
        windows: &mut WindowModes,
    ) -> Task<Message> {
        let Some(planned) = self.monitors.planned_size(tab) else {
            return Task::none();
        };
        let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
            return Task::none();
        };
        let size = vnc.desktop_size();
        let Some(source) = vnc.split_source() else {
            return Task::none();
        };
        if !layout_changed && size == planned {
            return Task::none();
        }
        // Server heads when there are several; an inferred split otherwise keeps its count.
        let plan = match SplitPlan::new(vnc.layout(), size) {
            Some(plan) if plan.source == SplitSource::ServerReported => Some(plan),
            _ if source == SplitSource::Inferred => {
                SplitPlan::inferred(size, self.monitors.screen_count(tab))
            }
            other => other,
        };
        let next = plan.as_ref().map_or(source, |plan| plan.source);
        let (resync, task) = self.monitors.resync(tab, plan, size, windows);
        if matches!(resync, Resync::Ended) {
            self.forget_split(tab, windows);
        }
        if let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) {
            match resync {
                Resync::Unchanged => {}
                Resync::Updated(targets) => vnc.set_split(next, targets),
                Resync::Ended => {
                    vnc.set_split(source, Vec::new());
                    vnc.set_layout_note(Some(strings::VNC_LAYOUT_CHANGED.to_owned()));
                }
            }
        }
        task
    }

    /// Gives tab `tab`'s display the keyboard through the workspace, as a click would, when the
    /// tab is the shown one of the focused tile and the window's keys are the workspace's (no
    /// panel or dialog has them). A tab connecting in the background keeps the keyboard where it is.
    fn claim_keyboard(tab: TabId, claim: remote_display::Message, windows: &mut WindowModes) {
        let Some(workspace) = windows
            .find_tab(tab)
            .and_then(|window| windows.workspace_mut(window))
        else {
            return;
        };
        if workspace.has_keyboard_focus() && workspace.active_tab().map(|t| t.id()) == Some(tab) {
            // The chrome's reaction (offering the local clipboard) waits for the next focus.
            let _ = workspace.update(workspace::Message::RemoteDisplay(claim));
        }
    }

    /// Whether a question dialog is waiting.
    pub fn has_prompt(&self) -> bool {
        !self.prompts.is_empty()
    }

    /// Lists `saved` at the password questions, as the vault stands now.
    pub fn refresh_saved(&mut self, saved: &SavedCredentials) {
        self.prompts.refresh_saved(saved);
    }

    /// Who the dialog on screen is for: the tab that asks.
    pub fn dialog_owner(&self) -> Option<DialogOwner> {
        self.prompts.front_owner()
    }

    /// Draws the first pending dialog over `base`; the caller picks the window
    /// ([`Self::dialog_owner`]).
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Element<'a, M> {
        match self.prompts.view() {
            Some(dialog) => dialogs::modal(base, dialog.map(Message::Prompt).map(wrap)),
            None => base,
        }
    }

    /// The VNC tab `tab`, in whichever window it is.
    fn vnc_tab(windows: &WindowModes, tab: TabId) -> Option<&VncTab> {
        windows.tab(tab)?.chrome_as::<VncTab>()
    }

    /// Drops the questions nobody waits for (the tab closed, its connection gave up on the
    /// question or was replaced) and tells each tab whether a question waits on it, which
    /// pauses its connect clock. The app runs it after every message, like the clock sync of
    /// the other sessions.
    pub fn sync_prompts(&mut self, windows: &mut WindowModes) {
        self.prompts.prune(|tab, generation, asked| {
            Self::vnc_tab(windows, tab).is_some_and(|vnc| vnc.still_asks(generation, asked))
        });
        let waiting: HashSet<TabId> = self.prompts.tabs_waiting().collect();
        for tab in self.asking.union(&waiting) {
            if let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(*tab) {
                vnc.set_asking(waiting.contains(tab));
            }
        }
        self.asking = waiting;
    }

    /// Queues the identity question of `tab`'s connection number `generation`; one of an older
    /// connection is dropped, which answers it as unavailable.
    fn ask_identity(
        &mut self,
        tab: TabId,
        generation: u64,
        identity: PresentedIdentity,
        previous: Option<Fingerprint>,
        reply: Reply<TrustDecision>,
        windows: &mut WindowModes,
    ) -> Task<Message> {
        let Some(vnc) = Self::vnc_tab(windows, tab).filter(|vnc| vnc.is_current(generation)) else {
            return Task::none();
        };
        let ask = IdentityAsk {
            tab,
            generation,
            previous_display: vnc.previous_display(&identity, previous),
            forbid_update: vnc.forbids_changed_update(),
            sign_in: self.sign_in_note(windows, tab),
            identity,
            previous,
            reply,
        };
        self.prompts.ask_identity(ask);
        focus_prompt()
    }

    /// Queues the question whether `tab`'s connection number `generation` may send the password
    /// to a server that does not prove its identity; one of an older connection is dropped,
    /// which refuses.
    fn ask_login(
        &mut self,
        tab: TabId,
        generation: u64,
        login: UnverifiedLogin,
        reply: Reply<LoginConsent>,
        windows: &mut WindowModes,
    ) -> Task<Message> {
        if Self::vnc_tab(windows, tab).is_none_or(|vnc| !vnc.is_current(generation)) {
            return Task::none();
        }
        self.prompts.ask_login(LoginAsk {
            tab,
            generation,
            login,
            reply,
        });
        focus_prompt()
    }

    /// Queues the password question of `tab` when its connection number `generation` ended
    /// needing a password nobody stored.
    fn ask_password(
        &mut self,
        tab: TabId,
        generation: u64,
        windows: &WindowModes,
    ) -> Task<Message> {
        let Some(vnc) = Self::vnc_tab(windows, tab).filter(|vnc| vnc.wants_password()) else {
            return Task::none();
        };
        let (host, port) = vnc.host_port();
        let title = strings::vnc_password_title(&crate::session::spec::endpoint(host, port));
        self.prompts.ask_password(
            tab,
            generation,
            title,
            vnc.password_summary(),
            &vnc.password_username(),
            vnc.vault().map(|vault| vault.as_ref()),
        );
        focus_prompt()
    }

    /// The dialog on screen was answered or typed into.
    fn on_prompt(&mut self, message: prompt::Message, windows: &mut WindowModes) -> Task<Message> {
        self.sync_prompts(windows);
        match self.prompts.update(message) {
            Outcome::Connect {
                tab,
                username,
                password,
            } => {
                if let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) {
                    vnc.use_login(username, password);
                }
                if self.prompts.is_empty() {
                    Task::none()
                } else {
                    focus_prompt()
                }
            }
            Outcome::ConnectSaved { tab, credential } => {
                if let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) {
                    vnc.use_saved(credential);
                }
                if self.prompts.is_empty() {
                    Task::none()
                } else {
                    focus_prompt()
                }
            }
            Outcome::Focus => focus_prompt(),
            Outcome::Copy(text) => iced::clipboard::write(text),
            Outcome::None => Task::none(),
        }
    }

    /// Hands a connection event to its tab, wherever the tab is now, and keeps the questions
    /// in step with the tabs.
    pub fn update(&mut self, message: Message, windows: &mut WindowModes) -> Task<Message> {
        let task = self.route(message, windows);
        self.sync_prompts(windows);
        task
    }

    /// Whether the user works in the desktop of `tab`, on its display or in one of its monitor
    /// windows, or just left it, so that a copy made there may reach the local clipboard.
    fn admits_server_copy(&self, tab: TabId, windows: &mut WindowModes) -> bool {
        let now = Instant::now();
        let used = |display: &RemoteDisplay| {
            display.had_keyboard_within(now, remote_display::CLIPBOARD_GRACE)
        };
        windows
            .display_tab_mut::<VncTab>(tab)
            .is_some_and(|(display, _)| used(display))
            || self.monitors.group_of(tab).is_some_and(|group| {
                windows
                    .monitor_displays_mut(group)
                    .into_iter()
                    .any(|display| used(display))
            })
    }

    fn route(&mut self, message: Message, windows: &mut WindowModes) -> Task<Message> {
        let tab = match message {
            Message::Prompt(message) => return self.on_prompt(message, windows),
            // A closed tab's question is dropped (it fails closed).
            Message::Identity {
                tab,
                generation,
                identity,
                previous,
                reply,
            } => return self.ask_identity(tab, generation, *identity, previous, reply, windows),
            Message::UnverifiedLogin {
                tab,
                generation,
                login,
                reply,
            } => return self.ask_login(tab, generation, *login, reply, windows),
            Message::Monitors { tab, request } => {
                return self.monitors_request(tab, request, windows);
            }
            Message::StartDue { tab } => {
                Self::start_due(tab, windows);
                return Task::none();
            }
            // The app answers it before the sessions see it.
            Message::Reconnect { .. } | Message::SetKeyboard { .. } => return Task::none(),
            Message::Session { tab, .. }
            | Message::ClipboardReceived { tab, .. }
            | Message::Retargeted { tab, .. }
            | Message::StoredRead { tab, .. } => tab,
        };
        if let Message::Session {
            event: SessionEvent::ClipboardText | SessionEvent::ClipboardOffered,
            ..
        } = message
        {
            let admits = self.admits_server_copy(tab, windows);
            if let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(tab) {
                vnc.set_admits_server_copy(admits);
            }
        }
        // A closed tab's events are dropped.
        let Some((display, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
            return Task::none();
        };
        match message {
            Message::Session {
                generation, event, ..
            } => {
                let current = vnc.is_current(generation);
                let layout_changed = event == SessionEvent::DesktopLayout;
                let follow = layout_changed || event == SessionEvent::Redraw;
                let changed = current && matches!(event, SessionEvent::Redraw | SessionEvent::Bell);
                let redraw = event == SessionEvent::Redraw;
                let connected = current && matches!(event, SessionEvent::Connected(_));
                let ended =
                    current && matches!(event, SessionEvent::Link(LinkState::Closed { .. }));
                let taken = vnc.take(generation, event);
                let cursor = match &taken {
                    Taken::Cursor(cursor) => Some(cursor.clone()),
                    _ => None,
                };
                let task = vnc.on_session_event(display, generation, taken);
                // The server needs a password nobody stored: the dialog asks for it.
                let task = if ended {
                    Task::batch([task, self.ask_password(tab, generation, windows)])
                } else {
                    task
                };
                let Some((display, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
                    return task;
                };
                let claim = (connected && vnc.take_keyboard_claim())
                    .then(|| display.claim_message(transitus_display::Modifiers::default()));
                if let Some(claim) = claim {
                    Self::claim_keyboard(tab, claim, windows);
                }
                if changed
                    && let Some(workspace) = windows
                        .find_tab(tab)
                        .and_then(|window| windows.workspace_mut(window))
                {
                    workspace.mark_changed(tab);
                }
                // The monitor windows show the same pointer shape.
                if let (Some(image), Some(group)) = (
                    cursor.and_then(tab::cursor_image),
                    self.monitors.group_of(tab),
                ) {
                    for display in windows.monitor_displays_mut(group) {
                        display.set_cursor(image.clone());
                    }
                }
                let mut tasks = vec![task];
                if follow && current {
                    tasks.push(self.follow_layout(tab, layout_changed, windows));
                }
                if current && (follow || connected) {
                    tasks.push(self.resplit(tab, redraw, windows));
                }
                Task::batch(tasks)
            }
            Message::ClipboardReceived {
                generation, result, ..
            } => vnc.on_clipboard_received(generation, result),
            Message::Retargeted {
                generation,
                recipe,
                rule,
                ..
            } => {
                if vnc.is_current(generation) {
                    self.note_login(&recipe.target);
                    vnc.use_recipe(recipe, display);
                    windows.set_tab_title_rule(tab, *rule);
                }
                Task::none()
            }
            Message::StoredRead {
                generation, stored, ..
            } => {
                vnc.stored_read(generation, &stored);
                Task::none()
            }
            Message::Prompt(_)
            | Message::Identity { .. }
            | Message::UnverifiedLogin { .. }
            | Message::Monitors { .. }
            | Message::Reconnect { .. }
            | Message::SetKeyboard { .. }
            | Message::StartDue { .. } => Task::none(),
        }
    }
}

/// Focuses the first control of the dialog on screen.
fn focus_prompt<T: Send + 'static>() -> Task<T> {
    iced::widget::operation::focus(prompt::INPUT_ID)
}
