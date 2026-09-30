//! VNC sessions (7-9): `transitus-rfb` connections shown in 7-1's remote display, one
//! workspace tab each.
//!
//! # Layout of the code
//!
//! - [`connect`] resolves what to connect ([`connect::VncTarget`]: saved session or quick
//!   connect, 5-4 jump chain, security preference) and how ([`connect::Recipe`]: TCP or tunnel,
//!   vault credential, pins, the framebuffer sink);
//! - [`tab`] is the tab's chrome (7-14): connection, bar with the standing warnings, in-tab
//!   identity and password questions, clipboard and view-only; the display itself is the
//!   workspace tab's generic `Content::RemoteDisplay`, shared with RDP;
//! - [`input`] maps display input to RFB keysyms, QEMU key codes and pointer masks;
//! - [`pins`] is the on-disk store of trusted server certificates and RA2 keys;
//! - this file is the registry, [`VncSessions`]: it opens tabs and routes connection events
//!   (which arrive on one hub, tagged with the tab) to them.
//!
//! # Lifecycle
//!
//! Connect (session tree, quick connect) -> [`VncSessions::connect_saved`] or
//! [`VncSessions::connect_quick`] opens a tab through `WindowModes::open_session` -> the tab
//! starts an `RfbConnection` (reconnects with backoff after a transient loss) -> its events come
//! back as [`Message`]s -> the tab closes (any path) and is dropped, which aborts the
//! connection task and closes the socket or tunnel.
//!
//! # Security
//!
//! Credentials come from the vault by reference (or are typed into the tab and kept only in
//! memory, zeroized); nothing here logs them. An unencrypted or legacy-crypto session shows a
//! warning in its bar for the session's life, with no dismiss. Unknown server identities are
//! asked about in the tab and pinned in `<data>/vnc/known_servers`; a changed one is asked
//! about too (both fingerprints side by side, Close first) and only "Update and connect"
//! replaces the pin - Close, a timeout or a closed tab keeps it and never reconnects.
//! Clipboard directions are off unless the session enables them, and view-only sends nothing.
//!
//! # Gaps (see the module docs of `tab` and `connect`)
//!
//! Restored layouts show a VNC tab as a placeholder (no reconnect on restore); VNC tabs are
//! not in the terminal status bar, command panel or button bars; SetDesktopSize is not sent.

pub mod connect;
pub mod input;
pub mod pins;
pub mod tab;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use iced::{Task, window};
use tokio::sync::{mpsc, oneshot};
use transitus_core::model::{Session, SessionId};
use transitus_core::settings::ProxyMode;
use transitus_core::storage::{LoadError, TypedStore};
use transitus_display::ClipboardError;
use transitus_rfb::security::{Fingerprint, PinStore, PresentedIdentity, TrustDecision};
use transitus_rfb::session::{ReconnectPolicy, SessionEvent};
use transitus_ssh::jump::ChainConnector;
use transitus_vault::Vault;

use self::connect::{Recipe, VncTarget};
use self::pins::FilePinStore;
use self::tab::VncTab;
use crate::panels::session_tree::QuickConnect;
use crate::widgets::remote_display;
use crate::window_modes::{self, WindowModes};
use crate::workspace::{self, Content, TabId};

/// Backups kept by the session store opened for connecting (reads only).
const STORE_BACKUPS: usize = 5;

/// A one-shot answer that can travel inside a (cloneable) message.
pub struct Reply<T>(Arc<Mutex<Option<oneshot::Sender<T>>>>);

impl<T> Clone for Reply<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> fmt::Debug for Reply<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Reply")
    }
}

impl<T> Reply<T> {
    pub fn new(sender: oneshot::Sender<T>) -> Self {
        Self(Arc::new(Mutex::new(Some(sender))))
    }

    /// Answers; false when already answered or nobody waits any more.
    pub fn send(&self, value: T) -> bool {
        let sender = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        sender.is_some_and(|sender| sender.send(value).is_ok())
    }
}

/// Where every VNC connection reports: one channel for all tabs, read by one iced task.
#[derive(Clone, Debug)]
pub struct Hub(mpsc::UnboundedSender<Message>);

impl Hub {
    /// False when the app stopped listening.
    pub fn send(&self, message: Message) -> bool {
        self.0.send(message).is_ok()
    }
}

/// Connection events for the tabs. Routed by `App::update` to [`VncSessions::update`].
#[derive(Clone, Debug)]
pub enum Message {
    /// An event of `tab`'s connection number `generation`.
    Session {
        tab: TabId,
        generation: u64,
        event: SessionEvent,
    },
    /// The server's identity is unknown or changed; the tab asks the user. `previous` is the
    /// pinned fingerprint of a changed identity.
    Identity {
        tab: TabId,
        generation: u64,
        identity: Box<PresentedIdentity>,
        previous: Option<Fingerprint>,
        reply: Reply<TrustDecision>,
    },
    /// The server's clipboard text arrived (or its transfer failed or timed out).
    ClipboardReceived {
        tab: TabId,
        generation: u64,
        result: Result<String, ClipboardError>,
    },
}

/// What connecting needs from the rest of the app, read at connect time.
pub struct ConnectEnv<'a> {
    pub data_dir: Option<&'a Path>,
    pub vault: Option<Arc<Mutex<Vault>>>,
    pub proxy: &'a ProxyMode,
    /// Opens 5-4 chains with the terminal sessions' verifier and prompts, given the username
    /// the SSH hops log in with.
    pub chains: &'a dyn Fn(&str) -> Option<ChainConnector>,
}

/// The VNC session registry. See the module docs.
pub struct VncSessions {
    hub: Hub,
    /// Taken by the first connect, which starts the task that reads it.
    hub_rx: Option<mpsc::UnboundedReceiver<Message>>,
    pins: HashMap<PathBuf, Arc<FilePinStore>>,
    policy: ReconnectPolicy,
}

impl Default for VncSessions {
    fn default() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            hub: Hub(tx),
            hub_rx: Some(rx),
            pins: HashMap::new(),
            policy: ReconnectPolicy::default(),
        }
    }
}

impl fmt::Debug for VncSessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VncSessions").finish_non_exhaustive()
    }
}

/// What opening a VNC tab asks the app to run.
#[must_use]
pub struct Opened {
    pub task: Task<Message>,
    pub windows: Task<window_modes::Message>,
    /// Shown as a notice when the session could not be opened at all.
    pub error: Option<String>,
}

impl VncSessions {
    /// The hub's receiver, for tests that deliver connection events without iced.
    #[cfg(test)]
    pub fn take_hub(&mut self) -> mpsc::UnboundedReceiver<Message> {
        self.hub_rx.take().expect("the hub is read once")
    }

    /// Opens saved session `id` in a new tab when it is a VNC session; `None` otherwise (the
    /// terminal sessions handle it).
    pub fn connect_saved(
        &mut self,
        id: SessionId,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Option<Opened> {
        let dir = env.data_dir?;
        let store = TypedStore::<Session>::open(dir, STORE_BACKUPS).ok()?;
        let session = match store.load(id) {
            Ok(loaded) => loaded.into_value(),
            Err(LoadError::NotFound(_)) => return None,
            Err(err) => {
                tracing::warn!(error = %err, "a saved session could not be read");
                return None;
            }
        };
        let target = VncTarget::from_session(&session, &store, env.proxy)?;
        Some(self.open(target, env, windows))
    }

    /// Opens a quick-connect request in a new tab when it is VNC; `None` otherwise.
    pub fn connect_quick(
        &mut self,
        request: &QuickConnect,
        env: &ConnectEnv<'_>,
        windows: &mut WindowModes,
    ) -> Option<Opened> {
        let target = VncTarget::quick(request, env.proxy)?;
        Some(self.open(target, env, windows))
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
    ) -> Opened {
        let target = match target {
            Ok(target) => target,
            Err(error) => {
                return Opened {
                    task: Task::none(),
                    windows: Task::none(),
                    error: Some(error),
                };
            }
        };
        let chains = target
            .chain
            .as_ref()
            .and_then(|_| (env.chains)(&target.hop_username()));
        let recipe = Recipe {
            vault: env.vault.clone(),
            pins: self.pins(env.data_dir),
            chains,
            policy: self.policy,
            target,
        };
        let title = recipe.target.title.clone();
        // A remote display tab like RDP's; the tab is its chrome (7-14).
        let (vnc, display) = VncTab::new(Arc::new(recipe), self.hub.clone());
        let content = Content::RemoteDisplay(Box::new(display));
        let (placement, window_task) = windows.open_session(title, None, content);
        if windows.attach_chrome(placement.tab, Box::new(vnc))
            && let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(placement.tab)
        {
            vnc.start(placement.tab);
        }
        Opened {
            task: self.listen(),
            windows: window_task,
            error: None,
        }
    }

    /// The task reading the hub, started once (by the first connect).
    fn listen(&mut self) -> Task<Message> {
        match self.hub_rx.take() {
            Some(rx) => Task::run(
                iced::futures::stream::unfold(rx, |mut rx| async move {
                    let message = rx.recv().await?;
                    Some((message, rx))
                }),
                std::convert::identity,
            ),
            None => Task::none(),
        }
    }

    /// What the windows' workspaces report about VNC tabs: the display's input goes to the
    /// server and its full-screen request to `window` (7-14, the same event RDP tabs raise).
    pub fn on_workspace_event(
        &mut self,
        window: window::Id,
        event: &workspace::Event,
        windows: &mut WindowModes,
    ) -> Task<Message> {
        let workspace::Event::RemoteDisplay { tab, event } = event else {
            return Task::none();
        };
        let Some((_, vnc)) = windows.display_tab_mut::<VncTab>(*tab) else {
            return Task::none();
        };
        if *event == remote_display::Event::ToggleFullscreen {
            return tab::toggle_fullscreen(window);
        }
        vnc.on_display_event(event.clone());
        Task::none()
    }

    /// Hands a connection event to its tab, wherever the tab is now.
    pub fn update(&mut self, message: Message, windows: &mut WindowModes) -> Task<Message> {
        let tab = match &message {
            Message::Session { tab, .. }
            | Message::Identity { tab, .. }
            | Message::ClipboardReceived { tab, .. } => *tab,
        };
        // A closed tab's events are dropped (its identity question fails closed).
        let Some((display, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
            return Task::none();
        };
        match message {
            Message::Session {
                generation, event, ..
            } => vnc.on_session_event(display, generation, event),
            Message::Identity {
                generation,
                identity,
                previous,
                reply,
                ..
            } => {
                vnc.on_identity(generation, *identity, previous, reply);
                Task::none()
            }
            Message::ClipboardReceived {
                generation, result, ..
            } => vnc.on_clipboard_received(generation, result),
        }
    }
}
