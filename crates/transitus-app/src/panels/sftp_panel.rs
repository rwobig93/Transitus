//! The SFTP drawer: the [`FileBrowser`] of a connected SSH session, docked as a bottom-slot panel.
//! One panel per session; what the browser does is described in `file_browser`.
//!
//! # For the connect flow
//!
//! The panel does not exist until a session has connected. Once the SSH connection is
//! authenticated, the session layer:
//!
//! 1. opens SFTP on it: `let sftp = Arc::new(SftpSession::open(&client).await?)`;
//! 2. creates the session's queue and points it at SFTP:
//!    `let queue = TransferQueue::current(); sftp.register_transfers(&queue);` (the SCP client,
//!    SCP support, registers itself on the same queue for [`TransferProtocol::Scp`]);
//! 3. calls `App::open_sftp_for_session(OpenSpec { key, session_name, remote: sftp, queue,
//!    local_start: None })`, which registers a `PanelHost` with the id
//!    [`SftpKey::panel_id`] in the bottom slot, opens it as the bottom drawer and starts loading
//!    both panes;
//! 4. when the session closes calls `App::close_sftp_for_session(&key)`, which cancels the
//!    session's unfinished transfers and unregisters the panel.
//!
//! Both are thin wrappers over [`SftpHost::open_for_session`] and [`SftpHost::close_for_session`].
//! The panel reuses the session's authenticated connection; it never asks for credentials. A
//! server without SFTP opens through [`SftpHost::open_typed_for_session`] (typed remote paths
//! over SCP).
//!
//! The panel's local pane is this computer ([`OsFs`]). The browser's popups are shown with
//! `PanelHost::popup`, and [`SftpHost`] owns the subscriptions of all the session drawers and
//! picks the drawer that receives files dropped on the window.

use std::path::PathBuf;
use std::sync::Arc;

use iced::keyboard::Modifiers;
use iced::{Element, Subscription, Task};
use transitus_ssh::sftp::RemoteFs;
use transitus_ssh::transfer::paths::display_safe;
use transitus_ssh::transfer::{DestinationProbe, TransferProtocol, TransferQueue};

use super::{PanelHost, PanelId, Panels, RegisterError, Slot};
use crate::file_browser::{
    Arrangement, BrowserSpec, FileBrowser, FileCache, FileSplits, HostEvent, OsFs, RemoteSide,
    pick_drop_target,
};
pub use crate::file_browser::{Message, NameProblem, PathProblem, Side};
use crate::session;
use crate::session::status_bar::BarAction;
use crate::viewer::ViewerRequest;
use crate::widgets::ui::ButtonKind;
use crate::windows::FromWindow;
use crate::workspace::TabId;
use crate::{app, strings};

/// Panels of every session share this prefix; the rest is the session's [`SftpKey`].
const PANEL_ID_PREFIX: &str = "sftp:";

/// The one drawer height every SFTP panel and the launcher share.
pub const SFTP_SIZE_KEY: &str = "sftp";

/// Identifies one connected session's panel. Any string that is unique per connection and stays
/// the same while it lives (the tab or connection id the session layer uses).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SftpKey(String);

impl SftpKey {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// The panel's id, also its key in the saved panel layout (an entry is dropped when its
    /// panel closes, see [`SftpHost::close_for_session`]).
    pub fn panel_id(&self) -> PanelId {
        PanelId::new(format!("{PANEL_ID_PREFIX}{}", self.0))
    }
}

/// What the connect flow hands over to open a session's panel.
pub struct OpenSpec {
    pub key: SftpKey,
    /// The session tab the panel belongs to; its header Close SFTP acts on it.
    pub tab: TabId,
    /// Shown in the panel title.
    pub session_name: String,
    /// The session's SFTP (usually an `Arc<SftpSession>`).
    pub remote: Arc<dyn RemoteFs>,
    /// The session's transfer queue, with the backend for `protocol` registered on it.
    pub queue: TransferQueue,
    /// The protocol the panel's transfers use (the session's transfer mode). The panel browses
    /// and plans over `remote` (SFTP) whichever it is.
    pub protocol: TransferProtocol,
    /// The folder the local pane starts in; the home folder when `None`.
    pub local_start: Option<PathBuf>,
}

/// What the connect flow hands over to open the panel of a session whose server has no SFTP:
/// there is nothing to browse, so no file system.
pub struct TypedSpec {
    pub key: SftpKey,
    /// The session tab the panel belongs to; its header Close SFTP acts on it.
    pub tab: TabId,
    /// Shown in the panel title.
    pub session_name: String,
    /// The session's transfer queue, with the SCP backend registered on it.
    pub queue: TransferQueue,
    /// The folder the local pane starts in; the home folder when `None`.
    pub local_start: Option<PathBuf>,
    /// Asks the server whether a path exists (the SCP backend's probe), so an upload to a name
    /// that is taken can ask first. Without one every upload goes ahead and the job refuses an
    /// existing name by itself.
    pub probe: Option<Arc<dyn DestinationProbe>>,
}

/// What the app routes to [`SftpHost::update`].
#[derive(Clone, Debug)]
pub enum Event {
    /// A message of one panel.
    Panel(PanelId, Message),
    /// The shared progress timer.
    Tick,
    /// The left mouse button was released (ends a drag in whichever panel has one).
    Released,
    /// A file or folder was dropped on the main window.
    FileDropped(PathBuf),
    /// The keyboard modifiers changed (shared by every panel's row presses).
    ModifiersChanged(Modifiers),
}

impl Event {
    /// Whether the event is the progress timer or a modifier change, which cannot change windows,
    /// tabs or their status: the app leaves its window pass out for them (about five times a
    /// second while a transfer runs).
    pub fn is_progress(&self) -> bool {
        matches!(self, Self::Tick | Self::ModifiersChanged(_))
    }
}

impl From<HostEvent> for Event {
    fn from(event: HostEvent) -> Self {
        match event {
            HostEvent::Tick => Self::Tick,
            HostEvent::Released => Self::Released,
            HostEvent::FileDropped(path) => Self::FileDropped(path),
            HostEvent::ModifiersChanged(modifiers) => Self::ModifiersChanged(modifiers),
        }
    }
}

/// One session's panel: the browser and the panel's id and title.
pub struct SftpPanel {
    id: PanelId,
    title: String,
    tab: TabId,
    browser: FileBrowser,
}

impl SftpPanel {
    /// The panel and the task that fills its panes, with this computer as the local side.
    fn open(
        key: &SftpKey,
        tab: TabId,
        session_name: &str,
        remote: RemoteSide,
        queue: TransferQueue,
        local_start: Option<PathBuf>,
        cache: &FileCache,
    ) -> (Self, Task<Message>) {
        let id = key.panel_id();
        let (browser, load) = FileBrowser::open(BrowserSpec {
            scope: id.to_string(),
            remote,
            queue,
            local: Arc::new(OsFs),
            local_start,
        });
        let title = strings::sftp_title(&display_safe(session_name));
        let browser = browser.with_cache(cache).with_server_name(session_name);
        (
            Self {
                id,
                title,
                tab,
                browser,
            },
            load,
        )
    }

    pub fn id(&self) -> PanelId {
        self.id.clone()
    }

    /// The drawer's columns, sized by the sizes every drawer shares.
    fn arranged(mut self, splits: &FileSplits) -> Self {
        self.browser = self.browser.arranged(Arrangement::Columns, splits);
        self
    }

    /// Wraps a browser message as the app message that routes it back to this panel.
    fn route(id: &PanelId) -> impl Fn(Message) -> app::Message + use<> {
        let id = id.clone();
        move |message| app::Message::Sftp(Event::Panel(id.clone(), message))
    }
}

impl PanelHost<app::Message> for SftpPanel {
    fn id(&self) -> PanelId {
        self.id.clone()
    }

    fn size_key(&self) -> String {
        SFTP_SIZE_KEY.to_owned()
    }

    fn title(&self) -> &str {
        &self.title
    }

    fn icon(&self) -> &str {
        strings::SFTP_ICON
    }

    /// The bottom drawer spans the window, which suits two panes and a queue.
    fn slots(&self) -> &[Slot] {
        &[Slot::Bottom]
    }

    fn view(&self) -> Element<'_, app::Message> {
        self.browser.view().map(Self::route(&self.id))
    }

    fn header_actions(&self) -> Option<Element<'_, app::Message>> {
        let close = app::Message::Session(session::Message::Bar(self.tab, BarAction::Sftp));
        Some(
            ButtonKind::Header
                .compact(strings::SESSION_SFTP_CLOSE)
                .on_press(close)
                .into(),
        )
    }

    fn popup(&self) -> Option<Element<'_, app::Message>> {
        let route = Self::route(&self.id);
        self.browser
            .popup()
            .map(move |popup| popup.map(route).view())
    }

    /// F6 puts the cursor in the local path input, the first control of the panel.
    fn focus_changed(&mut self, focused: bool) -> Task<app::Message> {
        if focused {
            self.browser.focus_first().map(Self::route(&self.id))
        } else {
            Task::none()
        }
    }

    fn visibility_changed(&mut self, visible: bool) -> Task<app::Message> {
        self.browser.set_visible(visible);
        Task::none()
    }

    /// The drawer floats over the workspace, so the pointer leaving it must not close it in the
    /// middle of a transfer, a name edit, a delete question, a drag or an open menu.
    fn keeps_open(&self) -> bool {
        self.browser.is_busy()
    }
}

// --- Host: the panels of all sessions ---

/// The SFTP panels of the app: opens and closes one per connected session and routes their
/// messages and shared subscriptions. `App` holds one.
pub struct SftpHost {
    panels: Vec<(SftpKey, PanelId)>,
    /// Where the drawers keep the files they download to open.
    cache: FileCache,
    /// The column sizes every drawer is drawn with, shared with the app.
    splits: FileSplits,
}

impl Default for SftpHost {
    fn default() -> Self {
        Self {
            panels: Vec::new(),
            cache: FileCache::unset(),
            splits: FileSplits::default(),
        }
    }
}

impl SftpHost {
    /// The drawers opened from now on keep the files they download to open in `cache`.
    pub fn use_cache(&mut self, cache: FileCache) {
        self.cache = cache;
    }

    /// The drawers opened from now on are sized by `splits` (the saved sizes, shared with the
    /// file-manager tabs); a resize in one shows in all and is saved when it ends.
    pub fn use_splits(&mut self, splits: FileSplits) {
        self.splits = splits;
    }

    /// Opens the panel for a connected session (see the module docs). Fails if the panel of
    /// that key already exists. The returned task loads both panes.
    pub fn open_for_session(
        &mut self,
        panels: &mut Panels<app::Message>,
        spec: OpenSpec,
    ) -> Result<Task<app::Message>, RegisterError> {
        let remote = RemoteSide::Browse {
            fs: spec.remote,
            protocol: spec.protocol,
        };
        let opened = SftpPanel::open(
            &spec.key,
            spec.tab,
            &spec.session_name,
            remote,
            spec.queue,
            spec.local_start,
            &self.cache,
        );
        self.register(panels, spec.key, opened)
    }

    /// [`open_for_session`](Self::open_for_session) for a server without SFTP: the panel takes
    /// typed remote paths (see the module docs).
    pub fn open_typed_for_session(
        &mut self,
        panels: &mut Panels<app::Message>,
        spec: TypedSpec,
    ) -> Result<Task<app::Message>, RegisterError> {
        let remote = RemoteSide::Typed {
            probe: spec.probe,
            reason: None,
        };
        let opened = SftpPanel::open(
            &spec.key,
            spec.tab,
            &spec.session_name,
            remote,
            spec.queue,
            spec.local_start,
            &self.cache,
        );
        self.register(panels, spec.key, opened)
    }

    fn register(
        &mut self,
        panels: &mut Panels<app::Message>,
        key: SftpKey,
        (panel, load): (SftpPanel, Task<Message>),
    ) -> Result<Task<app::Message>, RegisterError> {
        let panel = panel.arranged(&self.splits);
        let id = panel.id();
        let load = load.map(SftpPanel::route(&id));
        panels.register(panel, Slot::Bottom)?;
        self.panels.push((key, id.clone()));
        // The new panel floats as the bottom drawer without focus; the framework tells it it is
        // visible.
        Ok(Task::batch([load, panels.open_drawer(&id)]))
    }

    /// Closes a session's panel: cancels its unfinished transfers and unregisters it. Returns
    /// `None` when the session has no panel.
    pub fn close_for_session(
        &mut self,
        panels: &mut Panels<app::Message>,
        key: &SftpKey,
    ) -> Option<Task<app::Message>> {
        let index = self.panels.iter().position(|(k, _)| k == key)?;
        let (_, id) = self.panels.remove(index);
        if let Some(panel) = panels.host::<SftpPanel>(&id) {
            panel.browser.cancel_transfers();
        }
        panels.unregister(&id);
        panels.forget(&id);
        Some(panels.sync())
    }

    /// How many sessions have a transfer queued, running or stopping (the update service counts
    /// them as activity).
    pub fn transfers_in_progress(&self, panels: &Panels<app::Message>) -> usize {
        self.open(panels)
            .filter(|browser| browser.has_unfinished_transfers())
            .count()
    }

    /// Routes an event to the panel(s) it is for.
    pub fn update(
        &mut self,
        panels: &mut Panels<app::Message>,
        event: Event,
    ) -> Task<app::Message> {
        match event {
            Event::Panel(_, Message::ViewReady { path, title }) => {
                Task::done(app::Message::ViewerRequest(ViewerRequest::Open {
                    path,
                    title,
                }))
            }
            Event::Panel(id, message) => {
                let claims = message.claims_keyboard();
                let resized = message.resize_finished();
                let task = Self::deliver(panels, &id, message);
                if resized {
                    panels.set_files_split(self.splits.get());
                }
                if claims {
                    Task::batch([task, panels.take_focus(&id)])
                } else {
                    task
                }
            }
            Event::Tick => self.broadcast(panels, &HostEvent::Tick.message()),
            Event::Released => self.broadcast(panels, &HostEvent::Released.message()),
            Event::ModifiersChanged(modifiers) => {
                self.broadcast(panels, &HostEvent::ModifiersChanged(modifiers).message())
            }
            Event::FileDropped(path) => match self.drop_target(panels) {
                Some(id) => Self::deliver(panels, &id, HostEvent::FileDropped(path).message()),
                None => Task::none(),
            },
        }
    }

    /// Ends the row drag any panel has going, without a transfer.
    pub fn cancel_drags(&self, panels: &mut Panels<app::Message>) -> Task<app::Message> {
        self.broadcast(panels, &Message::DragCancelled)
    }

    /// Whether a panel receives files dropped on the main window now (a file-manager tab under
    /// it then does not).
    pub fn takes_drop(&self, panels: &Panels<app::Message>) -> bool {
        self.drop_target(panels).is_some()
    }

    /// The panel that receives files dropped on the window: the focused one, otherwise the
    /// most recently opened one that is visible.
    fn drop_target(&self, panels: &Panels<app::Message>) -> Option<PanelId> {
        let dock = panels.dock();
        let visible = dock.visible_panels();
        let ids: Vec<PanelId> = self.panels.iter().map(|(_, id)| id.clone()).collect();
        pick_drop_target(&ids, dock.focus(), |id| visible.contains(id)).cloned()
    }

    /// The browsers of the open panels.
    fn open<'a>(
        &'a self,
        panels: &'a Panels<app::Message>,
    ) -> impl Iterator<Item = &'a FileBrowser> {
        self.panels
            .iter()
            .filter_map(|(_, id)| panels.host::<SftpPanel>(id))
            .map(|panel| &panel.browser)
    }

    fn broadcast(
        &self,
        panels: &mut Panels<app::Message>,
        message: &Message,
    ) -> Task<app::Message> {
        Task::batch(
            self.panels
                .iter()
                .map(|(_, id)| Self::deliver(panels, id, message.clone()))
                .collect::<Vec<_>>(),
        )
    }

    fn deliver(
        panels: &mut Panels<app::Message>,
        id: &PanelId,
        message: Message,
    ) -> Task<app::Message> {
        match panels.host_mut::<SftpPanel>(id) {
            Some(panel) => panel.browser.update(message).map(SftpPanel::route(id)),
            None => Task::none(),
        }
    }

    /// The browsers' shared subscriptions (see [`HostEvent::subscription`]) for the open panels.
    /// Tagged with the window, so the app can narrow it to the main window.
    pub fn subscription(&self, panels: &Panels<app::Message>) -> Subscription<FromWindow<Event>> {
        HostEvent::subscription(self.open(panels)).map(|(window, event)| (window, event.into()))
    }
}

/// Runs a browser effect with this computer as the local side, as a drawer's tasks do.
#[cfg(test)]
pub async fn run_effect(
    effect: crate::file_browser::Effect,
    remote: Option<Arc<dyn RemoteFs>>,
) -> Message {
    crate::file_browser::Filesystems::new(Arc::new(OsFs), remote)
        .run(effect)
        .await
}

#[cfg(test)]
impl SftpPanel {
    pub(crate) fn pane(&self, side: Side) -> &crate::file_browser::Pane {
        self.browser.pane(side)
    }

    pub(crate) fn drag_active(&self) -> bool {
        self.browser.drag_active()
    }

    pub(crate) fn is_typed(&self) -> bool {
        self.browser.is_typed()
    }

    pub(crate) fn step(&mut self, message: Message) -> Vec<crate::file_browser::Effect> {
        self.browser.step(message)
    }

    pub(crate) fn queue(&self) -> &TransferQueue {
        self.browser.queue()
    }

    pub(crate) fn notice(&self) -> Option<&str> {
        self.browser.notice()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use transitus_ssh::sftp::MemoryFs;
    use transitus_ssh::transfer::{TransferRequest, TransferState};

    use super::*;
    use crate::file_browser::tests::{Hold, sftp_queue};
    use crate::panels;
    use crate::panels::state::ViewItem;

    fn spec(key: &str, fs: &MemoryFs, queue: &TransferQueue, local: &Path) -> OpenSpec {
        let remote: Arc<dyn RemoteFs> = Arc::new(fs.clone());
        OpenSpec {
            key: SftpKey::new(key),
            tab: TabId::test(1),
            session_name: "test server".to_owned(),
            remote,
            queue: queue.clone(),
            protocol: TransferProtocol::Sftp,
            local_start: Some(local.to_owned()),
        }
    }

    /// A drawer panel on an in-memory server and `dir`, without running its loads.
    fn panel(key: &str, dir: &Path) -> SftpPanel {
        let fs = MemoryFs::new();
        let spec = spec(key, &fs, &sftp_queue(&fs), dir);
        let remote = RemoteSide::Browse {
            fs: spec.remote,
            protocol: spec.protocol,
        };
        SftpPanel::open(
            &spec.key,
            spec.tab,
            &spec.session_name,
            remote,
            spec.queue,
            spec.local_start,
            &FileCache::unset(),
        )
        .0
    }

    #[tokio::test]
    async fn the_header_closes_the_sftp_of_the_panels_own_tab() {
        use crate::credential_origin::probe::texts;

        let dir = tempfile::tempdir().unwrap();
        let panel = panel("one", dir.path());

        let header = PanelHost::<app::Message>::header_actions(&panel).expect("a header control");
        assert_eq!(texts(header), [strings::SESSION_SFTP_CLOSE]);
        let header = PanelHost::<app::Message>::header_actions(&panel).expect("a header control");
        let pressed = crate::panels::focus_probe::Probe::new(header)
            .activate_each(iced::keyboard::key::Named::Enter);
        let tab = TabId::test(1);
        assert_eq!(pressed.len(), 1);
        assert!(
            matches!(
                pressed[0][..],
                [app::Message::Session(session::Message::Bar(pressed, BarAction::Sftp))]
                    if pressed == tab
            ),
            "{:?}",
            pressed[0]
        );
    }

    #[tokio::test]
    async fn the_title_names_the_session_with_or_without_sftp() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            PanelHost::<app::Message>::title(&panel("one", dir.path())),
            "SFTP - test server"
        );

        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let typed = TypedSpec {
            key: SftpKey::new("typed"),
            tab: TabId::test(1),
            session_name: "router".to_owned(),
            queue: TransferQueue::current(),
            local_start: Some(dir.path().to_owned()),
            probe: None,
        };
        drop(host.open_typed_for_session(&mut panels, typed).unwrap());
        let id = SftpKey::new("typed").panel_id();
        let panel = panels.host::<SftpPanel>(&id).expect("registered");
        assert_eq!(PanelHost::<app::Message>::title(panel), "SFTP - router");
        assert!(panel.is_typed());
    }

    #[tokio::test]
    async fn a_panel_message_reaches_its_browser_and_a_name_edit_claims_the_keys() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        drop(
            host.open_for_session(
                &mut panels,
                spec("route", &fs, &sftp_queue(&fs), dir.path()),
            )
            .unwrap(),
        );
        let id = SftpKey::new("route").panel_id();

        let typed = Message::PathEdited(Side::Local, "typed".to_owned());
        drop(host.update(&mut panels, Event::Panel(id.clone(), typed)));
        let panel = panels.host::<SftpPanel>(&id).expect("registered");
        assert_eq!(panel.pane(Side::Local).input(), "typed");
        assert_eq!(panels.dock().focus(), None);

        let start = Message::NewFolderStart(Side::Local);
        drop(host.update(&mut panels, Event::Panel(id.clone(), start)));
        assert_eq!(
            panels.dock().focus(),
            Some(&id),
            "the name row takes the keys"
        );
        assert!(PanelHost::<app::Message>::keeps_open(
            panels.host::<SftpPanel>(&id).expect("registered")
        ));
    }

    #[tokio::test]
    async fn the_host_registers_a_panel_per_session_and_unregisters_it_on_close() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        let (one, two) = (SftpKey::new("session-1"), SftpKey::new("session-2"));
        assert_ne!(one.panel_id(), two.panel_id());

        let _ = host
            .open_for_session(
                &mut panels,
                spec("session-1", &fs, &sftp_queue(&fs), dir.path()),
            )
            .expect("first opens");
        let _ = host
            .open_for_session(
                &mut panels,
                spec("session-2", &fs, &sftp_queue(&fs), dir.path()),
            )
            .expect("second opens");

        for key in [&one, &two] {
            let id = key.panel_id();
            assert_eq!(panels.dock().slot_of(&id), Some(Slot::Bottom));
            let panel = panels.host::<SftpPanel>(&id).expect("registered");
            assert_eq!(panel.id(), id);
            drop(PanelHost::<app::Message>::view(panel));
        }
        let duplicate = host.open_for_session(
            &mut panels,
            spec("session-1", &fs, &sftp_queue(&fs), dir.path()),
        );
        assert!(
            matches!(duplicate, Err(RegisterError::Duplicate(_))),
            "one panel per session"
        );
        drop(host.subscription(&panels));

        assert_eq!(
            panels.dock().drawer(),
            Some(&two.panel_id()),
            "the newest panel opens as the drawer"
        );
        assert_eq!(panels.dock().focus(), None, "without taking the keys");
        assert_eq!(
            panels.dock().plan(Slot::Bottom).extent(),
            crate::panels::dock::STRIP_THICKNESS,
            "and floats over the session instead of shrinking it"
        );
        let _ = panels.update(crate::panels::Message::TabClicked(one.panel_id()));
        assert_eq!(panels.dock().drawer(), Some(&one.panel_id()));
        assert!(host.close_for_session(&mut panels, &one).is_some());
        assert_eq!(
            panels.dock().drawer(),
            None,
            "closing the drawer's session closes the drawer"
        );
        assert!(
            !panels
                .dock()
                .layout()
                .panels
                .contains_key(one.panel_id().as_str()),
            "forgotten"
        );
        assert!(panels.host::<SftpPanel>(&one.panel_id()).is_none());
        assert!(!panels.dock().is_registered(&one.panel_id()));
        assert!(
            panels.host::<SftpPanel>(&two.panel_id()).is_some(),
            "the other stays"
        );
        assert!(
            host.close_for_session(&mut panels, &one).is_none(),
            "closing twice is harmless"
        );
        // The key can be used again for a later connection.
        let _ = host
            .open_for_session(
                &mut panels,
                spec("session-1", &fs, &sftp_queue(&fs), dir.path()),
            )
            .expect("reopens");
    }

    #[tokio::test]
    async fn closing_a_session_cancels_its_unfinished_transfers() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        let queue = TransferQueue::current();
        queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
        let _ = host
            .open_for_session(&mut panels, spec("busy", &fs, &queue, dir.path()))
            .unwrap();
        let running = queue
            .enqueue(TransferRequest::upload(TransferProtocol::Sftp, "a", "/a"))
            .unwrap();
        let waiting = {
            queue.set_max_concurrent(1);
            queue
                .enqueue(TransferRequest::upload(TransferProtocol::Sftp, "b", "/b"))
                .unwrap()
        };
        while queue.job(running).unwrap().state != TransferState::Running {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(host.subscription(&panels));

        let _ = host
            .close_for_session(&mut panels, &SftpKey::new("busy"))
            .expect("open");

        assert_eq!(
            queue.wait(running).await.unwrap().state,
            TransferState::Cancelled
        );
        assert_eq!(
            queue.wait(waiting).await.unwrap().state,
            TransferState::Cancelled
        );
    }

    #[tokio::test]
    async fn dropped_files_go_to_the_focused_panel_else_the_newest_visible_one() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        for key in ["a", "b"] {
            let _ = host
                .open_for_session(&mut panels, spec(key, &fs, &sftp_queue(&fs), dir.path()))
                .unwrap();
        }
        let (a, b) = (SftpKey::new("a").panel_id(), SftpKey::new("b").panel_id());

        assert_eq!(host.drop_target(&panels), Some(b.clone()), "newest visible");

        drop(panels.update(panels::Message::FocusNext));
        let focused = panels.dock().focus().cloned().expect("a panel has focus");
        assert!(focused == a || focused == b);
        assert_eq!(host.drop_target(&panels), Some(focused));

        let mut empty = SftpHost::default();
        assert_eq!(empty.drop_target(&panels), None);
        drop(empty.update(&mut panels, Event::FileDropped(PathBuf::from("x"))));
    }

    #[tokio::test]
    async fn a_hidden_drawer_takes_no_dropped_files() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        let _ = host
            .open_for_session(&mut panels, spec("a", &fs, &sftp_queue(&fs), dir.path()))
            .unwrap();
        assert!(host.takes_drop(&panels));

        drop(panels.update(panels::Message::ToggleView(ViewItem::Drawer)));

        assert!(!host.takes_drop(&panels));
    }

    #[tokio::test]
    async fn focusing_a_panel_lands_in_its_own_local_path_input() {
        use crate::panels::focus_probe::{Probe, named};

        let dir = tempfile::tempdir().unwrap();
        let mut one = panel("one", dir.path());
        let mut other = panel("other", dir.path());

        let gained = PanelHost::focus_changed(&mut one, true);
        let lost = PanelHost::focus_changed(&mut one, false);
        let mut probe = Probe::new(PanelHost::view(&one));
        assert_eq!(probe.focused(), None, "nothing is focused before the hook");
        assert_eq!(probe.apply(lost), 0, "losing focus does not touch widgets");
        assert_eq!(probe.apply(gained), 1);
        assert_eq!(
            probe.focused(),
            Some(named(format!(
                "sftp-path-local-{}",
                SftpKey::new("one").panel_id()
            )))
        );

        // Another panel's hook finds nothing here: ids are per panel, so two panels on screen
        // never steal each other's focus.
        let foreign = PanelHost::focus_changed(&mut other, true);
        let mut probe = Probe::new(PanelHost::view(&one));
        probe.apply(foreign);
        assert_eq!(probe.focused(), None);
    }

    #[tokio::test]
    async fn the_window_losing_focus_unfocuses_the_path_input() {
        use crate::panels::focus_probe::{blur_round_trip, named};

        let dir = tempfile::tempdir().unwrap();
        let (held, after) = blur_round_trip(panel("one", dir.path()), Slot::Bottom);

        assert_eq!(
            held,
            Some(named(format!(
                "sftp-path-local-{}",
                SftpKey::new("one").panel_id()
            )))
        );
        assert_eq!(after, None);
    }

    #[tokio::test]
    async fn moving_focus_to_the_workspace_unfocuses_the_path_input() {
        use crate::panels::focus_probe::{focus_round_trip, named};

        let dir = tempfile::tempdir().unwrap();
        let (held, after) = focus_round_trip(panel("one", dir.path()), Slot::Bottom);

        assert_eq!(
            held,
            Some(named(format!(
                "sftp-path-local-{}",
                SftpKey::new("one").panel_id()
            )))
        );
        assert_eq!(after, None);
    }

    #[tokio::test]
    async fn pointer_focus_in_the_drawer_leaves_the_open_name_field_with_the_cursor() {
        use crate::panels::focus_probe::{Probe, named};

        let dir = tempfile::tempdir().unwrap();
        let mut panels = Panels::<app::Message>::default();
        let panel = panel("one", dir.path());
        let id = panel.id();
        panels.register(panel, Slot::Bottom).expect("registers");
        let _ = panels.open_drawer(&id);
        let panel = panels.host_mut::<SftpPanel>(&id).expect("the panel");
        let start = panel.browser.update(Message::NewFolderStart(Side::Local));
        let claimed = panels.take_focus(&id);
        let pressed = panels.update(panels::Message::PanelPressed(id.clone()));
        let panel = panels.host::<SftpPanel>(&id).expect("the panel");
        let edit = named(format!("sftp-edit-local-{id}"));

        let mut probe = Probe::new(PanelHost::view(panel));
        probe.apply(start);
        probe.apply(claimed);
        probe.apply(pressed);

        assert_eq!(panels.dock().focus(), Some(&id));
        assert_eq!(probe.focused(), Some(edit), "no hook moved the cursor away");
    }

    #[tokio::test]
    async fn events_for_a_closed_panel_are_dropped() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        drop(host.update(
            &mut panels,
            Event::Panel(SftpKey::new("gone").panel_id(), Message::Tick),
        ));
        drop(host.update(&mut panels, Event::Tick));
        drop(host.update(&mut panels, Event::Released));
    }

    #[tokio::test]
    async fn every_drawer_draws_with_the_shared_columns_and_a_finished_resize_is_saved() {
        use crate::file_browser::SplitHandle;
        use crate::panels::state::FileSplitPrefs;
        use crate::widgets::split::SplitChange;

        let config = tempfile::tempdir().unwrap();
        let mut panels = Panels::<app::Message>::default();
        panels.load_persisted(config.path());
        let splits = FileSplits::new(panels.files_split());
        let mut host = SftpHost::default();
        host.use_splits(splits.clone());
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        for key in ["one", "two"] {
            drop(
                host.open_for_session(&mut panels, spec(key, &fs, &sftp_queue(&fs), dir.path()))
                    .unwrap(),
            );
        }
        let (one, two) = (
            SftpKey::new("one").panel_id(),
            SftpKey::new("two").panel_id(),
        );
        let browser = |panels: &Panels<app::Message>, id: &PanelId| {
            let panel = panels.host::<SftpPanel>(id).expect("registered");
            (panel.browser.arrangement(), panel.browser.splits().get())
        };
        assert_eq!(browser(&panels, &one).0, Arrangement::Columns);

        let resize = |finished| {
            Message::Resized(
                SplitHandle::Panes,
                SplitChange {
                    fraction: 0.25,
                    finished,
                },
            )
        };
        let expected =
            Arrangement::Columns.resized(FileSplitPrefs::default(), SplitHandle::Panes, 0.25);
        drop(host.update(&mut panels, Event::Panel(one.clone(), resize(false))));
        assert_eq!(
            browser(&panels, &two),
            (Arrangement::Columns, expected),
            "the other drawer follows at once"
        );
        assert_eq!(
            panels.files_split(),
            FileSplitPrefs::default(),
            "not saved while the drag goes on"
        );

        drop(host.update(&mut panels, Event::Panel(one.clone(), resize(true))));
        assert_eq!(panels.files_split(), expected);
        let mut restarted = Panels::<app::Message>::default();
        restarted.load_persisted(config.path());
        assert_eq!(
            restarted.files_split(),
            expected,
            "the next run starts there"
        );
    }
}
