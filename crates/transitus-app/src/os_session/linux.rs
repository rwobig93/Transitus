//! Linux screen lock and suspend events from systemd-logind on the system D-Bus (see
//! `os_session`): the manager's `PrepareForSleep(true)`, and the session's `Lock` signal (sent by
//! `loginctl lock-session`) and its `LockedHint` turning true (set by desktop shells such as
//! GNOME and KDE when they lock). Nothing here touches the display server, so Wayland and X11 are
//! alike.

use std::collections::HashMap;
use std::future::ready;
use std::pin::Pin;
use std::thread;
use std::time::Duration;

use iced::futures::executor::block_on;
use iced::futures::{Stream, StreamExt, stream};
use tokio::sync::{mpsc, oneshot};
use zbus::Connection;
use zbus::fdo::{PropertiesChanged, PropertiesProxy};
use zbus::proxy::CacheProperties;
use zbus::zvariant::{OwnedObjectPath, Value};

use super::{SessionEvent, SessionEventSource};

const LOGIN1: &str = "org.freedesktop.login1";
const SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";

/// How long [`LinuxSource::start`] waits for the bus to connect and the subscriptions to stand.
const READY_TIMEOUT: Duration = Duration::from_secs(5);

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1",
    gen_blocking = false
)]
trait Manager {
    fn get_session(&self, session_id: &str) -> zbus::Result<OwnedObjectPath>;

    #[zbus(signal)]
    fn prepare_for_sleep(&self, start: bool) -> zbus::Result<()>;
}

/// A logind session; the default path is the caller's own session, which logind resolves for
/// method calls only: signals come from the session's real path.
#[zbus::proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1/session/auto",
    gen_blocking = false
)]
trait Session {
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;

    #[zbus(signal)]
    fn lock(&self) -> zbus::Result<()>;
}

/// A logind signal the source listens to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LogindSignal {
    /// `true` right before a suspend or hibernation, `false` after it.
    PrepareForSleep(bool),
    Lock,
    LockedHint(bool),
}

impl LogindSignal {
    /// The event the signal reports, if any.
    pub(super) fn event(self) -> Option<SessionEvent> {
        match self {
            Self::PrepareForSleep(true) => Some(SessionEvent::Suspending),
            Self::Lock | Self::LockedHint(true) => Some(SessionEvent::ScreenLocked),
            Self::PrepareForSleep(false) | Self::LockedHint(false) => None,
        }
    }

    /// The `LockedHint` change in a `PropertiesChanged` signal of `interface`.
    pub(super) fn from_properties(
        interface: &str,
        changed: &HashMap<&str, Value<'_>>,
    ) -> Option<Self> {
        if interface != SESSION_INTERFACE {
            return None;
        }
        match changed.get("LockedHint")? {
            Value::Bool(locked) => Some(Self::LockedHint(*locked)),
            _ => None,
        }
    }

    fn from_changed(signal: &PropertiesChanged) -> Option<Self> {
        let args = signal.args().ok()?;
        Self::from_properties(args.interface_name().as_str(), args.changed_properties())
    }
}

/// The bus logind is reached on.
#[derive(Clone, Debug)]
pub enum Bus {
    System,
    /// A D-Bus address, for tests.
    #[cfg_attr(not(test), allow(dead_code, reason = "tests start a private bus"))]
    Address(String),
}

impl Bus {
    async fn connect(&self) -> zbus::Result<Connection> {
        match self {
            Self::System => Connection::system().await,
            Self::Address(address) => {
                zbus::connection::Builder::address(address.as_str())?
                    .build()
                    .await
            }
        }
    }
}

/// The three subscriptions, merged.
struct Signals {
    stream: Pin<Box<dyn Stream<Item = LogindSignal> + Send>>,
}

impl Signals {
    async fn subscribe(bus: &Bus) -> zbus::Result<Self> {
        let connection = bus.connect().await?;
        let manager = ManagerProxy::new(&connection).await?;
        let caller = SessionProxy::builder(&connection)
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let path = manager.get_session(&caller.id().await?).await?;
        let session = SessionProxy::builder(&connection)
            .path(path.clone())?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let properties = PropertiesProxy::builder(&connection)
            .destination(LOGIN1)?
            .path(path)?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;

        let sleep = manager
            .receive_prepare_for_sleep()
            .await?
            .filter_map(|signal| {
                ready(
                    signal
                        .args()
                        .ok()
                        .map(|args| LogindSignal::PrepareForSleep(*args.start())),
                )
            });
        let lock = session.receive_lock().await?.map(|_| LogindSignal::Lock);
        let hint = properties
            .receive_properties_changed()
            .await?
            .filter_map(|signal| ready(LogindSignal::from_changed(&signal)));
        Ok(Self {
            stream: Box::pin(stream::select_all([
                sleep.boxed(),
                lock.boxed(),
                hint.boxed(),
            ])),
        })
    }

    /// Sends the events until `stopped` resolves, the bus goes away or nobody listens.
    async fn forward(
        self,
        sender: mpsc::UnboundedSender<SessionEvent>,
        stopped: oneshot::Receiver<()>,
    ) {
        let events = self
            .stream
            .filter_map(|signal| ready(signal.event()))
            .map(Some)
            .chain(stream::once(ready(None)));
        let stop = stream::once(stopped).map(|_| None);
        let mut merged = stream::select(events, stop);
        while let Some(Some(event)) = merged.next().await {
            if sender.send(event).is_err() {
                break;
            }
        }
    }
}

/// logind's signals, watched by a thread of their own. Dropping the source ends the thread
/// without waiting for it.
pub struct LinuxSource {
    bus: Bus,
    stop: Option<oneshot::Sender<()>>,
}

impl LinuxSource {
    pub fn new(bus: Bus) -> Self {
        Self { bus, stop: None }
    }
}

impl SessionEventSource for LinuxSource {
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        self.stop = None;
        let (sender, receiver) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel();
        let (ready, subscribed) = std::sync::mpsc::sync_channel(1);
        let bus = self.bus.clone();
        let spawned = thread::Builder::new()
            .name("session-events".to_owned())
            .spawn(move || {
                block_on(async move {
                    match Signals::subscribe(&bus).await {
                        Ok(signals) => {
                            let _ = ready.send(Ok(()));
                            signals.forward(sender, stopped).await;
                        }
                        Err(err) => {
                            let _ = ready.send(Err(err));
                        }
                    }
                });
            });
        if let Err(err) = spawned {
            tracing::debug!(error = %err, "the session event thread could not start");
            return None;
        }
        match subscribed.recv_timeout(READY_TIMEOUT) {
            Ok(Ok(())) => {
                self.stop = Some(stop);
                Some(receiver)
            }
            Ok(Err(err)) => {
                tracing::debug!(error = %err, "logind session events are not available");
                None
            }
            Err(_) => {
                tracing::debug!("logind did not answer in time; its session events are not used");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    use zbus::names::BusName;
    use zbus::zvariant::ObjectPath;

    use super::*;

    #[test]
    fn the_signals_map_to_suspend_and_screen_lock() {
        assert_eq!(
            LogindSignal::PrepareForSleep(true).event(),
            Some(SessionEvent::Suspending)
        );
        assert_eq!(LogindSignal::PrepareForSleep(false).event(), None);
        assert_eq!(LogindSignal::Lock.event(), Some(SessionEvent::ScreenLocked));
        assert_eq!(
            LogindSignal::LockedHint(true).event(),
            Some(SessionEvent::ScreenLocked)
        );
        assert_eq!(LogindSignal::LockedHint(false).event(), None);
    }

    #[test]
    fn only_a_session_locked_hint_change_is_read_from_properties_changed() {
        let changed = |name, value: Value<'static>| HashMap::from([(name, value)]);
        assert_eq!(
            LogindSignal::from_properties(SESSION_INTERFACE, &changed("LockedHint", true.into())),
            Some(LogindSignal::LockedHint(true))
        );
        assert_eq!(
            LogindSignal::from_properties(SESSION_INTERFACE, &changed("LockedHint", false.into())),
            Some(LogindSignal::LockedHint(false))
        );
        assert_eq!(
            LogindSignal::from_properties(SESSION_INTERFACE, &changed("Active", true.into())),
            None
        );
        assert_eq!(
            LogindSignal::from_properties(SESSION_INTERFACE, &changed("LockedHint", 1u32.into())),
            None
        );
        assert_eq!(
            LogindSignal::from_properties(
                "org.freedesktop.login1.User",
                &changed("LockedHint", true.into())
            ),
            None
        );
    }

    #[test]
    fn without_a_bus_the_source_is_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let address = format!("unix:path={}", dir.path().join("no-bus").display());
        assert!(LinuxSource::new(Bus::Address(address)).start().is_none());
    }

    const SESSION_PATH: &str = "/org/freedesktop/login1/session/_31";

    /// A private `dbus-daemon` with a configuration of its own, stopped on drop.
    struct PrivateBus {
        daemon: Child,
        address: String,
        _dir: tempfile::TempDir,
    }

    impl PrivateBus {
        /// `None` (with a SKIPPED line) when `dbus-daemon` is not installed, unless
        /// `TRANSITUS_REQUIRE_DBUS=1` makes that a failure.
        fn start() -> Option<Self> {
            let dir = tempfile::tempdir().expect("tempdir");
            let config = dir.path().join("bus.conf");
            std::fs::write(
                &config,
                format!(
                    "<busconfig><type>session</type><listen>unix:path={}</listen>\
                     <auth>EXTERNAL</auth><policy context=\"default\">\
                     <allow send_destination=\"*\" eavesdrop=\"true\"/><allow eavesdrop=\"true\"/>\
                     <allow own=\"*\"/></policy></busconfig>",
                    dir.path().join("bus").display()
                ),
            )
            .expect("config");
            let spawned = Command::new("dbus-daemon")
                .arg(format!("--config-file={}", config.display()))
                .args(["--nofork", "--print-address=1"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn();
            let mut daemon = match spawned {
                Ok(daemon) => daemon,
                Err(err) => {
                    assert!(
                        std::env::var_os("TRANSITUS_REQUIRE_DBUS").is_none(),
                        "dbus-daemon is required: {err}"
                    );
                    eprintln!("SKIPPED: no dbus-daemon ({err})");
                    return None;
                }
            };
            let mut address = String::new();
            BufReader::new(daemon.stdout.take().expect("stdout"))
                .read_line(&mut address)
                .expect("the bus address");
            assert!(!address.trim().is_empty(), "dbus-daemon did not start");
            Some(Self {
                daemon,
                address: address.trim().to_owned(),
                _dir: dir,
            })
        }
    }

    impl Drop for PrivateBus {
        fn drop(&mut self) {
            let _ = self.daemon.kill();
            let _ = self.daemon.wait();
        }
    }

    struct FakeManager;

    #[zbus::interface(name = "org.freedesktop.login1.Manager")]
    impl FakeManager {
        fn get_session(&self, session_id: &str) -> zbus::fdo::Result<OwnedObjectPath> {
            if session_id == "1" {
                Ok(ObjectPath::from_static_str_unchecked(SESSION_PATH).into())
            } else {
                Err(zbus::fdo::Error::Failed("no such session".to_owned()))
            }
        }
    }

    struct FakeSession;

    #[zbus::interface(name = "org.freedesktop.login1.Session")]
    impl FakeSession {
        #[zbus(property)]
        fn id(&self) -> String {
            "1".to_owned()
        }
    }

    /// Claims logind's name on `bus` and serves the manager and the caller's session.
    async fn fake_logind(bus: &PrivateBus) -> Connection {
        let build = zbus::connection::Builder::address(bus.address.as_str())
            .expect("address")
            .name(LOGIN1)
            .expect("name")
            .serve_at("/org/freedesktop/login1", FakeManager)
            .expect("manager")
            .serve_at("/org/freedesktop/login1/session/auto", FakeSession)
            .expect("session")
            .build();
        tokio::time::timeout(Duration::from_secs(10), build)
            .await
            .expect("the bus answers in time")
            .expect("the fake logind connects")
    }

    async fn emit<B>(logind: &Connection, path: &str, interface: &str, name: &str, body: &B)
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        logind
            .emit_signal(None::<BusName<'_>>, path, interface, name, body)
            .await
            .expect("emit");
    }

    async fn locked_hint(logind: &Connection, interface: &str, locked: bool) {
        let changed = HashMap::from([("LockedHint", Value::from(locked))]);
        emit(
            logind,
            SESSION_PATH,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &(interface, changed, Vec::<&str>::new()),
        )
        .await;
    }

    async fn next(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> Option<SessionEvent> {
        tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("in time")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_source_reports_a_fake_logind_s_lock_locked_hint_and_sleep() {
        let Some(bus) = PrivateBus::start() else {
            return;
        };
        let address = Bus::Address(bus.address.clone());
        assert!(
            tokio::task::block_in_place(|| LinuxSource::new(address.clone()).start()).is_none(),
            "a bus without logind is unavailable"
        );

        let logind = fake_logind(&bus).await;
        let mut source = LinuxSource::new(address);
        let mut events = tokio::task::block_in_place(|| source.start()).expect("subscribed");

        let manager = ("/org/freedesktop/login1", "org.freedesktop.login1.Manager");
        emit(&logind, manager.0, manager.1, "PrepareForSleep", &(false,)).await;
        locked_hint(&logind, SESSION_INTERFACE, false).await;
        locked_hint(&logind, "org.freedesktop.login1.User", true).await;

        emit(&logind, manager.0, manager.1, "PrepareForSleep", &(true,)).await;
        assert_eq!(next(&mut events).await, Some(SessionEvent::Suspending));
        emit(&logind, SESSION_PATH, SESSION_INTERFACE, "Lock", &()).await;
        assert_eq!(next(&mut events).await, Some(SessionEvent::ScreenLocked));
        locked_hint(&logind, SESSION_INTERFACE, true).await;
        assert_eq!(next(&mut events).await, Some(SessionEvent::ScreenLocked));

        drop(source);
        assert_eq!(next(&mut events).await, None, "dropping the source ends it");
    }
}
