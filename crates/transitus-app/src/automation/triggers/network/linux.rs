//! Linux network changes from NetworkManager on the system D-Bus (see `network`): its
//! `StateChanged` signal and changes of its `PrimaryConnection` and `Connectivity` properties,
//! which also report a move from one network to another while the state stays "connected". A
//! machine without NetworkManager (or without a system bus) reports nothing: the thread ends
//! at once and the receiver closes.

use std::thread;

use iced::futures::executor::block_on;
use iced::futures::{StreamExt, stream};
use tokio::sync::{mpsc, oneshot};
use zbus::Connection;
use zbus::zvariant::OwnedObjectPath;

use super::NetworkWatcher;

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager",
    gen_blocking = false
)]
trait NetworkManager {
    #[zbus(signal)]
    fn state_changed(&self, state: u32) -> zbus::Result<()>;

    #[zbus(property)]
    fn primary_connection(&self) -> zbus::Result<OwnedObjectPath>;

    #[zbus(property)]
    fn connectivity(&self) -> zbus::Result<u32>;
}

/// NetworkManager's change reports, watched by a thread of their own. Stopping the watcher ends
/// the thread without waiting for it.
#[derive(Default)]
pub struct NetworkManagerWatcher {
    stop: Option<oneshot::Sender<()>>,
}

impl NetworkManagerWatcher {
    async fn forward(
        sender: mpsc::UnboundedSender<()>,
        stopped: oneshot::Receiver<()>,
    ) -> zbus::Result<()> {
        let connection = Connection::system().await?;
        let manager = NetworkManagerProxy::new(&connection).await?;
        let state = manager.receive_state_changed().await?.map(|_| true);
        let primary = manager
            .receive_primary_connection_changed()
            .await
            .map(|_| true);
        let connectivity = manager.receive_connectivity_changed().await.map(|_| true);
        let changes = stream::select_all([state.boxed(), primary.boxed(), connectivity.boxed()]);
        let stop = stream::once(stopped).map(|_| false);
        let mut merged = stream::select(changes, stop);
        while let Some(true) = merged.next().await {
            if sender.send(()).is_err() {
                break;
            }
        }
        Ok(())
    }
}

impl NetworkWatcher for NetworkManagerWatcher {
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<()>> {
        self.stop();
        let (sender, receiver) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel();
        let spawned = thread::Builder::new()
            .name("network-changes".to_owned())
            .spawn(move || {
                if let Err(err) = block_on(Self::forward(sender, stopped)) {
                    tracing::debug!(error = %err, "NetworkManager changes are not available");
                }
            });
        if let Err(err) = spawned {
            tracing::debug!(error = %err, "the network change thread could not start");
            return None;
        }
        self.stop = Some(stop);
        Some(receiver)
    }

    fn stop(&mut self) {
        self.stop = None;
    }
}
