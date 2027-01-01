//! SSH warnings raised while a file tab connects, which has no terminal session to hear them.

use std::pin::pin;

use tokio::sync::broadcast::{self, error::RecvError, error::TryRecvError};
use transitus_ssh::events::{SshEvent, SshWarning};

use crate::session::status_bar::Warning;

/// Collects the warnings of the connections that send to one event channel.
pub(super) struct WarningCollector {
    events: broadcast::Receiver<SshEvent>,
    warnings: Vec<SshWarning>,
}

impl WarningCollector {
    /// Hears what is sent from now on, so subscribe before the connect starts.
    pub fn new(events: broadcast::Receiver<SshEvent>) -> Self {
        Self {
            events,
            warnings: Vec::new(),
        }
    }

    /// Runs `connect` to its end; returns its output and the warnings sent meanwhile.
    pub async fn run<T>(mut self, connect: impl Future<Output = T>) -> (T, Vec<SshWarning>) {
        let mut connect = pin!(connect);
        // The channel is bounded, so it is read while the connect runs, not only after it.
        let output = loop {
            tokio::select! {
                output = &mut connect => break output,
                event = self.events.recv() => match event {
                    Ok(event) => self.keep(event),
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => break connect.await,
                },
            }
        };
        loop {
            match self.events.try_recv() {
                Ok(event) => self.keep(event),
                Err(TryRecvError::Lagged(_)) => {}
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
        (output, self.warnings)
    }

    /// The warnings as the user sees them, each line once: every attempt and hop repeats them.
    pub fn lines(warnings: &[SshWarning]) -> Vec<String> {
        let mut lines = Vec::new();
        for warning in warnings {
            let line = Warning::Ssh(warning.clone()).text();
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
        lines
    }

    fn keep(&mut self, event: SshEvent) {
        if let SshEvent::Warning(warning) = event {
            self.warnings.push(warning);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn warning(text: &str) -> SshWarning {
        SshWarning::KnownHostsUnreadable(text.into())
    }

    #[tokio::test]
    async fn warnings_outlive_more_later_events_than_the_channel_holds() {
        let (events, heard) = broadcast::channel(4);
        let connect = async move {
            let _ = events.send(SshEvent::Warning(warning("first")));
            for _ in 0..16 {
                tokio::task::yield_now().await;
                let _ = events.send(SshEvent::Banner("motd".into()));
            }
            let _ = events.send(SshEvent::Warning(warning("last")));
        };

        let ((), warnings) = WarningCollector::new(heard).run(connect).await;

        assert_eq!(warnings, [warning("first"), warning("last")]);
    }

    #[tokio::test]
    async fn a_lagging_collector_carries_on() {
        let (events, heard) = broadcast::channel(2);
        let connect = async move {
            let burst = || {
                for _ in 0..8 {
                    let _ = events.send(SshEvent::Banner("motd".into()));
                }
            };
            burst();
            tokio::task::yield_now().await;
            let _ = events.send(SshEvent::Warning(warning("during")));
            for _ in 0..8 {
                tokio::task::yield_now().await;
                let _ = events.send(SshEvent::Banner("motd".into()));
            }
            burst();
            let _ = events.send(SshEvent::Warning(warning("at the end")));
        };

        let ((), warnings) = WarningCollector::new(heard).run(connect).await;

        assert_eq!(warnings, [warning("during"), warning("at the end")]);
    }
}
