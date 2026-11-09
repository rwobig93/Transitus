//! Blocking probes of the local machine that an editor's pickers offer: the PC/SC service's
//! smart card readers and the monitors. Both can stall (the PC/SC service takes seconds to
//! answer when it is starting), so an editor lists them on a blocking thread after its form is
//! on screen and only when an RDP form needs them; SSH and the other protocols never ask.

use std::sync::Arc;

use transitus_display::Monitor;

/// Where an editor lists the local smart card readers from (tests replace it).
#[derive(Clone)]
pub struct ReaderSource(Arc<dyn Fn() -> Vec<String> + Send + Sync>);

impl ReaderSource {
    pub fn new(list: impl Fn() -> Vec<String> + Send + Sync + 'static) -> Self {
        Self(Arc::new(list))
    }

    /// The readers, listed on a blocking thread: the PC/SC service can take a while to answer.
    pub async fn list(self) -> Vec<String> {
        tokio::task::spawn_blocking(move || (self.0)())
            .await
            .unwrap_or_default()
    }
}

impl Default for ReaderSource {
    fn default() -> Self {
        Self::new(transitus_rdp::SmartCardShare::local_readers)
    }
}

/// What the probes found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostChoices {
    pub monitors: Vec<Monitor>,
    pub readers: Vec<String>,
}

/// Lists the local monitors and smart card readers together, off the UI thread.
#[derive(Clone)]
pub struct HostProbe {
    monitors: fn() -> Vec<Monitor>,
    readers: ReaderSource,
}

impl Default for HostProbe {
    fn default() -> Self {
        Self::new(crate::monitors::local_monitors, ReaderSource::default())
    }
}

impl HostProbe {
    pub fn new(monitors: fn() -> Vec<Monitor>, readers: ReaderSource) -> Self {
        Self { monitors, readers }
    }

    /// The reader source, for the "refresh readers" button.
    pub fn readers(&self) -> ReaderSource {
        self.readers.clone()
    }

    /// Lists the monitors and the readers on one blocking thread.
    pub async fn list(self) -> Arc<HostChoices> {
        let Self { monitors, readers } = self;
        Arc::new(
            tokio::task::spawn_blocking(move || HostChoices {
                monitors: monitors(),
                readers: (readers.0)(),
            })
            .await
            .unwrap_or_default(),
        )
    }
}

#[cfg(test)]
pub mod test_support {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use iced::Task;
    use iced::futures::StreamExt;

    use super::*;

    /// A probe that finds `readers` and no monitors, and how many times it listed the readers.
    pub fn counting_probe(readers: &[&str]) -> (HostProbe, Arc<AtomicUsize>) {
        let listed = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&listed);
        let names: Vec<String> = readers.iter().map(|name| (*name).to_owned()).collect();
        let source = ReaderSource::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            names.clone()
        });
        (HostProbe::new(Vec::new, source), listed)
    }

    /// The messages `task` yields once its futures and blocking work finished.
    pub async fn outputs<M: Send + 'static>(task: Task<M>) -> Vec<M> {
        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let mut messages = Vec::new();
        while let Some(action) = stream.next().await {
            if let iced_runtime::Action::Output(message) = action {
                messages.push(message);
            }
        }
        messages
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn the_probe_lists_readers_and_monitors_on_a_blocking_thread() {
        let caller = std::thread::current().id();
        let listed = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&listed);
        let readers = ReaderSource::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            assert_ne!(
                std::thread::current().id(),
                caller,
                "off the caller's thread"
            );
            vec!["Fake Reader 0".to_owned()]
        });

        let found = HostProbe::new(Vec::new, readers).list().await;

        assert_eq!(found.readers, ["Fake Reader 0"]);
        assert!(found.monitors.is_empty());
        assert_eq!(listed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_reader_source_answers_what_it_lists() {
        let readers = ReaderSource::new(|| vec!["Fake Reader 0".to_owned()]);

        assert_eq!(readers.list().await, ["Fake Reader 0"]);
    }
}
