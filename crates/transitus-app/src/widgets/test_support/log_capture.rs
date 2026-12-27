//! A log writer that keeps what was written.

use std::sync::{Arc, Mutex};

/// Everything logged by every test in this binary.
#[derive(Clone, Default)]
pub(crate) struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl Capture {
    /// The process-wide capture, installed by the first test that asks: a scoped subscriber
    /// misses an event whose callsite another test thread registers at the same moment. No
    /// other code in this binary sets a global subscriber.
    pub(crate) fn global() -> &'static Self {
        static CAPTURE: std::sync::OnceLock<Capture> = std::sync::OnceLock::new();
        CAPTURE.get_or_init(|| {
            let capture = Capture::default();
            tracing::subscriber::set_global_default(
                tracing_subscriber::fmt()
                    .with_writer(capture.clone())
                    .with_max_level(tracing::Level::TRACE)
                    .finish(),
            )
            .expect("no other test sets a global subscriber");
            capture
        })
    }

    pub(crate) fn logged(&self) -> String {
        String::from_utf8(self.0.lock().expect("lock").clone()).expect("utf8")
    }
}
