//! Clipboard transfers with a hard timeout and cancellation.
//!
//! Remote clipboards hang: a peer that announces content and never delivers it, or a local
//! clipboard owner that never answers (Wayland), froze Remmina and xrdp sessions
//! (Remmina #1886, xrdp #2596, #469). Here every transfer is a future that ends within the
//! bridge's timeout, can be aborted, and is superseded by the next transfer in the same
//! direction; nothing ever waits on a peer without a deadline.
//!
//! # Split of responsibilities
//!
//! The protocol crate performs the transfer (CLIPRDR, VNC extended clipboard) and hands it to
//! [`ClipboardBridge::send`] or [`ClipboardBridge::receive`] as a future; this module owns the
//! timeout, abort and supersede rules. Dropping the protocol's future (on timeout or abort)
//! must leave its channel usable, for example by discarding a late response.
//!
//! # Security
//!
//! The bridge moves whatever it is given and has no policy. Which directions are enabled is
//! the calling protocol crate's decision, deny-by-default like OSC 52 (research security.md
//! section 7); vault secrets are never handed to it automatically.

use std::fmt::Display;
use std::future::Future;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

/// Clipboard content. Text only for now; images and files are later formats.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardContent {
    Text(String),
}

impl ClipboardContent {
    pub fn byte_len(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
        }
    }
}

/// Why a clipboard transfer did not deliver.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ClipboardError {
    #[error("the clipboard transfer did not finish within {0:?}")]
    TimedOut(Duration),
    #[error("the clipboard transfer was cancelled")]
    Aborted,
    #[error("the clipboard content is larger than {limit} bytes")]
    TooLarge { limit: usize },
    #[error("the clipboard transfer failed: {0}")]
    Transfer(String),
}

/// The direction of a transfer; one transfer per direction is in flight at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    ToRemote,
    FromRemote,
}

/// Starts clipboard transfers under a timeout; see the module docs.
#[derive(Debug)]
pub struct ClipboardBridge {
    timeout: Duration,
    max_bytes: usize,
    /// Cancelled when the transfer ends, is aborted or superseded.
    in_flight: [Option<CancellationToken>; 2],
}

impl Default for ClipboardBridge {
    fn default() -> Self {
        Self::new(Self::DEFAULT_TIMEOUT, Self::DEFAULT_MAX_BYTES)
    }
}

impl ClipboardBridge {
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
    pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;

    pub fn new(timeout: Duration, max_bytes: usize) -> Self {
        Self {
            timeout,
            max_bytes,
            in_flight: [None, None],
        }
    }

    /// Sends `content` through the protocol's `transfer`. Content over the size limit is
    /// refused without calling it.
    pub fn send<F, E>(
        &mut self,
        content: ClipboardContent,
        transfer: impl FnOnce(ClipboardContent) -> F,
    ) -> impl Future<Output = Result<(), ClipboardError>> + Send + 'static
    where
        F: Future<Output = Result<(), E>> + Send + 'static,
        E: Display,
    {
        let limit = self.max_bytes;
        let fits = content.byte_len() <= limit;
        let transfer = fits.then(|| transfer(content));
        self.start(Direction::ToRemote, async move {
            match transfer {
                Some(transfer) => transfer
                    .await
                    .map_err(|e| ClipboardError::Transfer(e.to_string())),
                None => Err(ClipboardError::TooLarge { limit }),
            }
        })
    }

    /// Receives remote content through the protocol's `transfer`; content over the size limit
    /// is discarded.
    pub fn receive<F, E>(
        &mut self,
        transfer: F,
    ) -> impl Future<Output = Result<ClipboardContent, ClipboardError>> + Send + 'static
    where
        F: Future<Output = Result<ClipboardContent, E>> + Send + 'static,
        E: Display,
    {
        let limit = self.max_bytes;
        self.start(Direction::FromRemote, async move {
            let content = transfer
                .await
                .map_err(|e| ClipboardError::Transfer(e.to_string()))?;
            if content.byte_len() > limit {
                return Err(ClipboardError::TooLarge { limit });
            }
            Ok(content)
        })
    }

    /// Aborts the transfer in flight in `direction`; it resolves to [`ClipboardError::Aborted`].
    pub fn abort(&mut self, direction: Direction) {
        if let Some(token) = self.in_flight[direction as usize].take() {
            token.cancel();
        }
    }

    /// Whether a transfer in `direction` is still running.
    pub fn is_busy(&self, direction: Direction) -> bool {
        self.in_flight[direction as usize]
            .as_ref()
            .is_some_and(|token| !token.is_cancelled())
    }

    fn start<T: Send + 'static>(
        &mut self,
        direction: Direction,
        transfer: impl Future<Output = Result<T, ClipboardError>> + Send + 'static,
    ) -> impl Future<Output = Result<T, ClipboardError>> + Send + 'static {
        self.abort(direction);
        let token = CancellationToken::new();
        self.in_flight[direction as usize] = Some(token.clone());
        let timeout = self.timeout;
        async move {
            // Ending (or being dropped) marks the transfer finished for `is_busy`.
            let _finished = token.clone().drop_guard();
            match tokio::time::timeout(timeout, token.run_until_cancelled(transfer)).await {
                Err(_) => Err(ClipboardError::TimedOut(timeout)),
                Ok(None) => Err(ClipboardError::Aborted),
                Ok(Some(result)) => result,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::future::pending;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(2);

    fn text(value: &str) -> ClipboardContent {
        ClipboardContent::Text(value.to_owned())
    }

    /// Fails the test instead of hanging it if the bridge ever waits past its timeout.
    async fn bounded<T>(future: impl Future<Output = T>) -> T {
        tokio::time::timeout(TIMEOUT * 10, future)
            .await
            .expect("the bridge hung past its timeout")
    }

    #[tokio::test(start_paused = true)]
    async fn a_transfer_that_never_completes_times_out() {
        let mut bridge = ClipboardBridge::new(TIMEOUT, 1024);
        let started = tokio::time::Instant::now();
        let received = bridge.receive(pending::<Result<ClipboardContent, Infallible>>());
        assert!(bridge.is_busy(Direction::FromRemote));
        assert_eq!(
            bounded(received).await,
            Err(ClipboardError::TimedOut(TIMEOUT))
        );
        let waited = started.elapsed();
        assert!(waited >= TIMEOUT && waited < TIMEOUT * 2, "{waited:?}");
        assert!(!bridge.is_busy(Direction::FromRemote));

        let sent = bridge.send(text("x"), |_| pending::<Result<(), Infallible>>());
        assert_eq!(bounded(sent).await, Err(ClipboardError::TimedOut(TIMEOUT)));
    }

    #[tokio::test(start_paused = true)]
    async fn abort_ends_a_stuck_transfer_at_once() {
        let mut bridge = ClipboardBridge::new(TIMEOUT, 1024);
        let received =
            tokio::spawn(bridge.receive(pending::<Result<ClipboardContent, Infallible>>()));
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        bridge.abort(Direction::FromRemote);
        assert_eq!(
            bounded(received).await.expect("join"),
            Err(ClipboardError::Aborted)
        );
        assert!(started.elapsed() < TIMEOUT);
        assert!(!bridge.is_busy(Direction::FromRemote));
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_transfer_supersedes_the_previous_one_in_its_direction() {
        let mut bridge = ClipboardBridge::new(TIMEOUT, 1024);
        let first = bridge.send(text("old"), |_| pending::<Result<(), Infallible>>());
        let other_direction = bridge.receive(async { Ok::<_, Infallible>(text("in")) });
        let second = bridge.send(text("new"), |_| async { Ok::<_, Infallible>(()) });
        assert_eq!(bounded(first).await, Err(ClipboardError::Aborted));
        assert_eq!(bounded(second).await, Ok(()));
        assert_eq!(bounded(other_direction).await, Ok(text("in")));
    }

    #[tokio::test(start_paused = true)]
    async fn results_errors_and_size_limits_pass_through() {
        let mut bridge = ClipboardBridge::new(TIMEOUT, 4);
        let mut called = false;
        let refused = bridge.send(text("too long"), |_| {
            called = true;
            async { Ok::<_, Infallible>(()) }
        });
        assert_eq!(refused.await, Err(ClipboardError::TooLarge { limit: 4 }));
        assert!(!called, "oversized content never reaches the protocol");

        let big = bridge.receive(async { Ok::<_, Infallible>(text("12345")) });
        assert_eq!(big.await, Err(ClipboardError::TooLarge { limit: 4 }));
        let failed = bridge.receive(async { Err::<ClipboardContent, _>("channel closed") });
        assert_eq!(
            failed.await,
            Err(ClipboardError::Transfer("channel closed".to_owned()))
        );
        let ok = bridge.receive(async { Ok::<_, Infallible>(text("hi")) });
        assert_eq!(ok.await, Ok(text("hi")));
    }
}
