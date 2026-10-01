use tokio_util::sync::CancellationToken;

/// The one cancellation handle for a script run or API call. The GUI or CLI holds a clone and
/// calls [`CancelToken::cancel`]; each engine observes it its own way - the Lua and JavaScript
/// interrupt hooks poll [`CancelToken::is_cancelled`], the Python runner awaits
/// [`CancelToken::cancelled`] and then ends the process tree, and the API aborts any pending
/// live operation. Cancelling is idempotent and cannot be undone.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(CancellationToken);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }

    /// Completes once the token (or a parent) is cancelled.
    pub async fn cancelled(&self) {
        self.0.cancelled().await;
    }

    /// A token cancelled with this one that can also be cancelled on its own, e.g. one API call
    /// inside a script run.
    pub fn child(&self) -> Self {
        Self(self.0.child_token())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clone_observes_the_cancel() {
        let token = CancelToken::new();
        let observer = token.clone();

        token.cancel();

        assert!(observer.is_cancelled());
    }

    #[test]
    fn a_parent_cancels_its_children_but_not_the_reverse() {
        let parent = CancelToken::new();
        let first = parent.child();
        let second = parent.child();

        first.cancel();
        assert!(!parent.is_cancelled());
        assert!(!second.is_cancelled());

        parent.cancel();
        assert!(second.is_cancelled());
    }

    #[tokio::test]
    async fn awaiting_completes_after_a_cancel() {
        let token = CancelToken::new();
        let waiter = token.clone();
        let wait = tokio::spawn(async move { waiter.cancelled().await });

        token.cancel();

        wait.await.expect("waiter finished");
    }
}
