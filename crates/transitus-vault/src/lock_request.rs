//! Asking a vault to lock without waiting for the thread that holds it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Asks for a lock of the [`Vault`](crate::Vault) that shares it
/// ([`Vault::share_lock_request`](crate::Vault::share_lock_request)) while another thread may
/// hold that vault for a long time, for a key derivation or a rotation. Cheap to clone.
///
/// From the request until the vault is locked the vault and its sources answer as locked, so no
/// secret is read in between. Only [`Vault::lock`](crate::Vault::lock) settles a request: whoever
/// holds the vault calls it before letting go, or the next one to get hold of the vault does.
///
/// Requests are counted instead of kept as a flag, so work that started before a request can
/// tell that there was one, also after the vault was locked for it.
#[derive(Clone, Debug, Default)]
pub struct LockRequest(Arc<Counts>);

#[derive(Debug, Default)]
struct Counts {
    asked: AtomicU64,
    settled: AtomicU64,
}

/// The requests made until one moment ([`LockRequest::mark`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockMark(u64);

impl LockRequest {
    pub fn ask(&self) {
        self.0.asked.fetch_add(1, Ordering::SeqCst);
    }

    /// Whether the vault still has to lock.
    pub fn pending(&self) -> bool {
        // `settled` first: it never passes `asked`, so reading it early can only report a
        // request that was settled meanwhile, never miss one.
        let settled = self.0.settled.load(Ordering::SeqCst);
        self.0.asked.load(Ordering::SeqCst) > settled
    }

    pub fn mark(&self) -> LockMark {
        LockMark(self.0.asked.load(Ordering::SeqCst))
    }

    pub fn asked_since(&self, mark: LockMark) -> bool {
        self.mark() != mark
    }

    /// Ends the requests made until `mark`; a later one stays pending.
    pub fn settle(&self, mark: LockMark) {
        self.0.settled.fetch_max(mark.0, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_made_while_an_earlier_one_is_settled_stays_pending() {
        let request = LockRequest::default();
        assert!(!request.pending());
        request.ask();
        let seen = request.mark();
        request.clone().ask();

        request.settle(seen);
        assert!(request.pending());
        assert!(request.asked_since(seen));

        request.settle(request.mark());
        assert!(!request.pending());
        assert!(request.asked_since(seen), "settling does not hide it");
    }
}
