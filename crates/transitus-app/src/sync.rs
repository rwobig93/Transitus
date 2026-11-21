//! A value one side sets and another takes, shared between clones.

use std::fmt;
use std::sync::{Arc, Mutex};

use transitus_core::sync::MutexExt;

/// An optional value shared by every clone: what one clone sets, the next `take` on any clone
/// hands out once. What nobody takes is dropped with the last clone.
pub struct Slot<T>(Arc<Mutex<Option<T>>>);

impl<T> Slot<T> {
    /// A slot holding `value`.
    pub fn new(value: T) -> Self {
        Self(Arc::new(Mutex::new(Some(value))))
    }

    /// Replaces the held value; `None` empties the slot.
    pub fn set(&self, value: Option<T>) {
        *self.0.lock_recover() = value;
    }

    pub fn take(&self) -> Option<T> {
        self.0.lock_recover().take()
    }
}

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<T> Clone for Slot<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> fmt::Debug for Slot<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Slot(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_one_value_taken_once() {
        let slot = Slot::default();
        let other = slot.clone();
        slot.set(Some(3));
        assert_eq!(other.take(), Some(3));
        assert_eq!(slot.take(), None);
        assert_eq!(Slot::new(4).take(), Some(4));
    }
}
