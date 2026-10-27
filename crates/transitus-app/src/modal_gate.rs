//! Holds timer-driven work while a modal dialog is open (`App::modal_open`) and gives it back,
//! in arrival order and once only, when the last modal closes.

/// Work that waits while a modal is open. Pure state: the owner decides what running an item
/// means.
#[derive(Debug)]
pub struct ModalGate<T> {
    open: bool,
    held: Vec<T>,
}

impl<T> Default for ModalGate<T> {
    fn default() -> Self {
        Self {
            open: false,
            held: Vec::new(),
        }
    }
}

impl<T> ModalGate<T> {
    /// `item` to act on now, or `None` when a modal is open and the gate keeps it.
    pub fn admit(&mut self, item: T) -> Option<T> {
        if self.open {
            self.held.push(item);
            None
        } else {
            Some(item)
        }
    }

    /// A modal opened (`true`) or the last one closed. Closing hands back everything held, in
    /// the order it arrived; opening hands back nothing.
    pub fn set_open(&mut self, open: bool) -> Vec<T> {
        self.open = open;
        if open {
            Vec::new()
        } else {
            std::mem::take(&mut self.held)
        }
    }

    /// Everything held so far, in arrival order, for an owner that runs it ahead of newer work;
    /// the gate stays as it is, and what was taken is not released again.
    pub fn take_held(&mut self) -> Vec<T> {
        std::mem::take(&mut self.held)
    }

    /// How many items wait for the modal to close.
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.held.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_gate_hands_the_item_back_at_once() {
        let mut gate = ModalGate::default();
        assert_eq!(gate.admit(1), Some(1));
        assert_eq!(gate.held(), 0);
        assert!(gate.set_open(false).is_empty(), "nothing was held");
    }

    #[test]
    fn taking_the_held_items_keeps_the_gate_open_and_releases_nothing_twice() {
        let mut gate = ModalGate::default();
        assert!(gate.take_held().is_empty());
        assert!(gate.set_open(true).is_empty());
        assert_eq!(gate.admit('a'), None);
        assert_eq!(gate.admit('b'), None);

        assert_eq!(gate.take_held(), ['a', 'b']);
        assert_eq!(gate.held(), 0);
        assert_eq!(gate.admit('c'), None, "still open");
        assert_eq!(
            gate.set_open(false),
            ['c'],
            "'a' and 'b' are not released again"
        );
    }

    #[test]
    fn an_open_gate_holds_items_and_releases_them_in_order_once() {
        let mut gate = ModalGate::default();
        assert!(gate.set_open(true).is_empty());
        assert_eq!(gate.admit('a'), None);
        assert_eq!(gate.admit('b'), None);
        assert!(
            gate.set_open(true).is_empty(),
            "opening again releases nothing"
        );
        assert_eq!(gate.admit('c'), None);
        assert_eq!(gate.held(), 3);

        assert_eq!(gate.set_open(false), ['a', 'b', 'c']);
        assert_eq!(gate.held(), 0);
        assert!(gate.set_open(false).is_empty(), "not released twice");
        assert_eq!(gate.admit('d'), Some('d'), "closed again: runs at once");

        assert!(gate.set_open(true).is_empty());
        assert_eq!(gate.admit('e'), None);
        assert_eq!(
            gate.set_open(false),
            ['e'],
            "only what the second modal held"
        );
    }
}
