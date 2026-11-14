//! Closing a session tab by itself once its session was connected and then disconnected
//! (`close_tab_on_disconnect`).

use std::collections::HashSet;

use crate::workspace::{ConnState, TabId};

/// Which tabs reached a connected state and have not gone down since. A tab whose connect
/// failed never gets here, so it stays open with its reason and Retry.
#[derive(Debug, Default)]
pub struct AutoClose {
    live: HashSet<TabId>,
}

impl AutoClose {
    /// Whether a tab closes now: `was_live` is whether it was connected before `state`.
    pub fn should_close(was_live: bool, state: ConnState, held: bool, enabled: bool) -> bool {
        enabled && was_live && state == ConnState::Down && !held
    }

    /// Takes the connection state of every open tab, as `(tab, state, held by a script run)`,
    /// and returns the tabs to close. A tab is reported once: it has to be connected again
    /// before it can be reported again, and a reconnect in progress keeps its earlier state.
    pub fn observe(
        &mut self,
        tabs: impl IntoIterator<Item = (TabId, ConnState, bool)>,
        enabled: bool,
    ) -> Vec<TabId> {
        let mut seen = HashSet::new();
        let mut closing = Vec::new();
        for (tab, state, held) in tabs {
            seen.insert(tab);
            if Self::should_close(self.live.contains(&tab), state, held, enabled) {
                closing.push(tab);
            }
            match state {
                ConnState::Live => {
                    self.live.insert(tab);
                }
                ConnState::Connecting => {}
                ConnState::Down | ConnState::Unknown => {
                    self.live.remove(&tab);
                }
            }
        }
        self.live.retain(|tab| seen.contains(tab));
        closing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONNECTED: ConnState = ConnState::Live;
    const DOWN: ConnState = ConnState::Down;

    #[test]
    fn the_rule_closes_only_a_connected_tab_that_went_down_unheld_with_the_setting_on() {
        for (was_live, state, held, enabled, closes) in [
            (true, DOWN, false, true, true),
            (false, DOWN, false, true, false),
            (true, DOWN, true, true, false),
            (true, DOWN, false, false, false),
            (true, CONNECTED, false, true, false),
            (true, ConnState::Connecting, false, true, false),
            (true, ConnState::Unknown, false, true, false),
        ] {
            assert_eq!(
                AutoClose::should_close(was_live, state, held, enabled),
                closes,
                "{was_live} {state:?} held {held} enabled {enabled}"
            );
        }
    }

    fn tab(id: u64) -> TabId {
        TabId::test(id)
    }

    #[test]
    fn a_tab_that_went_from_connected_to_down_is_closed_once() {
        let mut watch = AutoClose::default();
        assert!(watch.observe([(tab(1), CONNECTED, false)], true).is_empty());
        assert_eq!(watch.observe([(tab(1), DOWN, false)], true), [tab(1)]);
        assert!(
            watch.observe([(tab(1), DOWN, false)], true).is_empty(),
            "down to down does not repeat"
        );
    }

    #[test]
    fn a_failed_connect_stays_and_a_retry_that_connects_can_close_later() {
        let mut watch = AutoClose::default();
        for state in [ConnState::Connecting, DOWN, DOWN] {
            assert!(watch.observe([(tab(1), state, false)], true).is_empty());
        }
        for state in [ConnState::Connecting, CONNECTED] {
            assert!(watch.observe([(tab(1), state, false)], true).is_empty());
        }
        assert_eq!(watch.observe([(tab(1), DOWN, false)], true), [tab(1)]);
    }

    #[test]
    fn a_reconnect_that_gives_up_closes_the_tab_that_had_been_connected() {
        let mut watch = AutoClose::default();
        watch.observe([(tab(1), CONNECTED, false)], true);
        assert!(
            watch
                .observe([(tab(1), ConnState::Connecting, false)], true)
                .is_empty()
        );
        assert_eq!(watch.observe([(tab(1), DOWN, false)], true), [tab(1)]);
    }

    #[test]
    fn a_held_tab_and_a_tab_with_the_setting_off_stay_open_for_good() {
        let mut watch = AutoClose::default();
        watch.observe(
            [(tab(1), CONNECTED, true), (tab(2), CONNECTED, false)],
            true,
        );
        assert!(
            watch
                .observe([(tab(1), DOWN, true), (tab(2), DOWN, false)], false)
                .is_empty()
        );
        assert!(
            watch
                .observe([(tab(1), DOWN, false), (tab(2), DOWN, false)], true)
                .is_empty(),
            "turning the setting on later does not close tabs that are already down"
        );
    }

    #[test]
    fn a_tab_that_left_is_forgotten() {
        let mut watch = AutoClose::default();
        watch.observe([(tab(1), CONNECTED, false)], true);
        watch.observe([], true);
        assert!(watch.observe([(tab(1), DOWN, false)], true).is_empty());
    }
}
