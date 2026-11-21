//! The tabs Transitus' own script runs hold: a run holds the terminal or VNC tabs it runs
//! against until it ends, its bound tab when its manifest acts on the bound tab and each tab a
//! `tabs:any` run writes to. A run that targets no tab holds nothing. The registry is written on
//! the UI thread and read by the API's host threads.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use transitus_script::api::{RunKey, TabId};

use super::panel::RunId;
use crate::panels::send_sink::SendTabs;
use crate::session::Sessions;
use crate::window_modes::WindowModes;

/// The run that holds a tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    pub run: RunId,
    pub key: RunKey,
    /// The script's name, for the message of a refused launch.
    pub script: String,
}

/// Which run holds which tab. Cloning shares the registry.
#[derive(Clone, Default)]
pub struct TabHolds(Arc<RwLock<BTreeMap<TabId, Hold>>>);

impl TabHolds {
    /// Makes `hold` the holder of `tab`.
    pub fn hold(&self, tab: TabId, hold: Hold) {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(tab, hold);
    }

    /// Ends every hold of run `run`; the tabs it held.
    pub fn release_run(&self, run: RunId) -> Vec<TabId> {
        let mut holds = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let tabs: Vec<TabId> = holds
            .iter()
            .filter_map(|(tab, hold)| (hold.run == run).then_some(*tab))
            .collect();
        for tab in &tabs {
            holds.remove(tab);
        }
        tabs
    }

    /// Ends the hold on `tab`; its holder.
    pub fn release_tab(&self, tab: TabId) -> Option<Hold> {
        self.0
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&tab)
    }

    /// The run that holds `tab`.
    pub fn holder(&self, tab: TabId) -> Option<Hold> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&tab)
            .cloned()
    }

    /// Whether a run holds `tab`.
    pub fn is_held(&self, tab: TabId) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&tab)
    }

    /// Every held tab with its holder.
    pub fn held(&self) -> Vec<(TabId, Hold)> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(tab, hold)| (*tab, hold.clone()))
            .collect()
    }
}

/// Whether `tab` is a terminal or VNC tab, the only kinds a run holds.
pub fn can_hold(windows: &WindowModes, sessions: &Sessions, tab: TabId) -> bool {
    let tabs = SendTabs::new(windows, sessions);
    windows
        .workspaces()
        .flat_map(|(_, workspace)| workspace.tabs())
        .find(|open| open.id().get() == tab.0)
        .is_some_and(|open| tabs.classify(open).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hold(run: u64) -> Hold {
        Hold {
            run: RunId(run),
            key: RunKey::generate(),
            script: format!("run-{run}.lua"),
        }
    }

    #[test]
    fn a_hold_is_found_by_tab_and_released_by_run_or_tab() {
        let holds = TabHolds::default();
        let shared = holds.clone();
        let (first, second) = (hold(1), hold(2));
        holds.hold(TabId(10), first.clone());
        holds.hold(TabId(11), second.clone());

        assert_eq!(shared.holder(TabId(10)), Some(first.clone()));
        assert_eq!(shared.holder(TabId(12)), None);
        assert_eq!(
            shared.held(),
            [(TabId(10), first), (TabId(11), second.clone())]
        );
        assert_eq!(holds.release_run(RunId(1)), [TabId(10)]);
        assert_eq!(holds.holder(TabId(10)), None);
        assert_eq!(holds.release_tab(TabId(11)), Some(second));
        assert_eq!(holds.release_tab(TabId(11)), None);
    }

    #[test]
    fn releasing_a_run_that_holds_nothing_releases_no_tab() {
        let holds = TabHolds::default();
        holds.hold(TabId(1), hold(1));

        assert_eq!(holds.release_run(RunId(9)), []);
        assert!(holds.holder(TabId(1)).is_some());
    }

    #[test]
    fn releasing_a_run_releases_every_tab_it_holds_and_only_those() {
        let holds = TabHolds::default();
        holds.hold(TabId(1), hold(1));
        holds.hold(TabId(2), hold(2));
        holds.hold(TabId(3), hold(1));

        assert_eq!(holds.release_run(RunId(1)), [TabId(1), TabId(3)]);
        assert_eq!(holds.holder(TabId(1)), None);
        assert_eq!(holds.holder(TabId(3)), None);
        assert!(holds.holder(TabId(2)).is_some());
    }
}
