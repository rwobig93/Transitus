//! Turns what the app sees into [`TriggerEvent`]s: vault state changes, the start of the app,
//! and the periodic tick. The vault has no unlock event of its own: every way to unlock (the
//! dialog, the keyring at start, the credential manager) and every way to lock (the button, the
//! idle time, a screen lock, a suspend) ends in a change of [`VaultState`], which this class
//! sees by comparing with the state it saw last.

use super::planner::TriggerEvent;
use crate::session_lock::VaultState;

#[derive(Debug)]
pub struct TriggerEvents {
    vault: VaultState,
}

impl Default for TriggerEvents {
    fn default() -> Self {
        Self {
            vault: VaultState::Missing,
        }
    }
}

impl TriggerEvents {
    /// The events of the start of the app with the vault in `vault`: `AppStarted`, then
    /// `VaultUnlocked` when the vault is already unlocked (the keyring), so a trigger on the
    /// first unlock of the day also fires on that path.
    pub fn start(&mut self, vault: VaultState) -> Vec<TriggerEvent> {
        let mut events = vec![TriggerEvent::AppStarted];
        events.extend(self.observe_vault(vault));
        events
    }

    /// The event for the vault now being in `state`; nothing when it did not change in a way a
    /// trigger cares about.
    pub fn observe_vault(&mut self, state: VaultState) -> Option<TriggerEvent> {
        let before = std::mem::replace(&mut self.vault, state);
        match (before, state) {
            (VaultState::Missing | VaultState::Locked, VaultState::Unlocked) => {
                Some(TriggerEvent::VaultUnlocked)
            }
            (VaultState::Unlocked, VaultState::Locked) => Some(TriggerEvent::VaultLocked),
            _ => None,
        }
    }
}

#[cfg(test)]
mod trigger_events {
    use super::*;

    const ALL: [VaultState; 3] = [
        VaultState::Missing,
        VaultState::Locked,
        VaultState::Unlocked,
    ];

    #[test]
    fn every_pair_of_vault_states_gives_the_right_event() {
        let expected = |before, after| match (before, after) {
            (VaultState::Missing | VaultState::Locked, VaultState::Unlocked) => {
                Some(TriggerEvent::VaultUnlocked)
            }
            (VaultState::Unlocked, VaultState::Locked) => Some(TriggerEvent::VaultLocked),
            _ => None,
        };
        let mut seen = 0;
        for before in ALL {
            for after in ALL {
                let mut events = TriggerEvents { vault: before };
                assert_eq!(
                    events.observe_vault(after),
                    expected(before, after),
                    "{before:?} -> {after:?}"
                );
                seen += 1;
            }
        }
        assert_eq!(seen, 9);
        assert_eq!(
            TriggerEvents {
                vault: VaultState::Locked
            }
            .observe_vault(VaultState::Unlocked),
            Some(TriggerEvent::VaultUnlocked)
        );
        assert_eq!(
            TriggerEvents {
                vault: VaultState::Unlocked
            }
            .observe_vault(VaultState::Locked),
            Some(TriggerEvent::VaultLocked)
        );
    }

    #[test]
    fn a_state_seen_twice_gives_one_event() {
        let mut events = TriggerEvents::default();
        assert_eq!(
            events.observe_vault(VaultState::Unlocked),
            Some(TriggerEvent::VaultUnlocked)
        );
        assert_eq!(events.observe_vault(VaultState::Unlocked), None);
    }

    #[test]
    fn start_reports_an_unlocked_vault_after_the_app_start() {
        assert_eq!(
            TriggerEvents::default().start(VaultState::Unlocked),
            [TriggerEvent::AppStarted, TriggerEvent::VaultUnlocked]
        );
        assert_eq!(
            TriggerEvents::default().start(VaultState::Locked),
            [TriggerEvent::AppStarted]
        );
        assert_eq!(
            TriggerEvents::default().start(VaultState::Missing),
            [TriggerEvent::AppStarted]
        );
    }
}
