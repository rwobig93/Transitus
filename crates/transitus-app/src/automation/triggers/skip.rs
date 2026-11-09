//! Why a due run did not start, with the stable id the trigger state stores for it.

use super::state::Outcome;
use crate::strings;

/// Why a trigger's run was skipped. A skip is not a failure: nothing ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SkipReason {
    /// The administrator's policy turns triggers off.
    PolicyOff,
    /// The user paused every trigger.
    PausedByUser,
    /// An on-lock run of a script that reads the vault, which has just locked.
    VaultLockedAtRun,
    /// A built-in script, while built-in script runs are turned off.
    BuiltinNotAllowed,
    /// The script is running already, started by hand, by a button or by a trigger.
    AlreadyRunning,
    /// The script file is gone.
    ScriptMissing,
    /// Nothing can run the script.
    EngineUnavailable,
    /// The trigger runs only on AC power and the computer is on battery.
    OnBattery,
}

impl SkipReason {
    pub const ALL: [Self; 8] = [
        Self::PolicyOff,
        Self::PausedByUser,
        Self::VaultLockedAtRun,
        Self::BuiltinNotAllowed,
        Self::AlreadyRunning,
        Self::ScriptMissing,
        Self::EngineUnavailable,
        Self::OnBattery,
    ];

    /// The name the trigger state stores; never changes once released.
    pub fn id(self) -> &'static str {
        match self {
            Self::PolicyOff => "policy_off",
            Self::PausedByUser => "paused_by_user",
            Self::VaultLockedAtRun => "vault_locked_at_run",
            Self::BuiltinNotAllowed => "builtin_not_allowed",
            Self::AlreadyRunning => "already_running",
            Self::ScriptMissing => "script_missing",
            Self::EngineUnavailable => "engine_unavailable",
            Self::OnBattery => "on_battery",
        }
    }

    #[allow(
        dead_code,
        reason = "a stored skip is shown in words by the run history"
    )]
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.id() == id)
    }

    /// The reason in plain words.
    #[allow(
        dead_code,
        reason = "a stored skip is shown in words by the run history"
    )]
    pub fn text(self) -> &'static str {
        strings::trigger_skip_reason(self)
    }

    /// Whether the skip is stored as the trigger's last outcome. A skip that goes away by
    /// itself (the policy, a pause, a run still going) and a script that is gone leave the
    /// state as it was, so the trigger does not use up its day and no record outlives a
    /// deleted script.
    pub fn is_recorded(self) -> bool {
        matches!(
            self,
            Self::VaultLockedAtRun | Self::BuiltinNotAllowed | Self::EngineUnavailable
        )
    }

    /// Whether a daily time is offered again on the next tick, because the run still going may
    /// have ended or the computer may be back on AC power by then. A pause does not retry: what came due while paused is dropped.
    pub fn retries(self) -> bool {
        matches!(self, Self::AlreadyRunning | Self::OnBattery)
    }

    /// The outcome stored for the skip.
    pub fn outcome(self) -> Outcome {
        Outcome::skipped(self.id())
    }
}

#[cfg(test)]
mod trigger_skip {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn every_reason_has_its_own_id_that_reads_back_and_its_own_text() {
        let ids: BTreeSet<_> = SkipReason::ALL.iter().map(|reason| reason.id()).collect();
        let texts: BTreeSet<_> = SkipReason::ALL.iter().map(|reason| reason.text()).collect();
        assert_eq!(ids.len(), SkipReason::ALL.len());
        assert_eq!(texts.len(), SkipReason::ALL.len());
        for reason in SkipReason::ALL {
            assert_eq!(SkipReason::from_id(reason.id()), Some(reason));
            assert_eq!(
                reason.outcome(),
                Outcome::Skipped {
                    reason: reason.id().to_owned()
                }
            );
        }
        assert_eq!(SkipReason::from_id("unknown"), None);
    }
}
