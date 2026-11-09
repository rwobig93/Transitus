//! Starting a due run with nobody there to answer: what the vault allows, which scripts read
//! it, and the runs the triggers have under way.
//!
//! A triggered run is unattended (`RunOrigin::unattended`): it is never asked a question, its
//! `ui.*` calls are answered from their defaults or fail, and a script secret it reads from a
//! locked vault fails at once instead of opening the unlock dialog. Its parameters come from
//! the user's defaults, the declared ones and the script secrets bound to them; a required one
//! without a value refuses the run.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use transitus_core::model::{ScriptIdentity, TriggerKind, TriggerKindId};
use transitus_script::api::RunKey;
use transitus_script::host::{
    BuiltinLibrary, LibraryScript, ScriptGrants, ScriptHost, ScriptLibrary,
};

use super::planner::DueRun;
use super::skip::SkipReason;
use super::state::TriggerKey;
use crate::automation::caps::ScriptCaps;
use crate::automation::choices::UserChoices;
use crate::automation::panel::RunId;

/// What became of a due run handed to the launcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriggerLaunch {
    Started(RunId),
    /// The script secrets bound to its parameters are being read; it starts once they are.
    Binding,
    /// It cannot start as it is; the text says why.
    Refused(String),
    Skipped(SkipReason),
    /// It reads the vault, which is locked: it waits for the next unlock.
    NeedsVault,
}

impl TriggerLaunch {
    /// What the vault says about starting a run of `cause` now: `None` when it may start. A
    /// run that reads the vault waits for the next unlock, except an on-lock run, which only
    /// ever happens with the vault locked, and an exit run, which has no next unlock to wait
    /// for: both are skipped.
    pub fn vault_verdict(cause: TriggerKind, needs_vault: bool, unlocked: bool) -> Option<Self> {
        if !needs_vault || unlocked {
            return None;
        }
        Some(
            if matches!(cause, TriggerKind::OnVaultLock | TriggerKind::AppExit) {
                Self::Skipped(SkipReason::VaultLockedAtRun)
            } else {
                Self::NeedsVault
            },
        )
    }
}

/// The script secrets of a due run, read; the run starts as `run`.
#[derive(Clone, Debug)]
pub struct BoundTrigger {
    pub due: DueRun,
    pub run: RunKey,
    /// The arguments with a handle for each bound secret, or why one could not be read.
    pub result: Result<BTreeMap<String, String>, String>,
}

/// Which scripts read the vault, by their identity, read from their files now.
#[derive(Clone)]
pub struct VaultNeeds {
    library: ScriptLibrary,
    builtin: BuiltinLibrary,
    scripts: Arc<ScriptHost>,
    grants: Option<ScriptGrants>,
    choices: Option<UserChoices>,
}

impl VaultNeeds {
    pub fn new(
        library: ScriptLibrary,
        builtin: BuiltinLibrary,
        scripts: Arc<ScriptHost>,
        grants: Option<ScriptGrants>,
        choices: Option<UserChoices>,
    ) -> Self {
        Self {
            library,
            builtin,
            scripts,
            grants,
            choices,
        }
    }

    /// Whether the script `identity` reads the vault ([`ScriptCaps::needs_vault`]); a script
    /// that cannot be found or read does not.
    pub fn of(&self, identity: &ScriptIdentity) -> bool {
        let Ok(path) = self.builtin.resolve_in(&self.library, identity.as_str()) else {
            return false;
        };
        let Ok(dispatch) = self.scripts.registry().resolve(&path) else {
            return false;
        };
        let script = LibraryScript {
            name: identity.as_str().to_owned(),
            engine: dispatch.engine(),
            path,
        };
        let grants = self
            .grants
            .as_ref()
            .map(ScriptGrants::load)
            .unwrap_or_default();
        let choices = self
            .choices
            .as_ref()
            .map(UserChoices::load)
            .unwrap_or_default();
        ScriptCaps::load(&script, &grants, &choices).needs_vault()
    }
}

/// The triggered runs under way: reading their bound secrets, or started and not ended.
#[derive(Debug, Default)]
pub struct TriggerRuns {
    reading: BTreeSet<TriggerKey>,
    started: HashMap<RunId, TriggerKey>,
}

impl TriggerRuns {
    pub fn reading(&mut self, key: TriggerKey) {
        self.reading.insert(key);
    }

    /// The secrets of `key` were read (or could not be).
    pub fn read(&mut self, key: &TriggerKey) {
        self.reading.remove(key);
    }

    pub fn started(&mut self, run: RunId, key: TriggerKey) {
        self.started.insert(run, key);
    }

    /// Run `run` ended; the trigger that started it, when one did.
    pub fn ended(&mut self, run: RunId) -> Option<TriggerKey> {
        self.started.remove(&run)
    }

    /// How many triggered runs are under way.
    pub fn in_flight(&self) -> usize {
        self.reading.len() + self.started.len()
    }

    /// How many runs of the trigger kind `kind` are reading their secrets or started and not
    /// ended.
    pub fn in_flight_of(&self, kind: &TriggerKindId) -> usize {
        let of = |key: &&TriggerKey| &key.kind == kind;
        self.reading.iter().filter(of).count() + self.started.values().filter(of).count()
    }

    /// The started runs of the trigger kind `kind` that have not ended.
    pub fn started_of(&self, kind: &TriggerKindId) -> Vec<RunId> {
        self.started
            .iter()
            .filter(|(_, key)| &key.kind == kind)
            .map(|(run, _)| *run)
            .collect()
    }

    /// Whether a run of `identity` is reading its secrets, so it is about to start.
    pub fn is_reading(&self, identity: &ScriptIdentity) -> bool {
        self.reading.iter().any(|key| &key.identity == identity)
    }
}

#[cfg(test)]
mod trigger_launch {
    use super::*;

    #[test]
    fn the_vault_verdict_skips_on_lock_holds_the_others_and_lets_the_rest_start() {
        let kinds = [
            TriggerKind::AppStart,
            TriggerKind::EveryUnlock,
            TriggerKind::FirstUnlockOfDay,
            TriggerKind::OnVaultLock,
            TriggerKind::DailyAt { hour: 8, minute: 0 },
            TriggerKind::Every { minutes: 5 },
        ];
        for kind in kinds {
            for (needs, unlocked) in [(false, false), (false, true), (true, true)] {
                assert_eq!(
                    TriggerLaunch::vault_verdict(kind, needs, unlocked),
                    None,
                    "{kind:?} needs={needs} unlocked={unlocked}"
                );
            }
            let expected = if kind == TriggerKind::OnVaultLock {
                TriggerLaunch::Skipped(SkipReason::VaultLockedAtRun)
            } else {
                TriggerLaunch::NeedsVault
            };
            assert_eq!(
                TriggerLaunch::vault_verdict(kind, true, false),
                Some(expected),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn runs_under_way_count_reading_and_started_until_they_end() {
        let key = |script: &str| {
            TriggerKey::new(
                ScriptIdentity::parse(script).expect("identity"),
                TriggerKind::AppStart.id(),
            )
        };
        let mut runs = TriggerRuns::default();
        runs.reading(key("a.lua"));
        runs.started(RunId(7), key("b.lua"));
        assert_eq!(runs.in_flight(), 2);
        assert!(runs.is_reading(&key("a.lua").identity));
        assert!(!runs.is_reading(&key("b.lua").identity));

        runs.read(&key("a.lua"));
        assert_eq!(runs.ended(RunId(7)), Some(key("b.lua")));
        assert_eq!(runs.ended(RunId(7)), None);
        assert_eq!(runs.in_flight(), 0);
    }
}
