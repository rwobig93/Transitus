//! The triggered runs that failed or were refused, which the app tells the user about.

use transitus_core::model::{ScriptIdentity, TriggerKindId};

use crate::automation::panel::RunId;

/// A triggered run that failed, or that could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggeredFailure {
    /// The run's record in the history; `None` for a launch that was refused, which has none.
    pub run: Option<RunId>,
    pub identity: ScriptIdentity,
    pub trigger: TriggerKindId,
    /// A short plain-words reason, never more than the trigger state keeps.
    pub reason: String,
}
