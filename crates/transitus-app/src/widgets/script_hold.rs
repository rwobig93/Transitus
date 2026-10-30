//! What a tab shows while a script's run holds it: the script, how far it got and for how long.
//! The app works it out for each held tab on every update (`Automation::hold_views`) and the
//! workspace keeps it on the tab ([`crate::workspace::Tab::hold`]); a held tab takes no user
//! input.

use std::time::Duration;

/// The hold of one tab by a running script.
#[derive(Clone, Debug, PartialEq)]
pub struct ScriptHold {
    /// The number of the run in the Scripts drawer's history.
    pub run: u64,
    pub script: String,
    /// How much of its work the script reported done, 0 to 1; `None` while it said nothing.
    pub fraction: Option<f32>,
    /// What the script reported it is doing.
    pub message: Option<String>,
    pub elapsed: Duration,
    /// The frame of a turning progress ring.
    pub frame: usize,
    /// Motion is reduced: the ring does not turn.
    pub still: bool,
    /// Cancel was asked for and the run has not ended yet.
    pub cancelling: bool,
}
