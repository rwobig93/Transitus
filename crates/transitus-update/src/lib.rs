//! Updates for Transitus: finds out whether a newer stable release exists, and installs it.
//!
//! [`UpdateChecker::check_now`] asks the release server for the latest release, compares it with
//! the running version and fetches the release [`Manifest`]; [`UpdateScheduler`] repeats that on
//! the configured interval. Everything the check fetches is untrusted.
//!
//! [`UpdateInstaller`] is where trust is established and the only place an update is applied:
//! it verifies the manifest's minisign signature against the embedded release keys, refuses
//! anything not strictly newer, checks the package's SHA-256 and installs it for the detected
//! [`InstallKind`]. [`AutoInstallGate`] decides between notify-only and automatic installs.

#![warn(clippy::unwrap_used, clippy::expect_used)]

mod check;
mod installed;
mod manifest;
mod proxy;
mod schedule;
mod socks4;
#[cfg(any(test, feature = "e2e-test-hooks"))]
pub mod test_server;

pub use check::{
    AvailableUpdate, GitHubReleases, ReleaseSource, RetryPolicy, UpdateCheckError,
    UpdateCheckResult, UpdateChecker, UpdateSettings, is_newer_stable,
};
pub use manifest::{
    MANIFEST_ASSET_NAME, MAX_MANIFEST_BYTES, Manifest, ManifestAsset, ManifestError,
    SIGNATURE_ASSET_NAME, SUPPORTED_SCHEMA_VERSION,
};
pub use proxy::{ProxyAuth, ProxyAuthSource, ProxyError, ProxyPlan, ProxySource};
pub use schedule::UpdateScheduler;

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod install;
mod rollback;
#[cfg(any(test, feature = "e2e-test-hooks"))]
pub mod test_sign;
mod verify;

// The test-only hooks (feature `e2e-test-hooks`, never in a release package) and the
// report of the shipped `transitus --check-for-updates` command.
mod check_report;
#[cfg(feature = "e2e-test-hooks")]
pub mod e2e;
#[cfg(test)]
mod e2e_gate_tests;

pub use check_report::{CheckReport, CheckStatus};

pub use check::{DownloadObserver, DownloadProgress};
pub use install::{
    ApplyOutcome, ApplyTrigger, InstallError, InstallKind, InstallTarget, MsiScope, PreparedUpdate,
    UpdateInstaller,
};
pub use manifest::{MAX_RELEASE_NOTES_BYTES, RELEASE_NOTES_TRUNCATION_MARK};
pub use rollback::{RollbackError, RollbackGuard};
pub use schedule::{
    AutoInstallGate, InstallDecision, InstallTrigger, LocalClock, SessionActivity,
    SystemLocalClock, WallClock,
};
pub use verify::{
    AssetError, KeySlot, MAX_SIGNATURE_BYTES, NEXT_KEY_ID, PRIMARY_KEY_ID, TrustedAsset,
    TrustedKeys, VerifiedAsset, VerifiedManifest, VerifyError,
};

mod service;
mod state;

pub use service::{
    Activity, ActivityChange, ActivitySnapshot, CommandOutcome, DeferredUntil, InstallerHandoff,
    LastCheck, LinkState, MAX_REMIND_DELAY, QUIET_CHECK_FAILURES, Refusal, STARTUP_CHECK_DELAY,
    ServiceClock, SessionProtocol, SystemServiceClock, UpdateEvent, UpdateFailure, UpdateInfo,
    UpdateService, UpdateServiceConfig, UpdateStatus,
};
pub use state::{
    CheckErrorClass, CheckSummary, MAX_FAILED_VERSIONS, Reminder, STATE_FILE, UpdateState,
    UpdateStateStore,
};

pub mod health;
pub mod relaunch;
mod rollback_prompt;

pub use rollback_prompt::{
    Answer, DETAILS_LABEL, KEEP_TRYING_LABEL, NativePrompt, PROMPT_TITLE, Question,
    ROLLBACK_COMMAND, RollbackPrompt, ScriptedPrompt,
};
