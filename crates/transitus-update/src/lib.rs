//! Update checking for Transitus: finds out whether a newer stable release exists.
//!
//! [`UpdateChecker::check_now`] asks the release server for the latest release, compares it with
//! the running version and fetches the release [`Manifest`]; [`UpdateScheduler`] repeats that on
//! the configured interval. Everything fetched is untrusted - this crate verifies no signature
//! and installs nothing.

mod check;
mod manifest;
mod proxy;
mod schedule;
#[cfg(test)]
mod test_server;

pub use check::{
    AvailableUpdate, ReleaseSource, RetryPolicy, UpdateCheckError, UpdateCheckResult,
    UpdateChecker, UpdateSettings, is_newer_stable,
};
pub use manifest::{
    MANIFEST_ASSET_NAME, MAX_MANIFEST_BYTES, Manifest, ManifestAsset, ManifestError,
    SIGNATURE_ASSET_NAME, SUPPORTED_SCHEMA_VERSION,
};
pub use proxy::{ProxyError, ProxyPlan, ProxySource};
pub use schedule::UpdateScheduler;
