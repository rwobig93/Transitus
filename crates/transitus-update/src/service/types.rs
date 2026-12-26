use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use semver::Version;
use transitus_core::settings::UpdateMode;
use url::Url;

use super::STARTUP_CHECK_DELAY;
use super::clock::{ServiceClock, SystemServiceClock};
#[cfg(test)]
use super::worker::TestEngine;
use crate::check::{UpdateCheckError, UpdateSettings};
use crate::install::{
    InstallError, InstallPlatform, InstallTarget, MsiHandoff, MsiInstallRecord, MsiInstallResult,
    SystemPlatform,
};
use crate::proxy::ProxyAuthSource;
use crate::schedule::InstallDecision;
use crate::state::CheckSummary;

/// What the user is told about an available update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: Version,
    pub running: Version,
    /// The signed size of the package for this install, when the install type has one.
    pub download_size: Option<u64>,
    /// Plain text from the signed manifest; never render it as markup or links.
    pub release_notes: Option<String>,
    /// Markdown from the signed manifest; untrusted input for a restricted renderer.
    pub release_notes_markdown: Option<String>,
    /// The release's web page (https, on the release server). Unsigned display data.
    pub release_page: Option<Url>,
    /// Announced from an earlier run's check before this run's check answered: only the versions
    /// are filled in, and installing is refused until that check returns.
    pub remembered: bool,
}

impl UpdateInfo {
    /// An update an earlier check found, announced before this run's check answers: only the
    /// versions are known, and installing waits for that check ([`Refusal::NoUpdate`] until then).
    pub(super) fn remembered(version: Version, running: Version) -> Self {
        Self {
            version,
            running,
            download_size: None,
            release_notes: None,
            release_notes_markdown: None,
            release_page: None,
            remembered: true,
        }
    }
}

/// What a deferred install waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredUntil {
    /// No session is active any more; the next start also installs it.
    SessionsClose,
    /// The next start of the app (the user chose not to close sessions now).
    NextStart,
}

/// Why a check or an install failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpdateFailure {
    #[error(transparent)]
    Check(UpdateCheckError),
    #[error(transparent)]
    Install(InstallError),
}

impl UpdateFailure {
    /// `true` when trying again can succeed without anything else changing (network, server
    /// pushback, disk space, a cancelled download, a declined elevation prompt); `false` for
    /// trust, integrity, package and policy failures.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Check(error) | Self::Install(InstallError::Download(error)) => matches!(
                error,
                UpdateCheckError::Network(_)
                    | UpdateCheckError::HttpStatus(_)
                    | UpdateCheckError::RateLimited { .. }
                    | UpdateCheckError::Storage(_)
                    | UpdateCheckError::Incomplete { .. }
            ),
            Self::Install(error) => matches!(
                error,
                InstallError::Cancelled
                    | InstallError::NotWritable { .. }
                    | InstallError::InsufficientSpace { .. }
                    | InstallError::Io { .. }
                    | InstallError::ElevationDeclined
                    | InstallError::ApplyInProgress
                    | InstallError::ApplyFailed(_)
            ),
        }
    }
}

/// Where the update lifecycle is; the app renders it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStatus {
    /// The admin policy turned updates off.
    Disabled,
    /// Nothing to show; `last_check` is when the last check finished.
    Idle {
        last_check: Option<SystemTime>,
    },
    /// A check the user started is running (background checks are silent).
    Checking,
    UpToDate,
    /// A newer version exists; `decision` is what happens without the user.
    Available {
        info: Box<UpdateInfo>,
        decision: InstallDecision,
    },
    Downloading {
        done: u64,
        total: u64,
    },
    /// Downloaded and verified, about to be applied.
    Ready,
    Applying,
    /// The new version runs from the next start.
    RestartRequired {
        version: Version,
    },
    /// msiexec is installing; the app should exit promptly
    /// ([`UpdateService::take_installer_handoff`]).
    InstallerLaunched {
        version: Version,
    },
    /// The verified package is at `package`; installing it needs root (deb).
    ManualInstall {
        version: Version,
        package: PathBuf,
    },
    /// An install that waits, see [`DeferredUntil`].
    Deferred {
        version: Version,
        until: DeferredUntil,
    },
    Failed {
        error: UpdateFailure,
        retryable: bool,
    },
}

/// What the observer receives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateEvent {
    StateChanged(UpdateStatus),
    /// Once per start: how the MSI install launched by an earlier run ended.
    MsiInstallResult(MsiInstallResult),
    /// Once per update, at the first start of the newer version, whatever installed it. `from`
    /// is `None` when nothing tells which version ran before.
    VersionChanged {
        from: Option<Version>,
        to: Version,
    },
}

/// The answer to a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandOutcome {
    /// Taken; the result arrives as [`UpdateEvent`]s.
    Accepted,
    /// Another operation is running; try again when it is done.
    Busy,
    /// Sessions are open: ask "Install and close N sessions?", then call
    /// [`UpdateService::confirm_install`] or [`UpdateService::install_on_next_start`]. Nothing
    /// was started.
    NeedsConfirmation {
        sessions: usize,
    },
    Refused(Refusal),
}

/// Why a command was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The admin policy turned updates off.
    Disabled,
    /// No update is on offer (or the version given is not one that could be).
    NoUpdate,
    /// An update was already applied; restart first.
    RestartPending,
    /// This install cannot install without a person present (deb, per-machine MSI, an unknown
    /// install or a development build), so it cannot wait for the next start.
    NotAutomatic,
    /// Nothing cancellable is running (an install that is applying cannot be stopped).
    NothingToCancel,
    ShutDown,
}

/// The last finished check, for the settings screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastCheck {
    pub at: SystemTime,
    pub result: Option<CheckSummary>,
}

/// An MSI install handed to msiexec: `record` is what the relaunch helper needs, and
/// `handoff` must stay alive until the app exits (it keeps the verified package from changing
/// before msiexec reads it).
#[derive(Debug)]
pub struct InstallerHandoff {
    pub record: MsiInstallRecord,
    pub handoff: MsiHandoff,
}

/// Everything [`UpdateService::start`] needs.
#[derive(Clone)]
pub struct UpdateServiceConfig {
    /// From [`UpdateSettings::from_effective`] (policy `enabled`, interval, proxy, user
    /// background checks).
    pub settings: UpdateSettings,
    pub mode: UpdateMode,
    /// The running version (`transitus_core::build_info::release_version()`); `0.0.0-dev` and
    /// other pre-releases never install by themselves.
    pub running: Version,
    /// `{data}/updates`: downloads, the state file and the MSI install record.
    pub download_dir: PathBuf,
    pub platform: Arc<dyn InstallPlatform>,
    pub clock: Arc<dyn ServiceClock>,
    /// Resolves a custom proxy's credential; `None` uses such a proxy unauthenticated.
    pub proxy_auth: Option<Arc<dyn ProxyAuthSource>>,
    pub(super) startup_delay: Duration,
    #[cfg(test)]
    pub(super) test_engine: Option<TestEngine>,
}

impl UpdateServiceConfig {
    /// The real platform and clock.
    pub fn new(
        settings: UpdateSettings,
        mode: UpdateMode,
        running: Version,
        download_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            settings,
            mode,
            running,
            download_dir: download_dir.into(),
            platform: Arc::new(SystemPlatform),
            clock: Arc::new(SystemServiceClock),
            proxy_auth: None,
            startup_delay: STARTUP_CHECK_DELAY,
            #[cfg(test)]
            test_engine: None,
        }
    }

    pub fn with_platform(mut self, platform: Arc<dyn InstallPlatform>) -> Self {
        self.platform = platform;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn ServiceClock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_proxy_auth(mut self, source: Option<Arc<dyn ProxyAuthSource>>) -> Self {
        self.proxy_auth = source;
        self
    }

    /// Test seam: a short startup delay, the mock release server, throwaway keys and the OS the
    /// install is detected for.
    #[cfg(test)]
    pub(crate) fn for_tests(mut self, startup_delay: Duration, engine: TestEngine) -> Self {
        self.startup_delay = startup_delay;
        self.test_engine = Some(engine);
        self
    }

    pub(super) fn detect_target(&self) -> InstallTarget {
        #[cfg(test)]
        if let Some(engine) = &self.test_engine {
            return InstallTarget::detect_for(self.platform.as_ref(), engine.os, "x86_64");
        }
        InstallTarget::detect(self.platform.as_ref())
    }
}

impl fmt::Debug for UpdateServiceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No proxy details: they may name a host the user keeps private.
        f.debug_struct("UpdateServiceConfig")
            .field("enabled", &self.settings.enabled)
            .field("background_checks", &self.settings.background_checks)
            .field("interval", &self.settings.interval)
            .field("mode", &self.mode)
            .field("running", &self.running)
            .field("download_dir", &self.download_dir)
            .field("proxy_auth", &self.proxy_auth.is_some())
            .finish_non_exhaustive()
    }
}
