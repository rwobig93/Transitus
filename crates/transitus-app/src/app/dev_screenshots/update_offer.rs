//! The update service of a screenshot run: idle, so nothing is ever checked or downloaded, until
//! the `update` scenario announces [`offer`] the way the real service would. The running version
//! is a fixed fictional release one minor version below the offer, because the build's own is
//! `0.0.0-dev` outside a packaged release.

use std::sync::Arc;
use std::time::Duration;

use semver::Version;
use transitus_core::settings::UpdateMode;
use transitus_update::install::MsiScope;
use transitus_update::{
    CommandOutcome, InstallDecision, InstallKind, InstallerHandoff, LastCheck, UpdateEvent,
    UpdateInfo, UpdateSettings, UpdateStatus,
};

use crate::updates::UpdateControl;

const NOTES: &str = "\
Highlights
- Session tabs keep their scroll position when they move to another window
- The update window shows the changelog, the download size and what installing does

Fixes
- Reconnecting an RDP session applies its edited properties
- VNC sessions that need credentials ask for them before connecting";

pub const MARKDOWN_NOTES: &str = "\
## New features

- **Updates:** The update window shows the changelog with its formatting
- **Workspace:** Session tabs keep their scroll position when they move to another window

## Fixes

- **RDP:** Reconnecting a session applies its edited properties
- **VNC:** Sessions that need credentials ask for them before connecting";

/// The size of the offered package: 18.4 MiB.
const DOWNLOAD_SIZE: u64 = 19_293_798;

/// The service the screenshot run attaches instead of the real one.
pub fn update_fixture() -> Arc<dyn UpdateControl> {
    Arc::new(FixtureService)
}

/// The version a screenshot run pretends to be.
const RUNNING: Version = Version::new(1, 3, 2);

/// The update the `update` scenario shows: the next minor version, with notes and a size.
pub fn offer() -> UpdateStatus {
    let running = running();
    let version = Version::new(running.major, running.minor + 1, 0);
    let page = format!("https://github.com/rwobig93/Transitus/releases/tag/v{version}");
    UpdateStatus::Available {
        info: Box::new(UpdateInfo {
            version,
            running,
            download_size: Some(DOWNLOAD_SIZE),
            release_notes: Some(NOTES.to_owned()),
            release_notes_markdown: Some(MARKDOWN_NOTES.to_owned()),
            release_page: page.parse().ok(),
            remembered: false,
        }),
        decision: InstallDecision::NotifyOnly,
    }
}

/// What the `update-installed` scenario reports: the running version replaced an earlier one.
pub fn installed() -> UpdateEvent {
    UpdateEvent::VersionChanged {
        from: Some(Version::new(1, 2, 0)),
        to: running(),
    }
}

/// The running version every screen of a screenshot run shows.
pub fn running() -> Version {
    RUNNING
}

/// Answers every command and changes nothing.
struct FixtureService;

impl UpdateControl for FixtureService {
    fn status(&self) -> UpdateStatus {
        UpdateStatus::Idle { last_check: None }
    }

    fn install_kind(&self) -> InstallKind {
        InstallKind::Msi {
            scope: MsiScope::PerUser,
        }
    }

    fn running_version(&self) -> Version {
        running()
    }

    fn last_check(&self) -> Option<LastCheck> {
        None
    }

    fn check_now(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn install(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn confirm_install(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn install_on_next_start(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn cancel(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn remind_later(&self, _: Duration) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn skip_version(&self, _: &Version) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn sessions_changed(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn settings_changed(&self, _: UpdateSettings, _: UpdateMode) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn take_installer_handoff(&self) -> Option<InstallerHandoff> {
        None
    }

    fn shutdown(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_running_version_is_a_release_one_minor_below_the_offer() {
        let UpdateStatus::Available { info, .. } = offer() else {
            panic!("the fixture offers an update");
        };

        assert_eq!(info.running, running());
        assert!(
            running().pre.is_empty(),
            "a release number, not a dev build"
        );
        assert_ne!(running(), Version::new(0, 0, 0));
        assert_eq!(info.version.major, running().major);
        assert_eq!(info.version.minor, running().minor + 1);
        assert_eq!(FixtureService.running_version(), running());
    }
}
