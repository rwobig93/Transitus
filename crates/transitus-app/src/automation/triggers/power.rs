//! Whether the computer runs on mains power, for triggers that run only on AC.
//!
//! A computer without a battery, or one whose power source cannot be read, counts as on AC, so
//! a trigger is never held back for a reason that cannot be told.

use std::fmt::Debug;
#[cfg(any(test, unix))]
use std::path::PathBuf;

/// Where the computer gets its power from.
pub trait PowerSource: Debug + Send + Sync {
    fn on_ac(&self) -> bool;
}

/// The power source of the operating system.
#[derive(Debug, Default)]
pub struct SystemPower;

#[cfg(windows)]
impl PowerSource for SystemPower {
    /// `unsafe`: one Win32 call that fills a stack struct.
    #[allow(unsafe_code)]
    fn on_ac(&self) -> bool {
        use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

        // ACLineStatus: 0 offline, 1 online, 255 unknown.
        let mut status = SYSTEM_POWER_STATUS {
            ACLineStatus: 255,
            BatteryFlag: 0,
            BatteryLifePercent: 0,
            SystemStatusFlag: 0,
            BatteryLifeTime: 0,
            BatteryFullLifeTime: 0,
        };
        // SAFETY: `status` is a valid, writable SYSTEM_POWER_STATUS for the call.
        let read = unsafe { GetSystemPowerStatus(&mut status) } != 0;
        !read || status.ACLineStatus != 0
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
impl PowerSource for SystemPower {
    fn on_ac(&self) -> bool {
        SysfsPower::new("/sys/class/power_supply").on_ac()
    }
}

#[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
impl PowerSource for SystemPower {
    fn on_ac(&self) -> bool {
        true
    }
}

/// The Linux power supply directory: every entry of type `Mains` has an `online` file.
#[cfg(any(test, unix))]
#[derive(Debug)]
pub struct SysfsPower {
    root: PathBuf,
}

#[cfg(any(test, unix))]
impl SysfsPower {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

#[cfg(any(test, unix))]
impl PowerSource for SysfsPower {
    /// Off AC only when a mains supply exists and none of them is online.
    fn on_ac(&self) -> bool {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return true;
        };
        let mut mains = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            let read = |name: &str| std::fs::read_to_string(path.join(name)).ok();
            if read("type").is_none_or(|kind| kind.trim() != "Mains") {
                continue;
            }
            mains += 1;
            if read("online").is_some_and(|online| online.trim() == "1") {
                return true;
            }
        }
        mains == 0
    }
}

#[cfg(test)]
mod power_source {
    use std::path::Path;

    use super::*;

    fn supply(root: &Path, name: &str, kind: &str, online: Option<&str>) {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("type"), format!("{kind}\n")).expect("type");
        if let Some(online) = online {
            std::fs::write(dir.join("online"), format!("{online}\n")).expect("online");
        }
    }

    #[test]
    fn mains_online_is_ac_and_mains_offline_is_battery() {
        let dir = tempfile::tempdir().expect("dir");
        supply(dir.path(), "BAT0", "Battery", None);
        supply(dir.path(), "AC", "Mains", Some("0"));
        assert!(!SysfsPower::new(dir.path()).on_ac());
        supply(dir.path(), "AC", "Mains", Some("1"));
        assert!(SysfsPower::new(dir.path()).on_ac());
    }

    #[test]
    fn no_mains_supply_or_no_directory_counts_as_ac() {
        let dir = tempfile::tempdir().expect("dir");
        assert!(SysfsPower::new(dir.path()).on_ac(), "empty");
        supply(dir.path(), "BAT0", "Battery", None);
        assert!(SysfsPower::new(dir.path()).on_ac(), "battery only");
        assert!(SysfsPower::new(dir.path().join("missing")).on_ac());
    }

    #[test]
    fn the_system_source_answers() {
        let _ = SystemPower.on_ac();
    }
}
