//! MSI installs (D12/D13): detection through Windows Installer and the hand-off to `msiexec`.
//!
//! `packaging/wix/main.wxs` builds one `perUserOrMachine` package, per-user by default and
//! per-machine with `ALLUSERS=1 MSIINSTALLPERUSER=""`. It authors no registry marker or install
//! location, so detection asks Windows Installer for products under the package's UpgradeCode
//! and reads each one's `AssignmentType` (0 per-user, 1 per-machine) - the documented way to
//! learn the installed scope.
//!
//! The update keeps the detected scope, so the major upgrade finds the installed product in the
//! same context. A per-user update starts `msiexec` directly, without elevation; a per-machine
//! update starts it through the `runas` verb, so Windows shows the UAC prompt - never silently,
//! and only for an install the user started (enforced by the installer). The app then exits so
//! Windows Installer can replace the running files; the MSI transaction rolls itself back on
//! failure.

use std::path::{Path, PathBuf};

use super::{InstallError, InstallPlatform, MsiScope};
use crate::verify::VerifiedAsset;

/// UpgradeCode of `packaging/wix/main.wxs` (drift-tested against that file).
pub const UPGRADE_CODE: &str = "{6F6E2F1A-6B0D-4F0E-9A7A-2F2F6E6F9C11}";

/// One Windows Installer product registered under [`UPGRADE_CODE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsiRegistration {
    pub scope: MsiScope,
    /// The product's `InstallLocation`, when the package records one (the current one does not).
    pub install_location: Option<PathBuf>,
}

/// One `msiexec` run: install `msi` in `scope`, logging verbosely to `log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsiLaunch {
    pub msi: PathBuf,
    pub scope: MsiScope,
    pub log: PathBuf,
}

impl MsiLaunch {
    /// `true` when the run needs the UAC prompt.
    pub fn elevate(&self) -> bool {
        self.scope == MsiScope::PerMachine
    }

    /// The `msiexec` arguments: basic progress UI with no prompts (`/passive`), no automatic
    /// reboot, and the scope properties from `packaging/wix/README`.
    pub fn arguments(&self) -> Result<String, InstallError> {
        let quoted = |path: &Path| {
            let text = path.to_string_lossy();
            if text.contains('"') {
                return Err(InstallError::BadPackage("a path contains a quote".into()));
            }
            Ok(format!("\"{text}\""))
        };
        let scope = match self.scope {
            MsiScope::PerUser => "ALLUSERS=2 MSIINSTALLPERUSER=1",
            MsiScope::PerMachine => "ALLUSERS=1 MSIINSTALLPERUSER=\"\"",
        };
        Ok(format!(
            "/i {} /passive /norestart /l*v {} {scope}",
            quoted(&self.msi)?,
            quoted(&self.log)?
        ))
    }
}

/// Keeps the verified package open (no write or delete sharing on Windows) until the app exits,
/// so the file `msiexec` reads is the file that was checked.
#[derive(Debug)]
pub struct MsiHandoff {
    _package: VerifiedAsset,
}

pub(crate) fn launch(
    platform: &dyn InstallPlatform,
    scope: MsiScope,
    asset: VerifiedAsset,
    download_dir: &Path,
) -> Result<(PathBuf, MsiHandoff), InstallError> {
    let log = download_dir.join(format!("{}.log", asset.asset().name()));
    let launch = MsiLaunch {
        msi: asset.path().to_path_buf(),
        scope,
        log: log.clone(),
    };
    launch.arguments()?;
    platform.launch_msiexec(&launch).map_err(|err| {
        if is_cancelled(&err) {
            InstallError::ElevationDeclined
        } else {
            InstallError::io("could not start msiexec", &err)
        }
    })?;
    Ok((log, MsiHandoff { _package: asset }))
}

/// `ERROR_CANCELLED`: the user declined the UAC prompt.
fn is_cancelled(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(1223)
}

#[cfg(not(windows))]
pub(crate) fn system_registrations() -> Vec<MsiRegistration> {
    Vec::new()
}

#[cfg(not(windows))]
pub(crate) fn system_launch(_launch: &MsiLaunch) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "msiexec exists only on Windows",
    ))
}

#[cfg(windows)]
pub(crate) use windows::{system_launch, system_registrations};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;

    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        MsiEnumRelatedProductsW, MsiGetProductInfoW,
    };
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use super::{MsiLaunch, MsiRegistration, UPGRADE_CODE};
    use crate::install::MsiScope;

    /// A product code is a braced GUID: 38 characters plus the terminator.
    const PRODUCT_CODE_LEN: usize = 39;
    /// More related products than this would be a broken machine state; stop looking.
    const MAX_RELATED_PRODUCTS: u32 = 16;

    fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
        text.as_ref().encode_wide().chain(Some(0)).collect()
    }

    pub(crate) fn system_registrations() -> Vec<MsiRegistration> {
        let upgrade_code = wide(UPGRADE_CODE);
        let mut registrations = Vec::new();
        for index in 0..MAX_RELATED_PRODUCTS {
            let mut product = [0u16; PRODUCT_CODE_LEN];
            // SAFETY: `upgrade_code` is a NUL-terminated UTF-16 string that outlives the call,
            // and `product` has the 39 characters the API documents for a product code.
            let status = unsafe {
                MsiEnumRelatedProductsW(upgrade_code.as_ptr(), 0, index, product.as_mut_ptr())
            };
            if status != ERROR_SUCCESS {
                break;
            }
            let scope = match product_info(&product, "AssignmentType").as_deref() {
                Some("0") => MsiScope::PerUser,
                Some("1") => MsiScope::PerMachine,
                _ => continue,
            };
            let install_location = product_info(&product, "InstallLocation")
                .filter(|location| !location.is_empty())
                .map(PathBuf::from);
            registrations.push(MsiRegistration {
                scope,
                install_location,
            });
        }
        registrations
    }

    fn product_info(product: &[u16; PRODUCT_CODE_LEN], property: &str) -> Option<String> {
        let property = wide(property);
        let mut buffer = vec![0u16; 260];
        for _ in 0..2 {
            let mut len = u32::try_from(buffer.len()).ok()?;
            // SAFETY: `product` and `property` are NUL-terminated UTF-16 strings; `buffer` holds
            // `len` characters and the API writes at most that many (terminator included).
            let status = unsafe {
                MsiGetProductInfoW(
                    product.as_ptr(),
                    property.as_ptr(),
                    buffer.as_mut_ptr(),
                    &mut len,
                )
            };
            match status {
                ERROR_SUCCESS => {
                    return Some(String::from_utf16_lossy(&buffer[..len as usize]));
                }
                // `len` is now the needed length without the terminator.
                ERROR_MORE_DATA => buffer = vec![0u16; len as usize + 1],
                _ => return None,
            }
        }
        None
    }

    /// `msiexec.exe` in the system directory as the OS reports it. Never derived from
    /// `%SystemRoot%`: the user environment controls that variable, and the binary may be
    /// launched elevated, so a spoofed value would put another program behind the update's
    /// UAC prompt (11-1).
    fn msiexec() -> io::Result<PathBuf> {
        Ok(system_directory()?.join("msiexec.exe"))
    }

    fn system_directory() -> io::Result<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

        // MAX_PATH: the system directory always fits.
        let mut buffer = [0u16; 260];
        let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        // SAFETY: `buffer` is valid for writes of `capacity` UTF-16 units.
        let written = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), capacity) };
        let written = usize::try_from(written).unwrap_or(usize::MAX);
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        // On success the length excludes the terminator; a larger value is the size needed.
        let path = buffer
            .get(..written)
            .filter(|_| written < buffer.len())
            .ok_or_else(|| io::Error::other("the system directory path is too long"))?;
        Ok(PathBuf::from(std::ffi::OsString::from_wide(path)))
    }

    pub(crate) fn system_launch(launch: &MsiLaunch) -> io::Result<()> {
        let arguments = launch
            .arguments()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        if !launch.elevate() {
            // Not waited for: the app exits so msiexec can replace its files.
            Command::new(msiexec()?).raw_arg(&arguments).spawn()?;
            return Ok(());
        }

        let verb = wide("runas");
        let file = wide(msiexec()?);
        let parameters = wide(&arguments);
        // SAFETY: an all-zero SHELLEXECUTEINFOW is the documented "no options" value.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        // SAFETY: `info` is initialised with its size, and every string it points to is
        // NUL-terminated and outlives the call (SEE_MASK_NOASYNC makes the call synchronous).
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const PROBE: &str = "install::msi::windows::tests::msiexec_path_probe";
        const MARKER: &str = "msiexec-path=";

        /// Run only as a child of the test below, with a spoofed environment.
        #[test]
        #[ignore = "child probe of msiexec_ignores_a_spoofed_system_root"]
        fn msiexec_path_probe() {
            println!("{MARKER}{}", msiexec().expect("msiexec").display());
        }

        /// The elevated installer must not follow a user-controlled `%SystemRoot%`. Runs the
        /// probe in a child process so the spoofed variable never touches this process.
        #[test]
        fn msiexec_ignores_a_spoofed_system_root() {
            let spoofed = std::env::temp_dir().join("transitus-spoofed-system-root");
            let output = Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    PROBE,
                    "--exact",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("SystemRoot", &spoofed)
                .output()
                .expect("run the probe");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let reported = stdout
                .lines()
                .find_map(|line| line.split_once(MARKER).map(|(_, path)| path.trim()))
                .unwrap_or_else(|| panic!("probe printed no path: {stdout}"));

            let expected = system_directory()
                .expect("system directory")
                .join("msiexec.exe");
            assert_eq!(PathBuf::from(reported), expected);
            assert!(
                !reported.starts_with(&*spoofed.to_string_lossy()),
                "followed the spoofed %SystemRoot%: {reported}"
            );
            assert!(expected.is_file(), "{} exists", expected.display());
        }
    }
}
