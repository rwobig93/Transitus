//! MSI installs: detection through Windows Installer and the hand-off to `msiexec`.
//!
//! `packaging/wix/main.wxs` builds one `perUserOrMachine` package, per-user by default and
//! per-machine with `ALLUSERS=1 MSIINSTALLPERUSER=""`. Detection asks Windows Installer for
//! products under the package's UpgradeCode and reads each one's `AssignmentType` (0 per-user,
//! 1 per-machine) - the documented way to learn the installed scope - and its `InstallLocation`
//! (`ARPINSTALLLOCATION`, which the package sets to its install folder since the installer was added). The running
//! executable must sit directly in that folder; for a product registered by an older package
//! without a location it must sit in the default folder for the product's scope, resolved
//! through the Known Folder API. Anything else is not the installed copy, so it never starts
//! `msiexec`.
//!
//! The update keeps the detected scope, so the major upgrade finds the installed product in the
//! same context. A per-user update starts `msiexec` directly, without elevation; a per-machine
//! update starts it through the `runas` verb, so Windows shows the UAC prompt - never silently,
//! and only for an install the user started (enforced by the installer). Before that the app
//! writes an [`MsiInstallRecord`] so its next start can report how msiexec ended. The app then
//! exits so Windows Installer can replace the running files; the MSI transaction rolls itself
//! back on failure.
//!
//! # What the elevated msiexec reads and writes
//!
//! The package and the verbose log sit in the user's download folder, which any program of the
//! user can change. msiexec is therefore given the package's final path, resolved from the open,
//! verified handle, and the log next to it, which the app creates itself; a junction anywhere
//! above the download folder is resolved, never followed by msiexec. Both files are held open
//! without delete sharing ([`HeldFile`]), so neither can be replaced and no folder above them can
//! be renamed or turned into a link. The app exits right after the launch, so the relaunch
//! helper opens both files the same way and creates [`HELPER_HOLDS_FILE`] in its folder; the app
//! waits for that ([`MsiHandoff::wait_for_helper`]) before its own handles close, and the helper
//! keeps them until msiexec has ended. A program of the same user that ends the helper first can
//! still release them.

mod record;
#[cfg(test)]
mod tests;

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use semver::Version;

use super::{InstallError, InstallPlatform, MsiScope, remove_file_if_present};
use crate::verify::VerifiedAsset;

pub use record::{MSI_PENDING_FILE, MsiExitStatus, MsiInstallRecord, MsiInstallResult};

/// UpgradeCode of `packaging/wix/main.wxs` (drift-tested against that file).
pub const UPGRADE_CODE: &str = "{6F6E2F1A-6B0D-4F0E-9A7A-2F2F6E6F9C11}";

/// Name of the package's install folder (`APPLICATIONFOLDER` in `packaging/wix/main.wxs`) under
/// the per-user or per-machine program files folder (drift-tested against that file).
pub const INSTALL_DIR_NAME: &str = "Transitus";

/// One Windows Installer product registered under [`UPGRADE_CODE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsiRegistration {
    pub scope: MsiScope,
    /// The product's `InstallLocation`; `None` for products installed by packages built before
    /// the package registered one.
    pub install_location: Option<PathBuf>,
}

/// `true` when `executable` sits directly in the folder `dir`, the way the package installs it.
/// Both paths are resolved on disk first (case, short names, links), and a path that cannot be
/// resolved never matches.
pub(crate) fn runs_from(executable: &Path, dir: &Path) -> bool {
    let (Ok(executable), Ok(dir)) = (executable.canonicalize(), dir.canonicalize()) else {
        return false;
    };
    executable.parent() == Some(dir.as_path())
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

/// The file the relaunch helper creates in its folder once it holds the package and the log.
pub const HELPER_HOLDS_FILE: &str = "holding";

/// How long the exiting app waits for the relaunch helper to hold the package and the log.
pub const HELPER_TAKEOVER_WAIT: Duration = Duration::from_secs(10);

const HELPER_TAKEOVER_POLL: Duration = Duration::from_millis(25);

/// Keeps the verified package and msiexec's log open (no write or delete sharing for the package,
/// no delete sharing for the log, on Windows) until the app exits, so the file `msiexec` reads is
/// the file that was checked and its log cannot be swapped for a link.
#[derive(Debug)]
pub struct MsiHandoff {
    _package: VerifiedAsset,
    _log: HeldFile,
    helper_dir: Option<PathBuf>,
}

impl MsiHandoff {
    /// The relaunch helper started in `helper_dir` takes the files over.
    pub fn with_helper(mut self, helper_dir: PathBuf) -> Self {
        self.helper_dir = Some(helper_dir);
        self
    }

    /// Waits up to `timeout` until the relaunch helper holds the package and the log too;
    /// `false` when it did not, or no helper was started.
    pub fn wait_for_helper(&self, timeout: Duration) -> bool {
        let Some(dir) = &self.helper_dir else {
            return false;
        };
        let marker = dir.join(HELPER_HOLDS_FILE);
        let deadline = Instant::now() + timeout;
        loop {
            if marker.is_file() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            std::thread::sleep(HELPER_TAKEOVER_POLL.min(deadline - now));
        }
    }
}

/// A file held open so that no other process can delete, rename or replace it, which on Windows
/// also keeps every folder above it from being renamed or made a link. Without effect on other
/// platforms, where no msiexec runs.
#[derive(Debug)]
pub(crate) struct HeldFile {
    _file: File,
}

impl HeldFile {
    /// The package: other programs may read it, none may change it.
    pub(crate) fn package(path: &Path) -> io::Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        share(&mut options, SHARE_READ);
        options.open(path).map(|file| Self { _file: file })
    }

    /// msiexec's log, created here: msiexec may write it, nobody may replace it. Fails when
    /// anything, a link included, already has the name.
    pub(crate) fn new_log(path: &Path) -> io::Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        share(&mut options, SHARE_READ | SHARE_WRITE);
        options.open(path).map(|file| Self { _file: file })
    }

    /// The log created by [`Self::new_log`], held the same way.
    pub(crate) fn log(path: &Path) -> io::Result<Self> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        share(&mut options, SHARE_READ | SHARE_WRITE);
        options.open(path).map(|file| Self { _file: file })
    }
}

const SHARE_READ: u32 = 0x1;
const SHARE_WRITE: u32 = 0x2;

#[cfg(windows)]
fn share(options: &mut std::fs::OpenOptions, mode: u32) {
    std::os::windows::fs::OpenOptionsExt::share_mode(options, mode);
}

#[cfg(not(windows))]
fn share(_options: &mut std::fs::OpenOptions, _mode: u32) {}

/// The path `file` is open at, with every junction and link resolved; on other platforms, where
/// no msiexec runs, `path` as given.
#[cfg(windows)]
pub(crate) fn final_path(file: &File, _path: &Path) -> io::Result<PathBuf> {
    windows::final_path(file)
}

#[cfg(not(windows))]
pub(crate) fn final_path(_file: &File, path: &Path) -> io::Result<PathBuf> {
    Ok(path.to_path_buf())
}

/// `path` without a Windows verbatim prefix (`\\?\C:\x` becomes `C:\x`, `\\?\UNC\host\share`
/// becomes `\\host\share`), since msiexec is documented for plain paths only; any other path as
/// it is.
pub(crate) fn without_verbatim_prefix(path: PathBuf) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => path,
    }
}

/// One MSI update about to be handed to `msiexec`.
pub(crate) struct MsiInstall<'a> {
    pub platform: &'a dyn InstallPlatform,
    pub scope: MsiScope,
    /// The running version.
    pub from: &'a Version,
    /// The detected install's executable (never user input).
    pub installed_exe: &'a Path,
    pub download_dir: &'a Path,
    /// Where the [`MsiInstallRecord`] goes (normally [`MsiInstallRecord::path_in`]).
    pub record_path: &'a Path,
}

impl MsiInstall<'_> {
    /// Starts `msiexec` on the verified package `asset` of version `to`.
    ///
    /// Order: the package's final path is read from its verified handle, a stale log of an
    /// earlier attempt is removed (so it can never be read as this run's result) and an empty
    /// one created and held, the record is written - no record, no launch - then msiexec starts
    /// and the record is rewritten with its process id. If msiexec does not start, the record is
    /// removed again.
    pub fn launch(
        &self,
        to: &Version,
        asset: VerifiedAsset,
    ) -> Result<(MsiInstallRecord, MsiHandoff), InstallError> {
        let log_name = format!("{}.log", asset.asset().name());
        let log = self.download_dir.join(&log_name);
        let package = final_path(asset.file(), asset.path())
            .map(without_verbatim_prefix)
            .map_err(|err| InstallError::io("could not resolve the package's folder", &err))?;
        let launch = MsiLaunch {
            log: package.with_file_name(&log_name),
            msi: package.clone(),
            scope: self.scope,
        };
        launch.arguments()?;
        remove_file_if_present(&launch.log)
            .map_err(|err| InstallError::io("could not remove an earlier installer log", &err))?;
        let held_log = HeldFile::new_log(&launch.log)
            .map_err(|err| InstallError::io("could not create the installer log", &err))?;

        let mut record = MsiInstallRecord::starting(
            self.from.clone(),
            to.clone(),
            log,
            self.scope,
            self.installed_exe.to_path_buf(),
        )
        .with_package(package);
        record
            .save(self.record_path)
            .map_err(|err| InstallError::io("could not write the install record", &err))?;

        let pid = match self.platform.launch_msiexec(&launch) {
            Ok(pid) => pid,
            Err(err) => {
                if let Err(remove) = MsiInstallRecord::remove(self.record_path) {
                    tracing::warn!(error = %remove, "could not remove the MSI install record");
                }
                return Err(if is_cancelled(&err) {
                    InstallError::ElevationDeclined
                } else {
                    InstallError::io("could not start msiexec", &err)
                });
            }
        };
        record.msiexec_pid = pid;
        if pid.is_some()
            && let Err(err) = record.save(self.record_path)
        {
            // msiexec is running; the record without the pid still reports the result.
            tracing::warn!(error = %err, "could not add the msiexec process id to the install record");
        }
        Ok((
            record,
            MsiHandoff {
                _package: asset,
                _log: held_log,
                helper_dir: None,
            },
        ))
    }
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
pub(crate) fn system_launch(_launch: &MsiLaunch) -> std::io::Result<Option<u32>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "msiexec exists only on Windows",
    ))
}

#[cfg(not(windows))]
pub(crate) fn system_default_folder(_scope: MsiScope) -> Option<PathBuf> {
    None
}

#[cfg(windows)]
pub(crate) use windows::{system_default_folder, system_launch, system_registrations};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        MsiEnumRelatedProductsW, MsiGetProductInfoW,
    };
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::Threading::GetProcessId;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_ProgramFiles, FOLDERID_UserProgramFiles, KF_FLAG_DONT_VERIFY, SEE_MASK_NOASYNC,
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, SHGetKnownFolderPath, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use super::{INSTALL_DIR_NAME, MsiLaunch, MsiRegistration, UPGRADE_CODE};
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
    /// UAC prompt.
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

    /// The package's default install folder for `scope`: `INSTALL_DIR_NAME` under
    /// `FOLDERID_UserProgramFiles` (`%LOCALAPPDATA%\Programs`, where Windows Installer redirects
    /// a per-user install's program files folder) or `FOLDERID_ProgramFiles` (the 64-bit folder
    /// for this 64-bit process). Read through the Known Folder API, never from environment
    /// variables the user controls.
    pub(crate) fn system_default_folder(scope: MsiScope) -> Option<PathBuf> {
        let folder = match scope {
            MsiScope::PerUser => &FOLDERID_UserProgramFiles,
            MsiScope::PerMachine => &FOLDERID_ProgramFiles,
        };
        let mut path: windows_sys::core::PWSTR = std::ptr::null_mut();
        // SAFETY: `folder` is a valid KNOWNFOLDERID, a null token means the current user, and
        // `path` receives a CoTaskMemAlloc'ed string. KF_FLAG_DONT_VERIFY only skips the
        // existence check (a folder that does not exist matches no executable anyway).
        let status = unsafe {
            SHGetKnownFolderPath(
                folder,
                KF_FLAG_DONT_VERIFY as u32,
                std::ptr::null_mut(),
                &mut path,
            )
        };
        let resolved = (status >= 0 && !path.is_null()).then(|| {
            use std::os::windows::ffi::OsStringExt;
            // SAFETY: on success `path` is a NUL-terminated UTF-16 string.
            let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
            // SAFETY: `len` units before the terminator are readable.
            let units = unsafe { std::slice::from_raw_parts(path, len) };
            PathBuf::from(std::ffi::OsString::from_wide(units))
        });
        // SAFETY: the documented way to release the string, required on failure too; freeing
        // null is a no-op.
        unsafe { CoTaskMemFree(path.cast()) };
        resolved
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(INSTALL_DIR_NAME))
    }

    /// The path `file` is open at as Windows resolves it (`GetFinalPathNameByHandleW`): every
    /// junction and link followed, with a `\\?\` prefix.
    pub(crate) fn final_path(file: &std::fs::File) -> io::Result<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
        };

        let mut buffer = vec![0u16; 512];
        for _ in 0..2 {
            let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            // SAFETY: the handle is open for the call, and `buffer` is valid for writes of
            // `capacity` UTF-16 units.
            let written = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle(),
                    buffer.as_mut_ptr(),
                    capacity,
                    FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
                )
            };
            let written = usize::try_from(written).unwrap_or(usize::MAX);
            if written == 0 {
                return Err(io::Error::last_os_error());
            }
            // On success the length excludes the terminator; a larger value is the size needed.
            if written < buffer.len() {
                buffer.truncate(written);
                return Ok(PathBuf::from(std::ffi::OsString::from_wide(&buffer)));
            }
            buffer = vec![0u16; written];
        }
        Err(io::Error::other("the package path keeps growing"))
    }

    /// Starts msiexec and returns its process id when Windows reports one.
    pub(crate) fn system_launch(launch: &MsiLaunch) -> io::Result<Option<u32>> {
        let arguments = launch
            .arguments()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        if !launch.elevate() {
            // Not waited for: the app exits so msiexec can replace its files. Dropping the
            // `Child` only closes its handle.
            // msiexec is a GUI program and creates no console, so no window flag is needed.
            let child = Command::new(msiexec()?).raw_arg(&arguments).spawn()?;
            return Ok(Some(child.id()));
        }

        let verb = wide("runas");
        let file = wide(msiexec()?);
        let parameters = wide(&arguments);
        // SAFETY: an all-zero SHELLEXECUTEINFOW is the documented "no options" value.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        // SAFETY: `info` is initialised with its size, and every string it points to is
        // NUL-terminated and outlives the call (SEE_MASK_NOASYNC makes the call synchronous).
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SEE_MASK_NOCLOSEPROCESS: `hProcess` is ours to close; it is null when Windows started
        // no new process.
        if info.hProcess.is_null() {
            return Ok(None);
        }
        // SAFETY: `hProcess` is a valid process handle owned by this function.
        let pid = unsafe { GetProcessId(info.hProcess) };
        // SAFETY: closed exactly once; the handle is not used afterwards.
        unsafe { CloseHandle(info.hProcess) };
        Ok((pid != 0).then_some(pid))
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

        /// The default folders are where Windows Installer puts `ProgramFiles6432Folder` for
        /// each scope: `%LOCALAPPDATA%\Programs` per-user, `Program Files` per-machine.
        #[test]
        fn the_default_install_folders_come_from_the_known_folder_api() {
            let per_user = system_default_folder(MsiScope::PerUser).expect("per-user folder");
            let per_machine =
                system_default_folder(MsiScope::PerMachine).expect("per-machine folder");

            let local_app_data = PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("env"));
            assert_eq!(
                per_user,
                local_app_data.join("Programs").join(INSTALL_DIR_NAME)
            );
            let program_files = PathBuf::from(std::env::var_os("ProgramW6432").expect("env"));
            assert_eq!(per_machine, program_files.join(INSTALL_DIR_NAME));
        }
    }
}
