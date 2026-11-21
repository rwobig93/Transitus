#![allow(unsafe_code)]

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::time::Duration;

use windows_com::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoUninitialize, IDispatch, IServiceProvider,
};
use windows_com::Win32::System::Variant::VARIANT;
use windows_com::Win32::UI::Shell::{
    CSIDL_DESKTOP, IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellView, IShellWindows,
    SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH, ShellWindows,
};
use windows_com::core::{BSTR, Interface};
use windows_sys::Win32::Foundation::{HANDLE, HWND, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS, GetCurrentProcess,
    GetExitCodeProcess, OpenProcess, OpenProcessToken, PROCESS_INFORMATION, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
    STARTUPINFOW, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, SW_SHOWNORMAL};

use super::{ChildExit, LaunchSpec, LaunchedProcess, windows_arguments, windows_command_line};

fn units(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().collect()
}

fn nul_terminated(text: &std::ffi::OsStr) -> io::Result<Vec<u16>> {
    let mut wide = units(text);
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path contains a NUL character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Whether the token of `process` (opened with query rights) is elevated.
fn token_elevated(process: HANDLE) -> io::Result<bool> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is a valid process handle with query rights for this call; on
    // success `token` receives a new handle this function owns.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a fresh, valid handle owned here; `OwnedHandle` closes it once.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut written = 0u32;
    // SAFETY: the token has TOKEN_QUERY; `elevation` is writable for the size passed and
    // `written` is a valid u32.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut written,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(elevation.TokenIsElevated != 0)
}

pub(super) fn is_elevated() -> io::Result<bool> {
    // SAFETY: the current-process pseudo handle is always valid and needs no closing.
    token_elevated(unsafe { GetCurrentProcess() })
}

struct Child {
    process: OwnedHandle,
    id: u32,
}

impl LaunchedProcess for Child {
    fn id(&self) -> u32 {
        self.id
    }

    fn try_exit(&mut self) -> io::Result<Option<ChildExit>> {
        // SAFETY: `process` is a valid process handle owned by this value.
        let state = unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) };
        if state == WAIT_TIMEOUT {
            return Ok(None);
        }
        if state != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0u32;
        // SAFETY: the handle is valid and the process has ended; `code` is writable.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(if code == 0 {
            ChildExit::Success
        } else {
            ChildExit::Failure(Some(i64::from(code)))
        }))
    }
}

pub(super) fn spawn_detached(spec: &LaunchSpec) -> io::Result<Box<dyn LaunchedProcess>> {
    let program = nul_terminated(spec.program.as_os_str())?;
    let args: Vec<Vec<u16>> = spec.args.iter().map(|arg| units(arg)).collect();
    let mut command_line = windows_command_line(&units(spec.program.as_os_str()), &args)?;
    command_line.push(0);
    let dir = nul_terminated(spec.dir.as_os_str())?;
    // SAFETY: an all-zero STARTUPINFOW / PROCESS_INFORMATION is the documented "no options"
    // value of these plain C structs.
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    // SAFETY: as above.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `program`, `dir` are NUL-terminated UTF-16 strings and `command_line` a
    // writable NUL-terminated buffer, all outliving the call; no security attributes, no
    // inherited handles (FALSE), the caller's environment (null), `startup` initialised with
    // its size and `info` writable.
    let created = unsafe {
        CreateProcessW(
            program.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            std::ptr::null(),
            dir.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success both handles are new and owned by this function; each
    // `OwnedHandle` closes its handle exactly once.
    let (process, _thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    Ok(Box::new(Child {
        process,
        id: info.dwProcessId,
    }))
}

/// Balances a successful `CoInitializeEx` on this thread.
struct Apartment;

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: only constructed after `CoInitializeEx` succeeded on this same thread.
        unsafe { CoUninitialize() };
    }
}

fn com(step: &'static str) -> impl Fn(windows_com::core::Error) -> io::Error {
    move |err| io::Error::other(format!("{step}: {err}"))
}

pub(super) fn spawn_through_shell(spec: &LaunchSpec) -> io::Result<()> {
    let program = units(spec.program.as_os_str());
    let args: Vec<Vec<u16>> = spec.args.iter().map(|arg| units(arg)).collect();
    let parameters = windows_arguments(&args)?;
    let dir = units(spec.dir.as_os_str());
    // A thread of its own: COM is initialised there as a single-threaded apartment,
    // whatever the calling thread (iced/winit) set up.
    std::thread::Builder::new()
        .name("shell-relaunch".into())
        .spawn(move || {
            // SAFETY: first COM call on this new thread; a success is balanced by
            // `Apartment` (dropped last, after every interface below is released).
            let initialised =
                unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
            if initialised.is_err() {
                return Err(io::Error::other(format!(
                    "COM could not be initialised: {}",
                    windows_com::core::Error::from(initialised)
                )));
            }
            let _apartment = Apartment;
            desktop_shell_execute(&program, &parameters, &dir)
        })?
        .join()
        .map_err(|_| io::Error::other("the shell relaunch thread panicked"))?
}

/// The ExecInExplorer method: the desktop's shell view -> its `Application`
/// (`IShellDispatch2`) -> `ShellExecute`, after checking the shell is not elevated.
fn desktop_shell_execute(program: &[u16], parameters: &[u16], dir: &[u16]) -> io::Result<()> {
    // SAFETY: COM is initialised on this thread (see `spawn_through_shell`). Every call goes
    // through the windows crate's typed wrappers: out pointers are checked and wrapped, and
    // each interface is released when dropped at the end of this block, before
    // `CoUninitialize`. `desktop` and `root` are valid VARIANTs and `hwnd` a writable i32
    // for `FindWindowSW`.
    unsafe {
        let windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)
            .map_err(com("the shell window list"))?;
        let desktop = VARIANT::from(CSIDL_DESKTOP as i32);
        let root = VARIANT::default();
        let mut hwnd = 0i32;
        let found = windows
            .FindWindowSW(&desktop, &root, SWC_DESKTOP, &mut hwnd, SWFO_NEEDDISPATCH)
            .map_err(com("the desktop window"))?;
        shell_is_unelevated(hwnd)?;
        let provider: IServiceProvider = found.cast().map_err(com("the desktop services"))?;
        let browser: IShellBrowser = provider
            .QueryService(&SID_STopLevelBrowser)
            .map_err(com("the desktop browser"))?;
        let view: IShellView = browser
            .QueryActiveShellView()
            .map_err(com("the desktop view"))?;
        let background: IDispatch = view
            .GetItemObject(SVGIO_BACKGROUND)
            .map_err(com("the desktop background"))?;
        let folder_view: IShellFolderViewDual =
            background.cast().map_err(com("the desktop folder view"))?;
        let application = folder_view
            .Application()
            .map_err(com("the shell application"))?;
        let shell: IShellDispatch2 = application.cast().map_err(com("the shell dispatch"))?;
        shell
            .ShellExecute(
                &BSTR::from_wide(program),
                &VARIANT::from(BSTR::from_wide(parameters)),
                &VARIANT::from(BSTR::from_wide(dir)),
                &VARIANT::from("open"),
                &VARIANT::from(SW_SHOWNORMAL),
            )
            .map_err(com("ShellExecute"))?;
    }
    Ok(())
}

/// Refuses a shell that itself runs elevated (UAC off, or the built-in Administrator): its
/// children would be elevated too.
fn shell_is_unelevated(hwnd: i32) -> io::Result<()> {
    if hwnd == 0 {
        return Err(io::Error::other("the desktop shell has no window"));
    }
    let mut pid = 0u32;
    // Window handles are 32-bit values sign-extended to pointer size.
    let window = hwnd as isize as HWND;
    // SAFETY: `GetWindowThreadProcessId` accepts any handle value (0 for an invalid one);
    // `pid` is a writable u32.
    let thread = unsafe { GetWindowThreadProcessId(window, &mut pid) };
    if thread == 0 || pid == 0 {
        return Err(io::Error::other("the desktop shell process is unknown"));
    }
    // SAFETY: plain call; a null result is handled below.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a new, valid handle owned here and closed once by `OwnedHandle`.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    if token_elevated(process.as_raw_handle())? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the desktop shell itself runs elevated",
        ));
    }
    Ok(())
}

/// Whether `process` runs `msiexec.exe` (a process id can be reused once msiexec ended).
fn is_msiexec(process: &OwnedHandle) -> bool {
    let mut buffer = [0u16; 1024];
    let mut size = buffer.len() as u32;
    // SAFETY: the handle has PROCESS_QUERY_LIMITED_INFORMATION; `buffer` is writable for
    // `size` units and `size` is a writable u32.
    let read = unsafe {
        QueryFullProcessImageNameW(
            process.as_raw_handle(),
            PROCESS_NAME_WIN32,
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    if read == 0 {
        return false;
    }
    let image = OsString::from_wide(&buffer[..size as usize]);
    Path::new(&image)
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("msiexec.exe"))
}

pub(super) fn wait_for_msiexec(pid: u32, timeout: Duration) -> Option<bool> {
    // SAFETY: plain call; a null result is handled below.
    let raw = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is a new, valid handle owned here and closed once by `OwnedHandle`.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    if !is_msiexec(&process) {
        return None;
    }
    let millis = u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX - 1)
        .min(u32::MAX - 1);
    // SAFETY: the handle has SYNCHRONIZE and stays valid for the wait.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), millis) } {
        WAIT_OBJECT_0 => Some(true),
        WAIT_TIMEOUT => Some(false),
        _ => None,
    }
}
