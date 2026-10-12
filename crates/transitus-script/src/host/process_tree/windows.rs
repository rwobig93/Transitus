//! The Job Object pieces, shared with the Python runner, which adds resource limits.
//!
//! Unsafe code: Win32 calls on handles this module owns.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::ptr;

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOBOBJECTINFOCLASS, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, OpenThread, ResumeThread, THREAD_SUSPEND_RESUME,
};

/// The exit code of processes a terminated job ends.
const KILLED: u32 = 1;

/// The Job Object of one program: closing it ends every process in it.
pub(crate) struct ProcessTree {
    job: OwnedHandle,
}

impl ProcessTree {
    /// Spawns `command` inside a new job. It starts suspended and joins the job before it
    /// runs, so nothing it starts can be outside it.
    pub(crate) fn spawn(command: &mut Command) -> io::Result<(Child, Self)> {
        let job = create_job()?;
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        set_info(&job, JobObjectExtendedLimitInformation, &info)?;
        command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
        let mut child = command.spawn()?;
        if let Err(err) = adopt(&job, &child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        Ok((child, Self { job }))
    }

    /// Ends every process in the job.
    pub(crate) fn kill(&self) {
        terminate(&self.job);
    }
}

/// A new unnamed job.
pub(crate) fn create_job() -> io::Result<OwnedHandle> {
    // SAFETY: no attributes and no name; a null result is handled.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `job` is a fresh handle the returned value owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(job) })
}

/// Ends every process in `job`.
pub(crate) fn terminate(job: &OwnedHandle) {
    // SAFETY: the job handle is live; failure (nothing left to end) is harmless.
    unsafe { TerminateJobObject(job.as_raw_handle(), KILLED) };
}

pub(crate) fn set_info<T>(
    job: &OwnedHandle,
    class: JOBOBJECTINFOCLASS,
    info: &T,
) -> io::Result<()> {
    let size = u32::try_from(size_of::<T>()).map_err(io::Error::other)?;
    // SAFETY: `info` is a live value of the structure `class` names, `size` bytes long.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            class,
            ptr::from_ref(info).cast::<c_void>(),
            size,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Puts the process `child` started suspended into `job`, then lets it run.
pub(crate) fn adopt(job: &OwnedHandle, child: &Child) -> io::Result<()> {
    // SAFETY: both handles are live for the call.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    resume_main_thread(child.id())
}

/// Resumes the only thread of the suspended process `pid` (std does not expose its handle).
fn resume_main_thread(pid: u32) -> io::Result<()> {
    // SAFETY: a snapshot of all threads; an invalid handle result is handled.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `snapshot` is a fresh handle owned from here.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry = THREADENTRY32 {
        dwSize: u32::try_from(size_of::<THREADENTRY32>()).map_err(io::Error::other)?,
        ..THREADENTRY32::default()
    };
    // SAFETY: `entry` is a THREADENTRY32 with its size set, as the API requires.
    let mut more = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: plain open by id; a null result is handled.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `thread` is a fresh handle owned from here.
            let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
            // SAFETY: the handle has THREAD_SUSPEND_RESUME access.
            if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        // SAFETY: as for Thread32First.
        more = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) } != 0;
    }
    Err(io::Error::other(
        "the suspended process has no thread to resume",
    ))
}
