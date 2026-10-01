//! Windows: each Python run is one Job Object. The interpreter starts suspended, joins the job,
//! then resumes, so no script code runs outside it; children it starts join the job too and
//! cannot break away. The job caps committed memory and CPU time for the whole tree and the
//! number of live processes, reports breaches on a completion port, and kills every process in
//! it when it is terminated or its last handle closes (also when Transitus itself dies).
//!
//! Also the owner-only run directory (a protected DACL granting only the current user).
//!
//! Unsafe code: Win32 calls on handles this module owns.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus};
use std::ptr;

use windows_sys::Win32::Foundation::{HLOCAL, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_POST_AT_END_OF_JOB,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_END_OF_JOB_TIME_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOBOBJECTINFOCLASS,
    JobObjectAssociateCompletionPortInformation, JobObjectEndOfJobTimeInformation,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, GetCurrentProcess, OpenProcessToken, OpenThread,
    ResumeThread, THREAD_SUSPEND_RESUME,
};

use super::Breach;
use crate::host::Limits;

/// `JOB_OBJECT_MSG_*` completion messages (winnt.h; not worth the SystemServices feature).
const MSG_END_OF_JOB_TIME: u32 = 1;
const MSG_JOB_MEMORY_LIMIT: u32 = 10;

/// The exit code of processes the runner ends.
const KILLED: u32 = 1;

/// The Job Object of one run.
pub(super) struct ProcessTree {
    job: OwnedHandle,
    port: OwnedHandle,
}

impl ProcessTree {
    /// Processes alive at once in one run's tree.
    const MAX_PROCESSES: u32 = 64;

    /// Spawns `command` inside a new job limited by `limits`: memory for the whole tree,
    /// CPU time up to the wall clock, [`ProcessTree::MAX_PROCESSES`] processes.
    pub(super) fn spawn(command: &mut Command, limits: &Limits) -> io::Result<(Child, Self)> {
        let tree = Self::new(limits)?;
        command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
        let mut child = command.spawn()?;
        if let Err(err) = tree.adopt(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        Ok((child, tree))
    }

    fn new(limits: &Limits) -> io::Result<Self> {
        // SAFETY: no attributes and no name; a null result is handled.
        let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `job` is a fresh handle this value owns from here.
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_JOB_TIME
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        // In 100 ns units.
        info.BasicLimitInformation.PerJobUserTimeLimit =
            i64::try_from(limits.wall_clock.as_nanos() / 100).map_or(i64::MAX, |time| time.max(1));
        info.BasicLimitInformation.ActiveProcessLimit = Self::MAX_PROCESSES;
        info.JobMemoryLimit = limits.memory_bytes;
        set_info(&job, JobObjectExtendedLimitInformation, &info)?;
        // Report the CPU limit instead of ending the job silently, so the run says why it ended.
        let end_of_time = JOBOBJECT_END_OF_JOB_TIME_INFORMATION {
            EndOfJobTimeAction: JOB_OBJECT_POST_AT_END_OF_JOB,
        };
        set_info(&job, JobObjectEndOfJobTimeInformation, &end_of_time)?;
        // SAFETY: creates a new port not bound to any file; a null result is handled.
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
        if port.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `port` is a fresh handle this value owns from here.
        let port = unsafe { OwnedHandle::from_raw_handle(port) };
        let association = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: ptr::null_mut(),
            CompletionPort: port.as_raw_handle(),
        };
        set_info(
            &job,
            JobObjectAssociateCompletionPortInformation,
            &association,
        )?;
        Ok(Self { job, port })
    }

    /// Puts the suspended `child` into the job, then lets it run.
    fn adopt(&self, child: &Child) -> io::Result<()> {
        // SAFETY: both handles are live for the call.
        if unsafe { AssignProcessToJobObject(self.job.as_raw_handle(), child.as_raw_handle()) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        resume_main_thread(child.id())
    }

    /// The limit the job reported as breached since the last call, memory first.
    pub(super) fn breach(&self) -> Option<Breach> {
        let mut found = None;
        loop {
            let (mut message, mut key, mut overlapped) = (0u32, 0usize, ptr::null_mut());
            // SAFETY: a zero-timeout dequeue into locals; the port lives as long as `self`.
            let ok = unsafe {
                GetQueuedCompletionStatus(
                    self.port.as_raw_handle(),
                    &mut message,
                    &mut key,
                    &mut overlapped,
                    0,
                )
            };
            if ok == 0 {
                return found;
            }
            match message {
                MSG_JOB_MEMORY_LIMIT => found = Some(Breach::Memory),
                MSG_END_OF_JOB_TIME => {
                    found.get_or_insert(Breach::CpuTime);
                }
                _ => {}
            }
        }
    }

    /// Ends every process in the tree.
    pub(super) fn kill(&self) {
        // SAFETY: the job handle is live; failure (nothing left to end) is harmless.
        unsafe { TerminateJobObject(self.job.as_raw_handle(), KILLED) };
    }
}

/// What the exit status alone says about a breached limit: nothing on Windows, where the job
/// reports breaches itself.
pub(super) fn exit_breach(_status: &ExitStatus) -> Option<Breach> {
    None
}

fn set_info<T>(job: &OwnedHandle, class: JOBOBJECTINFOCLASS, info: &T) -> io::Result<()> {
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
        "the suspended interpreter has no thread to resume",
    ))
}

/// Creates directory `path` with a protected DACL that grants only the current user, so files
/// created in it inherit owner-only access whatever the parent's ACL is.
pub(super) fn create_owner_only_dir(path: &Path) -> io::Result<()> {
    let sddl: Vec<u16> = format!("D:P(A;OICI;FA;;;{})", current_user_sid()?)
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; the descriptor is LocalAlloc'ed and freed below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: `wide` is NUL-terminated and `attributes` points at a live descriptor.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } != 0;
    let result = if created {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    // SAFETY: allocated by the conversion above and not used after this.
    unsafe { LocalFree(descriptor as HLOCAL) };
    result
}

/// The current user's SID as text (`S-1-5-21-...`), as the local API's pipe uses it.
fn current_user_sid() -> io::Result<String> {
    let mut token: RawHandle = ptr::null_mut();
    // SAFETY: the pseudo handle needs no closing; `token` receives a handle owned below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a fresh handle owned from here.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0u32;
    // SAFETY: a size query with no buffer; failing with the needed size is expected.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut size,
        )
    };
    // u64 elements keep the buffer aligned for TOKEN_USER.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: `buffer` holds at least `size` writable bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points into the buffer.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut text = ptr::null_mut();
    // SAFETY: the SID is valid while `buffer` lives; `text` receives a LocalAlloc'ed string.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `text` is NUL-terminated and freed once, after it is copied.
    let sid = unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text as HLOCAL);
        sid
    };
    Ok(sid)
}
