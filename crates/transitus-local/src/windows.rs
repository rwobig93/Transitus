//! Windows backend over ConPTY: the shell runs attached to a pseudo console
//! fed by two anonymous pipes, UTF-8 VT in both directions. `unsafe`: pipe,
//! pseudo console and process creation, the process wait and kill.
//!
//! Before Windows 11 24H2 `ClosePseudoConsole` waits until the console host
//! has written everything to the output pipe, so the output thread drains
//! the pipe until its end (even after the application dropped the reader)
//! and every close runs on a thread of its own, never the output thread.
//! The console is closed once the shell exits, which ends the output pipe.
#![allow(unsafe_code)]

use std::ffi::{OsStr, OsString, c_void};
use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::iter;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::pin::Pin;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::thread;

use tokio::io::AsyncWrite;
use tokio::sync::mpsc::error::SendError;
use tokio::sync::mpsc::{self, OwnedPermit};
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::backend::{ChannelReader, LocalError, PtyControl, PtyProcess, ShellExit};
use crate::shell::ShellLaunch;

/// Output chunks buffered between the output thread and the reader.
const OUTPUT_CHUNKS: usize = 16;
/// Input chunks buffered between the writer and the input thread.
const INPUT_CHUNKS: usize = 16;
const CHUNK_SIZE: usize = 16 * 1024;
/// Exit code of a shell ended by [`PtyControl::kill`].
const KILLED_EXIT_CODE: u32 = 1;

fn hresult_error(code: i32) -> io::Error {
    const FACILITY_WIN32: i32 = 0x8007_0000_u32 as i32;
    if code & 0xFFFF_0000_u32 as i32 == FACILITY_WIN32 {
        io::Error::from_raw_os_error(code & 0xFFFF)
    } else {
        io::Error::other(format!("Windows error {code:#010x}"))
    }
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(iter::once(0)).collect()
}

/// Terminal size as a console `COORD` (columns, rows), at least 1x1.
fn coord(cols: u16, rows: u16) -> COORD {
    let clamp = |value: u16| i16::try_from(value.max(1)).unwrap_or(i16::MAX);
    COORD {
        X: clamp(cols),
        Y: clamp(rows),
    }
}

/// An anonymous pipe as (read end, write end); neither end is inheritable.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut read: HANDLE = null_mut();
    let mut write: HANDLE = null_mut();
    // SAFETY: both out-pointers are valid locals; null attributes make the handles
    // non-inheritable and 0 asks for the default buffer size.
    if unsafe { CreatePipe(&raw mut read, &raw mut write, null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreatePipe succeeded, so both are fresh handles nothing else owns.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    })
}

/// Closes a pseudo console handle taken out of a [`PseudoConsole`].
fn close_console(console: HPCON) {
    // SAFETY: `console` came from CreatePseudoConsole and was taken out of its owner,
    // so this is its only close.
    unsafe { ClosePseudoConsole(console) };
}

/// The pseudo console; `None` once closed.
struct PseudoConsole(Mutex<Option<HPCON>>);

impl PseudoConsole {
    fn create(size: COORD, input: &OwnedHandle, output: &OwnedHandle) -> io::Result<Self> {
        let mut console: HPCON = 0;
        // SAFETY: both pipe handles are open for the call (ConPTY duplicates them), the
        // out-pointer is a valid local and flag 0 leaves PSEUDOCONSOLE_INHERIT_CURSOR off,
        // so the console never waits for a cursor position reply.
        let result = unsafe {
            CreatePseudoConsole(
                size,
                input.as_raw_handle(),
                output.as_raw_handle(),
                0,
                &raw mut console,
            )
        };
        if result < 0 {
            return Err(hresult_error(result));
        }
        Ok(Self(Mutex::new(Some(console))))
    }

    fn lock(&self) -> MutexGuard<'_, Option<HPCON>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn handle(&self) -> Option<HPCON> {
        *self.lock()
    }

    fn resize(&self, size: COORD) -> io::Result<()> {
        let guard = self.lock();
        let console = guard.ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
        // SAFETY: the handle is open: it is only closed after being taken out under this lock.
        let result = unsafe { ResizePseudoConsole(console, size) };
        if result < 0 {
            return Err(hresult_error(result));
        }
        Ok(())
    }

    fn take(&self) -> Option<HPCON> {
        self.lock().take()
    }

    /// Closes the console on this thread; may wait for the output to drain.
    fn close(&self) {
        if let Some(console) = self.take() {
            close_console(console);
        }
    }

    /// Closes the console on a thread of its own, so the caller never blocks.
    fn close_detached(&self) {
        let Some(console) = self.take() else {
            return;
        };
        let spawned = thread::Builder::new()
            .name("local-shell-close".to_owned())
            .spawn(move || close_console(console));
        if spawned.is_err() {
            close_console(console);
        }
    }
}

impl Drop for PseudoConsole {
    fn drop(&mut self) {
        self.close();
    }
}

/// A process thread attribute list holding the pseudo console attribute.
struct AttributeList(Vec<usize>);

impl AttributeList {
    fn with_pseudo_console(console: HPCON) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a null list only asks for the size one attribute needs; the call reports
        // ERROR_INSUFFICIENT_BUFFER by design, so its result is ignored.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &raw mut size) };
        let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: `buffer` holds at least `size` pointer-aligned bytes.
        if unsafe {
            InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), 1, 0, &raw mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut list = Self(buffer);
        // SAFETY: the list was initialised for one attribute. For the pseudo console
        // attribute the value is the HPCON itself, not a pointer to it, with the size of an
        // HPCON; the console outlives the CreateProcessW call that reads it.
        let updated = unsafe {
            UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                console as *const c_void,
                size_of::<HPCON>(),
                null_mut(),
                null(),
            )
        };
        if updated == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(list)
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: the list was initialised in `with_pseudo_console` (a value only exists
        // after that succeeded) and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

/// Command line text the C runtime splits back into the same arguments.
pub(crate) struct CommandLine(Vec<u16>);

impl CommandLine {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    const SPACE: u16 = b' ' as u16;
    const TAB: u16 = b'\t' as u16;

    /// The program is always quoted (a Windows path cannot contain `"`), the
    /// arguments only when they need it.
    pub(crate) fn new(program: &[u16], args: &[Vec<u16>]) -> Self {
        let mut line = Vec::with_capacity(program.len() + 2);
        line.push(Self::QUOTE);
        line.extend_from_slice(program);
        line.push(Self::QUOTE);
        for arg in args {
            line.push(Self::SPACE);
            Self::push_arg(&mut line, arg);
        }
        Self(line)
    }

    fn push_arg(line: &mut Vec<u16>, arg: &[u16]) {
        let plain = !arg.is_empty()
            && !arg
                .iter()
                .any(|&unit| matches!(unit, Self::SPACE | Self::TAB | Self::QUOTE));
        if plain {
            line.extend_from_slice(arg);
            return;
        }
        line.push(Self::QUOTE);
        let mut backslashes = 0;
        for &unit in arg {
            match unit {
                Self::BACKSLASH => backslashes += 1,
                Self::QUOTE => {
                    line.extend(iter::repeat_n(Self::BACKSLASH, backslashes * 2 + 1));
                    line.push(Self::QUOTE);
                    backslashes = 0;
                }
                _ => {
                    line.extend(iter::repeat_n(Self::BACKSLASH, backslashes));
                    line.push(unit);
                    backslashes = 0;
                }
            }
        }
        line.extend(iter::repeat_n(Self::BACKSLASH, backslashes * 2));
        line.push(Self::QUOTE);
    }

    fn into_wide(mut self) -> Vec<u16> {
        self.0.push(0);
        self.0
    }
}

/// A `CREATE_UNICODE_ENVIRONMENT` block: `KEY=value` entries sorted by key
/// ignoring case, each NUL-terminated, plus a final NUL. Entries that cannot
/// be expressed (empty key, `=` inside the key, NUL anywhere) are left out.
fn environment_block(env: &[(OsString, OsString)]) -> Vec<u16> {
    const EQUALS: u16 = b'=' as u16;
    let upper = |key: &[u16]| -> Vec<u16> {
        key.iter()
            .map(|&unit| {
                u8::try_from(unit).map_or(unit, |byte| u16::from(byte.to_ascii_uppercase()))
            })
            .collect()
    };
    let mut entries: Vec<(Vec<u16>, Vec<u16>)> = env
        .iter()
        .map(|(key, value)| (key.encode_wide().collect(), value.encode_wide().collect()))
        .filter(|(key, value): &(Vec<u16>, Vec<u16>)| {
            !key.is_empty()
                && !key[1..].contains(&EQUALS)
                && !key.contains(&0)
                && !value.contains(&0)
        })
        .collect();
    entries.sort_by_cached_key(|(key, _)| upper(key));
    entries.dedup_by(|later, earlier| upper(&later.0) == upper(&earlier.0));
    let mut block = Vec::new();
    for (key, value) in entries {
        block.extend(key);
        block.push(EQUALS);
        block.extend(value);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// Starts the shell attached to `console`; returns its process handle and id.
fn create_process(launch: &ShellLaunch, console: &PseudoConsole) -> io::Result<(OwnedHandle, u32)> {
    let handle = console
        .handle()
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;
    let mut attributes = AttributeList::with_pseudo_console(handle)?;
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(u32::MAX);
    // Invalid standard handles, or a parent with redirected output (a log file, a test
    // harness pipe) would pass those to the shell instead of the console.
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
    startup.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
    startup.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
    startup.lpAttributeList = attributes.as_ptr();

    let program = launch.choice.program.as_os_str();
    let application = wide(program);
    let args: Vec<Vec<u16>> = launch
        .choice
        .args
        .iter()
        .map(|arg| arg.encode_wide().collect())
        .collect();
    let mut command_line =
        CommandLine::new(&program.encode_wide().collect::<Vec<_>>(), &args).into_wide();
    let environment = environment_block(&launch.env);
    let cwd = launch.cwd.as_ref().map(|cwd| wide(cwd.as_os_str()));
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every string is NUL-terminated and outlives the call; the command line
    // buffer is mutable as CreateProcessW requires; the environment block is a complete
    // CREATE_UNICODE_ENVIRONMENT block; `startup` is a STARTUPINFOEXW (as
    // EXTENDED_STARTUPINFO_PRESENT announces) whose attribute list stays alive until
    // after the call; no handles are inherited.
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            cwd.as_ref().map_or(null(), |cwd| cwd.as_ptr()),
            (&raw const startup).cast::<STARTUPINFOW>(),
            &raw mut info,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateProcessW succeeded, so both handles are new and owned only here.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.hProcess),
            OwnedHandle::from_raw_handle(info.hThread),
        )
    };
    drop(thread);
    Ok((process, info.dwProcessId))
}

/// Waits for the process to end and reads its exit code.
fn wait_for_exit(process: &OwnedHandle) -> ShellExit {
    // SAFETY: the handle is open for the whole wait (the caller holds it).
    let waited = unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) };
    if waited != WAIT_OBJECT_0 {
        return ShellExit::default();
    }
    let mut code = 0u32;
    // SAFETY: the handle is open and the process has ended, so the code is final (never
    // STILL_ACTIVE); the out-pointer is a valid local.
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) } == 0 {
        return ShellExit::default();
    }
    ShellExit::code(i32::from_ne_bytes(code.to_ne_bytes()))
}

fn named_thread(name: &str, body: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(body)
        .map(drop)
}

pub(crate) fn spawn(launch: &ShellLaunch, cols: u16, rows: u16) -> Result<PtyProcess, LocalError> {
    let spawn_error = |source: io::Error| LocalError::Spawn {
        program: launch.choice.file_name(),
        source,
    };
    let (input_read, input_write) = pipe().map_err(spawn_error)?;
    let (output_read, output_write) = pipe().map_err(spawn_error)?;
    let console = PseudoConsole::create(coord(cols, rows), &input_read, &output_write)
        .map_err(spawn_error)?;
    // The console holds its own copies; without ours the output pipe ends when it closes.
    drop((input_read, output_write));

    let (process, pid) = match create_process(launch, &console) {
        Ok(created) => created,
        Err(err) => {
            // Our output end first, so closing the console cannot wait on a full pipe.
            drop((output_read, input_write));
            drop(console);
            return Err(spawn_error(err));
        }
    };
    let console = Arc::new(console);
    let process = Arc::new(process);
    let mut input = File::from(input_write);
    let control = WindowsControl {
        console: console.clone(),
        process: process.clone(),
        _input: input.try_clone().ok(),
    };

    let (output_tx, output_rx) = mpsc::channel(OUTPUT_CHUNKS);
    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(INPUT_CHUNKS);
    let (exit_tx, exit_rx) = watch::channel(None);
    let started = named_thread("local-shell-output", move || {
        let mut output = File::from(output_read);
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut forwarding = true;
        // Keeps reading after the reader is gone: the console must be able to drain.
        while let Ok(n @ 1..) = output.read(&mut buf) {
            forwarding = forwarding && output_tx.blocking_send(buf[..n].to_vec()).is_ok();
        }
    })
    .and_then(|()| {
        named_thread("local-shell-input", move || {
            while let Some(chunk) = input_rx.blocking_recv() {
                if input.write_all(&chunk).is_err() {
                    break;
                }
            }
        })
    })
    .and_then(|()| {
        let console = console.clone();
        named_thread("local-shell-wait", move || {
            exit_tx.send_replace(Some(wait_for_exit(&process)));
            console.close();
        })
    });
    if let Err(err) = started {
        control.kill();
        return Err(spawn_error(err));
    }

    Ok(PtyProcess::new(
        pid,
        Box::new(ChannelReader::new(output_rx)),
        Box::new(ChannelWriter::new(input_tx)),
        Box::new(control),
        exit_rx,
    ))
}

struct WindowsControl {
    console: Arc<PseudoConsole>,
    process: Arc<OwnedHandle>,
    /// Keeps the input pipe open after the writer half is dropped: closing it would close
    /// the console, unlike dropping the writer of a Unix pty.
    _input: Option<File>,
}

impl PtyControl for WindowsControl {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        self.console.resize(coord(cols, rows))
    }

    fn hang_up(&self) {
        self.console.close_detached();
    }

    fn kill(&self) {
        // SAFETY: the handle stays open while `self` lives; a process that already ended
        // makes the call fail harmlessly.
        unsafe { TerminateProcess(self.process.as_raw_handle(), KILLED_EXIT_CODE) };
    }
}

type Reserve = Pin<Box<dyn Future<Output = Result<OwnedPermit<Vec<u8>>, SendError<()>>> + Send>>;

/// `AsyncWrite` into a bounded channel the input thread writes to the pipe;
/// a write completes once its chunk has a slot.
struct ChannelWriter {
    sender: mpsc::Sender<Vec<u8>>,
    reserve: Option<Reserve>,
}

impl ChannelWriter {
    fn new(sender: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            sender,
            reserve: None,
        }
    }
}

impl AsyncWrite for ChannelWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let reserve = this
            .reserve
            .get_or_insert_with(|| Box::pin(this.sender.clone().reserve_owned()));
        let Poll::Ready(permit) = reserve.as_mut().poll(cx) else {
            return Poll::Pending;
        };
        this.reserve = None;
        match permit {
            Ok(permit) => {
                let n = buf.len().min(CHUNK_SIZE);
                permit.send(buf[..n].to_vec());
                Poll::Ready(Ok(n))
            }
            Err(_) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn line(program: &str, args: &[&str]) -> String {
        let args: Vec<Vec<u16>> = args.iter().map(|arg| units(arg)).collect();
        String::from_utf16(&CommandLine::new(&units(program), &args).0).unwrap()
    }

    #[test]
    fn command_line_quotes_a_program_path_with_spaces() {
        assert_eq!(
            line(r"C:\Program Files\PowerShell\7\pwsh.exe", &[]),
            r#""C:\Program Files\PowerShell\7\pwsh.exe""#
        );
        assert_eq!(
            line(r"C:\Windows\System32\cmd.exe", &[]),
            r#""C:\Windows\System32\cmd.exe""#
        );
    }

    #[test]
    fn command_line_quotes_arguments_only_when_needed() {
        assert_eq!(
            line(
                r"C:\a b\x.exe",
                &[
                    "/c",
                    "echo ok & exit",
                    "",
                    r#"say "hi""#,
                    r"C:\dir\",
                    r"C:\a b\"
                ]
            ),
            r#""C:\a b\x.exe" /c "echo ok & exit" "" "say \"hi\"" C:\dir\ "C:\a b\\""#
        );
        assert_eq!(line("p", &[r#"a\"b"#]), r#""p" "a\\\"b""#);
    }

    fn block_text(env: &[(&str, &str)]) -> String {
        let env: Vec<(OsString, OsString)> = env
            .iter()
            .map(|(key, value)| (OsString::from(key), OsString::from(value)))
            .collect();
        String::from_utf16(&environment_block(&env)).unwrap()
    }

    #[test]
    fn environment_block_is_sorted_without_case_and_double_terminated() {
        assert_eq!(
            block_text(&[
                ("windir", r"C:\Windows"),
                ("Path", r"C:\bin"),
                ("APPDATA", "a")
            ]),
            "APPDATA=a\0Path=C:\\bin\0windir=C:\\Windows\0\0"
        );
        assert_eq!(block_text(&[]), "\0\0");
    }

    #[test]
    fn environment_block_drops_entries_it_cannot_express() {
        assert_eq!(
            block_text(&[
                ("", "x"),
                ("A=B", "x"),
                ("=C:", r"C:\"),
                ("N", "a\0b"),
                ("path", "1"),
                ("PATH", "2")
            ]),
            "=C:=C:\\\0path=1\0\0"
        );
    }

    #[test]
    fn coord_clamps_to_the_console_range() {
        let size = coord(0, u16::MAX);
        assert_eq!((size.X, size.Y), (1, i16::MAX));
    }

    #[tokio::test]
    async fn channel_writer_waits_for_a_free_slot_and_fails_when_the_thread_is_gone() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut writer = ChannelWriter::new(tx);
        writer.write_all(b"one").await.unwrap();
        let second = tokio::spawn(async move {
            writer.write_all(b"two").await.unwrap();
            writer
        });
        assert_eq!(rx.recv().await.unwrap(), b"one");
        let mut writer = second.await.unwrap();
        assert_eq!(rx.recv().await.unwrap(), b"two");
        drop(rx);
        assert_eq!(
            writer.write_all(b"three").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
