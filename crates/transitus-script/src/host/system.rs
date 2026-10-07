//! The filesystem, process and network operations a script reaches only through a capability.
//! Engines register these names like the API methods and forward the JSON params here, so
//! every language gets the same checks and limits.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::capabilities::Capabilities;
use super::limits::{Budget, Stop};
use crate::api::{ApiError, ErrorKind};

/// The most bytes one read, command output stream or network reply returns.
pub const MAX_TRANSFER_BYTES: usize = 4 * 1024 * 1024;
/// The most names one folder listing returns.
const MAX_LIST_ENTRIES: usize = 10_000;
/// How often a blocking operation looks at the cancel token and the clock.
const POLL: Duration = Duration::from_millis(20);

/// The file or folder an operation works on.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathParams {
    /// Inside a folder of the manifest's `filesystem`; a relative path starts at the script's folder.
    path: String,
}

/// A file and its new content.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct WriteParams {
    /// Inside a folder of the manifest's `filesystem`; a relative path starts at the script's folder.
    path: String,
    /// The whole new content of the file.
    text: String,
}

/// A program to run and its arguments.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecParams {
    /// Exactly as listed in the manifest's `exec`; it is started without a shell.
    program: String,
    #[serde(default)]
    args: Vec<String>,
}

/// What a finished command returned; `status` is null when a signal ended it.
#[derive(Serialize, JsonSchema)]
pub(crate) struct ExecResult {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

/// A TCP endpoint and what to send to it.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExchangeParams {
    /// With `port`, an endpoint listed in the manifest's `network`.
    host: String,
    port: u16,
    /// Sent after connecting, before the sending side is closed.
    #[serde(default)]
    data: String,
    /// Bounded by the run's own time limit.
    timeout_ms: u64,
}

/// The gated operations of one run.
pub struct System<'a> {
    capabilities: &'a Capabilities,
    budget: &'a Budget,
}

impl<'a> System<'a> {
    /// Every operation, by the name scripts call it under the `transitus` object.
    pub const METHODS: &'static [&'static str] = &[
        "fs.read",
        "fs.write",
        "fs.list",
        "process.exec",
        "net.tcp_exchange",
    ];

    pub fn new(capabilities: &'a Capabilities, budget: &'a Budget) -> Self {
        Self {
            capabilities,
            budget,
        }
    }

    /// Runs operation `method` with its JSON params.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, ApiError> {
        match method {
            "fs.read" => {
                let p: PathParams = parse(method, params)?;
                to_json(self.read(&p.path)?)
            }
            "fs.write" => {
                let p: WriteParams = parse(method, params)?;
                self.write(&p.path, &p.text)?;
                Ok(Value::Null)
            }
            "fs.list" => {
                let p: PathParams = parse(method, params)?;
                to_json(self.list(&p.path)?)
            }
            "process.exec" => {
                let p: ExecParams = parse(method, params)?;
                to_json(self.exec(&p.program, &p.args)?)
            }
            "net.tcp_exchange" => {
                let p: ExchangeParams = parse(method, params)?;
                let timeout = Duration::from_millis(p.timeout_ms);
                to_json(self.exchange(&p.host, p.port, p.data.as_bytes(), timeout)?)
            }
            _ => Err(ApiError::new(
                ErrorKind::UnknownMethod,
                format!("no method `{method}`"),
            )),
        }
    }

    fn read(&self, path: &str) -> Result<String, ApiError> {
        let path = self.capabilities.path(path)?;
        let mut bytes = Vec::new();
        fs::File::open(&path)
            .and_then(|file| {
                file.take(MAX_TRANSFER_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(io_error)?;
        if bytes.len() > MAX_TRANSFER_BYTES {
            return Err(ApiError::new(
                ErrorKind::ResourceLimit,
                format!("the file is larger than {MAX_TRANSFER_BYTES} bytes"),
            ));
        }
        String::from_utf8(bytes).map_err(|_| ApiError::invalid("the file is not UTF-8 text"))
    }

    fn write(&self, path: &str, text: &str) -> Result<(), ApiError> {
        let path = self.capabilities.path(path)?;
        fs::write(path, text).map_err(io_error)
    }

    fn list(&self, path: &str) -> Result<Vec<String>, ApiError> {
        let path = self.capabilities.path(path)?;
        let mut names = Vec::new();
        for entry in fs::read_dir(path).map_err(io_error)? {
            if names.len() == MAX_LIST_ENTRIES {
                break;
            }
            names.push(
                entry
                    .map_err(io_error)?
                    .file_name()
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        names.sort();
        Ok(names)
    }

    /// Runs `program` without a shell, until it exits or the run is cancelled or out of time;
    /// then it is killed. Processes it started itself are not tracked, so they may outlive it.
    fn exec(&self, program: &str, args: &[String]) -> Result<ExecResult, ApiError> {
        self.capabilities.check_exec(program)?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| {
                ApiError::new(
                    ErrorKind::Unavailable,
                    format!("`{program}` could not be started: {err}"),
                )
            })?;
        let (tx, rx) = mpsc::channel();
        let stdout = child.stdout.take().map(|out| drain(out, tx.clone(), true));
        let stderr = child.stderr.take().map(|err| drain(err, tx, false));
        let status = loop {
            if let Err(stop) = self.budget.check() {
                kill(&mut child);
                return Err(stopped(stop));
            }
            match child.try_wait().map_err(io_error)? {
                Some(status) => break status,
                None => thread::sleep(POLL),
            }
        };
        let (mut out, mut err) = (String::new(), String::new());
        let expected = usize::from(stdout.is_some()) + usize::from(stderr.is_some());
        // A process the command left behind may hold the pipes open; stop waiting on cancel.
        for _ in 0..expected {
            let (is_stdout, text) = loop {
                if let Err(stop) = self.budget.check() {
                    return Err(stopped(stop));
                }
                match rx.recv_timeout(POLL) {
                    Ok(chunk) => break chunk,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break (true, String::new()),
                }
            };
            if is_stdout { &mut out } else { &mut err }.push_str(&text);
        }
        Ok(ExecResult {
            status: status.code(),
            stdout: out,
            stderr: err,
        })
    }

    /// Connects, sends `data`, closes the sending side and returns everything the peer sends
    /// until it closes, within `timeout` and the run's limits.
    fn exchange(
        &self,
        host: &str,
        port: u16,
        data: &[u8],
        timeout: Duration,
    ) -> Result<String, ApiError> {
        self.capabilities.check_network(host, port)?;
        if timeout.is_zero() {
            return Err(ApiError::invalid("timeout_ms must be at least 1"));
        }
        let deadline = Instant::now() + timeout.min(self.budget.remaining());
        let unreachable = |err: io::Error| {
            ApiError::new(
                ErrorKind::Unavailable,
                format!("{host}:{port} could not be reached: {err}"),
            )
        };
        let address = (host, port)
            .to_socket_addrs()
            .map_err(unreachable)?
            .next()
            .ok_or_else(|| unreachable(io::ErrorKind::NotFound.into()))?;
        let left = deadline.saturating_duration_since(Instant::now());
        let mut stream =
            TcpStream::connect_timeout(&address, left.max(POLL)).map_err(unreachable)?;
        stream
            .set_write_timeout(Some(left.max(POLL)))
            .map_err(io_error)?;
        stream.write_all(data).map_err(unreachable)?;
        stream.shutdown(Shutdown::Write).map_err(unreachable)?;
        stream.set_read_timeout(Some(POLL)).map_err(io_error)?;
        let mut reply = Vec::new();
        let mut buffer = [0_u8; 8192];
        loop {
            self.budget.check().map_err(stopped)?;
            if Instant::now() >= deadline {
                return Err(ApiError::new(
                    ErrorKind::Timeout,
                    format!("{host}:{port} did not finish replying in time"),
                ));
            }
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    reply.extend_from_slice(&buffer[..read]);
                    if reply.len() > MAX_TRANSFER_BYTES {
                        return Err(ApiError::new(
                            ErrorKind::ResourceLimit,
                            format!("the reply is larger than {MAX_TRANSFER_BYTES} bytes"),
                        ));
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(err) => return Err(unreachable(err)),
            }
        }
        Ok(String::from_utf8_lossy(&reply).into_owned())
    }
}

fn parse<T: DeserializeOwned>(method: &str, params: Value) -> Result<T, ApiError> {
    serde_json::from_value(params)
        .map_err(|err| ApiError::invalid(format!("invalid params for `{method}`: {err}")))
}

fn to_json(value: impl Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value)
        .map_err(|err| ApiError::invalid(format!("the result could not be encoded: {err}")))
}

fn io_error(err: io::Error) -> ApiError {
    if err.kind() == io::ErrorKind::NotFound {
        ApiError::not_found(err.to_string())
    } else {
        ApiError::new(ErrorKind::Unavailable, err.to_string())
    }
}

/// The API form of a stop, so the script sees it like any failed call.
pub(crate) fn stopped(stop: Stop) -> ApiError {
    ApiError::new(stop.kind(), stop.to_string())
}

/// Reads `source` to its end on a thread, keeping the first [`MAX_TRANSFER_BYTES`] and
/// discarding the rest so the child never blocks on a full pipe.
fn drain(
    mut source: impl Read + Send + 'static,
    done: mpsc::Sender<(bool, String)>,
    is_stdout: bool,
) {
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buffer = [0_u8; 8192];
        while let Ok(read) = source.read(&mut buffer) {
            if read == 0 {
                break;
            }
            let room = MAX_TRANSFER_BYTES.saturating_sub(kept.len());
            kept.extend_from_slice(&buffer[..read.min(room)]);
        }
        let _ = done.send((is_stdout, String::from_utf8_lossy(&kept).into_owned()));
    });
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use serde_json::json;

    use super::*;
    use crate::api::CancelToken;
    use crate::host::capabilities::Manifest;
    use crate::host::limits::Limits;

    fn granted(manifest: &Manifest, base: &std::path::Path) -> Capabilities {
        Capabilities::grant(manifest, base).expect("granted")
    }

    #[test]
    fn every_operation_is_denied_without_a_capability() {
        let caps = Capabilities::none();
        let budget = Budget::start(Limits::default(), CancelToken::new());
        let system = System::new(&caps, &budget);
        let calls = [
            ("fs.read", json!({ "path": "a.txt" })),
            ("fs.write", json!({ "path": "a.txt", "text": "x" })),
            ("fs.list", json!({ "path": "." })),
            ("process.exec", json!({ "program": "ping" })),
            (
                "net.tcp_exchange",
                json!({ "host": "127.0.0.1", "port": 9, "timeout_ms": 100 }),
            ),
        ];

        assert_eq!(calls.len(), System::METHODS.len());
        for (method, params) in calls {
            let err = system.call(method, params).expect_err(method);
            assert_eq!(err.kind, ErrorKind::PermissionDenied, "{method}: {err}");
        }
    }

    #[test]
    fn files_inside_a_granted_folder_can_be_written_read_and_listed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = Manifest {
            filesystem: vec![".".into()],
            ..Manifest::default()
        };
        let caps = granted(&manifest, dir.path());
        let budget = Budget::start(Limits::default(), CancelToken::new());
        let system = System::new(&caps, &budget);

        system
            .call("fs.write", json!({ "path": "out.txt", "text": "hello" }))
            .expect("write");
        let text = system
            .call("fs.read", json!({ "path": "out.txt" }))
            .expect("read");
        let names = system
            .call("fs.list", json!({ "path": "." }))
            .expect("list");

        assert_eq!(text, json!("hello"));
        assert_eq!(names, json!(["out.txt"]));
    }

    #[test]
    fn a_tcp_exchange_reaches_only_a_granted_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            let mut request = String::new();
            socket.read_to_string(&mut request).expect("read");
            socket
                .write_all(format!("echo {request}").as_bytes())
                .expect("write");
        });
        let manifest = Manifest {
            network: vec![format!("127.0.0.1:{port}")],
            ..Manifest::default()
        };
        let caps = granted(&manifest, std::path::Path::new("."));
        let budget = Budget::start(Limits::default(), CancelToken::new());
        let system = System::new(&caps, &budget);

        let other = system
            .call(
                "net.tcp_exchange",
                json!({ "host": "127.0.0.1", "port": port.wrapping_add(1), "timeout_ms": 100 }),
            )
            .expect_err("other port");
        let reply = system
            .call(
                "net.tcp_exchange",
                json!({ "host": "127.0.0.1", "port": port, "data": "ping", "timeout_ms": 5000 }),
            )
            .expect("exchange");

        assert_eq!(other.kind, ErrorKind::PermissionDenied);
        assert_eq!(reply, json!("echo ping"));
        server.join().expect("server");
    }

    #[test]
    fn a_granted_program_runs_and_a_cancel_kills_a_long_one() {
        // The long command is the program itself, since a cancel kills only the program.
        let ((program, quick), (slow_program, slow)) = if cfg!(windows) {
            (
                ("cmd", vec!["/C", "echo hi"]),
                ("ping", vec!["-n", "30", "127.0.0.1"]),
            )
        } else {
            (("sh", vec!["-c", "echo hi"]), ("sleep", vec!["30"]))
        };
        let manifest = Manifest {
            exec: vec![program.into(), slow_program.into()],
            ..Manifest::default()
        };
        let caps = granted(&manifest, std::path::Path::new("."));
        let cancel = CancelToken::new();
        let budget = Budget::start(Limits::default(), cancel.clone());
        let system = System::new(&caps, &budget);

        let done = system
            .call("process.exec", json!({ "program": program, "args": quick }))
            .expect("exec");
        assert_eq!(done["status"], json!(0));
        assert_eq!(done["stdout"].as_str().map(str::trim), Some("hi"));

        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            cancel.cancel();
        });
        let started = Instant::now();
        let err = system
            .call(
                "process.exec",
                json!({ "program": slow_program, "args": slow }),
            )
            .expect_err("cancelled");
        canceller.join().expect("canceller");

        assert_eq!(err.kind, ErrorKind::Cancelled);
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
