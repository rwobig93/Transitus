//! The filesystem, process and network operations a script reaches only through a capability.
//! Engines register these names like the API methods and forward the JSON params here, so
//! every language gets the same checks and limits.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::capabilities::Capabilities;
use super::limits::{Budget, Stop};
use crate::api::{ApiError, ErrorKind};
use transitus_process_tree::ProcessTree;

/// The most bytes one read, command output stream or network reply returns.
pub const MAX_TRANSFER_BYTES: usize = 4 * 1024 * 1024;
/// The most names one folder listing returns.
const MAX_LIST_ENTRIES: usize = 10_000;
/// How often a blocking operation looks at the cancel token and the clock.
const POLL: Duration = Duration::from_millis(20);
/// The most bytes one step of a send hands to the system.
const SEND_CHUNK: usize = 64 * 1024;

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
    /// For the name lookup, the connect, the send and the reply together; bounded by the run's own
    /// time limit.
    timeout_ms: u64,
}

/// The blocking steps that open a connection.
trait Network: Send + Sync {
    fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;

    fn connect(&self, address: &SocketAddr, timeout: Duration) -> io::Result<TcpStream>;
}

struct SystemNetwork;

impl Network for SystemNetwork {
    fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok((host, port).to_socket_addrs()?.collect())
    }

    fn connect(&self, address: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(address, timeout)
    }
}

/// One exchange with an endpoint: what may end it early, and its error texts.
struct Exchange<'a> {
    budget: &'a Budget,
    deadline: Instant,
    host: &'a str,
    port: u16,
}

impl Exchange<'_> {
    /// Fails once the run is stopped or the deadline has passed. Every step asks this at least
    /// every [`POLL`]; `missed` is what the endpoint did not do.
    fn check(&self, missed: &str) -> Result<(), ApiError> {
        self.budget.check().map_err(stopped)?;
        if Instant::now() >= self.deadline {
            return Err(self.late(missed));
        }
        Ok(())
    }

    fn late(&self, missed: &str) -> ApiError {
        ApiError::new(
            ErrorKind::Timeout,
            format!("{}:{} did not {missed} in time", self.host, self.port),
        )
    }

    fn unreachable(&self, err: io::Error) -> ApiError {
        ApiError::new(
            ErrorKind::Unavailable,
            format!("{}:{} could not be reached: {err}", self.host, self.port),
        )
    }

    /// Connects to the first address of the endpoint that answers. The lookup and the connect
    /// block, so they run on a thread this only waits for: neither can be interrupted, and after
    /// a stop the thread ends by itself once the lookup returns or the connect runs into the
    /// deadline, and closes a stream that comes too late.
    fn connect(&self, network: Arc<dyn Network>) -> Result<TcpStream, ApiError> {
        const MISSED: &str = "answer";
        let (tx, rx) = mpsc::channel();
        let (host, port) = (self.host.to_owned(), self.port);
        let (budget, deadline) = (self.budget.clone(), self.deadline);
        thread::spawn(move || {
            let _ = tx.send(Self::dial(&*network, &host, port, &budget, deadline));
        });
        loop {
            self.check(MISSED)?;
            match rx.recv_timeout(POLL) {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => {
                    self.check(MISSED)?;
                    return Err(if err.kind() == io::ErrorKind::TimedOut {
                        self.late(MISSED)
                    } else {
                        self.unreachable(err)
                    });
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(self.unreachable(io::ErrorKind::Other.into()));
                }
            }
        }
    }

    /// Tries every address of `host` in order until `deadline`; the error is the last one's.
    fn dial(
        network: &dyn Network,
        host: &str,
        port: u16,
        budget: &Budget,
        deadline: Instant,
    ) -> io::Result<TcpStream> {
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        for address in network.lookup(host, port)? {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || budget.check().is_err() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match network.connect(&address, left) {
                Ok(stream) => return Ok(stream),
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    /// Sends all of `data`. The socket does not block meanwhile: a blocking send that runs into
    /// a timeout does not say on every system how much of its data was taken.
    fn send(&self, stream: &mut TcpStream, data: &[u8]) -> Result<(), ApiError> {
        stream.set_nonblocking(true).map_err(io_error)?;
        let mut rest = data;
        while !rest.is_empty() {
            self.check("take the data")?;
            match stream.write(&rest[..rest.len().min(SEND_CHUNK)]) {
                Ok(0) => return Err(self.unreachable(io::ErrorKind::WriteZero.into())),
                Ok(sent) => rest = &rest[sent..],
                Err(err) if waits(&err) => thread::sleep(POLL),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => return Err(self.unreachable(err)),
            }
        }
        stream.set_nonblocking(false).map_err(io_error)
    }

    /// Everything the peer sends until it closes, as long as that is not too much.
    fn receive(&self, stream: &mut TcpStream) -> Result<Vec<u8>, ApiError> {
        stream.set_read_timeout(Some(POLL)).map_err(io_error)?;
        let mut reply = Vec::new();
        let mut buffer = [0_u8; 8192];
        loop {
            self.check("finish replying")?;
            match stream.read(&mut buffer) {
                Ok(0) => return Ok(reply),
                Ok(read) => {
                    reply.extend_from_slice(&buffer[..read]);
                    if reply.len() > MAX_TRANSFER_BYTES {
                        return Err(ApiError::new(
                            ErrorKind::ResourceLimit,
                            format!("the reply is larger than {MAX_TRANSFER_BYTES} bytes"),
                        ));
                    }
                }
                Err(err) if waits(&err) => {}
                Err(err) => return Err(self.unreachable(err)),
            }
        }
    }
}

/// Whether a socket step only has to be tried again later.
fn waits(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// The gated operations of one run.
pub struct System<'a> {
    capabilities: &'a Capabilities,
    budget: &'a Budget,
    network: Arc<dyn Network>,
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
            network: Arc::new(SystemNetwork),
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
        let path = self.capabilities.writable_path(path)?;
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

    /// Runs `program` without a shell, until it exits or the run is cancelled or out of time.
    /// Then it and every process it started are killed, so nothing it left running (a
    /// background job, say) outlives the call; only a process that deliberately leaves its
    /// process group or job survives.
    fn exec(&self, program: &str, args: &[String]) -> Result<ExecResult, ApiError> {
        self.capabilities.check_exec(program)?;
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let (mut child, tree) = ProcessTree::spawn(&mut command).map_err(|err| {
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
                tree.kill();
                let _ = child.wait();
                return Err(stopped(stop));
            }
            match child.try_wait().map_err(io_error)? {
                Some(status) => break status,
                None => thread::sleep(POLL),
            }
        };
        // Ending what the command left behind also closes the pipes it may hold open.
        tree.kill();
        let (mut out, mut err) = (String::new(), String::new());
        let expected = usize::from(stdout.is_some()) + usize::from(stderr.is_some());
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
        let exchange = Exchange {
            budget: self.budget,
            deadline: Instant::now() + timeout.min(self.budget.remaining()),
            host,
            port,
        };
        let mut stream = exchange.connect(self.network.clone())?;
        exchange.send(&mut stream, data)?;
        stream
            .shutdown(Shutdown::Write)
            .map_err(|err| exchange.unreachable(err))?;
        let reply = exchange.receive(&mut stream)?;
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

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    /// How long a test waits for something that should happen at once.
    const PATIENCE: Duration = Duration::from_secs(30);

    type Lookup = dyn Fn() -> io::Result<Vec<SocketAddr>> + Send + Sync;
    type Connect = dyn Fn(&SocketAddr, Duration) -> io::Result<TcpStream> + Send + Sync;

    struct FakeNetwork {
        lookup: Box<Lookup>,
        connect: Box<Connect>,
    }

    impl Network for FakeNetwork {
        fn lookup(&self, _: &str, _: u16) -> io::Result<Vec<SocketAddr>> {
            (self.lookup)()
        }

        fn connect(&self, address: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
            (self.connect)(address, timeout)
        }
    }

    /// A step of a fake network that says it was reached, then waits until the test lets go.
    fn stuck() -> (
        impl Fn() + Send + Sync,
        mpsc::Receiver<()>,
        mpsc::Sender<()>,
    ) {
        let (reached, was_reached) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let step = move || {
            reached.send(()).expect("the test listens");
            let _ = released.lock().expect("lock").recv();
        };
        (step, was_reached, release)
    }

    fn addresses(ports: &[u16]) -> Vec<SocketAddr> {
        ports
            .iter()
            .map(|port| SocketAddr::from(([127, 0, 0, 1], *port)))
            .collect()
    }

    /// Exchanges `data` with `host.test:7` over `network` on a thread of its own, which sends the
    /// result.
    fn exchange_over(
        network: impl Network + 'static,
        cancel: CancelToken,
        data: Vec<u8>,
        timeout: Duration,
    ) -> mpsc::Receiver<Result<String, ApiError>> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let manifest = Manifest {
                network: vec!["host.test:7".into()],
                ..Manifest::default()
            };
            let caps = granted(&manifest, std::path::Path::new("."));
            let budget = Budget::start(Limits::default(), cancel);
            let system = System {
                network: Arc::new(network),
                ..System::new(&caps, &budget)
            };
            let _ = tx.send(system.exchange("host.test", 7, &data, timeout));
        });
        rx
    }

    #[test]
    fn a_cancel_ends_a_connect_that_never_answers() {
        let (step, reached, release) = stuck();
        let cancel = CancelToken::new();
        let network = FakeNetwork {
            lookup: Box::new(|| Ok(addresses(&[7]))),
            connect: Box::new(move |_, _| {
                step();
                Err(io::ErrorKind::TimedOut.into())
            }),
        };

        let result = exchange_over(network, cancel.clone(), Vec::new(), PATIENCE * 10);
        reached.recv_timeout(PATIENCE).expect("connecting");
        cancel.cancel();
        let err = result
            .recv_timeout(PATIENCE)
            .expect("returns while the connect still waits")
            .expect_err("cancelled");

        assert_eq!(err.kind, ErrorKind::Cancelled, "{err}");
        drop(release);
    }

    #[test]
    fn a_lookup_longer_than_the_timeout_reports_a_timeout() {
        let (step, _reached, release) = stuck();
        let connects = Arc::new(AtomicUsize::new(0));
        let connected = connects.clone();
        let (ended, has_ended) = mpsc::channel::<()>();
        let network = FakeNetwork {
            lookup: Box::new(move || {
                step();
                Ok(addresses(&[7]))
            }),
            connect: Box::new(move |_, _| {
                let _open = &ended;
                connected.fetch_add(1, Ordering::SeqCst);
                Err(io::ErrorKind::ConnectionRefused.into())
            }),
        };

        let err = exchange_over(network, CancelToken::new(), Vec::new(), POLL)
            .recv_timeout(PATIENCE)
            .expect("returns while the lookup still waits")
            .expect_err("too late");
        drop(release);

        assert_eq!(err.kind, ErrorKind::Timeout, "{err}");
        assert_eq!(err.message, "host.test:7 did not answer in time");
        let end = has_ended.recv_timeout(PATIENCE);
        assert_eq!(end, Err(mpsc::RecvTimeoutError::Disconnected));
        assert_eq!(
            connects.load(Ordering::SeqCst),
            0,
            "nothing is dialled late"
        );
    }

    #[test]
    fn the_second_address_is_tried_when_the_first_refuses() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            socket.write_all(b"second").expect("write");
        });
        let refusing = |ports: Vec<u16>, refused: u16| FakeNetwork {
            lookup: Box::new(move || Ok(addresses(&ports))),
            connect: Box::new(move |address, timeout| {
                if address.port() == refused {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                TcpStream::connect_timeout(address, timeout)
            }),
        };
        let run = |network| {
            exchange_over(network, CancelToken::new(), Vec::new(), PATIENCE)
                .recv_timeout(PATIENCE * 2)
                .expect("ends")
        };

        let reply = run(refusing(vec![7, port], 7));
        let refused = run(refusing(vec![7], 7)).expect_err("refused");

        assert_eq!(reply.expect("the second address"), "second");
        assert_eq!(refused.kind, ErrorKind::Unavailable, "{refused}");
        server.join().expect("server");
    }

    /// More than the buffers of both sockets hold.
    fn large_payload() -> Vec<u8> {
        (0..32 * 1024 * 1024_u32).map(|n| (n % 251) as u8).collect()
    }

    fn network_to(port: u16) -> FakeNetwork {
        FakeNetwork {
            lookup: Box::new(move || Ok(addresses(&[port]))),
            connect: Box::new(TcpStream::connect_timeout),
        }
    }

    #[test]
    fn a_cancel_ends_a_send_the_peer_does_not_read() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let cancel = CancelToken::new();

        let result = exchange_over(
            network_to(port),
            cancel.clone(),
            large_payload(),
            PATIENCE * 10,
        );
        let (_unread, _) = listener.accept().expect("accept");
        cancel.cancel();
        let err = result
            .recv_timeout(PATIENCE)
            .expect("returns while the peer does not read")
            .expect_err("cancelled");

        assert_eq!(err.kind, ErrorKind::Cancelled, "{err}");
    }

    #[test]
    fn a_large_payload_arrives_complete_over_a_slow_reader() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            let mut received = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                match socket.read(&mut buffer).expect("read") {
                    0 => break,
                    read => received.extend_from_slice(&buffer[..read]),
                }
            }
            socket.write_all(b"done").expect("write");
            received
        });

        let reply = exchange_over(
            network_to(port),
            CancelToken::new(),
            large_payload(),
            PATIENCE * 2,
        )
        .recv_timeout(PATIENCE * 3)
        .expect("ends")
        .expect("exchange");

        assert_eq!(reply, "done");
        let received = server.join().expect("server");
        assert!(received == large_payload(), "{} bytes", received.len());
    }

    #[test]
    fn a_granted_program_runs_and_a_cancel_kills_a_long_one() {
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

    /// Not a test of its own: `process.exec` starts this test binary again with `tree=` and
    /// `pidfile=` arguments to get a program that has a grandchild. `sleep` just waits;
    /// `stay` starts a `sleep` grandchild, reports its pid and waits; `leave` does the same
    /// and exits at once.
    #[test]
    fn tree_helper() {
        let args: Vec<String> = std::env::args().collect();
        let arg = |key: &str| {
            args.iter()
                .find_map(|arg| arg.strip_prefix(key))
                .map(str::to_owned)
        };
        let Some(role) = arg("tree=") else { return };
        if role != "sleep" {
            let grandchild = Command::new(std::env::current_exe().expect("exe"))
                .args(["tree_helper", "tree=sleep"])
                .spawn()
                .expect("grandchild");
            fs::write(
                arg("pidfile=").expect("pidfile"),
                grandchild.id().to_string(),
            )
            .expect("write pidfile");
            // The grandchild is meant to outlive this process, not to be waited for.
            std::mem::forget(grandchild);
        }
        if role != "leave" {
            thread::sleep(Duration::from_secs(60));
        }
    }

    #[derive(PartialEq)]
    enum Ending {
        Cancel,
        Timeout,
        Exit,
    }

    fn reported_pid(pidfile: &std::path::Path) -> u32 {
        let until = Instant::now() + Duration::from_secs(30);
        while Instant::now() < until {
            if let Some(pid) = fs::read_to_string(pidfile)
                .ok()
                .and_then(|text| text.parse().ok())
            {
                return pid;
            }
            thread::sleep(POLL);
        }
        panic!("the helper never reported its grandchild");
    }

    #[cfg(unix)]
    fn alive(pid: u32) -> bool {
        use rustix::process::{Pid, test_kill_process};

        let Some(target) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
            return false;
        };
        // A killed process nobody has reaped yet still answers signal 0.
        let zombie = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(") ")
                    .map(|(_, rest)| rest.starts_with('Z'))
            })
            .unwrap_or(false);
        test_kill_process(target).is_ok() && !zombie
    }

    #[cfg(windows)]
    fn alive(pid: u32) -> bool {
        let listing = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .expect("tasklist");
        String::from_utf8_lossy(&listing.stdout).contains(&format!("\"{pid}\""))
    }

    /// Runs the helper as `process.exec` ends it by `ending`; its grandchild must be gone after.
    fn assert_grandchild_ends(role: &str, ending: Ending) {
        let dir = tempfile::tempdir().expect("tempdir");
        let pidfile = dir.path().join("pid");
        let program = std::env::current_exe()
            .expect("exe")
            .to_string_lossy()
            .into_owned();
        let manifest = Manifest {
            exec: vec![program.clone()],
            ..Manifest::default()
        };
        let caps = granted(&manifest, dir.path());
        let cancel = CancelToken::new();
        let limits = Limits {
            wall_clock: if ending == Ending::Timeout {
                Duration::from_secs(8)
            } else {
                Limits::default().wall_clock
            },
            ..Limits::default()
        };
        let budget = Budget::start(limits, cancel.clone());
        let system = System::new(&caps, &budget);
        let canceller = (ending == Ending::Cancel).then(|| {
            let pidfile = pidfile.clone();
            thread::spawn(move || {
                reported_pid(&pidfile);
                cancel.cancel();
            })
        });

        let args = [
            "tree_helper".to_owned(),
            format!("tree={role}"),
            format!("pidfile={}", pidfile.display()),
        ];
        let started = Instant::now();
        let result = system.exec(&program, &args);
        // The grandchild sleeps for a minute and holds the output pipes: waiting for them
        // instead of ending it would show here.
        assert!(started.elapsed() < Duration::from_secs(30));
        if let Some(canceller) = canceller {
            canceller.join().expect("canceller");
        }

        let failure = result.as_ref().err().map(|err| err.kind);
        match ending {
            Ending::Cancel => assert_eq!(failure, Some(ErrorKind::Cancelled)),
            Ending::Timeout => assert_eq!(failure, Some(ErrorKind::ResourceLimit)),
            Ending::Exit => assert_eq!(result.map(|done| done.status).ok(), Some(Some(0))),
        }
        let grandchild = reported_pid(&pidfile);
        let until = Instant::now() + Duration::from_secs(30);
        while alive(grandchild) && Instant::now() < until {
            thread::sleep(POLL);
        }
        assert!(!alive(grandchild), "the grandchild {grandchild} survived");
    }

    #[test]
    fn a_cancel_ends_the_program_and_what_it_started() {
        assert_grandchild_ends("stay", Ending::Cancel);
    }

    #[test]
    fn running_out_of_time_ends_the_program_and_what_it_started() {
        assert_grandchild_ends("stay", Ending::Timeout);
    }

    #[test]
    fn a_normal_exit_ends_what_the_program_left_running() {
        assert_grandchild_ends("leave", Ending::Exit);
    }
}
