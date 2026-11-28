//! A tiny in-process HTTP/1.1 server for the tests: records every request and answers from a
//! handler. A `CONNECT` request is answered with 200 and the request tunnelled after it is served
//! by the same handler, which lets one server stand in for a forward proxy as well.
//!
//! For downloads, [`MockResponse::file`] answers a `Range: bytes=N-` request the way a static
//! file server does (`206` + `Content-Range`, or `416`), and [`MockResponse::cut_after`] makes
//! the connection drop part way through the body while the headers still announce all of it.
//!
//! Also public with the `e2e-test-hooks` feature, for the release server of the
//! end-to-end update test; never part of a release build.

#![allow(
    clippy::expect_used,
    reason = "test support: a failed bind or a poisoned request log should abort the test"
)]

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub target: String,
    /// Header names lowercased.
    pub headers: Vec<(String, String)>,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

pub struct MockResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// When set, only this many body bytes are sent before the connection is closed, while
    /// `Content-Length` still announces the whole body: a transfer interrupted mid-way.
    pub cut_after: Option<usize>,
}

impl MockResponse {
    /// A `200` with `body`.
    pub fn bytes(body: Vec<u8>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body,
            cut_after: None,
        }
    }

    /// Serves `content` like a static file server: a `Range: bytes=N-` request gets `206` with
    /// the bytes from `N` and a `Content-Range`, or `416` when `N` is past the end; anything
    /// else gets a `200` with all of it.
    pub fn file(request: &RecordedRequest, content: &[u8]) -> Self {
        let total = content.len();
        let Some(from) = request
            .header("range")
            .and_then(|range| range.strip_prefix("bytes="))
            .and_then(|range| range.strip_suffix('-'))
            .and_then(|from| from.parse::<usize>().ok())
        else {
            return Self::bytes(content.to_vec());
        };
        if from >= total {
            return Self::status(416).with_header("Content-Range", &format!("bytes */{total}"));
        }
        Self {
            status: 206,
            ..Self::bytes(content[from..].to_vec())
        }
        .with_header(
            "Content-Range",
            &format!("bytes {from}-{}/{total}", total - 1),
        )
    }

    /// Drops the connection after `bytes` body bytes.
    pub fn cut_after(mut self, bytes: usize) -> Self {
        self.cut_after = Some(bytes);
        self
    }

    pub fn json(body: &serde_json::Value) -> Self {
        Self::bytes(body.to_string().into_bytes()).with_header("Content-Type", "application/json")
    }

    pub fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::bytes(Vec::new())
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

type Handler = dyn Fn(&RecordedRequest) -> MockResponse + Send + Sync;

pub struct MockServer {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MockServer {
    pub fn start(
        handler: impl Fn(&RecordedRequest) -> MockResponse + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = listener.local_addr().expect("mock server address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let handler: Arc<Handler> = Arc::new(handler);

        let thread = {
            let requests = Arc::clone(&requests);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let Ok(stream) = stream else { continue };
                    let requests = Arc::clone(&requests);
                    let handler = Arc::clone(&handler);
                    thread::spawn(move || serve(stream, &requests, handler.as_ref()));
                }
            })
        };

        Self {
            addr,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `http://127.0.0.1:<port>`, no trailing slash.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("requests lock").clone()
    }

    pub fn request_count(&self) -> usize {
        self.requests().len()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocked accept so the thread can see the flag.
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(stream: TcpStream, requests: &Mutex<Vec<RecordedRequest>>, handler: &Handler) {
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_half);
    let mut writer = stream;

    let Some(mut request) = read_request(&mut reader) else {
        return;
    };
    requests
        .lock()
        .expect("requests lock")
        .push(request.clone());

    if request.method == "CONNECT" {
        if writer
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .is_err()
        {
            return;
        }
        let Some(tunnelled) = read_request(&mut reader) else {
            return;
        };
        requests
            .lock()
            .expect("requests lock")
            .push(tunnelled.clone());
        request = tunnelled;
    }

    let response = handler(&request);
    let mut head = format!(
        "HTTP/1.1 {} Mock\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = writer.write_all(head.as_bytes());
    let sent = response
        .cut_after
        .map_or(response.body.len(), |cut| cut.min(response.body.len()));
    let _ = writer.write_all(&response.body[..sent]);
    let _ = writer.flush();
    if sent < response.body.len() {
        // FIN after the bytes so far: the client sees the body end early, not a hang.
        let _ = writer.shutdown(std::net::Shutdown::Write);
    }
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Option<RecordedRequest> {
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':')?;
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    Some(RecordedRequest {
        method,
        target,
        headers,
    })
}
