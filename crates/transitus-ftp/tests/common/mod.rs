//! A small scripted FTP server for the integration tests: plain, explicit TLS (`AUTH TLS`) or
//! implicit TLS with a generated certificate, passive (`EPSV`/`PASV`) and active (`PORT`) data
//! connections, `PROT P` data TLS, `MLSD`/`MLST` (switchable off to force the `LIST` path) and
//! a one-shot fault that drops the next data connection part-way, `stop`/`drop_sessions` to
//! close the control connections (`stop` also refuses new ones). Files live in a
//! [`MemoryFs`]; every command is logged (passwords as `PASS ***`).
//!
//! Every listener stays bound until its connection is accepted, so no test depends on an
//! ephemeral port staying free.

#![allow(dead_code)]

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use transitus_ftp::Fingerprint;
use transitus_proto::certificate_trust::ring_provider;
use transitus_ssh::sftp::{EntryKind, MemoryFs, RemoteFs, WriteMode, mode};

pub const USER: &str = "alice";
pub const PASSWORD: &str = "s3cret";

/// Fails a test that would otherwise hang; never an assertion about timing.
pub async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .expect("the test step finished")
}

/// Deterministic bytes.
pub fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[3]
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    Plain,
    Explicit,
    Implicit,
}

/// A generated self-signed certificate for `127.0.0.1` and `localhost`.
#[derive(Clone)]
pub struct TestCert {
    pub der: Vec<u8>,
    acceptor: TlsAcceptor,
}

impl TestCert {
    pub fn generate() -> Self {
        let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()])
            .expect("certificate");
        let der = key.cert.der().to_vec();
        let config = ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(der.clone())],
                PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
            )
            .expect("server config");
        Self {
            der,
            acceptor: TlsAcceptor::from(Arc::new(config)),
        }
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(&self.der)
    }
}

/// What the server does differently.
#[derive(Clone)]
pub struct Options {
    pub security: Security,
    pub cert: Option<TestCert>,
    /// Offer `MLST`/`MLSD` (off: listings use `LIST`, `stat` uses `SIZE`/`CWD`).
    pub mlst: bool,
    /// Answer `EPSV` (off: `502`, the client falls back to `PASV`).
    pub epsv: bool,
    /// Answer `AUTH TLS` (off: `502`).
    pub auth_tls: bool,
    /// Open the data connection of a download and then send nothing, forever.
    pub stall_downloads: bool,
    /// Send the final reply of a download only once the client closed the data connection
    /// (vsftpd over TLS does).
    pub await_download_close: bool,
    /// Answer `SITE CHMOD` (off: `502`).
    pub chmod: bool,
    pub dotfiles: Dotfiles,
}

/// When a listing has the names that start with a dot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dotfiles {
    Listed,
    /// Only `LIST -a`, like vsftpd.
    OnRequest,
    /// Never; the server takes `-a` for a path.
    Hidden,
}

impl Options {
    pub fn plain() -> Self {
        Self {
            security: Security::Plain,
            cert: None,
            mlst: true,
            epsv: true,
            auth_tls: false,
            stall_downloads: false,
            await_download_close: false,
            chmod: true,
            dotfiles: Dotfiles::Listed,
        }
    }

    pub fn tls(security: Security, cert: &TestCert) -> Self {
        Self {
            security,
            cert: Some(cert.clone()),
            auth_tls: true,
            ..Self::plain()
        }
    }
}

/// The next data connection is cut after this many bytes and the transfer answered `426`.
#[derive(Clone, Copy, Debug)]
pub struct CutAfter(pub usize);

struct Shared {
    fs: MemoryFs,
    options: Options,
    log: Mutex<Vec<String>>,
    fault: Mutex<Option<CutAfter>>,
    sessions: Mutex<Vec<JoinHandle<()>>>,
    refuse_logins: AtomicBool,
    presented: Mutex<Option<TestCert>>,
    answers: Mutex<HashMap<String, String>>,
}

impl Shared {
    /// The certificate the server presents: a later [`FtpServer::present`] wins over the option.
    fn cert(&self) -> Option<TestCert> {
        let presented = self
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        presented.or_else(|| self.options.cert.clone())
    }
}

pub struct FtpServer {
    pub addr: SocketAddr,
    pub fs: MemoryFs,
    shared: Arc<Shared>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for FtpServer {
    fn drop(&mut self) {
        if let Some(task) = self
            .task
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

impl FtpServer {
    pub async fn start(options: Options) -> Self {
        let fs = MemoryFs::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let shared = Arc::new(Shared {
            fs: fs.clone(),
            options,
            log: Mutex::default(),
            fault: Mutex::default(),
            sessions: Mutex::default(),
            refuse_logins: AtomicBool::new(false),
            presented: Mutex::default(),
            answers: Mutex::default(),
        });
        let accepting = shared.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let shared = accepting.clone();
                let session = tokio::spawn({
                    let shared = shared.clone();
                    async move {
                        let _ = Session::run(shared, stream).await;
                    }
                });
                shared
                    .sessions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(session);
            }
        });
        Self {
            addr,
            fs,
            shared,
            task: Mutex::new(Some(task)),
        }
    }

    /// Every command received so far, in order.
    pub fn log(&self) -> Vec<String> {
        self.shared
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn count(&self, verb: &str) -> usize {
        self.log()
            .iter()
            .filter(|line| line.split(' ').next() == Some(verb))
            .count()
    }

    /// Answers every later sign-in with `530`.
    pub fn refuse_logins(&self) {
        self.shared.refuse_logins.store(true, Ordering::Relaxed);
    }

    /// Answers every later `verb` with `reply` and does nothing else. After a `421` the
    /// connection closes.
    pub fn answer(&self, verb: &str, reply: &str) {
        self.shared
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(verb.to_owned(), reply.to_owned());
    }

    /// Presents `cert` on every later TLS handshake (control and data).
    pub fn present(&self, cert: &TestCert) {
        *self
            .shared
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(cert.clone());
    }

    /// Closes every established control connection; new ones are still accepted.
    pub async fn drop_sessions(&self) {
        let sessions = std::mem::take(
            &mut *self
                .shared
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for session in sessions {
            session.abort();
            // Resolves once the session is dropped, so its socket is closed.
            let _ = session.await;
        }
    }

    /// Makes the server vanish: established control connections close and new dials are
    /// refused (the listener is dropped with the accept task).
    pub async fn stop(&self) {
        let task = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        self.drop_sessions().await;
    }

    pub fn cut_next_transfer(&self, cut: CutAfter) {
        *self
            .shared
            .fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(cut);
    }
}

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// Where the next data connection comes from.
enum DataSource {
    None,
    Passive(TcpListener),
    Active(SocketAddr),
}

struct Session {
    shared: Arc<Shared>,
    control: Box<dyn Io>,
    pending: Vec<u8>,
    data_tls: bool,
    logged_in: bool,
    user: Option<String>,
    cwd: String,
    data: DataSource,
    rest: u64,
    rename_from: Option<String>,
}

fn mdtm(time: Option<SystemTime>) -> String {
    let secs = time
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_secs());
    let days = secs / 86_400;
    let (h, m, s) = (secs % 86_400 / 3600, secs % 3600 / 60, secs % 60);
    // civil_from_days for the test's own clock.
    let z = i64::try_from(days).expect("days") + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{d:02}{h:02}{m:02}{s:02}")
}

async fn stat_of(fs: &MemoryFs, path: &str) -> Option<transitus_ssh::sftp::FileEntry> {
    fs.stat(path).await.ok().flatten()
}

impl Session {
    async fn run(shared: Arc<Shared>, stream: TcpStream) -> std::io::Result<()> {
        let options = shared.options.clone();
        let control: Box<dyn Io> = match (shared.cert(), options.security) {
            (Some(cert), Security::Implicit) => Box::new(cert.acceptor.accept(stream).await?),
            _ => Box::new(stream),
        };
        let mut session = Session {
            shared,
            control,
            pending: Vec::new(),
            data_tls: false,
            logged_in: false,
            user: None,
            cwd: "/".into(),
            data: DataSource::None,
            rest: 0,
            rename_from: None,
        };
        session.reply("220 test server ready").await?;
        while let Some(line) = session.read_line().await? {
            let (verb, arg) = match line.split_once(' ') {
                Some((verb, arg)) => (verb.to_ascii_uppercase(), arg.to_owned()),
                None => (line.to_ascii_uppercase(), String::new()),
            };
            let logged = if verb == "PASS" {
                "PASS ***".to_owned()
            } else {
                line.clone()
            };
            session
                .shared
                .log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(logged);
            if verb == "QUIT" {
                session.reply("221 bye").await?;
                break;
            }
            session.handle(&verb, &arg).await?;
        }
        Ok(())
    }

    async fn read_line(&mut self) -> std::io::Result<Option<String>> {
        loop {
            if let Some(at) = self.pending.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.pending.drain(..=at).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }
            let mut chunk = [0u8; 1024];
            let read = self.control.read(&mut chunk).await?;
            if read == 0 {
                return Ok(None);
            }
            self.pending.extend_from_slice(&chunk[..read]);
        }
    }

    async fn reply(&mut self, line: &str) -> std::io::Result<()> {
        self.control
            .write_all(format!("{line}\r\n").as_bytes())
            .await?;
        self.control.flush().await
    }

    fn path(&self, arg: &str) -> String {
        let joined = if arg.starts_with('/') {
            arg.to_owned()
        } else {
            format!("{}/{arg}", self.cwd)
        };
        let mut parts: Vec<&str> = Vec::new();
        for part in joined.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        format!("/{}", parts.join("/"))
    }

    async fn handle(&mut self, verb: &str, arg: &str) -> std::io::Result<()> {
        let options = self.shared.options.clone();
        let scripted = self
            .shared
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(verb)
            .cloned();
        if let Some(reply) = scripted {
            self.reply(&reply).await?;
            return if reply.starts_with("421") {
                Err(std::io::ErrorKind::ConnectionAborted.into())
            } else {
                Ok(())
            };
        }
        match verb {
            "AUTH" if options.auth_tls && options.security == Security::Explicit => {
                self.reply("234 AUTH TLS ok").await?;
                let cert = self.shared.cert().expect("explicit TLS has a certificate");
                let plain = std::mem::replace(&mut self.control, Box::new(tokio::io::duplex(1).0));
                self.control = Box::new(cert.acceptor.accept(plain).await?);
                Ok(())
            }
            "AUTH" => self.reply("502 AUTH not available").await,
            "USER" => {
                self.user = Some(arg.to_owned());
                self.reply("331 password please").await
            }
            "PASS" => {
                if self.user.as_deref() == Some(USER)
                    && arg == PASSWORD
                    && !self.shared.refuse_logins.load(Ordering::Relaxed)
                {
                    self.logged_in = true;
                    self.reply("230 logged in").await
                } else {
                    self.reply("530 Login incorrect.").await
                }
            }
            _ if !self.logged_in => self.reply("530 Please login with USER and PASS.").await,
            "PBSZ" => self.reply("200 PBSZ=0").await,
            "PROT" => {
                self.data_tls = arg.eq_ignore_ascii_case("P");
                self.reply("200 PROT ok").await
            }
            "FEAT" => {
                let mut lines = vec!["211-Features:".to_owned()];
                if options.mlst {
                    lines.push(" MLST type*;size*;modify*;UNIX.mode*;".into());
                }
                if options.epsv {
                    lines.push(" EPSV".into());
                }
                lines.extend(
                    [" REST STREAM", " SIZE", " MDTM", " UTF8", "211 End"].map(String::from),
                );
                self.reply(&lines.join("\r\n")).await
            }
            "OPTS" | "TYPE" | "NOOP" => self.reply("200 ok").await,
            "PWD" => {
                let cwd = self.cwd.clone();
                self.reply(&format!("257 \"{cwd}\" is the current directory"))
                    .await
            }
            "CWD" => {
                let path = self.path(arg);
                let is_dir = stat_of(&self.shared.fs, &path)
                    .await
                    .is_some_and(|e| e.kind == EntryKind::Dir);
                if is_dir {
                    self.cwd = path;
                    self.reply("250 ok").await
                } else {
                    self.reply("550 not a directory").await
                }
            }
            "EPSV" if options.epsv => {
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let port = listener.local_addr()?.port();
                self.data = DataSource::Passive(listener);
                self.reply(&format!("229 Entering Extended Passive Mode (|||{port}|)"))
                    .await
            }
            "PASV" => {
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let port = listener.local_addr()?.port();
                self.data = DataSource::Passive(listener);
                // A hostile address: the client must use the control connection's instead.
                let reply = format!(
                    "227 Entering Passive Mode (10,255,255,1,{},{})",
                    port >> 8,
                    port & 0xff
                );
                self.reply(&reply).await
            }
            "PORT" => {
                let numbers: Vec<u16> = arg.split(',').filter_map(|n| n.parse().ok()).collect();
                if numbers.len() != 6 {
                    return self.reply("501 bad PORT").await;
                }
                let ip = format!(
                    "{}.{}.{}.{}",
                    numbers[0], numbers[1], numbers[2], numbers[3]
                );
                let addr = SocketAddr::new(ip.parse().expect("ip"), (numbers[4] << 8) | numbers[5]);
                self.data = DataSource::Active(addr);
                self.reply("200 PORT ok").await
            }
            "REST" => {
                self.rest = arg.parse().unwrap_or(0);
                self.reply(&format!("350 restarting at {}", self.rest))
                    .await
            }
            "SIZE" => match stat_of(&self.shared.fs, &self.path(arg)).await {
                Some(entry) if entry.kind == EntryKind::File => {
                    let size = entry.size.unwrap_or(0);
                    self.reply(&format!("213 {size}")).await
                }
                _ => self.reply("550 not a plain file").await,
            },
            "MDTM" => match stat_of(&self.shared.fs, &self.path(arg)).await {
                Some(entry) if entry.kind == EntryKind::File => {
                    self.reply(&format!("213 {}", mdtm(entry.modified))).await
                }
                _ => self.reply("550 not a plain file").await,
            },
            "MLST" if options.mlst => {
                let path = self.path(arg);
                match stat_of(&self.shared.fs, &path).await {
                    Some(entry) => {
                        let facts = Self::facts(&entry);
                        self.reply(&format!("250-Listing {path}\r\n {facts} {path}\r\n250 End"))
                            .await
                    }
                    None => self.reply("550 no such file").await,
                }
            }
            "MLSD" if options.mlst => self.listing(arg, true).await,
            "LIST" => self.listing(arg, false).await,
            "RETR" => self.retr(arg).await,
            "STOR" | "APPE" => self.store(arg, verb == "APPE").await,
            "MKD" => {
                let path = self.path(arg);
                match self.shared.fs.create_dir(&path).await {
                    Ok(()) => self.reply(&format!("257 \"{path}\" created")).await,
                    Err(_) => self.reply("550 cannot create").await,
                }
            }
            "RMD" => {
                let path = self.path(arg);
                let result = self.shared.fs.remove_dir(&path).await;
                self.done(result.is_ok()).await
            }
            "DELE" => {
                let path = self.path(arg);
                let result = self.shared.fs.remove_file(&path).await;
                self.done(result.is_ok()).await
            }
            "RNFR" => {
                let path = self.path(arg);
                if stat_of(&self.shared.fs, &path).await.is_some() {
                    self.rename_from = Some(path);
                    self.reply("350 ready for RNTO").await
                } else {
                    self.reply("550 no such file").await
                }
            }
            "RNTO" => {
                let Some(from) = self.rename_from.take() else {
                    return self.reply("503 RNFR first").await;
                };
                let to = self.path(arg);
                let result = self.shared.fs.rename(&from, &to).await;
                self.done(result.is_ok()).await
            }
            "SITE" if options.chmod => {
                let mut words = arg.splitn(3, ' ');
                match (words.next(), words.next(), words.next()) {
                    (Some(site), Some(mode), Some(path)) if site.eq_ignore_ascii_case("CHMOD") => {
                        let bits = u32::from_str_radix(mode, 8).unwrap_or(0);
                        let path = self.path(path);
                        let result = self.shared.fs.set_permissions(&path, bits).await;
                        if result.is_ok() {
                            self.reply("200 SITE CHMOD ok").await
                        } else {
                            self.reply("550 cannot chmod").await
                        }
                    }
                    _ => self.reply("502 unknown SITE command").await,
                }
            }
            _ => self.reply("502 command not implemented").await,
        }
    }

    async fn done(&mut self, ok: bool) -> std::io::Result<()> {
        if ok {
            self.reply("250 ok").await
        } else {
            self.reply("550 failed").await
        }
    }

    fn facts(entry: &transitus_ssh::sftp::FileEntry) -> String {
        let kind = match entry.kind {
            EntryKind::Dir => "dir",
            EntryKind::File => "file",
            EntryKind::Symlink => "OS.unix=symlink",
            EntryKind::Other => "OS.unix=other",
        };
        format!(
            "type={kind};size={};modify={};UNIX.mode={:04o};",
            entry.size.unwrap_or(0),
            mdtm(entry.modified),
            entry.mode.unwrap_or(0o644)
        )
    }

    /// Opens the data connection prepared by `EPSV`/`PASV`/`PORT`, after the `150` reply, with
    /// TLS when `PROT P` asked for it.
    async fn open_data(&mut self) -> std::io::Result<Option<Box<dyn Io>>> {
        let tcp = match std::mem::replace(&mut self.data, DataSource::None) {
            DataSource::None => {
                self.reply("425 use EPSV, PASV or PORT first").await?;
                return Ok(None);
            }
            DataSource::Passive(listener) => {
                self.reply("150 opening data connection").await?;
                listener.accept().await?.0
            }
            DataSource::Active(addr) => {
                let stream = TcpStream::connect(addr).await?;
                self.reply("150 opening data connection").await?;
                stream
            }
        };
        if !self.data_tls {
            return Ok(Some(Box::new(tcp)));
        }
        let cert = self.shared.cert().expect("PROT P needs TLS");
        Ok(Some(Box::new(cert.acceptor.accept(tcp).await?)))
    }

    fn take_fault(&self) -> Option<CutAfter> {
        self.shared
            .fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    async fn listing(&mut self, arg: &str, mlsd: bool) -> std::io::Result<()> {
        let dotfiles = self.shared.options.dotfiles;
        let all = !mlsd && arg == "-a" && dotfiles == Dotfiles::OnRequest;
        let dir = self.path(if all { "" } else { arg });
        let Ok(entries) = self.shared.fs.list(&dir).await else {
            return self.reply("550 no such directory").await;
        };
        let Some(mut data) = self.open_data().await? else {
            return Ok(());
        };
        let mut text = String::new();
        for entry in entries {
            if entry.name.starts_with('.') && !all && dotfiles != Dotfiles::Listed {
                continue;
            }
            if mlsd {
                text.push_str(&format!("{} {}\r\n", Self::facts(&entry), entry.name));
            } else {
                let kind = match entry.kind {
                    EntryKind::Dir => 'd',
                    EntryKind::Symlink => 'l',
                    _ => '-',
                };
                let stamp = mdtm(entry.modified);
                let month = [
                    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                    "Dec",
                ][stamp[4..6].parse::<usize>().expect("month") - 1];
                text.push_str(&format!(
                    "{kind}{}   1 ftp  ftp  {:>8} {month} {} {} {}\r\n",
                    &mode::symbolic(entry.kind, entry.mode.unwrap_or(0o644))[1..],
                    entry.size.unwrap_or(0),
                    &stamp[6..8],
                    &stamp[0..4],
                    entry.name
                ));
            }
        }
        data.write_all(text.as_bytes()).await?;
        data.shutdown().await?;
        drop(data);
        self.reply("226 transfer complete").await
    }

    async fn retr(&mut self, arg: &str) -> std::io::Result<()> {
        let path = self.path(arg);
        let rest = std::mem::take(&mut self.rest);
        let Ok(mut source) = self.shared.fs.open_read(&path, rest).await else {
            return self.reply("550 no such file").await;
        };
        let mut content = Vec::new();
        source.read_to_end(&mut content).await?;
        let Some(mut data) = self.open_data().await? else {
            return Ok(());
        };
        if self.shared.options.stall_downloads {
            std::future::pending::<()>().await;
        }
        if let Some(CutAfter(bytes)) = self.take_fault() {
            data.write_all(&content[..bytes.min(content.len())]).await?;
            data.flush().await?;
            drop(data);
            return self.reply("426 Connection closed; transfer aborted.").await;
        }
        data.write_all(&content).await?;
        data.shutdown().await?;
        if self.shared.options.await_download_close {
            let mut chunk = [0u8; 64];
            while data.read(&mut chunk).await.unwrap_or(0) > 0 {}
        }
        drop(data);
        self.reply("226 transfer complete").await
    }

    async fn store(&mut self, arg: &str, append: bool) -> std::io::Result<()> {
        let path = self.path(arg);
        let rest = std::mem::take(&mut self.rest);
        let mode = if append {
            let size = stat_of(&self.shared.fs, &path)
                .await
                .and_then(|e| e.size)
                .unwrap_or(0);
            WriteMode::At(size)
        } else if rest > 0 {
            WriteMode::At(rest)
        } else {
            WriteMode::Truncate
        };
        let Ok(mut target) = self.shared.fs.open_write(&path, mode).await else {
            return self.reply("553 cannot store").await;
        };
        let Some(mut data) = self.open_data().await? else {
            return Ok(());
        };
        let limit = self.take_fault().map(|CutAfter(bytes)| bytes);
        let mut moved = 0usize;
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let room = limit.map_or(chunk.len(), |limit| (limit - moved).min(chunk.len()));
            if room == 0 {
                drop(data);
                return self.reply("426 Connection closed; transfer aborted.").await;
            }
            let read = match data.read(&mut chunk[..room]).await {
                Ok(read) => read,
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => 0,
                Err(err) => return Err(err),
            };
            if read == 0 {
                break;
            }
            target.write_all(&chunk[..read]).await?;
            moved += read;
        }
        target.shutdown().await?;
        self.reply("226 transfer complete").await
    }
}
