//! [`FtpClient`]: one signed-in control connection and the commands the file layer needs.
//!
//! # Connecting
//!
//! Plain FTP signs in at once. Explicit FTPS sends `AUTH TLS` first and never falls back to an
//! unencrypted sign-in when the server refuses; implicit FTPS starts TLS before the greeting.
//! Both then send `PBSZ 0` and `PROT P`, so every data connection is TLS too (a server that
//! refuses `PROT P` fails the connect). After sign-in: `FEAT`, `OPTS UTF8 ON` when offered,
//! `TYPE I` (every transfer is binary) and `PWD` for the start directory.
//!
//! # Data connections
//!
//! Passive mode asks `EPSV` (then `PASV` if the server does not know it) and connects to the
//! port it names on the address the control connection went to; the address in a `PASV` reply
//! is ignored, so a server cannot point the client at another host. Active mode listens on the
//! control connection's local address and accepts one connection from the server's address
//! only. The TLS handshake of a data connection starts after the server's `1xx` reply.
//!
//! Every path is sent as given: callers pass absolute paths, so the working directory a `CWD`
//! leaves behind never matters. A path with a line break is refused before anything is sent.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio_rustls::rustls::ClientConfig;
use transitus_core::model::FtpSecurity;
use transitus_ssh::transfer::paths::display_safe;

use crate::config::{DataMode, FtpConnectConfig};
use crate::control::{Control, Stream, TlsSetup, check_argument};
use crate::dial::{Dialer, FtpIo};
use crate::error::FtpError;
use crate::listing::{
    ListedEntry, ListedKind, ListingFormat, ListingParser, parse_mlst_line, parse_timestamp,
};
use crate::reply::{Reply, parse_epsv, parse_pasv, parse_quoted_path, parse_size};

/// Bytes read from a listing data connection at a time.
const LISTING_CHUNK: usize = 16 * 1024;

/// What the server announced in its `FEAT` reply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    pub mlst: bool,
    pub epsv: bool,
    pub rest_stream: bool,
    pub utf8: bool,
    pub size: bool,
    pub mdtm: bool,
}

impl Features {
    fn parse(reply: &Reply) -> Self {
        let mut features = Self::default();
        for line in &reply.lines {
            let line = line.trim().to_ascii_uppercase();
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                (Some("MLST"), _) => features.mlst = true,
                (Some("EPSV"), _) => features.epsv = true,
                (Some("REST"), Some("STREAM")) => features.rest_stream = true,
                (Some("UTF8"), _) => features.utf8 = true,
                (Some("SIZE"), _) => features.size = true,
                (Some("MDTM"), _) => features.mdtm = true,
                _ => {}
            }
        }
        features
    }
}

/// A data connection waiting for its transfer command.
enum PendingData {
    Connected(Box<dyn FtpIo>),
    Listening(TcpListener),
}

/// Unix seconds now, for `LIST` dates without a year.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Whether a reply says the command is unknown or not implemented (as opposed to failed).
fn not_implemented(reply: &Reply) -> bool {
    matches!(reply.code, 500 | 501 | 502 | 504)
}

/// Whether a reply says there is nothing at the path. Servers give the same code when the user
/// may not see it.
fn absent(reply: &Reply) -> bool {
    reply.code == 550
}

/// One signed-in control connection.
pub struct FtpClient {
    control: Control,
    dialer: Arc<dyn Dialer>,
    tls: Option<TlsSetup>,
    features: Features,
    mode: DataMode,
    /// Where data connections go: the control connection's peer address, or the host name when
    /// the connection is tunnelled.
    data_host: String,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    epsv_refused: bool,
    mlsd_refused: bool,
    start_dir: String,
}

impl FtpClient {
    /// Opens and signs in one control connection. `tls` is the shared client configuration
    /// ([`crate::tls::CertificateTrust::client_config`]), required for FTPS.
    pub async fn connect(
        config: &FtpConnectConfig,
        dialer: Arc<dyn Dialer>,
        tls: Option<Arc<ClientConfig>>,
    ) -> Result<Self, FtpError> {
        config.check()?;
        let tls = match (config.security.is_tls(), tls) {
            (false, _) => None,
            (true, Some(tls)) => Some(TlsSetup::new(tls, &config.host)?),
            (true, None) => return Err(FtpError::Tls("no TLS configuration was given".into())),
        };
        let endpoint = config.endpoint();
        let dial = dialer.dial(&config.host, config.port);
        let dialed = if dialer.bounds_hops() {
            dial.await
        } else {
            tokio::time::timeout(config.connect_timeout, dial)
                .await
                .map_err(|_| FtpError::timeout("connecting").at_endpoint(&endpoint))?
        }
        .map_err(|source| FtpError::Connect {
            endpoint: endpoint.clone(),
            source,
        })?;
        if config.data_mode == DataMode::Active && dialed.local_addr.is_none() {
            return Err(FtpError::ActiveNeedsDirect);
        }
        let data_host = dialed
            .peer_addr
            .map_or_else(|| config.host.clone(), |peer| peer.ip().to_string());
        let mut client = Self {
            control: Control::new(dialed.io, config.timeout),
            dialer,
            tls,
            features: Features::default(),
            mode: config.data_mode,
            data_host,
            local: dialed.local_addr,
            peer: dialed.peer_addr,
            epsv_refused: false,
            mlsd_refused: false,
            start_dir: "/".to_owned(),
        };
        client
            .handshake(config)
            .await
            .map_err(|err| err.at_endpoint(&endpoint))?;
        Ok(client)
    }

    async fn handshake(&mut self, config: &FtpConnectConfig) -> Result<(), FtpError> {
        tokio::time::timeout(config.connect_timeout, self.greet(config))
            .await
            .map_err(|_| FtpError::timeout("waiting for the greeting"))??;
        if config.security == FtpSecurity::ExplicitTls {
            let reply = self.control.command("AUTH", Some("TLS")).await?;
            if reply.code != 234 {
                return Err(FtpError::TlsRefused(format!(
                    "{} {}",
                    reply.code,
                    reply.text()
                )));
            }
            self.start_tls().await?;
        }
        self.login(config).await?;
        if self.tls.is_some() {
            self.control.expect("PBSZ", Some("0"), 200).await?;
            self.control.expect("PROT", Some("P"), 200).await?;
        }
        let feat = self.control.command("FEAT", None).await?;
        if feat.code == 211 {
            self.features = Features::parse(&feat);
        }
        if self.features.utf8 {
            let _ = self.control.command("OPTS", Some("UTF8 ON")).await?;
        }
        self.control.expect("TYPE", Some("I"), 200).await?;
        let pwd = self.control.expect("PWD", None, 257).await?;
        self.start_dir = parse_quoted_path(pwd.first())
            .filter(|dir| dir.starts_with('/'))
            .unwrap_or_else(|| "/".to_owned());
        Ok(())
    }

    /// The implicit TLS handshake, when the session uses it, and the server's greeting.
    async fn greet(&mut self, config: &FtpConnectConfig) -> Result<(), FtpError> {
        if config.security == FtpSecurity::ImplicitTls {
            self.start_tls().await?;
        }
        let mut greeting = self.control.read_reply().await?;
        while greeting.is_preliminary() {
            greeting = self.control.read_reply().await?;
        }
        if greeting.code != 220 {
            return Err(FtpError::reply(&greeting));
        }
        Ok(())
    }

    async fn start_tls(&mut self) -> Result<(), FtpError> {
        let tls = self
            .tls
            .clone()
            .ok_or_else(|| FtpError::Tls("no TLS configuration".into()))?;
        self.control.start_tls(&tls).await
    }

    async fn login(&mut self, config: &FtpConnectConfig) -> Result<(), FtpError> {
        let user = self.control.command("USER", Some(&config.username)).await?;
        let reply = match user.code {
            230 => return Ok(()),
            331 => {
                let password = config.password.expose_secret();
                let arg = (!password.is_empty()).then_some(password.as_str());
                self.control.command("PASS", arg).await?
            }
            _ => user,
        };
        match reply.code {
            230 | 202 => Ok(()),
            332 => Err(FtpError::Unsupported("signing in with an account (ACCT)")),
            530 => Err(FtpError::Login(format!("{} {}", reply.code, reply.text()))),
            _ => Err(FtpError::reply(&reply)),
        }
    }

    /// The directory the server put the session in (`PWD` after sign-in).
    pub fn start_dir(&self) -> &str {
        &self.start_dir
    }

    pub fn features(&self) -> Features {
        self.features
    }

    /// Whether data connections run over TLS.
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// How long a reply or a stalled data connection may take.
    pub(crate) fn timeout(&self) -> std::time::Duration {
        self.control.timeout()
    }

    /// `NOOP`: keeps the connection alive and proves it still is.
    pub async fn noop(&mut self) -> Result<(), FtpError> {
        self.control.expect("NOOP", None, 200).await.map(drop)
    }

    /// `QUIT` (bounded) and close.
    pub async fn quit(mut self) {
        self.control.quit().await;
    }

    /// The entries of the directory `dir`: `MLSD` when the server offers it, else `LIST`.
    pub async fn list(&mut self, dir: &str) -> Result<Vec<ListedEntry>, FtpError> {
        check_argument(dir)?;
        if self.features.mlst && !self.mlsd_refused {
            match self
                .read_listing("MLSD", Some(dir), ListingFormat::Mlsd)
                .await
            {
                Err(FtpError::Reply {
                    code: 500 | 501 | 502 | 504,
                    ..
                }) => {
                    self.mlsd_refused = true;
                }
                other => return other,
            }
        }
        // `LIST` arguments are often read as `ls` options, so list the working directory.
        let cwd = self.control.command("CWD", Some(dir)).await?;
        if !cwd.is_positive() {
            return Err(FtpError::reply(&cwd));
        }
        self.read_listing("LIST", None, ListingFormat::List).await
    }

    /// The entry `name` of the directory `dir`. Many servers leave names that start with a dot
    /// out of a listing unless they are asked for them.
    pub async fn find(&mut self, dir: &str, name: &str) -> Result<Option<ListedEntry>, FtpError> {
        let named = |entries: Vec<ListedEntry>| entries.into_iter().find(|e| e.name == name);
        let found = named(self.list(dir).await?);
        if found.is_some() || !name.starts_with('.') {
            return Ok(found);
        }
        let cwd = self.control.command("CWD", Some(dir)).await?;
        if !cwd.is_positive() {
            return Err(FtpError::reply(&cwd));
        }
        match self
            .read_listing("LIST", Some("-a"), ListingFormat::List)
            .await
        {
            Ok(entries) => Ok(named(entries)),
            // The server knows no such option.
            Err(err) if err.keeps_connection() => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn read_listing(
        &mut self,
        verb: &str,
        arg: Option<&str>,
        format: ListingFormat,
    ) -> Result<Vec<ListedEntry>, FtpError> {
        let mut data = self.open_data(verb, arg, 0).await?;
        let mut parser = ListingParser::new(format, unix_now());
        let mut chunk = vec![0u8; LISTING_CHUNK];
        let timeout = self.control.timeout();
        loop {
            let read = match tokio::time::timeout(timeout, data.read(&mut chunk)).await {
                Err(_) => return Err(FtpError::timeout("reading a listing")),
                Ok(Ok(read)) => read,
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => 0,
                Ok(Err(err)) => return Err(err.into()),
            };
            if read == 0 {
                break;
            }
            parser.feed(&chunk[..read])?;
        }
        drop(data);
        self.finish_transfer().await?;
        Ok(parser.finish()?)
    }

    /// The entry at `path` with symbolic links followed, `None` when there is none.
    pub async fn stat(&mut self, path: &str) -> Result<Option<ListedEntry>, FtpError> {
        check_argument(path)?;
        if self.features.mlst {
            let reply = self.control.command("MLST", Some(path)).await?;
            if reply.code == 250 {
                let inner = &reply.lines[1..reply.lines.len().saturating_sub(1).max(1)];
                match inner.iter().find_map(|line| parse_mlst_line(line)) {
                    Some(entry) if entry.kind != ListedKind::Symlink => return Ok(Some(entry)),
                    Some(link) => return self.probe(path, link.name).await,
                    None => {}
                }
            } else if absent(&reply) {
                return Ok(None);
            } else if !not_implemented(&reply) {
                return Err(FtpError::reply(&reply));
            }
        }
        let name = path
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|n| !n.is_empty());
        self.probe(path, name.unwrap_or("/").to_owned()).await
    }

    /// Finds out what `path` is without `MLST`: a file if `SIZE` answers, a directory if `CWD`
    /// works, nothing if both say there is none, else from its parent's listing.
    async fn probe(&mut self, path: &str, name: String) -> Result<Option<ListedEntry>, FtpError> {
        let size = self.control.command("SIZE", Some(path)).await?;
        if size.code == 213 {
            let modified = self.mdtm(path).await?;
            return Ok(Some(ListedEntry {
                name,
                kind: ListedKind::File,
                size: parse_size(size.first()),
                mode: None,
                modified,
            }));
        }
        if !absent(&size) && !not_implemented(&size) {
            return Err(FtpError::reply(&size));
        }
        let cwd = self.control.command("CWD", Some(path)).await?;
        if cwd.is_positive() {
            return Ok(Some(ListedEntry {
                name,
                kind: ListedKind::Dir,
                size: None,
                mode: None,
                modified: None,
            }));
        }
        if !absent(&cwd) && !not_implemented(&cwd) {
            return Err(FtpError::reply(&cwd));
        }
        if absent(&size) && absent(&cwd) {
            return Ok(None);
        }
        let parent = match path.trim_end_matches('/').rsplit_once('/') {
            Some(("", _)) => "/".to_owned(),
            Some((parent, _)) => parent.to_owned(),
            None => return Ok(None),
        };
        self.find(&parent, &name).await
    }

    /// The size of the file at `path`, `None` when `SIZE` gives none.
    pub async fn size(&mut self, path: &str) -> Result<Option<u64>, FtpError> {
        let reply = self.control.command("SIZE", Some(path)).await?;
        Ok((reply.code == 213)
            .then(|| parse_size(reply.first()))
            .flatten())
    }

    /// The modification time of `path` (Unix seconds), `None` when `MDTM` gives none.
    pub async fn mdtm(&mut self, path: &str) -> Result<Option<i64>, FtpError> {
        let reply = self.control.command("MDTM", Some(path)).await?;
        Ok((reply.code == 213)
            .then(|| parse_timestamp(reply.first()))
            .flatten())
    }

    pub async fn mkdir(&mut self, path: &str) -> Result<(), FtpError> {
        let reply = self.control.command("MKD", Some(path)).await?;
        if reply.is_positive() {
            Ok(())
        } else {
            Err(FtpError::reply(&reply))
        }
    }

    pub async fn rmdir(&mut self, path: &str) -> Result<(), FtpError> {
        self.positive("RMD", path).await
    }

    pub async fn delete(&mut self, path: &str) -> Result<(), FtpError> {
        self.positive("DELE", path).await
    }

    /// `RNFR` + `RNTO`. Most servers replace an existing `to`.
    pub async fn rename(&mut self, from: &str, to: &str) -> Result<(), FtpError> {
        check_argument(to)?;
        self.control.expect("RNFR", Some(from), 350).await?;
        self.positive("RNTO", to).await
    }

    /// `SITE CHMOD`; [`FtpError::Unsupported`] when the server has no such command.
    pub async fn chmod(&mut self, path: &str, bits: u32) -> Result<(), FtpError> {
        check_argument(path)?;
        let arg = format!("CHMOD {:o} {path}", bits & 0o7777);
        let reply = self.control.command("SITE", Some(&arg)).await?;
        match reply.code {
            200..=299 => Ok(()),
            _ if not_implemented(&reply) => Err(FtpError::Unsupported("changing permissions")),
            _ => Err(FtpError::reply(&reply)),
        }
    }

    async fn positive(&mut self, verb: &str, path: &str) -> Result<(), FtpError> {
        let reply = self.control.command(verb, Some(path)).await?;
        if reply.is_positive() {
            Ok(())
        } else {
            Err(FtpError::reply(&reply))
        }
    }

    /// Opens the data connection of `verb` (`RETR`, `STOR`, `APPE`, `MLSD`, `LIST`), starting at
    /// byte `rest` (`REST`) when it is not 0. The caller moves the data and then calls
    /// [`finish_transfer`](Self::finish_transfer).
    pub(crate) async fn open_data(
        &mut self,
        verb: &str,
        arg: Option<&str>,
        rest: u64,
    ) -> Result<Stream, FtpError> {
        if let Some(arg) = arg {
            check_argument(arg)?;
        }
        let pending = match self.mode {
            DataMode::Passive => PendingData::Connected(self.passive().await?),
            DataMode::Active => PendingData::Listening(self.active().await?),
        };
        if rest > 0 {
            let reply = self
                .control
                .command("REST", Some(&rest.to_string()))
                .await?;
            if reply.code != 350 {
                return Err(if not_implemented(&reply) {
                    FtpError::Unsupported("resuming transfers (REST)")
                } else {
                    FtpError::reply(&reply)
                });
            }
        }
        let reply = self.control.command(verb, arg).await?;
        if !reply.is_preliminary() {
            return Err(FtpError::reply(&reply));
        }
        let io = match pending {
            PendingData::Connected(io) => io,
            PendingData::Listening(listener) => {
                accept(listener, self.peer, self.control.timeout()).await?
            }
        };
        match &self.tls {
            Some(tls) => tls.handshake(io, self.control.timeout()).await,
            None => Ok(Stream::Plain(io)),
        }
    }

    /// Reads the reply that ends a transfer; anything but `2xx` fails it.
    pub(crate) async fn finish_transfer(&mut self) -> Result<(), FtpError> {
        let reply = self.control.read_reply().await?;
        if reply.is_positive() {
            Ok(())
        } else {
            Err(FtpError::reply(&reply))
        }
    }

    async fn passive(&mut self) -> Result<Box<dyn FtpIo>, FtpError> {
        let mut port = None;
        if !self.epsv_refused {
            let reply = self.control.command("EPSV", None).await?;
            if reply.code == 229 {
                port = Some(parse_epsv(reply.first()).ok_or_else(|| {
                    FtpError::Protocol(format!("unreadable EPSV reply: {}", reply.text()))
                })?);
            } else if not_implemented(&reply) {
                self.epsv_refused = true;
            } else {
                return Err(FtpError::reply(&reply));
            }
        }
        let port = match port {
            Some(port) => port,
            None => {
                let reply = self.control.expect("PASV", None, 227).await?;
                parse_pasv(reply.first())
                    .map(|(_, port)| port)
                    .ok_or_else(|| {
                        FtpError::Protocol(format!("unreadable PASV reply: {}", reply.text()))
                    })?
            }
        };
        let timeout = self.control.timeout();
        match tokio::time::timeout(timeout, self.dialer.dial(&self.data_host, port)).await {
            Err(_) => Err(FtpError::timeout("opening a data connection")),
            Ok(Err(source)) => Err(FtpError::Connect {
                endpoint: format!("the data port {port}"),
                source,
            }),
            Ok(Ok(dialed)) => Ok(dialed.io),
        }
    }

    async fn active(&mut self) -> Result<TcpListener, FtpError> {
        let (Some(local), Some(_)) = (self.local, self.peer) else {
            return Err(FtpError::ActiveNeedsDirect);
        };
        let listener = TcpListener::bind((local.ip(), 0)).await?;
        let address = listener.local_addr()?;
        let (verb, arg) = match address.ip() {
            IpAddr::V4(ip) => {
                let [a, b, c, d] = ip.octets();
                let [high, low] = address.port().to_be_bytes();
                ("PORT", format!("{a},{b},{c},{d},{high},{low}"))
            }
            IpAddr::V6(ip) => ("EPRT", format!("|2|{ip}|{}|", address.port())),
        };
        let reply = self.control.command(verb, Some(&arg)).await?;
        if !reply.is_positive() {
            return Err(FtpError::reply(&reply));
        }
        Ok(listener)
    }
}

/// Accepts the server's data connection (active mode), from the server's address only.
async fn accept(
    listener: TcpListener,
    peer: Option<SocketAddr>,
    timeout: std::time::Duration,
) -> Result<Box<dyn FtpIo>, FtpError> {
    let (stream, from) = match tokio::time::timeout(timeout, listener.accept()).await {
        Err(_) => {
            return Err(FtpError::timeout(
                "waiting for the server's data connection",
            ));
        }
        Ok(accepted) => accepted?,
    };
    if peer.map(|peer| peer.ip()) != Some(from.ip()) {
        return Err(FtpError::Protocol(format!(
            "a data connection came from {}, not from the server",
            display_safe(&from.ip().to_string())
        )));
    }
    stream.set_nodelay(true)?;
    Ok(Box::new(stream))
}

impl std::fmt::Debug for FtpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpClient")
            .field("tls", &self.tls.is_some())
            .field("features", &self.features)
            .field("mode", &self.mode)
            .field("start_dir", &self.start_dir)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feat_lines_are_read_case_insensitively() {
        let reply = Reply {
            code: 211,
            lines: vec![
                "Features:".into(),
                " MLST type*;size*;modify*;".into(),
                " epsv".into(),
                " REST STREAM".into(),
                " UTF8".into(),
                " SIZE".into(),
                "End".into(),
            ],
        };
        assert_eq!(
            Features::parse(&reply),
            Features {
                mlst: true,
                epsv: true,
                rest_stream: true,
                utf8: true,
                size: true,
                mdtm: false,
            }
        );
        let rest_only = Reply {
            code: 211,
            lines: vec![" REST".into()],
        };
        assert!(!Features::parse(&rest_only).rest_stream);
    }
}
