//! [`FtpFs`]: an FTP session as a [`RemoteFs`], so the file browser and the transfer queue
//! (through [`FsTransferBackend`]: `.transitus-part` temporary files, resume, keep-partial on
//! failure) work against FTP exactly as against SFTP.
//!
//! An FTP control connection does one thing at a time and a transfer holds it until the end,
//! so the session keeps a small pool of signed-in connections (at most
//! [`FtpConnectConfig::max_connections`]): browsing goes on while transfers run. A connection
//! left in an unknown state (an I/O error, a cancelled transfer) is closed, never reused, and a
//! new one signs in with the same credentials and the same certificate trust. Idle connections
//! are kept alive with `NOOP` ([`FtpFs::keepalive`], [`FtpFs::start_keepalive`]).
//!
//! One dropped connection is invisible (the next use signs in a new one). The session is lost
//! ([`FtpFs::lost`]) only when such a new sign-in fails because the server cannot be reached or
//! refuses the credentials.
//!
//! Resume maps onto FTP like this: a download continues with `REST n` + `RETR`, an upload with
//! `APPE` when the temporary file holds exactly the bytes already sent (else `REST n` + `STOR`
//! where the server offers `REST STREAM`).

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use transitus_ssh::BoxFuture;
use transitus_ssh::sftp::{
    EntryKind, FileEntry, FsTransferBackend, RemoteFs, RemoteRead, RemoteWrite, SftpError,
    WriteMode,
};
use transitus_ssh::transfer::paths::display_safe;
use transitus_ssh::transfer::{TransferProtocol, TransferQueue};

use crate::client::FtpClient;
use crate::config::FtpConnectConfig;
use crate::data::{DataReader, DataWriter};
use crate::dial::Dialer;
use crate::error::FtpError;
use crate::listing::{ListedEntry, ListedKind};
use crate::tls::{
    CertificateTrust, FTP_PROMPT_TIMEOUT, Fingerprint, ServerCertificate, TrustPrompter,
};
use crate::{SecurityWarning, UNENCRYPTED_WARNING};

/// How often [`FtpFs::start_keepalive`] sends `NOOP` on idle connections; well under the five
/// minutes after which common servers drop an idle session.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(60);

/// A pooled connection idle this long is checked with `NOOP` before it is used again.
const STALE_AFTER: Duration = Duration::from_secs(30);

struct Idle {
    client: FtpClient,
    since: Instant,
}

struct Inner {
    config: FtpConnectConfig,
    dialer: Arc<dyn Dialer>,
    trust: Arc<CertificateTrust>,
    prompter: Arc<dyn TrustPrompter>,
    tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
    /// The certificate the TLS connections were accepted with; empty for plain FTP.
    certificate: ServerCertificate,
    idle: Mutex<Vec<Idle>>,
    permits: Arc<Semaphore>,
    start_dir: String,
    /// Why the session is lost, once a new sign-in proved the server gone.
    lost: watch::Sender<Option<String>>,
}

impl Inner {
    /// Signs in a new connection, asking about an untrusted certificate once when `ask` is set
    /// (otherwise [`FtpError::Untrusted`] is returned as is).
    async fn open_client(&self, ask: bool) -> Result<FtpClient, FtpError> {
        let connect = || FtpClient::connect(&self.config, self.dialer.clone(), self.tls.clone());
        match connect().await {
            Err(FtpError::Untrusted(certificate)) if ask => {
                let decision = tokio::time::timeout(
                    FTP_PROMPT_TIMEOUT,
                    self.prompter.ask((*certificate).clone()),
                )
                .await
                .map_err(|_| FtpError::CertificatePromptTimedOut)?;
                self.trust.decide(&certificate, decision).await?;
                connect().await
            }
            other => other,
        }
    }

    /// [`open_client`](Self::open_client) that records the session as lost when the failure
    /// says the server cannot be reached.
    async fn redial(&self, ask: bool) -> Result<FtpClient, FtpError> {
        let opened = self.open_client(ask).await;
        if let Err(err) = &opened
            && err.is_connection_lost()
        {
            let first_loss = self.lost.send_if_modified(|lost| {
                let first = lost.is_none();
                if first {
                    *lost = Some(err.to_string());
                }
                first
            });
            if first_loss {
                self.dialer.release();
            }
        }
        opened
    }

    fn idle(&self) -> MutexGuard<'_, Vec<Idle>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The most recently used idle connection (the least likely to have timed out).
    fn take_newest(&self) -> Option<Idle> {
        self.idle().pop()
    }

    fn take_oldest(&self) -> Option<Idle> {
        let mut idle = self.idle();
        (!idle.is_empty()).then(|| idle.remove(0))
    }

    fn put_idle(&self, client: FtpClient) {
        self.idle().push(Idle {
            client,
            since: Instant::now(),
        });
    }
}

/// One pooled connection in use. [`finish`](Self::finish) returns it to the pool; dropping it
/// closes it.
pub(crate) struct Lease {
    client: Option<FtpClient>,
    inner: Arc<Inner>,
    _permit: OwnedSemaphorePermit,
}

impl Lease {
    #[expect(
        clippy::expect_used,
        reason = "the client is only taken by finish, which consumes the lease"
    )]
    pub fn client(&mut self) -> &mut FtpClient {
        self.client
            .as_mut()
            .expect("a lease holds its client until it is finished")
    }

    /// Returns the connection to the pool unless `result` left it in an unknown state.
    pub fn finish<T>(mut self, result: &Result<T, FtpError>) {
        let reusable = result.as_ref().err().is_none_or(FtpError::keeps_connection);
        if let (true, Some(client)) = (reusable, self.client.take()) {
            self.inner.put_idle(client);
        }
    }

    /// [`finish`](Self::finish) after `err`, handing the error on.
    pub fn fail(mut self, err: FtpError) -> FtpError {
        if let (true, Some(client)) = (err.keeps_connection(), self.client.take()) {
            self.inner.put_idle(client);
        }
        err
    }
}

/// An FTP or FTPS session: a pool of signed-in connections behind [`RemoteFs`]. Cheap to
/// clone; clones share the pool.
#[derive(Clone)]
pub struct FtpFs {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for FtpFs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpFs")
            .field("endpoint", &self.inner.config.endpoint())
            .field("start_dir", &self.inner.start_dir)
            .finish_non_exhaustive()
    }
}

/// Resolves `.`, `..` and repeated slashes of an absolute path.
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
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

fn file_entry(entry: ListedEntry) -> FileEntry {
    let kind = match entry.kind {
        ListedKind::File => EntryKind::File,
        ListedKind::Dir => EntryKind::Dir,
        ListedKind::Symlink => EntryKind::Symlink,
        ListedKind::Other => EntryKind::Other,
    };
    let modified = entry.modified.and_then(|secs| {
        let offset = Duration::from_secs(secs.unsigned_abs());
        if secs >= 0 {
            UNIX_EPOCH.checked_add(offset)
        } else {
            UNIX_EPOCH.checked_sub(offset)
        }
    });
    FileEntry {
        name: entry.name,
        kind,
        size: entry.size,
        mode: entry.mode,
        modified,
    }
}

impl FtpFs {
    /// Signs in the first connection (asking `prompter` about an untrusted certificate) and
    /// returns the session. `trust` decides FTPS certificates for this and every later
    /// connection; plain FTP never consults it.
    pub async fn connect(
        config: FtpConnectConfig,
        dialer: Arc<dyn Dialer>,
        trust: Arc<CertificateTrust>,
        prompter: Arc<dyn TrustPrompter>,
    ) -> Result<Self, FtpError> {
        config.check()?;
        let (tls, certificate) = if config.security.is_tls() {
            let (tls, certificate) = trust.observed_config(&config.endpoint())?;
            (Some(tls), certificate)
        } else {
            (None, ServerCertificate::default())
        };
        let max = config.max_connections.max(1);
        let mut inner = Inner {
            config,
            dialer,
            trust,
            prompter,
            tls,
            certificate,
            idle: Mutex::default(),
            permits: Arc::new(Semaphore::new(max)),
            start_dir: "/".to_owned(),
            lost: watch::Sender::new(None),
        };
        let first = inner.open_client(true).await?;
        inner.start_dir = first.start_dir().to_owned();
        tracing::debug!(endpoint = %inner.config.endpoint(), tls = first.is_tls(), "ftp session connected");
        inner.put_idle(first);
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Makes `queue` run its [`TransferProtocol::Ftp`] jobs over this session (replacing an
    /// earlier registration, for example after a reconnect).
    pub fn register_transfers(&self, queue: &TransferQueue) {
        let fs: Arc<dyn RemoteFs> = Arc::new(self.clone());
        queue.register_backend(TransferProtocol::Ftp, Arc::new(FsTransferBackend::new(fs)));
    }

    /// The directory the server started the session in; relative paths are relative to it.
    pub fn start_dir(&self) -> &str {
        &self.inner.start_dir
    }

    /// `host:port` of the server.
    pub fn endpoint(&self) -> String {
        self.inner.config.endpoint()
    }

    /// Whether the connections are encrypted (FTPS).
    pub fn is_encrypted(&self) -> bool {
        self.inner.tls.is_some()
    }

    /// The fingerprint of the certificate the latest TLS connection was accepted with; `None`
    /// for plain FTP.
    pub fn server_certificate(&self) -> Option<Fingerprint> {
        self.inner.certificate.get()
    }

    /// The warning a plain FTP session must show for its whole life; `None` for FTPS.
    pub fn security_warning(&self) -> Option<SecurityWarning> {
        (!self.is_encrypted()).then_some(UNENCRYPTED_WARNING)
    }

    /// Resolves with the reason once a new connection finds the server unreachable (or refusing
    /// the sign-in), never for one connection that merely dropped. Never resolves when the
    /// session is dropped first.
    pub fn lost(&self) -> impl Future<Output = String> + Send + 'static {
        let mut lost = self.inner.lost.subscribe();
        async move {
            let reason = lost
                .wait_for(Option::is_some)
                .await
                .map(|reason| reason.clone());
            match reason {
                Ok(reason) => reason.unwrap_or_default(),
                Err(_) => std::future::pending().await,
            }
        }
    }

    /// Sends `NOOP` on every idle connection and replaces the ones that do not answer with a
    /// new sign-in; when that fails too, the session is [lost](Self::lost). A new sign-in never
    /// asks about a certificate: an untrusted one only drops the connection and the next
    /// operation asks. A connection being checked counts against the connection limit like one
    /// in use.
    pub async fn keepalive(&self) {
        self.inner.dialer.keepalive().await;
        let count = self.inner.idle().len();
        for _ in 0..count {
            let Ok(_permit) = self.inner.permits.clone().try_acquire_owned() else {
                return;
            };
            let Some(mut idle) = self.inner.take_oldest() else {
                return;
            };
            if idle.client.noop().await.is_ok() {
                self.inner.put_idle(idle.client);
            } else {
                match self.inner.redial(false).await {
                    Ok(client) => self.inner.put_idle(client),
                    // The server answered; the next operation asks about its certificate.
                    Err(FtpError::Untrusted(_)) => {
                        tracing::debug!("a keepalive redial met an untrusted certificate");
                    }
                    Err(_) => {}
                }
            }
        }
    }

    /// Runs [`keepalive`](Self::keepalive) every `every` until the returned task is dropped or
    /// the session is gone.
    pub fn start_keepalive(&self, every: Duration) -> KeepaliveTask {
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);
        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(every);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(inner) = weak.upgrade() else { return };
                FtpFs { inner }.keepalive().await;
            }
        });
        KeepaliveTask(handle)
    }

    /// Signs out the idle connections; connections in use close when their work ends.
    pub async fn close(&self) {
        let idle = std::mem::take(&mut *self.inner.idle());
        for entry in idle {
            entry.client.quit().await;
        }
    }

    /// A connection for one operation: an idle one (checked first when it idled a while) or a
    /// new one, waiting while all are busy.
    async fn lease(&self) -> Result<Lease, FtpError> {
        let permit = self
            .inner
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| FtpError::Closed)?;
        while let Some(mut idle) = self.inner.take_newest() {
            if idle.since.elapsed() < STALE_AFTER || idle.client.noop().await.is_ok() {
                return Ok(self.leased(idle.client, permit));
            }
        }
        let client = self.inner.redial(true).await?;
        Ok(self.leased(client, permit))
    }

    fn leased(&self, client: FtpClient, permit: OwnedSemaphorePermit) -> Lease {
        Lease {
            client: Some(client),
            inner: self.inner.clone(),
            _permit: permit,
        }
    }

    /// `path` as an absolute, normalized path (relative paths start at the start directory).
    fn absolute(&self, path: &str) -> String {
        if path.starts_with('/') {
            normalize(path)
        } else {
            normalize(&format!("{}/{path}", self.inner.start_dir))
        }
    }

    async fn stat_absolute(&self, path: &str) -> Result<Option<FileEntry>, FtpError> {
        let mut lease = self.lease().await?;
        let result = lease.client().stat(path).await;
        lease.finish(&result);
        Ok(result?.map(file_entry))
    }

    /// What a server without `MLST` tells of the mode of the file at `path`, if anything.
    async fn listed_mode_absolute(&self, path: &str) -> Result<Option<u32>, FtpError> {
        let Some((parent, name)) = path.rsplit_once('/') else {
            return Ok(None);
        };
        let mut lease = self.lease().await?;
        let parent = if parent.is_empty() { "/" } else { parent };
        let listed = lease.client().list(parent).await;
        lease.finish(&listed);
        match listed {
            Ok(entries) => Ok(entries
                .into_iter()
                .find(|entry| entry.name == name && entry.kind == ListedKind::File)
                .and_then(|entry| entry.mode)),
            // A folder that can be written but not listed.
            Err(err) if err.keeps_connection() => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn open_upload(&self, path: &str, mode: WriteMode) -> Result<DataWriter, FtpError> {
        let mut lease = self.lease().await?;
        let mut result = Ok(());
        let mode = match mode {
            WriteMode::CreateNew { mode: Some(bits) } => {
                result = Self::create_empty(lease.client(), path, bits).await;
                WriteMode::At(0)
            }
            mode => mode,
        };
        let result = match result {
            Ok(()) => Self::start_upload(lease.client(), path, mode).await,
            Err(err) => Err(err),
        };
        match result {
            Ok(data) => Ok(DataWriter::new(data, lease)),
            Err(err) => Err(lease.fail(err)),
        }
    }

    /// Creates the empty file `path` with the mode `bits`, so it has them before any data is
    /// in it.
    async fn create_empty(client: &mut FtpClient, path: &str, bits: u32) -> Result<(), FtpError> {
        let mut data = client.open_data("STOR", Some(path), 0).await?;
        let timeout = client.timeout();
        // The server may have closed already, which is fine: the reply decides.
        let _ = tokio::time::timeout(timeout, data.shutdown()).await;
        client.finish_transfer().await?;
        drop(data);
        match client.chmod(path, bits).await {
            Err(err) if err.keeps_connection() => {
                Err(FtpError::Unsupported("changing permissions"))
            }
            result => result,
        }
    }

    async fn start_upload(
        client: &mut FtpClient,
        path: &str,
        mode: WriteMode,
    ) -> Result<crate::control::Stream, FtpError> {
        match mode {
            WriteMode::Truncate | WriteMode::CreateNew { .. } | WriteMode::At(0) => {
                client.open_data("STOR", Some(path), 0).await
            }
            WriteMode::At(offset) => {
                if client.size(path).await? == Some(offset) {
                    client.open_data("APPE", Some(path), 0).await
                } else if client.features().rest_stream {
                    client.open_data("STOR", Some(path), offset).await
                } else {
                    Err(FtpError::Unsupported("continuing an upload at this offset"))
                }
            }
        }
    }
}

/// The keepalive loop of [`FtpFs::start_keepalive`]; stops when dropped.
#[derive(Debug)]
pub struct KeepaliveTask(JoinHandle<()>);

impl Drop for KeepaliveTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl RemoteFs for FtpFs {
    fn canonicalize<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String, SftpError>> {
        Box::pin(async move {
            crate::control::check_argument(path)?;
            Ok(self.absolute(path))
        })
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, SftpError>> {
        Box::pin(async move {
            let path = self.absolute(path);
            let mut lease = self.lease().await?;
            let result = lease.client().list(&path).await;
            lease.finish(&result);
            Ok(result?.into_iter().map(file_entry).collect())
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>> {
        Box::pin(async move { Ok(self.stat_absolute(&self.absolute(path)).await?) })
    }

    fn open_read<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteRead>, SftpError>> {
        Box::pin(async move {
            let path = self.absolute(path);
            let mut lease = self.lease().await?;
            match lease.client().open_data("RETR", Some(&path), offset).await {
                Ok(data) => Ok(Box::new(DataReader::new(data, lease)) as Box<dyn RemoteRead>),
                Err(err) => Err(lease.fail(err).into()),
            }
        })
    }

    fn open_write<'a>(
        &'a self,
        path: &'a str,
        mode: WriteMode,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteWrite>, SftpError>> {
        Box::pin(async move {
            let writer = self.open_upload(&self.absolute(path), mode).await?;
            Ok(Box::new(writer) as Box<dyn RemoteWrite>)
        })
    }

    fn create_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let path = self.absolute(path);
            let mut lease = self.lease().await?;
            let result = lease.client().mkdir(&path).await;
            lease.finish(&result);
            Ok(result?)
        })
    }

    fn remove_file<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let path = self.absolute(path);
            let mut lease = self.lease().await?;
            let result = lease.client().delete(&path).await;
            lease.finish(&result);
            Ok(result?)
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let path = self.absolute(path);
            let mut lease = self.lease().await?;
            let result = lease.client().rmdir(&path).await;
            lease.finish(&result);
            Ok(result?)
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let (from, to) = (self.absolute(from), self.absolute(to));
            // Like SFTP v3 a rename never replaces; most FTP servers would.
            if self.stat_absolute(&to).await?.is_some() {
                return Err(FtpError::Exists(display_safe(&to)).into());
            }
            let mut lease = self.lease().await?;
            let result = lease.client().rename(&from, &to).await;
            lease.finish(&result);
            Ok(result?)
        })
    }

    fn set_permissions<'a>(
        &'a self,
        path: &'a str,
        bits: u32,
    ) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let path = self.absolute(path);
            let mut lease = self.lease().await?;
            let result = lease.client().chmod(&path, bits).await;
            lease.finish(&result);
            Ok(result?)
        })
    }

    fn listed_mode<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<u32>, SftpError>> {
        Box::pin(async move { Ok(self.listed_mode_absolute(&self.absolute(path)).await?) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_normalize_like_the_other_file_systems() {
        assert_eq!(normalize("/a//b/./c/../d"), "/a/b/d");
        assert_eq!(normalize("/../.."), "/");
        assert_eq!(normalize("/"), "/");
    }

    #[test]
    fn listed_times_become_system_times() {
        let entry = file_entry(ListedEntry {
            name: "a".into(),
            kind: ListedKind::Symlink,
            size: Some(1),
            mode: Some(0o644),
            modified: Some(-86_400),
        });
        assert_eq!(entry.kind, EntryKind::Symlink);
        assert_eq!(
            entry.modified,
            UNIX_EPOCH.checked_sub(Duration::from_secs(86_400))
        );
    }
}
