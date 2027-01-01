//! FTP and FTPS sessions in file-manager tabs ([`FtpFiles`]): each connection of a tab is one
//! `transitus_ftp` session, a small pool of signed-in control connections that the browser and
//! the transfer queue share (`TransferProtocol::Ftp`, resumable from its part like SFTP).
//!
//! - Sign-in: the user name is one typed for this connect, else the session's, else the vault
//!   credential's, else `anonymous`; the password is one typed for this connect, else the
//!   credential's (a locked vault asks to be unlocked, unless the connect is unattended). A
//!   named user without a password is asked for one before connecting, and so is a quick connect
//!   that names nobody, where the answer it starts with is the anonymous sign-in; a saved session
//!   that names nobody signs in as `anonymous` unasked. A refused sign-in asks
//!   for the user name and password again, up to [`MAX_SIGN_INS`] attempts. What was typed
//!   serves that connect only, so a reconnect asks again, and is never written to the vault;
//!   the credential of a one-time connect (`spec::one_time`) serves every connect of its tab.
//! - FTPS certificates: the OS trust store and the pins in `<data>/ftp/certificates`, one
//!   [`CertificateTrust`] for the app (so "Trust for this session" lasts until Transitus
//!   closes); any other certificate is asked about in the prompt dialogs
//!   (`session::prompt::certificate`).
//! - Plain FTP shows the unencrypted warning in the tab for the whole connection.
//! - A credential or user name inherited from a protocol profile is used over FTPS, where the
//!   certificate question names it, and over plain FTP only when the session or its profile
//!   allows sending it unencrypted; otherwise the session signs in as if it had none. Each
//!   connect that withholds one, or sends one unencrypted, says so in a notice
//!   (`crate::credential_origin`).
//! - Connections go direct or through the session's proxy or jump chain; SSH hops without a
//!   user name of their own log in as the local user, like RDP.
//! - Each sign-in makes the session's connect attempts: one that could not reach the server
//!   (refused, timed out, hung up) is tried again after a pause, a refused sign-in or an
//!   untrusted certificate never is. Each attempt is bounded by the session's connect timeout
//!   (every hop of a chain too); replies keep their own, longer timeout.
//!
//! The pool opens connections as it needs them, so one dropped connection is invisible and a
//! failed transfer resumes over a new connection. A server that a new connection cannot reach
//! (found by the keepalive or the next operation) or that refuses the credentials on it ends
//! the connection (`FtpFs::lost`): the tab goes down with the reason and offers a reconnect.
//! Disconnect, a reconnect or closing the tab signs out the idle connections.

use std::sync::{Arc, Mutex};

use tokio::sync::broadcast;
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialChoice, CredentialRef, FtpSessionConfig};
use transitus_ftp::config::ANONYMOUS;
use transitus_ftp::{
    CertificateTrust, ChainDialer, Dialer, FilePinStore, FtpConnectConfig, FtpError, FtpFs,
    KEEPALIVE_INTERVAL, KeepaliveTask, MemoryPinStore, PinStore, RejectUntrusted, TcpDialer,
    TrustDecision, TrustPrompter, UntrustedCertificate,
};
use transitus_proto::attempts::ConnectAttempts;
use transitus_ssh::BoxFuture;
use transitus_ssh::events::SshEvent;
use transitus_ssh::prompt::{AuthPrompter, PromptField, PromptKind, PromptRequest, PromptResponse};
use transitus_ssh::transfer::{TransferProtocol, TransferQueue};
use transitus_vault::{EntryKind, Vault, VaultEntry, VaultError};

use super::warnings::WarningCollector;
use super::{AttemptReport, FileConnect, FileSessions, Link, LinkEnd};
use crate::credential_origin::InheritedUse;
use crate::file_browser::RemoteSide;
use crate::session::Sessions;
use crate::session::connect::ConnectError;
use crate::session::failure_cause::FailureCause;
use crate::session::prompt::{CertificateRequest, PromptHub};
use crate::session::spec::{ConnectSpec, OneTimeLogin, SessionKey, Target, local_username};
use crate::session::status_bar::clean_remote_text;
use crate::session_lock::{ExternalSources, Reader, UnlockHub};
use crate::strings;

/// Longest error text shown, in characters.
const MAX_REASON_CHARS: usize = 200;
/// Sign-in attempts of one connect, the first included.
pub const MAX_SIGN_INS: u32 = 3;

/// What the user answered at the account prompt.
enum Answered {
    Typed(Login),
    Saved(CredentialRef),
}

/// One sign-in: `user` replaces the session's user name when set.
struct Login {
    user: Option<String>,
    password: Option<Secret<String>>,
}

fn copy_secret(secret: &Secret<String>) -> Secret<String> {
    Secret::new(secret.expose_secret().clone())
}

/// What the session's vault credential supplies.
#[derive(Default)]
struct Stored {
    username: Option<String>,
    password: Option<Secret<String>>,
    /// The credential is not a password (a key), which an FTP sign-in cannot use.
    not_a_password: bool,
}

enum Read {
    Found(Stored),
    Locked,
}

impl Read {
    /// `credential` from `vault`, a link's source read with the vault released; a missing or
    /// unreadable entry supplies nothing. A locked source is asked about through `sources`'
    /// hub when `reader` is attended.
    async fn credential(
        vault: Option<&Arc<Mutex<Vault>>>,
        sources: &ExternalSources,
        credential: Option<CredentialRef>,
        reader: Reader,
    ) -> Self {
        let (Some(vault), Some(id)) = (vault, credential) else {
            return Self::Found(Stored::default());
        };
        match sources.read_asking(Arc::clone(vault), id, reader).await {
            Ok(loaded) => {
                let VaultEntry { kind, username, .. } = loaded.into_value();
                let not_a_password = !matches!(kind, EntryKind::Password(_));
                Self::Found(Stored {
                    username: username
                        .map(|name| name.expose_secret().clone())
                        .filter(|name| !name.trim().is_empty()),
                    password: match kind {
                        EntryKind::Password(password) => Some(password),
                        EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => None,
                    },
                    not_a_password,
                })
            }
            Err(VaultError::Locked) => Self::Locked,
            Err(err) => {
                tracing::warn!(error = %err, "the FTP session's credential could not be read from the vault");
                Self::Found(Stored::default())
            }
        }
    }
}

/// Asks the prompt dialogs about an FTPS certificate of the server at `host`:`port`, naming
/// the inherited login the session signs in with (`sign_in`).
struct HubTrust {
    hub: PromptHub,
    host: String,
    port: u16,
    sign_in: Option<String>,
}

impl TrustPrompter for HubTrust {
    fn ask(&self, certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        let hub = self.hub.clone();
        let request = CertificateRequest {
            host: self.host.clone(),
            port: self.port,
            certificate,
            sign_in: self.sign_in.clone(),
        };
        Box::pin(async move { hub.ask_certificate(request).await })
    }
}

/// Connects an FTP or FTPS session's tab (see the module docs).
pub struct FtpFiles {
    inner: Arc<Inner>,
}

struct Inner {
    config: FtpSessionConfig,
    attempts: ConnectAttempts,
    dialer: Arc<dyn Dialer>,
    /// What the jump hosts of the session's chain report; `None` without a chain.
    ssh_events: Option<broadcast::Sender<SshEvent>>,
    trust: Arc<CertificateTrust>,
    hub: Option<PromptHub>,
    vault: Option<Arc<Mutex<Vault>>>,
    unlock: Option<UnlockHub>,
    sources: ExternalSources,
    /// The certificate question's line about the inherited login the session signs in with.
    sign_in: Option<String>,
    /// Shown at each connect: an inherited login was withheld or is sent unencrypted.
    notice: Option<String>,
    /// The password typed for a one-time connect, which every sign-in of the tab uses first.
    typed: Option<Secret<String>>,
    /// A quick connect that names no user: the sign-in dialog offers a saved credential or a
    /// login before signing in anonymously. Not for a connect nobody attends.
    offer_choice: bool,
}

impl FtpFiles {
    /// The recipe of FTP session `spec`, asking through `sessions`' dialogs and trusting with
    /// `trust`; the error is a notice.
    pub fn new(
        spec: &ConnectSpec,
        sessions: &Sessions,
        trust: Arc<CertificateTrust>,
    ) -> Result<Self, String> {
        let Target::Ftp(target) = &spec.target else {
            return Err(strings::FILES_NOT_A_FILE_SESSION.to_owned());
        };
        let connect = target.config.connect_settings();
        let (dialer, ssh_events): (Arc<dyn Dialer>, _) = match &target.chain {
            None => (Arc::new(TcpDialer), None),
            Some(chain) => {
                let (connector, events) = sessions
                    .chain_connector_with_events(&local_username(), None)
                    .ok_or_else(|| strings::SESSION_NOT_AVAILABLE.to_owned())?;
                let connector = connector.with_attempt_timeout(connect.per_attempt());
                let dialer = Arc::new(ChainDialer::for_chain(connector, chain));
                (dialer, Some(events))
            }
        };
        let (vault, unlock) = sessions.vault_access(spec);
        Ok(Self {
            inner: Arc::new(Inner {
                config: target.config.clone(),
                attempts: ConnectAttempts::from(&connect),
                dialer,
                ssh_events,
                trust,
                hub: sessions.prompt_hub(),
                vault,
                unlock,
                sources: sessions.external_sources(),
                sign_in: InheritedUse::note_of(target.inherited_login.as_ref()),
                notice: InheritedUse::notice_of(target.inherited_login.as_ref()),
                typed: spec
                    .one_time
                    .as_ref()
                    .and_then(OneTimeLogin::typed_password)
                    .map(|password| Secret::new(password.as_str().to_owned())),
                offer_choice: matches!(spec.key, SessionKey::Quick(_))
                    && !spec.unattended
                    && target
                        .config
                        .username
                        .as_deref()
                        .is_none_or(|name| name.trim().is_empty()),
            }),
        })
    }

    /// What the tab's status line calls the connection.
    pub fn label(&self) -> &'static str {
        if self.inner.config.settings().security.is_tls() {
            strings::FILES_FTPS
        } else {
            strings::FILES_FTP
        }
    }
}

impl FileConnect for FtpFiles {
    fn connect(
        &self,
        queue: Option<TransferQueue>,
        report: AttemptReport,
    ) -> BoxFuture<'static, Result<Link, ConnectError>> {
        let inner = self.inner.clone();
        Box::pin(async move { inner.connect(queue, report).await })
    }
}

impl Inner {
    async fn connect(
        &self,
        queue: Option<TransferQueue>,
        report: AttemptReport,
    ) -> Result<Link, ConnectError> {
        if let (Some(hub), Some(notice)) = (&self.hub, &self.notice) {
            hub.notice(notice.clone());
        }
        // Subscribed before the sign-in opens the first connection through the chain.
        let (signed_in, ssh_warnings) = match &self.ssh_events {
            Some(events) => {
                let collector = WarningCollector::new(events.subscribe());
                collector.run(self.sign_in(report)).await
            }
            None => (self.sign_in(report).await, Vec::new()),
        };
        let fs = signed_in?;
        let limit = self.config.transfer_overrides().effective().transfer_limit;
        // A reconnect keeps the queue but takes the limit the session has now.
        let queue = queue.unwrap_or_else(TransferQueue::current);
        queue.set_max_concurrent(limit.cap());
        fs.register_transfers(&queue);
        let lost = fs.lost();
        let mut warnings: Vec<String> = fs
            .security_warning()
            .map(|warning| warning.message.to_owned())
            .into_iter()
            .collect();
        warnings.extend(WarningCollector::lines(&ssh_warnings));
        Ok(Link {
            queue,
            remote: RemoteSide::Browse {
                fs: Arc::new(fs.clone()),
                protocol: TransferProtocol::Ftp,
            },
            warnings,
            identity: fs
                .server_certificate()
                .map(|fingerprint| format!("{fingerprint:?}")),
            ended: Box::pin(async move { LinkEnd::of_text(lost.await) }),
            connection: Box::new(FtpConnection {
                _keepalive: fs.start_keepalive(KEEPALIVE_INTERVAL),
                fs,
            }),
        })
    }

    /// Signs in (see the module docs), asking for what is missing or refused; each sign-in
    /// makes the session's connect attempts, told to `report`.
    async fn sign_in(&self, mut report: AttemptReport) -> Result<FtpFs, ConnectError> {
        let stored = self.stored().await;
        let mut login = Login {
            user: None,
            password: self
                .typed
                .as_ref()
                .or(stored.password.as_ref())
                .map(copy_secret),
        };
        if login.password.is_none() {
            let user = self.user(&login, &stored);
            if user != ANONYMOUS || (self.offer_choice && self.hub.is_some()) {
                login = match self.ask_account(&user).await {
                    Some(Answered::Typed(login)) => login,
                    Some(Answered::Saved(credential)) => self.read_chosen(credential).await?,
                    None => return Err(ConnectError::from(strings::FTP_SIGN_IN_CANCELLED)),
                };
            }
        }
        let prompter = self.prompter();
        let mut attempt = 1;
        loop {
            let mut session = self.config.clone();
            if let Some(user) = &login.user {
                session.username = Some(user.clone());
            }
            let (session, login_now, stored_now, prompter) = (&session, &login, &stored, &prompter);
            let connected = self
                .attempts
                .run(
                    move || async move {
                        let config = FtpConnectConfig::from_session(
                            session,
                            stored_now.username.as_deref(),
                            login_now.password.as_ref().map(copy_secret),
                        )?;
                        FtpFs::connect(
                            config,
                            self.dialer.clone(),
                            self.trust.clone(),
                            prompter.clone(),
                        )
                        .await
                    },
                    FtpError::retryable,
                    ToString::to_string,
                    &mut report,
                )
                .await;
            match connected {
                Ok(fs) => return Ok(fs),
                Err(gave_up) if gave_up.error.is_auth() => {
                    let err = gave_up.error;
                    if attempt >= MAX_SIGN_INS {
                        return Err(failure(&err));
                    }
                    attempt += 1;
                    let user = self.user(&login, &stored);
                    login = self
                        .ask_login(&user, attempt)
                        .await
                        .ok_or_else(|| failure(&err))?;
                }
                Err(gave_up) if gave_up.summary.retried() => {
                    return Err(ConnectError {
                        text: strings::connect_failed_after_reason(
                            &gave_up.summary,
                            &reason(&gave_up.error),
                        ),
                        ..failure(&gave_up.error)
                    });
                }
                Err(gave_up) => return Err(failure(&gave_up.error)),
            }
        }
    }

    /// The vault credential, asking once to unlock a locked vault.
    async fn stored(&self) -> Stored {
        self.stored_of(self.config.credential.and_then(CredentialChoice::id))
            .await
    }

    async fn stored_of(&self, credential: Option<CredentialRef>) -> Stored {
        let reader = if self.unlock.is_some() {
            Reader::Attended
        } else {
            Reader::Unattended
        };
        let read = || Read::credential(self.vault.as_ref(), &self.sources, credential, reader);
        match read().await {
            Read::Found(stored) => stored,
            Read::Locked => {
                let unlocked = match &self.unlock {
                    Some(unlock) => unlock.ask().await,
                    None => false,
                };
                match read().await {
                    Read::Found(stored) if unlocked => stored,
                    Read::Found(_) | Read::Locked => Stored::default(),
                }
            }
        }
    }

    /// The user name `login` signs in with.
    fn user(&self, login: &Login, stored: &Stored) -> String {
        login
            .user
            .clone()
            .or_else(|| self.config.username.clone().filter(|name| !name.is_empty()))
            .or_else(|| stored.username.clone())
            .unwrap_or_else(|| ANONYMOUS.to_owned())
    }

    /// Asks for the account of `user`, who has no password: a user name and password typed, or
    /// a saved credential. `None` when cancelled or nobody can answer.
    async fn ask_account(&self, user: &str) -> Option<Answered> {
        let hub = self.hub.as_ref()?;
        let request = PromptRequest {
            kind: PromptKind::Account,
            host: self.config.host.clone(),
            username: user.to_owned(),
            name: strings::FTP_SIGN_IN.to_owned(),
            instructions: String::new(),
            fields: vec![
                PromptField {
                    text: strings::FTP_USERNAME_FIELD.to_owned(),
                    echo: true,
                },
                PromptField {
                    text: strings::FTP_PASSWORD_FIELD.to_owned(),
                    echo: false,
                },
            ],
            attempt: 1,
        };
        match hub.prompt(&request).await {
            PromptResponse::Answers(answers) => {
                let [name, password]: [Secret<String>; 2] = answers.try_into().ok()?;
                let name = name.expose_secret().trim();
                Some(Answered::Typed(Login {
                    user: (!name.is_empty()).then(|| name.to_owned()),
                    password: Some(password),
                }))
            }
            PromptResponse::Credential(credential) => Some(Answered::Saved(credential)),
            PromptResponse::KeyFile(_)
            | PromptResponse::Cancelled
            | PromptResponse::Unavailable => None,
        }
    }

    /// The login of the saved `credential` the user chose; a locked vault asks to be unlocked
    /// once, and a credential that is not a password fails the connect.
    async fn read_chosen(&self, credential: CredentialRef) -> Result<Login, ConnectError> {
        let stored = self.stored_of(Some(credential)).await;
        if stored.not_a_password {
            return Err(ConnectError::from(strings::FTP_CREDENTIAL_NOT_PASSWORD));
        }
        match stored.password {
            Some(password) => Ok(Login {
                user: stored.username,
                password: Some(password),
            }),
            None => Err(ConnectError::from(strings::FTP_CREDENTIAL_UNREADABLE)),
        }
    }

    /// Asks for the user name and password after attempt `attempt - 1` was refused; an empty
    /// user name keeps the session's.
    async fn ask_login(&self, user: &str, attempt: u32) -> Option<Login> {
        let fields = vec![
            PromptField {
                text: strings::FTP_USERNAME_FIELD.to_owned(),
                echo: true,
            },
            PromptField {
                text: strings::FTP_PASSWORD_FIELD.to_owned(),
                echo: false,
            },
        ];
        let instructions = strings::ftp_retry_instructions(user);
        let mut answers = self
            .ask(
                user,
                attempt,
                fields,
                strings::FTP_RETRY_TITLE,
                instructions,
            )
            .await?
            .into_iter();
        let (name, password) = (answers.next()?, answers.next()?);
        let name = name.expose_secret().trim();
        Some(Login {
            user: (!name.is_empty()).then(|| name.to_owned()),
            password: Some(password),
        })
    }

    /// One answer per field, `None` when cancelled or nobody can answer.
    async fn ask(
        &self,
        user: &str,
        attempt: u32,
        fields: Vec<PromptField>,
        name: &str,
        instructions: String,
    ) -> Option<Vec<Secret<String>>> {
        let hub = self.hub.as_ref()?;
        let request = PromptRequest {
            kind: PromptKind::Password,
            host: self.config.host.clone(),
            username: user.to_owned(),
            name: name.to_owned(),
            instructions,
            fields,
            attempt,
        };
        match hub.prompt(&request).await {
            PromptResponse::Answers(answers) if answers.len() == request.fields.len() => {
                Some(answers)
            }
            PromptResponse::Answers(_)
            | PromptResponse::KeyFile(_)
            | PromptResponse::Credential(_)
            | PromptResponse::Cancelled
            | PromptResponse::Unavailable => None,
        }
    }

    fn prompter(&self) -> Arc<dyn TrustPrompter> {
        match &self.hub {
            Some(hub) => Arc::new(HubTrust {
                hub: hub.clone(),
                host: self.config.host.clone(),
                port: self.config.dial_port(),
                sign_in: self.sign_in.clone(),
            }),
            None => Arc::new(RejectUntrusted),
        }
    }
}

fn reason(err: &FtpError) -> String {
    clean_remote_text(&err.to_string(), MAX_REASON_CHARS)
}

/// `err` as a connect error: its words, the kind of I/O error behind it and where it failed.
pub(super) fn failure(err: &FtpError) -> ConnectError {
    ConnectError {
        text: err.to_string(),
        io: err.io_kind(),
        at: err.failed_at().map(str::to_owned),
        restriction: None,
        cause: err
            .is_untrusted()
            .then_some(FailureCause::CertificateUntrusted),
        summary: None,
    }
}

/// Holds a tab's FTP session open; dropping it stops the keepalive and signs out the idle
/// connections (busy ones close when their work ends).
struct FtpConnection {
    fs: FtpFs,
    _keepalive: KeepaliveTask,
}

impl Drop for FtpConnection {
    fn drop(&mut self) {
        let fs = self.fs.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { fs.close().await });
        }
    }
}

impl FileSessions {
    /// The FTPS certificate trust of every FTP tab, made on first use: the OS trust store and
    /// the pins in the data directory (in memory without one).
    pub(super) fn ftp_trust(&mut self, sessions: &Sessions) -> Arc<CertificateTrust> {
        self.ftp_trust
            .get_or_insert_with(|| {
                let pins: Arc<dyn PinStore> = match sessions.data_dir() {
                    Some(dir) => Arc::new(FilePinStore::new(FilePinStore::default_path(dir))),
                    None => Arc::new(MemoryPinStore::default()),
                };
                Arc::new(CertificateTrust::new(pins))
            })
            .clone()
    }
}
