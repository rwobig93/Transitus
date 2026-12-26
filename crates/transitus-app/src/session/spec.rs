//! What to connect: a [`ConnectSpec`] resolved from a saved session or a quick connect, and
//! the opaque key a session tab carries so a restored layout can connect it again.
//!
//! # Resolution
//!
//! A terminal or file connect resolves its session through the protocol profiles
//! ([`protocol_profiles`], read again for every connect and reconnect): each unit is the
//! session's own value, else its configured profile's (or the protocol default profile's), else
//! the admin policy baseline, else the built-in value. A spec holds
//! resolved values only: port, credential, user name, auth method, algorithms, options and
//! forwards, connect through and the terminal settings. Jump hosts resolve the same way
//! ([`ResolvingLookup`]), so a hop's port, credential and user name come from its own profile,
//! and the loop check and hop limit cover inherited jump hosts. The admin forwarding gate and
//! the proxy lock apply to the resolved values. A quick connect resolves over the protocol's
//! default profile and inherits no credential, jump host, forwards or port knock
//! ([`ConnectSpec::quick`]). The resolved port knock is sent to the first host this computer
//! dials: the destination of a direct connection ([`SshTarget::dialled_knock`]), else the first
//! jump host if it is an SSH session; a destination behind a jump host or proxy is not knocked.
//!
//! A credential or user name the session inherits from a profile is marked on the target
//! (`inherited_login`, `crate::credential_origin`): SSH uses it (the host key prompt names it),
//! FTP only over FTPS or with the cleartext opt-in, and the Telnet path reads no inherited credential: it signs in only with one chosen for a one-time connect (`cleartext` says whether the profile lets it go in cleartext).
//!
//! # Model gaps
//!
//! The model stores no Telnet or RDP username; SSH, SFTP, SCP, VNC and FTP sessions store one.
//! An SSH session stores one preferred method ([`SshAuthMethod`]), not an order: `transports`
//! builds the attempt order from it, or from the kind of the session's vault credential, and then
//! tries the remaining methods in the default order.
//!
//! # Username precedence
//!
//! The username a connect uses is the first of:
//!
//! 1. the session's resolved username (its own, else its profile's), where the protocol model
//!    has one (SSH, SFTP, SCP, VNC, FTP), or the `user@` typed into the connect bar for a quick
//!    connect (SSH, RDP and VNC; quick keys carry it, so step 3 never crosses users of one host),
//!    else the default profile's;
//! 2. the username of the session's vault credential ([`CredentialUsername`]), read at each
//!    connect so an edit of the credential applies to the next one;
//! 3. a name typed earlier this run for the same session key (in memory, never saved), used
//!    silently only when the session has a credential; without one the connect still shows the
//!    sign-in prompt with the name filled in, and no password is ever kept;
//! 4. the username prompt (SSH, SSH jump hosts of Telnet) or an empty account field (RDP).
//!    VNC jump hosts use the local user's name instead, the VNC destination none.
//!
//! RDP always shows its account dialog, prefilled in this order. A typed or prompted name is
//! never written to the credential or the session. An SSH connect whose credential sits behind
//! the locked vault asks once to unlock it before it falls back to 3 and 4.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use transitus_core::model::{
    ConnectAttemptsSettings, CredentialChoice, CredentialRef, Folder, ForwardingFeature,
    FtpSessionConfig, KnockSequence, LocalShellConfig, ProfileProtocol, ProtocolConfig,
    ProtocolProfileId, ProxyChoice, RdpChannelOverrides, RdpDisplayOverrides, RdpSessionConfig,
    SerialSessionConfig, Session, SessionId, Source, SshAuthMethod, SshConfigProfileId,
    SshForwardingGate, SshOptionSettings, SshSessionConfig, SshSessionOptions, TelnetSessionConfig,
    TerminalGroupSettings, TerminalSettings, TransferLimit, TransferMode, VncDisplayOverrides,
    VncSessionConfig,
};
use transitus_core::profiles::protocol::{Effective, ProtocolStores};
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};
use transitus_core::settings::{
    EffectiveSettings, LockedFields, ProxyConfig, ProxyMode, SystemProxy,
};
use transitus_core::storage::{LoadError, TypedStore};
use transitus_core::sync::MutexExt;
use transitus_core::tab_title::{Placeholder, TabTitle, TitleContext};
use transitus_proto::restriction::{RestrictedSetting, Restriction};
use transitus_ssh::forward::ForwardPolicy;
use transitus_ssh::jump::{
    ChainError, HopOrigin, JumpHop, ProxyChain, ProxyHop, ResolveOptions, SessionLookup,
};
use transitus_vault::{Vault, VaultError};

use super::default_username;
use super::status_bar::{Protocol, Warning};
use crate::credential_origin::{
    InheritedCredentialPolicy, InheritedLogin, InheritedUse, Transport,
};
use crate::panels::session_tree::{QuickConnect, QuickProtocol, key_address, parse_key_address};
use crate::rdp_session::RdpKey;
use crate::session::prompt::EnteredCredential;
use crate::vnc::VncKey;
use crate::widgets::terminal::{InputConfig, LEGACY_WORD_DELIMITERS};

mod one_time;
pub use self::one_time::{
    ConnectOverride, OneTimeConnect, OneTimeLogin, OneTimeOrigin, OneTimePlan, OneTimeQueue,
    OneTimeSubject, PlanTarget, with_chosen_login,
};

/// SSH settings of a connection.
#[derive(Clone, Debug, PartialEq)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    /// The session's saved name, else asked for before connecting.
    pub username: Option<String>,
    pub auth_method: SshAuthMethod,
    pub credential: Option<CredentialRef>,
    pub algorithm_profile: Option<SshConfigProfileId>,
    /// The protocol the session's file transfers use.
    pub transfer_mode: TransferMode,
    /// How many transfers run at once, resolved.
    pub transfer_limit: TransferLimit,
    /// Jump hosts and proxies before the destination; `None` connects directly.
    pub chain: Option<ProxyChain>,
    /// Forwards, agent and X11 forwarding, inline algorithms and Kerberos delegation, resolved;
    /// a quick connect never has forwards.
    pub options: SshOptionSettings,
    /// What the policy allows the session's forwards: loopback binds only until the connect
    /// path sets the effective policy ([`ConnectSpec::with_forward_policy`]).
    pub forward_policy: ForwardPolicy,
    /// What the admin policy took out of [`Self::options`] when the connect path applied it
    /// ([`ConnectSpec::with_forwarding_gate`]); each is shown as a standing notice.
    pub denied: Vec<ForwardingFeature>,
    /// The credential or user name a protocol profile gave, always used (the host key is
    /// checked first); the host key prompt names it.
    pub inherited_login: Option<InheritedUse>,
    /// The logins the SSH jump hosts inherit from protocol profiles; their host key questions
    /// name them.
    pub hop_logins: Vec<HopLogin>,
    /// How long one connect attempt may take and how many are made, resolved.
    pub connect: ConnectAttemptsSettings,
}

/// The login a jump host inherits from a protocol profile and signs in with.
#[derive(Clone, Debug, PartialEq)]
pub struct HopLogin {
    pub host: String,
    pub port: u16,
    pub login: InheritedUse,
}

impl HopLogin {
    /// The inherited logins of the SSH hops of `chain`, read from the hops as stored in `lookup`
    /// (the chain holds them resolved, so each looks like it set its login itself).
    fn of_chain<L: SessionLookup + ?Sized>(
        chain: Option<&ProxyChain>,
        lookup: &L,
        profiles: &ProtocolProfileSet,
    ) -> Vec<Self> {
        let hops = chain.into_iter().flat_map(|chain| chain.hops());
        hops.filter_map(|hop| {
            let JumpHop::Ssh(hop) = hop else {
                return None;
            };
            let stored = lookup.session(hop.session.as_ref()?.id).ok().flatten()?;
            let inherited = InheritedLogin::of(&profiles.resolve(&stored));
            Some(Self {
                host: hop.host.clone(),
                port: hop.port,
                login: InheritedCredentialPolicy::decide(Transport::Ssh, inherited)?,
            })
        })
        .collect()
    }
}

/// FTP or FTPS settings of a connection (always a file session, `files`).
#[derive(Clone, Debug, PartialEq)]
pub struct FtpTarget {
    /// The session's settings; a quick connect's `user@` is its `username`.
    pub config: FtpSessionConfig,
    /// Jump hosts and proxies before the server; `None` connects directly.
    pub chain: Option<ProxyChain>,
    /// The credential or user name a protocol profile gave and what this connection does with
    /// it: used over FTPS (the certificate prompt names it), over plain FTP only when the
    /// session or its profile allows sending it unencrypted (`crate::credential_origin`).
    pub inherited_login: Option<InheritedUse>,
}

/// The protocol-specific part of a [`ConnectSpec`].
#[derive(Clone, Debug, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "built once per connection; boxing the SSH settings would only add an allocation"
)]
pub enum Target {
    Ssh(SshTarget),
    Ftp(FtpTarget),
    Telnet {
        config: TelnetSessionConfig,
        chain: Option<ProxyChain>,
        /// Username for SSH jump hosts in the chain (not in the model).
        username: Option<String>,
        /// Whether the profile lets a credential be sent in cleartext (`allow_cleartext_credential`).
        cleartext: bool,
    },
    Serial(SerialSessionConfig),
    /// The user's shell on this computer; what runs is decided when it starts.
    LocalShell,
}

impl SshTarget {
    /// Why agent forwarding is off, when it is: the admin policy took it out, else the session
    /// does not turn it on.
    pub fn agent_forwarding_off_by(&self) -> Option<Restriction> {
        if self.options.agent_forwarding {
            return None;
        }
        let setting = RestrictedSetting::AgentForwarding;
        Some(
            if self.denied.contains(&ForwardingFeature::AgentForwarding) {
                Restriction::admin(setting)
            } else {
                Restriction::session(setting)
            },
        )
    }

    /// The target of the resolved `ssh` ([`ProtocolProfileSet::materialise`]), signing in with
    /// `credential` through `chain`; its forwards stay loopback-only until the connect path sets
    /// the policy.
    fn of(
        ssh: &SshSessionConfig,
        credential: Option<CredentialRef>,
        chain: Option<ProxyChain>,
    ) -> Self {
        Self {
            host: ssh.host.clone(),
            port: ssh.dial_port(),
            username: ssh.login_name().map(str::to_owned),
            auth_method: ssh.connection_settings().auth_method,
            credential,
            algorithm_profile: ssh.algorithm_profile,
            transfer_mode: ssh.extras_settings().transfer_mode,
            transfer_limit: ssh.transfer_overrides().effective().transfer_limit,
            chain,
            options: ssh.options.effective(),
            forward_policy: ForwardPolicy::LOOPBACK_ONLY,
            denied: Vec::new(),
            inherited_login: None,
            hop_logins: Vec::new(),
            connect: ssh.connect_settings(),
        }
    }

    /// The knock this computer sends before it dials the destination: the resolved sequence of
    /// a direct connection, none through a chain (the first host dialled is a jump host or
    /// proxy, and the destination is reached through a stream that is never knocked).
    pub fn dialled_knock(&self) -> KnockSequence {
        if self.chain.is_none() {
            self.options.knock.clone()
        } else {
            KnockSequence::default()
        }
    }

    /// Whether the resolved sequence is left unsent because the connection goes through a jump
    /// host or proxy.
    pub fn knock_unsent(&self) -> bool {
        self.chain.is_some() && !self.options.knock.is_empty()
    }

    /// The standing notice for a resolved sequence that goes unsent: the administrator forbids
    /// knocking (`forbidden`, which wins), or the connection goes through a jump host or proxy.
    pub fn knock_warning(&self, forbidden: bool) -> Option<Warning> {
        if forbidden {
            (!self.options.knock.is_empty()).then_some(Warning::KnockDenied)
        } else {
            self.knock_unsent().then_some(Warning::KnockNotSent)
        }
    }
}

impl FtpTarget {
    /// The target of the resolved `ftp` through `chain`. `inherited` is what of its login a
    /// profile gave: withheld over plain FTP unless the opt-in allows it, so the sign-in goes
    /// on as if the session had none (anonymous, then the prompt).
    fn new(
        ftp: &FtpSessionConfig,
        chain: Option<ProxyChain>,
        inherited: Option<InheritedLogin>,
    ) -> Self {
        let mut config = Self::config(ftp);
        let transport = Transport::Ftp(config.settings().security);
        let inherited_login = InheritedCredentialPolicy::decide(transport, inherited);
        if let Some(withheld) = inherited_login.as_ref().filter(|used| used.withheld()) {
            if withheld.login.credential {
                config.credential = Some(CredentialChoice::None);
            }
            if withheld.login.user_name {
                config.username = None;
            }
        }
        Self {
            config,
            chain,
            inherited_login,
        }
    }

    /// `ftp` with every setting at its value; a user name left empty (explicitly none) is no
    /// name, so the credential's or `anonymous` signs in.
    fn config(ftp: &FtpSessionConfig) -> FtpSessionConfig {
        let mut config = ftp.with_settings(ftp.settings());
        config.username = config.username.filter(|name| !name.is_empty());
        config
    }
}

/// The file-manager tab a file session opens instead of a terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileProtocol {
    /// Browses and transfers over SFTP.
    Sftp,
    /// Transfers over legacy SCP with typed remote paths; the `sftp` subsystem is never used.
    Scp,
    /// Browses and transfers over FTP or FTPS ([`Target::Ftp`]).
    Ftp,
}

/// Everything needed to open one session tab and connect it.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectSpec {
    /// The key stored with the tab ([`SessionKey`]).
    pub key: SessionKey,
    pub title: String,
    pub target: Target,
    /// The session's terminal profile and logging choices, resolved; a quick connect's come from
    /// its protocol's default profile.
    pub terminal: TerminalSettings,
    /// The terminal input options of the tab, resolved ([`input_of`]); a profile change
    /// reaches an open tab through `Sessions::reapply_profiles`.
    pub input: InputConfig,
    /// Started by a script or the local API: it never opens the vault unlock dialog, so a
    /// stored credential behind a locked vault falls back to the password prompt.
    pub unattended: bool,
    /// The user name was typed at the prompt, so it is remembered for the session key; a name
    /// from the stored session or a quick connect's `user@` is not.
    pub username_typed: bool,
    /// The name of the folder holding the saved session, read only when its tab title or the
    /// session log file name shows it ([`folder_for_title`], [`folder_name`]).
    pub folder: Option<String>,
    /// An SFTP, SCP or FTP session: the target opens a file-manager tab (`files`), never a
    /// terminal.
    pub files: Option<FileProtocol>,
    /// A one-time connect: the credential it signs in with and what its tab keeps for its life
    /// (see [`OneTimeLogin`]); never stored.
    pub one_time: Option<OneTimeLogin>,
}

/// Why a session cannot be connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecError {
    /// A protocol this path does not open: RDP and VNC have their own.
    Unsupported(&'static str),
    /// The saved session is gone.
    NotFound,
    /// The session store or the proxy chain could not be read (cycle, missing hop, ...).
    Chain(String),
    /// The administrator turned local shells off.
    LocalShellsOff,
}

impl ConnectSpec {
    /// Makes this the spec of saved session `id` named `title`: it is still the spec the tab
    /// connected with, but reconnects read the stored session, and a one-time connect is one no
    /// longer.
    pub fn rebind(&mut self, id: SessionId, title: &str) {
        self.key = SessionKey::Saved(id);
        title.clone_into(&mut self.title);
        self.one_time = None;
    }

    /// The protocol whose default profile this session inherits from.
    pub fn profile_protocol(&self) -> ProfileProtocol {
        match (&self.target, self.files) {
            (Target::Ssh(_), Some(FileProtocol::Sftp)) => ProfileProtocol::Sftp,
            (Target::Ssh(_), Some(FileProtocol::Scp)) => ProfileProtocol::Scp,
            (Target::Ssh(_), _) => ProfileProtocol::Ssh,
            (Target::Ftp(_), _) => ProfileProtocol::Ftp,
            (Target::Telnet { .. }, _) => ProfileProtocol::Telnet,
            (Target::Serial(_), _) => ProfileProtocol::Serial,
            (Target::LocalShell, _) => ProfileProtocol::LocalShell,
        }
    }

    /// The transfer protocol of an SSH target; SFTP for any other.
    pub fn transfer_mode(&self) -> TransferMode {
        match &self.target {
            Target::Ssh(ssh) => ssh.transfer_mode,
            _ => TransferMode::default(),
        }
    }

    /// How many transfers of the session run at once, uploads and downloads together.
    pub fn transfer_limit(&self) -> TransferLimit {
        match &self.target {
            Target::Ssh(ssh) => ssh.transfer_limit,
            Target::Ftp(ftp) => ftp.config.transfer_overrides().effective().transfer_limit,
            _ => TransferLimit::default(),
        }
    }

    /// A saved session, connected with its effective settings: each unit the session leaves
    /// unset comes from its protocol profile ([`ProtocolProfileSet::materialise`]). `session` is
    /// the session as stored, never materialised, so the connect knows which credential and user
    /// name a profile gave (`crate::credential_origin`). `lookup` finds jump-host sessions,
    /// which resolve the same way; `proxy` is the app-wide proxy; `locked_proxy` (the policy
    /// locks the proxy) ignores the jump host the session sets or inherits.
    pub fn from_session<L: SessionLookup + ?Sized>(
        session: &Session,
        profiles: &ProtocolProfileSet,
        lookup: &L,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Result<Self, SpecError> {
        if let Some(reason) = profiles.connect_block(session) {
            return Err(SpecError::Chain(reason.to_owned()));
        }
        let effective = profiles.resolve(session);
        let input = input_of(&effective);
        let inherited = InheritedLogin::of(&effective);
        let session = &profiles.materialise(session);
        let resolving = ResolvingLookup::new(lookup, profiles);
        let chain = || resolve_chain(session, &resolving, proxy, locked_proxy);
        let connection = session.protocol.effective_connection();
        let files = match &session.protocol {
            ProtocolConfig::Sftp(_) => Some(FileProtocol::Sftp),
            ProtocolConfig::Scp(_) => Some(FileProtocol::Scp),
            ProtocolConfig::Ftp(_) => Some(FileProtocol::Ftp),
            _ => None,
        };
        let target = match &session.protocol {
            ProtocolConfig::Ssh(ssh) | ProtocolConfig::Sftp(ssh) | ProtocolConfig::Scp(ssh) => {
                // The host key is checked before any sign-in: an inherited login is used.
                let route = chain()?;
                Target::Ssh(SshTarget {
                    inherited_login: InheritedCredentialPolicy::decide(Transport::Ssh, inherited),
                    hop_logins: HopLogin::of_chain(route.as_ref(), lookup, profiles),
                    ..SshTarget::of(ssh, connection.login.credential.id(), route)
                })
            }
            // The Telnet path never reads the session's credential or a user name of it: the
            // login happens in the terminal, so an inherited one is never sent either.
            ProtocolConfig::Telnet(telnet) => Target::Telnet {
                config: telnet.with_settings(telnet.settings()),
                chain: chain()?,
                username: None,
                cleartext: effective
                    .cleartext
                    .as_ref()
                    .is_some_and(|cleartext| cleartext.settings.allow_cleartext_credential),
            },
            ProtocolConfig::Serial(serial) => Target::Serial(serial.with_line(serial.line())),
            ProtocolConfig::Ftp(ftp) => Target::Ftp(FtpTarget::new(ftp, chain()?, inherited)),
            ProtocolConfig::LocalShell(_) => Target::LocalShell,
            ProtocolConfig::Rdp(_) | ProtocolConfig::Vnc(_) => {
                return Err(SpecError::Unsupported(session.protocol.kind_label()));
            }
        };
        Ok(Self {
            key: SessionKey::Saved(session.id),
            title: session.name.clone(),
            target,
            terminal: session.terminal.clone(),
            input,
            unattended: false,
            username_typed: false,
            folder: None,
            files,
            one_time: None,
        })
    }

    /// A quick connect: no saved session, so it resolves over the protocol's default profile
    /// ([`quick_session`]). The app-wide proxy still applies. An SSH user typed with the host
    /// logs in without the username prompt; a Telnet device asks for its login in the terminal,
    /// so the user only names the tab. A quick FTP connect uses explicit FTPS (`AUTH TLS`)
    /// unless the default profile chooses another security. The key names the port dialled, so
    /// a restored tab dials it again.
    pub fn quick(
        request: &QuickConnect,
        profiles: &ProtocolProfileSet,
        proxy: &ProxyMode,
    ) -> Result<Self, SpecError> {
        let QuickSession { session, inherited } = quick_session(request, profiles)?;
        if let Some(reason) = profiles.newer_version_block(&session) {
            return Err(SpecError::Chain(reason.to_owned()));
        }
        let cleartext = profiles
            .resolve_new(ProfileProtocol::of(&session.protocol))
            .cleartext
            .as_ref()
            .is_some_and(|cleartext| cleartext.settings.allow_cleartext_credential);
        let input = input_of(&profiles.resolve_new(ProfileProtocol::of(&session.protocol)));
        let port = session
            .protocol
            .endpoint()
            .map_or(request.port, |(_, port)| port);
        let request = QuickConnect {
            port,
            port_typed: true,
            ..request.clone()
        };
        // A local shell dials nothing, so no proxy applies.
        let chain = if matches!(session.protocol, ProtocolConfig::LocalShell(_)) {
            None
        } else {
            quick_chain(&request.host, port, proxy)
                .map_err(|err| SpecError::Chain(err.to_string()))?
        };
        let (target, files) = match &session.protocol {
            ProtocolConfig::LocalShell(_) => (Target::LocalShell, None),
            ProtocolConfig::Ssh(ssh) | ProtocolConfig::Sftp(ssh) => (
                Target::Ssh(SshTarget::of(ssh, None, chain)),
                matches!(session.protocol, ProtocolConfig::Sftp(_)).then_some(FileProtocol::Sftp),
            ),
            ProtocolConfig::Telnet(telnet) => (
                Target::Telnet {
                    config: telnet.with_settings(telnet.settings()),
                    chain,
                    username: None,
                    cleartext,
                },
                None,
            ),
            ProtocolConfig::Ftp(ftp) => (
                Target::Ftp(FtpTarget::new(ftp, chain, inherited)),
                Some(FileProtocol::Ftp),
            ),
            other => return Err(SpecError::Unsupported(other.kind_label())),
        };
        Ok(Self {
            key: SessionKey::Quick(request.clone()),
            title: request.title(),
            target,
            terminal: session.terminal,
            input,
            unattended: false,
            username_typed: false,
            folder: None,
            files,
            one_time: None,
        })
    }

    /// The properties a tab title can show. A Telnet login happens in the terminal, so only an
    /// SSH or FTP target has a user.
    pub fn title_context(&self) -> TitleContext {
        let (protocol, host, port) = match &self.target {
            Target::Ssh(ssh) => (
                match self.files {
                    Some(FileProtocol::Sftp) => "sftp",
                    Some(FileProtocol::Scp) => "scp",
                    Some(FileProtocol::Ftp) | None => "ssh",
                },
                Some(ssh.host.clone()),
                Some(ssh.port),
            ),
            Target::Ftp(ftp) => (
                if ftp.config.settings().security.is_tls() {
                    "ftps"
                } else {
                    "ftp"
                },
                Some(ftp.config.host.clone()),
                Some(ftp.config.dial_port()),
            ),
            Target::Telnet { config, .. } => (
                "telnet",
                Some(config.host.clone()),
                Some(config.dial_port()),
            ),
            Target::Serial(serial) => ("serial", Some(serial.port.clone()), None),
            Target::LocalShell => (
                "local",
                Some(ProtocolConfig::LOCAL_SHELL_TARGET.to_owned()),
                None,
            ),
        };
        TitleContext {
            session: self.title.clone(),
            host,
            port,
            user: match &self.target {
                Target::Ssh(ssh) => shown_user(ssh.username.as_deref()).map(str::to_owned),
                Target::Ftp(ftp) => shown_user(ftp.config.username.as_deref()).map(str::to_owned),
                Target::LocalShell => Some(default_username()).filter(|name| !name.is_empty()),
                Target::Telnet { .. } | Target::Serial(_) => None,
            },
            protocol,
            folder: self.folder.clone(),
            title: None,
        }
    }

    /// How long one connect attempt may take and how many are made: `None` for serial and a
    /// local shell, which dial nothing.
    pub fn connect_attempts(&self) -> Option<ConnectAttemptsSettings> {
        match &self.target {
            Target::Ssh(ssh) => Some(ssh.connect.clone()),
            Target::Ftp(ftp) => Some(ftp.config.connect_settings()),
            Target::Telnet { config, .. } => Some(config.connect_settings()),
            Target::Serial(_) | Target::LocalShell => None,
        }
    }

    /// The limit one connect attempt counts against until it signs in: SSH's connect and
    /// handshake after the port knock that is sent, Telnet's connect. None for serial, a local
    /// shell or FTP, nor through a chain, where every hop has that limit of its own. Signing in
    /// has its own limit (`SshEvent::SigningIn`).
    pub fn connect_timeout(&self) -> Option<std::time::Duration> {
        let per_attempt = self.connect_attempts()?.per_attempt();
        match &self.target {
            Target::Ssh(ssh) if ssh.chain.is_none() => {
                Some(per_attempt + ssh.dialled_knock().budget())
            }
            Target::Telnet { chain: None, .. } => Some(per_attempt),
            Target::Ssh(_)
            | Target::Telnet { .. }
            | Target::Ftp(_)
            | Target::Serial(_)
            | Target::LocalShell => None,
        }
    }

    pub fn protocol(&self) -> Protocol {
        match self.target {
            Target::Ssh(_) => Protocol::Ssh,
            Target::Ftp(_) => Protocol::Ftp,
            Target::Telnet { .. } => Protocol::Telnet,
            Target::Serial(_) => Protocol::Serial,
            Target::LocalShell => Protocol::LocalShell,
        }
    }

    /// Whether the settings let this connect start: a local shell needs the administrator to
    /// allow local shells.
    pub fn allowed_by(&self, effective: &EffectiveSettings) -> Result<(), SpecError> {
        match self.target {
            Target::LocalShell if !effective.local_shells_allowed => Err(SpecError::LocalShellsOff),
            _ => Ok(()),
        }
    }

    /// Whether a username must be asked for first: SSH, or an SSH jump host on the way. FTP
    /// never asks first: without a name of its own or the credential's it signs in as
    /// `anonymous`, and a refused sign-in asks for both.
    pub fn needs_username(&self) -> bool {
        match &self.target {
            Target::Ssh(ssh) => ssh.username.is_none(),
            Target::Ftp(_) => false,
            Target::Telnet {
                chain, username, ..
            } => username.is_none() && chain.as_ref().is_some_and(has_ssh_hop),
            Target::Serial(_) | Target::LocalShell => false,
        }
    }

    /// The username for the destination (SSH, FTP) or the jump hosts (Telnet).
    pub fn username(&self) -> Option<&str> {
        match &self.target {
            Target::Ssh(ssh) => ssh.username.as_deref(),
            Target::Ftp(ftp) => ftp.config.username.as_deref(),
            Target::Telnet { username, .. } => username.as_deref(),
            Target::Serial(_) | Target::LocalShell => None,
        }
    }

    /// The credential whose username the connect uses: an SSH or FTP target's. A Telnet
    /// session's credential is the device's login, not the jump hosts', so it is not used for
    /// them.
    pub fn credential(&self) -> Option<CredentialRef> {
        match &self.target {
            Target::Ssh(ssh) => ssh.credential,
            Target::Ftp(ftp) => ftp.config.credential.and_then(CredentialChoice::id),
            Target::Telnet { .. } | Target::Serial(_) | Target::LocalShell => None,
        }
    }

    /// Sets the forwarding policy an SSH target connects under.
    pub fn with_forward_policy(mut self, policy: ForwardPolicy) -> Self {
        if let Target::Ssh(ssh) = &mut self.target {
            ssh.forward_policy = policy;
        }
        self
    }

    /// Removes the forwarding the gate turns off from an SSH target's options, so a stored
    /// session, an import or a hand-edited file cannot use it, and records what it removed.
    pub fn with_forwarding_gate(mut self, gate: &SshForwardingGate) -> Self {
        if let Target::Ssh(ssh) = &mut self.target {
            // A spec gated before (it waited for a username or an unlock) keeps what was taken
            // out then.
            for feature in gate.restrict(&mut ssh.options) {
                if !ssh.denied.contains(&feature) {
                    ssh.denied.push(feature);
                }
            }
        }
        self
    }

    /// Marks the connect as started by automation (see [`Self::unattended`]).
    pub fn unattended(mut self) -> Self {
        self.unattended = true;
        self
    }

    /// Makes this a one-time connect that signs in with `login`'s credential instead of the
    /// session's, and its user name when one was typed: an SSH target with the vault credential
    /// chosen, or with none so the typed one answers the sign-in question
    /// ([`Self::typed_sign_in`]); an FTP target likewise. A Telnet login happens in the
    /// terminal, so its target reads no credential.
    pub fn with_one_time(mut self, login: OneTimeLogin) -> Self {
        if login.credential.is_some() {
            let saved = login.saved_credential();
            match &mut self.target {
                Target::Ssh(ssh) => {
                    ssh.credential = saved;
                    ssh.inherited_login = None;
                }
                Target::Ftp(ftp) => {
                    ftp.config.credential =
                        Some(saved.map_or(CredentialChoice::None, CredentialChoice::Use));
                    ftp.inherited_login = None;
                }
                Target::Telnet { .. } | Target::Serial(_) | Target::LocalShell => {}
            }
            if let Some(name) = login.typed_username()
                && matches!(self.target, Target::Ssh(_) | Target::Ftp(_))
            {
                self = self.with_username(name);
            }
        }
        self.one_time = Some(login);
        self
    }

    /// The password or key file typed for this one-time connect.
    pub fn typed_sign_in(&self) -> Option<&EnteredCredential> {
        self.one_time
            .as_ref()
            .filter(|login| login.is_typed())
            .and_then(|login| login.credential.as_ref())
    }

    /// Whether this is a one-time connect, which nothing remembers (see [`OneTimeLogin`]).
    pub fn is_one_time(&self) -> bool {
        self.one_time.is_some()
    }

    /// Whether the tab is never saved with the layout: a one-time connect of a saved session.
    pub fn is_transient(&self) -> bool {
        self.one_time.as_ref().is_some_and(|login| login.transient)
    }

    /// [`Self::with_username`] for a name the user typed at the prompt.
    pub fn with_typed_username(mut self, name: impl Into<String>) -> Self {
        self = self.with_username(name);
        self.username_typed = true;
        self
    }

    pub fn with_username(mut self, name: impl Into<String>) -> Self {
        let name = Some(name.into());
        match &mut self.target {
            Target::Ssh(ssh) => ssh.username = name,
            Target::Ftp(ftp) => ftp.config.username = name,
            Target::Telnet { username, .. } => *username = name,
            Target::Serial(_) | Target::LocalShell => {}
        }
        self
    }

    /// `user@host:port`, `host:port` or the serial device, for the status bar.
    pub fn endpoint(&self) -> String {
        match &self.target {
            Target::Ssh(ssh) => {
                let address = endpoint(&ssh.host, ssh.port);
                match shown_user(ssh.username.as_deref()) {
                    Some(user) => format!("{user}@{address}"),
                    None => address,
                }
            }
            Target::Ftp(ftp) => {
                let address = endpoint(&ftp.config.host, ftp.config.dial_port());
                match shown_user(ftp.config.username.as_deref()) {
                    Some(user) => format!("{user}@{address}"),
                    None => address,
                }
            }
            Target::Telnet { config, .. } => endpoint(&config.host, config.dial_port()),
            Target::Serial(serial) => serial.port.clone(),
            Target::LocalShell => ProtocolConfig::LOCAL_SHELL_TARGET.to_owned(),
        }
    }

    /// `hop -> hop -> destination` when the connection goes through a chain.
    pub fn route(&self) -> Option<String> {
        match &self.target {
            Target::Ssh(SshTarget { chain, .. })
            | Target::Ftp(FtpTarget { chain, .. })
            | Target::Telnet { chain, .. } => chain.as_ref().map(ProxyChain::describe),
            Target::Serial(_) | Target::LocalShell => None,
        }
    }

    /// Host and port of the destination (network sessions).
    pub fn host_port(&self) -> Option<(&str, u16)> {
        match &self.target {
            Target::Ssh(ssh) => Some((&ssh.host, ssh.port)),
            Target::Ftp(ftp) => Some((&ftp.config.host, ftp.config.dial_port())),
            Target::Telnet { config, .. } => Some((&config.host, config.dial_port())),
            Target::Serial(_) | Target::LocalShell => None,
        }
    }
}

fn has_ssh_hop(chain: &ProxyChain) -> bool {
    chain
        .hops()
        .iter()
        .any(|hop| matches!(hop, JumpHop::Ssh(_)))
}

/// The session's chain, or `None` when it has no hops (a direct connection).
fn resolve_chain<L: SessionLookup + ?Sized>(
    session: &Session,
    lookup: &L,
    proxy: &ProxyMode,
    locked_proxy: bool,
) -> Result<Option<ProxyChain>, SpecError> {
    session_chain(session, lookup, proxy, locked_proxy)
        .map_err(|err| SpecError::Chain(err.to_string()))
}

/// The chain of saved `session`: its own jump hosts and proxy, then the app-wide `proxy`. While
/// the admin policy locks the proxy (`locked_proxy`) the session's own jump hosts are ignored
/// and only the app-wide proxy applies, so a session file edited outside the app cannot route
/// around the administrator's proxy. `None` is a direct connection. Inherited jump hosts count
/// when `session` is resolved ([`ProtocolProfileSet::materialise`]) and `lookup` resolves the
/// hops ([`ResolvingLookup`]).
pub fn session_chain<L: SessionLookup + ?Sized>(
    session: &Session,
    lookup: &L,
    proxy: &ProxyMode,
    locked_proxy: bool,
) -> Result<Option<ProxyChain>, ChainError> {
    let own = session.protocol.effective_connection().connect_through != ProxyChoice::Direct;
    if locked_proxy && own {
        tracing::info!("a session's own jump host was ignored: the policy locks the proxy");
    }
    let resolve = |options: &ResolveOptions| {
        if locked_proxy {
            let lookup = WithoutOwnProxy {
                inner: lookup,
                target: session.id,
            };
            ProxyChain::resolve_with(session.id, &lookup, options)
        } else {
            ProxyChain::resolve_with(session.id, lookup, options)
        }
    };
    // The app-wide proxy is dialled first, so the bypass list is checked against the first
    // host of the session's own chain; one that already starts with a proxy gets no second one.
    let own_chain = if locked_proxy || !own {
        None
    } else {
        let chain = resolve(&ResolveOptions::default())?;
        if matches!(chain.hops().first(), Some(JumpHop::Proxy(_))) {
            return Ok(Some(chain));
        }
        Some(chain)
    };
    let first = match &own_chain {
        Some(chain) => Some(match chain.hops().first() {
            Some(hop) => (hop.host().to_owned(), hop.port()),
            None => (chain.destination().host.clone(), chain.destination().port),
        }),
        None => network_destination(session),
    };
    let Some(default_proxy) = first.and_then(|(host, port)| app_wide_hop(proxy, &host, port))
    else {
        return Ok(own_chain.filter(|chain| !chain.hops().is_empty()));
    };
    let chain = resolve(&ResolveOptions {
        default_proxy: Some(default_proxy),
        default_origin: HopOrigin::of_mode(proxy),
    })?;
    Ok((!chain.hops().is_empty()).then_some(chain))
}

/// Host and port a network session connects to; `None` for a serial port.
fn network_destination(session: &Session) -> Option<(String, u16)> {
    let (host, port) = session.protocol.endpoint()?;
    Some((host.to_owned(), port))
}

/// The chain of a quick connect to `host:port`, which has no saved session: only the app-wide
/// `proxy` applies. `None` is a direct connection.
pub fn quick_chain(
    host: &str,
    port: u16,
    proxy: &ProxyMode,
) -> Result<Option<ProxyChain>, ChainError> {
    app_wide_hop(proxy, host, port)
        .map(|config| {
            ProxyChain::new(
                vec![JumpHop::Proxy(
                    ProxyHop::from_config(&config).with_origin(HopOrigin::of_mode(proxy)),
                )],
                host.to_owned(),
                port,
            )
        })
        .transpose()
}

/// The terminal input options of a tab: the units at their effective value, the built-in ones
/// for a protocol without a terminal. Only SSH and Telnet take the word delimiters unit; serial
/// and local shell terminals keep [`LEGACY_WORD_DELIMITERS`]. The key map stays empty here: the
/// mapping the units name is read from the profile store when the tab connects or takes its
/// profiles anew (`KeyMappings`).
fn input_of(effective: &Effective<'_>) -> InputConfig {
    let units = effective
        .terminal
        .as_ref()
        .map_or_else(TerminalGroupSettings::builtin, |terminal| {
            terminal.settings.clone()
        });
    let word_delimiters = match effective.protocol {
        ProfileProtocol::Ssh | ProfileProtocol::Telnet => units.word_delimiters.as_str(),
        _ => LEGACY_WORD_DELIMITERS,
    };
    InputConfig {
        copy_on_select: units.copy_on_select,
        confirm_multiline_paste: units.confirm_multiline_paste,
        alternate_scroll: units.alternate_scroll,
        word_delimiters: word_delimiters.into(),
        key_map: Arc::default(),
    }
}

impl QuickConnect {
    /// The protocol table of a session for this request, every unit but the address unset (so
    /// inheriting); `port` is stored as given. RDP and VNC carry no user name: the model stores
    /// none for them.
    fn protocol_config(&self, port: Option<u16>) -> ProtocolConfig {
        let host = self.host.clone();
        let ssh = || SshSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: host.clone(),
            port,
            auth_method: None,
            algorithm_profile: None,
            credential: None,
            proxy: None,
            username: self.username.clone(),
            transfer_mode: None,
            transfer_limit: None,
            options: SshSessionOptions::default(),
        };
        match self.protocol {
            QuickProtocol::Ssh => ProtocolConfig::Ssh(ssh()),
            QuickProtocol::Sftp => ProtocolConfig::Sftp(ssh()),
            QuickProtocol::Telnet => ProtocolConfig::Telnet(TelnetSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host,
                port,
                terminal_type: None,
                credential: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            QuickProtocol::Ftp => ProtocolConfig::Ftp(FtpSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host,
                port,
                security: None,
                username: self.username.clone(),
                credential: None,
                transfer_limit: None,
                passive: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            QuickProtocol::Rdp => ProtocolConfig::Rdp(RdpSessionConfig {
                host,
                port,
                display: RdpDisplayOverrides::default(),
                credential: None,
                proxy: None,
                security: None,
                connect_timeout_secs: None,
                connect_attempts: None,
                channels: RdpChannelOverrides::default(),
                action_bar: None,
                action_bar_position: None,
                gateway: None,
            }),
            QuickProtocol::Vnc => ProtocolConfig::Vnc(VncSessionConfig {
                host,
                port,
                display: VncDisplayOverrides::default(),
                credential: None,
                proxy: None,
                action_bar: None,
                allow_cleartext_credential: None,
                connect_timeout_secs: None,
                connect_attempts: None,
            }),
            QuickProtocol::LocalShell => ProtocolConfig::LocalShell(LocalShellConfig::default()),
        }
    }

    /// A new top-level session named after the request around `protocol`, with no tags, notes
    /// or terminal overrides.
    fn unsaved_session(&self, protocol: ProtocolConfig) -> Session {
        Session {
            accent: None,
            id: SessionId::random(),
            name: self.title(),
            folder: None,
            tags: Vec::new(),
            protocol,
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
        }
    }

    /// The session that saves this request, to prefill the session editor. Every unit inherits
    /// (nothing is materialised from a profile) and no credential is attached; the port is
    /// stored only when it is not the protocol's standard one. `None` for a local shell, which
    /// is never saved from a quick connect.
    pub fn to_saved_session(&self) -> Option<Session> {
        if self.protocol == QuickProtocol::LocalShell {
            return None;
        }
        let port = (self.port != self.protocol.default_port()).then_some(self.port);
        let mut session = self.unsaved_session(self.protocol_config(port));
        if let Some(credential) = session.protocol.credential_mut() {
            *credential = Some(CredentialChoice::None);
        }
        Some(session)
    }
}

/// The session a quick connect stands for, and the login it takes from the default profile.
struct QuickSession {
    session: Session,
    /// What of the login the default profile gave: only over FTP with its opt-in.
    inherited: Option<InheritedLogin>,
}

/// The session a quick connect stands for: what was typed (host, the port when typed, `user@`)
/// over the protocol's default profile, with every unit at its effective value. A quick connect
/// takes the profile's behaviour, port and user name, never its jump host or proxy (the
/// app-wide proxy applies, [`quick_chain`]) or its forwards. It takes the profile's credential
/// only over Telnet or FTP and only when the profile allows sending it unencrypted
/// (`allow_cleartext_credential`); an FTP connect takes the profile's user name only then too.
/// RDP and VNC have their own quick connects.
fn quick_session(
    request: &QuickConnect,
    profiles: &ProtocolProfileSet,
) -> Result<QuickSession, SpecError> {
    let port = request.port_typed.then_some(request.port);
    let protocol = match request.protocol {
        QuickProtocol::Rdp => return Err(SpecError::Unsupported("RDP")),
        QuickProtocol::Vnc => return Err(SpecError::Unsupported("VNC")),
        _ => request.protocol_config(port),
    };
    let typed = request.unsaved_session(protocol);
    let effective = profiles.resolve(&typed);
    let cleartext = effective
        .cleartext
        .as_ref()
        .is_some_and(|cleartext| cleartext.settings.allow_cleartext_credential);
    let mut inherited = None;
    let mut session = profiles.materialise(&typed);
    if let Some(proxy) = session.protocol.proxy_mut() {
        *proxy = Some(ProxyChoice::Direct);
    }
    match &mut session.protocol {
        ProtocolConfig::Ssh(ssh) | ProtocolConfig::Sftp(ssh) => {
            ssh.credential = Some(CredentialChoice::None);
            ssh.options.forwards = Some(Vec::new());
            ssh.options.knock = Some(KnockSequence::default());
        }
        ProtocolConfig::Telnet(telnet) if !cleartext => {
            telnet.credential = Some(CredentialChoice::None);
        }
        ProtocolConfig::Ftp(ftp) if !cleartext => {
            ftp.credential = Some(CredentialChoice::None);
            ftp.username.clone_from(&request.username);
        }
        // A Telnet connect never reads its credential, so only FTP keeps the mark.
        ProtocolConfig::Ftp(_) => inherited = InheritedLogin::of(&effective),
        _ => {}
    }
    Ok(QuickSession { session, inherited })
}

/// The protocol profiles a connect resolves sessions over, read now: the profiles and default
/// profiles stored under `data_dir` (none without one) and the admin policy baseline. Read per
/// connect, so a profile edit reaches the next connect and reconnect.
pub fn protocol_profiles(
    data_dir: Option<&Path>,
    effective: &EffectiveSettings,
    locked: &LockedFields,
) -> ProtocolProfileSet {
    let policy = PolicyBaseline::from_settings(effective, locked);
    match data_dir {
        Some(dir) => ProtocolProfileSet::load(dir, &policy),
        None => ProtocolProfileSet::new(&policy),
    }
}

/// The app-wide proxy for a connection that dials `host:port` first. `Custom` is that proxy for
/// every target. `System` follows the operating system's proxy, read now so a change in the
/// system settings applies to the next connection; its bypass list and loopback targets connect
/// directly. The admin policy decides `Custom` upstream: when it locks `System`, discovery
/// applies.
pub fn app_wide_hop(mode: &ProxyMode, host: &str, port: u16) -> Option<ProxyConfig> {
    match mode {
        ProxyMode::Custom(config) => Some(config.clone()),
        ProxyMode::System => detected_system_proxy().proxy_for(host, port),
    }
}

#[cfg(not(test))]
fn detected_system_proxy() -> SystemProxy {
    SystemProxy::detect()
}

/// Tests never read the machine's proxy settings: they see none unless a test injects some.
#[cfg(test)]
fn detected_system_proxy() -> SystemProxy {
    test_proxy::INJECTED.with(|injected| injected.borrow().clone())
}

#[cfg(test)]
pub(crate) mod test_proxy {
    use std::cell::RefCell;

    use transitus_core::settings::SystemProxy;

    thread_local! {
        pub(super) static INJECTED: RefCell<SystemProxy> = RefCell::new(SystemProxy::default());
    }

    /// Makes the system proxy of this thread `proxy` until the guard drops.
    pub(crate) struct Injected;

    impl Injected {
        pub(crate) fn new(proxy: SystemProxy) -> Self {
            INJECTED.with(|injected| *injected.borrow_mut() = proxy);
            Self
        }
    }

    impl Drop for Injected {
        fn drop(&mut self) {
            INJECTED.with(|injected| *injected.borrow_mut() = SystemProxy::default());
        }
    }
}

/// The protocol profiles of a connect without a data directory under the default settings:
/// no stored or default profile, so every unit a session leaves unset gets its built-in value.
#[cfg(test)]
pub(crate) fn no_profiles() -> ProtocolProfileSet {
    test_profiles(None)
}

/// [`no_profiles`] over the profiles and default profiles stored under `dir`.
#[cfg(test)]
pub(crate) fn profiles_in(dir: &Path) -> ProtocolProfileSet {
    test_profiles(Some(dir))
}

#[cfg(test)]
fn test_profiles(dir: Option<&Path>) -> ProtocolProfileSet {
    use transitus_core::settings::{AdminPolicy, UserSettings, resolve_settings};

    let (effective, locked) =
        resolve_settings(&AdminPolicy::default(), None, &UserSettings::default());
    protocol_profiles(dir, &effective, &locked)
}

/// A credential's username as the vault holds it, read at connect time (see the module docs
/// for where it ranks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialUsername {
    Found(String),
    /// The vault is locked: unlocking it may reveal one.
    Locked,
    /// No vault, no credential, no username, or an entry that is missing or unreadable.
    Absent,
}

impl CredentialUsername {
    pub fn read(vault: Option<&Mutex<Vault>>, credential: Option<CredentialRef>) -> Self {
        let (Some(vault), Some(credential)) = (vault, credential) else {
            return Self::Absent;
        };
        let vault = vault.lock_recover();
        match vault.username(credential) {
            Ok(Some(name)) if !name.trim().is_empty() => Self::Found(name),
            Ok(_) | Err(VaultError::EntryNotFound(_)) => Self::Absent,
            Err(VaultError::Locked) => Self::Locked,
            Err(err) => {
                tracing::warn!(error = %err, "the credential's username could not be read from the vault");
                Self::Absent
            }
        }
    }

    /// The username, or `None` when there is none or the vault is locked.
    pub fn found(self) -> Option<String> {
        match self {
            Self::Found(name) => Some(name),
            Self::Locked | Self::Absent => None,
        }
    }
}

/// The name of the folder holding the resolved `session`, when its tab title shows it; the
/// folder file is not read otherwise. `None` when the folder cannot be read or the session sits
/// at the top level.
pub fn folder_for_title(dir: &Path, session: &Session) -> Option<String> {
    if !session
        .terminal
        .tab_title
        .resolve(&TabTitle::default())
        .uses(Placeholder::Folder)
    {
        return None;
    }
    folder_name(dir, session)
}

/// The name of the folder holding `session`; `None` when it cannot be read or the session sits
/// at the top level.
pub fn folder_name(dir: &Path, session: &Session) -> Option<String> {
    let folder = session.folder?;
    let store = TypedStore::<Folder>::open(dir, FOLDER_BACKUPS).ok()?;
    let loaded = store.load(folder).ok()?;
    Some(loaded.into_value().name)
}

/// Backups the folder store keeps; the read here never writes.
const FOLDER_BACKUPS: usize = 5;

/// The local user's name, which SSH jump hosts log in with when a session names none.
pub fn local_username() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default()
}

/// A lookup that hands out session `target` connecting directly, wherever the chain resolution
/// reads it from: its own jump host or proxy is replaced by an explicit "direct", so nothing
/// inherited can take its place.
struct WithoutOwnProxy<'a, L: ?Sized> {
    inner: &'a L,
    target: SessionId,
}

impl<L: SessionLookup + ?Sized> SessionLookup for WithoutOwnProxy<'_, L> {
    fn session(&self, id: SessionId) -> Result<Option<Session>, ChainError> {
        let mut session = self.inner.session(id)?;
        if id == self.target
            && let Some(proxy) = session
                .as_mut()
                .and_then(|session| session.protocol.proxy_mut())
        {
            *proxy = Some(ProxyChoice::Direct);
        }
        Ok(session)
    }
}

/// A lookup that hands out every session with each unit at its effective value, so the chain
/// resolution dials the jump host, port, credential and user name a session inherits from its
/// protocol profile, and its loop check and hop limit cover what is inherited.
pub struct ResolvingLookup<'a, L: ?Sized> {
    inner: &'a L,
    profiles: &'a ProtocolProfileSet,
}

impl<'a, L: ?Sized> ResolvingLookup<'a, L> {
    pub fn new(inner: &'a L, profiles: &'a ProtocolProfileSet) -> Self {
        Self { inner, profiles }
    }
}

impl<L: SessionLookup + ?Sized> SessionLookup for ResolvingLookup<'_, L> {
    fn session(&self, id: SessionId) -> Result<Option<Session>, ChainError> {
        let Some(session) = self.inner.session(id)? else {
            return Ok(None);
        };
        if let Some(reason) = self.profiles.connect_block(&session) {
            return Err(ChainError::Store(reason.to_owned()));
        }
        Ok(Some(self.profiles.materialise(&session)))
    }
}

#[cfg(test)]
mod resolving_lookup_tests;

/// The user name to show: a stored empty one (explicitly none) counts as no user.
fn shown_user(name: Option<&str>) -> Option<&str> {
    name.filter(|name| !name.is_empty())
}

/// `host:port`, bracketing IPv6 literals.
pub fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The opaque key a session tab carries (saved with the layout): which session to connect
/// when the tab is restored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionKey {
    Saved(SessionId),
    Quick(QuickConnect),
}

const QUICK_PREFIX: &str = "quick:";

impl fmt::Display for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Saved(id) => write!(f, "{}", id.0),
            Self::Quick(quick) => {
                // A local shell has no port to dial: its key names only the target.
                let address = match quick.protocol {
                    QuickProtocol::LocalShell => quick.host.clone(),
                    _ => key_address(quick.username.as_deref(), &quick.host, quick.port),
                };
                write!(f, "{QUICK_PREFIX}{}:{address}", quick.protocol.key_name())
            }
        }
    }
}

impl FromStr for SessionKey {
    type Err = ();

    fn from_str(key: &str) -> Result<Self, ()> {
        let Some(rest) = key.strip_prefix(QUICK_PREFIX) else {
            return key
                .parse::<uuid::Uuid>()
                .map(|id| Self::Saved(SessionId(id)))
                .map_err(|_| ());
        };
        let (protocol, rest) = rest.split_once(':').ok_or(())?;
        let protocol = QuickProtocol::from_key_name(protocol).ok_or(())?;
        if protocol == QuickProtocol::LocalShell {
            return (rest == ProtocolConfig::LOCAL_SHELL_TARGET)
                .then(|| Self::Quick(QuickConnect::local_shell()))
                .ok_or(());
        }
        let (username, host, port) = parse_key_address(rest).ok_or(())?;
        Ok(Self::Quick(QuickConnect {
            protocol,
            username,
            host,
            port,
            port_typed: true,
        }))
    }
}

/// Declares the key a remote display tab of one protocol carries (saved with the layout):
/// `<name>:saved:<id>` for a saved session, `<name>:quick:[user@]host:port` for a connect bar
/// entry, `<name>` being the protocol's [`QuickProtocol::key_name`]. Each protocol gets its own
/// type with the same variants, so the integrations of the others (and the terminal one, which
/// reads [`SessionKey`]) skip the tab on a layout restore. A key names what to connect, never a
/// credential.
macro_rules! remote_key {
    ($(#[$meta:meta])* $name:ident: $protocol:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum $name {
            Saved(::transitus_core::model::SessionId),
            /// A connect bar entry; `username` is the `user@` typed with it.
            Quick {
                host: String,
                port: u16,
                username: Option<String>,
            },
        }

        impl $name {
            const PROTOCOL: $crate::panels::session_tree::QuickProtocol = $protocol;

            /// The session that saves a quick connect, to prefill the session editor; `None`
            /// for a saved key.
            pub fn to_saved_session(&self) -> Option<::transitus_core::model::Session> {
                let Self::Quick {
                    host,
                    port,
                    username,
                } = self
                else {
                    return None;
                };
                $crate::panels::session_tree::QuickConnect {
                    protocol: Self::PROTOCOL,
                    username: username.clone(),
                    host: host.clone(),
                    port: *port,
                    port_typed: true,
                }
                .to_saved_session()
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                let protocol = Self::PROTOCOL.key_name();
                match self {
                    Self::Saved(id) => write!(f, "{protocol}:saved:{}", id.0),
                    Self::Quick {
                        host,
                        port,
                        username,
                    } => write!(
                        f,
                        "{protocol}:quick:{}",
                        $crate::panels::session_tree::key_address(username.as_deref(), host, *port)
                    ),
                }
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = ();

            fn from_str(key: &str) -> Result<Self, ()> {
                let rest = key
                    .strip_prefix(Self::PROTOCOL.key_name())
                    .and_then(|rest| rest.strip_prefix(':'))
                    .ok_or(())?;
                if let Some(id) = rest.strip_prefix("saved:") {
                    let id = ::uuid::Uuid::parse_str(id).map_err(|_| ())?;
                    return Ok(Self::Saved(::transitus_core::model::SessionId(id)));
                }
                let quick = rest.strip_prefix("quick:").ok_or(())?;
                let (username, host, port) =
                    $crate::panels::session_tree::parse_key_address(quick).ok_or(())?;
                Ok(Self::Quick {
                    host,
                    port,
                    username,
                })
            }
        }
    };
}
pub(crate) use remote_key;

/// Where a unit of a terminal tab is stored: its saved session, or a stored protocol profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitHome {
    Session(SessionId),
    Profile(ProfileProtocol, ProtocolProfileId),
}

impl UnitHome {
    /// Stores whether a terminal asks before a multi-line paste here; `Ok(false)` when it held
    /// that already.
    pub fn set_paste_question(self, dir: &Path, ask: bool) -> Result<bool, String> {
        let set = |terminal: &mut Option<bool>| {
            let changed = *terminal != Some(ask);
            *terminal = Some(ask);
            changed
        };
        match self {
            Self::Session(id) => {
                let SavedSession { store, mut session } =
                    SavedSession::read(dir, id).map_err(|err| crate::strings::saved_stop(&err))?;
                if !set(&mut session.terminal.confirm_multiline_paste) {
                    return Ok(false);
                }
                store.save(&session).map_err(|err| err.to_string())?;
                Ok(true)
            }
            Self::Profile(protocol, id) => ProtocolStores::open(dir)
                .map_err(|err| err.to_string())?
                .edit(protocol, id, &mut |profile| {
                    profile
                        .terminal_mut()
                        .is_some_and(|terminal| set(&mut terminal.confirm_multiline_paste))
                }),
        }
    }
}

/// What a terminal tab takes from its session and protocol profile and keeps while it is open.
#[derive(Clone, Debug, PartialEq)]
pub struct TabLook {
    pub terminal: TerminalSettings,
    /// The tab's input options ([`ConnectSpec::input`]).
    pub input: InputConfig,
}

impl SessionKey {
    /// What the session behind this key resolves to over `profiles` now: a saved session as the
    /// store under `dir` holds it (`None` once it is gone or unreadable), a quick connect over
    /// its protocol's default profile.
    pub fn look(&self, dir: Option<&Path>, profiles: &ProtocolProfileSet) -> Option<TabLook> {
        match self {
            Self::Saved(id) => {
                let saved = SavedSession::found(dir?, *id)?;
                Some(TabLook {
                    terminal: profiles.materialise(&saved.session).terminal,
                    input: input_of(&profiles.resolve(&saved.session)),
                })
            }
            Self::Quick(request) => {
                let quick = quick_session(request, profiles).ok()?;
                let protocol = ProfileProtocol::of(&quick.session.protocol);
                Some(TabLook {
                    terminal: quick.session.terminal,
                    input: input_of(&profiles.resolve_new(protocol)),
                })
            }
        }
    }

    /// Where the multi-line paste question of the tab behind this key is decided: the saved
    /// session when it sets the unit itself, else the protocol profile it inherits from (the one
    /// it names, or its protocol's default profile, as resolved over `profiles`). `None` when
    /// there is neither, or the saved session is gone.
    pub fn paste_question_home(
        &self,
        dir: Option<&Path>,
        profiles: &ProtocolProfileSet,
    ) -> Option<UnitHome> {
        let home = |effective: &Effective<'_>, saved: Option<SessionId>| {
            let terminal = effective.terminal.as_ref()?;
            if terminal.sources.confirm_multiline_paste == Source::Session {
                return saved.map(UnitHome::Session);
            }
            effective
                .parent
                .id()
                .map(|id| UnitHome::Profile(effective.protocol, id))
        };
        match self {
            Self::Saved(id) => {
                let saved = SavedSession::found(dir?, *id)?;
                home(&profiles.resolve(&saved.session), Some(*id))
            }
            Self::Quick(request) => {
                let quick = quick_session(request, profiles).ok()?;
                let protocol = ProfileProtocol::of(&quick.session.protocol);
                home(&profiles.resolve_new(protocol), None)
            }
        }
    }

    /// The terminal settings of [`Self::look`].
    pub fn terminal(
        &self,
        dir: Option<&Path>,
        profiles: &ProtocolProfileSet,
    ) -> Option<TerminalSettings> {
        self.look(dir, profiles).map(|look| look.terminal)
    }
}

/// The saved session a tab's key names, whichever protocol opened the tab: terminal, RDP and
/// VNC tabs each have their own key format. `None` for a quick connection or a key none of
/// them reads.
pub fn saved_session_id(key: &str) -> Option<SessionId> {
    match (key.parse(), key.parse(), key.parse()) {
        (Ok(SessionKey::Saved(id)), _, _)
        | (_, Ok(RdpKey::Saved(id)), _)
        | (_, _, Ok(VncKey::Saved(id))) => Some(id),
        _ => None,
    }
}

const SESSION_BACKUPS: usize = 5;

/// Why a saved session cannot be reconnected as the store holds it now. A manual reconnect
/// keeps the old settings of a [`Gone`](Self::Gone) session; an automatic one stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SavedStop {
    /// The session was deleted.
    Gone,
    /// The session is now of another kind (its label) than the one the tab runs.
    ProtocolChanged(&'static str),
    /// The store or the session's file could not be read.
    Unreadable(String),
    /// A newer version of the app wrote the session's file (the text says so).
    Newer(String),
    /// The saved settings cannot be connected (the text says why).
    Invalid(&'static str),
}

impl From<SavedStop> for SpecError {
    fn from(stop: SavedStop) -> Self {
        match stop {
            SavedStop::Gone => Self::NotFound,
            SavedStop::ProtocolChanged(kind) => Self::Unsupported(kind),
            SavedStop::Unreadable(reason) | SavedStop::Newer(reason) => Self::Chain(reason),
            SavedStop::Invalid(reason) => Self::Chain(reason.to_owned()),
        }
    }
}

/// A saved session as the store holds it now, with the store it was read from (jump hosts
/// resolve through it). Every reconnect, manual or automatic, starts from this read.
pub struct SavedSession {
    pub store: TypedStore<Session>,
    pub session: Session,
}

impl SavedSession {
    /// Reads session `id` from the store in data directory `dir`.
    pub fn read(dir: &Path, id: SessionId) -> Result<Self, SavedStop> {
        let store = TypedStore::<Session>::open(dir, SESSION_BACKUPS)
            .map_err(|err| SavedStop::Unreadable(err.to_string()))?;
        match store.load(id) {
            Ok(loaded) => Ok(Self {
                session: loaded.into_value(),
                store,
            }),
            Err(LoadError::NotFound(_)) => Err(SavedStop::Gone),
            Err(err @ LoadError::NewerVersion { .. }) => Err(SavedStop::Newer(err.to_string())),
            Err(err) => Err(SavedStop::Unreadable(err.to_string())),
        }
    }

    /// [`read`](Self::read), `None` when the session is gone or unreadable (logged), for the
    /// readers that fall back to what the tab has.
    pub fn found(dir: &Path, id: SessionId) -> Option<Self> {
        match Self::read(dir, id) {
            Ok(saved) => Some(saved),
            Err(SavedStop::Unreadable(error) | SavedStop::Newer(error)) => {
                tracing::warn!(%error, "a saved session could not be read");
                None
            }
            Err(_) => None,
        }
    }

    /// Stores `size` as the terminal font size of session `id`, `None` clearing it; `Ok(false)`
    /// when the session held that already.
    pub fn set_font_size(dir: &Path, id: SessionId, size: Option<f32>) -> Result<bool, String> {
        let SavedSession { store, mut session } =
            Self::read(dir, id).map_err(|err| crate::strings::saved_stop(&err))?;
        if session.terminal.font_size == size {
            return Ok(false);
        }
        session.terminal.font_size = size;
        store.save(&session).map_err(|err| err.to_string())?;
        Ok(true)
    }

    /// This read with every unit of the session at its effective value over `profiles`
    /// ([`ProtocolProfileSet::materialise`]).
    pub fn resolved(self, profiles: &ProtocolProfileSet) -> Self {
        Self {
            session: profiles.materialise(&self.session),
            store: self.store,
        }
    }

    /// The serial settings to connect with: the session must still be a serial session with
    /// a port.
    pub fn serial(&self) -> Result<&SerialSessionConfig, SavedStop> {
        let ProtocolConfig::Serial(serial) = &self.session.protocol else {
            return Err(SavedStop::ProtocolChanged(
                self.session.protocol.kind_label(),
            ));
        };
        if serial.port.trim().is_empty() {
            return Err(SavedStop::Invalid(
                crate::strings::SAVED_STOP_NO_SERIAL_PORT,
            ));
        }
        Ok(serial)
    }

    /// The RDP settings to connect with: the session must still be an RDP session.
    pub fn rdp(&self) -> Result<&RdpSessionConfig, SavedStop> {
        match &self.session.protocol {
            ProtocolConfig::Rdp(rdp) => Ok(rdp),
            other => Err(SavedStop::ProtocolChanged(other.kind_label())),
        }
    }
}

/// Finds the saved session behind a tab's key in the store as it is at each
/// [`read`](Self::read). It holds no store, so it can move to a connection's task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedResolver {
    dir: PathBuf,
    id: SessionId,
}

impl SavedResolver {
    /// The resolver for tab key `key` (any protocol's, [`saved_session_id`]); `None` for a quick
    /// key, or without a data directory.
    pub fn for_key(dir: Option<&Path>, key: &str) -> Option<Self> {
        Some(Self {
            dir: dir?.to_owned(),
            id: saved_session_id(key)?,
        })
    }

    pub fn read(&self) -> Result<SavedSession, SavedStop> {
        SavedSession::read(&self.dir, self.id)
    }

    /// The data directory the session is read from.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

#[cfg(test)]
mod tests;
