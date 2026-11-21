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
//! FTP only over FTPS or with the cleartext opt-in, and the Telnet path reads no credential.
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
//! 3. a name typed earlier this run for the same session key (in memory, never saved);
//! 4. the username prompt (SSH, SSH jump hosts of Telnet) or an empty account field (RDP).
//!    VNC jump hosts use the local user's name instead, the VNC destination none.
//!
//! RDP always shows its account dialog, prefilled in this order. A typed or prompted name is
//! never written to the credential or the session. An SSH connect whose credential sits behind
//! the locked vault asks once to unlock it before it falls back to 3 and 4.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};

use transitus_core::model::{
    ConnectAttemptsSettings, CredentialChoice, CredentialRef, Folder, ForwardingFeature,
    FtpSessionConfig, KnockSequence, LocalShellConfig, ProfileProtocol, ProtocolConfig,
    ProtocolProfileId, ProxyChoice, RdpChannelOverrides, RdpDisplayOverrides, RdpSessionConfig,
    SerialSessionConfig, Session, SessionId, Source, SshAuthMethod, SshConfigProfileId,
    SshForwardingGate, SshOptionSettings, SshSessionConfig, SshSessionOptions, TelnetSessionConfig,
    TerminalGroupSettings, TerminalSettings, TransferMode, VncDisplayOverrides, VncSessionConfig,
};
use transitus_core::profiles::protocol::{Effective, ProtocolStores};
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};
use transitus_core::settings::{
    EffectiveSettings, LockedFields, ProxyConfig, ProxyMode, SystemProxy,
};
use transitus_core::storage::{LoadError, TypedStore};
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
use crate::vnc::VncKey;
use crate::widgets::terminal::{InputConfig, LEGACY_WORD_DELIMITERS};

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
    /// connected with, but reconnects read the stored session.
    pub fn rebind(&mut self, id: SessionId, title: &str) {
        self.key = SessionKey::Saved(id);
        title.clone_into(&mut self.title);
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
/// and local shell terminals keep [`LEGACY_WORD_DELIMITERS`].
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
        let vault = vault.lock().unwrap_or_else(PoisonError::into_inner);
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
        Ok(self
            .inner
            .session(id)?
            .map(|session| self.profiles.materialise(&session)))
    }
}

#[cfg(test)]
mod resolving_lookup_tests {
    use std::collections::HashMap;

    use transitus_core::model::{
        CredentialRef, ProxyRef, SshProtocolProfile, SshSessionConfig, TerminalSettings,
    };
    use transitus_core::profiles::{PolicyBaseline, Profiles};
    use transitus_ssh::jump::MAX_CHAIN_HOPS;

    use super::*;

    /// An SSH session that sets nothing but its host and `proxy`.
    fn ssh(name: &str, proxy: Option<ProxyChoice>) -> Session {
        Session {
            accent: None,
            id: SessionId::random(),
            name: name.into(),
            folder: None,
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: format!("{name}.lan"),
                port: None,
                auth_method: None,
                algorithm_profile: None,
                credential: None,
                proxy,
                username: None,
                transfer_mode: None,
                options: Default::default(),
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn via(session: &Session) -> ProxyChoice {
        ProxyChoice::Via(ProxyRef::Session(session.id))
    }

    fn lookup(sessions: &[&Session]) -> HashMap<SessionId, Session> {
        sessions.iter().map(|s| (s.id, (*s).clone())).collect()
    }

    /// The SSH default profile `profile`, saved in a new data directory, and the set read from it.
    fn default_profile(profile: &SshProtocolProfile) -> (tempfile::TempDir, ProtocolProfileSet) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut profiles = Profiles::<SshProtocolProfile>::open(dir.path()).expect("profiles");
        profiles.store.save(profile).expect("save");
        profiles.set_default(Some(profile.id)).expect("default");
        let set = ProtocolProfileSet::load(dir.path(), &PolicyBaseline::default());
        (dir, set)
    }

    #[test]
    fn a_loop_that_exists_only_through_a_profile_is_refused() {
        let jump = ssh("S", None);
        let target = ssh("A", None);
        let mut profile = SshProtocolProfile::empty("Through S".into());
        profile.connect_through.connect_through = Some(via(&jump));
        let (_dir, profiles) = default_profile(&profile);
        let sessions = lookup(&[&jump, &target]);

        assert!(ProxyChain::resolve(target.id, &sessions).is_ok());
        let error = ProxyChain::resolve(target.id, &ResolvingLookup::new(&sessions, &profiles))
            .expect_err("a loop");

        assert_eq!(error.to_string(), "cycle detected: A -> S -> S");
    }

    #[test]
    fn a_jump_host_from_a_profile_is_dialled_with_its_resolved_port_credential_and_user() {
        let jump = ssh("S", Some(ProxyChoice::Direct));
        let target = ssh("A", None);
        let credential = CredentialRef::random();
        let mut profile = SshProtocolProfile::empty("Through S".into());
        profile.connect_through.connect_through = Some(via(&jump));
        profile.endpoint.port = Some(2222);
        profile.login.credential = Some(credential.into());
        profile.login.user_name = Some("jumper".into());
        let (_dir, profiles) = default_profile(&profile);
        let sessions = lookup(&[&jump, &target]);

        let chain = ProxyChain::resolve(target.id, &ResolvingLookup::new(&sessions, &profiles))
            .expect("a chain");

        let [JumpHop::Ssh(hop)] = chain.hops() else {
            panic!("{chain:?}");
        };
        assert_eq!(
            (hop.host.as_str(), hop.port, hop.credential),
            ("S.lan", 2222, Some(credential))
        );
        let config = hop.ssh_config().expect("saved hop");
        assert_eq!(config.login_name(), Some("jumper"));
        assert_eq!(
            (chain.destination().host.as_str(), chain.destination().port),
            ("A.lan", 2222)
        );
    }

    #[test]
    fn the_hop_limit_still_holds_through_the_resolving_lookup() {
        let profiles = ProtocolProfileSet::new(&PolicyBaseline::default());
        let mut chain: Vec<Session> = (0..18).map(|n| ssh(&format!("s{n}"), None)).collect();
        for n in 0..16 {
            let next = via(&chain[n + 1]);
            *chain[n].protocol.proxy_mut().expect("network") = Some(next);
        }
        let sixteen = lookup(&chain.iter().collect::<Vec<_>>());
        let resolved = ProxyChain::resolve(chain[0].id, &ResolvingLookup::new(&sixteen, &profiles))
            .expect("sixteen hops");
        assert_eq!(resolved.hops().len(), MAX_CHAIN_HOPS);

        let next = via(&chain[17]);
        *chain[16].protocol.proxy_mut().expect("network") = Some(next);
        let seventeen = lookup(&chain.iter().collect::<Vec<_>>());
        let refused =
            ProxyChain::resolve(chain[0].id, &ResolvingLookup::new(&seventeen, &profiles));
        assert!(
            matches!(refused, Err(ChainError::TooManyHops { limit }) if limit == MAX_CHAIN_HOPS),
            "{refused:?}"
        );
    }

    #[test]
    fn core_and_the_ssh_engine_share_the_hop_limit() {
        assert_eq!(
            transitus_core::profiles::protocol::MAX_CHAIN_HOPS,
            transitus_ssh::jump::MAX_CHAIN_HOPS
        );
    }
}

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
                let protocol = match quick.protocol {
                    QuickProtocol::Ssh => "ssh",
                    QuickProtocol::Telnet => "telnet",
                    QuickProtocol::Rdp => "rdp",
                    QuickProtocol::Vnc => "vnc",
                    QuickProtocol::Sftp => "sftp",
                    QuickProtocol::Ftp => "ftp",
                    QuickProtocol::LocalShell => "local",
                };
                // A local shell has no port to dial: its key names only the target.
                let address = match quick.protocol {
                    QuickProtocol::LocalShell => quick.host.clone(),
                    _ => key_address(quick.username.as_deref(), &quick.host, quick.port),
                };
                write!(f, "{QUICK_PREFIX}{protocol}:{address}")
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
        if protocol == "local" {
            return (rest == ProtocolConfig::LOCAL_SHELL_TARGET)
                .then(|| Self::Quick(QuickConnect::local_shell()))
                .ok_or(());
        }
        let protocol = match protocol {
            "ssh" => QuickProtocol::Ssh,
            "telnet" => QuickProtocol::Telnet,
            "rdp" => QuickProtocol::Rdp,
            "vnc" => QuickProtocol::Vnc,
            "sftp" => QuickProtocol::Sftp,
            "ftp" => QuickProtocol::Ftp,
            _ => return Err(()),
        };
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
    /// The saved settings cannot be connected (the text says why).
    Invalid(&'static str),
}

impl From<SavedStop> for SpecError {
    fn from(stop: SavedStop) -> Self {
        match stop {
            SavedStop::Gone => Self::NotFound,
            SavedStop::ProtocolChanged(kind) => Self::Unsupported(kind),
            SavedStop::Unreadable(reason) => Self::Chain(reason),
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
            Err(err) => Err(SavedStop::Unreadable(err.to_string())),
        }
    }

    /// [`read`](Self::read), `None` when the session is gone or unreadable (logged), for the
    /// readers that fall back to what the tab has.
    pub fn found(dir: &Path, id: SessionId) -> Option<Self> {
        match Self::read(dir, id) {
            Ok(saved) => Some(saved),
            Err(SavedStop::Unreadable(error)) => {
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
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use transitus_core::model::{
        DataBits, FlowControl, FolderId, FtpSecurity, Parity, ProfileChoice, ProxyRef,
        SocksVersion, SshSessionConfig, SshSessionOptions, StopBits, TerminalSettings,
    };
    use transitus_core::settings::{ProxyConfig, ProxyKind};

    use super::*;

    fn ssh_session(name: &str, proxy: Option<ProxyRef>) -> Session {
        Session {
            accent: None,
            id: SessionId::random(),
            name: name.into(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: format!("{name}.lan"),
                port: Some(22),
                auth_method: Some(SshAuthMethod::Password),
                algorithm_profile: None,
                credential: None,
                proxy: proxy.map(Into::into),
                transfer_mode: Some(transitus_core::model::TransferMode::default()),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn store(sessions: &[&Session]) -> HashMap<SessionId, Session> {
        sessions.iter().map(|s| (s.id, (*s).clone())).collect()
    }

    #[test]
    fn a_top_level_session_has_no_folder_for_its_tab_title() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut session = ssh_session("sw", None);
        let folder = Folder {
            id: session.folder.expect("in a folder"),
            name: "Lab".into(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        };
        TypedStore::<Folder>::open(dir.path(), FOLDER_BACKUPS)
            .expect("folder store")
            .save(&folder)
            .expect("save");
        session.terminal.tab_title = TabTitle {
            mode: transitus_core::tab_title::TabTitleMode::Template,
            template: "{folder}".into(),
        };
        assert_eq!(
            folder_for_title(dir.path(), &session).as_deref(),
            Some("Lab")
        );

        session.folder = None;

        assert_eq!(folder_for_title(dir.path(), &session), None);
    }

    #[test]
    fn a_tab_key_of_any_protocol_names_its_saved_session_and_a_quick_key_none() {
        let id = SessionId::random();
        let saved = [
            SessionKey::Saved(id).to_string(),
            RdpKey::Saved(id).to_string(),
            VncKey::Saved(id).to_string(),
        ];
        for key in saved {
            assert_eq!(saved_session_id(&key), Some(id), "{key}");
        }

        let quick = [
            SessionKey::Quick(QuickConnect {
                protocol: QuickProtocol::Ssh,
                username: None,
                host: "host".into(),
                port: 22,
                port_typed: true,
            })
            .to_string(),
            RdpKey::Quick {
                host: "host".into(),
                port: 3389,
                username: None,
            }
            .to_string(),
            VncKey::Quick {
                host: "host".into(),
                port: 5900,
                username: Some("me".into()),
            }
            .to_string(),
            String::new(),
            "not a key".to_owned(),
        ];
        for key in quick {
            assert_eq!(saved_session_id(&key), None, "{key:?}");
        }
    }

    #[test]
    fn a_saved_ssh_session_needs_a_username_and_connects_directly() {
        let session = ssh_session("core", None);
        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[&session]),
            &ProxyMode::System,
            false,
        )
        .unwrap();

        assert_eq!(spec.protocol(), Protocol::Ssh);
        assert!(spec.needs_username());
        assert_eq!(spec.route(), None);
        assert_eq!(
            spec.connect_timeout(),
            Some(Duration::from_secs(5)),
            "one attempt's limit, the sign-in has its own"
        );
        assert_eq!(spec.connect_attempts(), Some(ConnectAttemptsSettings::SSH));
        let spec = spec.with_username("alice");
        assert!(!spec.needs_username());
        assert_eq!(spec.endpoint(), "alice@core.lan:22");
        assert_eq!(spec.key, SessionKey::Saved(session.id));
        assert_eq!(spec.title, "core");
    }

    #[test]
    fn a_saved_login_name_of_an_ssh_sftp_or_scp_session_skips_the_username_prompt() {
        let mut session = ssh_session("core", None);
        let protocols = [
            ProtocolConfig::Ssh,
            ProtocolConfig::Sftp,
            ProtocolConfig::Scp,
        ];
        for wrap in protocols {
            let mut config = session.protocol.ssh().unwrap().clone();
            config.username = Some("  deploy ".into());
            session.protocol = wrap(config.clone());
            let spec = ConnectSpec::from_session(
                &session,
                &crate::session::spec::no_profiles(),
                &store(&[&session]),
                &ProxyMode::System,
                false,
            )
            .unwrap();
            assert!(!spec.needs_username());
            assert_eq!(spec.username(), Some("deploy"));
            assert_eq!(spec.endpoint(), "deploy@core.lan:22");

            for blank in [None, Some(String::new()), Some("   ".into())] {
                config.username = blank;
                session.protocol = wrap(config.clone());
                let spec = ConnectSpec::from_session(
                    &session,
                    &crate::session::spec::no_profiles(),
                    &store(&[&session]),
                    &ProxyMode::System,
                    false,
                )
                .unwrap();
                assert!(spec.needs_username(), "no saved name keeps the prompt");
            }
        }
    }
    #[test]
    fn the_terminal_settings_of_a_saved_session_reach_the_spec() {
        let mut session = ssh_session("core", None);
        session.terminal = TerminalSettings {
            color_profile: Some(ProfileChoice::Use(
                transitus_core::model::ColorProfileId::random(),
            )),
            logging: transitus_core::model::SessionLogging::On,
            ..TerminalSettings::default()
        };

        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[&session]),
            &ProxyMode::System,
            false,
        )
        .unwrap();

        assert_eq!(
            spec.terminal,
            TerminalSettings {
                color_profile: session.terminal.color_profile,
                highlight_profile: Some(ProfileChoice::Off),
                keepalive_profile: Some(ProfileChoice::Off),
                logging: transitus_core::model::SessionLogging::On,
                copy_on_select: Some(true),
                confirm_multiline_paste: Some(true),
                alternate_scroll: Some(true),
                cursor_blink: Some(true),
                text_blink: Some(true),
                scrollback_lines: Some(10_000),
                word_delimiters: transitus_core::model::WordDelimiters::builtin(),
                font_family: transitus_core::model::FontFamily::default(),
                font_size: Some(14.0),
                line_height: Some(1.0),
                letter_spacing: Some(0.0),
                bold_is_bright: Some(false),
                bold_uses_bold_weight: Some(true),
                tab_title: TabTitle::app_default(),
                scripts_read_blocked: false,
            },
            "the session's own choices, every other unit resolved (no default profiles here)"
        );
    }

    fn ssh_target(spec: &ConnectSpec) -> &SshTarget {
        match &spec.target {
            Target::Ssh(ssh) => ssh,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_ssh_options_of_a_saved_session_reach_the_spec_under_a_loopback_policy() {
        let mut session = ssh_session("core", None);
        let options = SshSessionOptions {
            agent_forwarding: Some(true),
            delegate_credentials: Some(true),
            forwards: Some(vec![transitus_core::model::PortForwardSpec::Dynamic {
                bind_addr: "127.0.0.1".into(),
                bind_port: 1080,
                allow_non_loopback_bind: false,
                socks_auth_required: false,
                credential: None,
            }]),
            ..SshSessionOptions::default()
        };
        if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
            ssh.options = options.clone();
        }

        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[&session]),
            &ProxyMode::System,
            false,
        )
        .unwrap();
        assert_eq!(ssh_target(&spec).options, options.effective());
        assert_eq!(
            ssh_target(&spec).forward_policy,
            ForwardPolicy::LOOPBACK_ONLY
        );

        let spec = spec.with_forward_policy(ForwardPolicy::DISABLED);
        assert_eq!(ssh_target(&spec).forward_policy, ForwardPolicy::DISABLED);

        let quick = ConnectSpec::quick(
            &QuickConnect {
                protocol: QuickProtocol::Ssh,
                username: None,
                host: "h".into(),
                port: 22,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .unwrap();
        assert_eq!(ssh_target(&quick).options, SshOptionSettings::default());
    }

    #[test]
    fn the_forwarding_gate_strips_what_it_forbids_from_the_options_and_names_it() {
        let mut session = ssh_session("core", None);
        let options = SshSessionOptions {
            agent_forwarding: Some(true),
            forwards: Some(vec![transitus_core::model::PortForwardSpec::Dynamic {
                bind_addr: "127.0.0.1".into(),
                bind_port: 1080,
                allow_non_loopback_bind: false,
                socks_auth_required: false,
                credential: None,
            }]),
            delegate_credentials: Some(true),
            ..SshSessionOptions::default()
        };
        if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
            ssh.options = options.clone();
        }
        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[&session]),
            &ProxyMode::System,
            false,
        )
        .unwrap();

        let open = spec
            .clone()
            .with_forwarding_gate(&SshForwardingGate::default());
        assert_eq!(ssh_target(&open).options, options.effective());
        assert!(ssh_target(&open).denied.is_empty());
        assert_eq!(ssh_target(&open).agent_forwarding_off_by(), None);

        let gate = SshForwardingGate {
            port_forwarding: false,
            agent: false,
            ..SshForwardingGate::default()
        };
        let closed = spec.with_forwarding_gate(&gate);
        let target = ssh_target(&closed);
        assert!(target.options.forwards.is_empty() && !target.options.agent_forwarding);
        assert!(
            target.options.delegate_credentials,
            "unrelated options stay"
        );
        assert_eq!(
            target.denied,
            [
                ForwardingFeature::PortForwarding,
                ForwardingFeature::AgentForwarding
            ]
        );
        assert_eq!(
            target.agent_forwarding_off_by(),
            Some(Restriction::admin(RestrictedSetting::AgentForwarding)),
            "the administrator took it out"
        );
        let mut session_off = ssh_target(&open).clone();
        session_off.options.agent_forwarding = false;
        assert_eq!(
            session_off.agent_forwarding_off_by(),
            Some(Restriction::session(RestrictedSetting::AgentForwarding)),
            "the session does not turn it on"
        );
        let again = closed.clone().with_forwarding_gate(&gate);
        assert_eq!(
            ssh_target(&again).denied,
            target.denied,
            "a spec gated again (after a username prompt) keeps its notices"
        );
    }

    /// A frozen session file of the shape the previous build writes.
    fn v1_session(stem: &str) -> Session {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../transitus-core/tests/fixtures/sessions_v1");
        let text = std::fs::read_to_string(dir.join(format!("{stem}.toml"))).expect("fixture");
        toml::from_str(&text).expect("a v1 session")
    }

    fn v1_spec(stem: &str) -> ConnectSpec {
        ConnectSpec::from_session(
            &v1_session(stem),
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            true,
        )
        .expect("a spec")
    }

    fn fixture_id(n: u128) -> uuid::Uuid {
        uuid::Uuid::from_u128(0x7a3c_0000_0000_4000_8000_0000_0000_0000 + n)
    }

    #[test]
    fn a_v1_ssh_file_connects_with_the_values_it_stores() {
        use transitus_core::model::{
            ColorProfileId, HighlightProfileId, InlineAlgorithms, KeepaliveProfileId,
            PortForwardSpec, SessionLogging, SmartCardKeyChoice, X11Mode, X11Settings,
        };
        use transitus_core::tab_title::TabTitleMode;

        let spec = v1_spec("ssh-full");
        let ssh = ssh_target(&spec);
        assert_eq!((ssh.host.as_str(), ssh.port), ("10.0.0.1", 2222));
        assert_eq!(ssh.username.as_deref(), Some("admin"));
        assert_eq!(ssh.auth_method, SshAuthMethod::PublicKey);
        assert_eq!(ssh.credential, Some(CredentialRef(fixture_id(106))));
        assert_eq!(
            ssh.algorithm_profile,
            None,
            "the stored profile {:?} gives way to the custom set, the session's algorithms unit",
            SshConfigProfileId(fixture_id(105))
        );
        assert_eq!(ssh.transfer_mode, TransferMode::SftpWithScpFallback);
        assert_eq!(ssh.options.forwards.len(), 3);
        assert!(matches!(
            ssh.options.forwards[2],
            PortForwardSpec::Dynamic {
                socks_auth_required: true,
                ..
            }
        ));
        assert!(ssh.options.agent_forwarding);
        assert_eq!(
            ssh.options.x11,
            X11Settings {
                mode: X11Mode::Untrusted,
                screen: 1,
                display_override: Some("localhost:10.0".into()),
            }
        );
        assert_eq!(
            ssh.options.algorithm_override,
            Some(InlineAlgorithms {
                kex: vec!["curve25519-sha256".into()],
                ciphers: vec!["chacha20-poly1305@openssh.com".into()],
                ..InlineAlgorithms::default()
            })
        );
        assert!(ssh.options.delegate_credentials);
        assert_eq!(
            ssh.options.smartcard_key,
            Some(SmartCardKeyChoice {
                token_label: Some("PIV".into()),
                key_id: Some("01".into()),
                ..SmartCardKeyChoice::default()
            })
        );
        assert_eq!(
            spec.terminal.color_profile,
            Some(ProfileChoice::Use(ColorProfileId(fixture_id(102))))
        );
        assert_eq!(
            spec.terminal.highlight_profile,
            Some(ProfileChoice::Use(HighlightProfileId(fixture_id(103))))
        );
        assert_eq!(
            spec.terminal.keepalive_profile,
            Some(ProfileChoice::Use(KeepaliveProfileId(fixture_id(104))))
        );
        assert_eq!(spec.terminal.logging, SessionLogging::On);
        assert_eq!(spec.terminal.tab_title.mode, TabTitleMode::Template);

        let minimal = v1_spec("ssh-minimal");
        let ssh = ssh_target(&minimal);
        assert_eq!(ssh.auth_method, SshAuthMethod::Password);
        assert_eq!(ssh.transfer_mode, TransferMode::Sftp);
        assert!(ssh.options.forwards.is_empty() && !ssh.options.agent_forwarding);
        assert!(!ssh.options.delegate_credentials && ssh.options.x11.mode == X11Mode::Off);
        assert_eq!(
            minimal.terminal.logging,
            SessionLogging::Off,
            "resolved from the default setting"
        );
        assert_eq!(
            minimal.terminal.color_profile,
            Some(ProfileChoice::Off),
            "no default color profile"
        );

        let agent = v1_spec("ssh-agent-only");
        let ssh = ssh_target(&agent);
        assert_eq!(ssh.auth_method, SshAuthMethod::Agent);
        assert!(ssh.options.agent_forwarding && !ssh.options.delegate_credentials);
    }

    #[test]
    fn v1_file_sessions_connect_with_the_values_they_store() {
        let sftp = v1_spec("sftp");
        assert_eq!(sftp.files, Some(FileProtocol::Sftp));
        let ssh = ssh_target(&sftp);
        assert_eq!(ssh.auth_method, SshAuthMethod::Agent);
        assert_eq!(ssh.username.as_deref(), Some("deploy"));
        assert_eq!(ssh.transfer_mode, TransferMode::Sftp);

        let scp = v1_spec("scp");
        assert_eq!(scp.files, Some(FileProtocol::Scp));
        let ssh = ssh_target(&scp);
        assert_eq!(ssh.auth_method, SshAuthMethod::KeyboardInteractive);
        assert_eq!(ssh.transfer_mode, TransferMode::Scp);

        for (stem, security, port, passive) in [
            ("ftp-plain", FtpSecurity::Plain, 21, true),
            ("ftp-explicit", FtpSecurity::ExplicitTls, 2121, false),
            ("ftp-implicit", FtpSecurity::ImplicitTls, 990, true),
            ("ftp-implicit-no-port", FtpSecurity::ImplicitTls, 990, true),
        ] {
            let spec = v1_spec(stem);
            let Target::Ftp(ftp) = &spec.target else {
                panic!("{stem}: {spec:?}");
            };
            let settings = ftp.config.settings();
            assert_eq!(settings.security, security, "{stem}");
            assert_eq!(ftp.config.dial_port(), port, "{stem}");
            assert_eq!(settings.passive, passive, "{stem}");
            assert_eq!(ftp.config.username.as_deref(), Some("upload"), "{stem}");
        }
    }

    #[test]
    fn a_session_that_never_stored_the_auth_method_or_terminal_type_gets_the_new_baselines() {
        let mut ssh = ssh_session("core", None);
        if let Some(config) = ssh.protocol.ssh_mut() {
            config.auth_method = None;
            config.transfer_mode = None;
        }
        let spec = ConnectSpec::from_session(
            &ssh,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .expect("ssh");
        assert_eq!(ssh_target(&spec).auth_method, SshAuthMethod::PublicKey);
        assert_eq!(ssh_target(&spec).transfer_mode, TransferMode::Sftp);

        let telnet = Session {
            protocol: ProtocolConfig::Telnet(TelnetSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: "switch.lan".into(),
                port: Some(23),
                terminal_type: None,
                credential: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            ..ssh
        };
        let spec = ConnectSpec::from_session(
            &telnet,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .expect("telnet");
        let Target::Telnet { config, .. } = &spec.target else {
            panic!("{spec:?}");
        };
        assert_eq!(config.terminal_type.as_deref(), Some("xterm-256color"));
    }

    #[test]
    fn v1_telnet_and_serial_files_connect_with_the_values_they_store() {
        for (stem, terminal_type) in [("telnet", "vt100"), ("telnet-xterm", "xterm")] {
            let spec = v1_spec(stem);
            let Target::Telnet { config, .. } = &spec.target else {
                panic!("{stem}: {spec:?}");
            };
            assert_eq!(config.settings().terminal_type, terminal_type, "{stem}");
        }
        let telnet = v1_spec("telnet");
        assert_eq!(
            telnet.terminal.logging,
            transitus_core::model::SessionLogging::Off
        );
        assert_eq!(
            telnet.terminal.tab_title.mode,
            transitus_core::tab_title::TabTitleMode::Name,
            "the built-in title, resolved"
        );

        let spec = v1_spec("serial");
        let Target::Serial(serial) = &spec.target else {
            panic!("{spec:?}");
        };
        assert_eq!(serial.port, "COM3");
        let line = serial.line();
        assert_eq!(
            (
                line.baud_rate,
                line.data_bits,
                line.parity,
                line.stop_bits,
                line.flow_control
            ),
            (
                9600,
                DataBits::Seven,
                Parity::Even,
                StopBits::Two,
                FlowControl::Hardware
            )
        );
    }

    /// Whether `chain` goes through the frozen jump host `bastion` exactly when `via_bastion`.
    fn routed_via_bastion(chain: Option<&ProxyChain>, via_bastion: bool, stem: &str) {
        let route = chain.map(ProxyChain::describe);
        assert_eq!(
            route
                .as_deref()
                .is_some_and(|route| route.starts_with("bastion -> ")),
            via_bastion,
            "{stem}: {route:?}"
        );
        assert_eq!(route.is_some(), via_bastion, "{stem}");
    }

    /// The targets of the frozen RDP files, with the jump host (`bastion`) one of them names.
    #[test]
    fn v1_rdp_files_connect_with_the_values_they_store() {
        use transitus_core::model::{
            ClipboardSharing, RdpChannelGate, RdpChannelSettings, RdpDriveShare, RdpMonitorChoice,
            RdpSecurity, RdpSmartCardShare,
        };
        use transitus_core::tab_title::TabTitle;

        use crate::rdp_session::{RdpKey, RdpTarget};

        let bastion = v1_session("ssh-agent-only");
        let expected =
            |n, name: &str, host: &str, port, security, credential: Option<u128>| RdpTarget {
                key: RdpKey::Saved(SessionId(fixture_id(n))),
                title: name.into(),
                host: host.into(),
                port,
                security,
                credential: credential.map(|n| CredentialRef(fixture_id(n))),
                scale_percent: None,
                connect: transitus_core::model::ConnectAttemptsSettings::RDP,
                chain: None,
                tab_title: TabTitle::default(),
                folder: None,
                action_bar: true,
                bar_position: Default::default(),
                inherited_login: None,
                gateway: None,
            };
        let cases = [
            (
                "rdp",
                RdpTarget {
                    scale_percent: Some(150),
                    // A stored 0 (reconnecting off) reads as one attempt.
                    connect: transitus_core::model::ConnectAttemptsSettings {
                        attempts: 1,
                        ..transitus_core::model::ConnectAttemptsSettings::RDP
                    },
                    ..expected(
                        9,
                        "desktop",
                        "desktop.example",
                        3390,
                        RdpSecurity::TlsOnly,
                        Some(113),
                    )
                },
                true,
                RdpChannelSettings {
                    clipboard: ClipboardSharing::ToRemote,
                    drive: Some(RdpDriveShare {
                        read_only: true,
                        ..RdpDriveShare::new("C:/share")
                    }),
                    smartcard: Some(RdpSmartCardShare {
                        reader: "Reader 0".into(),
                        sign_in_without_nla: true,
                    }),
                    ..RdpChannelSettings::default()
                },
                RdpMonitorChoice {
                    on_monitors: true,
                    left_out: ["DISPLAY2".to_owned()].into(),
                    span: true,
                },
            ),
            (
                "rdp-default",
                expected(
                    14,
                    "terminal-server",
                    "ts.example",
                    3389,
                    RdpSecurity::Nla,
                    None,
                ),
                false,
                RdpChannelSettings::default(),
                RdpMonitorChoice::default(),
            ),
            (
                "rdp-shares",
                RdpTarget {
                    scale_percent: Some(125),
                    connect: transitus_core::model::ConnectAttemptsSettings {
                        attempts: 3,
                        ..transitus_core::model::ConnectAttemptsSettings::RDP
                    },
                    ..expected(
                        15,
                        "build-host",
                        "build.example",
                        3389,
                        RdpSecurity::Nla,
                        Some(115),
                    )
                },
                false,
                RdpChannelSettings {
                    clipboard: ClipboardSharing::Off,
                    drive: Some(RdpDriveShare::new("D:/exchange")),
                    smartcard: Some(RdpSmartCardShare {
                        reader: "Reader 1".into(),
                        sign_in_without_nla: false,
                    }),
                    ..RdpChannelSettings::default()
                },
                RdpMonitorChoice::default(),
            ),
        ];
        for (stem, wanted, via_bastion, channels, monitors) in cases {
            let session = v1_session(stem);
            let target = RdpTarget::from_session(
                &session,
                &store(&[&bastion, &session]),
                &ProxyMode::System,
                false,
            )
            .expect("RDP")
            .expect("connectable");
            routed_via_bastion(target.chain.as_deref(), via_bastion, stem);
            assert_eq!(
                RdpTarget {
                    chain: None,
                    ..target
                },
                wanted,
                "{stem}"
            );
            let settings = session.protocol.rdp().expect("RDP");
            assert_eq!(settings.channels(), channels, "{stem}");
            assert_eq!(
                RdpChannelGate::default().apply(&settings.channels()),
                channels,
                "{stem}"
            );
            assert_eq!(settings.monitors, monitors, "{stem}");
        }
    }

    /// The targets of the frozen VNC files: every security preference, view only and both
    /// clipboard directions.
    #[test]
    fn v1_vnc_files_connect_with_the_values_they_store() {
        use transitus_core::model::{
            VncClipboard, VncDisplaySettings, VncScaleMode, VncSecurityPreference,
        };
        use transitus_core::tab_title::TabTitle;

        use crate::vnc::VncKey;
        use crate::vnc::connect::VncTarget;

        let bastion = v1_session("ssh-agent-only");
        let target = |n, name: &str, port, settings, credential: Option<u128>| VncTarget {
            key: VncKey::Saved(SessionId(fixture_id(n))),
            title: name.into(),
            host: format!("{name}.example"),
            port,
            settings,
            credential: credential.map(|n| CredentialRef(fixture_id(n))),
            chain: None,
            tab_title: TabTitle::default(),
            folder: None,
            action_bar: true,
            connect: transitus_core::model::ConnectAttemptsSettings::VNC,
            inherited_login: None,
        };
        let mut cases = vec![
            (
                "vnc",
                VncTarget {
                    title: "kiosk".into(),
                    host: "kiosk.example".into(),
                    ..target(
                        10,
                        "vnc",
                        5901,
                        VncDisplaySettings {
                            security: VncSecurityPreference::VeNCrypt,
                            allow_plaintext_credentials: true,
                            username: Some("viewer".into()),
                            view_only: true,
                            scale: VncScaleMode::Fit,
                            clipboard: VncClipboard::Both,
                        },
                        Some(114),
                    )
                },
                false,
            ),
            (
                "vnc-default",
                target(16, "lab-vnc", 5900, VncDisplaySettings::default(), None),
                false,
            ),
        ];
        for (n, stem, security) in [
            (17, "vnc-security-none", VncSecurityPreference::None),
            (18, "vnc-security-vncauth", VncSecurityPreference::VncAuth),
            (19, "vnc-security-tight", VncSecurityPreference::Tight),
            (20, "vnc-security-ra2", VncSecurityPreference::Ra2),
            (21, "vnc-security-ard", VncSecurityPreference::Ard),
        ] {
            let settings = VncDisplaySettings {
                security,
                scale: VncScaleMode::Actual,
                clipboard: VncClipboard::FromRemote,
                ..VncDisplaySettings::default()
            };
            cases.push((stem, target(n, stem, 5900, settings, Some(n + 100)), true));
        }
        for (stem, wanted, via_bastion) in cases {
            let session = v1_session(stem);
            let resolved = VncTarget::from_session(
                &session,
                &store(&[&bastion, &session]),
                &ProxyMode::System,
                false,
            )
            .expect("VNC")
            .expect("connectable");
            routed_via_bastion(resolved.chain.as_ref(), via_bastion, stem);
            assert_eq!(
                VncTarget {
                    chain: None,
                    ..resolved
                },
                wanted,
                "{stem}"
            );
        }
    }

    /// A hop as dialled: endpoint, credential and user name.
    type Hop = (String, u16, Option<CredentialRef>, Option<String>);

    /// Every hop, then the destination's endpoint.
    fn chain_parts(chain: &ProxyChain) -> (Vec<Hop>, (String, u16)) {
        let hops = chain
            .hops()
            .iter()
            .map(|hop| match hop {
                JumpHop::Ssh(ssh) => (ssh.host.clone(), ssh.port, ssh.credential, None),
                JumpHop::Proxy(proxy) => (
                    proxy.host.clone(),
                    proxy.port,
                    proxy.credential,
                    proxy.username.clone(),
                ),
            })
            .collect();
        let destination = chain.destination();
        (hops, (destination.host.clone(), destination.port))
    }

    /// The frozen files that connect through a jump session or a proxy dial the same hops, with
    /// the same credentials and user names, as the build that wrote them.
    #[test]
    fn v1_chains_dial_the_hops_they_store() {
        let lab = v1_session("ssh-minimal");
        let bastion = v1_session("ssh-agent-only");
        let jump = Session {
            id: SessionId(fixture_id(107)),
            ..v1_session("ssh-minimal")
        };
        let sessions = [
            "ssh-full",
            "sftp",
            "scp",
            "telnet",
            "telnet-socks",
            "ftp-explicit",
        ]
        .map(v1_session);
        let mut all: Vec<&Session> = vec![&lab, &bastion, &jump];
        all.extend(sessions.iter());
        let lookup = store(&all);
        let credential = |n| Some(CredentialRef(fixture_id(n)));
        let cases: [(&str, Vec<Hop>, (&str, u16)); 5] = [
            (
                "ssh-full",
                vec![("lab.example".into(), 22, None, None)],
                ("10.0.0.1", 2222),
            ),
            (
                "sftp",
                vec![(
                    "proxy.example".into(),
                    3128,
                    credential(110),
                    Some("bob".into()),
                )],
                ("files.example", 22),
            ),
            (
                "scp",
                vec![("socks.example".into(), 1080, None, Some("ops".into()))],
                ("router.example", 22),
            ),
            (
                "telnet",
                vec![("lab.example".into(), 22, None, None)],
                ("10.0.0.2", 2323),
            ),
            (
                "telnet-socks",
                vec![(
                    "socks.example".into(),
                    1080,
                    credential(123),
                    Some("relay".into()),
                )],
                ("10.0.0.3", 23),
            ),
        ];
        for (stem, hops, (host, port)) in cases {
            let session = &v1_session(stem);
            let chain = session_chain(session, &lookup, &ProxyMode::System, false)
                .expect("a chain")
                .expect("not direct");
            assert_eq!(chain_parts(&chain), (hops, (host.into(), port)), "{stem}");
            assert_eq!(
                network_destination(session),
                Some((host.to_owned(), port)),
                "{stem}"
            );
            let locked = session_chain(session, &lookup, &ProxyMode::System, true).expect("chain");
            assert!(locked.is_none(), "{stem}: a locked proxy drops the own hop");
        }

        let ftp = &sessions[5];
        assert_eq!(
            session_chain(ftp, &lookup, &ProxyMode::System, false).expect("chain"),
            None
        );
        assert_eq!(
            network_destination(ftp),
            Some(("files.example".to_owned(), 2121))
        );
        let Target::Ftp(target) = &v1_spec("ftp-explicit").target else {
            panic!("ftp");
        };
        assert_eq!(
            (target.config.host.as_str(), target.config.dial_port()),
            ("files.example", 2121)
        );
    }

    #[test]
    fn a_locked_proxy_gives_a_jump_session_only_the_app_wide_hop() {
        let bastion = v1_session("ssh-agent-only");
        let rdp = v1_session("rdp");
        let telnet = v1_session("telnet-socks");
        let app_proxy = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Http,
            host: "proxy.corp".into(),
            port: 8080,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        });
        let lookup = store(&[&bastion, &rdp, &telnet]);
        for (session, destination) in [
            (&rdp, ("desktop.example".to_owned(), 3390)),
            (&telnet, ("10.0.0.3".to_owned(), 23)),
        ] {
            let chain = session_chain(session, &lookup, &app_proxy, true)
                .expect("chain")
                .expect("through the app proxy");
            assert_eq!(
                chain_parts(&chain),
                (
                    vec![("proxy.corp".to_owned(), 8080, None, None)],
                    destination
                ),
                "{}",
                session.name
            );
        }
    }

    #[test]
    fn a_jump_host_becomes_a_chain() {
        let jump = ssh_session("bastion", None);
        let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));

        let spec = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &store(&[&jump, &target]),
            &ProxyMode::System,
            false,
        )
        .unwrap();

        assert_eq!(spec.route().as_deref(), Some("bastion -> inner"));
        assert_eq!(
            spec.connect_timeout(),
            None,
            "every hop has budgets of its own"
        );
    }

    #[test]
    fn a_locked_proxy_connects_without_the_jump_host_of_the_session() {
        let jump = ssh_session("bastion", None);
        let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));
        let sessions = store(&[&jump, &target]);

        let locked = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &sessions,
            &ProxyMode::System,
            true,
        )
        .unwrap();
        let open = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &sessions,
            &ProxyMode::System,
            false,
        )
        .unwrap();

        assert_eq!(locked.route(), None);
        assert_eq!(open.route().as_deref(), Some("bastion -> inner"));
    }

    #[test]
    fn a_locked_proxy_keeps_only_the_app_wide_proxy() {
        let jump = ssh_session("bastion", None);
        let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));
        let sessions = store(&[&jump, &target]);
        let app_proxy = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "socks.corp".into(),
            port: 1080,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        });

        let locked = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &sessions,
            &app_proxy,
            true,
        )
        .unwrap();
        let open = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &sessions,
            &app_proxy,
            false,
        )
        .unwrap();

        let route = locked.route().expect("through the app proxy");
        assert!(
            route.contains("socks.corp") && !route.contains("bastion"),
            "{route}"
        );
        assert!(open.route().expect("chain").contains("bastion"));
    }

    #[test]
    fn a_quick_connect_dials_the_app_wide_socks_version_and_user_id() {
        let app_proxy = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "socks.corp".into(),
            port: 1080,
            credential: None,
            username: Some("svc".into()),
            socks_version: SocksVersion::V4a,
        });

        let chain = quick_chain("db.corp", 22, &app_proxy)
            .unwrap()
            .expect("through the app proxy");

        let [JumpHop::Proxy(hop)] = chain.hops() else {
            panic!("one proxy hop expected: {:?}", chain.hops());
        };
        assert_eq!(hop.protocol, transitus_ssh::proxy::ProxyProtocol::Socks4a);
        assert_eq!(hop.username.as_deref(), Some("svc"));
    }

    #[test]
    fn a_locked_proxy_hands_out_the_session_with_an_explicit_direct_hop() {
        let jump = ssh_session("bastion", None);
        let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));
        let sessions = store(&[&jump, &target]);
        let lookup = WithoutOwnProxy {
            inner: &sessions,
            target: target.id,
        };

        let handed = lookup.session(target.id).expect("read").expect("found");
        assert_eq!(
            handed.protocol.proxy_unit().cloned(),
            Some(Some(ProxyChoice::Direct))
        );
        assert_eq!(handed.protocol.proxy(), None);
        let other = lookup.session(jump.id).expect("read").expect("found");
        assert_eq!(other, jump, "only the target loses its hop");
    }

    #[test]
    fn a_locked_proxy_also_ignores_the_jump_host_stored_for_a_telnet_session() {
        let jump = ssh_session("bastion", None);
        let mut target = ssh_session("switch", None);
        target.protocol = ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "switch.lan".into(),
            port: Some(23),
            terminal_type: Some("xterm".into()),
            credential: None,
            proxy: Some(ProxyRef::Session(jump.id).into()),
            allow_cleartext_credential: None,
        });
        let sessions = store(&[&jump, &target]);

        let locked = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &sessions,
            &ProxyMode::System,
            true,
        )
        .unwrap();
        let open = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &sessions,
            &ProxyMode::System,
            false,
        )
        .unwrap();

        assert_eq!(locked.route(), None);
        assert!(open.route().is_some());
        assert_eq!(locked.connect_timeout(), Some(Duration::from_secs(5)));
        assert_eq!(open.connect_timeout(), None);
        assert_eq!(
            open.connect_attempts(),
            Some(ConnectAttemptsSettings::TELNET),
            "a chain still makes its attempts"
        );
    }

    #[test]
    fn a_chain_cycle_is_refused_before_connecting() {
        let mut a = ssh_session("a", None);
        let b = ssh_session("b", Some(ProxyRef::Session(a.id)));
        if let ProtocolConfig::Ssh(ssh) = &mut a.protocol {
            ssh.proxy = Some(ProxyRef::Session(b.id).into());
        }

        let error = ConnectSpec::from_session(
            &a,
            &crate::session::spec::no_profiles(),
            &store(&[&a, &b]),
            &ProxyMode::System,
            false,
        )
        .expect_err("cycle");

        assert!(matches!(error, SpecError::Chain(text) if text.contains("cycle")));
    }

    fn serial_config(port: &str) -> ProtocolConfig {
        ProtocolConfig::Serial(SerialSessionConfig {
            port: port.into(),
            baud_rate: Some(9600),
            data_bits: Some(DataBits::Eight),
            parity: Some(Parity::None),
            stop_bits: Some(StopBits::One),
            flow_control: Some(FlowControl::None),
            credential: None,
        })
    }

    /// `session` saved in a new data directory, and its resolver.
    fn saved_in_store(session: &Session) -> (tempfile::TempDir, SavedResolver) {
        let dir = tempfile::tempdir().expect("tempdir");
        TypedStore::<Session>::open(dir.path(), SESSION_BACKUPS)
            .expect("store")
            .save(session)
            .expect("save");
        let resolver = SavedResolver::for_key(Some(dir.path()), &session.id.0.to_string())
            .expect("a saved key");
        (dir, resolver)
    }

    #[test]
    fn the_resolver_reads_only_saved_keys_with_a_data_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let quick = SessionKey::Quick(QuickConnect {
            protocol: QuickProtocol::Telnet,
            username: None,
            host: "switch".into(),
            port: 23,
            port_typed: true,
        });
        let saved = SessionKey::Saved(SessionId::random()).to_string();

        assert_eq!(
            SavedResolver::for_key(Some(dir.path()), &quick.to_string()),
            None
        );
        assert_eq!(SavedResolver::for_key(None, &saved), None);
        assert!(SavedResolver::for_key(Some(dir.path()), &saved).is_some());
    }

    #[test]
    fn the_resolver_reads_the_session_as_it_is_stored_now() {
        let mut session = ssh_session("console", None);
        session.protocol = serial_config("COM3");
        let (dir, resolver) = saved_in_store(&session);

        session.protocol = serial_config("COM7");
        TypedStore::<Session>::open(dir.path(), SESSION_BACKUPS)
            .expect("store")
            .save(&session)
            .expect("edit");

        let saved = resolver.read().expect("readable");
        assert_eq!(saved.session, session);
        assert_eq!(
            saved.serial().map(|serial| serial.port.as_str()),
            Ok("COM7")
        );
    }

    #[test]
    fn the_resolver_says_why_a_session_cannot_be_reconnected() {
        let mut session = ssh_session("console", None);
        session.protocol = serial_config("COM3");
        let (dir, resolver) = saved_in_store(&session);
        let store = TypedStore::<Session>::open(dir.path(), SESSION_BACKUPS).expect("store");

        session.protocol = serial_config("  ");
        store.save(&session).expect("no port");
        assert_eq!(
            resolver.read().expect("readable").serial().err(),
            Some(SavedStop::Invalid(
                crate::strings::SAVED_STOP_NO_SERIAL_PORT
            ))
        );

        session.protocol = ssh_session("console", None).protocol;
        store.save(&session).expect("retyped");
        assert_eq!(
            resolver.read().expect("readable").serial().err(),
            Some(SavedStop::ProtocolChanged("SSH"))
        );

        store.delete(session.id).expect("delete");
        assert_eq!(resolver.read().err(), Some(SavedStop::Gone));
    }

    #[test]
    fn an_unreadable_session_file_is_a_reason_of_its_own() {
        let mut session = ssh_session("console", None);
        session.protocol = serial_config("COM3");
        let (dir, resolver) = saved_in_store(&session);
        let name = format!("{}.toml", session.id.0);
        let file = walkdir(dir.path())
            .into_iter()
            .find(|path| path.file_name().is_some_and(|file| file == name.as_str()))
            .expect("the session's file");
        for backup in walkdir(dir.path()) {
            if backup != file {
                std::fs::remove_file(backup).expect("no backups");
            }
        }
        std::fs::write(&file, "not = [toml").expect("corrupt");

        assert!(matches!(
            resolver.read().err(),
            Some(SavedStop::Unreadable(_))
        ));
        assert!(
            SavedSession::found(dir.path(), session.id).is_none(),
            "the readers that fall back see nothing"
        );
    }

    /// Every file under `dir`.
    fn walkdir(dir: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(walkdir(&path));
            } else {
                files.push(path);
            }
        }
        files
    }

    #[test]
    fn a_local_shell_session_is_a_shell_without_network_login_or_limits() {
        let mut shell = ssh_session("shell", None);
        shell.protocol = ProtocolConfig::LocalShell(Default::default());
        let spec = ConnectSpec::from_session(
            &shell,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .unwrap();

        assert_eq!(spec.target, Target::LocalShell);
        assert_eq!(spec.protocol(), Protocol::LocalShell);
        assert_eq!(spec.endpoint(), "localhost");
        assert!(!spec.needs_username());
        assert_eq!(spec.username(), None);
        assert_eq!(spec.credential(), None);
        assert_eq!(spec.route(), None);
        assert_eq!(spec.host_port(), None);
        assert_eq!(spec.connect_timeout(), None);
        assert_eq!(spec.connect_attempts(), None);
        let context = spec.title_context();
        assert_eq!(context.protocol, "local");
        assert_eq!(context.host.as_deref(), Some("localhost"));
        assert_eq!(context.port, None);
        assert_eq!(
            context.user,
            Some(default_username()).filter(|n| !n.is_empty())
        );
        assert_eq!(spec.with_username("ignored").username(), None);
    }

    #[test]
    fn only_the_administrator_switch_stops_a_local_shell() {
        let mut shell = ssh_session("shell", None);
        shell.protocol = ProtocolConfig::LocalShell(Default::default());
        let spec = ConnectSpec::from_session(
            &shell,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .unwrap();
        let (mut effective, _) = transitus_core::settings::resolve_settings(
            &transitus_core::settings::AdminPolicy::default(),
            None,
            &transitus_core::settings::UserSettings::default(),
        );
        assert_eq!(spec.allowed_by(&effective), Ok(()));
        effective.local_shells_allowed = false;
        assert_eq!(spec.allowed_by(&effective), Err(SpecError::LocalShellsOff));

        let ssh = ConnectSpec::from_session(
            &ssh_session("web", None),
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .unwrap();
        assert_eq!(ssh.allowed_by(&effective), Ok(()));
    }

    #[test]
    fn serial_and_telnet_sessions_resolve_and_remote_desktops_are_not_supported_yet() {
        let mut serial = ssh_session("console", None);
        serial.protocol = ProtocolConfig::Serial(SerialSessionConfig {
            port: "COM3".into(),
            baud_rate: Some(9600),
            data_bits: Some(DataBits::Eight),
            parity: Some(Parity::None),
            stop_bits: Some(StopBits::One),
            flow_control: Some(FlowControl::None),
            credential: None,
        });
        let spec = ConnectSpec::from_session(
            &serial,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .unwrap();
        assert_eq!(spec.protocol(), Protocol::Serial);
        assert!(!spec.needs_username());
        assert_eq!(spec.endpoint(), "COM3");

        let quick = QuickConnect {
            protocol: QuickProtocol::Telnet,
            username: None,
            host: "2001:db8::1".into(),
            port: 23,
            port_typed: true,
        };
        let spec = ConnectSpec::quick(
            &quick,
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .unwrap();
        assert_eq!(spec.endpoint(), "[2001:db8::1]:23");
        assert!(!spec.needs_username());

        let ssh = QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: Some("alice".into()),
            host: "db.example".into(),
            port: 2222,
            port_typed: true,
        };
        let spec = ConnectSpec::quick(
            &ssh,
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .unwrap();
        assert!(!spec.needs_username(), "the typed user logs in, no prompt");
        assert_eq!(spec.username(), Some("alice"));
        assert_eq!(spec.title, "alice@db.example:2222");
        let without = ConnectSpec::quick(
            &QuickConnect {
                username: None,
                ..ssh.clone()
            },
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .unwrap();
        assert!(without.needs_username());
        assert_ne!(
            spec.key.to_string(),
            without.key.to_string(),
            "names remembered by key stay apart per user"
        );

        let rdp = QuickConnect {
            protocol: QuickProtocol::Rdp,
            ..quick
        };
        assert_eq!(
            ConnectSpec::quick(
                &rdp,
                &crate::session::spec::no_profiles(),
                &ProxyMode::System
            ),
            Err(SpecError::Unsupported("RDP"))
        );
    }

    #[test]
    fn sftp_scp_and_ftp_sessions_open_files() {
        let ssh = ssh_session("files", None);
        let config = ssh.protocol.ssh().expect("ssh settings").clone();
        for (protocol, files, title) in [
            (
                ProtocolConfig::Sftp(config.clone()),
                FileProtocol::Sftp,
                "sftp",
            ),
            (
                ProtocolConfig::Scp(config.clone()),
                FileProtocol::Scp,
                "scp",
            ),
        ] {
            let session = Session {
                protocol,
                ..ssh.clone()
            };
            let spec = ConnectSpec::from_session(
                &session,
                &crate::session::spec::no_profiles(),
                &store(&[]),
                &ProxyMode::System,
                false,
            )
            .expect("a file session connects over SSH");
            assert_eq!(spec.files, Some(files));
            assert!(matches!(&spec.target, Target::Ssh(target) if target.host == config.host));
            assert_eq!(spec.title_context().protocol, title);
        }
        let plain = ConnectSpec::from_session(
            &ssh,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .expect("ssh");
        assert_eq!(plain.files, None, "an SSH session stays a terminal");

        let ftp = |security| {
            ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
                host: "ftp.example".into(),
                security: Some(security),
                ..Default::default()
            })
        };
        for (security, title) in [
            (FtpSecurity::Plain, "ftp"),
            (FtpSecurity::ImplicitTls, "ftps"),
        ] {
            let session = Session {
                protocol: ftp(security),
                ..ssh.clone()
            };
            let spec = ConnectSpec::from_session(
                &session,
                &crate::session::spec::no_profiles(),
                &store(&[]),
                &ProxyMode::System,
                false,
            )
            .expect("an FTP session opens files");
            assert_eq!(spec.files, Some(FileProtocol::Ftp));
            assert!(
                matches!(&spec.target, Target::Ftp(ftp) if ftp.config.settings().security == security && ftp.chain.is_none())
            );
            assert!(!spec.needs_username(), "FTP falls back to anonymous");
            assert_eq!(spec.title_context().protocol, title);
            assert_eq!(spec.endpoint(), "ftp.example:21");
            assert_eq!(spec.with_username("ops").endpoint(), "ops@ftp.example:21");
        }
        let sftp = QuickConnect {
            protocol: QuickProtocol::Sftp,
            username: Some("ops".into()),
            host: "files.example".into(),
            port: QuickProtocol::Sftp.default_port(),
            port_typed: true,
        };
        let spec = ConnectSpec::quick(
            &sftp,
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .expect("quick sftp");
        assert_eq!(spec.files, Some(FileProtocol::Sftp));
        assert_eq!(spec.username(), Some("ops"));
        let ftp = QuickConnect {
            protocol: QuickProtocol::Ftp,
            port: QuickProtocol::Ftp.default_port(),
            port_typed: true,
            ..sftp.clone()
        };
        let spec = ConnectSpec::quick(
            &ftp,
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .expect("quick ftp");
        assert_eq!(spec.files, Some(FileProtocol::Ftp));
        let Target::Ftp(target) = &spec.target else {
            panic!("an FTP target");
        };
        assert_eq!(
            target.config.security,
            Some(FtpSecurity::ExplicitTls),
            "a quick connect never signs in unencrypted"
        );
        assert_eq!(target.config.username.as_deref(), Some("ops"));
        assert_eq!(
            (target.config.host.as_str(), target.config.dial_port()),
            ("files.example", 21)
        );
        for quick in [sftp, ftp] {
            let key = SessionKey::Quick(quick);
            assert_eq!(key.to_string().parse::<SessionKey>(), Ok(key));
        }
    }

    #[test]
    fn a_stored_empty_user_name_shows_no_user() {
        let open = |session: &Session| {
            ConnectSpec::from_session(
                session,
                &crate::session::spec::no_profiles(),
                &store(&[]),
                &ProxyMode::System,
                false,
            )
            .expect("opens")
        };
        let ssh = ssh_session("a", None);
        let ftp = Session {
            protocol: ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
                host: "ftp.example".into(),
                username: Some(String::new()),
                ..Default::default()
            }),
            ..ssh.clone()
        };
        let spec = open(&ftp);
        assert_eq!(spec.endpoint(), "ftp.example:21");
        assert_eq!(spec.title_context().user, None);
        let spec = spec.with_username("ops");
        assert_eq!(spec.endpoint(), "ops@ftp.example:21");
        assert_eq!(spec.title_context().user.as_deref(), Some("ops"));

        let blank = open(&ssh).with_username("");
        assert!(!blank.endpoint().contains('@'), "{}", blank.endpoint());
        assert_eq!(blank.title_context().user, None);
        let named = open(&ssh).with_username("ops");
        assert_eq!(named.endpoint(), format!("ops@{}", blank.endpoint()));

        let quick = QuickConnect {
            protocol: QuickProtocol::Ftp,
            username: Some(String::new()),
            host: "files.example".into(),
            port: QuickProtocol::Ftp.default_port(),
            port_typed: true,
        };
        let spec = ConnectSpec::quick(
            &quick,
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .expect("quick ftp");
        assert_eq!(spec.endpoint(), "files.example:21");
        assert_eq!(spec.title_context().user, None);
    }

    #[test]
    fn an_sftp_session_is_a_jump_host_for_an_ssh_session() {
        let jump = ssh_session("files", None);
        let jump = Session {
            protocol: ProtocolConfig::Sftp(jump.protocol.ssh().expect("ssh").clone()),
            ..jump
        };
        let target = ssh_session("t", Some(ProxyRef::Session(jump.id)));

        let spec = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &store(&[&jump, &target]),
            &ProxyMode::System,
            false,
        )
        .expect("connects through the SFTP session");

        assert_eq!(spec.route().as_deref(), Some("files -> t"));
    }

    #[test]
    fn the_app_proxy_applies_to_quick_connects() {
        let quick = QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: None,
            host: "h".into(),
            port: 22,
            port_typed: true,
        };
        let proxy = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "proxy".into(),
            port: 1080,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        });

        let spec =
            ConnectSpec::quick(&quick, &crate::session::spec::no_profiles(), &proxy).unwrap();

        assert!(
            spec.route()
                .is_some_and(|route| route.contains("proxy:1080"))
        );
    }

    #[test]
    fn a_quick_local_shell_has_no_route_even_through_the_app_proxy() {
        let proxy = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "proxy".into(),
            port: 1080,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        });
        let spec = ConnectSpec::quick(
            &QuickConnect::local_shell(),
            &crate::session::spec::no_profiles(),
            &proxy,
        )
        .unwrap();

        assert_eq!(spec.target, Target::LocalShell);
        assert_eq!(spec.title, "localhost");
        assert_eq!(spec.route(), None);
        assert_eq!(spec.key.to_string(), "quick:local:localhost");
    }

    #[test]
    fn the_local_shell_key_reads_back_and_refuses_other_targets() {
        let key = SessionKey::Quick(QuickConnect::local_shell());
        assert_eq!(key.to_string(), "quick:local:localhost");
        assert_eq!("quick:local:localhost".parse::<SessionKey>(), Ok(key));
        for bad in [
            "quick:local",
            "quick:local:",
            "quick:local:db",
            "quick:local:localhost:22",
        ] {
            assert!(bad.parse::<SessionKey>().is_err(), "{bad}");
        }
    }

    #[test]
    fn session_keys_round_trip() {
        let id = SessionId::random();
        for key in [
            SessionKey::Saved(id),
            SessionKey::Quick(QuickConnect {
                protocol: QuickProtocol::Ssh,
                username: None,
                host: "fe80::1".into(),
                port: 2222,
                port_typed: true,
            }),
            SessionKey::Quick(QuickConnect {
                protocol: QuickProtocol::Telnet,
                username: None,
                host: "router".into(),
                port: 23,
                port_typed: true,
            }),
            SessionKey::Quick(QuickConnect {
                protocol: QuickProtocol::Ssh,
                username: Some("alice".into()),
                host: "fe80::1".into(),
                port: 22,
                port_typed: true,
            }),
        ] {
            assert_eq!(key.to_string().parse::<SessionKey>(), Ok(key));
        }
        assert_eq!(
            SessionKey::Quick(QuickConnect {
                protocol: QuickProtocol::Ssh,
                username: Some("alice".into()),
                host: "db".into(),
                port: 22,
                port_typed: true,
            })
            .to_string(),
            "quick:ssh:alice@db:22"
        );
        assert_eq!(
            "quick:ssh:db:22".parse::<SessionKey>(),
            Ok(SessionKey::Quick(QuickConnect {
                protocol: QuickProtocol::Ssh,
                username: None,
                host: "db".into(),
                port: 22,
                port_typed: true,
            })),
            "a key saved before users were accepted"
        );
        for bad in [
            "",
            "s1",
            "quick:ssh:host",
            "quick:gopher:h:1",
            "quick:ssh::22",
            "quick:ssh:h:0",
            "quick:ssh:@h:22",
            "quick:ssh:a b@h:22",
        ] {
            assert!(bad.parse::<SessionKey>().is_err(), "{bad}");
        }
    }

    /// The "System" proxy mode, with the operating system's settings injected.
    mod system_proxy {
        use transitus_core::model::{ProfileProtocol, RdpSessionConfig, VncSessionConfig};

        use super::*;
        use crate::rdp_session::RdpTarget;
        use crate::remote_profiles::QuickProfile;
        use crate::vnc::connect::VncTarget;

        use super::super::test_proxy::Injected;

        fn os(vars: &[(&str, &str)]) -> Injected {
            let vars: HashMap<String, String> = vars
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            Injected::new(SystemProxy::from_env(|name| vars.get(name).cloned()))
        }

        fn quick(protocol: QuickProtocol, host: &str, port: u16) -> QuickConnect {
            QuickConnect {
                protocol,
                username: None,
                host: host.into(),
                port,
                port_typed: true,
            }
        }

        fn with_protocol(name: &str, protocol: ProtocolConfig) -> Session {
            Session {
                protocol,
                ..ssh_session(name, None)
            }
        }

        fn rdp_session(host: &str) -> Session {
            with_protocol(
                "desk",
                ProtocolConfig::Rdp(RdpSessionConfig {
                    host: host.into(),
                    port: Some(3389),
                    display: Default::default(),
                    credential: None,
                    proxy: None,
                    security: Some(Default::default()),
                    connect_timeout_secs: None,
                    connect_attempts: Some(3),
                    channels: Default::default(),
                    action_bar: None,
                    action_bar_position: None,
                    gateway: None,
                }),
            )
        }

        fn vnc_session(host: &str) -> Session {
            with_protocol(
                "kvm",
                ProtocolConfig::Vnc(VncSessionConfig {
                    connect_timeout_secs: None,
                    connect_attempts: None,
                    host: host.into(),
                    port: Some(5901),
                    display: Default::default(),
                    credential: None,
                    proxy: None,
                    action_bar: None,
                    allow_cleartext_credential: None,
                }),
            )
        }

        fn quick_route(protocol: QuickProtocol, host: &str, port: u16) -> Option<String> {
            ConnectSpec::quick(
                &quick(protocol, host, port),
                &crate::session::spec::no_profiles(),
                &ProxyMode::System,
            )
            .unwrap()
            .route()
        }

        /// The status bar line of a quick SSH connect to `db.example:22` under `mode`.
        fn status_line(mode: &ProxyMode) -> String {
            use crate::session::connect::ConnectionState;
            use crate::session::status_bar::SessionStatus;

            let spec = ConnectSpec::quick(
                &quick(QuickProtocol::Ssh, "db.example", 22),
                &crate::session::spec::no_profiles(),
                mode,
            )
            .unwrap();
            let mut status = SessionStatus::new(Protocol::Ssh, spec.endpoint());
            status.set_route(spec.route());
            status.summary(&ConnectionState::Connected)
        }

        #[test]
        fn the_status_bar_names_a_system_proxy_a_custom_proxy_and_nothing_for_a_direct_connect() {
            let custom = ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Socks,
                host: "gate.corp".into(),
                port: 1080,
                credential: None,
                username: None,
                socks_version: SocksVersion::V5,
            });
            {
                let _os = os(&[("ALL_PROXY", "http://proxy.corp:3128")]);

                let system = status_line(&ProxyMode::System);
                assert!(
                    system.contains("via system proxy proxy.corp:3128"),
                    "{system}"
                );
                let own = status_line(&custom);
                assert!(own.contains("via proxy gate.corp:1080"), "{own}");
                assert!(!own.contains("system"), "{own}");
            }
            let _os = os(&[]);

            let direct = status_line(&ProxyMode::System);
            assert!(
                !direct.contains("via") && !direct.contains("proxy"),
                "{direct}"
            );
        }

        #[test]
        fn a_terminal_quick_connect_goes_through_the_http_proxy_of_the_system() {
            let _os = os(&[("HTTPS_PROXY", "http://proxy.corp:3128")]);

            let route = quick_route(QuickProtocol::Ssh, "db.example", 22).expect("proxied");

            assert_eq!(
                route,
                "system proxy proxy.corp:3128 (HTTP CONNECT) -> db.example:22"
            );
        }

        #[test]
        fn a_socks_proxy_of_the_system_is_used_as_socks() {
            let _os = os(&[("ALL_PROXY", "socks5h://gate.corp:1080")]);

            let route = quick_route(QuickProtocol::Telnet, "switch.example", 23).unwrap();

            assert!(
                route.starts_with("system proxy gate.corp:1080 (SOCKS5)"),
                "{route}"
            );
        }

        #[test]
        fn a_bypassed_host_and_loopback_connect_directly() {
            let _os = os(&[
                ("HTTPS_PROXY", "proxy.corp:3128"),
                ("NO_PROXY", ".internal.example,10.0.0.0/8"),
            ]);

            assert_eq!(
                quick_route(QuickProtocol::Ssh, "db.internal.example", 22),
                None
            );
            assert_eq!(quick_route(QuickProtocol::Ssh, "10.9.9.9", 22), None);
            assert_eq!(quick_route(QuickProtocol::Ssh, "localhost", 22), None);
            assert_eq!(quick_route(QuickProtocol::Ssh, "127.0.0.1", 22), None);
            assert_eq!(quick_route(QuickProtocol::Ssh, "::1", 22), None);
            assert!(quick_route(QuickProtocol::Ssh, "db.public.example", 22).is_some());
        }

        #[test]
        fn no_system_proxy_is_a_direct_connection() {
            let _os = os(&[]);

            assert_eq!(quick_route(QuickProtocol::Ssh, "db.example", 22), None);
            let session = ssh_session("core", None);
            let spec = ConnectSpec::from_session(
                &session,
                &crate::session::spec::no_profiles(),
                &store(&[&session]),
                &ProxyMode::System,
                false,
            )
            .unwrap();
            assert_eq!(spec.route(), None);
        }

        #[test]
        fn a_saved_terminal_session_follows_the_system_proxy() {
            let _os = os(&[("http_proxy", "proxy.corp:8080")]);
            let session = ssh_session("core", None);

            let spec = ConnectSpec::from_session(
                &session,
                &crate::session::spec::no_profiles(),
                &store(&[&session]),
                &ProxyMode::System,
                false,
            )
            .unwrap();

            assert_eq!(
                spec.route().as_deref(),
                Some("system proxy proxy.corp:8080 (HTTP CONNECT) -> core")
            );
        }

        #[test]
        fn the_system_proxy_is_dialled_first_and_checked_against_the_first_hop() {
            let jump = ssh_session("bastion", None);
            let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));
            let sessions = store(&[&jump, &target]);
            let route = |no_proxy: &str| {
                let _os = os(&[("ALL_PROXY", "proxy.corp:3128"), ("NO_PROXY", no_proxy)]);
                ConnectSpec::from_session(
                    &target,
                    &crate::session::spec::no_profiles(),
                    &sessions,
                    &ProxyMode::System,
                    false,
                )
                .unwrap()
                .route()
                .unwrap()
            };

            assert!(
                route("").starts_with("system proxy proxy.corp:3128 (HTTP CONNECT) -> bastion")
            );
            // The jump host is on the bypass list; the final target alone being so is not enough.
            assert_eq!(route("bastion.lan"), "bastion -> inner");
            assert!(route("inner.lan").starts_with("system proxy proxy.corp:3128"));
        }

        #[test]
        fn a_session_that_starts_with_its_own_proxy_gets_no_second_one() {
            let _os = os(&[("ALL_PROXY", "proxy.corp:3128")]);
            let mut session = ssh_session("core", None);
            if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
                ssh.proxy = Some(
                    ProxyRef::Http {
                        host: "own.corp".into(),
                        port: 8080,
                        credential: None,
                        username: None,
                    }
                    .into(),
                );
            }

            let route = ConnectSpec::from_session(
                &session,
                &crate::session::spec::no_profiles(),
                &store(&[&session]),
                &ProxyMode::System,
                false,
            )
            .unwrap()
            .route()
            .unwrap();

            assert!(
                route.starts_with("own.corp:8080") && !route.contains("proxy.corp"),
                "{route}"
            );
        }

        #[test]
        fn a_custom_proxy_ignores_the_system_and_proxies_even_loopback() {
            let _os = os(&[("ALL_PROXY", "system.corp:3128"), ("NO_PROXY", "*")]);
            let custom = ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Socks,
                host: "custom.corp".into(),
                port: 1080,
                credential: None,
                username: None,
                socks_version: SocksVersion::V5,
            });

            for host in ["db.example", "localhost"] {
                let spec = ConnectSpec::quick(
                    &quick(QuickProtocol::Ssh, host, 22),
                    &crate::session::spec::no_profiles(),
                    &custom,
                )
                .unwrap();
                let route = spec.route().unwrap();
                assert!(
                    route.starts_with("proxy custom.corp:1080") && !route.contains("system.corp"),
                    "{route}"
                );
            }
        }

        #[test]
        fn a_policy_locked_to_system_applies_discovery_and_drops_the_session_jump_host() {
            let _os = os(&[("ALL_PROXY", "proxy.corp:3128")]);
            let jump = ssh_session("bastion", None);
            let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));

            let locked = ConnectSpec::from_session(
                &target,
                &crate::session::spec::no_profiles(),
                &store(&[&jump, &target]),
                &ProxyMode::System,
                true,
            )
            .unwrap();

            assert_eq!(
                locked.route().as_deref(),
                Some("system proxy proxy.corp:3128 (HTTP CONNECT) -> inner")
            );
        }

        #[test]
        fn rdp_targets_follow_the_system_proxy() {
            let _os = os(&[
                ("HTTPS_PROXY", "proxy.corp:3128"),
                ("NO_PROXY", "lan.example"),
            ]);
            let chain = |target: Option<Result<RdpTarget, String>>| {
                target.expect("an RDP target").expect("connectable").chain
            };
            let session = rdp_session("win.example");
            let only = store(&[&session]);

            let saved = chain(RdpTarget::from_session(
                &session,
                &only,
                &ProxyMode::System,
                false,
            ));
            let quick_rdp = chain(RdpTarget::quick(
                &quick(QuickProtocol::Rdp, "win.example", 3389),
                &QuickProfile::builtin(ProfileProtocol::Rdp),
                &ProxyMode::System,
            ));
            let bypassed = chain(RdpTarget::quick(
                &quick(QuickProtocol::Rdp, "pc.lan.example", 3389),
                &QuickProfile::builtin(ProfileProtocol::Rdp),
                &ProxyMode::System,
            ));
            let loopback = chain(RdpTarget::quick(
                &quick(QuickProtocol::Rdp, "127.0.0.1", 3389),
                &QuickProfile::builtin(ProfileProtocol::Rdp),
                &ProxyMode::System,
            ));

            assert_eq!(
                saved.expect("through the proxy").describe(),
                "system proxy proxy.corp:3128 (HTTP CONNECT) -> desk"
            );
            assert_eq!(
                quick_rdp.expect("through the proxy").describe(),
                "system proxy proxy.corp:3128 (HTTP CONNECT) -> win.example:3389"
            );
            assert!(bypassed.is_none());
            assert!(loopback.is_none());
        }

        #[test]
        fn vnc_targets_follow_the_system_proxy() {
            let _os = os(&[("SOCKS_PROXY", "socks.corp"), ("NO_PROXY", "lan.example")]);
            let chain = |target: Option<Result<VncTarget, String>>| {
                target.expect("a VNC target").expect("connectable").chain
            };
            let session = vnc_session("kvm.example");
            let only = store(&[&session]);

            let saved = chain(VncTarget::from_session(
                &session,
                &only,
                &ProxyMode::System,
                false,
            ));
            let quick_vnc = chain(VncTarget::quick(
                &quick(QuickProtocol::Vnc, "kvm.example", 5900),
                &QuickProfile::builtin(ProfileProtocol::Vnc),
                &ProxyMode::System,
            ));
            let bypassed = chain(VncTarget::quick(
                &quick(QuickProtocol::Vnc, "kvm.lan.example", 5900),
                &QuickProfile::builtin(ProfileProtocol::Vnc),
                &ProxyMode::System,
            ));
            let loopback = chain(VncTarget::quick(
                &quick(QuickProtocol::Vnc, "localhost", 5900),
                &QuickProfile::builtin(ProfileProtocol::Vnc),
                &ProxyMode::System,
            ));

            assert_eq!(
                saved.expect("through the proxy").describe(),
                "system proxy socks.corp:1080 (SOCKS5) -> kvm"
            );
            assert_eq!(
                quick_vnc.expect("through the proxy").describe(),
                "system proxy socks.corp:1080 (SOCKS5) -> kvm.example:5900"
            );
            assert!(bypassed.is_none());
            assert!(loopback.is_none());
        }

        #[test]
        fn nothing_configured_leaves_remote_desktops_direct() {
            let _os = os(&[]);

            let rdp = RdpTarget::quick(
                &quick(QuickProtocol::Rdp, "win.example", 3389),
                &QuickProfile::builtin(ProfileProtocol::Rdp),
                &ProxyMode::System,
            )
            .unwrap()
            .unwrap();
            let vnc = VncTarget::quick(
                &quick(QuickProtocol::Vnc, "kvm.example", 5900),
                &QuickProfile::builtin(ProfileProtocol::Vnc),
                &ProxyMode::System,
            )
            .unwrap()
            .unwrap();

            assert!(rdp.chain.is_none() && vnc.chain.is_none());
        }

        #[test]
        fn the_injected_proxy_is_dropped_with_its_guard() {
            drop(os(&[("ALL_PROXY", "proxy.corp:3128")]));

            assert_eq!(quick_route(QuickProtocol::Ssh, "db.example", 22), None);
        }
    }

    mod saved_from_quick {
        use super::*;

        fn address(protocol: &ProtocolConfig) -> (&str, Option<u16>) {
            match protocol {
                ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) => (&c.host, c.port),
                ProtocolConfig::Telnet(c) => (&c.host, c.port),
                ProtocolConfig::Ftp(c) => (&c.host, c.port),
                ProtocolConfig::Rdp(c) => (&c.host, c.port),
                ProtocolConfig::Vnc(c) => (&c.host, c.port),
                other => panic!("unexpected {other:?}"),
            }
        }

        fn quick(protocol: QuickProtocol, port: u16) -> QuickConnect {
            QuickConnect {
                protocol,
                username: Some("ops".into()),
                host: "box.example".into(),
                port,
                port_typed: true,
            }
        }

        #[test]
        fn terminal_and_file_protocols_carry_address_user_and_no_credential() {
            for protocol in [
                QuickProtocol::Ssh,
                QuickProtocol::Sftp,
                QuickProtocol::Telnet,
                QuickProtocol::Ftp,
            ] {
                let request = quick(protocol, 2222);
                let session = request.to_saved_session().expect("saved session");

                assert_eq!(session.name, "ops@box.example:2222");
                assert_eq!(session.folder, None);
                assert_eq!(
                    address(&session.protocol),
                    ("box.example", Some(2222)),
                    "{protocol:?}"
                );
                assert_eq!(
                    *session.protocol.credential_unit(),
                    Some(CredentialChoice::None)
                );
                assert_eq!(session.protocol_profile, None);
                assert_eq!(session.terminal, TerminalSettings::default());
                match &session.protocol {
                    ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) => {
                        assert_eq!(c.username.as_deref(), Some("ops"));
                        assert!(
                            c.auth_method.is_none() && c.options == SshSessionOptions::default()
                        );
                    }
                    ProtocolConfig::Ftp(c) => {
                        assert_eq!(c.username.as_deref(), Some("ops"));
                        assert!(c.security.is_none() && c.passive.is_none());
                    }
                    ProtocolConfig::Telnet(c) => assert!(c.terminal_type.is_none()),
                    other => panic!("unexpected {other:?}"),
                }
            }
        }

        #[test]
        fn remote_desktop_keys_carry_address_and_inherit_every_unit() {
            let rdp = RdpKey::Quick {
                host: "win.example".into(),
                port: 3390,
                username: Some("admin".into()),
            }
            .to_saved_session()
            .expect("rdp");
            let ProtocolConfig::Rdp(config) = &rdp.protocol else {
                panic!("not RDP");
            };
            assert_eq!(rdp.name, "admin@win.example:3390");
            assert_eq!(config.host, "win.example");
            assert_eq!(config.port, Some(3390));
            assert_eq!(config.credential, Some(CredentialChoice::None));
            assert!(config.security.is_none() && config.gateway.is_none());
            assert_eq!(config.display, RdpDisplayOverrides::default());

            let vnc = VncKey::Quick {
                host: "kiosk.example".into(),
                port: 5901,
                username: None,
            }
            .to_saved_session()
            .expect("vnc");
            let ProtocolConfig::Vnc(config) = &vnc.protocol else {
                panic!("not VNC");
            };
            assert_eq!(vnc.name, "kiosk.example:5901");
            assert_eq!(config.port, Some(5901));
            assert_eq!(config.credential, Some(CredentialChoice::None));
            assert_eq!(config.display, VncDisplayOverrides::default());
        }

        #[test]
        fn the_standard_port_is_left_to_the_profile() {
            for protocol in QuickProtocol::ALL {
                let session = quick(protocol, protocol.default_port())
                    .to_saved_session()
                    .expect("saved session");

                assert_eq!(address(&session.protocol).1, None, "{protocol:?}");
            }
        }

        #[test]
        fn a_saved_key_and_a_local_shell_have_nothing_to_save() {
            assert!(
                RdpKey::Saved(SessionId::random())
                    .to_saved_session()
                    .is_none()
            );
            assert!(
                VncKey::Saved(SessionId::random())
                    .to_saved_session()
                    .is_none()
            );
            assert!(QuickConnect::local_shell().to_saved_session().is_none());
        }

        #[test]
        fn each_conversion_is_a_new_session() {
            let request = quick(QuickProtocol::Ssh, 22);

            assert_ne!(
                request.to_saved_session().unwrap().id,
                request.to_saved_session().unwrap().id
            );
        }
    }
}
