use super::telnet_login::ChosenLogin;
use super::*;
use crate::session::prompt::{EnteredCredential, TunnelWarnings};

/// Where serial ports come from.
#[derive(Clone)]
pub enum SerialPorts {
    System,
    #[cfg(test)]
    Fake(transitus_serial::fake::FakeBackend),
}

/// Where local shells run.
#[derive(Clone)]
pub enum LocalShells {
    System,
    #[cfg(test)]
    Fake(transitus_local::fake::FakePty),
}

/// Everything [`SystemConnector`] needs from the app, shared by every connection.
#[derive(Clone)]
pub struct ConnectEnv {
    /// Where profiles are read from; `None` uses the built-ins only.
    pub data_dir: Option<PathBuf>,
    /// One verifier for every connection and every jump hop.
    pub verifier: Arc<dyn HostKeyVerifier>,
    /// Auth, host key and PIN prompts go to the UI through this.
    pub prompter: Arc<dyn AuthPrompter>,
    pub auth: AuthFactory,
    pub serial_ports: SerialPorts,
    pub local_shells: LocalShells,
    /// Probe for chains, so a leak test sees every hop.
    pub chain_probe: ResourceProbe,
    /// The admin policy on SSH algorithm profiles and the host key policy of the verifier, read
    /// when a connection starts.
    pub rules: Shared<AlgorithmRules>,
    /// The admin policy forbids SSH port knocking, read whenever a connection builds its config.
    pub knock_forbidden: Shared<bool>,
    /// How long a trusted X11 question waits for an answer before it counts as a refusal.
    pub x11_prompt_timeout: Duration,
    /// What the host key checks of each tab's connections warned about.
    pub tunnel_warnings: TunnelWarnings,
}

/// Builds the real transports. See the module docs.
pub struct SystemConnector {
    pub env: ConnectEnv,
}

impl SystemConnector {
    /// The profiles a connection of `protocol` uses; `keepalive` is the session's own keepalive
    /// profile, which the protocol default's replaces when it is gone.
    pub(super) fn profiles(
        &self,
        keepalive: Option<ProfileChoice<KeepaliveProfileId>>,
        protocol: ProfileProtocol,
    ) -> ProfileSet {
        let mut profiles = self
            .env
            .data_dir
            .as_deref()
            .map(|dir| {
                ProfileSet::load(dir, keepalive, DefaultChoices::of(dir, protocol).keepalive)
            })
            .unwrap_or_default();
        profiles.rules = self.env.rules.get();
        profiles
    }

    /// What every SSH connection of one launch shares (destination and jump hops), each
    /// attempt of which may take `per_attempt` to connect and shake hands. With a `tab`, its
    /// prompts and host key questions are asked for that tab; the verifier behind them stays
    /// the one shared by every connection.
    pub(super) fn shared(
        &self,
        username: &str,
        profiles: ProfileSet,
        tab: Option<TabId>,
        per_attempt: Duration,
    ) -> SshShared {
        let (verifier, prompter): (Arc<dyn HostKeyVerifier>, Arc<dyn AuthPrompter>) = match tab {
            Some(tab) => (
                Arc::new(TabVerifier::new(
                    tab,
                    self.env.verifier.clone(),
                    self.env.tunnel_warnings.clone(),
                )),
                Arc::new(TabPrompter::new(tab, self.env.prompter.clone())),
            ),
            None => (self.env.verifier.clone(), self.env.prompter.clone()),
        };
        SshShared {
            username: username.to_owned(),
            verifier,
            destination_prompter: prompter.clone(),
            prompter,
            auth: self.env.auth.clone(),
            keepalive: profiles.keepalive.clone(),
            profiles,
            events: broadcast::channel(64).0,
            knock_forbidden: self.env.knock_forbidden.clone(),
            per_attempt,
        }
    }

    /// This connector without the unlock prompt, when `spec` was started by automation and
    /// there is a prompt to remove.
    pub(super) fn without_unlock_prompts(&self, spec: &ConnectSpec) -> Option<Self> {
        (spec.unattended && self.env.auth.unlock.is_some()).then(|| Self {
            env: ConnectEnv {
                auth: self.env.auth.unattended(),
                ..self.env.clone()
            },
        })
    }

    fn chain_connector(&self, shared: SshShared) -> ChainConnector {
        let per_attempt = shared.per_attempt;
        ChainConnector::new(Arc::new(AppChainEnv(shared)))
            .with_probe(self.env.chain_probe.clone())
            .with_attempt_timeout(per_attempt)
    }

    /// The warnings a launch starts with: forwarding the admin policy denied and a port
    /// knock it keeps from being sent.
    fn launch_warnings(ssh: &SshTarget, shared: &SshShared) -> Vec<Warning> {
        let mut warnings: Vec<Warning> = ssh
            .denied
            .iter()
            .map(|feature| Warning::ForwardingDenied(*feature))
            .collect();
        warnings.extend(ssh.knock_warning(shared.knock_forbidden.get()));
        warnings
    }

    /// The X11 forwarder, attached to `config`; `None` when off or taken out by the admin policy.
    fn x11_forwarder(
        &self,
        ssh: &SshTarget,
        shared: &SshShared,
        config: &mut SshConnectConfig,
    ) -> Option<X11Forwarder> {
        let x11_config = X11ForwardConfig::from_settings(&ssh.options.x11)?;
        let trusted = x11_config.trusted;
        let mut x11 = X11Forwarder::deferred(x11_config, X11Environment::from_process(), config);
        if trusted {
            // Trusted mode is never on by itself: every connection asks the user first.
            x11 = x11.with_trusted_prompt(
                TrustedPrompt::new(shared.prompter.clone(), ssh.host.as_str(), ssh.port)
                    .with_timeout(self.env.x11_prompt_timeout),
            );
        }
        x11.attach(config);
        Some(x11)
    }

    fn session_forwards(&self, ssh: &SshTarget, tap: ClientTap) -> SessionForwards {
        SessionForwards {
            tap,
            specs: ssh.options.forwards.clone(),
            policy: ssh.forward_policy,
            logins: SocksLogins::new(self.env.auth.vault.get())
                .with_sources(self.env.auth.vault.sources().clone())
                .with_vault_unopened(self.env.auth.vault.is_unopened()),
        }
    }

    pub(super) fn launch_ssh(
        &self,
        tab: TabId,
        ssh: &SshTarget,
        keepalive: Option<ProfileChoice<KeepaliveProfileId>>,
        cols: u16,
        rows: u16,
        typed: Option<&EnteredCredential>,
    ) -> Result<Launch, String> {
        let username = ssh
            .username
            .clone()
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| "no username".to_owned())?;
        let options = &ssh.options;
        let profiles = self
            .profiles(keepalive, ProfileProtocol::Ssh)
            .ending_on_misses();
        if let Err(error) =
            profiles.algorithms(ssh.algorithm_profile, options.algorithm_override.as_ref())
        {
            return error.into_launch();
        }
        let attempts = ConnectAttempts::from(&ssh.connect);
        let shared = self
            .shared(&username, profiles, Some(tab), ssh.connect.per_attempt())
            .noting(ssh)
            .entering(ssh, typed);
        let registry = self.env.auth.registry(
            &ssh.auth_method,
            ssh.credential,
            options.delegate_credentials,
            options.smartcard_key.as_ref(),
        );
        let mut destination = Destination {
            profile: ssh.algorithm_profile,
            custom: options.algorithm_override.clone(),
            knock: ssh.dialled_knock(),
            agent_forwarding: options.agent_forwarding,
            agent_forwarding_off_by: ssh.agent_forwarding_off_by(),
            x11: None,
        };
        // The direct connection's config; a chain builds the destination's on each connect.
        let mut config = match shared.destination_config(&ssh.host, ssh.port, &destination) {
            Ok(config) => config,
            Err(error) => return error.into_launch(),
        };
        if ssh.chain.is_some() {
            config.probe = self.env.chain_probe.clone();
        }
        let warnings = Self::launch_warnings(ssh, &shared);
        destination.x11 = self.x11_forwarder(ssh, &shared, &mut config);
        let request = destination.request(
            SessionRequest::shell(PtyRequest {
                cols: u32::from(cols),
                rows: u32::from(rows),
                ..PtyRequest::default()
            })
            .inherit_locale(),
        );
        let ssh_events = shared.events.subscribe();
        let tap = ClientTap::default();
        let mut launch = match &ssh.chain {
            None => {
                let probe = config.probe.clone();
                let transport = SshTransport::new(
                    config,
                    shared.verifier.clone(),
                    registry,
                    shared.destination_prompter.clone(),
                    request,
                );
                let keepalive = transport.keepalive();
                let mut launch = Launch::attempting(
                    SshTap {
                        inner: transport,
                        tap: tap.clone(),
                    },
                    ConnectTarget::new(""),
                    attempts,
                    keepalive,
                );
                launch.ssh_probe = Some(probe);
                launch
            }
            Some(chain) => {
                let transport = ChainSshTransport {
                    connector: self.chain_connector(shared.clone()),
                    chain: chain.clone(),
                    destination,
                    shared,
                    registry,
                    request,
                    live: Arc::default(),
                    tap: tap.clone(),
                    io: None,
                    state: TransportState::Closed,
                    events: broadcast::channel(16).0,
                };
                let keepalive = transport.keepalive();
                let mut launch =
                    Launch::attempting(transport, ConnectTarget::new(""), attempts, keepalive);
                launch.ssh_probe = Some(self.env.chain_probe.clone());
                launch
            }
        };
        launch.sources.ssh_events = Some(ssh_events);
        launch.forwards = Some(self.session_forwards(ssh, tap.clone()));
        launch.ssh_client = Some(tap);
        launch.warnings = warnings;
        Ok(launch)
    }

    /// The dialer of a file session to `ssh`: the destination settings of
    /// [`launch_ssh`](Self::launch_ssh) without any forwarding.
    pub(super) fn ssh_dialer(
        &self,
        ssh: &SshTarget,
        keepalive: Option<ProfileChoice<KeepaliveProfileId>>,
        protocol: ProfileProtocol,
        typed: Option<&EnteredCredential>,
    ) -> Result<SshDialer, String> {
        let username = ssh
            .username
            .clone()
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| "no username".to_owned())?;
        let options = &ssh.options;
        let profiles = self.profiles(keepalive, protocol);
        profiles.algorithms(ssh.algorithm_profile, options.algorithm_override.as_ref())?;
        let shared = self
            .shared(&username, profiles, None, ssh.connect.per_attempt())
            .noting(ssh)
            .entering(ssh, typed);
        let registry = self.env.auth.registry(
            &ssh.auth_method,
            ssh.credential,
            options.delegate_credentials,
            options.smartcard_key.as_ref(),
        );
        let destination = Destination {
            profile: ssh.algorithm_profile,
            custom: options.algorithm_override.clone(),
            knock: ssh.dialled_knock(),
            ..Destination::default()
        };
        let mut config = shared.destination_config(&ssh.host, ssh.port, &destination)?;
        let chain = ssh.chain.clone().map(|chain| {
            config.probe = self.env.chain_probe.clone();
            (self.chain_connector(shared.clone()), chain)
        });
        Ok(SshDialer {
            config,
            verifier: shared.verifier.clone(),
            registry,
            prompter: shared.destination_prompter.clone(),
            chain,
            attempts: ConnectAttempts::from(&ssh.connect),
            knock_notice: ssh
                .knock_warning(shared.knock_forbidden.get())
                .map(|warning| warning.text()),
        })
    }

    fn launch_telnet(
        &self,
        tab: TabId,
        spec: &ConnectSpec,
        cols: u16,
        rows: u16,
    ) -> Result<Launch, String> {
        let Target::Telnet {
            config,
            chain,
            username,
            cleartext,
        } = &spec.target
        else {
            return Err(crate::strings::SESSION_NOT_AVAILABLE.to_owned());
        };
        let chain = chain
            .as_ref()
            .map(|chain| (chain, username.as_deref().unwrap_or_default()));
        let profiles = self
            .profiles(spec.terminal.keepalive_profile, ProfileProtocol::Telnet)
            .ending_on_misses();
        let keepalive_profile = profiles.keepalive.clone();
        let mut telnet = TelnetConfig::from_session(config);
        telnet.cols = cols;
        telnet.rows = rows;
        telnet.tcp_keepalive = keepalive_profile.as_ref().and_then(|p| p.tcp_keepalive);
        let mut transport = TelnetTransport::new(telnet);
        if let Some(chosen) = spec
            .one_time
            .as_ref()
            .and_then(|login| login.credential.clone())
        {
            transport.set_login(ChosenLogin {
                chosen,
                host: config.host.clone(),
                auth: self.env.auth.clone(),
                prompter: Arc::new(TabPrompter::new(tab, self.env.prompter.clone())),
                cleartext: *cleartext,
                confirmed: AtomicBool::new(false),
            });
        }
        let options = transport.subscribe_options();
        let keepalive = keepalive_profile.map(|profile| {
            (
                profile,
                KeepaliveHooks {
                    protocol: Some(transport.keepalive_hook()),
                    custom_write: Some(transport.custom_keepalive_hook()),
                },
            )
        });
        let connect = config.connect_settings();
        let attempts = ConnectAttempts::from(&connect);
        let mut launch = match chain {
            None => Launch::attempting(transport, connect_target(config), attempts, keepalive),
            Some((chain, username)) => {
                let shared = self.shared(username, profiles, Some(tab), connect.per_attempt());
                let tunneled = TunneledTelnet {
                    inner: transport,
                    connector: self.chain_connector(shared),
                    chain: chain.clone(),
                };
                Launch::attempting(tunneled, ConnectTarget::new(""), attempts, keepalive)
            }
        };
        launch.sources.telnet_options = Some(options);
        Ok(launch)
    }

    /// A saved session's port is read again before every reconnect after an unplug, so a
    /// replug opens it with the settings saved now; a quick one keeps `serial`.
    fn launch_serial(&self, key: &SessionKey, serial: &SerialSessionConfig) -> Launch {
        let saved = SavedResolver::for_key(self.env.data_dir.as_deref(), &key.to_string());
        match &self.env.serial_ports {
            SerialPorts::System => serial_launch(
                SerialTransport::new(SerialConfig::from(serial)),
                serial,
                saved,
            ),
            #[cfg(test)]
            SerialPorts::Fake(backend) => serial_launch(
                SerialTransport::with_backend(backend.clone(), SerialConfig::from(serial)),
                serial,
                saved,
            ),
        }
    }

    fn launch_local_shell(&self, cols: u16, rows: u16) -> Launch {
        let shell = ShellLaunch::detect(&SystemEnv);
        match &self.env.local_shells {
            LocalShells::System => local_shell_launch(LocalShellTransport::new(shell), cols, rows),
            #[cfg(test)]
            LocalShells::Fake(pty) => local_shell_launch(
                LocalShellTransport::with_backend(pty.clone(), shell),
                cols,
                rows,
            ),
        }
    }
}

/// A local shell starts at the terminal's size and is never restarted by the link: the tab goes
/// down when the shell exits and a new shell is the user's reconnect.
fn local_shell_launch<B: PtyBackend>(
    transport: LocalShellTransport<B>,
    cols: u16,
    rows: u16,
) -> Launch {
    let transport = transport.with_size(cols, rows);
    let exit = transport.exit_watch();
    let target = ConnectTarget::new(ProtocolConfig::LOCAL_SHELL_TARGET);
    let mut launch = Launch::spawn(transport, target, local_policy(), None);
    launch.shell_exit = Some(exit);
    launch
}

fn serial_launch<B: PortBackend>(
    transport: SerialTransport<B>,
    serial: &SerialSessionConfig,
    saved: Option<SavedResolver>,
) -> Launch {
    let control = transport.control();
    let target = ConnectTarget::new(serial.port.clone());
    let policy = transitus_serial::reconnect_policy(transitus_serial::DEFAULT_RECONNECT_INTERVAL);
    let mut launch = match saved {
        Some(saved) => Launch::spawn_refreshing(transport, target, policy, move |port, target| {
            serial_again(&saved, port, target)
        }),
        None => Launch::spawn(transport, target, policy, None),
    };
    launch.serial = Some(control);
    launch
}

/// Points `transport` and `target` at the serial session `saved` as it is stored now, its line
/// settings resolved over the protocol profiles stored now; the text says why it can no longer
/// be connected.
fn serial_again<B: PortBackend>(
    saved: &SavedResolver,
    transport: &mut SerialTransport<B>,
    target: &mut ConnectTarget,
) -> Result<(), String> {
    // The line settings have no legacy or policy layer, so the profiles alone resolve them.
    let profiles = ProtocolProfileSet::load(saved.dir(), &PolicyBaseline::default());
    let saved = saved
        .read()
        .map_err(|stop| crate::strings::saved_stop(&stop))?;
    if let Some(reason) = profiles.newer_version_block(&saved.session) {
        return Err(reason.to_owned());
    }
    let saved = saved.resolved(&profiles);
    let serial = saved
        .serial()
        .map_err(|stop| crate::strings::saved_stop(&stop))?;
    transport.reconfigure(SerialConfig::from(serial));
    *target = ConnectTarget::new(serial.port.clone());
    Ok(())
}

impl Connector for SystemConnector {
    fn chain_connector(&self, username: &str, tab: Option<TabId>) -> Option<ChainConnector> {
        self.chain_connector_with_events(username, tab)
            .map(|(connector, _)| connector)
    }

    fn chain_connector_with_events(
        &self,
        username: &str,
        tab: Option<TabId>,
    ) -> Option<(ChainConnector, broadcast::Sender<SshEvent>)> {
        let dir = self.env.data_dir.as_deref();
        let profiles = self.profiles(
            dir.and_then(ProfileSet::default_keepalive),
            ProfileProtocol::Ssh,
        );
        let shared = self.shared(
            username,
            profiles,
            tab,
            transitus_ssh::client::DEFAULT_CONNECT_TIMEOUT,
        );
        let events = shared.events.clone();
        Some((self.chain_connector(shared), events))
    }

    fn dialer(&self, spec: &ConnectSpec) -> Result<SshDialer, String> {
        if let Some(quiet) = self.without_unlock_prompts(spec) {
            return quiet.dialer(spec);
        }
        match &spec.target {
            Target::Ssh(ssh) => self.ssh_dialer(
                ssh,
                spec.terminal.keepalive_profile,
                spec.profile_protocol(),
                spec.typed_sign_in(),
            ),
            Target::Ftp(_) | Target::Telnet { .. } | Target::Serial(_) | Target::LocalShell => {
                Err(crate::strings::SESSION_NOT_AVAILABLE.to_owned())
            }
        }
    }

    fn launch(
        &self,
        tab: TabId,
        spec: &ConnectSpec,
        cols: u16,
        rows: u16,
    ) -> Result<Launch, String> {
        if let Some(quiet) = self.without_unlock_prompts(spec) {
            return quiet.launch(tab, spec, cols, rows);
        }
        let keepalive = spec.terminal.keepalive_profile;
        match &spec.target {
            Target::Ssh(ssh) => {
                self.launch_ssh(tab, ssh, keepalive, cols, rows, spec.typed_sign_in())
            }
            Target::Telnet { .. } => self.launch_telnet(tab, spec, cols, rows),
            Target::Serial(serial) => Ok(self.launch_serial(&spec.key, serial)),
            Target::LocalShell => Ok(self.launch_local_shell(cols, rows)),
            // A file session opens a file-manager tab (`files`), never a terminal.
            Target::Ftp(_) => Err(crate::strings::SESSION_NOT_AVAILABLE.to_owned()),
        }
    }
}
