use super::auth::EnteredSignIn;
use super::*;
use crate::session::prompt::EnteredCredential;

/// Settings every SSH hop and the destination share.
#[derive(Clone)]
pub(super) struct SshShared {
    pub(super) username: String,
    pub(super) verifier: Arc<dyn HostKeyVerifier>,
    /// Asks for jump hosts and anything that is not the destination's own sign-in.
    pub(super) prompter: Arc<dyn AuthPrompter>,
    /// The destination's prompter, the only one that may answer with a typed secret.
    pub(super) destination_prompter: Arc<dyn AuthPrompter>,
    pub(super) auth: AuthFactory,
    pub(super) profiles: ProfileSet,
    pub(super) keepalive: Option<KeepaliveProfile>,
    /// Events of every hop and of the destination go to one stream: hop warnings stay visible,
    /// and the destination negotiates and authenticates last, so its values win.
    pub(super) events: broadcast::Sender<SshEvent>,
    /// The admin policy forbids port knocking: no knock is sent to the destination or a hop.
    pub(super) knock_forbidden: Shared<bool>,
    /// How long one attempt may take to connect and shake hands, at every hop and the
    /// destination.
    pub(super) per_attempt: Duration,
}

impl SshShared {
    /// These settings answering the destination's sign-in question with `typed`, the password
    /// or key file typed for a one-time connect.
    pub(super) fn entering(mut self, ssh: &SshTarget, typed: Option<&EnteredCredential>) -> Self {
        self.destination_prompter =
            EnteredSignIn::wrap(self.destination_prompter, &ssh.host, typed);
        self
    }

    /// These settings with the host key question of `ssh`'s destination and of each jump host
    /// naming the login it inherits from a profile, if any.
    pub(super) fn noting(mut self, ssh: &SshTarget) -> Self {
        for hop in &ssh.hop_logins {
            let note = hop.login.sign_in_note();
            self.verifier = NotedVerifier::wrap(self.verifier, &hop.host, hop.port, note);
        }
        let note = InheritedUse::note_of(ssh.inherited_login.as_ref());
        self.verifier = NotedVerifier::wrap(self.verifier, &ssh.host, ssh.port, note);
        self
    }

    pub(super) fn config(
        &self,
        host: &str,
        port: u16,
        profile: Option<SshConfigProfileId>,
        custom: Option<&InlineAlgorithms>,
        knock: &KnockSequence,
    ) -> Result<SshConnectConfig, ConfigError> {
        // A stored sequence the policy keeps from being sent is not checked either.
        let knock = if self.knock_forbidden.get() {
            KnockSequence::default()
        } else {
            knock.clone()
        };
        // The reason names the step and the limit, never a port.
        knock
            .validate()
            .map_err(|err| ConfigError::Knock(crate::strings::knock_invalid(&err)))?;
        let mut config = SshConnectConfig::new(host, port, self.username.clone()).with_knock(knock);
        config.connect_timeout = self.per_attempt;
        let host_keys = &self.profiles.rules.host_keys;
        let algorithms = self.profiles.algorithms(profile, custom)?;
        algorithms
            .apply_to(&mut config, host_keys)
            .map_err(|error| match algorithms.withheld_under(host_keys) {
                Some(withheld) => ConfigError::HostKeys {
                    error,
                    by: withheld.by,
                },
                None => ConfigError::Invalid(error),
            })?;
        config.keepalive = self.keepalive.clone();
        config.events = self.events.clone();
        Ok(config)
    }

    /// The destination's config: its algorithms, agent and X11 forwarding.
    pub(super) fn destination_config(
        &self,
        host: &str,
        port: u16,
        destination: &Destination,
    ) -> Result<SshConnectConfig, ConfigError> {
        let mut config = self.config(
            host,
            port,
            destination.profile,
            destination.custom.as_ref(),
            &destination.knock,
        )?;
        config.agent_forwarding = destination.agent_forwarding;
        config.agent_forwarding_off_by = destination.agent_forwarding_off_by;
        if let Some(x11) = &destination.x11 {
            x11.attach(&mut config);
        }
        Ok(config)
    }
}

/// What the destination of an SSH session asks for beyond what a jump host gets.
#[derive(Clone, Default)]
pub(super) struct Destination {
    pub(super) profile: Option<SshConfigProfileId>,
    pub(super) custom: Option<InlineAlgorithms>,
    /// The knock sent before the destination is dialled: empty through a chain.
    pub(super) knock: KnockSequence,
    pub(super) agent_forwarding: bool,
    /// Why agent forwarding is off, for the warning about an agent channel the server opens.
    pub(super) agent_forwarding_off_by: Option<Restriction>,
    /// X11 forwarding (trusted ones ask first); `None` when off or when it cannot be used.
    pub(super) x11: Option<X11Forwarder>,
}

impl Destination {
    /// The session request with X11 forwarding when the destination has it.
    pub(super) fn request(&self, request: SessionRequest) -> SessionRequest {
        match &self.x11 {
            Some(x11) => request.with_x11(x11),
            None => request,
        }
    }
}

/// Supplies each jump hop's settings from that hop's own saved session.
pub(super) struct AppChainEnv(pub(super) SshShared);

impl ChainEnvironment for AppChainEnv {
    fn ssh_hop<'a>(&'a self, hop: &'a SshHop) -> BoxFuture<'a, Result<SshHopSetup, HopSetupError>> {
        let setup = (|| {
            let ssh = hop.ssh_config();
            let mut config = self
                .0
                .config(
                    &hop.host,
                    hop.port,
                    ssh.and_then(|ssh| ssh.algorithm_profile),
                    ssh.and_then(|ssh| ssh.options.algorithm_override.as_ref()),
                    // Only a first hop that dials directly sends it; the client never knocks
                    // over a stream.
                    &ssh.and_then(|ssh| ssh.options.knock.clone())
                        .unwrap_or_default(),
                )
                .map_err(|error| HopSetupError(error.to_string()))?;
            let hop_name = ssh
                .and_then(SshSessionConfig::login_name)
                .map(str::to_owned)
                .or_else(|| {
                    CredentialUsername::read(self.0.auth.vault.get().as_deref(), hop.credential)
                        .found()
                });
            if let Some(name) = hop_name {
                config.username = name;
            }
            let method = ssh.map_or(SshAuthMethod::PublicKey, |ssh| {
                ssh.connection_settings().auth_method
            });
            let smartcard_key = ssh.and_then(|ssh| ssh.options.smartcard_key.as_ref()?.choice());
            let registry = self
                .0
                .auth
                .registry(&method, hop.credential, false, smartcard_key);
            Ok(SshHopSetup::new(
                config,
                self.0.verifier.clone(),
                registry,
                self.0.prompter.clone(),
            ))
        })();
        Box::pin(async move { setup })
    }

    fn proxy_credentials<'a>(
        &'a self,
        hop: &'a ProxyHop,
    ) -> BoxFuture<'a, Result<Option<ProxyCredentials>, CredentialError>> {
        Box::pin(async move {
            let Some(credential) = hop.credential else {
                return Ok(None);
            };
            let Some(username) = hop.username.clone() else {
                return Err(CredentialError::Vault(
                    "the proxy credential needs a user name".into(),
                ));
            };
            let provider = self.0.auth.credentials(None).ok_or_else(|| {
                CredentialError::Vault(if self.0.auth.vault.is_unopened() {
                    "the proxy credential cannot be read because the vault could not be opened"
                        .into()
                } else {
                    "there is no credential vault for the proxy credential".into()
                })
            })?;
            ProxyCredentials::from_vault(provider.as_ref(), credential, username)
                .await
                .map(Some)
        })
    }
}

type ClientSlot = Arc<Mutex<Option<(Arc<SshClient>, SessionControl)>>>;

/// SSH to the destination through a proxy chain: `ChainConnector::open_ssh` gives an
/// authenticated client that owns every hop; its session channel is the byte stream. Closing
/// disconnects the destination, which tears the hops down last-first.
pub struct ChainSshTransport {
    pub(super) connector: ChainConnector,
    pub(super) chain: ProxyChain,
    pub(super) shared: SshShared,
    pub(super) destination: Destination,
    pub(super) registry: AuthRegistry,
    pub(super) request: SessionRequest,
    pub(super) live: ClientSlot,
    pub(super) tap: ClientTap,
    pub(super) io: Option<(SshChannelReader, SshChannelWriter)>,
    pub(super) state: TransportState,
    pub(super) events: broadcast::Sender<TransportEvent>,
}

impl ChainSshTransport {
    /// Keepalive hooks (`keepalive@openssh.com` to the destination, and the custom payload
    /// written through the session channel like typed input); they hold the client weakly, so
    /// a scheduler never keeps a closed chain alive.
    pub(super) fn keepalive(&self) -> Option<(KeepaliveProfile, KeepaliveHooks)> {
        let profile = self.shared.keepalive.clone()?;
        let tap = self.tap.clone();
        let live = Arc::downgrade(&self.live);
        let timeout = transitus_ssh::client::DEFAULT_KEEPALIVE_REPLY_TIMEOUT;
        let hook = ProtocolKeepaliveHook::new(move || {
            let client = tap.get();
            async move {
                let client = client.ok_or(TransportError::Closed)?;
                client
                    .ping(timeout)
                    .await
                    .map_err(|err| TransportError::Keepalive(err.to_string()))
            }
        });
        Some((
            profile,
            KeepaliveHooks {
                protocol: Some(hook),
                custom_write: Some(CustomKeepaliveHook::new(move |payload| {
                    let control = live.upgrade().and_then(|slot| {
                        slot.lock_recover()
                            .as_ref()
                            .map(|(_, control)| control.clone())
                    });
                    async move {
                        let control = control.ok_or(TransportError::Closed)?;
                        let bytes = transitus_ssh::transport::keepalive_bytes(&payload)?;
                        control
                            .send(bytes)
                            .await
                            .map_err(|err| TransportError::Keepalive(err.to_string()))
                    }
                })),
            },
        ))
    }

    fn set_state(&mut self, state: TransportState) {
        if self.state != state {
            self.state = state;
            let _ = self.events.send(TransportEvent::StateChanged(state));
        }
    }
}

async fn close_live(live: Option<(Arc<SshClient>, SessionControl)>) {
    if let Some((client, control)) = live {
        control.close().await;
        let _ = client.disconnect().await;
    }
}

impl Transport for ChainSshTransport {
    async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
        self.tap.set(None);
        let previous = self.live.lock_recover().take();
        close_live(previous).await;
        self.io = None;
        self.set_state(TransportState::Connecting);
        let result = async {
            let (host, port) = {
                let destination = self.chain.destination();
                (destination.host.clone(), destination.port)
            };
            let config = self
                .shared
                .destination_config(&host, port, &self.destination)
                .map_err(ConfigError::into_transport)?;
            let setup = SshHopSetup::new(
                config,
                self.shared.verifier.clone(),
                self.registry.clone(),
                self.shared.destination_prompter.clone(),
            );
            let client = self.connector.open_ssh(&self.chain, setup).await?;
            let mut session = match client.open_session(&self.request).await {
                Ok(session) => session,
                Err(err) => {
                    let _ = client.disconnect().await;
                    return Err(TransportError::from(err));
                }
            };
            let io = session.take_io();
            Ok((client, session.control(), io))
        }
        .await;
        match result {
            Ok((client, control, io)) => {
                self.io = io;
                let client = Arc::new(client);
                self.tap.set(Some(&client));
                *self.live.lock_recover() = Some((client, control));
                self.set_state(TransportState::Connected);
                Ok(())
            }
            Err(err) => {
                self.set_state(TransportState::Failed(err.kind()));
                Err(err)
            }
        }
    }

    fn split(&mut self) -> TransportHalves {
        let (reader, writer) = self
            .io
            .take()
            .expect("split called before connect, or more than once");
        TransportHalves {
            reader: Box::new(reader),
            writer: Box::new(writer),
        }
    }

    async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), TransportError> {
        let control = self
            .live
            .lock_recover()
            .as_ref()
            .map(|(_, control)| control.clone())
            .ok_or(TransportError::Closed)?;
        control
            .resize(u32::from(cols), u32::from(rows))
            .await
            .map_err(TransportError::from)
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        self.tap.set(None);
        let live = self.live.lock_recover().take();
        self.io = None;
        close_live(live).await;
        self.set_state(TransportState::Closed);
        Ok(())
    }

    fn state(&self) -> TransportState {
        self.state
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.events.subscribe()
    }
}

impl Drop for ChainSshTransport {
    fn drop(&mut self) {
        let live = self.live.lock_recover().take();
        if live.is_some()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(close_live(live));
        }
    }
}
