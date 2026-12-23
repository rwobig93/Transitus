//! Starting an RDP tab's session: the tab is opened (or reused) once the account is known, then
//! the session is planned (channels, WebAuthn, the RD Gateway leg, the dialer, the certificate
//! prompter) and spawned into the tab's display or its monitor windows.

use std::sync::Arc;

use iced::Task;
use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_core::tab_title::TabTitle;
use transitus_display::{DesktopSurfaces, KeyboardLayout};
use transitus_rdp::{
    ChannelConfig, ConnectAttempts, Credentials, RdpConfig, RdpSession, SessionEnv,
};

use super::account::AccountPrint;
use super::channels::TabChannels;
use super::gateway::{GatewayAccount, GatewayLeg, GatewayTarget};
use super::monitor_picker::MonitorSetup;
use super::prompt::{AccountRequest, TrustAsk};
use super::retry::SavedRetry;
use super::vault_read::VaultPasswords;
use super::webauthn::{AppWebAuthnPrompter, PolicySiteFilter, WebAuthnStatus, WebAuthnWiring};
use super::{
    AppPrompter, Effects, Entry, Message, RdpKey, RdpSessions, RdpTarget, START_FALLBACK, display,
    ended, stream,
};
use crate::keyboard_layout::KeyboardLayoutChoice;
use crate::strings;
use crate::widgets::remote_display::RemoteDisplay;
use crate::window_modes::WindowModes;
use crate::workspace::{Content, LiveTracker, TabId, TitleRule};

impl AppPrompter {
    /// The prompter of `tab`'s sessions to `target`, naming the inherited credentials they sign
    /// in with.
    fn new(asks: mpsc::UnboundedSender<TrustAsk>, tab: TabId, target: &RdpTarget) -> Self {
        Self {
            asks,
            tab,
            sign_in: target.sign_in_note(),
            gateway_sign_in: target
                .gateway
                .as_ref()
                .and_then(GatewayTarget::sign_in_note),
        }
    }
}

impl RdpSessions {
    /// Opens (or reuses) the tab and waits for its display size before connecting (a
    /// multi-monitor session connects at once).
    pub(super) fn open(
        &mut self,
        request: AccountRequest,
        username: String,
        password: Option<Secret<String>>,
        gateway: Option<GatewayAccount>,
        monitors: Option<MonitorSetup>,
        windows: &mut WindowModes,
    ) -> Effects {
        let AccountRequest {
            target,
            tab,
            card_sign_in,
            passwords,
            ..
        } = request;
        // Read when the connect started; a vault locked since takes them back.
        let passwords = if self.vault_unlocked() {
            passwords
        } else {
            VaultPasswords::default()
        };
        let key = target.key.to_string();
        let password = if card_sign_in {
            // The card signs in at the server's screen; no password is looked up or sent.
            Secret::new(String::new())
        } else {
            let typed = || {
                let (_, password) = target.typed_account()?;
                Some(Secret::new(password.as_str().to_owned()))
            };
            match password
                .or_else(|| passwords.server_password())
                .or_else(typed)
            {
                Some(password) => password,
                None => {
                    // The vault locked between the dialog and now: ask again.
                    return self.ask_account(Ok(target), tab, false);
                }
            }
        };
        let Ok(gateway) = self.gateway_account(
            &target,
            gateway,
            (&username, &password),
            card_sign_in,
            &passwords,
        ) else {
            return self.ask_account(Ok(target), tab, false);
        };
        // Nothing of a one-time connect is remembered.
        if target.one_time.is_none() {
            if let Some(gateway) = &gateway {
                self.gateway_usernames
                    .insert(key.clone(), gateway.account().to_owned());
            }
            self.usernames.insert(key.clone(), username.clone());
        }
        let mut window_task = Task::none();
        let tab = match tab.filter(|tab| display(windows, *tab).is_some()) {
            Some(tab) => tab,
            None => {
                let (placement, task) = windows.open_session_as(
                    target.title.clone(),
                    Some(key),
                    Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
                    target.is_transient(),
                );
                window_task = task;
                placement.tab
            }
        };
        windows.set_tab_title_rule(
            tab,
            TitleRule::new(
                &target.tab_title,
                &TabTitle::default(),
                target.title_context(&username),
            ),
        );
        let chrome = self.chrome(windows, tab, &target);
        // Read once per session; the server keeps the layout it is told until the next connect.
        let keyboard_layout = KeyboardLayoutChoice::detect().klid;
        if let Some(display) = display(windows, tab) {
            display
                .input_mut()
                .set_keyboard_layout(Some(KeyboardLayout(keyboard_layout)));
        }
        let previous = self.entries.remove(&tab);
        // The previous session's monitor windows go with it.
        if let Some(group) = previous.as_ref().and_then(|entry| entry.group) {
            window_task = Task::batch([window_task, windows.close_monitor_windows(group)]);
        }
        let mut entry = Entry::new(
            target,
            chrome,
            keyboard_layout,
            self.tracker.as_ref().map(LiveTracker::guard),
        );
        if let Some(previous) = previous {
            entry.generation = previous.generation + 1;
            entry.auth_failed = previous.auth_failed;
            entry.server_sign_in = previous.server_sign_in;
            entry.gateway_sign_in = previous.gateway_sign_in;
            entry.request = previous.request;
            entry.resume = previous.resume;
            entry
                .resume
                .signing_in(Some(&previous.target), &entry.target, &username, &password);
        } else {
            entry
                .resume
                .signing_in(None, &entry.target, &username, &password);
        }
        entry
            .server_sign_in
            .signing_in((!card_sign_in).then(|| AccountPrint::of(&username, &password)));
        entry
            .gateway_sign_in
            .signing_in(gateway.as_ref().map(GatewayAccount::print));
        entry.gateway_account = gateway;
        entry.monitors = monitors;
        entry.waiting = Some(Credentials::new(&username, password));
        let generation = entry.generation;
        let known_size = entry.request.is_some() || entry.monitors.is_some();
        self.prompts.end_webauthn(tab);
        self.entries.insert(tab, entry);
        let started = if known_size {
            self.start(tab, windows)
        } else {
            self.sync_chrome(tab);
            // The timer is created when iced runs the task (on its runtime), not here.
            let wait = async { tokio::time::sleep(START_FALLBACK).await };
            Effects::task(Task::perform(wait, move |()| Message::StartDue {
                tab,
                generation,
            }))
        };
        Effects::new(started.task, Task::batch([window_task, started.windows]))
    }

    /// Starts the waiting session of `tab`: into the tab's display, or into one
    /// framebuffer per monitor, opening the monitor windows.
    pub(super) fn start(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let effects = self.launch(tab, windows);
        self.sync_chrome(tab);
        effects
    }

    fn launch(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let Some(framebuffer) = display(windows, tab).map(|d| d.framebuffer().clone()) else {
            return Effects::none();
        };
        if self.refused_by_gate(tab) {
            return Effects::none();
        }
        let Some(key) = self.entries.get(&tab).map(|entry| entry.target.key.clone()) else {
            return Effects::none();
        };
        let (channel_config, channels, retry) = self.plan_channels(tab, &key);
        let Some(webauthn) = self.webauthn_wiring(tab) else {
            return Effects::none();
        };
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        let Some(credentials) = entry.waiting.take() else {
            return Effects::none();
        };
        let Some(shared) = self.trust.as_deref() else {
            entry
                .connection
                .not_started(strings::SESSION_NOT_AVAILABLE.to_owned());
            return Effects::none();
        };
        let trust = entry.trust.server(shared);
        let surfaces = match &entry.monitors {
            Some(setup) => match DesktopSurfaces::per_monitor(&setup.layout) {
                Ok(surfaces) => surfaces,
                Err(err) => {
                    entry.connection.not_started(strings::rdp_not_started(&err));
                    return Effects::none();
                }
            },
            None => DesktopSurfaces::whole(framebuffer),
        };
        let mut config = entry.session_config(credentials);
        config.channels = channel_config;
        entry.wire_channels(&mut config, channels, webauthn);
        // The gateway account goes into the leg the session (and its reconnects) dials with.
        let gateway_account = entry.gateway_account.take();
        let leg = match (&entry.target.gateway, gateway_account, &self.gateway_trust) {
            (None, _, _) => None,
            (Some(_), Some(account), Some(shared)) => Some(Arc::new(GatewayLeg::new(
                entry.trust.gateway(shared),
                account,
                config.client_name.clone(),
            ))),
            (Some(_), _, _) => {
                entry
                    .connection
                    .not_started(strings::SESSION_NOT_AVAILABLE.to_owned());
                return Effects::none();
            }
        };
        let target = &entry.target;
        let dialer = match target.dialer(self.chains.as_ref(), tab, leg.as_deref()) {
            Ok(dialer) => dialer,
            Err(notice) => {
                entry.connection.not_started(notice);
                return Effects::none();
            }
        };
        let env = SessionEnv {
            dialer,
            trust,
            gateway_trust: leg.as_ref().map(|leg| leg.trust()),
            prompter: Arc::new(AppPrompter::new(self.trust_asks.clone(), tab, target)),
            connect: ConnectAttempts::from(&target.connect),
            scale_override: target.scale_percent,
        };
        let retry = retry.map(|retry| retry.with_gateway(leg));
        entry.spawn_session(tab, config, env, &surfaces, retry, windows)
    }

    /// Whether the admin policy refuses `tab`'s session as it stands (TLS-only security, or no
    /// RD Gateway where one is required); the tab then says why and nothing starts.
    fn refused_by_gate(&mut self, tab: TabId) -> bool {
        let gate = self.gate;
        let Some(entry) = self.entries.get_mut(&tab) else {
            return false;
        };
        let refusal = if !gate.permits(entry.target.security) {
            strings::RDP_TLS_ONLY_FORBIDDEN
        } else if !gate.permits_route(entry.target.gateway.is_some()) {
            strings::RDP_GATEWAY_REQUIRED
        } else {
            return false;
        };
        entry.waiting = None;
        entry.connection.not_started(refusal.to_owned());
        true
    }

    /// The channels of `tab`'s next session, planned from the settings `key` resolves to now
    /// under the admin policy (a notice says what the policy turned off), and the hook that reads
    /// a saved session again before each automatic reconnect.
    fn plan_channels(
        &mut self,
        tab: TabId,
        key: &RdpKey,
    ) -> (ChannelConfig, TabChannels, Option<SavedRetry>) {
        let settings = self.channel_settings(key);
        let (channel_config, channels, channel_notice) = TabChannels::plan(&settings, self.gate);
        if let Some(notice) = channel_notice {
            self.prompts.notice(notice);
        }
        let retry = self.saved_retry(tab, settings);
        (channel_config, channels, retry)
    }

    /// How `tab`'s next session asks about WebAuthn: through the app's dialogs, under the
    /// administrator's site list as of the latest connect.
    fn webauthn_wiring(&self, tab: TabId) -> Option<WebAuthnWiring> {
        let entry = self.entries.get(&tab)?;
        let asks = self.webauthn_asks.clone();
        Some(WebAuthnWiring {
            backend: self.webauthn_backend,
            prompter: Arc::new(AppWebAuthnPrompter::new(
                asks.clone(),
                tab,
                entry.generation,
                entry.target.title.clone(),
            )),
            remote_host: entry.target.host.clone(),
            sites: self.sites.clone().map(|sites| {
                Arc::new(PolicySiteFilter::new(sites, asks, tab, entry.generation))
                    as Arc<dyn transitus_rdp::channels::webauthn::SiteFilter>
            }),
        })
    }
}

impl Entry {
    /// Gives `config` the channels of the session starting now and keeps them for the tab:
    /// `channels` with WebAuthn redirected through `webauthn`. The previous session's ceremony, policy and graphics warnings go.
    fn wire_channels(
        &mut self,
        config: &mut RdpConfig,
        mut channels: TabChannels,
        webauthn: WebAuthnWiring,
    ) {
        channels.redirect_webauthn(&mut config.channels, webauthn);
        config.graphics_pipeline = channels.graphics_pipeline();
        self.channels = channels;
        self.webauthn = WebAuthnStatus::default();
        self.tightened.clear();
        self.graphics_fallback = None;
    }

    /// Spawns the session into `surfaces` (with `retry`, a saved session is read again before
    /// each automatic reconnect) and opens its monitor windows; its events come back as
    /// [`Message::Event`], then [`Message::Ended`].
    fn spawn_session(
        &mut self,
        tab: TabId,
        config: RdpConfig,
        env: SessionEnv,
        surfaces: &DesktopSurfaces,
        retry: Option<SavedRetry>,
        windows: &mut WindowModes,
    ) -> Effects {
        let started = match retry {
            Some(retry) => {
                RdpSession::spawn_refreshing(config, env, surfaces.clone(), Box::new(retry))
            }
            None => RdpSession::spawn(config, env, surfaces.clone()),
        };
        let (session, events) = match started {
            Ok(started) => started,
            Err(err) => {
                self.connection.not_started(strings::rdp_not_started(&err));
                return Effects::none();
            }
        };
        self.session = Some(session);
        let monitor_windows = match &self.monitors {
            Some(setup) => {
                let (group, task) = windows.open_monitor_windows(
                    tab,
                    &setup.layout,
                    surfaces.framebuffers().cloned(),
                    setup.placement_scale,
                );
                for display in windows.monitor_displays_mut(group) {
                    display
                        .input_mut()
                        .set_keyboard_layout(Some(KeyboardLayout(self.keyboard_layout)));
                }
                windows.set_monitor_action_bar(group, self.target.action_bar);
                windows.set_monitor_bar_position(group, self.target.bar_position);
                self.group = Some(group);
                task
            }
            None => Task::none(),
        };
        let generation = self.generation;
        let task = Task::run(ended(stream(events)), move |event| match event {
            Some(event) => Message::Event {
                tab,
                generation,
                event,
            },
            None => Message::Ended { tab, generation },
        });
        Effects::new(task, monitor_windows)
    }
}
