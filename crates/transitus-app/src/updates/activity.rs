//! What is open right now, as the update service counts it (the definition).
//!
//! An update that closes the app must ask first when work would be lost, and a deferred install
//! waits for the last of that work to end. [`OpenWork`] gathers it from the registries that own
//! it - terminal sessions, RDP, VNC and file-manager tabs, running scripts and the transfers of
//! the SFTP drawers and file-manager tabs - as [`Activity`] values;
//! [`Updates::refresh_activity`](super::Updates::refresh_activity) feeds them to the shared
//! snapshot. A connected or connecting session counts, a disconnected or idle tab does not (see
//! [`Activity::is_active`]).

use transitus_update::{Activity, LinkState, SessionProtocol};

use crate::app;
use crate::automation::panel::ScriptsPanel;
use crate::files::Status;
use crate::panels::Panels;
use crate::panels::sftp_panel::SftpHost;
use crate::rdp_session::RdpSessions;
use crate::session::Sessions;
use crate::session::connect::ConnectionState;
use crate::session::status_bar::Protocol;
use crate::vnc::tab::{TabState, VncTab};
use crate::window_modes::WindowModes;
use crate::workspace::TabId;

/// Borrows of everything that can hold work open. Built by the app for one refresh.
pub struct OpenWork<'a> {
    pub sessions: &'a Sessions,
    pub rdp: &'a RdpSessions,
    /// Mutable because a VNC tab's state is reached through its tab's chrome.
    pub windows: &'a mut WindowModes,
    pub panels: &'a Panels<app::Message>,
    pub sftp: &'a SftpHost,
}

impl OpenWork<'_> {
    /// Everything open now; the snapshot decides which of it is active.
    pub fn activities(self) -> Vec<Activity> {
        let mut open = Vec::new();

        for tab in self.sessions.tabs() {
            let protocol = self
                .sessions
                .status(tab)
                .map_or(SessionProtocol::Ssh, |status| {
                    terminal_protocol(status.protocol())
                });
            if let Some(state) = self.sessions.state(tab) {
                open.push(Activity::Session {
                    protocol,
                    link: link(state),
                });
            }
        }

        // RDP and VNC sessions are the content of workspace tabs: walk the tabs of every window.
        let tabs: Vec<TabId> = self
            .windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs().map(|tab| tab.id()))
            .collect();
        let mut file_transfers = 0;
        for tab in tabs {
            if let Some(state) = self.rdp.state(tab) {
                open.push(Activity::Session {
                    protocol: SessionProtocol::Rdp,
                    link: link(state),
                });
            } else if let Some((_, vnc)) = self.windows.display_tab_mut::<VncTab>(tab) {
                open.push(Activity::Session {
                    protocol: SessionProtocol::Vnc,
                    link: vnc_link(vnc.state()),
                });
            } else if let Some(files) = self.windows.files_tab(tab) {
                // File sessions count as SSH: the update service has no file protocol.
                open.push(Activity::Session {
                    protocol: SessionProtocol::Ssh,
                    link: files_link(files.status()),
                });
                file_transfers += usize::from(files.has_unfinished_transfers());
            }
        }

        let scripts = self
            .panels
            .host::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .map_or(0, ScriptsPanel::running);
        open.extend((0..scripts).map(|_| Activity::RunningScript));
        open.extend(
            (0..self.sftp.transfers_in_progress(self.panels) + file_transfers)
                .map(|_| Activity::TransferInProgress),
        );
        open
    }
}

fn files_link(status: &Status) -> LinkState {
    match status {
        Status::Connecting => LinkState::Connecting,
        Status::Connected => LinkState::Connected,
        Status::Down(_) => LinkState::Disconnected,
    }
}

fn terminal_protocol(protocol: Protocol) -> SessionProtocol {
    match protocol {
        Protocol::Ssh => SessionProtocol::Ssh,
        Protocol::Telnet => SessionProtocol::Telnet,
        Protocol::Serial => SessionProtocol::Serial,
        Protocol::LocalShell => SessionProtocol::LocalShell,
        // Never a terminal; file sessions count as SSH like the file-manager tabs above.
        Protocol::Ftp => SessionProtocol::Ssh,
    }
}

/// A reconnect in progress is still a session the user has open.
fn link(state: &ConnectionState) -> LinkState {
    match state {
        ConnectionState::Connecting | ConnectionState::Reconnecting => LinkState::Connecting,
        ConnectionState::Connected => LinkState::Connected,
        ConnectionState::Disconnected(_) => LinkState::Disconnected,
    }
}

fn vnc_link(state: &TabState) -> LinkState {
    match state {
        TabState::Connecting | TabState::Reconnecting { .. } => LinkState::Connecting,
        TabState::Connected => LinkState::Connected,
        // Not started, or ended.
        TabState::Idle | TabState::Closed { .. } => LinkState::Disconnected,
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::settings::ProxyMode;
    use transitus_proto::lifecycle::ReconnectPolicy;
    use transitus_proto::transport::ConnectTarget;

    use super::*;
    use crate::panels::session_tree::{QuickConnect, QuickProtocol};
    use crate::session::connect::DisconnectReason;
    use crate::session::spec::ConnectSpec;
    use crate::session::test_support::{Harness, RecordingTransport};
    use crate::session::transports::{Connector, Launch};

    struct Recording(RecordingTransport);

    impl Connector for Recording {
        fn launch(
            &self,
            _tab: TabId,
            _spec: &ConnectSpec,
            _cols: u16,
            _rows: u16,
        ) -> Result<Launch, String> {
            Ok(Launch::spawn(
                self.0.clone(),
                ConnectTarget::new("test"),
                ReconnectPolicy::default(),
                None,
            ))
        }
    }

    fn open_work<'a>(
        h: &'a mut Harness,
        rdp: &'a RdpSessions,
        panels: &'a Panels<app::Message>,
        sftp: &'a SftpHost,
    ) -> Vec<Activity> {
        OpenWork {
            sessions: &h.sessions,
            rdp,
            windows: &mut h.windows,
            panels,
            sftp,
        }
        .activities()
    }

    #[test]
    fn connection_states_map_to_links_and_only_a_disconnected_one_is_idle() {
        let ended = ConnectionState::Disconnected(DisconnectReason::ClosedByUser);
        for (state, link_state, active) in [
            (ConnectionState::Connecting, LinkState::Connecting, true),
            (ConnectionState::Reconnecting, LinkState::Connecting, true),
            (ConnectionState::Connected, LinkState::Connected, true),
            (ended, LinkState::Disconnected, false),
        ] {
            let mapped = link(&state);
            assert_eq!(mapped, link_state, "{state:?}");
            let activity = Activity::Session {
                protocol: SessionProtocol::Ssh,
                link: mapped,
            };
            assert_eq!(activity.is_active(), active, "{state:?}");
        }
    }

    #[test]
    fn vnc_tab_states_map_to_links() {
        for (state, expected) in [
            (TabState::Idle, LinkState::Disconnected),
            (TabState::Connecting, LinkState::Connecting),
            (TabState::Connected, LinkState::Connected),
            (
                TabState::Reconnecting {
                    attempt: 1,
                    max_attempts: 3,
                    reason: transitus_rfb::RfbFailure::message(
                        transitus_rfb::FailureKind::Transport,
                        "",
                    ),
                },
                LinkState::Connecting,
            ),
            (TabState::Closed { error: None }, LinkState::Disconnected),
        ] {
            assert_eq!(vnc_link(&state), expected, "{state:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_local_shell_tab_is_open_work() {
        let mut h = Harness::new(Recording(RecordingTransport::new()));
        let (rdp, panels, sftp) = (
            RdpSessions::default(),
            Panels::default(),
            SftpHost::default(),
        );
        let session = transitus_core::model::Session {
            accent: None,
            id: transitus_core::model::SessionId::random(),
            name: "shell".into(),
            folder: None,
            tags: Vec::new(),
            protocol: transitus_core::model::ProtocolConfig::LocalShell(Default::default()),
            schema_version: transitus_core::model::Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: Default::default(),
            order: None,
        };
        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &std::collections::HashMap::<transitus_core::model::SessionId, _>::new(),
            &ProxyMode::System,
            false,
        )
        .expect("spec");
        let _ = h
            .sessions
            .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);

        let open = open_work(&mut h, &rdp, &panels, &sftp);
        assert!(
            matches!(
                open[..],
                [Activity::Session {
                    protocol: SessionProtocol::LocalShell,
                    link: LinkState::Connecting | LinkState::Connected,
                }]
            ),
            "{open:?}"
        );
        assert!(open[0].is_active());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_terminal_session_is_open_work_until_it_is_disconnected() {
        let mut h = Harness::new(Recording(RecordingTransport::new()));
        let (rdp, panels, sftp) = (
            RdpSessions::default(),
            Panels::default(),
            SftpHost::default(),
        );
        assert!(open_work(&mut h, &rdp, &panels, &sftp).is_empty());

        let spec = ConnectSpec::quick(
            &QuickConnect {
                protocol: QuickProtocol::Telnet,
                username: None,
                host: "127.0.0.1".into(),
                port: 23,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .expect("spec");
        let _ = h
            .sessions
            .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
        let tab = h.sessions.tabs().next().expect("a session tab");

        let open = open_work(&mut h, &rdp, &panels, &sftp);
        assert_eq!(open.len(), 1);
        assert!(
            matches!(
                open[0],
                Activity::Session {
                    protocol: SessionProtocol::Telnet,
                    link: LinkState::Connecting | LinkState::Connected,
                }
            ),
            "{open:?}"
        );
        assert!(open[0].is_active());

        h.sessions.disconnect(tab);
        let open = open_work(&mut h, &rdp, &panels, &sftp);
        assert!(
            open.iter().all(|activity| !activity.is_active()),
            "a disconnected tab is not active: {open:?}"
        );
    }

    #[test]
    fn running_scripts_and_transfers_count_when_no_session_is_open() {
        let mut h = Harness::new(Recording(RecordingTransport::new()));
        let (rdp, sftp) = (RdpSessions::default(), SftpHost::default());
        let mut panels = Panels::default();
        panels
            .register(ScriptsPanel::default(), crate::panels::Slot::Bottom)
            .expect("register");

        // A registered, idle scripts panel and no SFTP panel add nothing.
        assert!(open_work(&mut h, &rdp, &panels, &sftp).is_empty());

        let scripts = panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .expect("scripts panel");
        scripts.started(
            crate::automation::panel::RunId(1),
            "backup".into(),
            transitus_script::api::CancelToken::new(),
        );
        let open = open_work(&mut h, &rdp, &panels, &sftp);
        assert_eq!(open, [Activity::RunningScript]);
        assert!(open[0].is_active());
    }
}
