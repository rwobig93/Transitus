//! The live forward calls on the GUI host: only a connected SSH tab has forwards, and what the
//! session says about a refused forward reaches the script as the right kind of error.

use transitus_ssh::forward::ForwardKind;

use super::*;
use crate::session::forwards::{ActiveForwardInfo, ForwardKey};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tab_that_is_not_a_connected_ssh_tab_has_no_forwards_to_change() {
    let (mut h, tab, _transport) = connected().await;
    let mut rdp = RdpSessions::default();
    let mut live = Live {
        sessions: &mut h.sessions,
        rdp: &mut rdp,
        windows: &mut h.windows,
        data_dir: None,
        holds: TabHolds::default(),
    };

    let telnet = ask(
        |reply| HostCall::ForwardControl(api::TabId(tab.get()), reply),
        &mut live,
    );
    let missing = ask(
        |reply| HostCall::ForwardControl(api::TabId(u64::MAX), reply),
        &mut live,
    );

    let refused = telnet.expect_err("a Telnet tab");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert!(
        refused.message.contains("not a connected SSH tab"),
        "{refused}"
    );
    assert_eq!(missing.expect_err("no such tab").kind, ErrorKind::NotFound);
}

#[test]
fn a_running_forward_is_described_with_its_resolved_port_and_destination() {
    let local = host::forward_info(&ActiveForwardInfo {
        key: ForwardKey::from_number(4),
        kind: ForwardKind::local(8080, "db", 5432),
    });
    let socks = host::forward_info(&ActiveForwardInfo {
        key: ForwardKey::from_number(5),
        kind: ForwardKind::dynamic(1080),
    });

    assert_eq!(
        (local.id, local.kind, local.listen.as_str(), local.port),
        (4, api::ForwardType::Local, "127.0.0.1", 8080)
    );
    assert_eq!(local.destination.as_deref(), Some("db:5432"));
    assert_eq!((socks.kind, socks.port), (api::ForwardType::Dynamic, 1080));
    assert_eq!(socks.destination, None);
}

#[test]
fn a_policy_refusal_is_a_permission_error_and_a_lost_connection_is_unavailable() {
    let policy = host::forward_refusal(
        "binding 0.0.0.0 is beyond loopback, which policy forbids".to_owned(),
    );
    let disabled = host::forward_refusal("port forwarding is disabled by policy".to_owned());
    let gone = host::forward_refusal(crate::strings::SESSION_FORWARD_NOT_CONNECTED.to_owned());
    let bind = host::forward_refusal("could not bind 127.0.0.1:80: in use".to_owned());

    assert_eq!(policy.kind, ErrorKind::PermissionDenied);
    assert_eq!(disabled.kind, ErrorKind::PermissionDenied);
    assert_eq!(gone.kind, ErrorKind::Unavailable);
    assert_eq!(bind.kind, ErrorKind::InvalidRequest);
}
