//! A terminal or file connect resolves its session through the protocol profiles: every unit the
//! session leaves unset comes from its configured profile or its protocol's default profile, for
//! the destination, each jump host and every reconnect. A quick connect takes the default
//! profile's behaviour, port and user name, never its jump host or forwards, and its credential
//! only over Telnet or FTP with the cleartext opt-in.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use transitus_core::model::{
    AlgorithmChoice, ColorProfileId, CredentialChoice, CredentialRef, ForwardingFeature,
    FtpProtocolProfile, FtpSecurity, FtpSessionConfig, HighlightProfileId, KeepaliveProfileId,
    PortForwardSpec, ProfileChoice, ProtocolConfig, ProxyChoice, ProxyRef, ScpProtocolProfile,
    SerialProtocolProfile, SerialSessionConfig, Session, SessionId, SftpProtocolProfile,
    SshAuthMethod, SshConfigProfileId, SshForwardingGate, SshProtocolProfile, SshSessionConfig,
    SshSessionOptions, TelnetProtocolProfile, TelnetSessionConfig, TransferLimit, TransferMode,
    X11Mode, X11Settings,
};
use transitus_core::profiles::{ProfileKind, Profiles};
use transitus_core::settings::{ProxyConfig, ProxyKind, ProxyMode};
use transitus_core::storage::TypedStore;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::BoxFuture;
use transitus_ssh::jump::JumpHop;
use transitus_ssh::known_hosts::HostName;
use transitus_ssh::russh::keys::PublicKeyOrCertificate;
use transitus_ssh::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier, PinnedHostKeys};

use super::super::spec::{FileProtocol, SessionKey, SpecError, SshTarget, profiles_in};
use super::{
    ConnectSpec, ConnectionState, Harness, PromptHub, QuickProtocol, Recording, RecordingTransport,
    SERIAL_PORT, SSH_PASSWORD, SshServer, TabId, Target, close_tab, is_connected, saved,
    states_until, system,
};
use crate::panels::session_tree::parse_quick_connect;
use crate::session::test_support::wait_until;

/// Saves `profile` under `dir`; `default` makes it the default profile of its protocol.
pub(super) fn store_profile<P: ProfileKind>(dir: &Path, profile: &P, default: bool) {
    let mut profiles = Profiles::<P>::open(dir).expect("profiles");
    profiles.store.save(profile).expect("save the profile");
    if default {
        profiles
            .set_default(Some(profile.id()))
            .expect("make it the default");
    }
}

/// Stores `session` under `dir`; the file leaves out the `keys` of the units it leaves unset.
pub(super) fn store_unpinned(dir: &Path, session: &Session, keys: &[&str]) {
    let store = TypedStore::<Session>::open(dir, 5).expect("session store");
    store.save(session).expect("save");
    let file = store.dir().join(format!("{}.toml", session.id.0));
    let text = std::fs::read_to_string(&file).expect("read the file");
    let written = text.lines().any(|line| {
        keys.iter()
            .any(|key| line.trim_start().starts_with(&format!("{key} =")))
    });
    assert!(!written, "{keys:?} are written: {text}");
}

/// An SSH session to `<name>.lan` that sets nothing else.
pub(super) fn bare_ssh(name: &str) -> SshSessionConfig {
    SshSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: format!("{name}.lan"),
        port: None,
        auth_method: None,
        algorithm_profile: None,
        credential: None,
        proxy: None,
        username: None,
        transfer_mode: None,
        transfer_limit: None,
        options: SshSessionOptions::default(),
    }
}

pub(super) fn bare_telnet(host: &str) -> TelnetSessionConfig {
    TelnetSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: host.into(),
        port: None,
        terminal_type: None,
        credential: None,
        proxy: None,
        allow_cleartext_credential: None,
    }
}

pub(super) fn bare_ftp(host: &str) -> FtpSessionConfig {
    FtpSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: host.into(),
        port: None,
        security: None,
        username: None,
        credential: None,
        passive: None,
        transfer_limit: None,
        proxy: None,
        allow_cleartext_credential: None,
    }
}

fn bare_serial(port: &str) -> SerialSessionConfig {
    SerialSessionConfig {
        port: port.into(),
        baud_rate: None,
        data_bits: None,
        parity: None,
        stop_bits: None,
        flow_control: None,
        credential: None,
    }
}

fn via(session: &Session) -> ProxyChoice {
    ProxyChoice::Via(ProxyRef::Session(session.id))
}

/// The spec of `session` over the profiles under `dir`, its jump hosts found among `others`.
fn spec_in(
    dir: &Path,
    session: &Session,
    others: &[&Session],
    proxy: &ProxyMode,
    locked_proxy: bool,
) -> Result<ConnectSpec, SpecError> {
    let lookup: HashMap<SessionId, Session> = others
        .iter()
        .copied()
        .chain([session])
        .map(|session| (session.id, session.clone()))
        .collect();
    ConnectSpec::from_session(session, &profiles_in(dir), &lookup, proxy, locked_proxy)
}

pub(super) fn spec_of(dir: &Path, session: &Session) -> ConnectSpec {
    spec_in(dir, session, &[], &ProxyMode::System, false).expect("spec")
}

pub(super) fn ssh_target(spec: &ConnectSpec) -> &SshTarget {
    let Target::Ssh(ssh) = &spec.target else {
        panic!("not SSH: {spec:?}");
    };
    ssh
}

pub(super) fn quick_in(dir: &Path, protocol: QuickProtocol, entry: &str) -> ConnectSpec {
    let request = parse_quick_connect(protocol, entry).expect("entry");
    ConnectSpec::quick(&request, &profiles_in(dir), &ProxyMode::System).expect("spec")
}

#[test]
fn the_ssh_profile_reaches_the_connect_and_the_sessions_own_values_win() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (credential, algorithms) = (CredentialRef::random(), SshConfigProfileId::random());
    let (color, highlight) = (ColorProfileId::random(), HighlightProfileId::random());
    let keepalive = KeepaliveProfileId::random();
    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.endpoint.port = Some(2222);
    profile.ssh.auth_method = Some(SshAuthMethod::KeyboardInteractive);
    profile.ssh.algorithms = Some(AlgorithmChoice::Profile(algorithms));
    profile.ssh_extras.transfer_mode = Some(TransferMode::Scp);
    profile.login.user_name = Some("ops".into());
    profile.login.credential = Some(CredentialChoice::Use(credential));
    profile.keepalive.keepalive = Some(ProfileChoice::Use(keepalive));
    profile.terminal.color_profile = Some(ProfileChoice::Use(color));
    profile.terminal.highlight_profile = Some(ProfileChoice::Use(highlight));
    store_profile(dir.path(), &profile, true);

    let inherited = spec_of(
        dir.path(),
        &saved("router", ProtocolConfig::Ssh(bare_ssh("router"))),
    );

    let ssh = ssh_target(&inherited);
    let (host, port) = inherited.host_port().expect("network");
    assert_eq!((host, port), ("router.lan", 2222));
    assert_eq!(
        HostName::new(host, port).expect("host").lookup(),
        "[router.lan]:2222",
        "the host key is looked up under the inherited port"
    );
    assert_eq!(ssh.auth_method, SshAuthMethod::KeyboardInteractive);
    assert_eq!(ssh.algorithm_profile, Some(algorithms));
    assert_eq!(ssh.transfer_mode, TransferMode::Scp);
    assert_eq!(ssh.username.as_deref(), Some("ops"));
    assert!(!inherited.needs_username());
    assert_eq!(ssh.credential, Some(credential));
    let terminal = &inherited.terminal;
    assert_eq!(
        terminal.keepalive_profile,
        Some(ProfileChoice::Use(keepalive))
    );
    assert_eq!(terminal.color_profile, Some(ProfileChoice::Use(color)));
    assert_eq!(
        terminal.highlight_profile,
        Some(ProfileChoice::Use(highlight))
    );

    let own_credential = CredentialRef::random();
    let mut own = saved(
        "router",
        ProtocolConfig::Ssh(SshSessionConfig {
            port: Some(22),
            auth_method: Some(SshAuthMethod::Agent),
            algorithm_profile: Some(SshConfigProfileId::random()),
            credential: Some(CredentialChoice::Use(own_credential)),
            username: Some("me".into()),
            transfer_mode: Some(TransferMode::Sftp),
            ..bare_ssh("router")
        }),
    );
    own.terminal.color_profile = Some(ProfileChoice::Off);
    own.terminal.keepalive_profile = Some(ProfileChoice::Off);

    let spec = spec_of(dir.path(), &own);

    let ssh = ssh_target(&spec);
    assert_eq!(spec.host_port(), Some(("router.lan", 22)));
    assert_eq!(ssh.auth_method, SshAuthMethod::Agent);
    assert_ne!(ssh.algorithm_profile, Some(algorithms));
    assert_eq!(ssh.transfer_mode, TransferMode::Sftp);
    assert_eq!(
        (ssh.username.as_deref(), ssh.credential),
        (Some("me"), Some(own_credential))
    );
    assert_eq!(spec.terminal.color_profile, Some(ProfileChoice::Off));
    assert_eq!(spec.terminal.keepalive_profile, Some(ProfileChoice::Off));
    assert_eq!(
        spec.terminal.highlight_profile,
        Some(ProfileChoice::Use(highlight)),
        "a unit the session leaves unset still comes from the profile"
    );
}

#[test]
fn sftp_and_scp_sessions_inherit_from_their_own_protocol_profiles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let mut sftp = SftpProtocolProfile::empty("Files".into());
    sftp.endpoint.port = Some(2200);
    sftp.ssh.auth_method = Some(SshAuthMethod::Password);
    sftp.login.user_name = Some("deploy".into());
    sftp.login.credential = Some(CredentialChoice::Use(credential));
    store_profile(dir.path(), &sftp, true);
    let mut scp = ScpProtocolProfile::empty("Copies".into());
    scp.endpoint.port = Some(2300);
    scp.ssh.auth_method = Some(SshAuthMethod::KeyboardInteractive);
    store_profile(dir.path(), &scp, true);

    let spec = spec_of(
        dir.path(),
        &saved("files", ProtocolConfig::Sftp(bare_ssh("files"))),
    );
    assert_eq!(spec.files, Some(FileProtocol::Sftp));
    let ssh = ssh_target(&spec);
    assert_eq!(
        (
            ssh.port,
            &ssh.auth_method,
            ssh.username.as_deref(),
            ssh.credential
        ),
        (
            2200,
            &SshAuthMethod::Password,
            Some("deploy"),
            Some(credential)
        )
    );

    let spec = spec_of(
        dir.path(),
        &saved("copies", ProtocolConfig::Scp(bare_ssh("copies"))),
    );
    assert_eq!(spec.files, Some(FileProtocol::Scp));
    let ssh = ssh_target(&spec);
    assert_eq!(
        (
            ssh.port,
            &ssh.auth_method,
            ssh.username.as_deref(),
            ssh.credential
        ),
        (2300, &SshAuthMethod::KeyboardInteractive, None, None),
        "the SFTP profile does not reach an SCP session"
    );
}

#[test]
fn the_transfer_limit_is_five_unless_the_session_or_its_profile_says_otherwise() {
    let dir = tempfile::tempdir().expect("tempdir");
    let limit = |n| TransferLimit::limited(n).expect("in range");
    let sftp_of = |dir: &Path, own: Option<TransferLimit>| {
        let mut config = bare_ssh("files");
        config.transfer_limit = own;
        spec_of(dir, &saved("files", ProtocolConfig::Sftp(config)))
    };
    assert_eq!(sftp_of(dir.path(), None).transfer_limit(), limit(5));

    let mut sftp = SftpProtocolProfile::empty("Files".into());
    sftp.transfer.transfer_limit = Some(limit(9));
    store_profile(dir.path(), &sftp, true);
    let mut ssh = SshProtocolProfile::empty("Lab".into());
    ssh.transfer.transfer_limit = Some(TransferLimit::Unlimited);
    store_profile(dir.path(), &ssh, true);
    let mut ftp = FtpProtocolProfile::empty("Plain".into());
    ftp.transfer.transfer_limit = Some(limit(2));
    store_profile(dir.path(), &ftp, true);

    assert_eq!(sftp_of(dir.path(), None).transfer_limit(), limit(9));
    assert_eq!(
        sftp_of(dir.path(), Some(limit(64))).transfer_limit(),
        limit(64),
        "the session wins over its profile"
    );
    let spec = spec_of(
        dir.path(),
        &saved("router", ProtocolConfig::Ssh(bare_ssh("router"))),
    );
    assert_eq!(spec.transfer_limit(), TransferLimit::Unlimited);
    let spec = spec_of(
        dir.path(),
        &saved("scp", ProtocolConfig::Scp(bare_ssh("scp"))),
    );
    assert_eq!(
        spec.transfer_limit(),
        limit(5),
        "the SFTP profile does not reach an SCP session"
    );
    let spec = spec_of(
        dir.path(),
        &saved("ftp", ProtocolConfig::Ftp(bare_ftp("ftp"))),
    );
    assert_eq!(spec.transfer_limit(), limit(2));
}

#[test]
fn the_telnet_serial_and_ftp_profiles_reach_the_connect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keepalive = KeepaliveProfileId::random();
    let mut telnet = TelnetProtocolProfile::empty("Switches".into());
    telnet.endpoint.port = Some(2323);
    telnet.telnet.terminal_type = Some("vt220".into());
    telnet.keepalive.keepalive = Some(ProfileChoice::Use(keepalive));
    store_profile(dir.path(), &telnet, true);
    let mut serial = SerialProtocolProfile::empty("Consoles".into());
    serial.serial.baud_rate = Some(38_400);
    store_profile(dir.path(), &serial, true);
    let mut ftp = FtpProtocolProfile::empty("Uploads".into());
    ftp.ftp.security = Some(FtpSecurity::ImplicitTls);
    ftp.ftp.passive = Some(false);
    ftp.login.user_name = Some("uploader".into());
    store_profile(dir.path(), &ftp, true);

    let spec = spec_of(
        dir.path(),
        &saved("switch", ProtocolConfig::Telnet(bare_telnet("sw.lan"))),
    );
    let Target::Telnet { config, .. } = &spec.target else {
        panic!("{spec:?}");
    };
    assert_eq!(config.terminal_type.as_deref(), Some("vt220"));
    assert_eq!(spec.host_port(), Some(("sw.lan", 2323)));
    assert_eq!(
        spec.terminal.keepalive_profile,
        Some(ProfileChoice::Use(keepalive))
    );

    let spec = spec_of(
        dir.path(),
        &saved("console", ProtocolConfig::Serial(bare_serial("COM7"))),
    );
    let Target::Serial(line) = &spec.target else {
        panic!("{spec:?}");
    };
    assert_eq!(line.baud_rate, Some(38_400));
    let own = SerialSessionConfig {
        baud_rate: Some(115_200),
        ..bare_serial("COM7")
    };
    let spec = spec_of(dir.path(), &saved("console", ProtocolConfig::Serial(own)));
    let Target::Serial(line) = &spec.target else {
        panic!("{spec:?}");
    };
    assert_eq!(
        line.baud_rate,
        Some(115_200),
        "the session's own baud rate wins"
    );

    let spec = spec_of(
        dir.path(),
        &saved("uploads", ProtocolConfig::Ftp(bare_ftp("files.lan"))),
    );
    let Target::Ftp(target) = &spec.target else {
        panic!("{spec:?}");
    };
    let settings = target.config.settings();
    assert_eq!(
        (settings.security, settings.passive),
        (FtpSecurity::ImplicitTls, false)
    );
    assert_eq!(
        spec.host_port(),
        Some(("files.lan", 990)),
        "the port of the inherited security"
    );
    assert_eq!(target.config.username.as_deref(), Some("uploader"));

    ftp.endpoint.port = Some(2222);
    store_profile(dir.path(), &ftp, true);
    let spec = spec_of(
        dir.path(),
        &saved("uploads", ProtocolConfig::Ftp(bare_ftp("files.lan"))),
    );
    assert_eq!(
        spec.host_port(),
        Some(("files.lan", 2222)),
        "the FTPS certificate pin is kept for files.lan:2222"
    );
}

#[test]
fn a_jump_host_from_the_profile_is_dialled_and_resolves_its_own_profile() {
    let dir = tempfile::tempdir().expect("tempdir");
    let hop_credential = CredentialRef::random();
    let mut hops = SshProtocolProfile::empty("Bastions".into());
    hops.endpoint.port = Some(2022);
    hops.login.user_name = Some("hop".into());
    hops.login.credential = Some(CredentialChoice::Use(hop_credential));
    hops.connect_through.connect_through = Some(ProxyChoice::Direct);
    store_profile(dir.path(), &hops, false);
    let mut bastion = saved("bastion", ProtocolConfig::Ssh(bare_ssh("bastion")));
    bastion.protocol_profile = Some(hops.id);
    let mut lab = SshProtocolProfile::empty("Lab".into());
    lab.endpoint.port = Some(2222);
    lab.connect_through.connect_through = Some(via(&bastion));
    store_profile(dir.path(), &lab, true);
    let target = saved("inner", ProtocolConfig::Ssh(bare_ssh("inner")));

    let spec =
        spec_in(dir.path(), &target, &[&bastion], &ProxyMode::System, false).expect("a chain");

    let chain = ssh_target(&spec)
        .chain
        .as_ref()
        .expect("through the bastion");
    let [JumpHop::Ssh(hop)] = chain.hops() else {
        panic!("{chain:?}");
    };
    assert_eq!(
        (hop.host.as_str(), hop.port, hop.credential),
        ("bastion.lan", 2022, Some(hop_credential))
    );
    assert_eq!(
        hop.ssh_config().and_then(SshSessionConfig::login_name),
        Some("hop")
    );
    assert_eq!(spec.host_port(), Some(("inner.lan", 2222)));
}

#[test]
fn a_loop_that_exists_only_through_the_profile_fails_before_connecting() {
    let dir = tempfile::tempdir().expect("tempdir");
    let jump = saved("S", ProtocolConfig::Ssh(bare_ssh("s")));
    let mut profile = SshProtocolProfile::empty("Through S".into());
    profile.connect_through.connect_through = Some(via(&jump));
    store_profile(dir.path(), &profile, true);
    let target = saved("A", ProtocolConfig::Ssh(bare_ssh("a")));

    let refused = spec_in(dir.path(), &target, &[&jump], &ProxyMode::System, false);

    assert!(
        matches!(&refused, Err(SpecError::Chain(text)) if text.starts_with("cycle detected")),
        "{refused:?}"
    );
}

fn forward(port: u16) -> PortForwardSpec {
    PortForwardSpec::Dynamic {
        bind_addr: "127.0.0.1".into(),
        bind_port: port,
        allow_non_loopback_bind: false,
        socks_auth_required: false,
        credential: None,
    }
}

#[test]
fn the_forwarding_gate_restricts_inherited_forwarding_like_the_sessions_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = SshProtocolProfile::empty("Forwarding".into());
    profile.ssh_extras.agent_forwarding = Some(true);
    profile.ssh_extras.x11 = Some(X11Settings {
        mode: X11Mode::Untrusted,
        ..X11Settings::default()
    });
    profile.ssh_extras.forwards = Some(vec![forward(1080)]);
    store_profile(dir.path(), &profile, true);
    let spec = spec_of(
        dir.path(),
        &saved("router", ProtocolConfig::Ssh(bare_ssh("router"))),
    );
    let options = &ssh_target(&spec).options;
    assert!(options.agent_forwarding && options.x11.mode == X11Mode::Untrusted);
    assert_eq!(options.forwards, [forward(1080)]);

    let closed = spec.with_forwarding_gate(&SshForwardingGate {
        port_forwarding: false,
        non_loopback_binds: false,
        agent: false,
        x11: false,
    });

    let ssh = ssh_target(&closed);
    assert!(ssh.options.forwards.is_empty() && !ssh.options.agent_forwarding);
    assert_eq!(ssh.options.x11.mode, X11Mode::Off);
    assert_eq!(
        ssh.denied,
        [
            ForwardingFeature::PortForwarding,
            ForwardingFeature::AgentForwarding,
            ForwardingFeature::X11Forwarding
        ]
    );
}

#[test]
fn the_sessions_forward_list_replaces_the_profiles_whole() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = SshProtocolProfile::empty("Forwarding".into());
    profile.ssh_extras.forwards = Some(vec![forward(1080), forward(1081)]);
    store_profile(dir.path(), &profile, true);
    let with = |forwards: Vec<PortForwardSpec>| {
        let mut ssh = bare_ssh("router");
        ssh.options.forwards = Some(forwards);
        saved("router", ProtocolConfig::Ssh(ssh))
    };

    let one = spec_of(dir.path(), &with(vec![forward(9000)]));
    let none = spec_of(dir.path(), &with(Vec::new()));

    assert_eq!(ssh_target(&one).options.forwards, [forward(9000)]);
    assert!(
        ssh_target(&none).options.forwards.is_empty(),
        "an empty list of its own opens no forward"
    );
}

#[test]
fn a_locked_proxy_ignores_the_jump_host_of_the_profile_and_keeps_the_app_wide_proxy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let jump = saved("bastion", ProtocolConfig::Ssh(bare_ssh("bastion")));
    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.connect_through.connect_through = Some(via(&jump));
    store_profile(dir.path(), &profile, true);
    let mut jump = jump;
    *jump.protocol.proxy_mut().expect("network") = Some(ProxyChoice::Direct);
    let target = saved("inner", ProtocolConfig::Ssh(bare_ssh("inner")));
    let app_proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "socks.corp".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: transitus_core::model::SocksVersion::V5,
    });

    let open = spec_in(dir.path(), &target, &[&jump], &app_proxy, false).expect("open");
    let locked = spec_in(dir.path(), &target, &[&jump], &app_proxy, true).expect("locked");

    let hosts = |spec: &ConnectSpec| -> Vec<String> {
        let chain = ssh_target(spec).chain.as_ref().expect("a chain");
        chain
            .hops()
            .iter()
            .map(|hop| hop.host().to_owned())
            .collect()
    };
    assert_eq!(
        hosts(&open),
        ["socks.corp", "bastion.lan"],
        "unlocked, the inherited jump host is dialled"
    );
    assert_eq!(hosts(&locked), ["socks.corp"]);
}

#[test]
fn a_reconnect_reads_the_profiles_as_they_are_stored_now() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    let mut default = SshProtocolProfile::empty("Default".into());
    default.endpoint.port = Some(2222);
    default.login.user_name = Some("ops".into());
    default.keepalive.keepalive = Some(ProfileChoice::Off);
    store_profile(&dir, &default, true);
    let mut session = saved("router", ProtocolConfig::Ssh(bare_ssh("router")));
    store_unpinned(&dir, &session, &["port"]);
    let current = spec_of(&dir, &session);
    assert_eq!(current.host_port(), Some(("router.lan", 2222)));

    let keepalive = KeepaliveProfileId::random();
    default.endpoint.port = Some(2200);
    default.keepalive.keepalive = Some(ProfileChoice::Use(keepalive));
    store_profile(&dir, &default, true);
    let again = h
        .sessions
        .spec_again(&current, &h.effective, &h.locked)
        .expect("a spec");
    assert_eq!(again.host_port(), Some(("router.lan", 2200)));
    assert_eq!(
        again.terminal.keepalive_profile,
        Some(ProfileChoice::Use(keepalive))
    );

    let mut configured = SshProtocolProfile::empty("Configured".into());
    configured.endpoint.port = Some(2300);
    store_profile(&dir, &configured, false);
    session.protocol_profile = Some(configured.id);
    store_unpinned(&dir, &session, &["port"]);
    let again = h
        .sessions
        .spec_again(&current, &h.effective, &h.locked)
        .expect("a spec");
    assert_eq!(again.host_port(), Some(("router.lan", 2300)));

    TypedStore::<SshProtocolProfile>::open(&dir, 1)
        .expect("profile store")
        .delete(configured.id)
        .expect("delete the profile file");
    let again = h
        .sessions
        .spec_again(&current, &h.effective, &h.locked)
        .expect("a spec");
    assert_eq!(
        again.host_port(),
        Some(("router.lan", 2200)),
        "a deleted configured profile falls back to the default"
    );
}

#[test]
fn a_quick_connect_takes_the_default_profiles_behaviour_port_and_user_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let jump = saved("bastion", ProtocolConfig::Ssh(bare_ssh("bastion")));
    let mut profile = SshProtocolProfile::empty("Default".into());
    profile.endpoint.port = Some(2222);
    profile.ssh.auth_method = Some(SshAuthMethod::Password);
    profile.ssh_extras.agent_forwarding = Some(true);
    profile.ssh_extras.forwards = Some(vec![forward(1080)]);
    profile.login.user_name = Some("ops".into());
    profile.login.credential = Some(CredentialChoice::Use(CredentialRef::random()));
    profile.connect_through.connect_through = Some(via(&jump));
    store_profile(dir.path(), &profile, true);

    let spec = quick_in(dir.path(), QuickProtocol::Ssh, "db.lan");

    let ssh = ssh_target(&spec);
    assert_eq!(spec.host_port(), Some(("db.lan", 2222)));
    assert_eq!(ssh.auth_method, SshAuthMethod::Password);
    assert!(ssh.options.agent_forwarding, "behaviour units apply");
    assert_eq!(ssh.username.as_deref(), Some("ops"));
    assert_eq!(ssh.credential, None, "never the profile's credential");
    assert_eq!(ssh.chain, None, "never the profile's jump host");
    assert!(
        ssh.options.forwards.is_empty(),
        "never the profile's forwards"
    );
    assert_eq!(spec.key.to_string(), "quick:ssh:db.lan:2222");
    assert_eq!(spec.title, "db.lan:2222");

    let typed = quick_in(dir.path(), QuickProtocol::Ssh, "alice@db.lan:22");
    assert_eq!(typed.host_port(), Some(("db.lan", 22)), "a typed port wins");
    assert_eq!(typed.username(), Some("alice"), "a typed user wins");

    profile.endpoint.port = Some(2200);
    store_profile(dir.path(), &profile, true);
    let SessionKey::Quick(restored) = spec.key.to_string().parse().expect("key") else {
        panic!("a quick key");
    };
    let again =
        ConnectSpec::quick(&restored, &profiles_in(dir.path()), &ProxyMode::System).expect("spec");
    assert_eq!(
        again.host_port(),
        Some(("db.lan", 2222)),
        "a restored tab dials the port it connected to"
    );
}

#[test]
fn a_quick_connect_uses_a_profile_credential_only_over_telnet_or_ftp_with_the_opt_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let mut telnet = TelnetProtocolProfile::empty("Devices".into());
    telnet.login.credential = Some(CredentialChoice::Use(credential));
    let mut ftp = FtpProtocolProfile::empty("Uploads".into());
    ftp.login.credential = Some(CredentialChoice::Use(credential));
    ftp.login.user_name = Some("uploader".into());
    let mut ssh = SshProtocolProfile::empty("Servers".into());
    ssh.login.credential = Some(CredentialChoice::Use(credential));
    store_profile(dir.path(), &ssh, true);
    let quick = |protocol| quick_in(dir.path(), protocol, "host.lan");
    let telnet_credential = |spec: &ConnectSpec| {
        let Target::Telnet { config, .. } = &spec.target else {
            panic!("{spec:?}");
        };
        config.credential.and_then(CredentialChoice::id)
    };
    let ftp_login = |spec: &ConnectSpec| {
        let Target::Ftp(target) = &spec.target else {
            panic!("{spec:?}");
        };
        (
            target.config.credential.and_then(CredentialChoice::id),
            target.config.username.clone(),
        )
    };

    for opt_in in [None, Some(false)] {
        telnet.cleartext.allow_cleartext_credential = opt_in;
        ftp.cleartext.allow_cleartext_credential = opt_in;
        store_profile(dir.path(), &telnet, true);
        store_profile(dir.path(), &ftp, true);
        assert_eq!(telnet_credential(&quick(QuickProtocol::Telnet)), None);
        assert_eq!(ftp_login(&quick(QuickProtocol::Ftp)), (None, None));
    }

    telnet.cleartext.allow_cleartext_credential = Some(true);
    ftp.cleartext.allow_cleartext_credential = Some(true);
    store_profile(dir.path(), &telnet, true);
    store_profile(dir.path(), &ftp, true);
    assert_eq!(
        telnet_credential(&quick(QuickProtocol::Telnet)),
        Some(credential)
    );
    assert_eq!(
        ftp_login(&quick(QuickProtocol::Ftp)),
        (Some(credential), Some("uploader".to_owned()))
    );
    assert_eq!(
        ssh_target(&quick(QuickProtocol::Ssh)).credential,
        None,
        "an SSH quick connect never gets one"
    );
}

#[test]
fn without_protocol_profiles_a_quick_connect_is_what_it_always_was() {
    let dir = tempfile::tempdir().expect("tempdir");

    let ssh = quick_in(dir.path(), QuickProtocol::Ssh, "db.lan");
    let target = ssh_target(&ssh);
    assert_eq!(ssh.host_port(), Some(("db.lan", 22)));
    assert_eq!(target.auth_method, SshAuthMethod::PublicKey);
    assert_eq!(target.transfer_mode, TransferMode::default());
    assert_eq!(target.options, Default::default());
    assert_eq!(
        (target.username.as_deref(), target.credential),
        (None, None)
    );
    assert!(ssh.needs_username());

    let telnet = quick_in(dir.path(), QuickProtocol::Telnet, "sw.lan");
    let Target::Telnet { config, chain, .. } = &telnet.target else {
        panic!("{telnet:?}");
    };
    assert_eq!(
        config.terminal_type.as_deref(),
        Some(transitus_telnet::negotiate::FALLBACK_TERMINAL_TYPE)
    );
    assert_eq!((config.dial_port(), chain), (23, &None));

    let ftp = quick_in(dir.path(), QuickProtocol::Ftp, "files.lan");
    let Target::Ftp(target) = &ftp.target else {
        panic!("{ftp:?}");
    };
    assert_eq!(target.config.settings().security, FtpSecurity::ExplicitTls);
    assert_eq!(ftp.host_port(), Some(("files.lan", 21)));
    assert_eq!(ftp.files, Some(FileProtocol::Ftp));
}

#[test]
fn a_quick_tab_reconnects_with_the_terminal_settings_of_the_default_profile_now() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    let current = quick_in(&dir, QuickProtocol::Telnet, "sw.lan");
    assert_eq!(current.terminal.keepalive_profile, Some(ProfileChoice::Off));

    let keepalive = KeepaliveProfileId::random();
    let mut profile = TelnetProtocolProfile::empty("Devices".into());
    profile.keepalive.keepalive = Some(ProfileChoice::Use(keepalive));
    profile.endpoint.port = Some(2323);
    store_profile(&dir, &profile, true);
    let again = h
        .sessions
        .spec_again(&current, &h.effective, &h.locked)
        .expect("a spec");

    assert_eq!(
        again.terminal.keepalive_profile,
        Some(ProfileChoice::Use(keepalive))
    );
    assert_eq!(
        again.host_port(),
        Some(("sw.lan", 23)),
        "the port it connected to"
    );
}

/// A verifier that accepts the test server's key and records where it was asked about.
struct Recorded {
    inner: PinnedHostKeys,
    asked: Arc<Mutex<Vec<(String, u16)>>>,
}

impl HostKeyVerifier for Recorded {
    fn verify<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision> {
        self.asked
            .lock()
            .expect("asked")
            .push((context.host.clone(), context.port));
        self.inner.verify(context, key)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_session_dials_the_port_and_user_of_its_default_profile() {
    let server = SshServer::start().await;
    let port = server.addr.port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let verifier = Arc::new(Recorded {
        inner: PinnedHostKeys::new(Some(server.host_key.clone())),
        asked: asked.clone(),
    });
    let (hub, rx) = PromptHub::new();
    let mut h =
        Harness::new(system(verifier, hub, FakeBackend::new())).answering(rx, Some(SSH_PASSWORD));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.endpoint.port = Some(port);
    profile.login.user_name = Some("alice".into());
    profile.ssh.auth_method = Some(SshAuthMethod::Password);
    store_profile(&dir, &profile, true);
    let session = saved(
        "lab",
        ProtocolConfig::Ssh(SshSessionConfig {
            host: "127.0.0.1".into(),
            ..bare_ssh("lab")
        }),
    );
    store_unpinned(&dir, &session, &["port"]);

    let before: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    let tab = h
        .sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a tab");
    states_until(&mut h, tab, is_connected).await;

    assert_eq!(
        asked.lock().expect("asked").as_slice(),
        [("127.0.0.1".to_owned(), port)]
    );
    assert_eq!(
        h.sessions.spec(tab).expect("spec").username(),
        Some("alice")
    );
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replugged_serial_port_reopens_with_the_line_settings_of_its_profile_now() {
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> = Arc::new(PinnedHostKeys::new(None));
    let mut connector = system(verifier, hub, ports.clone());
    let data = tempfile::tempdir().expect("data");
    connector.env.data_dir = Some(data.path().to_owned());
    let mut h = Harness::new(connector).answering(rx, None);
    h.sessions.set_data_dir(data.path());
    let mut profile = SerialProtocolProfile::empty("Consoles".into());
    profile.serial.baud_rate = Some(38_400);
    store_profile(data.path(), &profile, true);
    let session = saved("console", ProtocolConfig::Serial(bare_serial(SERIAL_PORT)));
    store_unpinned(data.path(), &session, &["baud_rate"]);
    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    let tab = h.sessions.tabs().last().expect("a tab");
    states_until(&mut h, tab, is_connected).await;
    let baud = |ports: &FakeBackend| ports.opens().pop().expect("an open").1.baud_rate;
    assert_eq!(baud(&ports), 38_400);

    ports.unplug(SERIAL_PORT);
    states_until(&mut h, tab, |state| *state == ConnectionState::Reconnecting).await;
    profile.serial.baud_rate = Some(19_200);
    store_profile(data.path(), &profile, true);
    ports.plug(SERIAL_PORT);
    states_until(&mut h, tab, is_connected).await;

    assert_eq!(baud(&ports), 19_200);
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[test]
fn a_tab_takes_the_input_options_its_session_and_profile_resolve_to() {
    use crate::widgets::terminal::InputConfig;

    let dir = tempfile::tempdir().expect("tempdir");
    let router = saved("router", ProtocolConfig::Ssh(bare_ssh("router")));
    assert_eq!(
        spec_of(dir.path(), &router).input,
        InputConfig::default(),
        "no profile: the built-in options"
    );

    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.terminal.copy_on_select = Some(true);
    store_profile(dir.path(), &profile, true);

    let owned = InputConfig {
        copy_on_select: true,
        ..InputConfig::default()
    };
    assert_eq!(spec_of(dir.path(), &router).input, owned);
    let telnet = saved(
        "console",
        ProtocolConfig::Telnet(bare_telnet("console.lan")),
    );
    assert_eq!(
        spec_of(dir.path(), &telnet).input,
        InputConfig::default(),
        "the SSH profile does not reach a Telnet session"
    );
    assert_eq!(
        quick_in(dir.path(), QuickProtocol::Ssh, "box.lan").input,
        owned,
        "a quick connect takes the default profile"
    );

    let mut own = saved("own", ProtocolConfig::Telnet(bare_telnet("own.lan")));
    own.terminal.alternate_scroll = Some(false);
    assert_eq!(
        spec_of(dir.path(), &own).input,
        InputConfig {
            alternate_scroll: false,
            ..InputConfig::default()
        },
        "a unit the session sets is its own, the others come from below"
    );
}

#[test]
fn ssh_and_telnet_tabs_take_their_word_delimiters_and_serial_and_local_shell_keep_the_legacy_set() {
    use transitus_core::model::{DEFAULT_WORD_DELIMITERS, LocalShellConfig, WordDelimiters};

    use crate::widgets::terminal::LEGACY_WORD_DELIMITERS;

    let dir = tempfile::tempdir().expect("tempdir");
    let delimiters = |session: &Session| spec_of(dir.path(), session).input.word_delimiters;
    let router = saved("router", ProtocolConfig::Ssh(bare_ssh("router")));
    assert_eq!(&*delimiters(&router), DEFAULT_WORD_DELIMITERS);

    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.terminal.word_delimiters = WordDelimiters::new(",;");
    store_profile(dir.path(), &profile, true);
    assert_eq!(
        &*delimiters(&router),
        ",;",
        "the profile set beats the built-in one"
    );

    let mut own = router.clone();
    own.terminal.word_delimiters = WordDelimiters::new("|");
    assert_eq!(&*delimiters(&own), "|", "the session's own set wins");
    own.terminal.word_delimiters = WordDelimiters::new("  ");
    assert_eq!(
        &*delimiters(&own),
        ",;",
        "a blank set inherits the profile's"
    );

    let mut telnet = saved(
        "console",
        ProtocolConfig::Telnet(bare_telnet("console.lan")),
    );
    assert_eq!(&*delimiters(&telnet), DEFAULT_WORD_DELIMITERS);
    telnet.terminal.word_delimiters = WordDelimiters::new(":");
    assert_eq!(&*delimiters(&telnet), ":");

    for protocol in [
        ProtocolConfig::Serial(bare_serial("COM7")),
        ProtocolConfig::LocalShell(LocalShellConfig::default()),
    ] {
        let mut session = saved("local", protocol);
        session.terminal.word_delimiters = WordDelimiters::new(",;");
        assert_eq!(
            &*delimiters(&session),
            LEGACY_WORD_DELIMITERS,
            "{:?}",
            session.protocol
        );
    }
}

#[test]
fn a_saved_connect_reads_which_input_options_the_stored_session_decides() {
    use transitus_core::settings::{AdminPolicy, UserSettings, resolve_settings};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.terminal.confirm_multiline_paste = Some(false);
    store_profile(dir.path(), &profile, true);
    let router = saved("router", ProtocolConfig::Ssh(bare_ssh("router")));
    let telnet = saved(
        "console",
        ProtocolConfig::Telnet(bare_telnet("console.lan")),
    );
    let store = TypedStore::<Session>::open(dir.path(), 5).expect("session store");
    store.save(&router).expect("save");
    store.save(&telnet).expect("save");
    let mut sessions = super::Sessions::new(super::policy());
    sessions.set_data_dir(dir.path());
    let (effective, locked) =
        resolve_settings(&AdminPolicy::default(), None, &UserSettings::default());

    let owner = sessions
        .saved_spec(router.id, &effective, &locked)
        .expect("spec");
    let follower = sessions
        .saved_spec(telnet.id, &effective, &locked)
        .expect("spec");

    assert!(!owner.input.confirm_multiline_paste);
    assert!(follower.input.confirm_multiline_paste);
}

#[test]
fn the_paste_question_is_decided_by_the_session_else_the_profile_it_inherits_from() {
    use crate::session::spec::UnitHome;
    use transitus_core::model::ProfileProtocol;

    let dir = tempfile::tempdir().expect("tempdir");
    let store = TypedStore::<Session>::open(dir.path(), 5).expect("session store");
    let router = saved("router", ProtocolConfig::Ssh(bare_ssh("router")));
    let mut own = saved("own", ProtocolConfig::Ssh(bare_ssh("own")));
    own.terminal.confirm_multiline_paste = Some(true);
    store.save(&router).expect("save");
    store.save(&own).expect("save");
    let home =
        |key: &SessionKey| key.paste_question_home(Some(dir.path()), &profiles_in(dir.path()));
    let quick = SessionKey::Quick(super::quick_request(QuickProtocol::Ssh, 22));
    assert_eq!(
        home(&SessionKey::Saved(router.id)),
        None,
        "no profile to hold it"
    );
    assert_eq!(home(&quick), None);

    let default = SshProtocolProfile::empty("Default".into());
    store_profile(dir.path(), &default, true);
    let named = SshProtocolProfile::empty("Lab".into());
    store_profile(dir.path(), &named, false);
    let mut on_named = saved("named", ProtocolConfig::Ssh(bare_ssh("named")));
    on_named.protocol_profile = Some(named.id);
    store.save(&on_named).expect("save");

    let on_default = UnitHome::Profile(ProfileProtocol::Ssh, default.id);
    assert_eq!(home(&SessionKey::Saved(router.id)), Some(on_default));
    assert_eq!(home(&quick), Some(on_default));
    assert_eq!(
        home(&SessionKey::Saved(on_named.id)),
        Some(UnitHome::Profile(ProfileProtocol::Ssh, named.id))
    );
    assert_eq!(
        home(&SessionKey::Saved(own.id)),
        Some(UnitHome::Session(own.id))
    );

    assert_eq!(on_default.set_paste_question(dir.path(), false), Ok(true));
    assert_eq!(on_default.set_paste_question(dir.path(), false), Ok(false));
    assert!(!spec_of(dir.path(), &router).input.confirm_multiline_paste);
    assert_eq!(
        UnitHome::Session(own.id).set_paste_question(dir.path(), false),
        Ok(true)
    );
    let stored = store.load(own.id).expect("load").into_value();
    assert_eq!(stored.terminal.confirm_multiline_paste, Some(false));
}
