use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64ct::{Base64, Encoding};
use tempfile::TempDir;
use transitus_core::button_bar::NoScriptEngine;
use transitus_core::logging::Secret;
use transitus_core::model::{
    FlowControl, PortForwardSpec, ProfileChoice, ProtocolConfig, ProxyRef, Session, SocksVersion,
    SshAuthMethod,
};
use transitus_import::{
    ConflictResolution, ForwardKind, ForwardPort, HostKeyLines, ImportBundle, ImportError,
    ImportPreview, ImportTarget, Importer, ItemKind, ItemStatus, MAX_FIELDS_PER_SESSION,
    MAX_REG_EXPORT_BYTES, MAX_SESSION_FILE_BYTES, PortForward, PuttyDir, PuttyHostKey, PuttyImport,
    PuttyImporter, PuttySource, Resolutions, SessionName, Stores,
};
use transitus_ssh::known_hosts::{KnownHostsStore, parse_known_hosts};
use transitus_vault::{EntryKind, KeyringKek, KeyringStore, Vault};
use uuid::Uuid;

mod common;
use common::ProtocolKeys;

const PROXY_PASSWORD: &str = "proxy-secret-sentinel";

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/putty")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn reg_import() -> PuttyImport {
    PuttyImporter::reg_export()
        .read(&fixture("sessions.reg"))
        .expect("the fixture imports")
}

fn session<'a>(bundle: &'a ImportBundle, name: &str) -> &'a Session {
    bundle
        .entities
        .sessions
        .iter()
        .find(|session| session.name == name)
        .unwrap_or_else(|| panic!("no session {name}"))
}

fn unmapped(bundle: &ImportBundle, item: &str) -> BTreeSet<String> {
    bundle
        .unmapped
        .iter()
        .filter(|field| field.item == item)
        .map(|field| field.field.clone())
        .collect()
}

fn reg_with(body: &str) -> Vec<u8> {
    format!(
        "Windows Registry Editor Version 5.00\n\n\
         [HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\s]\n{body}\n"
    )
    .into_bytes()
}

// --- mapping -------------------------------------------------------------------------

#[test]
fn a_registry_export_maps_ssh_telnet_and_serial_sessions() {
    let import = reg_import();
    let bundle = &import.bundle;

    let mut names: Vec<_> = bundle.entities.sessions.iter().map(|s| &s.name).collect();
    names.sort();
    assert_eq!(names, ["console", "router", "socks4 host", "web server"]);
    assert_eq!(bundle.entities.folders.len(), 1);
    assert_eq!(bundle.entities.folders[0].name, "PuTTY");
    assert!(
        bundle
            .entities
            .sessions
            .iter()
            .all(|s| s.folder == Some(bundle.entities.folders[0].id))
    );

    let web = session(bundle, "web server");
    let ProtocolConfig::Ssh(ssh) = &web.protocol else {
        panic!("ssh session");
    };
    assert_eq!(
        (ssh.host.as_str(), ssh.dial_port()),
        ("web.example.invalid", 2222)
    );
    // A key file makes public key authentication, the baseline, so it is left to inherit.
    assert_eq!(ssh.auth_method, None);
    assert_eq!(
        ssh.proxy,
        Some(
            ProxyRef::Http {
                host: "proxy.example.invalid".into(),
                port: 3128,
                credential: None,
                username: Some("proxyuser".into()),
            }
            .into()
        )
    );

    let ProtocolConfig::Telnet(telnet) = &session(bundle, "router").protocol else {
        panic!("telnet session");
    };
    assert_eq!(
        (telnet.host.as_str(), telnet.dial_port()),
        ("192.0.2.10", 23)
    );
    assert_eq!(telnet.terminal_type.as_deref(), Some("vt100"));

    let ProtocolConfig::Serial(serial) = &session(bundle, "console").protocol else {
        panic!("serial session");
    };
    assert_eq!((serial.port.as_str(), serial.baud_rate), ("COM3", None));
    assert_eq!(serial.data_bits, None);
    assert_eq!(serial.parity, None);
    assert_eq!(serial.stop_bits, None);
    assert_eq!(serial.flow_control, Some(FlowControl::Hardware));
}

#[test]
fn a_key_file_is_imported_as_a_path_reference_only() {
    let bundle = reg_import().bundle;
    let ProtocolConfig::Ssh(ssh) = &session(&bundle, "web server").protocol else {
        panic!("ssh session");
    };

    assert_eq!(bundle.credentials.len(), 1);
    let entry = &bundle.credentials[0];
    assert_eq!(
        Some(entry.id),
        ssh.credential.and_then(|choice| choice.id())
    );
    // The file does not exist: it is never opened.
    let EntryKind::KeyFileRef(path) = &entry.kind else {
        panic!("a key file reference");
    };
    assert_eq!(path, &PathBuf::from(r"C:\Users\synthetic\keys\web.ppk"));
    assert_eq!(entry.label.as_deref(), Some("PuTTY key web server"));
}

#[test]
fn ids_are_the_ones_earlier_imports_wrote() {
    let bundle = reg_import().bundle;

    for (name, id) in [
        ("web server", "9ced5d4a-2181-46fb-bc66-e304a5893944"),
        ("router", "7befc296-8fd5-4918-a7a3-c0b007b22d8f"),
        ("console", "46e58962-50dd-4fdb-9238-ab553c055dde"),
    ] {
        assert_eq!(session(&bundle, name).id.0.to_string(), id, "{name}");
    }
    assert_eq!(
        bundle.entities.folders[0].id.0.to_string(),
        "51875df7-8c6f-4502-a3ab-12f42767ed3e"
    );
    assert_eq!(
        bundle.credentials[0].id.0.to_string(),
        "557fe36e-040d-46f5-a541-1c91ca489982"
    );
    assert_eq!(
        bundle.entities.keepalive_profiles[0].id.0.to_string(),
        "67a86886-c376-431b-9e95-6f84248c1d93"
    );
}

#[test]
fn the_ping_interval_becomes_a_keepalive_profile() {
    let bundle = reg_import().bundle;

    assert_eq!(bundle.entities.keepalive_profiles.len(), 1);
    let profile = &bundle.entities.keepalive_profiles[0];
    assert_eq!(
        profile.protocol_keepalive,
        Some(std::time::Duration::from_secs(30))
    );
    assert_eq!(
        session(&bundle, "web server").terminal.keepalive_profile,
        Some(ProfileChoice::Use(profile.id))
    );
}

#[test]
fn only_sessions_with_an_interval_link_a_keepalive_profile() {
    let bundle = reg_import().bundle;
    for name in ["router", "console", "socks4 host"] {
        assert_eq!(
            session(&bundle, name).terminal.keepalive_profile,
            None,
            "{name}"
        );
    }

    // A serial line takes no keepalive even when PuTTY stored an interval.
    let serial = PuttyImporter::session_file("usb")
        .parse(b"Protocol=serial\nSerialLine=COM1\nPingIntervalSecs=30\n")
        .expect("imports");
    assert!(serial.entities.keepalive_profiles.is_empty());
    assert_eq!(session(&serial, "usb").terminal.keepalive_profile, None);

    // Telnet links it like SSH.
    let telnet = PuttyImporter::session_file("t")
        .parse(b"Protocol=telnet\nHostName=h.example.invalid\nPingInterval=1\n")
        .expect("imports");
    assert_eq!(telnet.entities.keepalive_profiles.len(), 1);
    assert_eq!(
        session(&telnet, "t").terminal.keepalive_profile,
        Some(ProfileChoice::Use(telnet.entities.keepalive_profiles[0].id))
    );
}

/// The terminal keys a session writes; a unit left to inherit has none.
fn terminal_keys(session: &Session) -> BTreeSet<String> {
    let value = serde_json::to_value(&session.terminal).expect("terminal settings serialise");
    let keys = value.as_object().expect("an object").keys().cloned();
    keys.filter(|key| key == "cursor_blink" || key == "scrollback_lines")
        .collect()
}

fn look_of(session: &Session) -> (Option<bool>, Option<u32>) {
    (
        session.terminal.cursor_blink,
        session.terminal.scrollback_lines,
    )
}

#[test]
fn blink_and_scrollback_are_imported_for_ssh_telnet_and_serial() {
    let bundle = reg_import().bundle;

    // Values off the baseline are stored on the session.
    for name in ["web server", "router"] {
        let session = session(&bundle, name);
        assert_eq!(look_of(session), (Some(false), Some(3000)), "{name}");
        assert_eq!(
            terminal_keys(session),
            BTreeSet::from(["cursor_blink".to_owned(), "scrollback_lines".to_owned()])
        );
    }
    // Values equal to the baseline inherit, as does a session without the keys.
    for name in ["console", "socks4 host"] {
        let session = session(&bundle, name);
        assert_eq!(look_of(session), (None, None), "{name}");
        assert!(terminal_keys(session).is_empty(), "{name}");
    }
}

#[test]
fn each_blink_and_scrollback_value_inherits_only_at_the_baseline() {
    let parse = |body: &str| {
        let bundle = PuttyImporter::session_file("s")
            .parse(format!("Protocol=telnet\nHostName=h.example.invalid\n{body}").as_bytes())
            .expect("imports");
        look_of(session(&bundle, "s"))
    };
    assert_eq!(parse(""), (None, None));
    assert_eq!(parse("BlinkCur=1\nScrollbackLines=10000\n"), (None, None));
    assert_eq!(parse("BlinkCur=0\n"), (Some(false), None));
    // PuTTY's own default history is not the Transitus baseline.
    assert_eq!(parse("ScrollbackLines=2000\n"), (None, Some(2000)));
    assert_eq!(parse("BlinkCur=7\n"), (None, None));
    // No history is a choice, not an absent value.
    assert_eq!(parse("ScrollbackLines=0\n"), (None, Some(0)));
    assert_eq!(parse("ScrollbackLines=100000\n"), (None, Some(100_000)));
    assert_eq!(parse("ScrollbackLines=100001\n"), (None, Some(100_000)));
    assert_eq!(parse("ScrollbackLines=4294967295\n"), (None, Some(100_000)));
}

#[test]
fn a_bad_blink_or_scrollback_value_fails_the_import() {
    for body in [
        "BlinkCur=maybe",
        "ScrollbackLines=lots",
        "ScrollbackLines=-1",
        "ScrollbackLines=4294967296",
    ] {
        let result = PuttyImporter::session_file("s")
            .parse(format!("HostName=h.example.invalid\n{body}\n").as_bytes());
        assert!(
            matches!(result, Err(ImportError::Invalid(_))),
            "{body} is refused"
        );
    }
}

#[test]
fn what_is_not_mapped_is_reported_by_field_name() {
    let bundle = reg_import().bundle;

    let web = unmapped(&bundle, "web server");
    for field in [
        "UserName",
        "ProxyPassword",
        "Colour0",
        "Font",
        "FontHeight",
        "AgentFwd",
        "CurType",
    ] {
        assert!(web.contains(field), "{field} is reported: {web:?}");
    }
    for field in [
        "BlinkCur",
        "ScrollbackLines",
        "HostName",
        "PortNumber",
        "PublicKeyFile",
        "ProxyHost",
        "ProxyUsername",
        "PortForwardings",
        "Protocol",
    ] {
        assert!(!web.contains(field), "{field} is mapped");
    }
    // An empty UserName on a session that sets none loses nothing.
    assert!(!unmapped(&bundle, "router").contains("UserName"));
}

#[test]
fn proxy_passwords_are_never_carried_into_the_bundle() {
    let import = reg_import();
    let shown = format!("{import:?}");

    assert!(!shown.contains(PROXY_PASSWORD));
    assert!(unmapped(&import.bundle, "web server").contains("ProxyPassword"));
}

#[test]
fn sessions_that_cannot_be_expressed_are_left_out_and_reported() {
    let bundle = reg_import().bundle;

    // Raw has no counterpart.
    assert_eq!(
        unmapped(&bundle, "legacy raw"),
        BTreeSet::from(["Protocol".to_owned()])
    );
    assert!(
        bundle
            .entities
            .sessions
            .iter()
            .all(|s| s.name != "legacy raw")
    );
}

#[test]
fn the_default_settings_template_is_not_a_session() {
    let bundle = reg_import().bundle;

    assert!(
        bundle
            .entities
            .sessions
            .iter()
            .all(|s| s.name != "Default Settings")
    );
    assert!(bundle.unmapped.iter().all(|f| f.item != "Default Settings"));
}

#[test]
fn serial_settings_outside_the_model_are_reported_not_guessed() {
    let file = b"Protocol=serial\nSerialLine=/dev/ttyUSB0\nSerialParity=3\nSerialStopHalfbits=3\nSerialFlowControl=3\n";
    let bundle = PuttyImporter::session_file("usb")
        .parse(file)
        .expect("imports");

    assert_eq!(
        unmapped(&bundle, "usb"),
        BTreeSet::from(
            ["SerialParity", "SerialStopHalfbits", "SerialFlowControl"].map(String::from)
        )
    );
}

#[test]
fn unsupported_proxy_methods_skip_the_session() {
    for method in [4, 5, 6] {
        let file = format!(
            "Protocol=ssh\nHostName=h.example.invalid\nProxyMethod={method}\nProxyHost=p\n"
        );
        let bundle = PuttyImporter::session_file("s")
            .parse(file.as_bytes())
            .expect("imports");
        assert!(bundle.entities.sessions.is_empty(), "method {method}");
        assert_eq!(
            unmapped(&bundle, "s"),
            BTreeSet::from(["ProxyMethod".to_owned()])
        );
    }
}

#[test]
fn a_session_file_and_the_registry_hold_the_same_session() {
    let from_reg = reg_import().bundle;
    let from_file = PuttyImporter::session_file("web server")
        .parse(&fixture("web-server.session"))
        .expect("imports");

    let reg_web = session(&from_reg, "web server");
    assert_eq!(reg_web, session(&from_file, "web server"));
    assert_eq!(
        unmapped(&from_reg, "web server"),
        unmapped(&from_file, "web server")
    );
    assert_eq!(
        from_reg.entities.keepalive_profiles,
        from_file.entities.keepalive_profiles
    );
    assert_eq!(from_reg.entities.folders, from_file.entities.folders);
    assert_eq!(from_reg.credentials[0].id, from_file.credentials[0].id);
}

#[test]
fn session_names_decode_percent_escapes() {
    assert_eq!(SessionName::decode("My%20Server").unwrap(), "My Server");
    assert_eq!(SessionName::decode("50%").unwrap(), "50%");
    assert_eq!(SessionName::decode("a%zzb").unwrap(), "a%zzb");
    assert!(SessionName::decode("%FF").is_err(), "not UTF-8");
    assert!(SessionName::decode("%00").is_err(), "control character");
    assert!(SessionName::decode("").is_err());
}

#[test]
fn utf16_exports_are_read_like_utf8_ones() {
    let text = String::from_utf8(fixture("sessions.reg")).expect("utf-8 fixture");
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(text.encode_utf16().flat_map(u16::to_le_bytes));

    let from_utf16 = PuttyImporter::reg_export().read(&utf16).expect("imports");

    assert_eq!(from_utf16.bundle.entities, reg_import().bundle.entities);
}

// --- port forwards -------------------------------------------------------------------

#[test]
fn port_forwards_cover_local_remote_and_dynamic() {
    let forwards = PortForward::parse_list(
        "L8080=localhost:80,R9000=intranet.example.invalid:9000,D1080,L127.0.0.1:2222=[::1]:22,L1081=D",
    )
    .expect("parses");

    assert_eq!(
        forwards,
        [
            PortForward {
                kind: ForwardKind::Local,
                bind_address: None,
                source_port: ForwardPort::Number(8080),
                destination: Some(("localhost".into(), ForwardPort::Number(80))),
            },
            PortForward {
                kind: ForwardKind::Remote,
                bind_address: None,
                source_port: ForwardPort::Number(9000),
                destination: Some(("intranet.example.invalid".into(), ForwardPort::Number(9000),)),
            },
            PortForward {
                kind: ForwardKind::Dynamic,
                bind_address: None,
                source_port: ForwardPort::Number(1080),
                destination: None,
            },
            PortForward {
                kind: ForwardKind::Local,
                bind_address: Some("127.0.0.1".into()),
                source_port: ForwardPort::Number(2222),
                destination: Some(("::1".into(), ForwardPort::Number(22))),
            },
            PortForward {
                kind: ForwardKind::Dynamic,
                bind_address: None,
                source_port: ForwardPort::Number(1081),
                destination: None,
            },
        ]
    );
}

#[test]
fn port_forward_escapes_and_empty_lists_follow_putty() {
    assert!(PortForward::parse_list("").unwrap().is_empty());
    assert_eq!(PortForward::parse_list("D1080,").unwrap().len(), 1);
    // `\` escapes the next character, even `=` and `,`.
    let escaped = PortForward::parse_list(r"L8080=a\,b:80").expect("parses");
    assert_eq!(
        escaped[0].destination,
        Some(("a,b".into(), ForwardPort::Number(80)))
    );
}

#[test]
fn address_family_prefixes_and_service_names_are_well_formed_forwards() {
    let forwards = PortForward::parse_list(
        "4L8080=h:80,6R2222=h:22,AD1080,L[::1]:8080=h:80,L8080=host:http,AL9=h:ssh-alt_2",
    )
    .expect("parses");

    assert_eq!(forwards.len(), 6);
    assert_eq!(forwards[0].kind, ForwardKind::Local);
    assert_eq!(forwards[0].source_port, ForwardPort::Number(8080));
    assert_eq!(forwards[1].kind, ForwardKind::Remote);
    assert_eq!(forwards[1].source_port, ForwardPort::Number(2222));
    assert_eq!(forwards[2].kind, ForwardKind::Dynamic);
    assert_eq!(forwards[2].source_port, ForwardPort::Number(1080));
    assert_eq!(forwards[3].bind_address.as_deref(), Some("::1"));
    assert_eq!(
        forwards[4].destination,
        Some(("host".into(), ForwardPort::Service("http".into())))
    );
}

#[test]
fn a_service_name_forward_is_reported_as_unmapped_and_keeps_the_session() {
    let file = b"Protocol=ssh\nHostName=h.example.invalid\nPortForwardings=L8080=host:http\n";
    let bundle = PuttyImporter::session_file("s")
        .parse(file)
        .expect("imports");

    assert_eq!(bundle.entities.sessions.len(), 1);
    assert!(unmapped(&bundle, "s").contains("PortForwardings"));
}

#[test]
fn a_forward_key_without_a_letter_is_a_local_forward() {
    let forwards =
        PortForward::parse_list("8080=host:80,A9090=h:90,L7070=h:70,R6060=h:60").expect("parses");

    assert_eq!(forwards.len(), 4);
    assert_eq!(forwards[0].kind, ForwardKind::Local);
    assert_eq!(forwards[0].source_port, ForwardPort::Number(8080));
    assert_eq!(
        forwards[0].destination,
        Some(("host".into(), ForwardPort::Number(80)))
    );
    assert_eq!(forwards[1].kind, ForwardKind::Local);
    assert_eq!(forwards[1].source_port, ForwardPort::Number(9090));
    assert_eq!(forwards[2].kind, ForwardKind::Local);
    assert_eq!(forwards[3].kind, ForwardKind::Remote);

    let bundle = ssh_file("PortForwardings=8080=host:80\n");
    assert_eq!(forwards_of(&bundle).len(), 1);
    assert!(!unmapped(&bundle, "s").contains("PortForwardings"));
}

#[test]
fn a_service_name_source_port_leaves_the_forward_out_and_keeps_the_session() {
    let forwards = PortForward::parse_list("Lhttp-alt=host:80").expect("parses");
    assert_eq!(
        forwards[0].source_port,
        ForwardPort::Service("http-alt".into())
    );

    let bundle = ssh_file("PortForwardings=Lhttp-alt=host:80,D1081\n");
    assert_eq!(bundle.entities.sessions.len(), 1);
    assert_eq!(forwards_of(&bundle).len(), 1);
    assert!(unmapped(&bundle, "s").contains("PortForwardings"));
}

#[test]
fn malformed_forward_entries_still_fail_the_session() {
    for list in [
        "=host:80",
        "L=host:80",
        "L!!!=host:80",
        "L8080=",
        "L:8080=h:80",
    ] {
        assert!(PortForward::parse_list(list).is_err(), "{list}");
    }
}

#[test]
fn one_family_prefixed_forward_does_not_fail_the_whole_registry_import() {
    let bytes = reg_with(
        "\"Protocol\"=\"ssh\"\n\"HostName\"=\"a.example.invalid\"\n\"PortForwardings\"=\"4L8080=h:80\"\n\n\
         [HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\plain]\n\
         \"Protocol\"=\"ssh\"\n\"HostName\"=\"b.example.invalid\"\n",
    );
    let import = PuttyImporter::reg_export().read(&bytes).expect("imports");

    let mut names: Vec<_> = import
        .bundle
        .entities
        .sessions
        .iter()
        .map(|s| &s.name)
        .collect();
    names.sort();
    assert_eq!(names, ["plain", "s"]);
    assert!(!unmapped(&import.bundle, "s").contains("PortForwardings"));
    assert_eq!(forwards_of(&import.bundle).len(), 1);
}

#[test]
fn malformed_port_forwards_are_rejected_not_dropped() {
    for text in [
        "L8080",
        "L8080=host",
        "L8080=host:0",
        "L8080=host:99999",
        "L8080=host:+80",
        "L0=host:80",
        "L8080=:80",
        "L:80=host:80",
        "R9000=",
        "D1080=host:80",
        "L8080=host:80,,D1080",
        "L8080=host:80,bogus",
        "L8080=host:80\\",
        "=host:80",
        "L8080=host:ht tp",
        "L8080=host:1http",
        "L8080=host:ht.tp",
        "L8080=http",
    ] {
        assert!(
            PortForward::parse_list(text).is_err(),
            "`{text}` is rejected"
        );
    }
}

#[test]
fn a_bad_forward_fails_the_import_without_quoting_its_value() {
    let file = b"Protocol=ssh\nHostName=h.example.invalid\nPortForwardings=L8080=host:secret-sentinel+port\n";
    let error = PuttyImporter::session_file("s")
        .parse(file)
        .expect_err("rejected")
        .to_string();

    assert!(error.contains("PortForwardings") && error.contains("`s`"));
    assert!(!error.contains("secret-sentinel"));
}

#[test]
fn too_many_forwards_are_refused() {
    let many = (1..=1025)
        .map(|port| format!("D{port}"))
        .collect::<Vec<_>>()
        .join(",");

    assert!(PortForward::parse_list(&many).is_err());
}

fn ssh_file(extra: &str) -> ImportBundle {
    let file = format!("Protocol=ssh\nHostName=h.example.invalid\n{extra}");
    PuttyImporter::session_file("s")
        .parse(file.as_bytes())
        .expect("imports")
}

fn forwards_of(bundle: &ImportBundle) -> &[PortForwardSpec] {
    let ProtocolConfig::Ssh(ssh) = &session(bundle, "s").protocol else {
        panic!("ssh session");
    };
    ssh.options.forwards.as_deref().unwrap_or_default()
}

fn local(bind_addr: &str, bind_port: u16, host: &str, port: u16) -> PortForwardSpec {
    PortForwardSpec::Local {
        bind_addr: bind_addr.into(),
        bind_port,
        remote_host: host.into(),
        remote_port: port,
        allow_non_loopback_bind: false,
    }
}

#[test]
fn loopback_forwards_are_imported_without_the_exposed_opt_in() {
    let bundle = ssh_file(
        "PortForwardings=L8080=db.example.invalid:80,R9000=localhost:9001,D1080,L127.0.0.1:2222=h:22,LlocalHOST:2223=h:23,L[::1]:2224=h:24,R127.0.0.1:9002=h:25\n",
    );

    assert_eq!(
        forwards_of(&bundle),
        [
            local("127.0.0.1", 8080, "db.example.invalid", 80),
            PortForwardSpec::Remote {
                remote_bind_addr: "localhost".into(),
                remote_bind_port: 9000,
                local_host: "localhost".into(),
                local_port: 9001,
                allow_non_loopback_bind: false,
            },
            PortForwardSpec::Dynamic {
                bind_addr: "127.0.0.1".into(),
                bind_port: 1080,
                allow_non_loopback_bind: false,
                socks_auth_required: false,
                credential: None,
            },
            local("127.0.0.1", 2222, "h", 22),
            local("127.0.0.1", 2223, "h", 23),
            local("::1", 2224, "h", 24),
            PortForwardSpec::Remote {
                remote_bind_addr: "127.0.0.1".into(),
                remote_bind_port: 9002,
                local_host: "h".into(),
                local_port: 25,
                allow_non_loopback_bind: false,
            },
        ]
    );
    assert!(forwards_of(&bundle).iter().all(|spec| !spec.is_exposed()));
    assert!(!unmapped(&bundle, "s").contains("PortForwardings"));
}

#[test]
fn forwards_that_listen_beyond_loopback_stay_unmapped_and_keep_the_session() {
    for forward in [
        "L0.0.0.0:8080=h:80",
        "L192.168.1.5:8080=h:80",
        "D0.0.0.0:1080",
        "R0.0.0.0:9000=h:80",
        "R10.0.0.1:9000=h:80",
        "L*:8080=h:80",
        "Llan.example.invalid:8080=h:80",
    ] {
        let bundle = ssh_file(&format!("PortForwardings=D1081,{forward}\n"));

        assert_eq!(bundle.entities.sessions.len(), 1, "{forward}");
        assert_eq!(forwards_of(&bundle).len(), 1, "{forward}");
        assert!(
            unmapped(&bundle, "s").contains("PortForwardings"),
            "{forward}"
        );
    }
}

#[test]
fn accept_all_without_a_bind_address_is_exposed_and_stays_unmapped() {
    let list = "PortForwardings=L8080=h:80,D1080,R9000=h:90\n";
    for (flags, kept) in [
        ("LocalPortAcceptAll=1\n", 1),
        ("RemotePortAcceptAll=1\n", 2),
        ("LocalPortAcceptAll=1\nRemotePortAcceptAll=1\n", 0),
        ("LocalPortAcceptAll=0\nRemotePortAcceptAll=0\n", 3),
    ] {
        let bundle = ssh_file(&format!("{flags}{list}"));

        assert_eq!(forwards_of(&bundle).len(), kept, "{flags}");
        assert_eq!(
            unmapped(&bundle, "s"),
            if kept < 3 {
                BTreeSet::from(["PortForwardings".to_owned()])
            } else {
                BTreeSet::new()
            },
            "{flags}"
        );
    }

    // An explicit loopback address wins over the flag.
    let bundle = ssh_file("LocalPortAcceptAll=1\nPortForwardings=L127.0.0.1:8080=h:80\n");
    assert_eq!(forwards_of(&bundle), [local("127.0.0.1", 8080, "h", 80)]);
    assert!(unmapped(&bundle, "s").is_empty());
}

#[test]
fn a_session_without_forwards_has_default_ssh_options() {
    let bundle = ssh_file("");
    let ProtocolConfig::Ssh(ssh) = &session(&bundle, "s").protocol else {
        panic!("ssh session");
    };
    assert!(ssh.options.is_default());
}

fn proxy_of(bundle: &ImportBundle) -> Option<&ProxyRef> {
    let ProtocolConfig::Ssh(ssh) = &session(bundle, "s").protocol else {
        panic!("ssh session");
    };
    ssh.proxy.as_ref().and_then(|choice| choice.via())
}

#[test]
fn a_socks4_proxy_is_imported_with_its_user_id_and_no_password() {
    let bundle = ssh_file(
        "ProxyMethod=1\nProxyHost=socks.example.invalid\nProxyPort=1081\nProxyUsername=ident\nProxyPassword=socks4-secret-sentinel\n",
    );

    assert_eq!(
        proxy_of(&bundle),
        Some(&ProxyRef::Socks {
            host: "socks.example.invalid".into(),
            port: 1081,
            credential: None,
            username: Some("ident".into()),
            version: SocksVersion::V4,
        })
    );
    assert_eq!(
        unmapped(&bundle, "s"),
        BTreeSet::from(["ProxyPassword".to_owned()])
    );
    assert!(!format!("{bundle:?}").contains("socks4-secret-sentinel"));
}

#[test]
fn socks4_resolves_names_at_the_proxy_only_when_putty_is_told_to() {
    for (dns, version) in [
        (Some("2"), SocksVersion::V4a),
        (Some("1"), SocksVersion::V4),
        (Some("0"), SocksVersion::V4),
        (Some("nonsense"), SocksVersion::V4),
        (None, SocksVersion::V4),
    ] {
        let dns_line = dns
            .map(|dns| format!("ProxyDNS={dns}\n"))
            .unwrap_or_default();
        let bundle = ssh_file(&format!("ProxyMethod=1\nProxyHost=p\n{dns_line}"));

        assert!(
            matches!(proxy_of(&bundle), Some(ProxyRef::Socks { version: v, .. }) if *v == version),
            "{dns:?}"
        );
        assert!(unmapped(&bundle, "s").is_empty(), "{dns:?}");
    }
}

#[test]
fn the_proxy_user_name_is_mapped_for_socks5_and_http() {
    let socks = ssh_file("ProxyMethod=2\nProxyHost=p\nProxyUsername=alice\nProxyPassword=pw\n");
    assert!(matches!(
        proxy_of(&socks),
        Some(ProxyRef::Socks { username: Some(name), version: SocksVersion::V5, .. }) if name == "alice"
    ));
    assert_eq!(
        unmapped(&socks, "s"),
        BTreeSet::from(["ProxyPassword".to_owned()])
    );

    let http = ssh_file("ProxyMethod=3\nProxyHost=p\nProxyUsername=bob\n");
    assert_eq!(proxy_of(&http).and_then(ProxyRef::username), Some("bob"));
    assert!(unmapped(&http, "s").is_empty());

    // Without a proxy the credentials have no home and nothing carries them.
    let none = ssh_file("ProxyUsername=carol\n");
    assert_eq!(proxy_of(&none), None);
}

#[test]
fn an_invalid_proxy_user_name_is_reported_and_keeps_the_proxy() {
    let long = "a".repeat(256);
    for name in [long.as_str(), "al\tice"] {
        let bundle = ssh_file(&format!(
            "ProxyMethod=3\nProxyHost=p\nProxyUsername={name}\n"
        ));

        assert_eq!(proxy_of(&bundle), Some(&ProxyRef::http("p", 80, None)));
        assert_eq!(
            unmapped(&bundle, "s"),
            BTreeSet::from(["ProxyUsername".to_owned()])
        );
    }
}

// --- hostile and malformed input -----------------------------------------------------

#[test]
fn malformed_registry_exports_fail_closed() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("no header", b"[HKEY_CURRENT_USER\\x]\n".to_vec()),
        ("empty", Vec::new()),
        ("binary", vec![0x00, 0x9F, 0xFF, 0xFE, 0x01]),
        ("odd utf-16", vec![0xFF, 0xFE, 0x41]),
        ("lone surrogate", vec![0xFF, 0xFE, 0x00, 0xD8]),
        (
            "unclosed key",
            b"Windows Registry Editor Version 5.00\n[HKEY_CURRENT_USER\\x\n".to_vec(),
        ),
        ("bad escape", reg_with("\"HostName\"=\"a\\qb\"")),
        ("unclosed string", reg_with("\"HostName\"=\"abc")),
        ("trailing text", reg_with("\"HostName\"=\"abc\" extra")),
        ("short dword", reg_with("\"PortNumber\"=dword:16")),
        ("bad dword", reg_with("\"PortNumber\"=dword:zzzzzzzz")),
        ("no equals", reg_with("\"PortNumber\"")),
        (
            "repeated field",
            reg_with("\"HostName\"=\"a\"\n\"HostName\"=\"b\""),
        ),
        ("control character", reg_with("\"HostName\"=\"a\u{1}b\"")),
        ("bad field name", reg_with("\"Host Name\"=\"a\"")),
        (
            "port zero",
            reg_with("\"HostName\"=\"h\"\n\"PortNumber\"=dword:00000000"),
        ),
        (
            "port too large",
            reg_with("\"HostName\"=\"h\"\n\"PortNumber\"=dword:00010000"),
        ),
        (
            "host with whitespace",
            reg_with("\"HostName\"=\"a b\""),
        ),
        (
            "data bits",
            reg_with("\"Protocol\"=\"serial\"\n\"SerialLine\"=\"COM1\"\n\"SerialDataBits\"=dword:00000009"),
        ),
        ("session twice", {
            let mut twice = reg_with("\"HostName\"=\"h\"");
            twice.extend_from_slice(
                b"[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\s]\n\"HostName\"=\"h\"\n",
            );
            twice
        }),
        (
            "bad session name",
            b"Windows Registry Editor Version 5.00\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\%FF]\n"
                .to_vec(),
        ),
        (
            "bad host key name",
            b"Windows Registry Editor Version 5.00\n[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\SshHostKeys]\n\"nonsense\"=\"0x1\"\n"
                .to_vec(),
        ),
    ];

    for (what, bytes) in cases {
        assert!(
            PuttyImporter::reg_export().parse(&bytes).is_err(),
            "{what} is rejected"
        );
    }
}

#[test]
fn malformed_session_files_fail_closed() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("no equals", b"HostName\n".to_vec()),
        ("not utf-8", vec![b'a', b'=', 0xFF]),
        ("nul", b"HostName=a\0b\n".to_vec()),
        ("bad field name", b"Host Name=a\n".to_vec()),
        ("empty field name", b"=a\n".to_vec()),
        ("repeated field", b"HostName=a\nHostName=b\n".to_vec()),
        ("port text", b"HostName=h\nPortNumber=ssh\n".to_vec()),
        ("negative port", b"HostName=h\nPortNumber=-1\n".to_vec()),
    ];

    for (what, bytes) in cases {
        assert!(
            PuttyImporter::session_file("s").parse(&bytes).is_err(),
            "{what} is rejected"
        );
    }
}

#[test]
fn input_size_and_field_counts_are_bounded() {
    let big_file = vec![b'a'; MAX_SESSION_FILE_BYTES + 1];
    assert!(matches!(
        PuttyImporter::session_file("s").parse(&big_file),
        Err(ImportError::TooLarge { .. })
    ));

    let big_export = vec![b' '; MAX_REG_EXPORT_BYTES + 1];
    assert!(matches!(
        PuttyImporter::reg_export().parse(&big_export),
        Err(ImportError::TooLarge { .. })
    ));

    let fields: String = (0..=MAX_FIELDS_PER_SESSION)
        .map(|i| format!("F{i}=x\n"))
        .collect();
    assert!(
        PuttyImporter::session_file("s")
            .parse(fields.as_bytes())
            .is_err()
    );

    let long_value = format!("HostName={}\n", "a".repeat(70_000));
    assert!(
        PuttyImporter::session_file("s")
            .parse(long_value.as_bytes())
            .is_err()
    );
    let long_host = format!("HostName={}\n", "a".repeat(256));
    assert!(
        PuttyImporter::session_file("s")
            .parse(long_host.as_bytes())
            .is_err()
    );
}

#[test]
fn garbage_and_cut_down_exports_never_panic() {
    let export = fixture("sessions.reg");
    let importer = PuttyImporter::reg_export();
    // Every prefix and every single-byte corruption of a real export.
    for end in 0..export.len() {
        let _ = importer.parse(&export[..end]);
    }
    for at in (0..export.len()).step_by(7) {
        for byte in [0x00, 0x22, 0x5C, 0xFF] {
            let mut corrupted = export.clone();
            corrupted[at] = byte;
            let _ = importer.parse(&corrupted);
        }
    }
    let file = fixture("web-server.session");
    let importer = PuttyImporter::session_file("web server");
    for end in 0..file.len() {
        let _ = importer.parse(&file[..end]);
    }
    // Pseudo-random bytes of many lengths.
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    for len in 0..512 {
        let noise: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        let _ = importer.parse(&noise);
        let _ = PuttyImporter::reg_export().parse(&noise);
        let _ = PortForward::parse_list(&String::from_utf8_lossy(&noise));
    }
}

// --- host keys -----------------------------------------------------------------------

/// The SSH wire strings of a `.pub` file's key blob.
fn pub_blob(file: &str) -> (String, Vec<Vec<u8>>, String) {
    let text = String::from_utf8(fixture(file)).expect("utf-8");
    let base64 = text.split_whitespace().nth(1).expect("key").to_owned();
    let blob = Base64::decode_vec(&base64).expect("base64");
    let mut strings = Vec::new();
    let mut rest = blob.as_slice();
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        strings.push(rest[4..4 + len].to_vec());
        rest = &rest[4 + len..];
    }
    let algorithm = String::from_utf8(strings[0].clone()).expect("algorithm");
    (algorithm, strings, base64)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn host_key(algorithm: &str, host: &str, port: u16, key: String) -> PuttyHostKey {
    PuttyHostKey::from_entry(&format!("{algorithm}@{port}:{host}"), &key).expect("entry")
}

#[test]
fn host_keys_convert_to_the_same_known_hosts_lines_ssh_keygen_writes() {
    let (alg, strings, base64) = pub_blob("rsa.pub");
    let rsa = host_key(
        "rsa2",
        "SSH.example.invalid",
        22,
        format!("0x{},0x{}", hex(&strings[1]), hex(&strings[2])),
    );
    assert_eq!(
        rsa.known_hosts_line().unwrap(),
        format!("ssh.example.invalid {alg} {base64}")
    );

    let (alg, strings, base64) = pub_blob("ecdsa.pub");
    let point = &strings[2];
    let ecdsa = host_key(
        "ecdsa-sha2-nistp256",
        "ec.example.invalid",
        2222,
        format!("nistp256,0x{},0x{}", hex(&point[1..33]), hex(&point[33..])),
    );
    assert_eq!(
        ecdsa.known_hosts_line().unwrap(),
        format!("[ec.example.invalid]:2222 {alg} {base64}")
    );

    // PuTTY writes `0x<x>,0x<y>`; only the parity of x reaches the SSH form (RFC 8032).
    let (alg, strings, base64) = pub_blob("ed25519.pub");
    let key = &strings[1];
    let mut y: Vec<u8> = key.iter().rev().copied().collect();
    y[0] &= 0x7F;
    for (x, sign) in [("0x2", 0), ("0x3", 1)] {
        let ed = host_key(
            "ssh-ed25519",
            "ed.example.invalid",
            22,
            format!("{x},0x{}", hex(&y)),
        );
        let line = ed.known_hosts_line().unwrap();
        assert_eq!(
            line == format!("ed.example.invalid {alg} {base64}"),
            key[31] >> 7 == sign
        );
    }
}

#[test]
fn converted_lines_parse_as_known_hosts_entries() {
    let import = reg_import();

    for key in import.host_keys.iter().filter(|k| k.algorithm != "dss") {
        let line = key.known_hosts_line().expect("converts");
        let parsed = parse_known_hosts(line.as_bytes());
        assert_eq!(parsed.entries().len(), 1, "{line}");
        assert!(parsed.issues().is_empty(), "{line}");
    }
}

#[test]
fn a_batch_makes_one_known_hosts_file_and_counts_the_keys_that_cannot_convert() {
    let import = reg_import();

    let lines = PuttyHostKey::known_hosts_lines(&import.host_keys);

    assert_eq!(lines.skipped, 1, "the dss key");
    let parsed = parse_known_hosts(&lines.bytes);
    assert!(parsed.issues().is_empty());
    let expected: Vec<String> = import
        .host_keys
        .iter()
        .filter_map(|key| key.known_hosts_line().ok())
        .collect();
    assert_eq!(expected.len(), 2);
    assert_eq!(
        String::from_utf8(lines.bytes).expect("utf8"),
        format!("{}\n{}\n", expected[0], expected[1])
    );
    assert_eq!(
        PuttyHostKey::known_hosts_lines(&[]),
        HostKeyLines::default(),
        "no keys, no content"
    );
}

#[test]
fn unconvertible_or_unsafe_host_keys_are_refused() {
    let import = reg_import();
    let dss = import
        .host_keys
        .iter()
        .find(|key| key.algorithm == "dss")
        .expect("dss entry");
    assert!(dss.known_hosts_line().is_err());

    let key = "0x10001,0xC0FFEE";
    for host in [
        "a b",
        "a,b",
        "*.example",
        "a|b",
        "@cert",
        "#c",
        "[::1]",
        "a\u{7}b",
    ] {
        let entry = PuttyHostKey {
            host: host.to_owned(),
            port: 22,
            algorithm: "rsa2".to_owned(),
            key: key.to_owned(),
        };
        assert!(entry.known_hosts_line().is_err(), "{host:?}");
    }
    for (algorithm, text) in [
        ("rsa2", "0x10001"),
        ("rsa2", "10001,0x5"),
        ("rsa2", "0x10001,0x"),
        ("rsa2", "0x10001,0xZZ"),
        ("ssh-ed25519", "0x1,0x1,0x1"),
        ("ssh-ed25519", &format!("0x1,0x{}", "ff".repeat(32))),
        ("ecdsa-sha2-nistp256", "nistp384,0x1,0x2"),
        (
            "ecdsa-sha2-nistp256",
            &format!("nistp256,0x{},0x2", "11".repeat(33)),
        ),
        ("ecdsa-sha2-nistp256", "0x1,0x2"),
        ("ssh-ed448", "0x1,0x2"),
    ] {
        let entry = host_key(algorithm, "h.example.invalid", 22, text.to_owned());
        assert!(entry.known_hosts_line().is_err(), "{algorithm} {text}");
    }
}

#[test]
fn host_keys_are_a_separate_list_and_never_part_of_the_bundle() {
    let import = reg_import();
    assert_eq!(import.host_keys.len(), 3);
    assert_eq!(import.host_keys[0].host, "ssh.example.invalid");
    assert_eq!(import.host_keys[1].port, 2222);

    // The plain `Importer` path drops them; nothing of them is in the bundle.
    let bundle = PuttyImporter::reg_export()
        .parse(&fixture("sessions.reg"))
        .expect("imports");
    assert!(!format!("{bundle:?}").contains("example.invalid:2222"));
    assert!(
        bundle
            .entities
            .sessions
            .iter()
            .all(|s| s.name != "ec.example.invalid")
    );
}

// --- sources -------------------------------------------------------------------------

fn putty_dir() -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let sessions = dir.path().join("sessions");
    std::fs::create_dir(&sessions).expect("sessions dir");
    std::fs::write(sessions.join("web%20server"), fixture("web-server.session")).expect("write");
    std::fs::write(sessions.join("Default%20Settings"), b"Protocol=ssh\n").expect("write");
    std::fs::write(dir.path().join("sshhostkeys"), fixture("sshhostkeys")).expect("write");
    dir
}

#[test]
fn a_putty_directory_reads_like_the_registry_export() {
    let dir = putty_dir();

    let import = PuttyImport::from_source(&PuttyDir::new(dir.path())).expect("imports");

    let reg = reg_import().bundle;
    assert_eq!(
        session(&import.bundle, "web server"),
        session(&reg, "web server")
    );
    assert_eq!(import.host_keys.len(), 1);
    assert_eq!(import.host_keys[0].algorithm, "ecdsa-sha2-nistp256");
}

#[test]
fn a_putty_directory_without_host_keys_or_with_odd_entries_is_handled() {
    let dir = putty_dir();
    std::fs::remove_file(dir.path().join("sshhostkeys")).expect("remove");
    std::fs::create_dir(dir.path().join("sessions").join("subdir")).expect("subdir");

    let records = PuttyDir::new(dir.path()).records().expect("reads");

    assert!(records.host_keys.is_empty());
    assert_eq!(records.sessions.len(), 2, "directories are not sessions");

    assert!(
        PuttyDir::new(dir.path().join("missing")).records().is_err(),
        "a missing directory is an error, not an empty import"
    );
}

#[test]
fn an_oversized_session_file_in_a_directory_is_refused() {
    let dir = putty_dir();
    std::fs::write(
        dir.path().join("sessions").join("huge"),
        vec![b'a'; MAX_SESSION_FILE_BYTES + 1],
    )
    .expect("write");

    assert!(matches!(
        PuttyDir::new(dir.path()).records(),
        Err(ImportError::TooLarge { .. })
    ));
}

#[cfg(windows)]
#[test]
fn the_registry_source_reads_the_same_fields_as_a_reg_export() {
    use transitus_import::{PuttyRecords, RawSession};
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    struct Scratch(String);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(&self.0);
        }
    }
    let root = format!("Software\\TransitusImportTest-{}", Uuid::new_v4());
    let _scratch = Scratch(root.clone());
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (web, _) = hkcu
        .create_subkey(format!("{root}\\Sessions\\web%20server"))
        .expect("session key");
    web.set_value("HostName", &"web.example.invalid").unwrap();
    web.set_value("PortNumber", &2222u32).unwrap();
    web.set_value("Protocol", &"ssh").unwrap();
    // Types PuTTY does not write are skipped.
    web.set_value("Binary", &1u64).unwrap();
    let (keys, _) = hkcu
        .create_subkey(format!("{root}\\SshHostKeys"))
        .expect("host key key");
    keys.set_value("rsa2@22:ssh.example.invalid", &"0x10001,0xC0FFEE")
        .unwrap();

    let records = transitus_import::PuttyRegistry::at(&root)
        .records()
        .expect("reads");

    let mut expected = RawSession::new("web server".into());
    for (key, value) in [
        ("HostName", "web.example.invalid"),
        ("PortNumber", "2222"),
        ("Protocol", "ssh"),
    ] {
        expected.fields.insert(key.into(), value.into());
    }
    assert_eq!(records.sessions, [expected]);
    assert_eq!(records.host_keys.len(), 1);
    assert_eq!(
        PuttyRecords::default(),
        transitus_import::PuttyRegistry::at(format!("{root}-absent"))
            .records()
            .expect("an absent key is an empty store")
    );
}

// --- the shared pipeline -------------------------------------------------------------

#[derive(Default)]
struct MemoryKeyring(Mutex<HashMap<(String, String), Vec<u8>>>);

impl KeyringStore for MemoryKeyring {
    fn get(
        &self,
        service: &str,
        account: &str,
    ) -> transitus_vault::Result<Option<Secret<Vec<u8>>>> {
        let map = self.0.lock().expect("lock");
        Ok(map
            .get(&(service.to_owned(), account.to_owned()))
            .map(|bytes| Secret::new(bytes.clone())))
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> transitus_vault::Result<()> {
        let mut map = self.0.lock().expect("lock");
        map.insert((service.to_owned(), account.to_owned()), secret.to_vec());
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> transitus_vault::Result<()> {
        let mut map = self.0.lock().expect("lock");
        map.remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

struct Install {
    dir: TempDir,
    stores: Stores,
    vault: Vault,
}

impl Install {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let stores = Stores::open(&dir.path().join("data"), 3).expect("stores");
        let kek = KeyringKek::with_store(Box::<MemoryKeyring>::default(), Uuid::new_v4());
        kek.provision().expect("provision");
        let vault = Vault::create(&dir.path().join("vault"), &kek).expect("vault");
        Self { dir, stores, vault }
    }

    fn preview(&mut self, bundle: ImportBundle) -> ImportPreview {
        let target = ImportTarget::new(&self.stores, &NoScriptEngine).with_vault(&mut self.vault);
        ImportPreview::new(bundle, &target).expect("preview")
    }

    fn apply(&mut self, preview: ImportPreview, resolutions: &Resolutions) {
        let mut target =
            ImportTarget::new(&self.stores, &NoScriptEngine).with_vault(&mut self.vault);
        preview.apply(resolutions, &mut target).expect("apply");
    }
}

#[test]
fn importing_twice_finds_its_own_items_and_changes_are_conflicts() {
    let mut install = Install::new();
    let first = install.preview(reg_import().bundle);
    assert!(
        first
            .items()
            .iter()
            .all(|item| item.status == ItemStatus::New)
    );
    install.apply(first, &Resolutions::new());

    let again = install.preview(reg_import().bundle);
    assert!(
        again
            .items()
            .iter()
            .all(|item| item.status == ItemStatus::Identical)
    );

    let mut changed = reg_import().bundle;
    let ProtocolConfig::Telnet(telnet) = &mut changed
        .entities
        .sessions
        .iter_mut()
        .find(|s| s.name == "router")
        .expect("router")
        .protocol
    else {
        panic!("telnet session");
    };
    telnet.port = Some(2323);
    let preview = install.preview(changed);
    let changed: Vec<_> = preview
        .conflicts()
        .filter(|item| item.item.kind == ItemKind::Session)
        .collect();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].name, "router");
    install.apply(preview, &Resolutions::all(ConflictResolution::Skip));
}

#[test]
fn host_keys_reach_the_known_hosts_store_only_when_the_caller_confirms_them() {
    let mut install = Install::new();
    let known_hosts = install.dir.path().join("known_hosts");
    let store = KnownHostsStore::new(&known_hosts);
    let import = reg_import();

    // The whole pipeline, including the vault and entity writes, leaves the store alone.
    let preview = install.preview(import.bundle);
    install.apply(preview, &Resolutions::new());
    assert!(
        !known_hosts.exists(),
        "importing sessions trusts no host key"
    );

    // Only the entry the user confirmed is written.
    let confirmed = &import.host_keys[0];
    let line = confirmed.known_hosts_line().expect("converts");
    let report = store
        .import(&parse_known_hosts(line.as_bytes()))
        .expect("written");
    assert_eq!(report.added, 1);
    let text = std::fs::read_to_string(&known_hosts).expect("file");
    assert_eq!(text.lines().count(), 1);
    assert!(text.starts_with("ssh.example.invalid "));
}

fn ssh_username(bundle: &ImportBundle) -> Option<String> {
    let ProtocolConfig::Ssh(ssh) = &session(bundle, "s").protocol else {
        panic!("ssh session");
    };
    ssh.username.clone()
}

fn ssh_file_with_usernames(extra: &str) -> ImportBundle {
    let file = format!("Protocol=ssh\nHostName=h.example.invalid\n{extra}");
    PuttyImporter::session_file("s")
        .with_usernames(true)
        .parse(file.as_bytes())
        .expect("imports")
}

#[test]
fn the_user_name_is_imported_only_when_asked_and_reported_otherwise() {
    let off = ssh_file("UserName=deploy\n");
    assert_eq!(ssh_username(&off), None);
    assert!(unmapped(&off, "s").contains("UserName"));

    let on = ssh_file_with_usernames("UserName=deploy\n");
    assert_eq!(ssh_username(&on).as_deref(), Some("deploy"));
    assert!(!unmapped(&on, "s").contains("UserName"));
}

#[test]
fn a_user_name_a_session_refuses_stays_unmapped() {
    let too_long = "u".repeat(256);
    let bundle = ssh_file_with_usernames(&format!("UserName={too_long}\n"));

    assert_eq!(ssh_username(&bundle), None);
    assert!(unmapped(&bundle, "s").contains("UserName"));

    let blank = ssh_file_with_usernames("UserName=\n");
    assert_eq!(ssh_username(&blank), None);
    assert!(!unmapped(&blank, "s").contains("UserName"));
}

#[test]
fn a_registry_export_and_a_directory_import_user_names_on_request() {
    let from_reg = PuttyImporter::reg_export()
        .with_usernames(true)
        .read(&fixture("sessions.reg"))
        .expect("imports")
        .bundle;
    let ProtocolConfig::Ssh(web) = &session(&from_reg, "web server").protocol else {
        panic!("ssh session");
    };
    assert_eq!(web.username.as_deref(), Some("deploy"));
    assert!(!unmapped(&from_reg, "web server").contains("UserName"));

    let dir = putty_dir();
    let from_dir = PuttyImport::from_source_with_usernames(&PuttyDir::new(dir.path()), true)
        .expect("imports")
        .bundle;
    assert_eq!(
        session(&from_dir, "web server"),
        session(&from_reg, "web server")
    );
}

// --- inherited behaviour -------------------------------------------------------------

fn import_session(text: &str) -> Session {
    let bundle = PuttyImporter::session_file("s")
        .with_usernames(true)
        .parse(text.as_bytes())
        .expect("imports");
    bundle
        .entities
        .sessions
        .into_iter()
        .next()
        .expect("one session")
}

#[test]
fn settings_equal_to_the_defaults_are_left_to_inherit_and_connection_values_stay() {
    let ssh = import_session(
        "Protocol=ssh\nHostName=h.example.invalid\nPortNumber=22\nUserName=deploy\n\
         PublicKeyFile=/home/u/.ssh/id_ed25519\nProxyMethod=3\nProxyHost=proxy.example.invalid\n\
         PortForwardings=L8080=h:80\n",
    );
    // Public key authentication and the transfer mode are the baseline; the port, user name,
    // credential, proxy and forwards are what the file says.
    ProtocolKeys::of(&ssh).assert_exactly(&[
        "protocol",
        "host",
        "port",
        "username",
        "credential",
        "proxy.kind",
        "proxy.value.host",
        "proxy.value.port",
        "options.forwards",
    ]);
    let ProtocolConfig::Ssh(config) = &ssh.protocol else {
        panic!("ssh session");
    };
    assert_eq!(config.auth_method, None);
    assert_eq!(config.port, Some(22));
    assert_eq!(config.username.as_deref(), Some("deploy"));
    assert!(config.proxy.is_some());
    assert_eq!(config.options.forwards.as_ref().map(Vec::len), Some(1));

    let serial = import_session(
        "Protocol=serial\nSerialLine=COM3\nSerialSpeed=115200\nSerialDataBits=8\n\
         SerialStopHalfbits=2\nSerialParity=0\nSerialFlowControl=0\n",
    );
    ProtocolKeys::of(&serial).assert_exactly(&["protocol", "port"]);
}

#[test]
fn settings_that_differ_from_the_defaults_stay_explicit() {
    let password = import_session("Protocol=ssh\nHostName=h.example.invalid\n");
    let ProtocolConfig::Ssh(config) = &password.protocol else {
        panic!("ssh session");
    };
    assert_eq!(config.auth_method, Some(SshAuthMethod::Password));
    assert_eq!(
        config.port,
        Some(22),
        "the port stays even at the standard one"
    );

    let telnet = import_session("Protocol=telnet\nHostName=h.example.invalid\n");
    let ProtocolConfig::Telnet(config) = &telnet.protocol else {
        panic!("telnet session");
    };
    assert_eq!(config.terminal_type.as_deref(), Some("xterm"));
    assert_eq!(config.port, Some(23));

    let serial = import_session("Protocol=serial\nSerialLine=COM3\nSerialSpeed=9600\n");
    let ProtocolConfig::Serial(config) = &serial.protocol else {
        panic!("serial session");
    };
    assert_eq!(config.baud_rate, Some(9600));
    assert_eq!(config.flow_control, Some(FlowControl::Software));
    assert_eq!(
        (config.data_bits, config.parity, config.stop_bits),
        (None, None, None)
    );
}
