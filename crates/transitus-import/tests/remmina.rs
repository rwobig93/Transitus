use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use transitus_core::button_bar::NoScriptEngine;
use transitus_core::logging::Secret;
use transitus_core::model::{
    ClipboardSharing, CredentialRef, Folder, GatewayCredential, ProtocolConfig, RdpGateway,
    RdpGatewayChoice, RdpSecurity, Session, SshAuthMethod,
};
use transitus_import::{
    ImportBundle, ImportError, ImportPreview, ImportTarget, Importer, ItemStatus, RemminaImporter,
    RemminaSecret, Resolutions, Stores,
};
use transitus_vault::{EntryKind, KeyringKek, KeyringStore, Vault};
use uuid::Uuid;

mod common;
use common::ProtocolKeys;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/remmina");
/// The throwaway passwords stored encrypted in the fixtures.
const RDP_PASSWORD: &str = "Sample-Pw-Not-Real-1";
const VNC_PASSWORD: &str = "Throwaway-Vnc-2";
const SENTINEL: &str = "SECRET-SENTINEL-7b3e";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(FIXTURES).join(name)).expect("fixture")
}

fn secret() -> RemminaSecret {
    RemminaSecret::from_pref(&fixture("remmina.pref")).expect("fixture secret")
}

fn parse(text: &str) -> Result<ImportBundle, ImportError> {
    RemminaImporter::new().parse(text.as_bytes())
}

fn profile(protocol: &str, lines: &str) -> String {
    format!("[remmina]\nprotocol={protocol}\nname=p\n{lines}\n")
}

fn import_fixtures() -> ImportBundle {
    RemminaImporter::new()
        .import_dir(Path::new(FIXTURES))
        .expect("fixture folder imports")
}

fn import_fixtures_with_passwords() -> ImportBundle {
    RemminaImporter::new()
        .with_password_decryption(secret())
        .import_dir(Path::new(FIXTURES))
        .expect("fixture folder imports")
}

fn session<'a>(bundle: &'a ImportBundle, name: &str) -> &'a Session {
    bundle
        .entities
        .sessions
        .iter()
        .find(|session| session.name == name)
        .unwrap_or_else(|| panic!("session {name}"))
}

fn folder<'a>(bundle: &'a ImportBundle, name: &str) -> &'a Folder {
    bundle
        .entities
        .folders
        .iter()
        .find(|folder| folder.name == name)
        .unwrap_or_else(|| panic!("folder {name}"))
}

fn unmapped(bundle: &ImportBundle, item: &str) -> Vec<String> {
    bundle
        .unmapped
        .iter()
        .filter(|field| field.item == item)
        .map(|field| field.field.clone())
        .collect()
}

fn password_of(bundle: &ImportBundle, id: CredentialRef) -> String {
    let entry = bundle
        .credentials
        .iter()
        .find(|entry| entry.id == id)
        .expect("credential in the bundle");
    match &entry.kind {
        EntryKind::Password(password) => password.expose_secret().clone(),
        other => panic!("not a password: {other:?}"),
    }
}

#[test]
fn groups_become_nested_folders_under_one_root() {
    let bundle = import_fixtures();

    let root = folder(&bundle, "Remmina");
    let datacenter = folder(&bundle, "Datacenter");
    let ops = folder(&bundle, "Ops");
    let lab = folder(&bundle, "Lab");
    let edge = folder(&bundle, "Edge");
    assert_eq!(root.parent, None);
    assert_eq!(datacenter.parent, Some(root.id));
    assert_eq!(ops.parent, Some(datacenter.id));
    assert_eq!(lab.parent, Some(root.id));
    assert_eq!(edge.parent, Some(lab.id));
    assert_eq!(bundle.entities.folders.len(), 5);

    assert_eq!(session(&bundle, "win-jump").folder, Some(ops.id));
    assert_eq!(session(&bundle, "console").folder, Some(datacenter.id));
    assert_eq!(session(&bundle, "bastion").folder, Some(edge.id));
    assert_eq!(session(&bundle, "gateway-v6").folder, Some(root.id));
    bundle.validate().expect("a consistent bundle");
}

#[test]
fn group_paths_ignore_empty_and_padded_segments() {
    let bundle = parse(&profile("SSH", "server=h.test\ngroup= /a// b /")).expect("parse");

    let names: Vec<_> = bundle.entities.folders.iter().map(|f| &f.name).collect();
    assert_eq!(names, ["Remmina", "a", "b"]);
}

#[test]
fn an_rdp_profile_maps_the_target_and_its_security() {
    let bundle = import_fixtures();

    let ProtocolConfig::Rdp(rdp) = &session(&bundle, "win-jump").protocol else {
        panic!("an RDP session");
    };
    assert_eq!(rdp.host, "win-jump.example.test");
    assert_eq!(rdp.port, Some(3390));
    assert_eq!(rdp.security, Some(RdpSecurity::TlsOnly));
    assert_eq!(rdp.proxy, None);
}

#[test]
fn disableclipboard_turns_the_rdp_clipboard_off_and_its_absence_keeps_both() {
    let clipboard = |lines: &str| {
        let bundle = parse(&profile("RDP", &format!("server=h.test\n{lines}"))).expect("parse");
        match &bundle.entities.sessions[0].protocol {
            ProtocolConfig::Rdp(rdp) => rdp.channels.clipboard,
            other => panic!("an RDP session, got {other:?}"),
        }
    };

    assert_eq!(clipboard("disableclipboard=1"), Some(ClipboardSharing::Off));
    // Both directions is the baseline, so it is left to inherit.
    assert_eq!(clipboard("disableclipboard=0"), None);
    assert_eq!(clipboard(""), None);
}

#[test]
fn rdp_security_defaults_to_nla_and_legacy_modes_are_reported() {
    let rdp = |security: &str| {
        parse(&profile(
            "RDP",
            &format!("server=h.test\nsecurity={security}"),
        ))
        .expect("parse")
    };
    let security = |bundle: &ImportBundle| match &bundle.entities.sessions[0].protocol {
        ProtocolConfig::Rdp(rdp) => rdp.security,
        _ => panic!("an RDP session"),
    };

    for (value, expected, reported) in [
        ("", None, false),
        ("nla", None, false),
        ("tls", Some(RdpSecurity::TlsOnly), false),
        ("rdp", None, true),
        ("ext", None, true),
    ] {
        let bundle = rdp(value);
        assert_eq!(security(&bundle), expected, "security={value}");
        assert_eq!(
            unmapped(&bundle, "p").contains(&"security".to_owned()),
            reported,
            "security={value}"
        );
    }
}

#[test]
fn a_vnc_profile_maps_the_display_number_user_and_view_only() {
    let bundle = import_fixtures();

    let ProtocolConfig::Vnc(vnc) = &session(&bundle, "console").protocol else {
        panic!("a VNC session");
    };
    assert_eq!(vnc.host, "10.0.0.20");
    assert_eq!(vnc.port, Some(5901), "display :1");
    assert_eq!(vnc.display.username.as_deref(), Some("viewer"));
    assert_eq!(vnc.display.view_only, Some(true));
}

#[test]
fn vnc_short_ports_are_display_numbers_and_long_ones_are_ports() {
    for (server, expected) in [
        ("h.test", 5900),
        ("h.test:0", 5900),
        ("h.test:99", 5999),
        ("h.test:100", 100),
        ("h.test:5901", 5901),
    ] {
        let bundle = parse(&profile("VNC", &format!("server={server}"))).expect("parse");
        let ProtocolConfig::Vnc(vnc) = &bundle.entities.sessions[0].protocol else {
            panic!("a VNC session");
        };
        assert_eq!(vnc.port, Some(expected), "{server}");
    }
}

#[test]
fn an_ssh_profile_maps_the_target_and_its_key_file() {
    let bundle = import_fixtures();

    let ProtocolConfig::Ssh(ssh) = &session(&bundle, "bastion").protocol else {
        panic!("an SSH session");
    };
    assert_eq!(ssh.host, "bastion.example.test");
    assert_eq!(ssh.port, Some(22));
    // Public key authentication is the baseline, so it is left to inherit.
    assert_eq!(ssh.auth_method, None);
    let [key] = bundle
        .credentials
        .iter()
        .filter(|entry| Some(entry.id) == ssh.credential.and_then(|choice| choice.id()))
        .collect::<Vec<_>>()[..]
    else {
        panic!("exactly the key file reference");
    };
    let EntryKind::KeyFileRef(path) = &key.kind else {
        panic!("a key file reference");
    };
    assert_eq!(path, Path::new("/home/netops/.ssh/id_ed25519"));
}

#[test]
fn ssh_authentication_numbers_map_to_methods() {
    for (auth, method) in [
        ("0", Some(SshAuthMethod::Password)),
        ("1", None),
        ("2", Some(SshAuthMethod::Agent)),
        ("3", None),
        ("4", Some(SshAuthMethod::Password)),
        ("5", Some(SshAuthMethod::KeyboardInteractive)),
    ] {
        let bundle =
            parse(&profile("SSH", &format!("server=h.test\nssh_auth={auth}"))).expect("parse");
        let ProtocolConfig::Ssh(ssh) = &bundle.entities.sessions[0].protocol else {
            panic!("an SSH session");
        };
        assert_eq!(ssh.auth_method, method, "ssh_auth={auth}");
        assert_eq!(
            unmapped(&bundle, "p").contains(&"ssh_auth".to_owned()),
            auth == "4",
            "Kerberos has no equivalent and is reported"
        );
    }
    assert!(parse(&profile("SSH", "server=h.test\nssh_auth=6")).is_err());
}

#[test]
fn an_sftp_profile_maps_like_ssh_into_an_sftp_session() {
    let bundle = parse(&profile(
        "SFTP",
        "server=files.test:2200\nssh_auth=1\nssh_privatekey=/home/u/.ssh/id_rsa",
    ))
    .expect("parse");

    let ProtocolConfig::Sftp(sftp) = &bundle.entities.sessions[0].protocol else {
        panic!("an SFTP session");
    };
    assert_eq!((sftp.host.as_str(), sftp.dial_port()), ("files.test", 2200));
    assert_eq!(sftp.auth_method, None);
    let [key] = &bundle.credentials[..] else {
        panic!("exactly the identity file reference");
    };
    assert_eq!(sftp.credential, Some(key.id.into()));
    assert!(unmapped(&bundle, "p").is_empty());

    let defaulted = parse(&profile("sftp", "server=files.test")).expect("parse");
    assert_eq!(
        defaulted.entities.sessions[0].protocol.endpoint(),
        Some(("files.test", 22))
    );
}

#[test]
fn the_identity_file_key_is_ssh_privatekey() {
    let bundle = parse(&profile(
        "SSH",
        "server=h.test\nssh_auth=1\nssh_privatekey=/home/u/.ssh/id_rsa\nssh_tunnel_privatekey=/other",
    ))
    .expect("parse");

    let [key] = &bundle.credentials[..] else {
        panic!("exactly the identity file reference");
    };
    let EntryKind::KeyFileRef(path) = &key.kind else {
        panic!("a key file reference");
    };
    assert_eq!(path, Path::new("/home/u/.ssh/id_rsa"));
    assert_eq!(unmapped(&bundle, "p"), ["ssh_tunnel_privatekey"]);
}

#[test]
fn glib_escapes_in_values_are_decoded() {
    let bundle = parse(
        "[remmina]\nprotocol=SSH\nname=my\\sbastion\\\\2\nserver=h.test\nssh_auth=1\n\
         ssh_privatekey=/home/u/my\\skeys/id\\\\k\n",
    )
    .expect("parse");

    let [session] = &bundle.entities.sessions[..] else {
        panic!("one session");
    };
    assert_eq!(session.name, r"my bastion\2");
    let [key] = &bundle.credentials[..] else {
        panic!("the identity file reference");
    };
    let EntryKind::KeyFileRef(path) = &key.kind else {
        panic!("a key file reference");
    };
    assert_eq!(path, Path::new(r"/home/u/my keys/id\k"));
    assert_eq!(key.label.as_deref(), Some(r"Remmina my bastion\2"));
}

#[test]
fn a_control_character_in_the_name_or_group_skips_the_profile() {
    for (lines, field) in [
        ("name=a\\nb\nserver=h.test", "name"),
        ("name=a\\rb\nserver=h.test", "name"),
        ("name=ab\\n\nserver=h.test", "name"),
        ("server=h.test\ngroup=ok/a\\tb", "group"),
        ("server=h.test\ngroup=ok/ab\\n", "group"),
    ] {
        let bundle = parse(&format!("[remmina]\nprotocol=SSH\n{lines}\n")).expect("parse");

        assert!(bundle.entities.sessions.is_empty(), "{lines}");
        assert_eq!(bundle.entities.folders.len(), 0, "no folder for {lines}");
        let reported: Vec<_> = bundle.unmapped.iter().map(|f| f.field.as_str()).collect();
        assert_eq!(reported, [field], "{lines}");
        assert!(
            bundle
                .unmapped
                .iter()
                .all(|f| !f.item.chars().any(char::is_control)),
            "the report names the profile without control characters: {lines}"
        );
    }
}

#[test]
fn a_control_character_in_a_key_path_or_user_name_skips_the_profile() {
    let key = parse(&profile(
        "SSH",
        "server=h.test\nssh_auth=1\nssh_privatekey=/k\\nx",
    ))
    .expect("parse");
    assert!(key.entities.sessions.is_empty());
    assert!(key.credentials.is_empty());
    assert_eq!(unmapped(&key, "p"), ["ssh_privatekey"]);

    let user = parse(&profile("VNC", "server=h.test\nusername=bob\\r")).expect("parse");
    assert!(user.entities.sessions.is_empty());
    assert_eq!(unmapped(&user, "p"), ["username"]);
}

#[test]
fn notes_text_becomes_the_notes_with_its_escapes_decoded() {
    let bundle = parse(&profile(
        "RDP",
        "server=h.test\nnotes_text=Rack\\s4\\nvia the lab jump",
    ))
    .expect("parse");

    let session = &bundle.entities.sessions[0];
    assert_eq!(session.notes, "Rack 4\nvia the lab jump");
    assert_eq!(session.description, "");
    assert!(bundle.unmapped.is_empty());
}

#[test]
fn the_fixture_notes_reach_the_session() {
    let bundle = import_fixtures();

    assert_eq!(
        session(&bundle, "win-jump").notes,
        "Synthetic sample profile"
    );
}

#[test]
fn an_escaped_value_is_bounded_after_decoding() {
    let text = profile(
        "RDP",
        &format!("server=h.test\nnotes_text={}", r"\s".repeat(70_000)),
    );

    assert!(parse(&text).is_err());
}

#[test]
fn ids_are_the_ones_earlier_imports_wrote() {
    let bundle = parse(&profile(
        "SSH",
        "server=h.test\nssh_auth=1\nssh_privatekey=/k\ngroup=a/b",
    ))
    .expect("parse");

    let folders = bundle
        .entities
        .folders
        .iter()
        .map(|folder| (folder.name.as_str(), folder.id.0.to_string()))
        .collect::<Vec<_>>();
    assert_eq!(
        folders,
        [
            ("Remmina", "c19ea606-9f57-4585-925f-e5f27e6e26e1".to_owned()),
            ("a", "6bb130ce-307e-47b9-97d5-8607306325ea".to_owned()),
            ("b", "80cd8c81-5a2f-403c-b656-17cce66a1677".to_owned()),
        ]
    );
    assert_eq!(
        bundle.entities.sessions[0].id.0.to_string(),
        "73c2ee24-28f2-47fd-a959-6e4bf5d17cdd"
    );
    assert_eq!(
        bundle.credentials[0].id.0.to_string(),
        "5f7d6042-aae2-4934-badb-36cd764238a0"
    );
}

#[test]
fn server_values_cover_ipv6_and_ports() {
    let bundle = import_fixtures();
    let ProtocolConfig::Ssh(ssh) = &session(&bundle, "gateway-v6").protocol else {
        panic!("an SSH session");
    };
    assert_eq!((ssh.host.as_str(), ssh.dial_port()), ("2001:db8::1", 2200));

    for (server, host, port) in [
        ("[2001:db8::2]", "2001:db8::2", 22),
        ("2001:db8::3", "2001:db8::3", 22),
        ("h.test:2222", "h.test", 2222),
    ] {
        let bundle = parse(&profile("SSH", &format!("server={server}"))).expect("parse");
        let ProtocolConfig::Ssh(ssh) = &bundle.entities.sessions[0].protocol else {
            panic!("an SSH session");
        };
        assert_eq!(
            (ssh.host.as_str(), ssh.dial_port()),
            (host, port),
            "{server}"
        );
    }
}

#[test]
fn fields_without_a_transitus_equivalent_are_reported_by_name_only() {
    let bundle = import_fixtures();

    let rdp = unmapped(&bundle, "Datacenter/Ops/win-jump");
    for expected in [
        "username",
        "domain",
        "password",
        "resolution_mode",
        "colordepth",
        "window_width",
    ] {
        assert!(rdp.iter().any(|f| f == expected), "{expected} is unmapped");
    }
    for mapped in [
        "server",
        "protocol",
        "name",
        "group",
        "security",
        "disableclipboard",
        "gateway_server",
        "notes_text",
    ] {
        assert!(!rdp.iter().any(|f| f == mapped), "{mapped} is mapped");
    }
    assert_eq!(
        unmapped(&bundle, "Datacenter/console"),
        ["password", "colordepth", "quality"]
    );
    let ssh = unmapped(&bundle, "Lab/Edge/bastion");
    assert!(ssh.contains(&"username".to_owned()), "SSH has no user name");
    assert!(!ssh.contains(&"ssh_privatekey".to_owned()));
    assert!(
        !format!("{:?}", bundle.unmapped).contains("netops"),
        "no values"
    );
}

#[test]
fn profiles_that_cannot_be_represented_are_skipped_and_reported() {
    let bundle = import_fixtures();

    for skipped in ["tunnelled", "vm"] {
        assert!(!bundle.entities.sessions.iter().any(|s| s.name == skipped));
    }
    assert_eq!(unmapped(&bundle, "Lab/tunnelled"), ["ssh_tunnel_enabled"]);
    assert_eq!(unmapped(&bundle, "Lab/vm"), ["protocol"]);
}

#[test]
fn a_profile_without_a_server_is_skipped_and_reported() {
    for text in [
        "[remmina]\nprotocol=RDP\nname=p\n",
        "[remmina]\nprotocol=RDP\nname=p\nserver=   \n",
    ] {
        let bundle = parse(text).expect("parse");
        assert!(bundle.entities.sessions.is_empty());
        assert_eq!(unmapped(&bundle, "p"), ["server"]);
    }
}

#[test]
fn a_repeater_and_a_legacy_tunnel_flag_skip_the_profile() {
    for (protocol, lines, field) in [
        ("VNC", "server=h.test\nproxy=repeater.test:5500", "proxy"),
        ("VNC", "server=ID:1234", "server"),
        ("SSH", "server=h.test\nssh_enabled=1", "ssh_tunnel_enabled"),
    ] {
        let bundle = parse(&profile(protocol, lines)).expect("parse");
        assert!(bundle.entities.sessions.is_empty(), "{lines}");
        assert_eq!(unmapped(&bundle, "p"), [field], "{lines}");
    }
}

// --- RD Gateway ---------------------------------------------------------------------------

fn rdp_profile(lines: &str) -> String {
    profile("RDP", &format!("server=h.test\n{lines}"))
}

fn gateway_of(bundle: &ImportBundle) -> RdpGateway {
    let [session] = bundle.entities.sessions.as_slice() else {
        panic!("one session, found {:?}", bundle.entities.sessions);
    };
    let ProtocolConfig::Rdp(rdp) = &session.protocol else {
        panic!("an RDP session");
    };
    rdp.gateway
        .as_ref()
        .and_then(RdpGatewayChoice::via)
        .cloned()
        .expect("a gateway")
}

/// The stored password of the RDP fixture, which the fixture secret decrypts.
fn encrypted_password() -> String {
    String::from_utf8(fixture(
        "datacenter-ops_rdp_win-jump_win-jump.example.test.remmina",
    ))
    .expect("text")
    .lines()
    .find_map(|line| line.strip_prefix("password=").map(str::to_owned))
    .expect("the fixture stores a password")
}

fn with_everything(text: &str) -> ImportBundle {
    RemminaImporter::new()
        .with_usernames(true)
        .with_password_decryption(secret())
        .parse(text.as_bytes())
        .expect("parse")
}

#[test]
fn a_gateway_server_becomes_the_gateway_with_its_port_and_the_sessions_credential() {
    for (server, host, port) in [
        ("gw.test", "gw.test", 443),
        ("gw.test:8443", "gw.test", 8443),
        ("[2001:db8::1]:444", "[2001:db8::1]", 444),
        ("[2001:db8::1]", "[2001:db8::1]", 443),
        ("2001:db8::1", "[2001:db8::1]", 443),
    ] {
        let bundle = parse(&rdp_profile(&format!("gateway_server={server}"))).expect("parse");

        let gateway = gateway_of(&bundle);
        assert_eq!((gateway.host.as_str(), gateway.port), (host, Some(port)));
        assert_eq!(gateway.credential, GatewayCredential::SameAsSession);
        assert!(unmapped(&bundle, "p").is_empty(), "{server}");
        bundle.validate().expect("a consistent bundle");
    }
}

#[test]
fn separate_gateway_credentials_become_a_vault_entry_with_the_account_name() {
    let text = rdp_profile(&format!(
        "gateway_server=gw.test\ngateway_username=alice\ngateway_domain=CONTOSO\ngateway_password={}\nwebsockets=1",
        encrypted_password()
    ));

    let bundle = with_everything(&text);

    let GatewayCredential::Use(id) = gateway_of(&bundle).credential else {
        panic!("a vault entry");
    };
    assert_eq!(password_of(&bundle, id), RDP_PASSWORD);
    let entry = bundle
        .credentials
        .iter()
        .find(|entry| entry.id == id)
        .expect("the entry");
    assert_eq!(
        entry
            .username
            .as_ref()
            .map(|name| name.expose_secret().as_str()),
        Some(r"CONTOSO\alice")
    );
    assert!(unmapped(&bundle, "p").is_empty(), "websockets is dropped");
    bundle.validate().expect("a consistent bundle");

    let again = with_everything(&text);
    assert_eq!(
        gateway_of(&again).credential,
        GatewayCredential::Use(id),
        "a re-import derives the same entry"
    );
    let without_domain = with_everything(&text.replace("gateway_domain=CONTOSO\n", ""));
    let GatewayCredential::Use(id) = gateway_of(&without_domain).credential else {
        panic!("a vault entry");
    };
    let name = without_domain
        .credentials
        .iter()
        .find(|entry| entry.id == id)
        .and_then(|entry| entry.username.as_ref())
        .map(|name| name.expose_secret().clone());
    assert_eq!(name.as_deref(), Some("alice"));
}

#[test]
fn a_gateway_account_that_cannot_be_imported_asks_and_is_reported_by_key_name() {
    let account = format!(
        "gateway_server=gw.test\ngateway_username=alice\ngateway_domain=CONTOSO\ngateway_password={}",
        encrypted_password()
    );
    let all = ["gateway_username", "gateway_domain", "gateway_password"];

    // No secret: the password stays encrypted.
    let no_secret = RemminaImporter::new()
        .with_usernames(true)
        .parse(rdp_profile(&account).as_bytes())
        .expect("parse");
    assert_eq!(gateway_of(&no_secret).credential, GatewayCredential::Ask);
    assert_eq!(unmapped(&no_secret, "p"), all);
    assert!(no_secret.credentials.is_empty());

    // User names are not imported unless asked.
    let names_off = RemminaImporter::new()
        .with_password_decryption(secret())
        .parse(rdp_profile(&account).as_bytes())
        .expect("parse");
    assert_eq!(gateway_of(&names_off).credential, GatewayCredential::Ask);
    assert_eq!(unmapped(&names_off, "p"), all);
    assert!(names_off.credentials.is_empty(), "no secret is kept unused");

    // A keyring placeholder has nothing to decrypt.
    let keyring = with_everything(&rdp_profile(
        "gateway_server=gw.test\ngateway_username=alice\ngateway_password=.",
    ));
    assert_eq!(gateway_of(&keyring).credential, GatewayCredential::Ask);
    assert_eq!(
        unmapped(&keyring, "p"),
        ["gateway_username", "gateway_password"]
    );

    // A password without an account name signs in as nobody.
    let nameless = with_everything(&rdp_profile(&format!(
        "gateway_server=gw.test\ngateway_password={}",
        encrypted_password()
    )));
    assert_eq!(gateway_of(&nameless).credential, GatewayCredential::Ask);
    assert_eq!(unmapped(&nameless, "p"), ["gateway_password"]);
}

#[test]
fn the_session_credentials_flag_wins_over_separate_gateway_keys() {
    let bundle = with_everything(&rdp_profile(&format!(
        "gateway_server=gw.test\nbase-cred-for-gw=1\ngateway_username=alice\ngateway_password={}",
        encrypted_password()
    )));

    assert_eq!(
        gateway_of(&bundle).credential,
        GatewayCredential::SameAsSession
    );
    assert!(unmapped(&bundle, "p").is_empty());
    assert!(bundle.credentials.is_empty());
}

#[test]
fn gateway_settings_transitus_cannot_express_are_reported_by_key_name() {
    let bundle = parse(&rdp_profile(
        "gateway_server=gw.test\ngateway_usage=1\ngwtransp=arm\ngatewayaccesstoken=secret-token-value",
    ))
    .expect("parse");

    assert_eq!(gateway_of(&bundle).host, "gw.test");
    assert_eq!(unmapped(&bundle, "p"), ["gwtransp", "gatewayaccesstoken"]);
    assert!(
        !format!("{:?}", bundle.unmapped).contains("secret-token-value"),
        "no values"
    );

    for supported in [
        "gwtransp=http",
        "gwtransp=auto",
        "gwtransp=rpc",
        "gateway_usage=0",
        "gateway_usage=1",
        "websockets=1",
    ] {
        let bundle = parse(&rdp_profile(&format!(
            "gateway_server=gw.test\n{supported}"
        )))
        .expect("parse");
        assert!(unmapped(&bundle, "p").is_empty(), "{supported}");
    }
}

#[test]
fn a_gateway_that_cannot_be_read_leaves_the_profile_out_instead_of_connecting_around_it() {
    for server in [
        "gw test",
        "gw.test:0",
        "gw.test:99999",
        "gw.test:http",
        "[gw.test",
        "a/b",
    ] {
        let bundle = parse(&rdp_profile(&format!("gateway_server={server}"))).expect("parse");

        assert!(bundle.entities.sessions.is_empty(), "{server}");
        assert_eq!(unmapped(&bundle, "p"), ["gateway_server"], "{server}");
    }
}

#[test]
fn a_tunnelled_profile_with_a_gateway_still_skips() {
    let bundle =
        parse(&rdp_profile("gateway_server=gw.test\nssh_tunnel_enabled=1")).expect("parse");

    assert!(bundle.entities.sessions.is_empty());
    assert_eq!(unmapped(&bundle, "p"), ["ssh_tunnel_enabled"]);
}

#[test]
fn passwords_are_not_decrypted_unless_the_caller_opts_in() {
    let bundle = import_fixtures();

    assert!(
        bundle
            .credentials
            .iter()
            .all(|entry| matches!(entry.kind, EntryKind::KeyFileRef(_))),
        "no password entry is created"
    );
    for name in ["win-jump", "console"] {
        assert_eq!(session(&bundle, name).protocol.credential(), None, "{name}");
        assert!(
            unmapped(
                &bundle,
                if name == "console" {
                    "Datacenter/console"
                } else {
                    "Datacenter/Ops/win-jump"
                }
            )
            .contains(&"password".to_owned())
        );
    }
    let debug = format!("{bundle:?}");
    assert!(!debug.contains(RDP_PASSWORD) && !debug.contains(VNC_PASSWORD));
}

#[test]
fn with_the_secret_stored_passwords_become_vault_credentials() {
    let bundle = import_fixtures_with_passwords();

    let rdp = session(&bundle, "win-jump")
        .protocol
        .credential()
        .expect("rdp credential");
    let vnc = session(&bundle, "console")
        .protocol
        .credential()
        .expect("vnc credential");
    assert_eq!(password_of(&bundle, rdp), RDP_PASSWORD);
    assert_eq!(password_of(&bundle, vnc), VNC_PASSWORD);
    assert!(!unmapped(&bundle, "Datacenter/Ops/win-jump").contains(&"password".to_owned()));
    bundle.validate().expect("a consistent bundle");
}

#[test]
fn a_keyring_placeholder_and_a_password_next_to_a_key_file_stay_unmapped() {
    let bundle = import_fixtures_with_passwords();

    let ssh = session(&bundle, "gateway-v6");
    assert_eq!(ssh.protocol.credential(), None);
    assert!(unmapped(&bundle, "gateway-v6").contains(&"password".to_owned()));
    let bastion = unmapped(&bundle, "Lab/Edge/bastion");
    assert!(
        bastion.contains(&"password".to_owned()),
        "the key file wins"
    );
}

#[test]
fn a_keyboard_interactive_profile_keeps_its_stored_password() {
    let stored = "nj4ZBPNTuNzWI/qOJXPr9hdJIrn94L9o";
    let importer = RemminaImporter::new().with_password_decryption(secret());
    let import = |importer: &RemminaImporter, auth: &str, password: &str| {
        importer
            .parse(
                profile(
                    "SSH",
                    &format!("server=h.test\nssh_auth={auth}\npassword={password}"),
                )
                .as_bytes(),
            )
            .expect("parse")
    };

    let bundle = import(&importer, "5", stored);
    let ProtocolConfig::Ssh(ssh) = &bundle.entities.sessions[0].protocol else {
        panic!("an SSH session");
    };
    assert_eq!(ssh.auth_method, Some(SshAuthMethod::KeyboardInteractive));
    let id = ssh
        .credential
        .and_then(|choice| choice.id())
        .expect("the stored password");
    assert_eq!(password_of(&bundle, id), RDP_PASSWORD);
    assert!(!unmapped(&bundle, "p").contains(&"password".to_owned()));
    bundle.validate().expect("a consistent bundle");

    for bundle in [
        import(&importer, "5", "."),
        import(&RemminaImporter::new(), "5", stored),
    ] {
        assert_eq!(bundle.entities.sessions[0].protocol.credential(), None);
        assert!(unmapped(&bundle, "p").contains(&"password".to_owned()));
    }
    for auth in ["1", "2"] {
        let bundle = import(&importer, auth, stored);
        assert_eq!(bundle.entities.sessions[0].protocol.credential(), None);
    }
}

#[test]
fn a_password_that_does_not_decrypt_is_reported_not_imported() {
    let wrong = RemminaSecret::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
        .expect("another secret");
    let importer = RemminaImporter::new().with_password_decryption(wrong);
    let lines = [
        "server=h.test\npassword=nj4ZBPNTuNzWI/qOJXPr9hdJIrn94L9o",
        "server=h.test\npassword=not base64!",
        "server=h.test\npassword=AAAA",
        "server=h.test\npassword=AAAAAAAAAAA=",
    ];

    for lines in lines {
        let bundle = importer
            .parse(profile("RDP", lines).as_bytes())
            .expect("parse");
        assert!(bundle.credentials.is_empty(), "{lines}");
        assert_eq!(bundle.entities.sessions[0].protocol.credential(), None);
        assert!(
            unmapped(&bundle, "p").contains(&"password".to_owned()),
            "{lines}"
        );
    }
}

/// Keeps the vault's KEK in memory so the test needs no OS keyring.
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

fn files_under(dir: &Path, found: &mut Vec<PathBuf>) {
    for child in std::fs::read_dir(dir).expect("read dir") {
        let path = child.expect("entry").path();
        if path.is_dir() {
            files_under(&path, found);
        } else {
            found.push(path);
        }
    }
}

#[test]
fn decrypted_passwords_reach_the_vault_encrypted_and_never_touch_the_disk_as_text() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stores = Stores::open(&dir.path().join("data"), 3).expect("stores");
    let kek = KeyringKek::with_store(Box::<MemoryKeyring>::default(), Uuid::new_v4());
    kek.provision().expect("provision");
    let mut vault = Vault::create(&dir.path().join("vault"), &kek).expect("vault");
    let bundle = import_fixtures_with_passwords();
    let rdp = session(&bundle, "win-jump")
        .protocol
        .credential()
        .expect("credential");

    let mut target = ImportTarget::new(&stores, &NoScriptEngine).with_vault(&mut vault);
    let preview = ImportPreview::new(bundle, &target).expect("preview");
    preview
        .apply(&Resolutions::new(), &mut target)
        .expect("apply");

    match vault.get_entry(rdp).expect("entry").into_value().kind {
        EntryKind::Password(password) => assert_eq!(password.expose_secret(), RDP_PASSWORD),
        other => panic!("not a password: {other:?}"),
    }
    let mut files = Vec::new();
    files_under(dir.path(), &mut files);
    assert!(!files.is_empty());
    for file in files {
        let bytes = std::fs::read(&file).expect("read");
        for plaintext in [RDP_PASSWORD, VNC_PASSWORD] {
            let found = bytes
                .windows(plaintext.len())
                .any(|w| w == plaintext.as_bytes());
            assert!(!found, "{plaintext} is on disk in {}", file.display());
        }
    }
}

#[test]
fn the_secret_is_read_from_remmina_pref_and_never_printed() {
    let secret = secret();

    assert_eq!(format!("{secret:?}"), "RemminaSecret(<redacted>)");
    assert!(
        RemminaSecret::from_pref(
            b"[remmina_pref]\nsecret=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
        )
        .is_ok()
    );
}

#[test]
fn a_bad_remmina_pref_is_rejected() {
    let good = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    for (label, text) in [
        ("empty", String::new()),
        ("no secret", "[remmina_pref]\nother=1\n".to_owned()),
        (
            "secret in another section",
            format!("[other]\nsecret={good}\n"),
        ),
        (
            "two secrets",
            format!("[remmina_pref]\nsecret={good}\nsecret={good}\n"),
        ),
        (
            "too short",
            "[remmina_pref]\nsecret=AAECAwQFBgcICQoLDA0ODw==\n".to_owned(),
        ),
        ("not base64", "[remmina_pref]\nsecret=!!!\n".to_owned()),
        ("empty secret", "[remmina_pref]\nsecret=\n".to_owned()),
    ] {
        let error = RemminaSecret::from_pref(text.as_bytes()).err();
        assert!(error.is_some(), "{label} must be rejected");
    }
    assert!(RemminaSecret::from_pref(&[0xff, 0xfe]).is_err());
    assert!(matches!(
        RemminaSecret::from_pref(&vec![b'#'; 2 * 1024 * 1024]),
        Err(ImportError::TooLarge { .. })
    ));
}

/// Inputs that must be refused, never partly accepted.
const HOSTILE: &[(&str, &str)] = &[
    ("empty", ""),
    ("no section", "protocol=RDP\nserver=h.test\n"),
    ("wrong section", "[other]\nprotocol=RDP\nserver=h.test\n"),
    (
        "two sections",
        "[remmina]\nprotocol=RDP\nserver=h.test\n[remmina]\n",
    ),
    ("not key=value", "[remmina]\nprotocol=RDP\nserver\n"),
    (
        "duplicate key",
        "[remmina]\nprotocol=RDP\nserver=a\nserver=b\n",
    ),
    ("empty key", "[remmina]\nprotocol=RDP\n=a\n"),
    ("key with a space", "[remmina]\nprotocol=RDP\nbad key=a\n"),
    (
        "control character",
        "[remmina]\nprotocol=RDP\nserver=a\u{1}b\n",
    ),
    ("no protocol", "[remmina]\nserver=h.test\n"),
    ("empty protocol", "[remmina]\nprotocol=\nserver=h.test\n"),
    (
        "server with a space",
        "[remmina]\nprotocol=RDP\nserver=a b\n",
    ),
    ("empty host", "[remmina]\nprotocol=VNC\nserver=:1\n"),
    ("port zero", "[remmina]\nprotocol=RDP\nserver=h.test:0\n"),
    (
        "port above 65535",
        "[remmina]\nprotocol=RDP\nserver=h.test:65536\n",
    ),
    (
        "port with letters",
        "[remmina]\nprotocol=RDP\nserver=h.test:22a\n",
    ),
    (
        "port with a sign",
        "[remmina]\nprotocol=RDP\nserver=h.test:+22\n",
    ),
    ("unclosed bracket", "[remmina]\nprotocol=RDP\nserver=[::1\n"),
    (
        "text after a bracket",
        "[remmina]\nprotocol=RDP\nserver=[::1]x\n",
    ),
    (
        "flag that is not 0 or 1",
        "[remmina]\nprotocol=RDP\nserver=h\nssh_tunnel_enabled=2\n",
    ),
    (
        "viewonly that is not 0 or 1",
        "[remmina]\nprotocol=VNC\nserver=h\nviewonly=yes\n",
    ),
    (
        "unknown ssh_auth",
        "[remmina]\nprotocol=SSH\nserver=h\nssh_auth=x\n",
    ),
    (
        "control characters in a path",
        "[remmina]\nprotocol=SSH\nserver=h\nssh_auth=1\nssh_privatekey=a\u{7}b\n",
    ),
];

#[test]
fn malformed_and_hostile_input_is_rejected() {
    for (label, text) in HOSTILE {
        assert!(parse(text).is_err(), "{label} must be rejected");
    }
}

#[test]
fn group_paths_that_are_too_deep_or_too_long_are_rejected() {
    let deep = vec!["g"; 17].join("/");
    let long = "x".repeat(257);

    assert!(parse(&profile("SSH", &format!("server=h.test\ngroup={deep}"))).is_err());
    assert!(parse(&profile("SSH", &format!("server=h.test\ngroup={long}"))).is_err());
    assert!(
        parse(&format!(
            "[remmina]\nprotocol=SSH\nserver=h.test\nname={long}\n"
        ))
        .is_err()
    );
}

#[test]
fn non_utf8_and_nul_bytes_are_rejected() {
    let importer = RemminaImporter::new();

    assert!(
        importer
            .parse(b"[remmina]\nprotocol=RDP\n\xff\xfe")
            .is_err()
    );
    assert!(importer.parse(b"\x00\x00\x00\x00").is_err());
    assert!(
        importer
            .parse(b"[remmina]\nprotocol=RDP\nserver=a\x00b\n")
            .is_err()
    );
}

#[test]
fn a_bom_comments_and_crlf_lines_are_accepted() {
    let text = "\u{feff}# saved by Remmina\r\n[remmina]\r\nprotocol = RDP\r\nserver = h.test\r\nname = crlf\r\n";

    let bundle = parse(text).expect("parse");

    assert_eq!(bundle.entities.sessions[0].name, "crlf");
}

#[test]
fn a_nameless_profile_is_named_after_its_server() {
    let bundle = parse("[remmina]\nprotocol=VNC\nserver=h.test\n").expect("parse");

    assert_eq!(bundle.entities.sessions[0].name, "h.test");
}

#[test]
fn a_file_over_the_size_limit_is_refused() {
    let mut text = String::from("[remmina]\nprotocol=RDP\nserver=h.test\nnotes_text=");
    text.push_str(&"x".repeat(256 * 1024));

    assert!(matches!(parse(&text), Err(ImportError::TooLarge { .. })));
}

#[test]
fn an_oversized_value_and_too_many_keys_are_refused() {
    let big = format!(
        "[remmina]\nprotocol=RDP\nserver=h\nnotes_text={}\n",
        "x".repeat(65 * 1024)
    );
    let mut many = String::from("[remmina]\nprotocol=RDP\nserver=h\n");
    for key in 0..1000 {
        many.push_str(&format!("k{key}=1\n"));
    }

    assert!(parse(&big).is_err());
    assert!(parse(&many).is_err());
}

#[test]
fn cutting_and_corrupting_real_files_never_panics() {
    for name in [
        "datacenter-ops_rdp_win-jump_win-jump.example.test.remmina",
        "lab-edge_ssh_bastion_bastion.example.test.remmina",
    ] {
        let full = fixture(name);
        let importer = RemminaImporter::new().with_password_decryption(secret());
        for end in 0..full.len() {
            let _ = importer.parse(&full[..end]);
        }
        for at in 0..full.len() {
            let mut bytes = full.clone();
            bytes[at] = 0xff;
            let _ = importer.parse(&bytes);
        }
    }
}

#[test]
fn errors_never_quote_values() {
    let cases = [
        format!("[remmina]\nprotocol=RDP\nserver={SENTINEL} x\npassword={SENTINEL}\n"),
        format!(
            "[remmina]\nprotocol=RDP\nserver=h\npassword={SENTINEL}\nssh_tunnel_enabled={SENTINEL}\n"
        ),
        format!("[remmina]\nprotocol=RDP\nserver=h\nnot a line {SENTINEL}\n"),
        format!("[remmina]\nprotocol=SSH\nserver=h\nssh_auth={SENTINEL}\n"),
        format!("[remmina]\nprotocol=VNC\nserver=h\nviewonly={SENTINEL}\n"),
        format!("[remmina]\nprotocol=RDP\nserver=h:{SENTINEL}\n"),
    ];
    let importer = RemminaImporter::new().with_password_decryption(secret());

    for text in cases {
        let message = importer
            .parse(text.as_bytes())
            .expect_err("rejected")
            .to_string();
        assert!(!message.contains(SENTINEL), "{message}");
    }
}

fn write(root: &Path, name: &str, text: &str) -> PathBuf {
    let path = root.join(name);
    std::fs::write(&path, text).expect("write");
    path
}

const GOOD: &str = "[remmina]\nprotocol=RDP\nserver=h.test\nname=good\n";

#[test]
fn explicit_paths_are_imported_and_a_bad_file_is_named() {
    let dir = tempfile::tempdir().expect("tempdir");
    let good = write(dir.path(), "a.remmina", GOOD);
    let bad = write(
        dir.path(),
        "b.remmina",
        "[remmina]\nprotocol=RDP\nserver=a b\n",
    );

    let bundle = RemminaImporter::new()
        .import_files(std::slice::from_ref(&good))
        .expect("import");
    assert_eq!(bundle.entities.sessions.len(), 1);

    let error = RemminaImporter::new()
        .import_files(&[good, bad])
        .expect_err("fails closed");
    assert!(error.to_string().contains("b.remmina"), "{error}");
}

#[test]
fn a_folder_import_reads_remmina_files_only_and_in_name_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "b.remmina", &GOOD.replace("good", "second"));
    write(dir.path(), "a.remmina", &GOOD.replace("good", "first"));
    write(dir.path(), "remmina.pref", "[remmina_pref]\nsecret=nope\n");
    write(dir.path(), "notes.txt", "not a profile");
    std::fs::create_dir(dir.path().join("sub.remmina")).expect("dir named like a profile");

    let bundle = RemminaImporter::new()
        .import_dir(dir.path())
        .expect("import");

    let names: Vec<_> = bundle.entities.sessions.iter().map(|s| &s.name).collect();
    assert_eq!(names, ["first", "second"]);
}

#[test]
fn the_number_of_files_is_bounded() {
    let dir = tempfile::tempdir().expect("tempdir");
    for index in 0..5 {
        write(
            dir.path(),
            &format!("s{index}.remmina"),
            &GOOD.replace("good", &format!("s{index}")),
        );
    }

    assert!(
        RemminaImporter::new()
            .with_max_entries(4)
            .import_dir(dir.path())
            .is_err()
    );
    assert!(
        RemminaImporter::new()
            .with_max_entries(5)
            .import_dir(dir.path())
            .is_ok()
    );
}

#[test]
fn an_oversized_file_in_a_folder_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "big.remmina",
        &format!("{GOOD}notes_text={}", "x".repeat(256 * 1024)),
    );

    let error = RemminaImporter::new()
        .import_dir(dir.path())
        .expect_err("too large");

    assert!(matches!(error, ImportError::TooLarge { .. }), "{error}");
}

#[test]
fn a_directory_or_missing_file_is_not_a_profile() {
    let dir = tempfile::tempdir().expect("tempdir");

    assert!(
        RemminaImporter::new()
            .import_files(&[dir.path().to_path_buf()])
            .is_err()
    );
    assert!(
        RemminaImporter::new()
            .import_files(&[dir.path().join("none.remmina")])
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let real = write(dir.path(), "real.txt", GOOD);
    std::os::unix::fs::symlink(&real, dir.path().join("link.remmina")).expect("symlink");

    let from_dir = RemminaImporter::new()
        .import_dir(dir.path())
        .expect("import");
    assert!(from_dir.entities.sessions.is_empty());
    assert!(
        RemminaImporter::new()
            .import_files(&[dir.path().join("link.remmina")])
            .is_err()
    );
}

#[test]
fn importing_twice_finds_the_earlier_items_identical() {
    let dir = tempfile::tempdir().expect("tempdir");
    let profiles = dir.path().join("profiles");
    std::fs::create_dir(&profiles).expect("dir");
    // Only profiles without a credential: an existing vault entry always previews as a conflict.
    for name in [
        "datacenter-ops_rdp_win-jump_win-jump.example.test.remmina",
        "datacenter_vnc_console_10.0.0.20.remmina",
    ] {
        std::fs::copy(Path::new(FIXTURES).join(name), profiles.join(name)).expect("copy");
    }
    let stores = Stores::open(&dir.path().join("data"), 3).expect("stores");
    let mut target = ImportTarget::new(&stores, &NoScriptEngine);
    let import = || {
        RemminaImporter::new()
            .import_dir(&profiles)
            .expect("import")
    };

    let first = ImportPreview::new(import(), &target).expect("preview");
    assert!(
        first
            .items()
            .iter()
            .all(|item| item.status == ItemStatus::New)
    );
    first
        .apply(&Resolutions::new(), &mut target)
        .expect("apply");

    let second = ImportPreview::new(import(), &target).expect("preview");
    assert!(!second.items().is_empty());
    assert!(
        second
            .items()
            .iter()
            .all(|item| item.status == ItemStatus::Identical),
        "{:?}",
        second.items()
    );
}

fn parse_with_usernames(text: &str) -> ImportBundle {
    RemminaImporter::new()
        .with_usernames(true)
        .parse(text.as_bytes())
        .expect("parse")
}

fn login_of(bundle: &ImportBundle) -> Option<&str> {
    match &bundle.entities.sessions[0].protocol {
        ProtocolConfig::Ssh(ssh) | ProtocolConfig::Sftp(ssh) => ssh.username.as_deref(),
        other => panic!("not an SSH or SFTP session: {other:?}"),
    }
}

#[test]
fn ssh_and_sftp_user_names_are_imported_only_when_asked_and_reported_otherwise() {
    for protocol in ["SSH", "SFTP"] {
        let text = profile(protocol, "server=h.test\nusername=deploy");

        let off = parse(&text).expect("parse");
        assert_eq!(login_of(&off), None, "{protocol}");
        assert_eq!(unmapped(&off, "p"), ["username"]);

        let on = parse_with_usernames(&text);
        assert_eq!(login_of(&on), Some("deploy"), "{protocol}");
        assert!(unmapped(&on, "p").is_empty());
    }
}

#[test]
fn a_user_name_a_session_refuses_stays_unmapped_and_the_profile_is_kept() {
    for name in ["u".repeat(256), r"ops\rx".to_owned()] {
        let bundle =
            parse_with_usernames(&profile("SSH", &format!("server=h.test\nusername={name}")));

        assert_eq!(login_of(&bundle), None);
        assert_eq!(unmapped(&bundle, "p"), ["username"]);
    }
}

#[test]
fn the_option_leaves_rdp_and_vnc_names_alone() {
    let rdp = parse_with_usernames(&profile("RDP", "server=h.test\nusername=bob"));
    assert_eq!(unmapped(&rdp, "p"), ["username"]);

    let vnc = parse_with_usernames(&profile("VNC", "server=h.test\nusername=bob"));
    let ProtocolConfig::Vnc(vnc) = &vnc.entities.sessions[0].protocol else {
        panic!("a VNC session");
    };
    assert_eq!(vnc.display.username.as_deref(), Some("bob"));
}

// --- inherited behaviour -------------------------------------------------------------

fn only_session(protocol: &str, lines: &str) -> Session {
    RemminaImporter::new()
        .with_usernames(true)
        .parse(profile(protocol, lines).as_bytes())
        .expect("parse")
        .entities
        .sessions
        .remove(0)
}

#[test]
fn settings_equal_to_the_defaults_are_left_to_inherit_and_connection_values_stay() {
    // Public key authentication and the transfer mode are the baseline; the port, user name and
    // credential are what the file says, even at the standard port.
    let ssh = only_session(
        "SSH",
        "server=h.test:22\nusername=deploy\nssh_auth=1\nssh_privatekey=/home/u/.ssh/id_ed25519",
    );
    ProtocolKeys::of(&ssh).assert_exactly(&["protocol", "host", "port", "username", "credential"]);
    let ProtocolConfig::Ssh(config) = &ssh.protocol else {
        panic!("ssh session");
    };
    assert_eq!(config.port, Some(22));
    assert_eq!(config.username.as_deref(), Some("deploy"));

    // NLA, five reconnects and both clipboard directions are the RDP baseline.
    let rdp = only_session("RDP", "server=h.test");
    ProtocolKeys::of(&rdp).assert_exactly(&["protocol", "host", "port"]);

    // The VNC user name is a connection value; the view-only switch is off by default.
    let vnc = only_session("VNC", "server=h.test:5900\nusername=viewer");
    ProtocolKeys::of(&vnc).assert_exactly(&["protocol", "host", "port", "display.username"]);
    let ProtocolConfig::Vnc(config) = &vnc.protocol else {
        panic!("vnc session");
    };
    assert_eq!(config.display.scale, None, "the scale is left to inherit");
}

#[test]
fn settings_that_differ_from_the_defaults_stay_explicit() {
    let password = only_session("SSH", "server=h.test");
    let ProtocolConfig::Ssh(config) = &password.protocol else {
        panic!("ssh session");
    };
    assert_eq!(config.auth_method, Some(SshAuthMethod::Password));
    assert_eq!(
        config.port,
        Some(22),
        "the port stays even at the standard one"
    );

    let tls = only_session("RDP", "server=h.test\nsecurity=tls\ndisableclipboard=1");
    let ProtocolConfig::Rdp(config) = &tls.protocol else {
        panic!("rdp session");
    };
    assert_eq!(config.security, Some(RdpSecurity::TlsOnly));
    assert_eq!(config.channels.clipboard, Some(ClipboardSharing::Off));

    let view_only = only_session("VNC", "server=h.test\nviewonly=1");
    let ProtocolConfig::Vnc(config) = &view_only.protocol else {
        panic!("vnc session");
    };
    assert_eq!(config.display.view_only, Some(true));
}

#[test]
fn gateway_usage_maps_to_when_direct_fails_and_defaults_to_always() {
    use transitus_core::model::RdpGatewayUsage;
    for (lines, usage) in [
        ("gateway_server=gw.test", RdpGatewayUsage::Always),
        (
            "gateway_server=gw.test\ngateway_usage=0",
            RdpGatewayUsage::Always,
        ),
        (
            "gateway_server=gw.test\ngateway_usage=1",
            RdpGatewayUsage::WhenDirectFails,
        ),
    ] {
        let bundle = parse(&rdp_profile(lines)).expect("parse");
        assert_eq!(gateway_of(&bundle).usage, usage, "{lines}");
    }
}

#[test]
fn gwtransp_rpc_maps_to_rpc_over_http_and_http_or_auto_to_http() {
    use transitus_core::model::RdpGatewayTransport;
    for (lines, transport) in [
        ("gateway_server=gw.test", RdpGatewayTransport::Http),
        (
            "gateway_server=gw.test\ngwtransp=http",
            RdpGatewayTransport::Http,
        ),
        (
            "gateway_server=gw.test\ngwtransp=auto",
            RdpGatewayTransport::Http,
        ),
        (
            "gateway_server=gw.test\ngwtransp=rpc",
            RdpGatewayTransport::RpcOverHttp,
        ),
        (
            "gateway_server=gw.test\ngwtransp=arm",
            RdpGatewayTransport::Http,
        ),
    ] {
        let bundle = parse(&rdp_profile(lines)).expect("parse");
        assert_eq!(gateway_of(&bundle).transport, transport, "{lines}");
    }
}
