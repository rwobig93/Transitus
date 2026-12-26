use std::fs;
use std::path::{Path, PathBuf};

use transitus_core::model::{
    CredentialRef, InlineCompression, PortForwardSpec, ProtocolConfig, ProxyChoice, ProxyRef,
    Session, SshAuthMethod, SshSessionConfig, X11Mode,
};
use transitus_import::{ImportBundle, ImportError, Importer, SshConfigImporter};
use transitus_vault::EntryKind;

mod common;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ssh_config");
const HOME: &str = "/home/ops";
const SENTINEL: &str = "SECRET-SENTINEL-4d7a";

fn importer() -> SshConfigImporter {
    SshConfigImporter::new().with_home_dir(HOME)
}

fn fixture(path: &str) -> PathBuf {
    Path::new(FIXTURES).join(path)
}

fn parse(text: &str) -> ImportBundle {
    let bundle = importer().parse(text.as_bytes()).expect("parses");
    bundle.validate().expect("a bundle validates");
    bundle
}

fn parse_err(bytes: &[u8]) -> ImportError {
    importer().parse(bytes).expect_err("is refused")
}

fn realistic() -> ImportBundle {
    parse(&fs::read_to_string(fixture("config")).expect("fixture"))
}

fn import_file(path: &Path) -> ImportBundle {
    let bundle = importer().import_file(path).expect("imports");
    bundle.validate().expect("a bundle validates");
    bundle
}

fn session<'a>(bundle: &'a ImportBundle, name: &str) -> &'a Session {
    bundle
        .entities
        .sessions
        .iter()
        .find(|session| session.name == name)
        .unwrap_or_else(|| panic!("session {name}"))
}

fn ssh<'a>(bundle: &'a ImportBundle, name: &str) -> &'a SshSessionConfig {
    match &session(bundle, name).protocol {
        ProtocolConfig::Ssh(ssh) => ssh,
        other => panic!("{name} is {other:?}"),
    }
}

fn names(bundle: &ImportBundle) -> Vec<&str> {
    bundle
        .entities
        .sessions
        .iter()
        .map(|session| session.name.as_str())
        .collect()
}

fn unmapped(bundle: &ImportBundle, item: &str) -> Vec<String> {
    bundle
        .unmapped
        .iter()
        .filter(|field| field.item == item)
        .map(|field| field.field.clone())
        .collect()
}

fn key_file(bundle: &ImportBundle, credential: Option<CredentialRef>) -> PathBuf {
    let id = credential.expect("a credential");
    let entry = bundle
        .credentials
        .iter()
        .find(|entry| entry.id == id)
        .expect("the entry");
    match &entry.kind {
        EntryKind::KeyFileRef(path) => path.clone(),
        _ => panic!("not a key file reference"),
    }
}

fn proxy_target(bundle: &ImportBundle, name: &str) -> Option<String> {
    match &ssh(bundle, name).proxy {
        None => None,
        Some(ProxyChoice::Via(ProxyRef::Session(id))) => Some(
            bundle
                .entities
                .sessions
                .iter()
                .find(|session| session.id == *id)
                .expect("the jump host is in the bundle")
                .name
                .clone(),
        ),
        Some(other) => panic!("{other:?}"),
    }
}

fn local(bind_port: u16, remote_host: &str, remote_port: u16) -> PortForwardSpec {
    PortForwardSpec::Local {
        bind_addr: "127.0.0.1".into(),
        bind_port,
        remote_host: remote_host.into(),
        remote_port,
        allow_non_loopback_bind: false,
    }
}

#[test]
fn a_realistic_config_becomes_one_session_per_named_host() {
    let bundle = realistic();
    assert_eq!(
        names(&bundle),
        ["bastion", "app", "db", "switch-1", "web1", "web2"]
    );
    assert_eq!(bundle.entities.folders.len(), 1);
    let folder = &bundle.entities.folders[0];
    assert_eq!(folder.name, "SSH config");
    assert!(
        bundle
            .entities
            .sessions
            .iter()
            .all(|s| s.folder == Some(folder.id))
    );
    assert!(bundle.entities.sessions.iter().all(|s| s.tags.is_empty()));

    let bastion = ssh(&bundle, "bastion");
    assert_eq!(bastion.host, "bastion.example.com");
    assert_eq!(bastion.port, Some(2222));
    // Public key authentication is the baseline, so it is left to inherit.
    assert_eq!(bastion.auth_method, None);
    assert_eq!(
        key_file(&bundle, bastion.credential.and_then(|choice| choice.id())),
        PathBuf::from("/home/ops/.ssh/id_ed25519")
    );
    assert!(
        bastion.options.effective().agent_forwarding,
        "the first ForwardAgent wins"
    );
    assert!(bastion.proxy.is_none());

    assert_eq!(ssh(&bundle, "web1").host, "web1.example.com");
    assert_eq!(ssh(&bundle, "web2").host, "web2.example.com");
    assert_eq!(ssh(&bundle, "web1").port, Some(22), "the Host * default");
}

#[test]
fn the_first_value_wins_and_a_trailing_default_block_never_overrides() {
    let bundle = realistic();
    // `Host *` sets Port 22 and ForwardAgent no after the host's own blocks.
    assert_eq!(ssh(&bundle, "bastion").port, Some(2222));
    assert!(ssh(&bundle, "bastion").options.effective().agent_forwarding);
    assert!(!ssh(&bundle, "app").options.effective().agent_forwarding);
    // Its identity file is the fallback for hosts with none of their own.
    let app = ssh(&bundle, "app");
    assert_eq!(
        key_file(&bundle, app.credential.and_then(|choice| choice.id())),
        PathBuf::from("/home/ops/.ssh/id_app")
    );
    let db = ssh(&bundle, "db");
    assert_eq!(
        key_file(&bundle, db.credential.and_then(|choice| choice.id())),
        PathBuf::from("/home/ops/.ssh/id_default")
    );

    let earlier = parse("Port 2200\nHost a\n  Port 22\nHost b\n  HostName b.example\n");
    assert_eq!(
        ssh(&earlier, "a").port,
        Some(2200),
        "a setting before any Host wins"
    );
    assert_eq!(ssh(&earlier, "b").port, Some(2200));
}

#[test]
fn wildcard_blocks_apply_in_file_order_and_never_make_sessions() {
    let bundle = parse(
        "Host web*\n  Port 2201\nHost *.example.com web2\n  Port 2202\n  HostName x.example.com\nHost web1 web2 db.example.com\n",
    );
    assert_eq!(names(&bundle), ["web2", "web1", "db.example.com"]);
    assert_eq!(ssh(&bundle, "web1").port, Some(2201));
    assert_eq!(ssh(&bundle, "web2").port, Some(2201), "web* comes first");
    assert_eq!(
        ssh(&bundle, "web2").host,
        "x.example.com",
        "web2 is named by the second line"
    );
    assert_eq!(ssh(&bundle, "db.example.com").port, Some(2202));
    assert_eq!(ssh(&bundle, "db.example.com").host, "x.example.com");
}

#[test]
fn negated_patterns_exclude_hosts_and_never_make_sessions() {
    let bundle = parse("Host !db *\n  Port 2201\nHost db app\n  HostName h\n");
    assert_eq!(names(&bundle), ["db", "app"]);
    assert_eq!(
        ssh(&bundle, "db").port,
        Some(22),
        "the negation vetoes the first line"
    );
    assert_eq!(ssh(&bundle, "app").port, Some(2201));

    let only_negated = parse("Host !db\n  Port 2201\n");
    assert!(only_negated.entities.sessions.is_empty());
    assert!(
        only_negated.entities.folders.is_empty(),
        "no sessions, no folder"
    );

    let alias_and_negation = parse("Host * !app\n  Port 2201\nHost app\n");
    assert_eq!(ssh(&alias_and_negation, "app").port, Some(22));
}

#[test]
fn host_names_ignore_case_and_collapse_to_one_session() {
    let bundle = parse("Host Web\n  Port 2201\nHost WEB web\n  Port 2202\n");
    assert_eq!(names(&bundle), ["Web"]);
    assert_eq!(ssh(&bundle, "Web").port, Some(2201));
    let again = parse("Host web\n");
    assert_eq!(
        again.entities.sessions[0].id, bundle.entities.sessions[0].id,
        "the id comes from the lower-cased alias"
    );
}

#[test]
fn a_jump_chain_becomes_the_proxy_of_each_hop() {
    let bundle = realistic();
    assert_eq!(proxy_target(&bundle, "bastion"), None);
    assert_eq!(proxy_target(&bundle, "app").as_deref(), Some("bastion"));
    assert_eq!(proxy_target(&bundle, "db").as_deref(), Some("app"));
}

#[test]
fn a_jump_host_may_be_written_with_a_user_port_or_uri() {
    let bundle = parse(
        "Host j\n  Port 2222\nHost a\n  ProxyJump ops@j:2222\nHost b\n  ProxyJump ssh://j\nHost c\n  ProxyJump J\n",
    );
    for name in ["a", "b", "c"] {
        assert_eq!(proxy_target(&bundle, name).as_deref(), Some("j"), "{name}");
    }
    let wrong_port = parse("Host j\n  Port 2222\nHost a\n  ProxyJump j:22\n");
    assert_eq!(
        names(&wrong_port),
        ["j"],
        "a port that disagrees leaves the host out"
    );
    assert_eq!(unmapped(&wrong_port, "a"), ["ProxyJump"]);
}

#[test]
fn a_proxy_that_cannot_be_kept_leaves_the_host_out_and_reports_it() {
    let bundle = realistic();
    assert!(!names(&bundle).contains(&"tunnel"), "ProxyCommand");
    assert!(!names(&bundle).contains(&"lost"), "an unknown jump host");
    let rest = [
        "ServerAliveInterval",
        "ServerAliveCountMax",
        "HashKnownHosts",
        "User",
    ];
    assert_eq!(
        unmapped(&bundle, "tunnel"),
        [&["ProxyCommand"][..], &rest].concat(),
        "the reason comes first, the host's other settings follow"
    );
    assert_eq!(
        unmapped(&bundle, "lost"),
        [&["ProxyJump"][..], &rest].concat()
    );

    let none = parse("Host a\n  ProxyJump none\n  ProxyCommand none\n");
    assert!(ssh(&none, "a").proxy.is_none());
    assert!(none.unmapped.is_empty());

    let first_wins = parse("Host j\nHost a\n  ProxyCommand ssh -W %h:%p j\n  ProxyJump j\n");
    assert_eq!(names(&first_wins), ["j"], "ProxyCommand came first");
}

#[test]
fn jump_chains_that_a_session_cannot_express_are_left_out() {
    // d goes through b and c, but c is not itself configured to go through b.
    let bundle = parse("Host b\nHost c\nHost d\n  ProxyJump b,c\n");
    assert_eq!(names(&bundle), ["b", "c"]);
    assert_eq!(unmapped(&bundle, "d"), ["ProxyJump"]);

    let loops =
        parse("Host a\n  ProxyJump b\nHost b\n  ProxyJump a\nHost c\n  ProxyJump c\nHost ok\n");
    assert_eq!(names(&loops), ["ok"]);
    assert_eq!(loops.unmapped.len(), 3);

    let via_skipped = parse("Host cmd\n  ProxyCommand x\nHost a\n  ProxyJump cmd\n");
    assert!(via_skipped.entities.sessions.is_empty());
    assert_eq!(unmapped(&via_skipped, "a"), ["ProxyJump"]);

    let chain: String = (0..100)
        .map(|i| format!("Host h{i}\n  ProxyJump h{}\n", i + 1))
        .collect::<String>()
        + "Host h100\n";
    let long = parse(&chain);
    assert!(
        long.entities.sessions.len() < 101,
        "a chain deeper than the limit is cut"
    );
}

#[test]
fn forwards_map_to_loopback_forwards() {
    let bundle = realistic();
    assert_eq!(
        ssh(&bundle, "app").options.forwards,
        Some(vec![
            local(8080, "localhost", 80),
            local(9090, "metrics.internal", 9090)
        ])
    );
    let db = ssh(&bundle, "db");
    assert_eq!(
        db.options.forwards,
        Some(vec![
            local(15432, "db.internal", 5432),
            PortForwardSpec::Remote {
                remote_bind_addr: "localhost".into(),
                remote_bind_port: 9000,
                local_host: "localhost".into(),
                local_port: 9000,
                allow_non_loopback_bind: false,
            },
            PortForwardSpec::Dynamic {
                bind_addr: "127.0.0.1".into(),
                bind_port: 1080,
                allow_non_loopback_bind: false,
                socks_auth_required: false,
                credential: None,
            },
        ])
    );
    for session in &bundle.entities.sessions {
        let ProtocolConfig::Ssh(ssh) = &session.protocol else {
            continue;
        };
        assert!(
            ssh.options
                .forwards
                .iter()
                .flatten()
                .all(|f| !f.is_exposed() && f.validate().is_ok()),
            "{}",
            session.name
        );
    }
}

#[test]
fn forwards_beyond_loopback_or_malformed_are_reported_not_imported() {
    let bundle = parse(
        "Host a\n  LocalForward *:8080 db:80\n  LocalForward 0.0.0.0:8081 db:80\n  RemoteForward 0.0.0.0:9000 x:1\n  DynamicForward 192.168.0.4:1080\n  LocalForward 8082\n  LocalForward 8083 db:0\n  LocalForward 8084 db:80\n",
    );
    assert_eq!(
        ssh(&bundle, "a").options.forwards,
        Some(vec![local(8084, "db", 80)])
    );
    assert_eq!(
        unmapped(&bundle, "a"),
        ["LocalForward", "RemoteForward", "DynamicForward"],
        "each keyword once"
    );
}

#[test]
fn agent_x11_and_delegation_map_to_flags() {
    let bundle = parse(
        "Host a\n  ForwardX11 yes\nHost b\n  ForwardX11 yes\n  ForwardX11Trusted yes\nHost c\n  ForwardX11Trusted yes\nHost d\n  ForwardAgent yes\n  GSSAPIDelegateCredentials yes\nHost e\n  ForwardAgent /run/agent.sock\n  ForwardX11 maybe\n",
    );
    assert_eq!(
        ssh(&bundle, "a").options.effective().x11.mode,
        X11Mode::Untrusted
    );
    assert_eq!(
        ssh(&bundle, "b").options.effective().x11.mode,
        X11Mode::Trusted
    );
    assert_eq!(ssh(&bundle, "c").options.effective().x11.mode, X11Mode::Off);
    let d = ssh(&bundle, "d");
    assert!(d.options.effective().agent_forwarding && d.options.effective().delegate_credentials);
    let e = ssh(&bundle, "e");
    assert!(
        !e.options.effective().agent_forwarding && e.options.effective().x11.mode == X11Mode::Off
    );
    assert_eq!(unmapped(&bundle, "e"), ["ForwardAgent", "ForwardX11"]);
    assert!(!ssh(&bundle, "a").options.is_default());
}

#[test]
fn compression_yes_offers_both_zlib_names_and_no_none() {
    let bundle =
        parse("Host a\n  Compression yes\nHost b\n  Compression no\n  Ciphers aes256-ctr\n");
    let offered = |name: &str| {
        ssh(&bundle, name)
            .options
            .algorithm_override
            .as_ref()
            .expect("an override")
            .compression
    };
    assert_eq!(offered("a"), InlineCompression::Both);
    assert_eq!(offered("b"), InlineCompression::None);
}

#[test]
fn algorithm_lists_keep_modern_names_and_never_enable_legacy() {
    let bundle = realistic();
    let switch = ssh(&bundle, "switch-1");
    let inline = switch
        .options
        .algorithm_override
        .as_ref()
        .expect("an override");
    assert_eq!(inline.ciphers, ["aes256-ctr"], "the CBC cipher is dropped");
    assert_eq!(
        inline.host_key_algorithms,
        ["ssh-ed25519"],
        "ssh-rsa is dropped"
    );
    assert_eq!(inline.compression, InlineCompression::Both);
    assert!(!inline.allow_legacy);
    assert!(inline.kex.contains(&"curve25519-sha256".to_owned()));
    assert!(!inline.kex.iter().any(|name| name.contains("sha1")));
    assert_eq!(
        unmapped(&bundle, "switch-1")[..3],
        ["Ciphers", "KexAlgorithms", "HostKeyAlgorithms"]
    );
    assert!(ssh(&bundle, "app").options.algorithm_override.is_none());
}

#[test]
fn algorithm_lists_can_edit_the_modern_defaults() {
    let bundle = parse(
        "Host a\n  MACs -hmac-sha2-512*\nHost b\n  Ciphers ^aes128-ctr\nHost c\n  KexAlgorithms +diffie-hellman-group15-sha512\nHost d\n  Ciphers rot13\n",
    );
    let macs = |name: &str| {
        ssh(&bundle, name)
            .options
            .algorithm_override
            .clone()
            .expect("override")
    };
    assert_eq!(
        macs("a").macs,
        ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]
    );
    assert_eq!(macs("b").ciphers[0], "aes128-ctr");
    assert_eq!(
        macs("c").kex.last().map(String::as_str),
        Some("diffie-hellman-group15-sha512")
    );
    assert!(ssh(&bundle, "d").options.algorithm_override.is_none());
    assert_eq!(unmapped(&bundle, "d"), ["Ciphers"]);
}

#[test]
fn a_3des_cbc_cipher_is_reported_and_never_mapped() {
    let bundle = parse("Host a\n  Ciphers 3des-cbc\nHost b\n  Ciphers +3des-cbc\n");
    assert!(ssh(&bundle, "a").options.algorithm_override.is_none());
    assert_eq!(unmapped(&bundle, "a"), ["Ciphers"]);
    let b = ssh(&bundle, "b")
        .options
        .algorithm_override
        .clone()
        .expect("override");
    assert!(!b.ciphers.contains(&"3des-cbc".to_owned()) && !b.allow_legacy);
    assert_eq!(unmapped(&bundle, "b"), ["Ciphers"]);
}

#[test]
fn identity_files_become_key_file_references_without_being_opened() {
    let bundle = parse(
        "Host a\n  IdentityFile ~/.ssh/a_key\nHost b\n  IdentityFile %d/keys/%h\n  HostName b.example\nHost c\n  IdentityFile /srv/keys/c\n  IdentityFile /srv/keys/c2\nHost d\n  IdentityFile relative/key\nHost e\n  IdentityFile ~/.ssh/%r\nHost f\n  IdentityFile none\nHost g\n  IdentityFile ${HOME}/key\n",
    );
    let path = |name: &str| {
        key_file(
            &bundle,
            ssh(&bundle, name).credential.and_then(|choice| choice.id()),
        )
    };
    assert_eq!(path("a"), PathBuf::from("/home/ops/.ssh/a_key"));
    assert_eq!(path("b"), PathBuf::from("/home/ops/keys/b.example"));
    assert_eq!(path("c"), PathBuf::from("/srv/keys/c"));
    assert_eq!(unmapped(&bundle, "c"), ["IdentityFile (more than one)"]);
    for name in ["d", "e", "g"] {
        assert!(ssh(&bundle, name).credential.is_none(), "{name}");
        assert_eq!(unmapped(&bundle, name), ["IdentityFile"], "{name}");
        assert_eq!(
            ssh(&bundle, name).auth_method,
            Some(SshAuthMethod::Password)
        );
    }
    assert!(ssh(&bundle, "f").credential.is_none() && unmapped(&bundle, "f").is_empty());

    let no_home = SshConfigImporter::new()
        .parse(b"Host a\n  IdentityFile ~/.ssh/k\nHost b\n  IdentityFile C:\\keys\\b\n")
        .expect("parses");
    assert!(ssh(&no_home, "a").credential.is_none(), "no home, no path");
    assert_eq!(
        key_file(
            &no_home,
            ssh(&no_home, "b").credential.and_then(|choice| choice.id())
        ),
        PathBuf::from("C:\\keys\\b")
    );
}

#[test]
fn host_name_tokens_other_than_h_leave_the_host_out() {
    let bundle = parse(
        "Host a\n  HostName %h.corp\nHost b\n  HostName 100%%.example\nHost c\n  HostName %n.corp\nHost d\n  HostName a b\nHost e\n  Port 70000\nHost f\n  Port x\n",
    );
    assert_eq!(ssh(&bundle, "a").host, "a.corp");
    assert_eq!(ssh(&bundle, "b").host, "100%.example");
    assert_eq!(names(&bundle), ["a", "b"]);
    assert_eq!(unmapped(&bundle, "c"), ["HostName"]);
    assert_eq!(unmapped(&bundle, "d"), ["HostName"]);
    assert_eq!(unmapped(&bundle, "e"), ["Port"]);
    assert_eq!(unmapped(&bundle, "f"), ["Port"]);
}

#[test]
fn settings_without_a_mapping_are_reported_by_name_only() {
    let text = format!(
        "Host a\n  User {SENTINEL}\n  ServerAliveInterval 30\n  CertificateFile ~/{SENTINEL}\n  IdentitiesOnly yes\n  LocalCommand echo {SENTINEL}\n  PermitLocalCommand yes\n  userknownhostsfile {SENTINEL}\n  SomethingNew {SENTINEL}\n"
    );
    let bundle = parse(&text);
    assert_eq!(
        unmapped(&bundle, "a"),
        [
            "User",
            "ServerAliveInterval",
            "CertificateFile",
            "IdentitiesOnly",
            "LocalCommand",
            "PermitLocalCommand",
            "userknownhostsfile",
            "SomethingNew"
        ]
    );
    let dump = format!("{:?}", bundle.unmapped);
    assert!(!dump.contains(SENTINEL), "values are never reported");
    let sessions = format!("{:?}", bundle.entities);
    assert!(!sessions.contains(SENTINEL), "nor imported");
    assert!(
        ssh(&bundle, "a").options.is_default(),
        "LocalCommand is never turned into anything"
    );
}

#[test]
fn match_blocks_are_skipped_and_reported_and_end_at_the_next_host() {
    let bundle = parse(
        "Host a\n  Port 2201\nMatch host a\n  Port 2202\n  ForwardAgent yes\nHost b\n  HostName b.example\nMatch all\n  HostName late.example\n",
    );
    assert_eq!(ssh(&bundle, "a").port, Some(2201));
    assert!(!ssh(&bundle, "a").options.effective().agent_forwarding);
    assert_eq!(ssh(&bundle, "b").host, "b.example");
    assert_eq!(unmapped(&bundle, "ssh_config"), ["Match", "Match"]);
    let defaults_after = parse("Match all\n  Port 2202\nHost a\n");
    assert_eq!(ssh(&defaults_after, "a").port, Some(22));
}

#[test]
fn quoting_and_comments_follow_ssh() {
    let bundle = parse(
        "Host \"spaced name\" plain # trailing\n  HostName \"h.example\"\n  IdentityFile \"/keys/with space\"\n  Port=2201\nhost quoted\n  hostname 'q.example'\n",
    );
    assert_eq!(names(&bundle), ["spaced name", "plain", "quoted"]);
    assert_eq!(ssh(&bundle, "plain").host, "h.example");
    assert_eq!(ssh(&bundle, "plain").port, Some(2201));
    assert_eq!(
        key_file(
            &bundle,
            ssh(&bundle, "plain")
                .credential
                .and_then(|choice| choice.id())
        ),
        PathBuf::from("/keys/with space")
    );
    assert_eq!(ssh(&bundle, "quoted").host, "q.example");
    assert!(
        importer()
            .parse(b"Host a\n  HostName \"unterminated\n")
            .is_err()
    );
}

#[test]
fn windows_line_endings_give_the_same_bundle() {
    let text = fs::read_to_string(fixture("config")).expect("fixture");
    let lf = importer().parse(text.as_bytes()).expect("lf");
    let crlf = importer()
        .parse(text.replace('\n', "\r\n").as_bytes())
        .expect("crlf");
    assert_eq!(lf.entities, crlf.entities);
    assert_eq!(lf.unmapped, crlf.unmapped);
}

#[test]
fn importing_twice_gives_the_same_ids() {
    let first = realistic();
    let second = realistic();
    assert_eq!(first.entities, second.entities);
    assert_eq!(first.unmapped, second.unmapped);
    let credentials =
        |bundle: &ImportBundle| bundle.credentials.iter().map(|e| e.id).collect::<Vec<_>>();
    assert_eq!(credentials(&first), credentials(&second));
    assert_eq!(first.credentials.len(), 6);
}

#[test]
fn a_config_with_no_hosts_imports_nothing() {
    for text in [
        "",
        "# only a comment\n",
        "Host *\n  Port 2201\n",
        "Port 2201\n",
    ] {
        let bundle = parse(text);
        assert!(bundle.entities.sessions.is_empty() && bundle.entities.folders.is_empty());
    }
}

#[test]
fn parse_reports_includes_and_follows_none() {
    let text = fs::read_to_string(fixture("include/config")).expect("fixture");
    let bundle = parse(&text);
    assert!(bundle.entities.sessions.is_empty());
    assert_eq!(unmapped(&bundle, "ssh_config"), ["Include", "Include"]);
}

#[test]
fn include_reads_two_files_in_name_order_from_the_same_folder() {
    let bundle = import_file(&fixture("include/config"));
    assert_eq!(names(&bundle), ["web", "db"]);
    assert_eq!(ssh(&bundle, "web").host, "web.example.com");
    assert_eq!(
        ssh(&bundle, "web").options.forwards,
        Some(vec![local(8443, "localhost", 443)])
    );
    assert_eq!(ssh(&bundle, "db").port, Some(2200));
    assert_eq!(proxy_target(&bundle, "db").as_deref(), Some("web"));
    assert_eq!(
        unmapped(&bundle, "web"),
        ["ServerAliveInterval"],
        "the Host * block after the Include still applies"
    );
    assert!(
        unmapped(&bundle, "ssh_config").is_empty(),
        "a missing file is not an error"
    );
}

#[test]
fn an_include_loop_is_cut_and_reported() {
    let bundle = import_file(&fixture("cycle/config"));
    assert_eq!(names(&bundle), ["loop-b", "loop-a", "loop-main"]);
    assert_eq!(
        unmapped(&bundle, "ssh_config"),
        ["Include (loop)", "Include (loop)"]
    );
}

#[test]
fn an_included_file_ends_with_its_own_host_lines() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(
        dir.path().join("inner.conf"),
        "Port 2200\nHost one\n  HostName one.example\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("config"),
        "Host x\n  Include inner.conf\n  HostName x.example\nHost y\nHost x2\n  Include inner.conf\n",
    )
    .unwrap();
    let bundle = import_file(&dir.path().join("config"));
    assert_eq!(names(&bundle), ["x", "one", "y", "x2"]);
    assert_eq!(
        ssh(&bundle, "x").host,
        "x.example",
        "the Host line in inner.conf did not leak"
    );
    assert_eq!(
        ssh(&bundle, "x").port,
        Some(2200),
        "unscoped lines take the including block"
    );
    assert_eq!(ssh(&bundle, "y").port, Some(22));
    assert_eq!(ssh(&bundle, "one").host, "one.example");
}

#[test]
fn an_include_outside_the_main_folder_is_not_followed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outside = tempfile::tempdir().expect("tempdir");
    fs::write(outside.path().join("evil.conf"), "Host evil\n").unwrap();
    fs::create_dir(dir.path().join("ssh")).unwrap();
    let escape = outside.path().join("evil.conf");
    let config = format!(
        "Include {}\nInclude ../{}/evil.conf\nInclude ~/nothing\nHost ok\n",
        escape.display(),
        outside.path().file_name().unwrap().to_string_lossy()
    );
    fs::write(dir.path().join("ssh/config"), config).unwrap();
    let bundle = import_file(&dir.path().join("ssh/config"));
    assert_eq!(names(&bundle), ["ok"]);
    assert!(!unmapped(&bundle, "ssh_config").is_empty());
    assert!(
        unmapped(&bundle, "ssh_config")
            .iter()
            .all(|field| field.starts_with("Include")),
        "{:?}",
        bundle.unmapped
    );
}

#[test]
fn includes_are_limited_in_depth_and_count() {
    let dir = tempfile::tempdir().expect("tempdir");
    for i in 0..12 {
        fs::write(
            dir.path().join(format!("f{i}")),
            format!("Include f{}\nHost h{i}\n", i + 1),
        )
        .unwrap();
    }
    let bundle = import_file(&dir.path().join("f0"));
    // f0 is the main file at depth 0; f8 is the deepest file read.
    assert_eq!(bundle.entities.sessions.len(), 9);
    assert!(names(&bundle).contains(&"h8") && !names(&bundle).contains(&"h9"));
    assert_eq!(
        unmapped(&bundle, "ssh_config"),
        ["Include (nested too deeply)"]
    );

    let many = tempfile::tempdir().expect("tempdir");
    fs::create_dir(many.path().join("conf.d")).unwrap();
    for i in 0..70 {
        fs::write(
            many.path().join(format!("conf.d/{i:03}.conf")),
            format!("Host m{i}\n"),
        )
        .unwrap();
    }
    fs::write(many.path().join("config"), "Include conf.d/*\n").unwrap();
    let error = importer()
        .import_file(&many.path().join("config"))
        .unwrap_err();
    assert!(matches!(error, ImportError::Invalid(_)), "{error}");
}

#[test]
fn hidden_files_are_not_matched_by_a_wildcard_include() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join(".hidden"), "Host hidden\n").unwrap();
    fs::write(dir.path().join("shown"), "Host shown\n").unwrap();
    fs::write(dir.path().join("config"), "Include *\n").unwrap();
    let bundle = import_file(&dir.path().join("config"));
    assert_eq!(
        names(&bundle),
        ["shown"],
        "and the main file includes itself only once"
    );
}

#[test]
fn an_oversized_file_and_overlong_lines_are_refused() {
    let comment = format!("# {}\n", "x".repeat(100 * 1024));
    assert!(matches!(
        parse_err(comment.as_bytes()),
        ImportError::Invalid(_)
    ));

    let big = vec![b'\n'; 1024 * 1024 + 1];
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("config"), &big).unwrap();
    assert!(matches!(
        importer().import_file(&dir.path().join("config")),
        Err(ImportError::TooLarge { .. })
    ));
}

#[test]
fn too_many_directives_hosts_or_work_are_refused() {
    let directives = "Port 22\n".repeat(50_001);
    assert!(matches!(
        parse_err(directives.as_bytes()),
        ImportError::Invalid(_)
    ));
    let fits = "Port 22\n".repeat(50_000);
    assert!(importer().parse(fits.as_bytes()).is_ok());

    let hosts: String = (0..5_001).map(|i| format!("Host h{i}\n")).collect();
    assert!(matches!(
        parse_err(hosts.as_bytes()),
        ImportError::Invalid(_)
    ));

    // 4,000 hosts against 40,000 wildcard blocks is more matching than the file is worth.
    let mut work: String = (0..4_000).map(|i| format!("Host h{i}\n")).collect();
    work.push_str(&"Host *a*a*a*a*\n  Port 22\n".repeat(20_000));
    assert!(matches!(
        parse_err(work.as_bytes()),
        ImportError::Invalid(_)
    ));
}

#[test]
fn text_that_is_not_a_config_is_refused() {
    assert!(importer().parse(&[0x00, 0x9f, 0x92, 0xff, 0x0a]).is_err());
    assert!(importer().parse(b"PK\x03\x04\x00\x00").is_err());
    assert!(importer().parse(b"{\"json\": true}\n").is_err());
    assert!(importer().parse(b"Host a\n\xff\xfe\n").is_err());
}

#[test]
fn the_root_folder_name_can_be_changed() {
    let bundle = SshConfigImporter::new()
        .with_root_name("Work")
        .parse(b"Host a\n")
        .expect("parses");
    assert_eq!(bundle.entities.folders[0].name, "Work");
}

const USER_CONFIG: &str = "Host web\n  HostName web.example\n  User deploy\n\
Host odd\n  User %r\nHost long\n  User ";

fn with_usernames(text: &str) -> ImportBundle {
    let bundle = importer()
        .with_usernames(true)
        .parse(text.as_bytes())
        .expect("parses");
    bundle.validate().expect("a bundle validates");
    bundle
}

#[test]
fn the_user_is_imported_only_when_asked_and_reported_otherwise() {
    let text = format!("{USER_CONFIG}{}\n", "u".repeat(256));

    let off = parse(&text);
    assert_eq!(ssh(&off, "web").username, None);
    assert!(unmapped(&off, "web").contains(&"User".to_owned()));

    let on = with_usernames(&text);
    assert_eq!(ssh(&on, "web").username.as_deref(), Some("deploy"));
    assert!(!unmapped(&on, "web").contains(&"User".to_owned()));
}

#[test]
fn a_user_with_a_token_or_one_a_session_refuses_stays_unmapped() {
    let text = format!("{USER_CONFIG}{}\n", "u".repeat(256));
    let on = with_usernames(&text);

    for host in ["odd", "long"] {
        assert_eq!(ssh(&on, host).username, None, "{host}");
        assert!(unmapped(&on, host).contains(&"User".to_owned()), "{host}");
    }
}

#[test]
fn the_first_user_wins_and_a_default_block_supplies_one() {
    let on = with_usernames(
        "Host a\n  User first\nHost b\nHost a\n  User second\nHost *\n  User fallback\n",
    );

    assert_eq!(ssh(&on, "a").username.as_deref(), Some("first"));
    assert_eq!(ssh(&on, "b").username.as_deref(), Some("fallback"));
}

#[test]
fn settings_equal_to_the_defaults_are_left_to_inherit_and_connection_values_stay() {
    let bundle = importer()
        .with_usernames(true)
        .parse(
            concat!(
                "Host jump\n  HostName jump.example.com\n  IdentityFile ~/.ssh/id_ed25519\n",
                "Host app\n  HostName app.example.com\n  Port 22\n  User deploy\n",
                "  IdentityFile ~/.ssh/id_ed25519\n  ProxyJump jump\n",
                "  LocalForward 8080 localhost:80\n",
            )
            .as_bytes(),
        )
        .expect("parses");

    // Public key authentication and the transfer mode are the baseline, so a host with a key
    // file stores neither; the port, user name, key file, jump host and forwards stay.
    common::ProtocolKeys::of(session(&bundle, "jump")).assert_exactly(&[
        "protocol",
        "host",
        "port",
        "credential",
    ]);
    let app = ssh(&bundle, "app");
    common::ProtocolKeys::of(session(&bundle, "app")).assert_exactly(&[
        "protocol",
        "host",
        "port",
        "username",
        "credential",
        "proxy.kind",
        "proxy.value",
        "options.forwards",
    ]);
    assert_eq!(
        app.port,
        Some(22),
        "the port stays even at the standard one"
    );
    assert_eq!(app.username.as_deref(), Some("deploy"));
    assert_eq!(proxy_target(&bundle, "app").as_deref(), Some("jump"));
    assert_eq!(
        app.options.forwards,
        Some(vec![local(8080, "localhost", 80)])
    );
}

#[test]
fn a_host_without_a_key_file_keeps_password_authentication_explicit() {
    let bundle = parse("Host plain\n  HostName plain.example.com\n");

    assert_eq!(
        ssh(&bundle, "plain").auth_method,
        Some(SshAuthMethod::Password)
    );
}

#[test]
fn an_include_on_a_network_path_is_not_opened() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config");
    fs::write(
        &config,
        "Include //transitus.invalid/share/config\nHost here\n  HostName here.test\n",
    )
    .expect("write");

    let bundle = import_file(&config);

    assert!(
        bundle
            .unmapped
            .iter()
            .any(|field| field.field == "Include (outside the SSH folder)"),
        "{:?}",
        bundle.unmapped
    );
    assert_eq!(names(&bundle), ["here"]);
}
