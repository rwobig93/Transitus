use std::path::{Path, PathBuf};

use transitus_core::button_bar::NoScriptEngine;
use transitus_core::model::{
    DataBits, FlowControl, Folder, Parity, ProtocolConfig, Session, SshAuthMethod, StopBits,
};
use transitus_import::{
    ImportBundle, ImportError, ImportPreview, ImportTarget, Importer, ItemStatus, Resolutions,
    SecureCrtImporter, Stores,
};
use transitus_vault::EntryKind;

mod common;
use common::ProtocolKeys;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/securecrt");
const SENTINEL: &str = "SECRET-SENTINEL-4d2a";

fn fixture(relative: &str) -> Vec<u8> {
    std::fs::read(Path::new(FIXTURES).join("Sessions").join(relative)).expect("fixture")
}

fn parse(text: &str) -> Result<ImportBundle, ImportError> {
    SecureCrtImporter::new().parse(text.as_bytes())
}

fn import_fixtures() -> ImportBundle {
    SecureCrtImporter::new()
        .import_dir(Path::new(FIXTURES))
        .expect("fixture tree imports")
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

#[test]
fn the_folder_tree_is_kept_under_one_root_folder() {
    let bundle = import_fixtures();

    let root = folder(&bundle, "SecureCRT");
    let datacenter = folder(&bundle, "Datacenter");
    let core = folder(&bundle, "Core");
    let lab = folder(&bundle, "Lab");
    assert_eq!(root.parent, None);
    assert_eq!(datacenter.parent, Some(root.id));
    assert_eq!(core.parent, Some(datacenter.id));
    assert_eq!(lab.parent, Some(root.id));
    assert_eq!(bundle.entities.folders.len(), 4);

    assert_eq!(session(&bundle, "core-sw-1").folder, Some(core.id));
    assert_eq!(
        session(&bundle, "router-telnet").folder,
        Some(datacenter.id)
    );
    assert_eq!(session(&bundle, "console-a").folder, Some(lab.id));
    assert_eq!(session(&bundle, "top-level").folder, Some(root.id));
    bundle.validate().expect("a consistent bundle");
}

#[test]
fn the_default_session_and_folder_data_files_are_not_sessions() {
    let bundle = import_fixtures();

    let names: Vec<_> = bundle.entities.sessions.iter().map(|s| &s.name).collect();
    assert_eq!(names.len(), 5, "{names:?}");
    assert!(!names.iter().any(|name| *name == "Default"));
    assert!(!names.iter().any(|name| *name == "__FolderData__"));
}

#[test]
fn an_ssh2_session_maps_host_port_and_its_key_file() {
    let bundle = import_fixtures();

    let ProtocolConfig::Ssh(ssh) = &session(&bundle, "core-sw-1").protocol else {
        panic!("an SSH session");
    };
    assert_eq!(ssh.host, "core-sw-1.example.test");
    assert_eq!(ssh.port, Some(2222));
    // Public key authentication is the baseline, so it is left to inherit.
    assert_eq!(ssh.auth_method, None);
    assert_eq!(ssh.proxy, None);

    let [key] = bundle.credentials.as_slice() else {
        panic!("exactly the key file reference");
    };
    assert_eq!(ssh.credential, Some(key.id.into()));
    let EntryKind::KeyFileRef(path) = &key.kind else {
        panic!("a key file reference, never a password");
    };
    assert_eq!(path, Path::new(r"C:\Users\netops\.ssh\core_ed25519"));
}

#[test]
fn a_telnet_session_maps_the_port_and_a_terminal_type() {
    let bundle = import_fixtures();

    let ProtocolConfig::Telnet(telnet) = &session(&bundle, "router-telnet").protocol else {
        panic!("a Telnet session");
    };
    assert_eq!(telnet.host, "edge-rtr.example.test");
    assert_eq!(telnet.port, Some(23));
    assert_eq!(telnet.terminal_type.as_deref(), Some("vt220"));
}

#[test]
fn a_serial_session_maps_every_line_setting() {
    let bundle = import_fixtures();

    let ProtocolConfig::Serial(serial) = &session(&bundle, "console-a").protocol else {
        panic!("a serial session");
    };
    assert_eq!(serial.port, "COM7");
    // The baseline baud rate is left to inherit; the other line settings differ from it.
    assert_eq!(serial.baud_rate, None);
    assert_eq!(serial.data_bits, Some(DataBits::Seven));
    assert_eq!(serial.parity, Some(Parity::Even));
    assert_eq!(serial.stop_bits, Some(StopBits::Two));
    assert_eq!(serial.flow_control, Some(FlowControl::Hardware));
}

#[test]
fn an_rdp_session_maps_the_target() {
    let bundle = import_fixtures();

    let ProtocolConfig::Rdp(rdp) = &session(&bundle, "jump-win").protocol else {
        panic!("an RDP session");
    };
    assert_eq!(rdp.host, "win-jump.example.test");
    assert_eq!(rdp.port, Some(3389));
}

#[test]
fn an_sftp_session_maps_like_ssh2_into_an_sftp_session() {
    let bundle = parse(concat!(
        "S:\"Protocol Name\"=SFTP\nS:\"Hostname\"=files.test\nD:\"[SFTP] Port\"=00000016\n",
        "S:\"Identity Filename V2\"=/home/u/.ssh/id_ed25519\n",
    ))
    .expect("parse");

    let ProtocolConfig::Sftp(sftp) = &bundle.entities.sessions[0].protocol else {
        panic!("an SFTP session");
    };
    assert_eq!((sftp.host.as_str(), sftp.dial_port()), ("files.test", 22));
    assert_eq!(sftp.auth_method, None);
    let [key] = bundle.credentials.as_slice() else {
        panic!("exactly the key file reference");
    };
    assert_eq!(sftp.credential, Some(key.id.into()));
}

#[test]
fn an_ftp_session_maps_host_port_and_user_and_asks_for_tls() {
    let bundle = parse(
        "S:\"Protocol Name\"=FTP\nS:\"Hostname\"=ftp.test\nD:\"[FTP] Port\"=00000815\nS:\"Username\"=ops\n",
    )
    .expect("parse");

    let session = &bundle.entities.sessions[0];
    let ProtocolConfig::Ftp(ftp) = &session.protocol else {
        panic!("an FTP session");
    };
    assert_eq!((ftp.host.as_str(), ftp.dial_port()), ("ftp.test", 2069));
    assert_eq!(ftp.username.as_deref(), Some("ops"));
    // Explicit TLS and passive mode are the baseline, so they are left to inherit.
    assert_eq!(ftp.security, None);
    assert_eq!(ftp.passive, None);
    assert!(!unmapped(&bundle, &session.name).contains(&"Username".to_owned()));

    let defaulted = parse("S:\"Protocol Name\"=FTP\nS:\"Hostname\"=ftp.test\n").expect("parse");
    let ProtocolConfig::Ftp(ftp) = &defaulted.entities.sessions[0].protocol else {
        panic!("an FTP session");
    };
    assert_eq!((ftp.dial_port(), ftp.username.as_deref()), (21, None));
}

#[test]
fn keys_without_a_transitus_equivalent_are_reported_by_name() {
    let bundle = import_fixtures();

    let fields = unmapped(&bundle, "Datacenter/Core/core-sw-1");
    for expected in [
        "Username",
        "Password V2",
        "Port Forward Table V2",
        "Window Placement",
        "Emulation",
        "ANSI Color",
        "Keepalive Time",
    ] {
        assert!(
            fields.iter().any(|f| f == expected),
            "{expected} is unmapped"
        );
    }
    for mapped in [
        "Hostname",
        "[SSH2] Port",
        "Identity Filename V2",
        "Firewall Name",
        "SSH2 Authentications V2",
        "Is Session",
        "Description",
    ] {
        assert!(!fields.iter().any(|f| f == mapped), "{mapped} is mapped");
    }
    assert!(
        unmapped(&bundle, "Datacenter/router-telnet").contains(&"Password".to_owned()),
        "a version 1 password is reported too"
    );
}

#[test]
fn a_protocol_transitus_lacks_is_skipped_and_reported() {
    let bundle = import_fixtures();

    assert!(
        !bundle
            .entities
            .sessions
            .iter()
            .any(|s| s.name == "legacy-ssh1")
    );
    assert_eq!(
        unmapped(&bundle, "Lab/legacy-ssh1"),
        vec!["Protocol Name".to_owned()]
    );
}

#[test]
fn passwords_are_never_imported_or_echoed() {
    let bundle = import_fixtures();

    assert!(
        bundle
            .credentials
            .iter()
            .all(|entry| matches!(entry.kind, EntryKind::KeyFileRef(_))),
        "no password entry is ever created"
    );
    for session in &bundle.entities.sessions {
        let has_key = bundle
            .credentials
            .iter()
            .any(|entry| Some(entry.id) == session.protocol.credential());
        assert_eq!(has_key, session.protocol.credential().is_some());
    }
    let report = format!("{:?}", bundle.unmapped);
    assert!(!report.contains("00112233") && !report.contains("ffeeddcc"));
}

#[test]
fn a_single_file_parses_into_the_root_folder_named_after_its_host() {
    let bundle = SecureCrtImporter::new()
        .parse(&fixture("top-level.ini"))
        .expect("parse");

    assert_eq!(bundle.entities.folders.len(), 1);
    let session = &bundle.entities.sessions[0];
    assert_eq!(session.name, "bastion.example.test");
    assert_eq!(session.folder, Some(bundle.entities.folders[0].id));
    let ProtocolConfig::Ssh(ssh) = &session.protocol else {
        panic!("an SSH session");
    };
    assert_eq!(ssh.port, Some(22));
    assert_eq!(ssh.auth_method, Some(SshAuthMethod::Password));
    assert_eq!(ssh.credential, None);
    assert!(bundle.credentials.is_empty());
}

#[test]
fn the_root_folder_name_can_be_chosen() {
    let bundle = SecureCrtImporter::new()
        .with_root_name("From SecureCRT")
        .parse(&fixture("top-level.ini"))
        .expect("parse");

    assert_eq!(bundle.entities.folders[0].name, "From SecureCRT");
}

#[test]
fn a_bom_and_crlf_lines_are_accepted() {
    let text = "\u{feff}D:\"Is Session\"=00000001\r\nS:\"Protocol Name\"=Telnet\r\nS:\"Hostname\"=h.test\r\nZ:\"Description\"=00000001\r\n\tone line\r\n";

    let bundle = parse(text).expect("parse");

    assert_eq!(bundle.entities.sessions[0].name, "h.test");
    assert_eq!(bundle.entities.sessions[0].notes, "one line");
    assert!(unmapped(&bundle, "h.test").is_empty());
}

#[test]
fn the_description_lines_become_the_notes_and_the_first_one_the_description() {
    let bundle = import_fixtures();

    let core = session(&bundle, "core-sw-1");
    assert_eq!(core.description, "Core switch, rack 1");
    assert_eq!(core.notes, "Core switch, rack 1\nSynthetic fixture");
    let bastion = session(&bundle, "top-level");
    assert_eq!(bastion.description, "");
    assert_eq!(bastion.notes, "");
}

#[test]
fn blank_description_lines_are_kept_in_the_notes_but_never_make_the_description() {
    let text = "S:\"Protocol Name\"=Telnet\nS:\"Hostname\"=h.test\nZ:\"Description\"=00000004\n\t\n\t  first \n\t\n\tlast\n";

    let bundle = parse(text).expect("parse");

    let session = &bundle.entities.sessions[0];
    assert_eq!(session.description, "first");
    assert_eq!(session.notes, "first \n\nlast");
}

#[test]
fn a_description_that_is_not_a_multi_string_stays_unmapped() {
    let bundle =
        parse("S:\"Protocol Name\"=Telnet\nS:\"Hostname\"=h.test\nS:\"Description\"=text\n")
            .expect("parse");

    assert_eq!(bundle.entities.sessions[0].notes, "");
    assert_eq!(unmapped(&bundle, "h.test"), ["Description"]);
}

#[test]
fn serial_settings_transitus_lacks_keep_a_default_and_are_reported() {
    let bundle = parse(
        "S:\"Protocol Name\"=Serial\nS:\"Com Port\"=COM3\nD:\"Parity\"=00000003\nD:\"Stop Bits\"=00000001\nD:\"XON Flow\"=00000001\nD:\"DTR Flow Control\"=00000001\n",
    )
    .expect("parse");

    let ProtocolConfig::Serial(serial) = &bundle.entities.sessions[0].protocol else {
        panic!("a serial session");
    };
    assert_eq!(serial.parity, None);
    assert_eq!(serial.stop_bits, None);
    assert_eq!(serial.flow_control, Some(FlowControl::Software));
    assert_eq!(serial.baud_rate, Some(38_400));
    assert_eq!(serial.data_bits, None);
    assert_eq!(
        unmapped(&bundle, "COM3"),
        ["Parity", "Stop Bits", "DTR Flow Control"]
    );
}

#[test]
fn a_named_firewall_is_reported_but_none_is_not() {
    let named =
        parse("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=h.test\nS:\"Firewall Name\"=Corp Proxy\n")
            .expect("parse");
    let none = parse("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=h.test\nS:\"Firewall Name\"=None\n")
        .expect("parse");

    assert_eq!(unmapped(&named, "h.test"), ["Firewall Name"]);
    assert!(none.unmapped.is_empty());
}

#[test]
fn the_parsed_bundle_goes_through_the_shared_preview_and_apply() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stores = Stores::open(&dir.path().join("data"), 3).expect("stores");
    let bundle = SecureCrtImporter::new()
        .parse(&fixture("top-level.ini"))
        .expect("parse");

    let mut target = ImportTarget::new(&stores, &NoScriptEngine);
    let preview = ImportPreview::new(bundle, &target).expect("preview");
    assert!(preview.items().iter().all(|i| i.status == ItemStatus::New));
    assert!(preview.unmapped().is_empty());
    let report = preview
        .apply(&Resolutions::new(), &mut target)
        .expect("apply");

    assert_eq!(report.added.len(), 2, "the root folder and the session");
}

/// Inputs that must be refused, never partly accepted.
const HOSTILE: &[(&str, &str)] = &[
    ("empty", ""),
    (
        "no final line break",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a",
    ),
    (
        "dword cut short",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nD:\"[SSH2] Port\"=00000\n",
    ),
    ("no protocol", "S:\"Hostname\"=h.test\n"),
    (
        "empty protocol",
        "S:\"Protocol Name\"=\nS:\"Hostname\"=h.test\n",
    ),
    ("no hostname", "S:\"Protocol Name\"=SSH2\n"),
    (
        "blank hostname",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=   \n",
    ),
    (
        "hostname with a space",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a b\n",
    ),
    (
        "not a key line",
        "S:\"Protocol Name\"=SSH2\nthis is not ini\n",
    ),
    ("unknown value type", "Q:\"Protocol Name\"=SSH2\n"),
    ("unterminated key", "S:\"Protocol Name=SSH2\n"),
    (
        "duplicate key",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nS:\"Hostname\"=b\n",
    ),
    (
        "dword with letters",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nD:\"[SSH2] Port\"=0000zzzz\n",
    ),
    (
        "dword too long",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nD:\"[SSH2] Port\"=000000016\n",
    ),
    (
        "dword with a sign",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nD:\"[SSH2] Port\"=+0000016\n",
    ),
    (
        "port zero",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nD:\"[SSH2] Port\"=00000000\n",
    ),
    (
        "port above 65535",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nD:\"[SSH2] Port\"=00011170\n",
    ),
    (
        "port as a string",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nS:\"[SSH2] Port\"=22\n",
    ),
    (
        "protocol as a dword",
        "D:\"Protocol Name\"=00000001\nS:\"Hostname\"=a\n",
    ),
    (
        "truncated multi-string",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nZ:\"Description\"=00000002\n\tone\n",
    ),
    (
        "multi-string cut by a key",
        "S:\"Protocol Name\"=SSH2\nZ:\"Description\"=00000002\n\tone\nS:\"Hostname\"=a\n",
    ),
    (
        "huge multi-string count",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nZ:\"Description\"=ffffffff\n",
    ),
    (
        "truncated binary",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nB:\"Placement\"=00000004\n 01 02\n",
    ),
    (
        "binary longer than declared",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nB:\"Placement\"=00000002\n 01 02 03\n",
    ),
    (
        "binary that is not hex",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nB:\"Placement\"=00000002\n zz 02\n",
    ),
    (
        "huge binary length",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nB:\"Placement\"=ffffffff\n",
    ),
    (
        "stray indented line",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\n\tstray\n",
    ),
    ("serial without a port", "S:\"Protocol Name\"=Serial\n"),
    (
        "serial with 9 data bits",
        "S:\"Protocol Name\"=Serial\nS:\"Com Port\"=COM1\nD:\"Data Bits\"=00000009\n",
    ),
    (
        "serial with zero baud",
        "S:\"Protocol Name\"=Serial\nS:\"Com Port\"=COM1\nD:\"Baud Rate\"=00000000\n",
    ),
    (
        "serial with an unknown parity",
        "S:\"Protocol Name\"=Serial\nS:\"Com Port\"=COM1\nD:\"Parity\"=00000009\n",
    ),
    (
        "control characters in a path",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nS:\"Identity Filename V2\"=a\u{1}b\n",
    ),
];

#[test]
fn malformed_and_hostile_input_is_rejected() {
    for (label, text) in HOSTILE {
        assert!(parse(text).is_err(), "{label} must be rejected");
    }
}

#[test]
fn non_utf8_and_nul_bytes_are_rejected() {
    let importer = SecureCrtImporter::new();

    assert!(
        importer
            .parse(b"S:\"Protocol Name\"=SSH2\n\xff\xfe")
            .is_err()
    );
    assert!(importer.parse(b"\x00\x00\x00\x00").is_err());
    assert!(
        importer
            .parse(b"S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\x00b\n")
            .is_err()
    );
}

#[test]
fn a_file_over_the_size_limit_is_refused() {
    let mut text = String::from("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nS:\"Pad\"=");
    text.push_str(&"x".repeat(1024 * 1024));

    assert!(matches!(parse(&text), Err(ImportError::TooLarge { .. })));
}

#[test]
fn too_many_keys_are_refused() {
    let mut text = String::from("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\n");
    for key in 0..10_000 {
        text.push_str(&format!("D:\"K{key}\"=00000001\n"));
    }

    assert!(parse(&text).is_err());
}

#[test]
fn cutting_a_real_file_anywhere_never_panics_and_never_half_imports() {
    for name in ["Datacenter/Core/core-sw-1.ini", "Lab/console-a.ini"] {
        let full = fixture(name);
        for end in 1..full.len() {
            let result = SecureCrtImporter::new().parse(&full[..end]);
            if full[end - 1..end] != *b"\n" {
                assert!(result.is_err(), "{name} cut at byte {end} was accepted");
            }
        }
    }
}

#[test]
fn a_file_cut_inside_a_multi_line_value_is_rejected() {
    let full = fixture("Datacenter/Core/core-sw-1.ini");
    let text = String::from_utf8(full).expect("utf-8");
    let cut = text.find("\tSynthetic").expect("second description line");

    assert!(parse(&text[..cut]).is_err());
}

#[test]
fn errors_never_quote_secret_values() {
    let text = format!(
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nS:\"Password V2\"=02:{SENTINEL}\nS:\"Login Script V3\"=02:{SENTINEL}\nnot a line {SENTINEL}\n"
    );

    let message = parse(&text).expect_err("rejected").to_string();

    assert!(!message.contains(SENTINEL), "{message}");
}

#[test]
fn a_secret_value_in_the_wrong_type_is_not_quoted_either() {
    let text =
        format!("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=a\nD:\"Password V2\"={SENTINEL}\n");

    let message = parse(&text).expect_err("rejected").to_string();

    assert!(!message.contains(SENTINEL), "{message}");
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

fn write(root: &Path, relative: &str, text: &str) -> PathBuf {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    std::fs::write(&path, text).expect("write");
    path
}

const GOOD: &str = "S:\"Protocol Name\"=Telnet\nS:\"Hostname\"=h.test\n";

#[test]
fn one_bad_file_fails_the_whole_folder_and_names_the_file() {
    let dir = scratch();
    write(dir.path(), "a/good.ini", GOOD);
    write(
        dir.path(),
        "a/b/bad.ini",
        "S:\"Protocol Name\"=Telnet\nZ:\"X\"=00000003\n",
    );

    let error = SecureCrtImporter::new()
        .import_dir(dir.path())
        .expect_err("fails closed");

    assert!(error.to_string().contains("a/b/bad"), "{error}");
}

#[test]
fn a_hostless_default_template_is_skipped_and_reported() {
    let dir = scratch();
    write(dir.path(), "Default_RDP.ini", "S:\"Protocol Name\"=RDP\n");
    write(
        dir.path(),
        "Lab/default_ssh2.ini",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=\n",
    );
    write(
        dir.path(),
        "Default_Serial.ini",
        "S:\"Protocol Name\"=Serial\nS:\"Com Port\"=COM1\n",
    );
    write(dir.path(), "Default_Server.ini", GOOD);
    write(dir.path(), "real.ini", GOOD);

    let bundle = SecureCrtImporter::new()
        .import_dir(dir.path())
        .expect("import");

    let mut names: Vec<_> = bundle.entities.sessions.iter().map(|s| &s.name).collect();
    names.sort();
    assert_eq!(names, ["Default_Serial", "Default_Server", "real"]);
    let template = "Default_* template without Hostname";
    assert_eq!(unmapped(&bundle, "Default_RDP"), [template]);
    assert_eq!(unmapped(&bundle, "Lab/default_ssh2"), [template]);
}

#[test]
fn a_hostless_session_without_the_template_prefix_still_fails() {
    let dir = scratch();
    write(
        dir.path(),
        "Lab/empty-host.ini",
        "S:\"Protocol Name\"=RDP\n",
    );
    write(
        dir.path(),
        "NotDefault_RDP.ini",
        "S:\"Protocol Name\"=RDP\n",
    );

    let error = SecureCrtImporter::new()
        .import_dir(dir.path())
        .expect_err("fails closed");

    assert!(error.to_string().contains("without `Hostname`"), "{error}");
}

#[test]
fn an_empty_folder_imports_nothing() {
    let dir = scratch();
    write(dir.path(), "notes.txt", "not a session");

    let bundle = SecureCrtImporter::new()
        .import_dir(dir.path())
        .expect("import");

    assert!(bundle.entities.folders.is_empty() && bundle.entities.sessions.is_empty());
}

#[test]
fn the_number_of_files_and_folders_is_bounded() {
    let dir = scratch();
    for index in 0..5 {
        write(dir.path(), &format!("s{index}.ini"), GOOD);
    }

    assert!(
        SecureCrtImporter::new()
            .with_max_entries(4)
            .import_dir(dir.path())
            .is_err()
    );
    assert!(
        SecureCrtImporter::new()
            .with_max_entries(5)
            .import_dir(dir.path())
            .is_ok()
    );
}

#[test]
fn an_oversized_file_in_a_folder_is_refused() {
    let dir = scratch();
    write(
        dir.path(),
        "big.ini",
        &format!("{GOOD}S:\"Pad\"={}", "x".repeat(1024 * 1024)),
    );

    let error = SecureCrtImporter::new()
        .import_dir(dir.path())
        .expect_err("too large");

    assert!(matches!(error, ImportError::TooLarge { .. }), "{error}");
}

#[test]
fn folders_nested_beyond_the_depth_limit_are_refused() {
    let dir = scratch();
    let deep = (0..20)
        .map(|n| format!("d{n}"))
        .collect::<Vec<_>>()
        .join("/");
    write(dir.path(), &format!("{deep}/s.ini"), GOOD);

    assert!(SecureCrtImporter::new().import_dir(dir.path()).is_err());
}

#[test]
fn a_missing_folder_is_an_io_error() {
    let dir = scratch();

    let error = SecureCrtImporter::new()
        .import_dir(&dir.path().join("absent"))
        .expect_err("no such folder");

    assert!(matches!(error, ImportError::Io(_)), "{error}");
}

fn parse_with_usernames(text: &str) -> ImportBundle {
    SecureCrtImporter::new()
        .with_usernames(true)
        .parse(text.as_bytes())
        .expect("parse")
}

fn login_of(session: &Session) -> Option<&str> {
    match &session.protocol {
        ProtocolConfig::Ssh(ssh) | ProtocolConfig::Sftp(ssh) => ssh.username.as_deref(),
        other => panic!("not an SSH or SFTP session: {other:?}"),
    }
}

#[test]
fn ssh_and_sftp_user_names_are_imported_only_when_asked_and_reported_otherwise() {
    for protocol in ["SSH2", "SFTP"] {
        let text = format!(
            "S:\"Protocol Name\"={protocol}\nS:\"Hostname\"=box.test\nS:\"Username\"=deploy\n"
        );

        let off = parse(&text).expect("parse");
        let session = &off.entities.sessions[0];
        assert_eq!(login_of(session), None, "{protocol}");
        assert!(unmapped(&off, &session.name).contains(&"Username".to_owned()));

        let on = parse_with_usernames(&text);
        let session = &on.entities.sessions[0];
        assert_eq!(login_of(session), Some("deploy"), "{protocol}");
        assert!(!unmapped(&on, &session.name).contains(&"Username".to_owned()));
    }
}

#[test]
fn a_user_name_a_session_refuses_stays_unmapped() {
    let too_long = "u".repeat(256);
    for name in [too_long.as_str(), "ops\u{1}x"] {
        let text =
            format!("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=box.test\nS:\"Username\"={name}\n");
        let bundle = parse_with_usernames(&text);

        let session = &bundle.entities.sessions[0];
        assert_eq!(login_of(session), None);
        assert!(unmapped(&bundle, &session.name).contains(&"Username".to_owned()));
    }
}

#[test]
fn the_option_leaves_ftp_names_and_other_sessions_alone() {
    let bundle = parse_with_usernames(
        "S:\"Protocol Name\"=FTP\nS:\"Hostname\"=ftp.test\nS:\"Username\"=ops\n",
    );
    let ProtocolConfig::Ftp(ftp) = &bundle.entities.sessions[0].protocol else {
        panic!("an FTP session");
    };
    assert_eq!(ftp.username.as_deref(), Some("ops"));

    let telnet = parse_with_usernames(
        "S:\"Protocol Name\"=Telnet\nS:\"Hostname\"=t.test\nS:\"Username\"=ops\n",
    );
    assert!(unmapped(&telnet, "t.test").contains(&"Username".to_owned()));
}

fn only_session(text: &str) -> Session {
    SecureCrtImporter::new()
        .with_usernames(true)
        .parse(text.as_bytes())
        .expect("parse")
        .entities
        .sessions
        .remove(0)
}

#[test]
fn settings_equal_to_the_defaults_are_left_to_inherit_and_connection_values_stay() {
    // Public key authentication and the transfer mode are the baseline; the port, user name and
    // credential are what the file says, even at the standard port.
    let ssh = only_session(concat!(
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=h.test\nD:\"[SSH2] Port\"=00000016\n",
        "S:\"Username\"=deploy\nS:\"Identity Filename V2\"=/home/u/.ssh/id_ed25519\n",
    ));
    ProtocolKeys::of(&ssh).assert_exactly(&["protocol", "host", "port", "username", "credential"]);
    let ProtocolConfig::Ssh(config) = &ssh.protocol else {
        panic!("ssh session");
    };
    assert_eq!(config.port, Some(22));
    assert_eq!(config.username.as_deref(), Some("deploy"));

    let rdp = only_session("S:\"Protocol Name\"=RDP\nS:\"Hostname\"=h.test\n");
    ProtocolKeys::of(&rdp).assert_exactly(&["protocol", "host", "port"]);

    let ftp = only_session("S:\"Protocol Name\"=FTP\nS:\"Hostname\"=h.test\nS:\"Username\"=ops\n");
    ProtocolKeys::of(&ftp).assert_exactly(&["protocol", "host", "port", "username"]);

    let serial = only_session(concat!(
        "S:\"Protocol Name\"=Serial\nS:\"Com Port\"=COM3\nD:\"Baud Rate\"=0001c200\n",
        "D:\"Data Bits\"=00000008\nD:\"Parity\"=00000000\nD:\"Stop Bits\"=00000000\n",
    ));
    ProtocolKeys::of(&serial).assert_exactly(&["protocol", "port"]);
}

#[test]
fn settings_that_differ_from_the_defaults_stay_explicit() {
    let password = only_session("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=h.test\n");
    let ProtocolConfig::Ssh(config) = &password.protocol else {
        panic!("ssh session");
    };
    assert_eq!(config.auth_method, Some(SshAuthMethod::Password));
    assert_eq!(
        config.port,
        Some(22),
        "the port stays even at the standard one"
    );

    let telnet = only_session("S:\"Protocol Name\"=Telnet\nS:\"Hostname\"=h.test\n");
    let ProtocolConfig::Telnet(config) = &telnet.protocol else {
        panic!("telnet session");
    };
    assert_eq!(config.terminal_type.as_deref(), Some("xterm"));

    let serial = only_session("S:\"Protocol Name\"=Serial\nS:\"Com Port\"=COM3\n");
    let ProtocolConfig::Serial(config) = &serial.protocol else {
        panic!("serial session");
    };
    assert_eq!(config.baud_rate, Some(38_400));
}

const LOCAL_SHELL: &str = "D:\"Is Session\"=00000001\nS:\"Protocol Name\"=Local Shell\nS:\"Shell Command\"=/usr/bin/fish\nS:\"Shell Arguments\"=/k\nZ:\"Description\"=00000002\n\tWorkstation shell\n\tsecond line\n";

#[test]
fn a_local_shell_session_imports_as_a_local_shell_named_after_its_file() {
    let dir = scratch();
    write(dir.path(), "Lab/My shell.ini", LOCAL_SHELL);
    write(
        dir.path(),
        "lower.ini",
        "S:\"Protocol Name\"=local shell\nS:\"Password V2\"=02:00112233\n",
    );

    let bundle = SecureCrtImporter::new()
        .import_dir(dir.path())
        .expect("import");

    let shell = session(&bundle, "My shell");
    assert!(matches!(shell.protocol, ProtocolConfig::LocalShell(_)));
    assert_eq!(shell.folder, Some(folder(&bundle, "Lab").id));
    assert_eq!(shell.description, "Workstation shell");
    assert_eq!(shell.notes, "Workstation shell\nsecond line");
    assert_eq!(
        unmapped(&bundle, "Lab/My shell"),
        ["Shell Command", "Shell Arguments"],
        "the shell program and its arguments are not imported; the protocol is"
    );
    let lower = session(&bundle, "lower");
    assert!(matches!(lower.protocol, ProtocolConfig::LocalShell(_)));
    assert_eq!(unmapped(&bundle, "lower"), ["Password V2"]);
    assert!(bundle.credentials.is_empty());
    assert!(lower.protocol.credential().is_none() && lower.protocol.endpoint().is_none());
}

#[test]
fn a_local_shell_file_without_a_name_is_called_local_shell() {
    let bundle = parse(LOCAL_SHELL).expect("parse");

    let [shell] = bundle.entities.sessions.as_slice() else {
        panic!("one session");
    };
    assert_eq!(shell.name, "Local shell");
    assert!(matches!(shell.protocol, ProtocolConfig::LocalShell(_)));
}

#[test]
fn a_local_shell_default_template_is_a_session_not_a_hostless_template() {
    let dir = scratch();
    write(
        dir.path(),
        "Default_Local Shell.ini",
        "S:\"Protocol Name\"=Local Shell\n",
    );

    let bundle = SecureCrtImporter::new()
        .import_dir(dir.path())
        .expect("import");

    let template = session(&bundle, "Default_Local Shell");
    assert!(matches!(template.protocol, ProtocolConfig::LocalShell(_)));
    assert!(bundle.unmapped.is_empty(), "{:?}", bundle.unmapped);
}

#[test]
fn an_ssh2_session_to_localhost_stays_ssh() {
    let bundle = parse("S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=localhost\n").expect("parse");

    let ProtocolConfig::Ssh(ssh) = &bundle.entities.sessions[0].protocol else {
        panic!("an SSH session");
    };
    assert_eq!(ssh.host, "localhost");
}

#[test]
fn rlogin_and_raw_sessions_are_still_skipped() {
    let dir = scratch();
    write(dir.path(), "rlogin.ini", "S:\"Protocol Name\"=RLogin\n");
    write(dir.path(), "raw.ini", "S:\"Protocol Name\"=Raw\n");

    let bundle = SecureCrtImporter::new()
        .import_dir(dir.path())
        .expect("import");

    assert!(bundle.entities.sessions.is_empty());
    assert_eq!(unmapped(&bundle, "rlogin"), ["Protocol Name"]);
    assert_eq!(unmapped(&bundle, "raw"), ["Protocol Name"]);
}

/// A small tree as `.ini` files and as the XML export of the same sessions.
const TREE: &[(&str, &str)] = &[
    (
        "Sessions/Lab/edge.ini",
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=edge.test\nS:\"Identity Filename V2\"=/keys/id\n",
    ),
    (
        "Sessions/top.ini",
        "S:\"Protocol Name\"=Telnet\nS:\"Hostname\"=h.test\n",
    ),
];

const TREE_XML: &str = r#"<VanDyke version="3.0"><key name="Sessions">
<key name="Lab"><key name="edge"><string name="Protocol Name">SSH2</string><string name="Hostname">edge.test</string><string name="Identity Filename V2">/keys/id</string></key></key>
<key name="top"><string name="Protocol Name">Telnet</string><string name="Hostname">h.test</string></key>
</key></VanDyke>"#;

fn tree_folder() -> tempfile::TempDir {
    let dir = scratch();
    for (file, text) in TREE {
        write(dir.path(), file, text);
    }
    dir
}

#[test]
fn the_xml_and_folder_forms_give_the_same_ids() {
    let source = tree_folder();
    let ids = |bundle: ImportBundle| {
        let entities = bundle.entities;
        let mut folders: Vec<_> = entities
            .folders
            .iter()
            .map(|f| (f.name.clone(), f.id))
            .collect();
        let mut sessions: Vec<_> = entities
            .sessions
            .iter()
            .map(|s| (s.name.clone(), s.id))
            .collect();
        folders.sort_by(|a, b| a.0.cmp(&b.0));
        sessions.sort_by(|a, b| a.0.cmp(&b.0));
        let keys: Vec<_> = bundle.credentials.iter().map(|entry| entry.id).collect();
        (folders, sessions, keys)
    };
    let importer = SecureCrtImporter::new();

    let folder = ids(importer.import_dir(source.path()).expect("folder"));
    let xml = ids(importer.parse_xml(TREE_XML.as_bytes()).expect("xml"));

    assert_eq!(folder, xml);
    assert_eq!(folder.2.len(), 1);
}
