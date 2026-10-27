use std::path::Path;

use transitus_core::model::{Folder, ProtocolConfig, Session};
use transitus_import::{ImportBundle, ImportError, Importer, SecureCrtImporter};
use transitus_vault::EntryKind;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const SENTINEL: &str = "SECRET-SENTINEL-9c1e";

fn export() -> Vec<u8> {
    std::fs::read(Path::new(FIXTURES).join("securecrt-xml/export.xml")).expect("fixture")
}

fn from_export() -> ImportBundle {
    SecureCrtImporter::new()
        .parse_xml(&export())
        .expect("the export imports")
}

fn from_ini_tree() -> ImportBundle {
    SecureCrtImporter::new()
        .import_dir(&Path::new(FIXTURES).join("securecrt"))
        .expect("the .ini tree imports")
}

fn parse_xml(text: &str) -> Result<ImportBundle, ImportError> {
    SecureCrtImporter::new().parse_xml(text.as_bytes())
}

/// An export with the given keys below `Sessions`.
fn sessions(body: &str) -> String {
    format!("<VanDyke version=\"3.0\"><key name=\"Sessions\">{body}</key></VanDyke>")
}

fn session<'a>(bundle: &'a ImportBundle, name: &str) -> &'a Session {
    bundle
        .entities
        .sessions
        .iter()
        .find(|session| session.name == name)
        .unwrap_or_else(|| panic!("session {name}"))
}

fn unmapped(bundle: &ImportBundle, item: &str) -> Vec<String> {
    bundle
        .unmapped
        .iter()
        .filter(|field| field.item == item)
        .map(|field| field.field.clone())
        .collect()
}

/// Folder names with their parent's name, which does not change between imports as ids do.
fn folder_tree(bundle: &ImportBundle) -> Vec<(String, Option<String>)> {
    let name_of = |id| {
        bundle
            .entities
            .folders
            .iter()
            .find(|folder: &&Folder| folder.id == id)
            .map(|folder| folder.name.clone())
    };
    let mut tree: Vec<_> = bundle
        .entities
        .folders
        .iter()
        .map(|folder| (folder.name.clone(), folder.parent.and_then(name_of)))
        .collect();
    tree.sort();
    tree
}

/// The protocol settings without the random vault id of a key file reference.
fn protocol_without_credential(session: &Session) -> ProtocolConfig {
    let mut protocol = session.protocol.clone();
    if let ProtocolConfig::Ssh(ssh) = &mut protocol {
        ssh.credential = None;
    }
    protocol
}

#[test]
fn the_export_maps_to_the_same_sessions_as_the_ini_files() {
    let xml = from_export();
    let ini = from_ini_tree();

    assert_eq!(xml.entities.sessions.len(), 5);
    assert_eq!(xml.entities.sessions.len(), ini.entities.sessions.len());
    for expected in &ini.entities.sessions {
        let actual = session(&xml, &expected.name);
        assert_eq!(
            protocol_without_credential(actual),
            protocol_without_credential(expected),
            "{}",
            expected.name
        );
    }
    assert_eq!(folder_tree(&xml), folder_tree(&ini));
    let key_path = |bundle: &ImportBundle| {
        bundle
            .credentials
            .iter()
            .map(|entry| match &entry.kind {
                EntryKind::KeyFileRef(path) => path.clone(),
                _ => panic!("only key file references"),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(key_path(&xml), key_path(&ini));
}

#[test]
fn sessions_land_in_the_folders_they_are_nested_in() {
    let bundle = from_export();
    let parent_of = |name: &str| {
        let folder = session(&bundle, name).folder;
        let folder = bundle
            .entities
            .folders
            .iter()
            .find(|f| Some(f.id) == folder)
            .expect("folder");
        folder.name.clone()
    };

    assert_eq!(parent_of("core-sw-1"), "Core");
    assert_eq!(parent_of("router-telnet"), "Datacenter");
    assert_eq!(parent_of("console-a"), "Lab");
    assert_eq!(parent_of("top-level"), "SecureCRT");
    bundle.validate().expect("a consistent bundle");
}

#[test]
fn the_default_session_folder_data_and_other_top_level_keys_are_not_imported() {
    let bundle = from_export();

    let names: Vec<_> = bundle.entities.sessions.iter().map(|s| &s.name).collect();
    assert!(
        !names
            .iter()
            .any(|n| *n == "Default" || *n == "__FolderData__")
    );
    assert!(bundle.unmapped.iter().all(|f| !f.item.contains("Global")));
}

#[test]
fn unmapped_names_match_the_ini_import_in_order() {
    let xml = from_export();
    let ini = from_ini_tree();

    assert_eq!(xml.unmapped, ini.unmapped);
    assert!(unmapped(&xml, "Datacenter/Core/core-sw-1").contains(&"Password V2".to_owned()));
    assert!(unmapped(&xml, "Datacenter/router-telnet").contains(&"Password".to_owned()));
}

#[test]
fn the_description_lines_become_the_notes_and_the_first_one_the_description() {
    let bundle = from_export();

    let core = session(&bundle, "core-sw-1");
    assert_eq!(core.description, "Core switch, rack 1");
    assert_eq!(core.notes, "Core switch, rack 1\nSynthetic fixture");
    assert_eq!(session(&bundle, "top-level").notes, "");
}

#[test]
fn only_the_description_multistring_keeps_its_lines() {
    let bundle = parse_xml(&sessions(
        "<key name=\"s\"><string name=\"Protocol Name\">Telnet</string>\
         <string name=\"Hostname\">h.test</string>\
         <multistring name=\"Other\"><string>kept out</string></multistring>\
         <multistring name=\"Description\"><string>a &amp; b</string><string/><string>c</string></multistring>\
         </key>",
    ))
    .expect("parse");

    let session = session(&bundle, "s");
    assert_eq!(session.description, "a & b");
    assert_eq!(session.notes, "a & b\n\nc");
    assert_eq!(unmapped(&bundle, "s"), ["Other"]);
}

#[test]
fn an_unsupported_protocol_is_skipped_and_reported() {
    let bundle = from_export();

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
    let bundle = from_export();

    assert!(
        bundle
            .credentials
            .iter()
            .all(|entry| matches!(entry.kind, EntryKind::KeyFileRef(_)))
    );
    let report = format!("{:?}", bundle.unmapped);
    assert!(!report.contains("00112233") && !report.contains("ffeeddcc"));
}

#[test]
fn a_bom_xml_entities_and_character_references_are_accepted() {
    let text = format!(
        "\u{feff}{}",
        sessions(
            "<key name=\"R&amp;D &#65;\"><key name=\"h\"><string name=\"Protocol Name\">Telnet</string><string name=\"Hostname\">h.test</string></key></key>"
        )
    );

    let bundle = SecureCrtImporter::new()
        .parse_xml(text.as_bytes())
        .expect("parse");

    let names: Vec<_> = bundle.entities.folders.iter().map(|f| &f.name).collect();
    assert!(names.iter().any(|name| *name == "R&D A"), "{names:?}");
}

#[test]
fn a_special_key_is_skipped_at_any_depth() {
    let text = sessions(
        "<key name=\"f\"><key name=\"Default\"><string name=\"Protocol Name\">SSH2</string></key><key name=\"s\"><string name=\"Protocol Name\">Telnet</string><string name=\"Hostname\">h.test</string></key></key>",
    );

    let bundle = parse_xml(&text).expect("parse");

    assert_eq!(bundle.entities.sessions.len(), 1);
}

#[test]
fn a_hostless_default_template_is_skipped_and_reported() {
    let text = sessions(
        "<key name=\"Default_RDP\"><string name=\"Protocol Name\">RDP</string></key><key name=\"Lab\"><key name=\"default_ssh2\"><string name=\"Protocol Name\">SSH2</string><string name=\"Hostname\"></string></key></key><key name=\"Default_Server\"><string name=\"Protocol Name\">Telnet</string><string name=\"Hostname\">h.test</string></key>",
    );

    let bundle = parse_xml(&text).expect("parse");

    let names: Vec<_> = bundle.entities.sessions.iter().map(|s| &s.name).collect();
    assert_eq!(names, ["Default_Server"]);
    let reported: Vec<_> = bundle
        .unmapped
        .iter()
        .map(|f| (f.item.as_str(), f.field.as_str()))
        .collect();
    let field = "Default_* template without Hostname";
    assert_eq!(
        reported,
        [("Default_RDP", field), ("Lab/default_ssh2", field)]
    );
}

#[test]
fn a_hostless_session_without_the_template_prefix_still_fails() {
    let text = sessions(
        "<key name=\"Lab\"><key name=\"empty-host\"><string name=\"Protocol Name\">RDP</string></key></key>",
    );

    let error = parse_xml(&text).expect_err("no hostname");

    assert!(error.to_string().contains("Lab/empty-host"), "{error}");
}

#[test]
fn the_ini_entry_point_does_not_read_xml() {
    assert!(SecureCrtImporter::new().parse(&export()).is_err());
}

/// Inputs that must be refused, never partly accepted.
fn hostile() -> Vec<(&'static str, String)> {
    let session = |values: &str| {
        sessions(&format!(
            "<key name=\"s\"><string name=\"Protocol Name\">SSH2</string><string name=\"Hostname\">h</string>{values}</key>"
        ))
    };
    vec![
        ("empty", String::new()),
        ("not xml", "S:\"Protocol Name\"=SSH2\n".to_owned()),
        (
            "wrong root",
            "<Other><key name=\"Sessions\"/></Other>".to_owned(),
        ),
        ("no sessions key", "<VanDyke/>".to_owned()),
        (
            "two sessions keys",
            "<VanDyke><key name=\"Sessions\"/><key name=\"Sessions\"/></VanDyke>".to_owned(),
        ),
        (
            "a second root element",
            format!("{}<VanDyke/>", sessions("")),
        ),
        ("text outside the root", format!("{}stray", sessions(""))),
        ("unclosed", "<VanDyke><key name=\"Sessions\">".to_owned()),
        (
            "mismatched tags",
            "<VanDyke><key name=\"Sessions\"></VanDyke></key>".to_owned(),
        ),
        (
            "empty doctype",
            format!("<!DOCTYPE VanDyke>{}", sessions("")),
        ),
        (
            "doctype with an internal subset",
            format!("<!DOCTYPE VanDyke [<!ENTITY a \"b\">]>{}", sessions("")),
        ),
        (
            "external entity",
            format!(
                "<!DOCTYPE VanDyke [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>{}",
                sessions("<key name=\"&x;\"/>")
            ),
        ),
        (
            "entity bomb",
            format!(
                "<!DOCTYPE VanDyke [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">]>{}",
                sessions("<key name=\"&c;\"/>")
            ),
        ),
        ("undeclared entity", sessions("<key name=\"&unknown;\"/>")),
        (
            "key without a name",
            sessions("<key><string name=\"Protocol Name\">SSH2</string></key>"),
        ),
        ("key with an empty name", sessions("<key name=\"\"/>")),
        (
            "value without a name",
            sessions("<key name=\"s\"><string>x</string></key>"),
        ),
        (
            "control character in a name",
            sessions("<key name=\"a&#7;b\"/>"),
        ),
        (
            "two keys with one name",
            sessions("<key name=\"a\"/><key name=\"a\"/>"),
        ),
        (
            "two values with one name",
            session("<string name=\"Hostname\">other</string>"),
        ),
        (
            "session with a nested key",
            session("<key name=\"inner\"/>"),
        ),
        (
            "string holding an element",
            session("<string name=\"X\"><b/></string>"),
        ),
        (
            "protocol as a dword",
            sessions(
                "<key name=\"s\"><dword name=\"Protocol Name\">1</dword><string name=\"Hostname\">h</string></key>",
            ),
        ),
        (
            "port as a string",
            session("<string name=\"[SSH2] Port\">22</string>"),
        ),
        (
            "dword in hex digits",
            session("<dword name=\"[SSH2] Port\">00000016</dword>"),
        ),
        (
            "dword with a hex prefix",
            session("<dword name=\"[SSH2] Port\">0x16</dword>"),
        ),
        (
            "dword with a sign",
            session("<dword name=\"[SSH2] Port\">+22</dword>"),
        ),
        (
            "negative dword",
            session("<dword name=\"[SSH2] Port\">-22</dword>"),
        ),
        ("empty dword", session("<dword name=\"[SSH2] Port\"/>")),
        (
            "dword with letters",
            session("<dword name=\"[SSH2] Port\">2a</dword>"),
        ),
        (
            "dword above 32 bits",
            session("<dword name=\"[SSH2] Port\">4294967296</dword>"),
        ),
        (
            "port zero",
            session("<dword name=\"[SSH2] Port\">0</dword>"),
        ),
        (
            "port above 65535",
            session("<dword name=\"[SSH2] Port\">70000</dword>"),
        ),
        (
            "no hostname",
            sessions("<key name=\"s\"><string name=\"Protocol Name\">SSH2</string></key>"),
        ),
        (
            "hostname with a space",
            sessions(
                "<key name=\"s\"><string name=\"Protocol Name\">SSH2</string><string name=\"Hostname\">a b</string></key>",
            ),
        ),
        (
            "value text over the limit",
            session(&format!(
                "<string name=\"Pad\">{}</string>",
                "x".repeat(64 * 1024 + 1)
            )),
        ),
    ]
}

#[test]
fn malformed_and_hostile_input_is_rejected() {
    for (label, text) in hostile() {
        assert!(parse_xml(&text).is_err(), "{label} must be rejected");
    }
}

#[test]
fn non_utf8_input_is_rejected() {
    let mut bytes = export();
    bytes.splice(60..61, [0xff, 0xfe]);

    assert!(SecureCrtImporter::new().parse_xml(&bytes).is_err());
    assert!(
        SecureCrtImporter::new()
            .parse_xml(b"\x00\x00\x00\x00")
            .is_err()
    );
}

#[test]
fn cutting_the_export_anywhere_never_panics_and_never_half_imports() {
    let full = export();
    let text = String::from_utf8(full.clone()).expect("utf-8");
    let end_of_document = text.find("</VanDyke>").expect("closing tag") + "</VanDyke>".len();
    for end in 0..end_of_document {
        let result = SecureCrtImporter::new().parse_xml(&full[..end]);
        assert!(result.is_err(), "cut at byte {end} was accepted");
    }
}

#[test]
fn folders_nested_beyond_the_depth_limit_are_refused() {
    let nest = |levels: usize| {
        let open: String = (0..levels)
            .map(|n| format!("<key name=\"d{n}\">"))
            .collect();
        let session = "<key name=\"s\"><string name=\"Protocol Name\">Telnet</string><string name=\"Hostname\">h</string></key>";
        let close = "</key>".repeat(levels);
        sessions(&format!("{open}{session}{close}"))
    };

    assert!(parse_xml(&nest(16)).is_ok());
    assert!(parse_xml(&nest(18)).is_err());
}

#[test]
fn pathologically_deep_elements_fail_without_overflowing_the_stack() {
    let text = format!(
        "<VanDyke>{}{}</VanDyke>",
        "<a>".repeat(200_000),
        "</a>".repeat(200_000)
    );

    assert!(parse_xml(&text).is_err());
}

#[test]
fn the_number_of_keys_is_bounded() {
    let body: String = (0..5)
        .map(|n| {
            format!(
                "<key name=\"s{n}\"><string name=\"Protocol Name\">Telnet</string><string name=\"Hostname\">h{n}</string></key>"
            )
        })
        .collect();
    let text = sessions(&body);

    assert!(
        SecureCrtImporter::new()
            .with_max_entries(4)
            .parse_xml(text.as_bytes())
            .is_err()
    );
    assert!(
        SecureCrtImporter::new()
            .with_max_entries(5)
            .parse_xml(text.as_bytes())
            .is_ok()
    );
}

#[test]
fn too_many_values_in_one_key_are_refused() {
    let values: String = (0..10_001)
        .map(|n| format!("<dword name=\"K{n}\">1</dword>"))
        .collect();
    let text = sessions(&format!(
        "<key name=\"s\"><string name=\"Protocol Name\">SSH2</string><string name=\"Hostname\">h</string>{values}</key>"
    ));

    assert!(parse_xml(&text).is_err());
}

#[test]
fn a_document_over_the_element_limit_is_refused() {
    let text = format!("<VanDyke>{}</VanDyke>", "<k/>".repeat(2_100_000));

    assert!(parse_xml(&text).is_err());
}

#[test]
fn an_input_over_the_size_limit_is_refused() {
    let bytes = vec![b' '; 32 * 1024 * 1024 + 1];

    assert!(matches!(
        SecureCrtImporter::new().parse_xml(&bytes),
        Err(ImportError::TooLarge { .. })
    ));
}

#[test]
fn errors_never_quote_secret_values() {
    let text = format!(
        "<VanDyke><key name=\"Sessions\"><key name=\"s\"><string name=\"Password V2\">{SENTINEL}</string><dword name=\"Password\">{SENTINEL}</dword></key></key></VanDyke>"
    );
    let broken =
        format!("<VanDyke><string name=\"Password V2\">{SENTINEL}</string><oops {SENTINEL}");

    for input in [text, broken] {
        let message = parse_xml(&input).expect_err("rejected").to_string();
        assert!(!message.contains(SENTINEL), "{message}");
    }
}

#[test]
fn an_error_names_the_session_it_comes_from() {
    let text = sessions(
        "<key name=\"Lab\"><key name=\"bad\"><string name=\"Protocol Name\">SSH2</string></key></key>",
    );

    let error = parse_xml(&text).expect_err("no hostname");

    assert!(error.to_string().contains("Lab/bad"), "{error}");
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

#[test]
fn import_file_reads_an_export() {
    let dir = scratch();
    let file = dir.path().join("SecureCRTConfig.xml");
    std::fs::write(&file, export()).expect("write");

    let bundle = SecureCrtImporter::new().import_file(&file).expect("import");

    assert_eq!(bundle.entities.sessions.len(), 5);
}

#[test]
fn import_file_sniffs_a_bom_and_leading_blank_lines() {
    let dir = scratch();
    let file = dir.path().join("export.txt");
    let mut bytes = b"\xef\xbb\xbf\r\n  ".to_vec();
    bytes.extend(export());
    std::fs::write(&file, bytes).expect("write");

    let bundle = SecureCrtImporter::new().import_file(&file).expect("import");

    assert_eq!(bundle.entities.sessions.len(), 5);
}

#[test]
fn import_file_reads_a_session_file_named_after_the_file() {
    let dir = scratch();
    let file = dir.path().join("my-box.ini");
    std::fs::write(
        &file,
        "D:\"Is Session\"=00000001\nS:\"Protocol Name\"=Telnet\nS:\"Hostname\"=h.test\n",
    )
    .expect("write");

    let bundle = SecureCrtImporter::new().import_file(&file).expect("import");

    assert_eq!(bundle.entities.sessions[0].name, "my-box");
}

#[test]
fn import_file_refuses_a_bad_file_and_a_missing_one() {
    let dir = scratch();
    let bad_ini = dir.path().join("bad.ini");
    std::fs::write(&bad_ini, "S:\"Protocol Name\"=Telnet\n").expect("write");
    let bad_xml = dir.path().join("bad.xml");
    std::fs::write(&bad_xml, "<VanDyke>").expect("write");

    let importer = SecureCrtImporter::new();
    assert!(importer.import_file(&bad_ini).is_err());
    assert!(importer.import_file(&bad_xml).is_err());
    assert!(matches!(
        importer.import_file(&dir.path().join("absent.xml")),
        Err(ImportError::Io(_))
    ));
}

#[test]
fn a_local_shell_key_maps_like_its_ini_file() {
    let text = sessions(
        "<key name=\"Lab\"><key name=\"My shell\"><dword name=\"Is Session\">1</dword><string name=\"Protocol Name\">Local Shell</string><string name=\"Shell Command\">cmd.exe</string></key></key>",
    );
    let ini = SecureCrtImporter::new()
        .parse(b"D:\"Is Session\"=00000001\nS:\"Protocol Name\"=Local Shell\nS:\"Shell Command\"=cmd.exe\n")
        .expect("ini");

    let bundle = parse_xml(&text).expect("parse");

    let shell = session(&bundle, "My shell");
    assert!(matches!(shell.protocol, ProtocolConfig::LocalShell(_)));
    assert_eq!(shell.protocol, ini.entities.sessions[0].protocol);
    assert_eq!(unmapped(&bundle, "Lab/My shell"), ["Shell Command"]);
}
