//! Golden lists of the keys the stored files of this crate use: the user settings, and every
//! stored entity (its directory, schema version and field names).
//!
//! The lists come from serialising populated values, so a key that stays out of the file while
//! unset (an optional field nobody set here, a nested option) is not listed. That is the limit
//! of enumerating keys through serde; a change to such a key is still caught by the frozen
//! session files in `session_wire_v1.rs`.
//!
//! Set `TRANSITUS_WRITE_PERSISTED_KEYS=1` to rewrite the golden files in `tests/persisted_keys/`
//! after a reviewed addition.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use transitus_core::model::{
    BroadcastGroup, BroadcastGroupId, ButtonBar, ChordKey, ColorProfile, ColorProfileId,
    CustomKeepalive, Folder, FolderId, FtpProtocolProfile, HighlightColor, HighlightProfile,
    HighlightProfileId, HighlightRule, KeepaliveProfile, KeepaliveProfileId, KeepaliveSequence,
    KeyAction, KeyBinding, KeyChord, KeyMappingProfile, KeyMappingProfileId,
    LocalShellProtocolProfile, RdpProtocolProfile, Rgb, ScpProtocolProfile, SerialProtocolProfile,
    Session, SessionId, SftpProtocolProfile, SshConfigProfile, SshConfigProfileId,
    SshProtocolProfile, TelnetProtocolProfile, TextStyle, VncProtocolProfile,
};
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};
use transitus_core::settings::UserSettings;
use transitus_core::storage::StoredEntity;

const MESSAGE: &str = "a persisted key changed. From 1.0 a stored key may not be renamed or \
removed (docs/dev/compatibility.md): keep the old name readable with a serde `alias`, add a \
migrator step in the entity's `migrator()` and bump its `SCHEMA_VERSION` (`UserSettings::\
SCHEMA_VERSION` for the settings), then update the golden file in the same commit. An added key \
is allowed once the golden file lists it (rewrite it with TRANSITUS_WRITE_PERSISTED_KEYS=1)";

/// The dotted path of every key a value serialises to, with `[]` for list items.
fn key_paths<T: Serialize>(value: &T) -> BTreeSet<String> {
    let value = toml::Value::try_from(value).expect("a value that serialises to toml");
    let mut out = BTreeSet::new();
    collect(&value, "", &mut out);
    out
}

fn collect(value: &toml::Value, prefix: &str, out: &mut BTreeSet<String>) {
    match value {
        toml::Value::Table(table) => {
            for (key, child) in table {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                out.insert(path.clone());
                collect(child, &path, out);
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                collect(item, &format!("{prefix}[]"), out);
            }
        }
        _ => {}
    }
}

fn golden_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/persisted_keys")
        .join(name)
}

fn assert_matches_golden(name: &str, live: &BTreeSet<String>) {
    let path = golden_path(name);
    let text: String = live.iter().map(|line| format!("{line}\n")).collect();
    if std::env::var_os("TRANSITUS_WRITE_PERSISTED_KEYS").is_some() {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        std::fs::write(&path, &text).expect("write golden");
        return;
    }
    let golden =
        std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let frozen: BTreeSet<String> = golden.lines().map(str::to_owned).collect();
    let removed: Vec<_> = frozen.difference(live).collect();
    let added: Vec<_> = live.difference(&frozen).collect();
    assert!(
        removed.is_empty() && added.is_empty(),
        "{name}: {MESSAGE}\nremoved or renamed: {removed:#?}\nadded: {added:#?}"
    );
}

fn populated_settings() -> UserSettings {
    UserSettings {
        custom_theme: Some("custom".into()),
        vault_idle_lock_minutes: Some(5),
        session_log_retention_days: Some(30),
        session_log_name_format: Some("{name}".into()),
        pkcs11_module_path: Some("module".into()),
        script_library_dir: Some("scripts".into()),
        ..UserSettings::default()
    }
}

#[test]
fn the_user_settings_keys_are_frozen() {
    let mut keys = key_paths(&populated_settings());
    keys.insert(format!("@schema {}", UserSettings::SCHEMA_VERSION));
    assert_matches_golden("user_settings.keys", &keys);
}

/// `kind_dir@schema` and `kind_dir: key` for one entity type.
fn entity_keys<T: StoredEntity + Serialize>(values: &[&T], out: &mut BTreeSet<String>) {
    out.insert(format!("{}@{}", T::KIND_DIR, T::SCHEMA_VERSION));
    for value in values {
        for key in key_paths(*value) {
            out.insert(format!("{}: {key}", T::KIND_DIR));
        }
    }
}

/// Every frozen session file, as read and as resolved over the built-in baseline (which writes
/// the inherited units too).
fn sessions() -> Vec<Session> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sessions_v1");
    let set = ProtocolProfileSet::new(&PolicyBaseline::default());
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("fixtures") {
        let text = std::fs::read_to_string(entry.expect("entry").path()).expect("read");
        let session: Session = toml::from_str::<toml::Value>(&text)
            .expect("toml")
            .try_into()
            .expect("a frozen session");
        out.push(set.materialise(&session));
        out.push(session);
    }
    out
}

fn button_bar() -> ButtonBar {
    let text = r#"
        id = "00000000-0000-0000-0000-000000000001"
        name = "bar"
        schema_version = 2
        [[buttons]]
        label = "send"
        action = { SendString = "ls" }
        [[buttons]]
        label = "script"
        action = { RunScriptHook = "hook" }
        hook_args = ["mode=quick"]
        hook_ask = true
    "#;
    toml::from_str(text).expect("a button bar")
}

#[test]
fn the_stored_entity_keys_are_frozen() {
    let mut keys = BTreeSet::new();

    entity_keys(&sessions().iter().collect::<Vec<_>>(), &mut keys);
    entity_keys(
        &[&Folder {
            id: FolderId::random(),
            name: "f".into(),
            parent: Some(FolderId::random()),
            schema_version: Folder::SCHEMA_VERSION,
            order: Some(1),
        }],
        &mut keys,
    );
    entity_keys(
        &[&ColorProfile {
            id: ColorProfileId::random(),
            name: "c".into(),
            palette: [Rgb::default(); 16],
            background: Rgb::default(),
            foreground: Rgb::default(),
            cursor: Rgb::default(),
            schema_version: ColorProfile::SCHEMA_VERSION,
        }],
        &mut keys,
    );
    entity_keys(
        &[&HighlightProfile {
            id: HighlightProfileId::random(),
            name: "h".into(),
            rules: vec![HighlightRule {
                regex: "x".into(),
                enabled: true,
                fg: Some(HighlightColor::Palette(1)),
                bg: Some(HighlightColor::Rgb(Rgb::default())),
                style: TextStyle::BOLD,
                group: Some(1),
            }],
            schema_version: HighlightProfile::SCHEMA_VERSION,
        }],
        &mut keys,
    );
    entity_keys(
        &[&KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "k".into(),
            protocol_keepalive: Some(Duration::from_secs(1)),
            protocol_keepalive_count_max: Some(1),
            tcp_keepalive: Some(Duration::from_secs(1)),
            custom: Some(CustomKeepalive {
                payload: KeepaliveSequence::Text("x".into()),
                interval: Duration::from_secs(1),
                idle_threshold: Duration::from_secs(1),
            }),
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        }],
        &mut keys,
    );
    entity_keys(
        &[&KeyMappingProfile {
            id: KeyMappingProfileId::random(),
            name: "m".into(),
            bindings: vec![KeyBinding::send(
                KeyChord::plain(ChordKey::Home),
                "{key:ctrl-a}",
            )],
            schema_version: KeyMappingProfile::SCHEMA_VERSION,
        }],
        &mut keys,
    );
    entity_keys(
        &[&KeyMappingProfile {
            id: KeyMappingProfileId::random(),
            name: "m".into(),
            bindings: vec![KeyBinding {
                chord: KeyChord::plain(ChordKey::End),
                action: KeyAction::Ignore,
            }],
            schema_version: KeyMappingProfile::SCHEMA_VERSION,
        }],
        &mut keys,
    );
    entity_keys(
        &[&SshConfigProfile {
            id: SshConfigProfileId::random(),
            name: "s".into(),
            kex: vec!["a".into()],
            host_key_algorithms: vec!["a".into()],
            ciphers: vec!["a".into()],
            macs: vec!["a".into()],
            compression: vec!["none".into()],
            allow_legacy: false,
            schema_version: SshConfigProfile::SCHEMA_VERSION,
        }],
        &mut keys,
    );
    entity_keys(&[&button_bar()], &mut keys);
    entity_keys(
        &[&BroadcastGroup {
            id: BroadcastGroupId::random(),
            name: "b".into(),
            session_ids: vec![SessionId::random()],
            schema_version: BroadcastGroup::SCHEMA_VERSION,
        }],
        &mut keys,
    );
    entity_keys(&[&SshProtocolProfile::builtin_profile()], &mut keys);
    entity_keys(&[&SftpProtocolProfile::builtin_profile()], &mut keys);
    entity_keys(&[&ScpProtocolProfile::builtin_profile()], &mut keys);
    entity_keys(&[&TelnetProtocolProfile::builtin_profile()], &mut keys);
    entity_keys(&[&SerialProtocolProfile::builtin_profile()], &mut keys);
    entity_keys(&[&RdpProtocolProfile::builtin_profile()], &mut keys);
    entity_keys(&[&VncProtocolProfile::builtin_profile()], &mut keys);
    entity_keys(&[&FtpProtocolProfile::builtin_profile()], &mut keys);
    entity_keys(&[&LocalShellProtocolProfile::builtin_profile()], &mut keys);

    assert_matches_golden("entities.keys", &keys);
}
