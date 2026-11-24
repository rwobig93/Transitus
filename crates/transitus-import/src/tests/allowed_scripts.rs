//! The scripts a vault entry allows travel with it in the native export.

use transitus_core::model::ScriptIdentity;

use super::*;
use crate::bundle::PortableAllowedScripts;
use crate::format::FORMAT_VERSION_SCRIPTS;

fn identity(text: &str) -> ScriptIdentity {
    ScriptIdentity::parse(text).expect("identity")
}

/// An install holding one password entry that allows `allowed`, and a session that uses it.
fn install_allowing(allowed: &[&str]) -> (Install, VaultEntry, Session) {
    let mut install = Install::new();
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(SENTINEL.to_owned())));
    install.vault.put_entry(&entry).expect("put entry");
    let scripts: Vec<ScriptIdentity> = allowed.iter().map(|text| identity(text)).collect();
    install
        .vault
        .set_allowed_scripts(entry.id, &scripts)
        .expect("allowed scripts");
    let mut session = ssh_session("restricted", None);
    ssh_config(&mut session).credential = Some(entry.id.into());
    install.save(&session);
    (install, entry, session)
}

fn export_with_credentials(install: &Install, session: &Session) -> Vec<u8> {
    install.export(&Selection {
        sessions: vec![session.id],
        include_credentials: true,
        ..Selection::default()
    })
}

#[test]
fn the_allowed_scripts_of_an_entry_survive_an_export_and_import() {
    let allowed = [
        "network/netbox_sync.py",
        "builtin:sysadmin/disk.lua",
        "file:/home/me/x.py",
    ];
    let (install, entry, session) = install_allowing(&allowed);
    let file = export_with_credentials(&install, &session);
    let mut target = Install::new();

    target.import(&file, &Resolutions::new()).expect("import");

    assert_eq!(
        file[VERSION_AT..VERSION_AT + 2],
        FORMAT_VERSION_SCRIPTS.to_be_bytes()
    );
    assert_eq!(
        target.vault.allowed_scripts(entry.id).expect("allowed"),
        allowed.map(identity)
    );
}

#[test]
fn an_entry_without_allowed_scripts_keeps_the_old_file_version_and_imports_without_a_list() {
    let (install, entry, session) = install_allowing(&[]);
    let file = export_with_credentials(&install, &session);
    let mut target = Install::new();

    target.import(&file, &Resolutions::new()).expect("import");

    assert_eq!(file[VERSION_AT..VERSION_AT + 2], 1u16.to_be_bytes());
    assert!(
        target
            .vault
            .allowed_scripts(entry.id)
            .expect("allowed")
            .is_empty()
    );
}

#[test]
fn an_import_over_an_entry_replaces_its_list_and_a_file_without_one_keeps_it() {
    let (listed_source, entry, session) = install_allowing(&["a.lua"]);
    let listed = export_with_credentials(&listed_source, &session);
    let (bare_source, bare_entry, bare_session) = install_allowing(&[]);
    let unlisted = export_with_credentials(&bare_source, &bare_session);
    let mut target = Install::new();
    for id in [entry.id, bare_entry.id] {
        target
            .vault
            .put_entry(&VaultEntry {
                id,
                ..VaultEntry::new(EntryKind::Password(Secret::new("old".to_owned())))
            })
            .expect("existing entry");
        target
            .vault
            .set_allowed_scripts(id, &[identity("old.lua")])
            .expect("old list");
    }
    let overwrite = Resolutions::all(ConflictResolution::Overwrite);

    target.import(&listed, &overwrite).expect("import");
    target.import(&unlisted, &overwrite).expect("import");

    assert_eq!(
        target.vault.allowed_scripts(entry.id).expect("allowed"),
        [identity("a.lua")]
    );
    assert_eq!(
        target
            .vault
            .allowed_scripts(bare_entry.id)
            .expect("allowed"),
        [identity("old.lua")]
    );
}

#[test]
fn a_list_over_the_limit_is_refused_when_the_file_is_read() {
    let (install, entry, session) = install_allowing(&["a.lua"]);
    let mut bundle = Exporter::new(&install.stores)
        .with_vault(&install.vault)
        .bundle(&Selection {
            sessions: vec![session.id],
            include_credentials: true,
            ..Selection::default()
        })
        .expect("bundle");
    bundle.entities.allowed_scripts = vec![PortableAllowedScripts {
        credential: entry.id,
        scripts: (0..=transitus_vault::MAX_ALLOWED_SCRIPTS)
            .map(|n| identity(&format!("s{n}.lua")))
            .collect(),
    }];
    let file = bundle
        .seal_with(&passphrase(PASSPHRASE), FAST)
        .expect("seal");

    let err = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect_err("over the limit");

    assert!(
        matches!(err, ImportError::TooManyAllowedScripts { .. }),
        "{err}"
    );
    assert!(
        err.to_string().contains("allows more than 64 scripts"),
        "{err}"
    );
}

#[test]
fn a_list_that_names_an_entry_twice_or_an_identity_that_is_not_one_is_refused() {
    let (install, entry, session) = install_allowing(&["a.lua"]);
    let mut bundle = Exporter::new(&install.stores)
        .with_vault(&install.vault)
        .bundle(&Selection {
            sessions: vec![session.id],
            include_credentials: true,
            ..Selection::default()
        })
        .expect("bundle");
    let listed = PortableAllowedScripts {
        credential: entry.id,
        scripts: vec![identity("a.lua")],
    };
    bundle.entities.allowed_scripts = vec![listed.clone(), listed];
    let twice = bundle
        .seal_with(&passphrase(PASSPHRASE), FAST)
        .expect("seal");

    let err = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&twice)
        .expect_err("twice");
    assert!(matches!(err, ImportError::DuplicateId(_)), "{err}");

    let json = serde_json::json!({
        "credential": entry.id,
        "scripts": ["../escape.lua"],
    });
    assert!(serde_json::from_value::<PortableAllowedScripts>(json).is_err());
}
