use std::path::PathBuf;

use transitus_core::model::{
    CredentialChoice, RdpChannelOverrides, RdpDisplayOverrides, RdpDriveShare, RdpProtocolProfile,
    RdpSessionConfig, RdpShare,
};

use super::*;

const SHARE: &str = r"\\server\share\id";
const KEY_REPORT: &str = "key file on a network path";
const DRIVE_REPORT: &str = "drive share on a network path";

fn key_file(path: &str) -> VaultEntry {
    VaultEntry::new(EntryKind::KeyFileRef(PathBuf::from(path)))
}

fn rdp_session(name: &str, drive: &str) -> Session {
    let mut session = ssh_session(name, None);
    session.protocol = ProtocolConfig::Rdp(RdpSessionConfig {
        host: format!("{name}.example"),
        port: None,
        display: RdpDisplayOverrides::default(),
        credential: None,
        proxy: None,
        security: None,
        connect_timeout_secs: None,
        connect_attempts: None,
        channels: RdpChannelOverrides {
            drive: Some(RdpShare::On(RdpDriveShare::new(drive))),
            ..RdpChannelOverrides::default()
        },
        action_bar: None,
        action_bar_position: None,
        gateway: None,
    });
    session
}

fn drive(session: &Session) -> Option<RdpShare<RdpDriveShare>> {
    match &session.protocol {
        ProtocolConfig::Rdp(rdp) => rdp.channels.drive.clone(),
        _ => unreachable!("an RDP session"),
    }
}

/// An install with a session that signs in with a key file, an RDP session and an RDP profile
/// that share a drive, all on a network path, and the export of them.
fn source() -> (
    Install,
    Session,
    Session,
    RdpProtocolProfile,
    VaultEntry,
    Vec<u8>,
) {
    let mut source = Install::new();
    let key = key_file(SHARE);
    source.vault.put_entry(&key).expect("put entry");
    let mut web = ssh_session("web", None);
    ssh_config(&mut web).credential = Some(key.id.into());
    let desk = rdp_session("desk", "//server/share");
    let mut profile = RdpProtocolProfile::empty("Office".into());
    profile.rdp.drive = Some(RdpShare::On(RdpDriveShare::new(SHARE)));
    source.save(&web);
    source.save(&desk);
    source.save(&profile);
    let file = source.export(&Selection {
        include_credentials: true,
        ..Selection::everything(&source.stores).expect("everything")
    });
    (source, web, desk, profile, key, file)
}

fn report(preview: &ImportPreview, field: &str) -> usize {
    preview
        .unmapped()
        .iter()
        .filter(|unmapped| unmapped.field == field)
        .inspect(|unmapped| assert!(!unmapped.item.contains("server"), "{unmapped:?}"))
        .count()
}

#[test]
fn a_network_key_path_is_left_out_of_a_securecrt_import() {
    for path in [SHARE, "//server/share/id"] {
        let ini = format!(
            "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=h.test\nS:\"Identity Filename V2\"={path}\n"
        );
        let bundle = SecureCrtImporter::new()
            .parse(ini.as_bytes())
            .expect("parse");
        let mut install = Install::new();

        let preview = ImportPreview::new(bundle, &install.target()).expect("preview");

        assert_eq!(report(&preview, KEY_REPORT), 1, "{path}");
        preview
            .apply(&Resolutions::new(), &mut install.target())
            .expect("apply");
        assert!(install.vault.list_entries().expect("entries").is_empty());
        let session: Session = {
            let store = &install.stores.sessions;
            let id = store.list().expect("list")[0];
            store.load(id).expect("load").into_value()
        };
        let ssh = session.protocol.ssh().expect("an SSH session");
        assert_eq!(ssh.credential, Some(CredentialChoice::None), "{path}");
    }
}

#[test]
fn a_network_key_path_and_drive_share_are_left_out_of_a_native_import() {
    let (_source, web, desk, profile, _key, file) = source();
    let mut install = Install::new();

    let preview = install.preview(&file).expect("preview");

    assert_eq!(report(&preview, KEY_REPORT), 1);
    assert_eq!(report(&preview, DRIVE_REPORT), 2);
    assert_eq!(report(&preview, "credential"), 1);
    preview
        .apply(&Resolutions::new(), &mut install.target())
        .expect("apply");
    assert!(install.vault.list_entries().expect("entries").is_empty());
    let web = install.load(&web).expect("web");
    assert_eq!(
        web.protocol.ssh().expect("SSH").credential,
        Some(CredentialChoice::None)
    );
    assert_eq!(
        drive(&install.load(&desk).expect("desk")),
        Some(RdpShare::Off)
    );
    let profile = install.load(&profile).expect("profile");
    assert_eq!(profile.rdp.drive, Some(RdpShare::Off));
}

#[test]
fn a_verbatim_local_path_is_kept() {
    let mut source = Install::new();
    let key = key_file(r"\\?\C:\keys\id");
    source.vault.put_entry(&key).expect("put entry");
    let mut web = ssh_session("web", None);
    ssh_config(&mut web).credential = Some(key.id.into());
    let desk = rdp_session("desk", r"\\?\C:\share");
    source.save(&web);
    source.save(&desk);
    let file = source.export(&Selection {
        include_credentials: true,
        ..Selection::everything(&source.stores).expect("everything")
    });
    let mut install = Install::new();

    let report = install.import(&file, &Resolutions::new()).expect("import");

    assert!(report.unmapped.is_empty(), "{:?}", report.unmapped);
    assert_eq!(install.load(&web), Some(web));
    assert_eq!(install.load(&desk), Some(desk));
}

#[test]
fn reimporting_an_own_export_with_overwrite_keeps_the_key_path_and_drive_share_already_set() {
    let (mut install, web, desk, profile, key, file) = source();

    let again = install.preview(&file).expect("preview");
    assert!(
        again
            .items()
            .iter()
            .all(|item| item.status == ItemStatus::Identical),
        "{:?}",
        again.items()
    );
    assert_eq!(report(&again, KEY_REPORT), 1, "it is still reported");

    // The user has since moved the login and the share of this computer's copy
    install.vault.delete_entry(key.id).expect("delete");
    let local = key_file("/home/u/id");
    install.vault.put_entry(&local).expect("put entry");
    let mut changed_web = web.clone();
    ssh_config(&mut changed_web).credential = Some(local.id.into());
    let changed_desk = rdp_session("desk", "/srv/share");
    let changed_desk = Session {
        id: desk.id,
        ..changed_desk
    };
    let mut changed_profile = profile.clone();
    changed_profile.rdp.drive = None;
    install.save(&changed_web);
    install.save(&changed_desk);
    install.save(&changed_profile);

    install
        .import(&file, &Resolutions::all(ConflictResolution::Overwrite))
        .expect("import");

    assert_eq!(install.load(&web), Some(changed_web));
    assert_eq!(
        drive(&install.load(&desk).expect("desk")),
        drive(&changed_desk)
    );
    assert_eq!(install.load(&profile), Some(changed_profile));
    assert_eq!(install.vault.list_entries().expect("entries"), [local.id]);
}
