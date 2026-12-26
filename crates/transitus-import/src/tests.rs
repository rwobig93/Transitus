use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use tempfile::TempDir;
use transitus_core::button_bar::{ButtonAction, EscapedString, NoScriptEngine, ScriptHookId};
use transitus_core::logging::Secret;
use transitus_core::model::{
    Button, ButtonBar, ButtonBarId, ColorProfile, ColorProfileId, CredentialRef, Folder, FolderId,
    HighlightProfile, HighlightProfileId, KeepaliveProfile, KeepaliveProfileId, ProtocolConfig,
    ProxyRef, Rgb, Session, SessionId, SshAuthMethod, SshConfigProfile, SshConfigProfileId,
    SshSessionConfig, TabTitle, TabTitleMode, TerminalSettings, TransferMode,
};
use transitus_vault::{
    CustomField, EntryHost, EntryKind, ExternalKind, ExternalLink, KdfParams, KeyringKek,
    KeyringStore, LinkEntry, SourceId, Vault, VaultEntry,
};
use uuid::Uuid;

use crate::bundle::Entity;
use crate::format::{HEADER_LEN, MAX_FILE_LEN};
use crate::*;

const FAST: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};
const SENTINEL: &str = "SECRET-SENTINEL-9f1c";
/// The label of the sample's session credential; its other credentials have none.
const SESSION_LABEL: &str = "prod bastion key";
/// The username of the sample's session credential; its other credentials have none.
const SESSION_USERNAME: &str = "deploy";
const PASSPHRASE: &str = "correct horse battery staple";

// Header field offsets, see `format`.
const VERSION_AT: usize = 8;
const T_COST_AT: usize = 16;
const SALT_AT: usize = 24;
const NONCE_AT: usize = 40;

fn passphrase(text: &str) -> Passphrase {
    Passphrase::new(Secret::new(text.to_owned())).expect("passphrase")
}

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

/// One install: entity stores plus an unlocked vault.
struct Install {
    _dir: TempDir,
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
        Self {
            _dir: dir,
            stores,
            vault,
        }
    }

    fn save<T: Entity>(&self, item: &T) {
        T::store(&self.stores).save(item).expect("save");
    }

    fn load<T: Entity>(&self, item: &T) -> Option<T> {
        T::store(&self.stores)
            .load(item.id())
            .ok()
            .map(|loaded| loaded.into_value())
    }

    fn count<T: Entity>(&self) -> usize {
        T::store(&self.stores).list().expect("list").len()
    }

    fn is_empty(&self) -> bool {
        self.count::<Folder>() == 0
            && self.count::<Session>() == 0
            && self.count::<ColorProfile>() == 0
            && self.count::<HighlightProfile>() == 0
            && self.count::<KeepaliveProfile>() == 0
            && self.count::<SshConfigProfile>() == 0
            && self.count::<ButtonBar>() == 0
            && self.vault.list_entries().expect("entries").is_empty()
    }

    fn export(&self, selection: &Selection) -> Vec<u8> {
        Exporter::new(&self.stores)
            .with_vault(&self.vault)
            .with_kdf(FAST)
            .export(selection, &passphrase(PASSPHRASE))
            .expect("export")
    }

    fn preview(&mut self, bytes: &[u8]) -> Result<ImportPreview> {
        let bundle = NativeImporter::new(passphrase(PASSPHRASE)).parse(bytes)?;
        ImportPreview::new(bundle, &self.target())
    }

    fn import(&mut self, bytes: &[u8], resolutions: &Resolutions) -> Result<ImportReport> {
        let preview = self.preview(bytes)?;
        preview.apply(resolutions, &mut self.target())
    }

    fn target(&mut self) -> ImportTarget<'_> {
        ImportTarget::new(&self.stores, &NoScriptEngine).with_vault(&mut self.vault)
    }
}

fn folder(name: &str, parent: Option<FolderId>) -> Folder {
    Folder {
        id: FolderId::random(),
        name: name.into(),
        parent,
        schema_version: Folder::SCHEMA_VERSION,
        order: None,
    }
}

fn ssh_session(name: &str, folder: impl Into<Option<FolderId>>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder: folder.into(),
        tags: vec!["core".into()],
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: format!("{name}.example"),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            transfer_mode: Some(TransferMode::default()),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

fn ssh_config(session: &mut Session) -> &mut SshSessionConfig {
    match &mut session.protocol {
        ProtocolConfig::Ssh(ssh) => ssh,
        _ => unreachable!("fixture sessions are SSH"),
    }
}

fn bar(name: &str, text: &str) -> ButtonBar {
    ButtonBar {
        id: ButtonBarId::random(),
        name: name.into(),
        buttons: vec![Button {
            label: "Send".into(),
            action: ButtonAction::SendString(EscapedString::parse(text).expect("button string")),
            hook_args: Default::default(),
            hook_ask: false,
        }],
        schema_version: ButtonBar::SCHEMA_VERSION,
    }
}

/// A source install with a nested tree, a jump host outside it, every profile kind, a bar
/// and three credentials (session, proxy, button string).
struct Sample {
    root: Folder,
    child: Folder,
    other: Folder,
    unrelated: Folder,
    web: Session,
    jump: Session,
    stray: Session,
    ssh_profile: SshConfigProfile,
    color: ColorProfile,
    highlight: HighlightProfile,
    keepalive: KeepaliveProfile,
    bar: ButtonBar,
    session_credential: CredentialRef,
    proxy_credential: CredentialRef,
    bar_credential: CredentialRef,
}

impl Sample {
    fn seed(install: &mut Install) -> Self {
        let put = |vault: &mut Vault, kind: EntryKind| {
            let entry = VaultEntry::new(kind);
            vault.put_entry(&entry).expect("put entry");
            entry.id
        };
        let labelled = VaultEntry::new(EntryKind::Password(Secret::new(SENTINEL.to_owned())))
            .with_label(SESSION_LABEL)
            .expect("label")
            .with_username(SESSION_USERNAME)
            .expect("username");
        install.vault.put_entry(&labelled).expect("put entry");
        let session_credential = labelled.id;
        let proxy_credential = put(
            &mut install.vault,
            EntryKind::SshKey {
                private_key: Secret::new(vec![0, 1, 2, 255]),
                passphrase: Some(Secret::new("key phrase".into())),
            },
        );
        let bar_credential = put(
            &mut install.vault,
            EntryKind::Password(Secret::new("bar secret".into())),
        );
        put(
            &mut install.vault,
            EntryKind::Password(Secret::new("unreferenced".into())),
        );

        let root = folder("Datacenter", None);
        let child = folder("Core", Some(root.id));
        let other = folder("Bastions", None);
        let unrelated = folder("Lab", None);
        let ssh_profile = SshConfigProfile {
            id: SshConfigProfileId::random(),
            name: "Modern".into(),
            kex: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec![],
            ciphers: vec![],
            macs: vec![],
            compression: SshConfigProfile::compression_for(false),
            allow_legacy: false,
            schema_version: SshConfigProfile::SCHEMA_VERSION,
        };
        let mut jump = ssh_session("jump", other.id);
        ssh_config(&mut jump).proxy =
            Some(ProxyRef::http("proxy.example", 8080, Some(proxy_credential)).into());
        let mut web = ssh_session("web", child.id);
        let ssh = ssh_config(&mut web);
        ssh.credential = Some(session_credential.into());
        ssh.algorithm_profile = Some(ssh_profile.id);
        ssh.proxy = Some(ProxyRef::Session(jump.id).into());
        web.terminal.tab_title = TabTitle {
            mode: TabTitleMode::Template,
            template: "{user}@{host}:{port}".into(),
        };
        let stray = ssh_session("stray", unrelated.id);
        let color = ColorProfile {
            id: ColorProfileId::random(),
            name: "Solar".into(),
            palette: [Rgb { r: 1, g: 2, b: 3 }; 16],
            background: Rgb::default(),
            foreground: Rgb {
                r: 255,
                g: 255,
                b: 255,
            },
            cursor: Rgb { r: 9, g: 9, b: 9 },
            schema_version: ColorProfile::SCHEMA_VERSION,
        };
        let highlight = HighlightProfile {
            id: HighlightProfileId::random(),
            name: "Errors".into(),
            rules: vec![],
            schema_version: HighlightProfile::SCHEMA_VERSION,
        };
        let keepalive = KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "Firewall".into(),
            protocol_keepalive: Some(std::time::Duration::from_secs(30)),
            protocol_keepalive_count_max: Some(3),
            tcp_keepalive: None,
            custom: None,
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        };
        let bar = bar("Ops", &format!("login {{vault:{}}}\\r", bar_credential.0));

        for f in [&root, &child, &other, &unrelated] {
            install.save(f);
        }
        for s in [&web, &jump, &stray] {
            install.save(s);
        }
        install.save(&ssh_profile);
        install.save(&color);
        install.save(&highlight);
        install.save(&keepalive);
        install.save(&bar);
        Self {
            root,
            child,
            other,
            unrelated,
            web,
            jump,
            stray,
            ssh_profile,
            color,
            highlight,
            keepalive,
            bar,
            session_credential,
            proxy_credential,
            bar_credential,
        }
    }

    /// The root folder subtree plus one of every profile kind and the bar.
    fn selection(&self) -> Selection {
        Selection {
            folders: vec![self.root.id],
            color_profiles: vec![self.color.id],
            highlight_profiles: vec![self.highlight.id],
            keepalive_profiles: vec![self.keepalive.id],
            button_bars: vec![self.bar.id],
            ..Selection::default()
        }
    }
}

fn password(vault: &Vault, id: CredentialRef) -> String {
    match vault.get_entry(id).expect("entry").into_value().kind {
        EntryKind::Password(password) => password.expose_secret().clone(),
        other => panic!("not a password: {other:?}"),
    }
}

#[test]
fn round_trip_into_an_empty_store_recreates_the_selection_and_its_dependencies() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let file = source.export(&sample.selection());

    let mut target = Install::new();
    let report = target.import(&file, &Resolutions::new()).expect("import");

    assert_eq!(target.load(&sample.root), Some(sample.root.clone()));
    assert_eq!(target.load(&sample.child), Some(sample.child.clone()));
    assert_eq!(target.load(&sample.web), Some(sample.web.clone()));
    let tab_title = target.load(&sample.web).expect("web").terminal.tab_title;
    assert_eq!(tab_title.mode, TabTitleMode::Template);
    assert_eq!(tab_title.template, "{user}@{host}:{port}");
    // Pulled in as dependencies: the jump host, its folder and the session's SSH profile.
    assert_eq!(target.load(&sample.jump), Some(sample.jump.clone()));
    assert_eq!(target.load(&sample.other), Some(sample.other.clone()));
    assert_eq!(
        target.load(&sample.ssh_profile),
        Some(sample.ssh_profile.clone())
    );
    assert_eq!(target.load(&sample.color), Some(sample.color.clone()));
    assert_eq!(
        target.load(&sample.highlight),
        Some(sample.highlight.clone())
    );
    assert_eq!(
        target.load(&sample.keepalive),
        Some(sample.keepalive.clone())
    );
    assert_eq!(target.load(&sample.bar), Some(sample.bar.clone()));
    // Not selected and not referenced.
    assert_eq!(target.load(&sample.unrelated), None);
    assert_eq!(target.load(&sample.stray), None);

    assert_eq!(report.added.len(), 10);
    assert!(report.overwritten.is_empty() && report.renamed.is_empty());
    assert!(target.vault.list_entries().expect("entries").is_empty());
}

#[test]
fn a_top_level_session_round_trips_without_a_folder() {
    let source = Install::new();
    let other = folder("Bastions", None);
    let jump = ssh_session("jump", other.id);
    let mut top = ssh_session("top", None);
    ssh_config(&mut top).proxy = Some(ProxyRef::Session(jump.id).into());
    source.save(&other);
    source.save(&jump);
    source.save(&top);
    let file = source.export(&Selection {
        sessions: vec![top.id],
        ..Selection::default()
    });

    let mut target = Install::new();
    target.import(&file, &Resolutions::new()).expect("import");

    assert_eq!(target.load(&top), Some(top.clone()));
    assert_eq!(target.load(&jump), Some(jump));
    assert_eq!(target.load(&other), Some(other));
    assert_eq!(target.count::<Folder>(), 1);
}

#[test]
fn the_description_and_notes_of_a_session_round_trip() {
    let source = Install::new();
    let mut described = ssh_session("described", None);
    described.description = "Core switch".into();
    described.notes = "Rack 4\nvia the lab jump".into();
    source.save(&described);
    let file = source.export(&Selection {
        sessions: vec![described.id],
        ..Selection::default()
    });

    let mut target = Install::new();
    target.import(&file, &Resolutions::new()).expect("import");

    let imported = target.load(&described).expect("session");
    assert_eq!(imported.description, "Core switch");
    assert_eq!(imported.notes, "Rack 4\nvia the lab jump");
}

#[test]
fn the_accent_of_a_session_round_trips_and_an_unmarked_one_stays_unmarked() {
    let source = Install::new();
    let mut marked = ssh_session("marked", None);
    marked.accent = Some(transitus_core::model::SessionAccent::Purple);
    let mut custom = ssh_session("custom", None);
    custom.accent = Some(transitus_core::model::SessionAccent::Custom(
        transitus_core::model::Rgb {
            r: 0x1a,
            g: 0x2b,
            b: 0x3c,
        },
    ));
    let plain = ssh_session("plain", None);
    source.save(&marked);
    source.save(&custom);
    source.save(&plain);
    let file = source.export(&Selection {
        sessions: vec![marked.id, custom.id, plain.id],
        ..Selection::default()
    });

    let mut target = Install::new();
    target.import(&file, &Resolutions::new()).expect("import");

    assert_eq!(target.load(&marked).expect("session").accent, marked.accent);
    assert_eq!(target.load(&custom).expect("session").accent, custom.accent);
    assert_eq!(target.load(&plain).expect("session").accent, None);
}

#[test]
fn the_default_export_contains_no_credentials() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let selection = Selection::everything(&source.stores).expect("everything");
    assert!(!selection.include_credentials);

    let bundle = Exporter::new(&source.stores)
        .with_vault(&source.vault)
        .bundle(&selection)
        .expect("bundle");
    assert!(bundle.credentials.is_empty());

    let file = source.export(&selection);
    let parsed = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    assert!(parsed.credentials.is_empty());
    assert_eq!(parsed.entities.sessions.len(), 3);
    // Sessions keep their vault references; only the secrets stay home.
    assert!(parsed.entities.sessions.contains(&sample.web));
}

#[test]
fn a_bar_that_names_only_a_username_still_exports_its_credential() {
    let mut source = Install::new();
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())))
        .with_username("svc")
        .expect("username");
    source.vault.put_entry(&entry).expect("put entry");
    let bar = bar("Ops", &format!("{{vault-user:{}}}\\r", entry.id.0));
    source.save(&bar);
    let selection = Selection {
        button_bars: vec![bar.id],
        include_credentials: true,
        ..Selection::default()
    };

    let bundle = Exporter::new(&source.stores)
        .with_vault(&source.vault)
        .bundle(&selection)
        .expect("bundle");

    let ids: Vec<_> = bundle.credentials.iter().map(|entry| entry.id).collect();
    assert_eq!(ids, vec![entry.id]);
}

#[test]
fn credentials_round_trip_only_on_explicit_request() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let selection = Selection {
        include_credentials: true,
        ..sample.selection()
    };
    let file = source.export(&selection);
    assert!(
        !file
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes()),
        "the export is encrypted"
    );

    let mut target = Install::new();
    target.import(&file, &Resolutions::new()).expect("import");

    let mut imported = target.vault.list_entries().expect("entries");
    imported.sort_by_key(|id| id.0);
    let mut expected = vec![
        sample.session_credential,
        sample.proxy_credential,
        sample.bar_credential,
    ];
    expected.sort_by_key(|id| id.0);
    assert_eq!(
        imported, expected,
        "only referenced credentials are exported"
    );
    assert_eq!(password(&target.vault, sample.session_credential), SENTINEL);
    assert_eq!(password(&target.vault, sample.bar_credential), "bar secret");
    let labels: HashMap<_, _> = target
        .vault
        .list_labels()
        .expect("labels")
        .into_iter()
        .collect();
    assert_eq!(
        labels[&sample.session_credential].as_deref(),
        Some(SESSION_LABEL)
    );
    assert_eq!(labels[&sample.proxy_credential], None);
    assert_eq!(labels[&sample.bar_credential], None);
    assert_eq!(
        target
            .vault
            .username(sample.session_credential)
            .expect("username")
            .as_deref(),
        Some(SESSION_USERNAME)
    );
    assert_eq!(
        target
            .vault
            .username(sample.bar_credential)
            .expect("username"),
        None
    );
    match target
        .vault
        .get_entry(sample.proxy_credential)
        .expect("entry")
        .into_value()
        .kind
    {
        EntryKind::SshKey {
            private_key,
            passphrase,
        } => {
            assert_eq!(private_key.expose_secret(), &[0, 1, 2, 255]);
            assert_eq!(
                passphrase.map(|p| p.expose_secret().clone()).as_deref(),
                Some("key phrase")
            );
        }
        other => panic!("wrong kind: {other:?}"),
    }
}

#[test]
fn a_tagged_credential_keeps_its_tags_through_an_export_file_into_a_fresh_vault() {
    let mut source = Install::new();
    let tagged = VaultEntry::new(EntryKind::Password(Secret::new("tagged pw".to_owned())))
        .with_tags(["prod", "lab"])
        .expect("tags");
    source.vault.put_entry(&tagged).expect("put entry");
    let bar = bar("Ops", &format!("{{vault-user:{}}}\\r", tagged.id.0));
    source.save(&bar);
    let selection = Selection {
        button_bars: vec![bar.id],
        include_credentials: true,
        ..Selection::default()
    };
    let file = source.export(&selection);

    let mut target = Install::new();
    target.import(&file, &Resolutions::new()).expect("import");

    let imported = target
        .vault
        .get_entry(tagged.id)
        .expect("entry")
        .into_value();
    assert_eq!(imported.tags, tagged.tags);
    assert!(!imported.tags.is_empty());
}

#[test]
fn a_credential_keeps_its_host_and_custom_fields_through_an_export_file_into_a_fresh_vault() {
    let mut source = Install::new();
    let fields = [
        CustomField::new("port", "5432"),
        CustomField::new("notes", "a\nb"),
    ];
    let detailed = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())))
        .with_host("db.lab")
        .expect("host")
        .with_fields(&fields)
        .expect("fields");
    source.vault.put_entry(&detailed).expect("put entry");
    let bar = bar("Ops", &format!("{{vault-user:{}}}\\r", detailed.id.0));
    source.save(&bar);
    let selection = Selection {
        button_bars: vec![bar.id],
        include_credentials: true,
        ..Selection::default()
    };
    let file = source.export(&selection);

    let mut target = Install::new();
    target.import(&file, &Resolutions::new()).expect("import");

    let imported = target
        .vault
        .get_entry(detailed.id)
        .expect("entry")
        .into_value();
    assert_eq!(imported.host.as_deref(), Some("db.lab"));
    assert_eq!(imported.fields, fields);
}

#[test]
fn credentials_need_an_unlocked_vault_on_both_ends() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let selection = Selection {
        include_credentials: true,
        ..sample.selection()
    };
    assert!(matches!(
        Exporter::new(&source.stores).bundle(&selection),
        Err(ImportError::VaultRequired)
    ));

    let file = source.export(&selection);
    let mut target = Install::new();
    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    assert!(matches!(
        ImportPreview::new(bundle, &ImportTarget::new(&target.stores, &NoScriptEngine)),
        Err(ImportError::VaultRequired)
    ));
    target.vault.lock();
    assert!(matches!(
        target.preview(&file),
        Err(ImportError::VaultRequired)
    ));
}

#[test]
fn a_modified_ciphertext_or_header_fails_authentication_and_writes_nothing() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let file = source.export(&Selection {
        include_credentials: true,
        ..sample.selection()
    });
    // Ciphertext start, middle and tag, then in-bounds header fields: salt, nonce and a
    // KDF parameter. Only the AEAD (header as associated data) can catch the header edits.
    let offsets = [
        HEADER_LEN,
        HEADER_LEN + (file.len() - HEADER_LEN) / 2,
        file.len() - 1,
        SALT_AT,
        NONCE_AT + 23,
        T_COST_AT + 3,
    ];
    let mut target = Install::new();
    for offset in offsets {
        let mut tampered = file.clone();
        tampered[offset] ^= 0x02;
        assert!(
            matches!(
                target.import(&tampered, &Resolutions::new()),
                Err(ImportError::Decrypt)
            ),
            "byte {offset}"
        );
    }
    assert!(target.is_empty());
}

#[test]
fn a_wrong_passphrase_fails_like_tampering() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let file = source.export(&sample.selection());

    let result = NativeImporter::new(passphrase("not the passphrase")).parse(&file);

    assert!(matches!(result, Err(ImportError::Decrypt)));
}

#[test]
fn a_built_bundle_seals_on_its_own_and_only_the_passphrase_opens_it() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let bundle = Exporter::new(&source.stores)
        .with_vault(&source.vault)
        .bundle(&sample.selection())
        .expect("bundle");

    let file = bundle.seal(&passphrase(PASSPHRASE)).expect("seal");

    let parsed = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    assert_eq!(parsed.entities, bundle.entities);
    assert_eq!(parsed.credentials.len(), bundle.credentials.len());
    assert!(matches!(
        NativeImporter::new(passphrase("not the passphrase")).parse(&file),
        Err(ImportError::Decrypt)
    ));
}

#[test]
fn foreign_corrupt_and_future_files_are_rejected_before_any_key_derivation_or_write() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let file = source.export(&sample.selection());
    let mut target = Install::new();

    let mut future = file.clone();
    future[VERSION_AT..VERSION_AT + 2].copy_from_slice(&4u16.to_be_bytes());
    let mut foreign = file.clone();
    foreign[0] = b'X';
    type Expected = fn(&ImportError) -> bool;
    let cases: [(&str, Vec<u8>, Expected); 6] = [
        ("future version", future, |e| {
            matches!(e, ImportError::UnsupportedVersion(4))
        }),
        ("foreign magic", foreign, |e| {
            matches!(e, ImportError::NotAnExport)
        }),
        ("empty", Vec::new(), |e| {
            matches!(e, ImportError::NotAnExport)
        }),
        ("truncated header", file[..HEADER_LEN - 1].to_vec(), |e| {
            matches!(e, ImportError::Malformed(_))
        }),
        ("no ciphertext", file[..HEADER_LEN + 15].to_vec(), |e| {
            matches!(e, ImportError::Malformed(_))
        }),
        ("oversized", vec![0; MAX_FILE_LEN + 1], |e| {
            matches!(e, ImportError::TooLarge { .. })
        }),
    ];
    for (name, bytes, expected) in cases {
        let err = target.import(&bytes, &Resolutions::new()).expect_err(name);
        assert!(expected(&err), "{name}: {err:?}");
    }
    assert!(target.is_empty());
}

/// A header asking for 4 TiB of Argon2 memory, 11 passes or zero lanes is refused by the
/// pure header parser; deriving with the first would abort the process.
#[test]
fn hostile_kdf_parameters_are_rejected_before_deriving() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let file = source.export(&sample.selection());
    let fields: [(usize, u32); 3] = [(12, u32::MAX), (16, 11), (20, 0)];

    for (at, value) in fields {
        let mut hostile = file.clone();
        hostile[at..at + 4].copy_from_slice(&value.to_be_bytes());
        for result in [
            Envelope::parse(&hostile).map(|_| ()),
            NativeImporter::new(passphrase(PASSPHRASE))
                .parse(&hostile)
                .map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(ImportError::Malformed(reason)) if reason.contains("key derivation")),
                "field at {at}"
            );
        }
    }
}

#[test]
fn malformed_payloads_fail_closed_without_panicking() {
    let entities = |json: &str| {
        let mut payload = (json.len() as u32).to_be_bytes().to_vec();
        payload.extend_from_slice(json.as_bytes());
        payload
    };
    let empty_json = serde_json::to_string(&Entities::default()).expect("json");
    let with_count = |count: u32, tail: &[u8]| {
        let mut payload = entities(&empty_json);
        payload.extend_from_slice(&count.to_be_bytes());
        payload.extend_from_slice(tail);
        payload
    };
    let session = ssh_session("dup", FolderId::random());
    let duplicate = serde_json::to_string(&Entities {
        sessions: vec![session.clone(), session.clone()],
        ..Entities::default()
    })
    .expect("json");
    let mut old = folder("old", None);
    old.schema_version = 0;
    let old_schema = serde_json::to_string(&Entities {
        folders: vec![old],
        ..Entities::default()
    })
    .expect("json");
    let mut credential = Uuid::new_v4().as_bytes().to_vec();
    credential.push(9);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("length past the end", vec![0, 0, 1, 0, b'{']),
        ("not JSON", entities("{not json")),
        ("unknown field", entities(r#"{"folders":[],"extra":1}"#)),
        ("missing count", entities(&empty_json)),
        ("count too large", with_count(u32::MAX, &[])),
        ("count past the end", with_count(1, &[])),
        ("unknown credential kind", with_count(1, &credential)),
        ("trailing bytes", with_count(0, &[0])),
        ("duplicate ids", with_count_json(&duplicate)),
        ("old schema version", with_count_json(&old_schema)),
    ];
    for (name, payload) in cases {
        assert!(ImportBundle::from_payload(&payload).is_err(), "{name}");
    }
    assert!(ImportBundle::from_payload(&with_count(0, &[])).is_ok());

    fn with_count_json(json: &str) -> Vec<u8> {
        let mut payload = (json.len() as u32).to_be_bytes().to_vec();
        payload.extend_from_slice(json.as_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload
    }
}

/// Target already holds a changed copy of the root folder; returns the import file and that
/// copy.
fn conflicting_folder(source: &mut Install, target: &Install) -> (Sample, Vec<u8>, Folder) {
    let sample = Sample::seed(source);
    let file = source.export(&sample.selection());
    let existing = Folder {
        name: "Renamed locally".into(),
        ..sample.root.clone()
    };
    target.save(&existing);
    (sample, file, existing)
}

#[test]
fn a_conflict_without_a_resolution_aborts_before_writing() {
    let mut source = Install::new();
    let mut target = Install::new();
    let (sample, file, existing) = conflicting_folder(&mut source, &target);

    let preview = target.preview(&file).expect("preview");
    let conflicts: Vec<_> = preview.conflicts().map(|item| item.item).collect();
    assert_eq!(conflicts, vec![sample.root.item()]);

    let result = preview.apply(&Resolutions::new(), &mut target.target());

    assert!(matches!(result, Err(ImportError::Unresolved(item)) if item == sample.root.item()));
    assert_eq!(target.load(&sample.root), Some(existing));
    assert_eq!(target.count::<Folder>(), 1);
    assert_eq!(target.count::<Session>(), 0);
}

#[test]
fn an_import_is_refused_when_an_item_changed_since_the_preview() {
    let mut source = Install::new();
    let mut target = Install::new();
    let (sample, file, _) = conflicting_folder(&mut source, &target);
    let skip = Resolutions::all(ConflictResolution::Skip);
    let overwrite = Resolutions::all(ConflictResolution::Overwrite);
    let refused = |result: Result<ImportReport>, item: ItemRef| {
        assert!(
            matches!(result, Err(ImportError::Changed(changed)) if changed == item),
            "{result:?}"
        );
    };

    // Shown as kept, then deleted here
    let preview = target.preview(&file).expect("preview");
    target
        .stores
        .folders
        .delete(sample.root.id)
        .expect("delete");
    refused(
        preview.apply(&skip, &mut target.target()),
        sample.root.item(),
    );
    assert_eq!(target.count::<Folder>(), 0);
    assert_eq!(target.count::<Session>(), 0);

    // Shown as new, then made here
    let preview = target.preview(&file).expect("preview");
    let mut made = sample.root.clone();
    made.name = "made meanwhile".into();
    target.save(&made);
    refused(
        preview.apply(&overwrite, &mut target.target()),
        sample.root.item(),
    );
    assert_eq!(target.load(&sample.root), Some(made));
    assert_eq!(target.count::<Session>(), 0);

    // Shown as the same, then deleted here
    target.save(&sample.root);
    let preview = target.preview(&file).expect("preview");
    target
        .stores
        .folders
        .delete(sample.root.id)
        .expect("delete");
    refused(
        preview.apply(&skip, &mut target.target()),
        sample.root.item(),
    );
    assert_eq!(target.count::<Folder>(), 0);
}

#[test]
fn settings_that_changed_since_the_preview_refuse_only_an_import_that_applies_them() {
    let target = Install::new();
    let folder = SettingsFolder::new(&target._dir.path().join("config"))
        .with_locked(transitus_core::settings::LockedFields::default());
    let incoming = transitus_core::settings::UserSettings {
        tooltip_delay_ms: 2500,
        ..Default::default()
    };
    for apply in [true, false] {
        let bundle = ImportBundle {
            entities: Entities {
                settings: Some(PortableSettings::of(&incoming)),
                ..Entities::default()
            },
            ..ImportBundle::default()
        };
        let mut target = ImportTarget::new(&target.stores, &NoScriptEngine).with_settings(&folder);
        let mut preview = ImportPreview::new(bundle, &target).expect("preview");
        preview.apply_imported_settings(apply);
        // One more setting that the import would change
        folder
            .update(&mut |user| user.update_checks = !user.update_checks)
            .expect("changed here");

        let result = preview.apply(&Resolutions::new(), &mut target);

        assert_eq!(
            matches!(&result, Err(ImportError::Changed(item)) if item.kind == ItemKind::Settings),
            apply,
            "{result:?}"
        );
        assert_ne!(folder.current().expect("settings").tooltip_delay_ms, 2500);
    }
}

#[test]
fn skip_keeps_the_existing_item_and_imported_references_point_at_it() {
    let mut source = Install::new();
    let mut target = Install::new();
    let (sample, file, existing) = conflicting_folder(&mut source, &target);

    let report = target
        .import(&file, &Resolutions::all(ConflictResolution::Skip))
        .expect("import");

    assert_eq!(target.load(&sample.root), Some(existing));
    assert_eq!(target.load(&sample.child), Some(sample.child.clone()));
    assert_eq!(report.skipped, vec![sample.root.item()]);
}

#[test]
fn overwrite_replaces_the_existing_item() {
    let mut source = Install::new();
    let mut target = Install::new();
    let (sample, file, _) = conflicting_folder(&mut source, &target);
    let mut resolutions = Resolutions::new();
    resolutions.set(sample.root.item(), ConflictResolution::Overwrite);

    let report = target.import(&file, &resolutions).expect("import");

    assert_eq!(target.load(&sample.root), Some(sample.root.clone()));
    assert_eq!(report.overwritten, vec![sample.root.item()]);
}

#[test]
fn rename_imports_a_copy_and_repoints_the_imported_references() {
    let mut source = Install::new();
    let mut target = Install::new();
    let (sample, file, existing) = conflicting_folder(&mut source, &target);
    // A conflicting jump host too, so a session-to-session reference gets rewritten.
    let local_jump = Session {
        name: "local jump".into(),
        ..sample.jump.clone()
    };
    target.save(&local_jump);

    let report = target
        .import(&file, &Resolutions::all(ConflictResolution::Rename))
        .expect("import");

    assert_eq!(target.load(&sample.root), Some(existing));
    assert_eq!(target.load(&sample.jump), Some(local_jump));
    let new_id = |item: ItemRef| {
        report
            .renamed
            .iter()
            .find(|renamed| renamed.from == item)
            .map(|renamed| renamed.to.id)
            .expect("renamed")
    };
    let root_copy = target
        .stores
        .folders
        .load(FolderId(new_id(sample.root.item())))
        .expect("copy")
        .into_value();
    assert_eq!(
        root_copy.name,
        format!("{}{RENAMED_SUFFIX}", sample.root.name)
    );
    let child = target.load(&sample.child).expect("child");
    assert_eq!(child.parent, Some(root_copy.id));
    let web = target.load(&sample.web).expect("web");
    assert_eq!(
        web.protocol.proxy(),
        Some(&ProxyRef::Session(SessionId(new_id(sample.jump.item()))))
    );
}

#[test]
fn identical_items_are_skipped_without_a_resolution() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let file = source.export(&sample.selection());
    let mut target = Install::new();
    target
        .import(&file, &Resolutions::new())
        .expect("first import");

    let report = target
        .import(&file, &Resolutions::new())
        .expect("second import");

    assert!(report.added.is_empty());
    assert_eq!(report.skipped.len(), 10);
}

#[test]
fn credentials_can_be_overwritten_but_not_renamed() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let file = source.export(&Selection {
        include_credentials: true,
        ..sample.selection()
    });
    let mut target = Install::new();
    target
        .vault
        .put_entry(&VaultEntry {
            id: sample.session_credential,
            kind: EntryKind::Password(Secret::new("old".into())),
            label: None,
            username: None,
            tags: Vec::new(),
            host: None,
            fields: Vec::new(),
        })
        .expect("put");
    let credential = ItemRef {
        kind: ItemKind::Credential,
        id: sample.session_credential.0,
    };

    let renamed = target.import(&file, &Resolutions::all(ConflictResolution::Rename));
    assert!(matches!(renamed, Err(ImportError::CannotRename(item)) if item == credential));
    assert_eq!(password(&target.vault, sample.session_credential), "old");

    let mut resolutions = Resolutions::new();
    resolutions.set(credential, ConflictResolution::Overwrite);
    target.import(&file, &resolutions).expect("overwrite");
    assert_eq!(password(&target.vault, sample.session_credential), SENTINEL);
}

fn credential_item(id: CredentialRef) -> ItemRef {
    ItemRef {
        kind: ItemKind::Credential,
        id: id.0,
    }
}

fn status_of(preview: &ImportPreview, id: CredentialRef) -> ItemStatus {
    preview
        .items()
        .iter()
        .find(|item| item.item == credential_item(id))
        .expect("credential in preview")
        .status
}

fn entry_file(install: &Install, id: CredentialRef) -> std::path::PathBuf {
    install
        ._dir
        .path()
        .join("vault")
        .join("entries")
        .join(format!("{}.toml", id.0))
}

fn credential_bundle() -> (Sample, Vec<u8>) {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let file = source.export(&Selection {
        include_credentials: true,
        ..sample.selection()
    });
    (sample, file)
}

#[test]
fn an_unchanged_credential_is_identical_and_a_second_import_writes_nothing() {
    let (sample, file) = credential_bundle();
    let mut target = Install::new();
    target
        .import(&file, &Resolutions::new())
        .expect("first import");
    let files = [
        sample.session_credential,
        sample.proxy_credential,
        sample.bar_credential,
    ]
    .map(|id| std::fs::read(entry_file(&target, id)).expect("entry file"));

    let preview = target.preview(&file).expect("preview");
    for id in [
        sample.session_credential,
        sample.proxy_credential,
        sample.bar_credential,
    ] {
        assert_eq!(status_of(&preview, id), ItemStatus::Identical);
    }
    assert_eq!(preview.conflicts().count(), 0);
    let report = target.import(&file, &Resolutions::new()).expect("second");

    assert!(report.added.is_empty() && report.overwritten.is_empty());
    assert!(
        report
            .skipped
            .contains(&credential_item(sample.session_credential))
    );
    let after = [
        sample.session_credential,
        sample.proxy_credential,
        sample.bar_credential,
    ]
    .map(|id| std::fs::read(entry_file(&target, id)).expect("entry file"));
    assert_eq!(files, after, "an encrypted entry was rewritten");
}

#[test]
fn a_credential_with_other_content_is_a_conflict() {
    let (sample, file) = credential_bundle();
    let mut target = Install::new();
    target
        .import(&file, &Resolutions::new())
        .expect("first import");
    let put = |target: &mut Install, id, kind| {
        target
            .vault
            .put_entry(&VaultEntry {
                id,
                kind,
                label: None,
                username: None,
                tags: Vec::new(),
                host: None,
                fields: Vec::new(),
            })
            .expect("put");
    };
    // Equal length and a one byte difference, a longer value, another kind, and an SSH key
    // whose passphrase or key bytes differ or is missing.
    let mut same_length = SENTINEL.to_owned();
    same_length.replace_range(..1, "X");
    put(
        &mut target,
        sample.session_credential,
        EntryKind::Password(Secret::new(same_length)),
    );
    put(
        &mut target,
        sample.bar_credential,
        EntryKind::Password(Secret::new("bar secret!".into())),
    );
    let ssh = |key: Vec<u8>, phrase: Option<&str>| EntryKind::SshKey {
        private_key: Secret::new(key),
        passphrase: phrase.map(|phrase| Secret::new(phrase.into())),
    };

    let status = |target: &mut Install| {
        let preview = target.preview(&file).expect("preview");
        (
            status_of(&preview, sample.session_credential),
            status_of(&preview, sample.bar_credential),
            status_of(&preview, sample.proxy_credential),
        )
    };
    assert_eq!(
        status(&mut target),
        (
            ItemStatus::Conflict,
            ItemStatus::Conflict,
            ItemStatus::Identical
        )
    );
    for kind in [
        ssh(vec![0, 1, 2, 255], Some("other phrase")),
        ssh(vec![0, 1, 2, 255], None),
        ssh(vec![0, 1, 2, 254], Some("key phrase")),
        ssh(vec![0, 1, 2], Some("key phrase")),
        EntryKind::Password(Secret::new("key phrase".into())),
        EntryKind::KeyFileRef("/home/me/.ssh/id".into()),
    ] {
        put(&mut target, sample.proxy_credential, kind);
        assert_eq!(status(&mut target).2, ItemStatus::Conflict);
    }
    put(
        &mut target,
        sample.proxy_credential,
        ssh(vec![0, 1, 2, 255], Some("key phrase")),
    );
    assert_eq!(status(&mut target).2, ItemStatus::Identical);

    let result = target.import(&file, &Resolutions::new());
    assert!(
        matches!(result, Err(ImportError::Unresolved(_))),
        "{result:?}"
    );
}

#[test]
fn a_key_file_reference_is_identical_only_for_the_same_path() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let entry = |path: &str| VaultEntry {
        id: sample.session_credential,
        kind: EntryKind::KeyFileRef(path.into()),
        label: None,
        username: None,
        tags: Vec::new(),
        host: None,
        fields: Vec::new(),
    };
    source.vault.put_entry(&entry("/keys/a")).expect("put");
    let file = source.export(&Selection {
        include_credentials: true,
        ..sample.selection()
    });
    let mut target = Install::new();
    target.vault.put_entry(&entry("/keys/a")).expect("put");
    let preview = target.preview(&file).expect("preview");
    assert_eq!(
        status_of(&preview, sample.session_credential),
        ItemStatus::Identical
    );

    target.vault.put_entry(&entry("/keys/b")).expect("put");
    let preview = target.preview(&file).expect("preview");
    assert_eq!(
        status_of(&preview, sample.session_credential),
        ItemStatus::Conflict
    );
}

#[test]
fn an_unreadable_existing_credential_is_a_conflict() {
    let (sample, file) = credential_bundle();
    let mut target = Install::new();
    target
        .import(&file, &Resolutions::new())
        .expect("first import");
    std::fs::write(
        entry_file(&target, sample.session_credential),
        b"not toml {",
    )
    .expect("corrupt");

    let preview = target.preview(&file).expect("preview");

    assert_eq!(
        status_of(&preview, sample.session_credential),
        ItemStatus::Conflict
    );
    assert_eq!(
        status_of(&preview, sample.proxy_credential),
        ItemStatus::Identical
    );
}

/// A directory squatting on one session's file name makes that write fail after every
/// credential, profile, folder and bar was written; all of them must be rolled back.
#[test]
fn a_failed_write_rolls_back_every_earlier_write() {
    let mut source = Install::new();
    let mut target = Install::new();
    let (sample, _, existing) = conflicting_folder(&mut source, &target);
    let file = source.export(&Selection {
        include_credentials: true,
        ..sample.selection()
    });
    let blocker = target
        .stores
        .sessions
        .dir()
        .join(format!("{}.toml", sample.web.id.0));
    std::fs::create_dir(&blocker).expect("blocker");

    let result = target.import(&file, &Resolutions::all(ConflictResolution::Overwrite));

    assert!(matches!(result, Err(ImportError::Aborted(_))), "{result:?}");
    std::fs::remove_dir(&blocker).expect("remove blocker");
    assert_eq!(target.load(&sample.root), Some(existing));
    assert_eq!(target.count::<Folder>(), 1);
    assert_eq!(target.count::<Session>(), 0);
    assert_eq!(target.count::<ColorProfile>(), 0);
    assert_eq!(target.count::<ButtonBar>(), 0);
    assert_eq!(target.count::<SshConfigProfile>(), 0);
    assert!(target.vault.list_entries().expect("entries").is_empty());
}

#[test]
fn a_button_running_an_unregistered_script_hook_is_rejected() {
    let mut install = Install::new();
    let mut hooked = bar("Scripts", "x");
    hooked.buttons[0].action = ButtonAction::RunScriptHook(ScriptHookId("deploy".into()));
    let bundle = ImportBundle {
        entities: Entities {
            button_bars: vec![hooked],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };

    let result = ImportPreview::new(bundle, &install.target());

    assert!(matches!(result, Err(ImportError::UnknownHook { .. })));
}

#[test]
fn secrets_never_reach_debug_output_or_errors() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let bundle = Exporter::new(&source.stores)
        .with_vault(&source.vault)
        .bundle(&Selection {
            include_credentials: true,
            ..sample.selection()
        })
        .expect("bundle");
    assert!(!format!("{bundle:?}").contains(SENTINEL));

    let file = source.export(&sample.selection());
    let err = NativeImporter::new(passphrase(SENTINEL))
        .parse(&file)
        .expect_err("wrong passphrase");
    assert!(!format!("{err} {err:?}").contains(SENTINEL));
}

#[test]
fn credential_previews_name_a_credential_by_its_label_or_else_its_kind() {
    let (sample, file) = credential_bundle();
    let mut target = Install::new();

    let preview = target.preview(&file).expect("preview");

    let name_of = |id| {
        preview
            .items()
            .iter()
            .find(|item| item.item == credential_item(id))
            .expect("credential in preview")
            .name
            .clone()
    };
    assert_eq!(name_of(sample.session_credential), SESSION_LABEL);
    assert_eq!(name_of(sample.proxy_credential), "SSH key");
    assert_eq!(name_of(sample.bar_credential), "password");
}

/// A native payload as builds without labels wrote it, from the documented layout: no label
/// section after the password credentials.
fn payload_without_labels(passwords: &[(Uuid, &str)]) -> Vec<u8> {
    let json = serde_json::to_string(&Entities::default()).expect("json");
    let mut payload = (json.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(json.as_bytes());
    payload.extend_from_slice(&(passwords.len() as u32).to_be_bytes());
    for (id, password) in passwords {
        payload.extend_from_slice(id.as_bytes());
        payload.push(1);
        payload.extend_from_slice(&(password.len() as u32).to_be_bytes());
        payload.extend_from_slice(password.as_bytes());
    }
    payload
}

#[test]
fn a_payload_without_labels_imports_unlabelled_and_unlabelled_credentials_write_the_same_bytes() {
    let ids = [Uuid::new_v4(), Uuid::new_v4()];
    let old = payload_without_labels(&[(ids[0], "first"), (ids[1], "second")]);

    let bundle = ImportBundle::from_payload(&old).expect("an old payload imports");

    assert_eq!(bundle.credentials.len(), 2);
    assert!(bundle.credentials.iter().all(|entry| entry.label.is_none()));
    assert_eq!(bundle.to_payload().expect("encode").as_slice(), old);
}

#[test]
fn labels_round_trip_through_the_payload() {
    let labelled = |secret: &str, label: Option<&str>| {
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(secret.into())));
        match label {
            Some(label) => entry.with_label(label).expect("label"),
            None => entry,
        }
    };
    let bundle = ImportBundle {
        credentials: vec![
            labelled("a", Some("prod bastion key")),
            labelled("b", None),
            labelled("c", Some("é".repeat(128).as_str())),
        ],
        ..ImportBundle::default()
    };
    let payload = bundle.to_payload().expect("encode");
    assert!(
        payload.len()
            > ImportBundle {
                credentials: vec![
                    labelled("a", None),
                    labelled("b", None),
                    labelled("c", None)
                ],
                ..ImportBundle::default()
            }
            .to_payload()
            .expect("encode")
            .len()
    );

    let decoded = ImportBundle::from_payload(&payload).expect("decode");

    let labels = |bundle: &ImportBundle| {
        bundle
            .credentials
            .iter()
            .map(|entry| entry.label.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(labels(&decoded), labels(&bundle));
    assert_eq!(
        decoded.credentials.iter().map(|e| e.id).collect::<Vec<_>>(),
        bundle.credentials.iter().map(|e| e.id).collect::<Vec<_>>()
    );
}

#[test]
fn malformed_label_sections_fail_closed() {
    let id = Uuid::new_v4();
    let with_section = |section: &[u8]| {
        let mut payload = payload_without_labels(&[(id, "pw")]);
        payload.extend_from_slice(section);
        payload
    };
    let prefixed = |label: &[u8]| {
        let mut section = vec![1];
        section.extend_from_slice(&(label.len() as u32).to_be_bytes());
        section.extend_from_slice(label);
        section
    };
    let mut trailing = prefixed(b"ok");
    trailing.push(0);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("missing label", vec![1]),
        ("unknown flag", vec![2]),
        ("label past the end", vec![1, 0, 0, 0, 5, b'a']),
        ("empty label", prefixed(b"")),
        ("control character", prefixed(b"a\nb")),
        ("not UTF-8", prefixed(&[0xff, 0xfe])),
        ("too long", prefixed("x".repeat(129).as_bytes())),
        ("bytes after the section", trailing),
    ];
    for (name, section) in cases {
        assert!(
            ImportBundle::from_payload(&with_section(&section)).is_err(),
            "{name}"
        );
    }
    let ok = ImportBundle::from_payload(&with_section(&prefixed(b"  ok  "))).expect("valid");
    assert_eq!(ok.credentials[0].label.as_deref(), Some("ok"));
    let none = ImportBundle::from_payload(&with_section(&[0])).expect("no label");
    assert_eq!(none.credentials[0].label, None);

    // A section needs credentials to belong to.
    let mut empty = payload_without_labels(&[]);
    empty.push(0);
    assert!(ImportBundle::from_payload(&empty).is_err());
}

/// A presence byte and, when present, the u32-prefixed text: one credential's slot in a
/// label or username section.
fn text_slot(text: Option<&[u8]>) -> Vec<u8> {
    match text {
        None => vec![0],
        Some(text) => {
            let mut slot = vec![1];
            slot.extend_from_slice(&(text.len() as u32).to_be_bytes());
            slot.extend_from_slice(text);
            slot
        }
    }
}

fn credential(secret: &str, label: Option<&str>, username: Option<&str>) -> VaultEntry {
    let mut entry = VaultEntry::new(EntryKind::Password(Secret::new(secret.into())));
    if let Some(label) = label {
        entry = entry.with_label(label).expect("label");
    }
    if let Some(username) = username {
        entry = entry.with_username(username).expect("username");
    }
    entry
}

fn usernames(bundle: &ImportBundle) -> Vec<Option<String>> {
    bundle
        .credentials
        .iter()
        .map(|entry| {
            entry
                .username
                .as_ref()
                .map(|username| username.expose_secret().clone())
        })
        .collect()
}

/// Without usernames the payload is exactly the label-era layout: credentials, then the
/// label section only when some credential has a label.
#[test]
fn a_payload_without_usernames_keeps_the_label_era_bytes() {
    let entries = [
        credential("a", Some("named"), None),
        credential("b", None, None),
    ];
    let mut expected = payload_without_labels(&[(entries[0].id.0, "a"), (entries[1].id.0, "b")]);
    expected.extend(text_slot(Some(b"named")));
    expected.extend(text_slot(None));
    let bundle = ImportBundle {
        credentials: entries.into(),
        ..ImportBundle::default()
    };

    assert_eq!(bundle.to_payload().expect("encode").as_slice(), expected);
    assert_eq!(
        usernames(&ImportBundle::from_payload(&expected).expect("decode")),
        [None, None]
    );
}

#[test]
fn usernames_round_trip_through_the_payload() {
    for credentials in [
        vec![
            credential("a", Some("both"), Some("alice")),
            credential("b", None, Some("bob@corp")),
            credential("c", Some("label only"), None),
            credential("d", None, None),
        ],
        vec![credential("e", None, Some(&"é".repeat(256)))],
    ] {
        let bundle = ImportBundle {
            credentials,
            ..ImportBundle::default()
        };
        let decoded =
            ImportBundle::from_payload(&bundle.to_payload().expect("encode")).expect("decode");

        assert_eq!(usernames(&decoded), usernames(&bundle));
        let labels = |bundle: &ImportBundle| {
            bundle
                .credentials
                .iter()
                .map(|entry| (entry.id, entry.label.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(labels(&decoded), labels(&bundle));
    }
}

/// Usernames without labels: the label section is all zero presence bytes, then the
/// username section follows.
#[test]
fn a_username_section_after_an_empty_label_section_reads_back() {
    let ids = [Uuid::new_v4(), Uuid::new_v4()];
    let mut payload = payload_without_labels(&[(ids[0], "a"), (ids[1], "b")]);
    payload.extend([text_slot(None), text_slot(None)].concat());
    payload.extend([text_slot(None), text_slot(Some(b"  alice  "))].concat());

    let bundle = ImportBundle::from_payload(&payload).expect("decode");

    assert!(bundle.credentials.iter().all(|entry| entry.label.is_none()));
    assert_eq!(usernames(&bundle), [None, Some("alice".to_owned())]);
}

#[test]
fn malformed_username_sections_fail_closed() {
    let id = Uuid::new_v4();
    let with_section = |section: &[u8]| {
        let mut payload = payload_without_labels(&[(id, "pw")]);
        payload.extend(text_slot(None));
        payload.extend_from_slice(section);
        payload
    };
    let mut trailing = text_slot(Some(b"ok"));
    trailing.push(0);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("missing username", vec![1]),
        ("unknown flag", vec![2]),
        ("username past the end", vec![1, 0, 0, 0, 5, b'a']),
        ("empty username", text_slot(Some(b""))),
        ("control character", text_slot(Some(b"a\nb"))),
        ("not UTF-8", text_slot(Some(&[0xff, 0xfe]))),
        ("too long", text_slot(Some("x".repeat(257).as_bytes()))),
        ("no username in the section", text_slot(None)),
        ("bytes after the section", trailing),
    ];
    for (name, section) in cases {
        assert!(
            matches!(
                ImportBundle::from_payload(&with_section(&section)),
                Err(ImportError::Malformed(_))
            ),
            "{name}"
        );
    }
    let ok = ImportBundle::from_payload(&with_section(&text_slot(Some(b"ok")))).expect("valid");
    assert_eq!(usernames(&ok), [Some("ok".to_owned())]);
}

fn tags_of(bundle: &ImportBundle) -> Vec<Vec<String>> {
    bundle
        .credentials
        .iter()
        .map(|entry| entry.tags.clone())
        .collect()
}

#[test]
fn credential_tags_round_trip_through_the_payload() {
    for credentials in [
        vec![
            credential("a", Some("both"), Some("alice"))
                .with_tags(["lab", "prod"])
                .expect("tags"),
            credential("b", None, None),
        ],
        vec![
            credential("c", None, None),
            credential("d", None, None)
                .with_tags(["edge"])
                .expect("tags"),
        ],
    ] {
        let bundle = ImportBundle {
            credentials,
            ..ImportBundle::default()
        };
        let decoded =
            ImportBundle::from_payload(&bundle.to_payload().expect("encode")).expect("decode");

        assert_eq!(tags_of(&decoded), tags_of(&bundle));
        assert_eq!(usernames(&decoded), usernames(&bundle));
        assert!(tags_of(&decoded).iter().any(|tags| !tags.is_empty()));
    }
}

/// A file from a build without tags has no tags section, and credentials without tags write
/// no section either, so both stay byte for byte what such a build reads and writes.
#[test]
fn a_payload_without_tags_imports_untagged_and_writes_no_tags_section() {
    let entries = [
        credential("a", Some("named"), Some("alice")),
        credential("b", None, None),
    ];
    let bundle = ImportBundle {
        credentials: entries.into(),
        ..ImportBundle::default()
    };
    let payload = bundle.to_payload().expect("encode");

    let decoded = ImportBundle::from_payload(&payload).expect("decode");

    assert_eq!(tags_of(&decoded), [Vec::<String>::new(), Vec::new()]);
    assert_eq!(decoded.to_payload().expect("encode").as_slice(), &*payload);
}

#[test]
fn malformed_tags_sections_fail_closed() {
    let id = Uuid::new_v4();
    let with_section = |section: &[u8]| {
        let mut payload = payload_without_labels(&[(id, "pw")]);
        payload.extend(text_slot(None));
        payload.extend(text_slot(None));
        payload.extend_from_slice(section);
        payload
    };
    let tag = |tag: &[u8]| {
        let mut bytes = vec![1];
        bytes.extend_from_slice(&(tag.len() as u32).to_be_bytes());
        bytes.extend_from_slice(tag);
        bytes
    };
    let mut trailing = tag(b"ok");
    trailing.push(0);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("tag past the end", vec![1, 0, 0, 0, 5, b'a']),
        ("empty tag", tag(b"")),
        ("control character", tag(b"a\nb")),
        ("not UTF-8", tag(&[0xff, 0xfe])),
        ("too long", tag("x".repeat(257).as_bytes())),
        ("no tag in the section", vec![0]),
        ("bytes after the section", trailing),
    ];
    for (name, section) in cases {
        assert!(
            matches!(
                ImportBundle::from_payload(&with_section(&section)),
                Err(ImportError::Malformed(_))
            ),
            "{name}"
        );
    }
    let ok = ImportBundle::from_payload(&with_section(&tag(b"ok"))).expect("valid");
    assert_eq!(tags_of(&ok), [vec!["ok".to_owned()]]);
}

fn details_of(bundle: &ImportBundle) -> Vec<(Option<String>, Vec<CustomField>)> {
    bundle
        .credentials
        .iter()
        .map(|entry| (entry.host.clone(), entry.fields.clone()))
        .collect()
}

/// One credential's slot in the details section, from the documented layout.
fn details_slot(host: Option<&[u8]>, fields: &[(&str, &str)]) -> Vec<u8> {
    let mut slot = text_slot(host);
    slot.push(fields.len() as u8);
    for (name, value) in fields {
        for text in [name, value] {
            slot.extend_from_slice(&(text.len() as u32).to_be_bytes());
            slot.extend_from_slice(text.as_bytes());
        }
    }
    slot
}

/// With tags and no host or fields the payload is exactly the tags-era layout: no details
/// section follows the tags.
#[test]
fn a_payload_without_hosts_or_fields_keeps_the_tags_era_bytes() {
    let entries = [
        credential("a", Some("named"), None)
            .with_tags(["lab"])
            .expect("tags"),
        credential("b", None, None),
    ];
    let mut expected = payload_without_labels(&[(entries[0].id.0, "a"), (entries[1].id.0, "b")]);
    expected.extend(text_slot(Some(b"named")));
    expected.extend(text_slot(None));
    expected.extend(text_slot(None));
    expected.extend(text_slot(None));
    expected.push(1);
    expected.extend_from_slice(&3u32.to_be_bytes());
    expected.extend_from_slice(b"lab");
    expected.push(0);
    let bundle = ImportBundle {
        credentials: entries.into(),
        ..ImportBundle::default()
    };

    assert_eq!(bundle.to_payload().expect("encode").as_slice(), expected);
    let decoded = ImportBundle::from_payload(&expected).expect("decode");
    assert_eq!(
        details_of(&decoded),
        [(None, Vec::new()), (None, Vec::new())]
    );
}

/// A host alone forces the label, username and tags sections, all empty, in front of the
/// details section.
#[test]
fn a_host_alone_writes_empty_sections_before_the_details_section() {
    let entries = [
        credential("a", None, None)
            .with_host(" db.lab ")
            .expect("host"),
        credential("b", None, None),
    ];
    let mut expected = payload_without_labels(&[(entries[0].id.0, "a"), (entries[1].id.0, "b")]);
    expected.extend([0, 0, 0, 0, 0, 0]);
    expected.extend(details_slot(Some(b"db.lab"), &[]));
    expected.extend(details_slot(None, &[]));
    let bundle = ImportBundle {
        credentials: entries.into(),
        ..ImportBundle::default()
    };

    assert_eq!(bundle.to_payload().expect("encode").as_slice(), expected);
    let decoded = ImportBundle::from_payload(&expected).expect("decode");
    assert_eq!(
        details_of(&decoded),
        [(Some("db.lab".to_owned()), Vec::new()), (None, Vec::new())]
    );
}

#[test]
fn hosts_and_custom_fields_round_trip_through_the_payload_and_the_file() {
    let fields = vec![
        CustomField::new("port", "5432"),
        CustomField::new("Notes", ""),
    ];
    let mut bundle = ImportBundle {
        credentials: vec![
            credential("a", Some("both"), Some("alice"))
                .with_tags(["lab"])
                .expect("tags")
                .with_fields(&fields)
                .expect("fields"),
            credential("b", None, None)
                .with_host("db.lab")
                .expect("host"),
            credential("c", None, None),
        ],
        ..ImportBundle::default()
    };
    let link = LinkEntry::new(ExternalLink {
        source: SourceId(Uuid::new_v4()),
        item: Uuid::new_v4(),
        expects: ExternalKind::Password,
    })
    .with_host("link.lab")
    .expect("host")
    .with_fields(&fields)
    .expect("fields");
    bundle.entities.links.push(PortableLink { entry: link });

    let decoded =
        ImportBundle::from_payload(&bundle.to_payload().expect("encode")).expect("decode");
    assert_eq!(details_of(&decoded), details_of(&bundle));
    assert_eq!(tags_of(&decoded), tags_of(&bundle));
    assert_eq!(usernames(&decoded), usernames(&bundle));
    assert_eq!(decoded.entities.links, bundle.entities.links);

    let file = bundle.seal_with(&passphrase("pw"), FAST).expect("seal");
    let payload = Envelope::parse(&file)
        .expect("parse")
        .open(&passphrase("pw"))
        .expect("open");
    let opened = ImportBundle::from_payload(&payload).expect("decode");
    assert_eq!(details_of(&opened), details_of(&bundle));
    assert_eq!(opened.entities.links, bundle.entities.links);
}

#[test]
fn malformed_details_sections_fail_closed() {
    let id = Uuid::new_v4();
    let with_section = |section: &[u8]| {
        let mut payload = payload_without_labels(&[(id, "pw")]);
        payload.extend([0, 0, 0]);
        payload.extend_from_slice(section);
        payload
    };
    let long = "x".repeat(EntryHost::MAX_CHARS + 1);
    let mut trailing = details_slot(Some(b"ok"), &[]);
    trailing.push(0);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("host past the end", vec![1, 0, 0, 0, 5, b'a']),
        ("bad host flag", vec![2, 0]),
        ("empty host", details_slot(Some(b" "), &[])),
        ("host too long", details_slot(Some(long.as_bytes()), &[])),
        ("host not UTF-8", details_slot(Some(&[0xff]), &[])),
        ("missing field count", vec![0]),
        ("field past the end", vec![0, 1, 0, 0, 0, 1]),
        ("empty name", details_slot(None, &[("", "v")])),
        (
            "name used twice",
            details_slot(None, &[("a", "1"), ("A", "2")]),
        ),
        ("value with escape", details_slot(None, &[("a", "\x1b[2J")])),
        ("no details in the section", details_slot(None, &[])),
        ("bytes after the section", trailing),
    ];
    for (name, section) in cases {
        assert!(
            matches!(
                ImportBundle::from_payload(&with_section(&section)),
                Err(ImportError::Malformed(_))
            ),
            "{name}"
        );
    }
    let ok = ImportBundle::from_payload(&with_section(&details_slot(None, &[("a", "1")])))
        .expect("valid");
    assert_eq!(details_of(&ok), [(None, vec![CustomField::new("a", "1")])]);
}

#[test]
fn empty_passphrases_are_refused() {
    assert!(matches!(
        Passphrase::new(Secret::new(String::new())),
        Err(ImportError::EmptyPassphrase)
    ));
}

#[test]
fn export_passphrases_with_credentials_need_the_minimum_length() {
    let short = || Secret::new("a".repeat(MIN_CREDENTIAL_PASSPHRASE_CHARS - 1));
    assert!(matches!(
        Passphrase::new_for_export(short(), true),
        Err(ImportError::PassphraseTooShort {
            min: MIN_CREDENTIAL_PASSPHRASE_CHARS
        })
    ));
    assert!(Passphrase::new_for_export(short(), false).is_ok());
    let long = Secret::new("a".repeat(MIN_CREDENTIAL_PASSPHRASE_CHARS));
    assert!(Passphrase::new_for_export(long, true).is_ok());
    assert!(matches!(
        Passphrase::new_for_export(Secret::new(String::new()), true),
        Err(ImportError::EmptyPassphrase)
    ));
}

#[test]
fn a_file_sealed_under_a_short_passphrase_still_decrypts() {
    let file = ImportBundle::default()
        .seal(&passphrase("short"))
        .expect("seal");
    NativeImporter::new(passphrase("short"))
        .parse(&file)
        .expect("decrypts");
}

#[test]
fn exports_use_the_vault_recommended_kdf_parameters() {
    let install = Install::new();
    assert_eq!(Exporter::new(&install.stores).kdf, KdfParams::RECOMMENDED);
}

#[test]
fn a_missing_selected_item_fails_the_export() {
    let install = Install::new();
    let selection = Selection {
        sessions: vec![SessionId::random()],
        ..Selection::default()
    };

    assert!(matches!(
        Exporter::new(&install.stores).bundle(&selection),
        Err(ImportError::Load(_))
    ));
}

#[test]
fn credential_references_to_left_out_credentials_are_cleared_and_listed() {
    let (left_out, kept) = (CredentialRef::random(), CredentialRef::random());
    let (proxied, other) = (CredentialRef::random(), CredentialRef::random());
    let mut direct = ssh_session("direct", None);
    ssh_config(&mut direct).credential = Some(left_out.into());
    let mut behind = ssh_session("behind", None);
    ssh_config(&mut behind).proxy =
        Some(ProxyRef::socks("proxy.example", 1080, Some(proxied)).into());
    let mut both = ssh_session("both", None);
    ssh_config(&mut both).credential = Some(other.into());
    ssh_config(&mut both).proxy =
        Some(ProxyRef::http("proxy.example", 8080, Some(left_out)).into());
    let mut existing = ssh_session("existing", None);
    ssh_config(&mut existing).credential = Some(kept.into());
    let mut bundle = ImportBundle {
        entities: Entities {
            sessions: vec![direct, behind, both, existing],
            button_bars: vec![bar("Ops", &format!("login {{vault:{}}}\r", left_out.0))],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };

    let ids = HashSet::from([left_out, proxied, other]);
    let unmapped = bundle.without_credential_refs(&ids);

    let sessions = &bundle.entities.sessions;
    for session in &sessions[..3] {
        assert_eq!(session.protocol.credential(), None, "{}", session.name);
        assert!(matches!(
            session.protocol.proxy(),
            None | Some(
                ProxyRef::Http {
                    credential: None,
                    ..
                } | ProxyRef::Socks {
                    credential: None,
                    ..
                }
            )
        ));
    }
    assert_eq!(sessions[3].protocol.credential(), Some(kept));
    // A cleared session credential is "none", so nothing inherited takes its place.
    for session in [&sessions[0], &sessions[2]] {
        assert_eq!(
            session.protocol.credential_unit(),
            &Some(transitus_core::model::CredentialChoice::None)
        );
    }
    assert_eq!(sessions[1].protocol.credential_unit(), &None);
    let listed: Vec<(&str, &str)> = unmapped
        .iter()
        .map(|field| (field.item.as_str(), field.field.as_str()))
        .collect();
    assert_eq!(
        listed,
        [
            ("direct", "credential"),
            ("behind", "credential"),
            ("both", "credential"),
            ("both", "credential"),
            ("Ops: Send", "credential"),
        ]
    );
    assert!(
        bundle.entities.button_bars[0].buttons[0].action
            == bar("Ops", &format!("login {{vault:{}}}\r", left_out.0)).buttons[0].action,
        "button strings stay as they are"
    );
}

#[test]
fn built_in_highlight_profiles_are_never_exported() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);
    let everything = Selection::everything(&source.stores).expect("everything");
    let builtin = transitus_core::profiles::builtin::all()[0].profile.id;

    let bundle = Exporter::new(&source.stores)
        .bundle(&everything)
        .expect("bundle");
    let ids: Vec<_> = bundle
        .entities
        .highlight_profiles
        .iter()
        .map(|profile| profile.id)
        .collect();
    assert_eq!(ids, vec![sample.highlight.id]);

    let asked = Selection {
        highlight_profiles: vec![builtin],
        ..Selection::default()
    };
    assert!(Exporter::new(&source.stores).bundle(&asked).is_err());
}

#[test]
fn a_bundle_holding_a_built_in_highlight_id_is_refused_but_another_id_passes() {
    let mut shadow = transitus_core::profiles::builtin::all()[0].profile.clone();
    shadow.name = "Shadow".to_owned();
    let bundle = |profile: HighlightProfile| ImportBundle {
        entities: Entities {
            highlight_profiles: vec![profile],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };

    let refused = bundle(shadow.clone()).validate().expect_err("built-in id");
    assert!(
        matches!(&refused, ImportError::Invalid(text) if text.contains("Shadow") && text.contains("built-in")),
        "{refused}"
    );

    shadow.id = HighlightProfileId::random();
    bundle(shadow).validate().expect("an unrelated id passes");
}

/// A schema 1 build exported this session JSON for an SSH session; a bundle that holds it still
/// imports, as schema 2 with every value it stores kept on the session.
#[test]
fn a_session_an_older_build_exported_imports_with_its_values() {
    let id = SessionId::random();
    let json = format!(
        r#"{{"folders":[],"sessions":[{{"id":"{}","name":"old","tags":[],"protocol":{{"protocol":"Ssh","host":"old.example","port":22,"auth_method":"PublicKey","algorithm_profile":null,"credential":null,"proxy":null,"transfer_mode":"Sftp"}},"schema_version":1,"terminal":{{"color_profile":null,"highlight_profile":null,"keepalive_profile":null,"logging":"inherit"}}}}],"color_profiles":[],"highlight_profiles":[],"keepalive_profiles":[],"ssh_config_profiles":[],"button_bars":[]}}"#,
        id.0
    );
    let mut payload = (json.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(json.as_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());

    let bundle = ImportBundle::from_payload(&payload).expect("an older bundle reads");
    let [session] = bundle.entities.sessions.as_slice() else {
        panic!("one session");
    };
    assert_eq!(session.schema_version, Session::SCHEMA_VERSION);
    let ssh = session.protocol.ssh().expect("ssh");
    assert_eq!(
        (ssh.port, ssh.auth_method.clone(), ssh.transfer_mode),
        (
            Some(22),
            Some(SshAuthMethod::PublicKey),
            Some(TransferMode::Sftp)
        )
    );

    let file = bundle.seal(&passphrase(PASSPHRASE)).expect("seal");
    let mut target = Install::new();
    target.import(&file, &Resolutions::new()).expect("import");
    assert_eq!(target.load(session).as_ref(), Some(session));

    let mut unknown = session.clone();
    unknown.schema_version = 0;
    let json = serde_json::to_string(&Entities {
        sessions: vec![unknown],
        ..Entities::default()
    })
    .expect("json");
    let mut payload = (json.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(json.as_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        ImportBundle::from_payload(&payload),
        Err(ImportError::SchemaVersion { found: 0, .. })
    ));
}

#[test]
fn importing_a_securecrt_folder_twice_adds_nothing() {
    let source = tempfile::tempdir().expect("tempdir");
    let lab = source.path().join("Sessions").join("Lab");
    std::fs::create_dir_all(&lab).expect("dirs");
    std::fs::write(
        lab.join("edge.ini"),
        "S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=edge.test\nS:\"Identity Filename V2\"=/keys/id\n",
    )
    .expect("write");
    let read = || {
        SecureCrtImporter::new()
            .import_dir(source.path())
            .expect("the tree imports")
    };
    let mut install = Install::new();
    let preview = ImportPreview::new(read(), &install.target()).expect("preview");
    preview
        .apply(&Resolutions::new(), &mut install.target())
        .expect("apply");

    let again = ImportPreview::new(read(), &install.target()).expect("preview");

    assert_eq!(again.items().len(), 4, "two folders, a session and its key");
    assert!(
        again
            .items()
            .iter()
            .all(|item| item.status == ItemStatus::Identical),
        "{:?}",
        again.items()
    );
}

mod allowed_scripts;
mod external;
mod fuzz_seeds;
mod key_mapping;
mod local_shell;
mod network_paths;
mod portable;
mod protocol_profiles;
mod risks;
mod scripts;

#[test]
fn bounded_file_reads_up_to_the_limit_and_refuses_more() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("data");
    std::fs::write(&path, [7u8; 4]).unwrap();
    assert_eq!(BoundedFile::read(&path, 4).unwrap(), [7u8; 4]);
    assert!(matches!(
        BoundedFile::read(&path, 3),
        Err(ImportError::TooLarge { limit: 3 })
    ));
    assert!(matches!(
        BoundedFile::read(&dir.path().join("missing"), 4),
        Err(ImportError::Io(_))
    ));
}
