//! The fake profile a screenshot run shows: fictional `*.example.test` hosts, placeholder
//! credentials and terminal text, all built from `transitus-core` and `transitus-vault` types so
//! it follows their formats. Nothing here is a real host, user or secret.

use std::path::Path;

use transitus_core::logging::Secret;
use transitus_core::model::{
    Folder, FolderId, ProtocolConfig, RdpSessionConfig, Session, SessionId, SshAuthMethod,
    SshSessionConfig, TelnetSessionConfig, TerminalSettings, VncSessionConfig,
};
use transitus_core::paths::AppPaths;
use transitus_core::settings::{self, UserSettings};
use transitus_core::storage::TypedStore;
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};
use uuid::Uuid;

/// The backups the stores keep, as the session tree's own.
const MAX_BACKUPS: usize = 5;
/// The vault's master password; the vault holds placeholders only.
const VAULT_PASSWORD: &str = "screenshots-only";

const PRODUCTION: FolderId = FolderId(Uuid::from_u128(0x1000));
const DATABASES: FolderId = FolderId(Uuid::from_u128(0x1001));
const LAB: FolderId = FolderId(Uuid::from_u128(0x1002));

/// The session whose properties window the `session-properties` scenario opens.
pub const EDITED_SESSION: SessionId = SessionId(Uuid::from_u128(0x2001));

/// Text for a terminal tab, as a remote shell would send it.
pub const TRANSCRIPT: &str = "\
\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~\x1b[0m$ uptime\r\n \
 14:02:11 up 41 days,  3:12,  2 users,  load average: 0.21, 0.18, 0.15\r\n\
\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~\x1b[0m$ ls -l /srv/app\r\n\
total 24\r\n\
drwxr-xr-x 4 deploy deploy 4096 Oct 14 09:30 \x1b[1;34mreleases\x1b[0m\r\n\
lrwxrwxrwx 1 deploy deploy   26 Oct 14 09:30 \x1b[1;36mcurrent\x1b[0m -> releases/2026-10-14\r\n\
-rw-r--r-- 1 deploy deploy  412 Oct 02 16:45 app.toml\r\n\
-rwxr-xr-x 1 deploy deploy 1186 Sep 28 11:02 \x1b[1;32mrestart.sh\x1b[0m\r\n\
\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~\x1b[0m$ systemctl status app --no-pager\r\n\
\x1b[1;32m*\x1b[0m app.service - Example application\r\n\
\x20    Loaded: loaded (/etc/systemd/system/app.service; enabled)\r\n\
\x20    Active: \x1b[1;32mactive (running)\x1b[0m since Tue 2026-10-14 09:30:12 UTC; 1 day ago\r\n\
\x20  Main PID: 2210 (app)\r\n\
\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~\x1b[0m$ tail -n 2 /var/log/app.log\r\n\
2026-10-15T14:01:58Z \x1b[32mINFO\x1b[0m  request served path=/health status=200\r\n\
2026-10-15T14:02:03Z \x1b[33mWARN\x1b[0m  slow upstream host=db-01.example.test ms=412\r\n\
\x1b[1;32mdeploy@web-01\x1b[0m:\x1b[1;34m~\x1b[0m$ ";

/// What a tab opened for the screenshots shows.
pub struct FixtureTab {
    pub title: &'static str,
    pub text: &'static str,
}

/// The terminal tabs of the main window; the last one is the active one.
pub const TABS: [FixtureTab; 3] = [
    FixtureTab {
        title: "db-01",
        text: "\x1b[1;32mdba@db-01\x1b[0m:\x1b[1;34m~\x1b[0m$ ",
    },
    FixtureTab {
        title: "build-02",
        text: "\x1b[1;32mci@build-02\x1b[0m:\x1b[1;34m~\x1b[0m$ ",
    },
    FixtureTab {
        title: "web-01",
        text: TRANSCRIPT,
    },
];

fn folder(id: FolderId, name: &str, parent: Option<FolderId>) -> Folder {
    Folder {
        id,
        name: name.to_owned(),
        parent,
        schema_version: Folder::SCHEMA_VERSION,
        order: None,
    }
}

fn session(
    id: u128,
    name: &str,
    folder: Option<FolderId>,
    tags: &[&str],
    description: &str,
    protocol: ProtocolConfig,
) -> Session {
    let mut session = Session {
        id: SessionId(Uuid::from_u128(id)),
        name: name.to_owned(),
        folder,
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        terminal: TerminalSettings::default(),
        order: None,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        accent: None,
    };
    session.set_description(description);
    session
}

fn ssh(host: &str) -> ProtocolConfig {
    ProtocolConfig::Ssh(SshSessionConfig {
        host: host.to_owned(),
        auth_method: Some(SshAuthMethod::Agent),
        ..SshSessionConfig::default()
    })
}

fn folders() -> Vec<Folder> {
    vec![
        folder(PRODUCTION, "Production", None),
        folder(DATABASES, "Databases", Some(PRODUCTION)),
        folder(LAB, "Lab", None),
    ]
}

fn sessions() -> Vec<Session> {
    vec![
        session(
            0x2000,
            "bastion",
            None,
            &["jump"],
            "Jump host for the production network",
            ssh("bastion.example.test"),
        ),
        session(
            EDITED_SESSION.0.as_u128(),
            "web-01",
            Some(PRODUCTION),
            &["web", "prod"],
            "Frontend web server",
            ssh("web-01.example.test"),
        ),
        session(
            0x2002,
            "web-02",
            Some(PRODUCTION),
            &["web", "prod"],
            "Frontend web server",
            ssh("web-02.example.test"),
        ),
        session(
            0x2003,
            "db-01",
            Some(DATABASES),
            &["db", "prod"],
            "Primary database",
            ssh("db-01.example.test"),
        ),
        session(
            0x2004,
            "windows desktop",
            Some(LAB),
            &["rdp"],
            "Lab Windows workstation",
            ProtocolConfig::Rdp(RdpSessionConfig {
                host: "desktop.example.test".to_owned(),
                port: Some(3389),
                display: Default::default(),
                credential: None,
                proxy: None,
                security: Some(Default::default()),
                connect_timeout_secs: None,
                connect_attempts: None,
                channels: Default::default(),
                action_bar: None,
                action_bar_position: None,
                gateway: None,
            }),
        ),
        session(
            0x2005,
            "kiosk-01",
            Some(LAB),
            &["vnc"],
            "Lobby display",
            ProtocolConfig::Vnc(VncSessionConfig {
                host: "kiosk-01.example.test".to_owned(),
                port: Some(5900),
                display: Default::default(),
                credential: None,
                proxy: None,
                action_bar: None,
                allow_cleartext_credential: None,
                connect_timeout_secs: None,
                connect_attempts: None,
            }),
        ),
        session(
            0x2006,
            "switch-01",
            Some(LAB),
            &["network"],
            "Lab access switch",
            ProtocolConfig::Telnet(TelnetSessionConfig {
                host: "switch-01.example.test".to_owned(),
                port: Some(23),
                terminal_type: Some("xterm-256color".to_owned()),
                credential: None,
                proxy: None,
                allow_cleartext_credential: None,
                connect_timeout_secs: None,
                connect_attempts: None,
            }),
        ),
    ]
}

/// Writes the fake sessions, folders and settings into the app's directories. Settings keep the
/// defaults except the background update check, which would reach for the network.
pub fn seed(paths: &AppPaths) -> Result<(), String> {
    let folder_store =
        TypedStore::<Folder>::open(paths.data_dir(), MAX_BACKUPS).map_err(|err| err.to_string())?;
    for folder in folders() {
        folder_store.save(&folder).map_err(|err| err.to_string())?;
    }
    let session_store = TypedStore::<Session>::open(paths.data_dir(), MAX_BACKUPS)
        .map_err(|err| err.to_string())?;
    for session in sessions() {
        session_store
            .save(&session)
            .map_err(|err| err.to_string())?;
    }
    let user = UserSettings {
        update_checks: false,
        ..UserSettings::default()
    };
    settings::open_store(paths.config_dir())
        .and_then(|store| store.save(&user).map_err(std::io::Error::other))
        .map_err(|err| err.to_string())
}

/// The credential labels and user names of the fake vault.
const CREDENTIALS: [(&str, &str); 3] = [
    ("Production deploy", "deploy"),
    ("Lab network", "admin"),
    ("Windows desktop", "labuser"),
];

/// Creates the fake vault in `dir` (or opens the one a former run left there), unlocked.
pub fn vault(dir: &Path) -> Result<Vault, String> {
    let kek = MasterPasswordKek::new(Secret::new(VAULT_PASSWORD.to_owned()))
        .map_err(|err| err.to_string())?;
    if dir.join(transitus_vault::VAULT_FILE).is_file() {
        let mut vault = Vault::open(dir).map_err(|err| err.to_string())?;
        vault.unlock(&kek).map_err(|err| err.to_string())?;
        return Ok(vault);
    }
    let mut vault = Vault::create(dir, &kek).map_err(|err| err.to_string())?;
    for (label, username) in CREDENTIALS {
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("placeholder".to_owned())))
            .with_label(label)
            .and_then(|entry| entry.with_username(username))
            .map_err(|err| err.to_string())?;
        vault.put_entry(&entry).map_err(|err| err.to_string())?;
    }
    Ok(vault)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn hosts() -> Vec<String> {
        sessions()
            .into_iter()
            .map(|session| match session.protocol {
                ProtocolConfig::Ssh(config) => config.host,
                ProtocolConfig::Rdp(config) => config.host,
                ProtocolConfig::Vnc(config) => config.host,
                ProtocolConfig::Telnet(config) => config.host,
                other => panic!("unexpected protocol {other:?}"),
            })
            .collect()
    }

    #[test]
    fn every_host_is_a_reserved_test_name() {
        for host in hosts() {
            assert!(host.ends_with(".example.test"), "{host}");
        }
    }

    #[test]
    fn ids_are_unique_and_folders_exist() {
        let ids: HashSet<_> = sessions().iter().map(|session| session.id).collect();
        let folder_ids: HashSet<_> = folders().iter().map(|folder| folder.id).collect();

        assert_eq!(ids.len(), sessions().len());
        assert!(ids.contains(&EDITED_SESSION));
        for session in sessions() {
            assert!(session.folder.is_none_or(|id| folder_ids.contains(&id)));
        }
        for folder in folders() {
            assert!(folder.parent.is_none_or(|id| folder_ids.contains(&id)));
        }
    }

    #[test]
    fn the_transcript_and_tabs_name_no_real_host() {
        assert!(!TRANSCRIPT.contains("@gmail") && !TRANSCRIPT.contains("password"));
        assert_eq!(TABS.last().map(|tab| tab.text), Some(TRANSCRIPT));
    }

    #[test]
    fn seeding_writes_sessions_the_tree_can_list_and_turns_the_update_check_off() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("portable"), "").unwrap();
        let paths = AppPaths::resolve_from(dir.path()).unwrap();
        paths.ensure_all().unwrap();

        seed(&paths).unwrap();

        let store = TypedStore::<Session>::open(paths.data_dir(), MAX_BACKUPS).unwrap();
        assert_eq!(store.list().unwrap().len(), sessions().len());
        let (effective, _, _) = settings::load_effective(paths.config_dir()).unwrap();
        assert!(!effective.background_checks);
    }
}
