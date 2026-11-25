//! The fake profile a screenshot run shows: fictional `*.example.test` hosts, placeholder
//! credentials and terminal text, all built from `transitus-core` and `transitus-vault` types so
//! it follows their formats. Nothing here is a real host, user or secret.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use transitus_core::logging::{AdapterSummary, Secret};
use transitus_core::model::{
    Folder, FolderId, ProtocolConfig, RdpSessionConfig, ScriptIdentity, ScriptSecretName, Session,
    SessionAccent, SessionId, SshAuthMethod, SshSessionConfig, TelnetSessionConfig,
    TerminalSettings, VncSessionConfig,
};
use transitus_core::paths::AppPaths;
use transitus_core::settings::{self, UserSettings};
use transitus_core::storage::TypedStore;
use transitus_ssh::sftp::MemoryFs;
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};
use uuid::Uuid;

use crate::workspace::ConnState;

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
#[derive(Clone, Copy)]
pub struct FixtureTab {
    pub title: &'static str,
    pub text: &'static str,
    /// How far the tab's session got; a connected tab reads as a live one.
    pub connection: ConnState,
    /// The tab shows new output it has not shown in view yet.
    pub changed: bool,
    /// The saved session the tab belongs to, which gives it the session's color.
    pub session: Option<SessionId>,
}

impl FixtureTab {
    const fn live(title: &'static str, text: &'static str) -> Self {
        Self {
            title,
            text,
            connection: ConnState::Live,
            changed: false,
            session: None,
        }
    }

    const fn changed(self) -> Self {
        Self {
            changed: true,
            ..self
        }
    }

    const fn of(self, session: SessionId) -> Self {
        Self {
            session: Some(session),
            ..self
        }
    }
}

const DB_01: SessionId = SessionId(Uuid::from_u128(0x2003));
const WEB_02: SessionId = SessionId(Uuid::from_u128(0x2002));

const DB_01_TAB: FixtureTab =
    FixtureTab::live("db-01", "\x1b[1;32mdba@db-01\x1b[0m:\x1b[1;34m~\x1b[0m$ ");
const BUILD_02_TAB: FixtureTab = FixtureTab::live(
    "build-02",
    "\x1b[1;32mci@build-02\x1b[0m:\x1b[1;34m~\x1b[0m$ ",
)
.changed();
const WEB_01_TAB: FixtureTab = FixtureTab::live("web-01", TRANSCRIPT);

/// The tiles of a window and the tabs in each, left to right; the last tab of a tile is its
/// active one.
pub type Layout = &'static [&'static [FixtureTab]];

/// The terminal tabs of the main window: connected, the middle one with new output.
pub const MAIN_LAYOUT: Layout = &[&[DB_01_TAB, BUILD_02_TAB, WEB_01_TAB]];

/// Two tiles side by side, the left one holding two tabs.
pub const TILED_LAYOUT: Layout = &[&[BUILD_02_TAB, WEB_01_TAB], &[DB_01_TAB]];

/// Tabs of saved sessions, two of which carry a session color (see [`COLORS`]); the third has none.
pub const COLORED_LAYOUT: Layout = &[&[
    DB_01_TAB.of(DB_01),
    BUILD_02_TAB.of(WEB_02),
    WEB_01_TAB.of(EDITED_SESSION),
]];

/// The colors the `session-color` scenario saves on its sessions.
pub const COLORS: [(SessionId, SessionAccent); 2] = [
    (EDITED_SESSION, SessionAccent::Teal),
    (DB_01, SessionAccent::Orange),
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
            SFTP_SESSION.0.as_u128(),
            SFTP_SESSION_NAME,
            Some(PRODUCTION),
            &["web", "files"],
            "Deploy files on the frontend web server",
            ProtocolConfig::Sftp(SshSessionConfig {
                host: "web-01.example.test".to_owned(),
                auth_method: Some(SshAuthMethod::Agent),
                ..SshSessionConfig::default()
            }),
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

/// The fake sessions without any color, which every scenario but `session-color` shows.
pub fn plain_sessions() -> Vec<Session> {
    sessions()
}

/// The graphics adapter the Graphics setting names in a screenshot: a fictional hardware one, so
/// the image does not depend on the machine that captured it.
pub fn graphics_adapter() -> AdapterSummary {
    AdapterSummary {
        name: "Example Graphics Adapter".to_owned(),
        backend: "Dx12".to_owned(),
        device_type: "DiscreteGpu".to_owned(),
        driver: String::new(),
        driver_info: String::new(),
    }
}

/// The fake sessions as the `session-color` scenario shows them: the ones in [`COLORS`] colored.
pub fn colored_sessions() -> Vec<Session> {
    let mut sessions = sessions();
    for session in &mut sessions {
        session.accent = COLORS
            .iter()
            .find_map(|(id, accent)| (*id == session.id).then_some(*accent));
    }
    sessions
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

/// The saved SFTP session whose file tab the `sftp` scenario opens.
pub const SFTP_SESSION: SessionId = SessionId(Uuid::from_u128(0x2007));

const SFTP_SESSION_NAME: &str = "web-01 files";

/// The host the file tab shows in its header.
pub const SFTP_HOST: &str = "web-01.example.test";

/// The title of the file tab of [`SFTP_SESSION`].
pub fn sftp_tab_title() -> String {
    format!("SFTP - {SFTP_SESSION_NAME}")
}

/// The folder of the staged profile the file tab's local pane starts in.
const LOCAL_FOLDER: &str = "sftp-local";

/// 2026-10-14 09:30:00 UTC, the fictional deploy time every fixture file is dated from.
const FILE_EPOCH: u64 = 1_791_970_200;

fn file_time(minutes_before: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(FILE_EPOCH - minutes_before * 60)
}

/// The server tree of the `sftp` scenario, with fixed modification times so it reads the same
/// whenever it is captured.
pub fn sftp_remote() -> MemoryFs {
    const DAY: u64 = 60 * 24;
    let fs = MemoryFs::new();
    fs.add_dir("/home/deploy");
    fs.add_dir("/srv/app/releases/2026-10-14");
    fs.add_dir("/var/www/html");
    fs.add_dir("/var/log/nginx");
    fs.add_file_at("/etc/hosts", b"127.0.0.1 localhost\n", file_time(40 * DAY));
    fs.add_file_at("/etc/nginx/nginx.conf", &[b'#'; 1_532], file_time(12 * DAY));
    fs.add_file_at("/etc/app.toml", &[b'#'; 412], file_time(12 * DAY));
    fs.add_file_at("/var/www/html/index.html", &[b'<'; 2_048], file_time(300));
    fs.add_file_at("/var/log/app.log", &[b'-'; 184_320], file_time(2));
    fs.add_file_at(
        "/var/log/nginx/access.log",
        &[b'-'; 1_048_576],
        file_time(1),
    );
    fs.add_file_at("/srv/app/restart.sh", b"#!/bin/sh\n", file_time(17 * DAY));
    fs.add_file_at("/README.txt", b"Example server\n", file_time(90 * DAY));
    fs.add_symlink("/www", "/var/www");
    fs.add_symlink("/srv/app/current", "/srv/app/releases/2026-10-14");
    fs
}

/// Creates the local folder of the `sftp` scenario in `data_dir`, which belongs to the staged
/// profile so no real user path shows, and returns it. The files are rewritten and dated each
/// time, so the pane reads the same whatever ran before.
pub fn sftp_local_folder(data_dir: &Path) -> Result<PathBuf, String> {
    const DAY: u64 = 60 * 24;
    let folder = data_dir.join(LOCAL_FOLDER);
    std::fs::create_dir_all(folder.join("releases")).map_err(|err| err.to_string())?;
    let files: [(&str, u64, u64); 3] = [
        ("app-1.4.0.tar.gz", 8_388_608, 2 * DAY),
        ("notes.txt", 640, 6 * DAY),
        ("releases/changelog.md", 3_072, 9 * DAY),
    ];
    for (name, size, age) in files {
        let file = std::fs::File::create(folder.join(name)).map_err(|err| err.to_string())?;
        file.set_len(size).map_err(|err| err.to_string())?;
        file.set_modified(file_time(age))
            .map_err(|err| err.to_string())?;
    }
    date_folder(&folder.join("releases"), file_time(9 * DAY)).map_err(|err| err.to_string())?;
    Ok(folder)
}

/// Dates the folder `path` itself, which the pane lists with its own modification time.
fn date_folder(path: &Path, time: SystemTime) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        options.write(true);
        use std::os::windows::fs::OpenOptionsExt;
        // Opening a directory needs the backup-semantics flag.
        options.custom_flags(0x0200_0000);
    }
    options.open(path)?.set_modified(time)
}

/// The credential labels and user names of the fake vault.
const CREDENTIALS: [(&str, &str); 3] = [
    ("Production deploy", "deploy"),
    ("Lab network", "admin"),
    ("Windows desktop", "labuser"),
];

/// The script secrets of the fake vault: name and the scripts each allows; the last allows none.
const SCRIPT_SECRETS: [(&str, &[&str]); 3] = [
    ("netbox", &["network/netbox_sync.py"]),
    (
        "nautobot",
        &["network/nautobot_sync.py", "builtin:sysadmin/disk.lua"],
    ),
    ("monitoring-token", &[]),
];

/// Stores the fake script secrets unless the vault already holds some.
fn seed_script_secrets(vault: &mut Vault) -> Result<(), String> {
    if !vault
        .script_secret_names()
        .map_err(|err| err.to_string())?
        .is_empty()
    {
        return Ok(());
    }
    for (name, scripts) in SCRIPT_SECRETS {
        let name = ScriptSecretName::parse(name).map_err(|err| err.to_string())?;
        let allowed = scripts
            .iter()
            .map(|script| ScriptIdentity::parse(script).map_err(|err| err.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        vault
            .save_script_secret(&name, Some(Secret::new("placeholder".to_owned())), allowed)
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Creates the fake vault in `dir` (or opens the one a former run left there), unlocked.
pub fn vault(dir: &Path) -> Result<Vault, String> {
    let kek = MasterPasswordKek::new(Secret::new(VAULT_PASSWORD.to_owned()))
        .map_err(|err| err.to_string())?;
    if dir.join(transitus_vault::VAULT_FILE).is_file() {
        let mut vault = Vault::open(dir).map_err(|err| err.to_string())?;
        vault.unlock(&kek).map_err(|err| err.to_string())?;
        seed_script_secrets(&mut vault)?;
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
    seed_script_secrets(&mut vault)?;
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
                ProtocolConfig::Ssh(config) | ProtocolConfig::Sftp(config) => config.host,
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
    fn the_color_scenario_colors_two_sessions_with_different_colors_and_leaves_one_plain() {
        let colored: Vec<_> = colored_sessions()
            .into_iter()
            .filter_map(|session| session.accent.map(|accent| (session.id, accent)))
            .collect();
        assert_eq!(colored, COLORS.to_vec());
        assert_ne!(COLORS[0].1, COLORS[1].1);
        let plain = COLORED_LAYOUT[0]
            .iter()
            .filter(|tab| {
                !tab.session
                    .is_some_and(|id| colored.iter().any(|(c, _)| *c == id))
            })
            .count();
        assert_eq!(plain, 1, "one open tab has no color");
        assert!(
            sessions().iter().all(|session| session.accent.is_none()),
            "the other scenarios show no colors"
        );
    }

    #[test]
    fn the_transcript_and_tabs_name_no_real_host() {
        assert!(!TRANSCRIPT.contains("@gmail") && !TRANSCRIPT.contains("password"));
        assert_eq!(MAIN_LAYOUT[0].last().map(|tab| tab.text), Some(TRANSCRIPT));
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

    #[tokio::test]
    async fn the_sftp_server_tree_is_dated_and_lists_a_symlink() {
        use transitus_ssh::sftp::{EntryKind, RemoteFs};

        let fs = sftp_remote();
        let root = fs.list("/").await.unwrap();
        assert!(
            root.iter()
                .any(|entry| entry.name == "www" && entry.kind == EntryKind::Symlink)
        );
        let log = fs.stat("/var/log/app.log").await.unwrap().unwrap();
        assert_eq!(log.modified, Some(file_time(2)));
    }

    #[test]
    fn the_sftp_local_folder_lies_in_the_given_directory_with_fixed_dates() {
        let dir = tempfile::tempdir().unwrap();

        let folder = sftp_local_folder(dir.path()).unwrap();
        let again = sftp_local_folder(dir.path()).unwrap();

        assert_eq!(folder, again);
        assert!(folder.starts_with(dir.path()));
        let notes = std::fs::metadata(folder.join("notes.txt")).unwrap();
        assert_eq!(notes.modified().unwrap(), file_time(6 * 24 * 60));
        let releases = std::fs::metadata(folder.join("releases")).unwrap();
        assert_eq!(releases.modified().unwrap(), file_time(9 * 24 * 60));
    }

    #[test]
    fn the_sftp_session_is_a_saved_sftp_session_on_a_test_host() {
        let saved = sessions()
            .into_iter()
            .find(|session| session.id == SFTP_SESSION)
            .expect("the SFTP session is saved");

        assert_eq!(saved.name, SFTP_SESSION_NAME);
        match saved.protocol {
            ProtocolConfig::Sftp(config) => assert!(config.host.ends_with(".example.test")),
            other => panic!("unexpected protocol {other:?}"),
        }
    }
}
