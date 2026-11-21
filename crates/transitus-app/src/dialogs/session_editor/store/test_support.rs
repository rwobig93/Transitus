use transitus_core::model::{ProtocolConfig, SshAuthMethod, SshSessionConfig, TerminalSettings};

use super::*;

pub fn folder(name: &str, parent: Option<FolderId>) -> Folder {
    Folder {
        id: FolderId::random(),
        name: name.to_owned(),
        parent,
        schema_version: Folder::SCHEMA_VERSION,
        order: None,
    }
}

pub fn ssh_session(name: &str, folder: FolderId, host: &str) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.to_owned(),
        folder: Some(folder),
        tags: vec!["keep".to_owned()],
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: host.to_owned(),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Agent),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            transfer_mode: Some(transitus_core::model::TransferMode::default()),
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

/// A store in a fresh temp dir, with `folders` and `sessions` saved.
pub fn store_with(folders: &[Folder], sessions: &[Session]) -> (tempfile::TempDir, EditorStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = EditorStore::open(dir.path()).expect("open");
    for folder in folders {
        store.folders.save(folder).expect("save folder");
    }
    for session in sessions {
        store.sessions.save(session).expect("save session");
    }
    (dir, store)
}

pub fn save_session(store: &EditorStore, session: &Session) {
    store.sessions.save(session).expect("save");
}

pub fn delete_session(store: &EditorStore, id: SessionId) {
    store.sessions.delete(id).expect("delete");
}

pub fn save_ssh_profile(store: &EditorStore, profile: &SshConfigProfile) {
    store.ssh_profiles.save(profile).expect("save profile");
}
