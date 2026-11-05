//! Builders shared by the session tree's tests.

use transitus_core::model::{
    Folder, FolderId, ProtocolConfig, Session, SessionId, SshAuthMethod, SshSessionConfig,
    TerminalSettings,
};

pub fn folder(name: &str, parent: Option<FolderId>) -> Folder {
    Folder {
        id: FolderId::random(),
        name: name.to_owned(),
        parent,
        schema_version: Folder::SCHEMA_VERSION,
        order: None,
    }
}

pub fn session(name: &str, folder: FolderId, host: &str, tags: &[&str]) -> Session {
    Session {
        folder: Some(folder),
        ..root_session(name, host, tags)
    }
}

/// A session at the top level, outside any folder.
pub fn root_session(name: &str, host: &str, tags: &[&str]) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.to_owned(),
        folder: None,
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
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
