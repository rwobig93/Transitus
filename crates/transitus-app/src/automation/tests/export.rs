use std::sync::Arc;

use serde_json::json;
use tokio::sync::mpsc;
use transitus_cli::ScriptExport;
use transitus_core::logging::Secret;
use transitus_core::settings::LockedFields;
use transitus_import::{Importer, NativeImporter, Passphrase};
use transitus_script::api::{
    Api, CancelToken, ErrorKind, ExportCategory, ExportJob, Host, Request, SecretValue,
};

use super::GuiHost;
use crate::session_lock::{STORE_BACKUPS, VaultSlot};

const PASSPHRASE: &str = "correct horse battery staple";

fn job(path: std::path::PathBuf, categories: Vec<ExportCategory>) -> ExportJob {
    ExportJob {
        categories,
        path,
        force: false,
        passphrase: SecretValue::new(Secret::new(PASSPHRASE.to_owned())),
    }
}

#[tokio::test]
async fn the_window_host_writes_what_the_api_saved_and_nothing_else() {
    let dir = tempfile::tempdir().expect("dir");
    let (data, config) = (dir.path().join("data"), dir.path().join("config"));
    std::fs::create_dir_all(&data).expect("data");
    let (events, _rx) = mpsc::unbounded_channel();
    let host = Arc::new(
        GuiHost::new(events, VaultSlot::default()).with_export(ScriptExport::new(
            &data,
            &config,
            STORE_BACKUPS,
        )),
    );
    let api = Api::open(&data, LockedFields::default(), host.clone()).expect("api");
    for (method, params) in [
        ("folders.create", json!({ "name": "lab" })),
        (
            "sessions.create",
            json!({ "name": "core-sw1", "protocol": { "protocol": "Telnet", "host": "10.0.0.1",
                    "port": 23, "terminal_type": "xterm" } }),
        ),
    ] {
        let request = Request::from_json(method, params).expect("request");
        api.call(request, &CancelToken::new()).await.expect(method);
    }
    let file = dir.path().join("backup.txexport");

    let written = host
        .export_write(
            transitus_script::api::CallOrigin::anonymous(),
            job(file.clone(), vec![ExportCategory::FoldersAndSessions]),
        )
        .await
        .expect("written");

    let count = |kind: &str| {
        written
            .counts
            .iter()
            .find(|entry| entry.kind == kind)
            .map(|entry| entry.count)
    };
    assert_eq!((count("folder"), count("session")), (Some(1), Some(1)));
    let passphrase = Passphrase::new(Secret::new(PASSPHRASE.to_owned())).expect("passphrase");
    let bundle = NativeImporter::new(passphrase)
        .parse(&std::fs::read(&file).expect("file"))
        .expect("opens with the passphrase");
    assert_eq!(bundle.entities.sessions.len(), 1);
    assert!(bundle.credentials.is_empty() && bundle.entities.settings.is_none());
}

#[tokio::test]
async fn a_host_without_stores_to_export_says_so() {
    let (events, _rx) = mpsc::unbounded_channel();
    let host = GuiHost::new(events, VaultSlot::default());
    let target = std::env::temp_dir().join("never-written.txexport");

    let err = host
        .export_write(
            transitus_script::api::CallOrigin::anonymous(),
            job(target.clone(), Vec::new()),
        )
        .await
        .expect_err("unavailable");

    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert!(!target.exists());
}
