use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;
use tokio::sync::mpsc;
use transitus_cli::{ScriptExport, ScriptImport};
use transitus_core::logging::Secret;
use transitus_core::model::Session;
use transitus_core::settings::{LockedFields, ThemeChoice, UserSettings, open_store};
use transitus_core::storage::TypedStore;
use transitus_script::api::{
    Api, CallOrigin, CancelToken, ErrorKind, ExportJob, Host, ImportJob, ImportMode, Request,
    SecretValue, UiAnswer, UiPrompt,
};
use transitus_script::host::BuiltinLibrary;

use super::{Event, GuiHost, HostCall};
use crate::session_lock::{STORE_BACKUPS, VaultSlot};

const PASSPHRASE: &str = "correct horse battery staple";

/// A source install with one folder, one session and a light theme, exported once to `file`,
/// and an empty install with default settings to import into.
struct Lab {
    dir: tempfile::TempDir,
    file: PathBuf,
}

impl Lab {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("dir");
        let (data, config) = (dir.path().join("source"), dir.path().join("source-config"));
        std::fs::create_dir_all(&data).expect("data");
        Self::save_theme(&config, ThemeChoice::Light);
        let (events, _rx) = mpsc::unbounded_channel();
        let api = Api::open(
            &data,
            LockedFields::default(),
            Arc::new(GuiHost::new(events, VaultSlot::default())),
        )
        .expect("api");
        for (method, params) in [
            ("folders.create", json!({ "name": "lab" })),
            (
                "sessions.create",
                json!({ "name": "core-sw1", "protocol": { "protocol": "Telnet",
                        "host": "10.0.0.1", "port": 23, "terminal_type": "xterm" } }),
            ),
        ] {
            let request = Request::from_json(method, params).expect("request");
            api.call(request, &CancelToken::new()).await.expect(method);
        }
        let file = dir.path().join("backup.txexport");
        ScriptExport::new(&data, &config, STORE_BACKUPS)
            .write(&ExportJob {
                categories: Vec::new(),
                path: file.clone(),
                force: false,
                passphrase: Self::passphrase(),
            })
            .expect("exported");
        std::fs::create_dir_all(dir.path().join("target")).expect("target");
        Self::save_theme(&dir.path().join("target-config"), ThemeChoice::Dark);
        Self { dir, file }
    }

    fn passphrase() -> SecretValue {
        SecretValue::new(Secret::new(PASSPHRASE.to_owned()))
    }

    fn save_theme(config: &Path, theme: ThemeChoice) {
        open_store(config)
            .expect("settings")
            .save(&UserSettings {
                theme,
                ..UserSettings::default()
            })
            .expect("save settings");
    }

    fn target(&self) -> PathBuf {
        self.dir.path().join("target")
    }

    fn target_config(&self) -> PathBuf {
        self.dir.path().join("target-config")
    }

    fn host(&self) -> (GuiHost, mpsc::UnboundedReceiver<Event>) {
        let (events, rx) = mpsc::unbounded_channel();
        let import = ScriptImport::new(
            &self.target(),
            &self.target_config(),
            STORE_BACKUPS,
            BuiltinLibrary::default(),
        )
        .with_locked(LockedFields::default());
        (
            GuiHost::new(events, VaultSlot::default()).with_import(import),
            rx,
        )
    }

    fn job(&self, mode: ImportMode, apply_settings: bool) -> ImportJob {
        ImportJob {
            path: self.file.clone(),
            passphrase: Self::passphrase(),
            mode,
            categories: Vec::new(),
            apply_settings,
            conflicts: Default::default(),
        }
    }

    fn sessions_in_target(&self) -> usize {
        TypedStore::<Session>::open(&self.target(), STORE_BACKUPS)
            .expect("store")
            .list()
            .expect("list")
            .len()
    }

    fn target_theme(&self) -> ThemeChoice {
        open_store(&self.target_config())
            .expect("settings")
            .load()
            .expect("load")
            .into_value()
            .theme
    }
}

/// Answers the first question that reaches the UI thread with `answer`, and hands back the
/// question and the channel for the events after it.
fn answer_first(
    mut rx: mpsc::UnboundedReceiver<Event>,
    answer: UiAnswer,
) -> tokio::task::JoinHandle<(Option<UiPrompt>, mpsc::UnboundedReceiver<Event>)> {
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            if let Event::Host(HostCall::Ui(call)) = event {
                call.reply.send(Ok(answer));
                return (Some(call.prompt), rx);
            }
        }
        (None, rx)
    })
}

fn attended() -> CallOrigin {
    CallOrigin::new("restore.lua", true)
}

#[tokio::test]
async fn a_preview_asks_nobody_and_writes_nothing() {
    let lab = Lab::new().await;
    let (host, mut rx) = lab.host();

    let report = host
        .import_apply(attended(), lab.job(ImportMode::Preview, true))
        .await
        .expect("previewed");

    assert!(!report.applied);
    let session = report
        .counts
        .iter()
        .find(|count| count.kind == "session")
        .expect("sessions counted");
    assert_eq!(session.created, 1);
    assert_eq!(report.settings_changes, ["theme"]);
    assert!(rx.try_recv().is_err(), "no question and no reload");
    assert_eq!(lab.sessions_in_target(), 0);
    assert_eq!(lab.target_theme(), ThemeChoice::Dark);
}

#[tokio::test]
async fn an_apply_asks_first_and_cancel_writes_nothing() {
    let lab = Lab::new().await;
    let (host, rx) = lab.host();
    let answers = answer_first(rx, UiAnswer::Confirm(false));

    let err = host
        .import_apply(attended(), lab.job(ImportMode::Apply, true))
        .await
        .expect_err("cancelled");

    assert_eq!(err.kind, ErrorKind::Cancelled);
    let (asked, _rx) = answers.await.expect("answered");
    let Some(UiPrompt::Confirm(question)) = asked else {
        panic!("a confirmation was asked: {asked:?}");
    };
    let message = question.message.expect("message");
    assert!(question.danger);
    assert!(message.contains("session: 1 new"), "{message}");
    assert!(message.contains("Settings changed: theme"), "{message}");
    assert_eq!(lab.sessions_in_target(), 0);
    assert_eq!(lab.target_theme(), ThemeChoice::Dark);
}

#[tokio::test]
async fn an_apply_the_user_confirms_imports_and_has_the_app_reload_the_settings() {
    let lab = Lab::new().await;
    let (host, rx) = lab.host();
    let answers = answer_first(rx, UiAnswer::Confirm(true));

    let report = host
        .import_apply(attended(), lab.job(ImportMode::Apply, true))
        .await
        .expect("applied");

    assert!(report.applied && report.settings_applied);
    assert_eq!(lab.sessions_in_target(), 1);
    assert_eq!(lab.target_theme(), ThemeChoice::Light);
    let (_, mut rx) = answers.await.expect("answered");
    let reload = std::iter::from_fn(|| rx.try_recv().ok())
        .find(|event| matches!(event, Event::ImportApplied { .. }));
    assert!(
        matches!(
            reload,
            Some(Event::ImportApplied {
                settings: true,
                profiles: false
            })
        ),
        "{reload:?}"
    );
}

#[tokio::test]
async fn an_apply_writes_nothing_when_an_item_changed_while_the_question_was_open() {
    let lab = Lab::new().await;
    let source =
        TypedStore::<Session>::open(&lab.dir.path().join("source"), STORE_BACKUPS).expect("store");
    let id = source.list().expect("list")[0];
    let mut session = source.load(id).expect("load").into_value();
    session.name = "made meanwhile".to_owned();
    let (host, mut rx) = lab.host();
    let target = lab.target();
    let answers = tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            if let Event::Host(HostCall::Ui(call)) = event {
                TypedStore::<Session>::open(&target, STORE_BACKUPS)
                    .expect("store")
                    .save(&session)
                    .expect("saved meanwhile");
                call.reply.send(Ok(UiAnswer::Confirm(true)));
                return;
            }
        }
    });

    let err = host
        .import_apply(attended(), lab.job(ImportMode::Apply, true))
        .await
        .expect_err("changed meanwhile");

    answers.await.expect("answered");
    assert!(err.message.contains("changed since the preview"), "{err:?}");
    assert_eq!(lab.sessions_in_target(), 1);
    assert_eq!(lab.target_theme(), ThemeChoice::Dark);
}

#[tokio::test]
async fn an_unattended_apply_is_refused_without_a_question_and_the_scope_skips_nothing() {
    let lab = Lab::new().await;
    let (host, mut rx) = lab.host();

    let err = host
        .import_apply(
            CallOrigin::new("nightly.lua", false),
            lab.job(ImportMode::Apply, false),
        )
        .await
        .expect_err("refused");

    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(rx.try_recv().is_err(), "no question");
    assert_eq!(lab.sessions_in_target(), 0);
}

#[tokio::test]
async fn a_host_without_stores_to_import_into_says_so() {
    let lab = Lab::new().await;
    let (events, _rx) = mpsc::unbounded_channel();
    let host = GuiHost::new(events, VaultSlot::default());

    let err = host
        .import_apply(attended(), lab.job(ImportMode::Preview, false))
        .await
        .expect_err("unavailable");

    assert_eq!(err.kind, ErrorKind::Unavailable);
}
