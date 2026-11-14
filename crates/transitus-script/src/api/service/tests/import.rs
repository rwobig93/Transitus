use transitus_core::logging::Secret;

use super::*;
use crate::api::export::ExportCategory;
use crate::api::host::RunKey;
use crate::api::import::{ImportConflicts, ImportMode};
use crate::api::ui::SecretValue;

const PASSPHRASE: &str = "correct horse battery";

fn host(passphrase: &str) -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            ui_answer: Some(UiAnswer::Secret(SecretValue::new(Secret::new(
                passphrase.to_owned(),
            )))),
            ..FakeHost::default()
        },
    )
}

fn run() -> CallOrigin {
    CallOrigin::new("restore.lua", true).with_run(RunKey::generate())
}

fn source() -> String {
    std::env::temp_dir()
        .join("restore.txexport")
        .to_str()
        .expect("utf-8 temp folder")
        .to_owned()
}

impl Fixture {
    async fn import_call(&self, params: Value, origin: &CallOrigin) -> Result<Value, ApiError> {
        let request = Request::from_json("import.apply", params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    async fn import_passphrase(&self, origin: &CallOrigin) -> String {
        let request = Request::from_json("ui.secret", json!({ "min_length": 0 })).expect("ask");
        let asked = self
            .api
            .call_as(request, origin, &CancelToken::new())
            .await
            .expect("asked");
        asked["handle"].as_str().expect("a handle").to_owned()
    }

    fn imports(&self) -> Vec<ImportJob> {
        let imports = self.host.imports.lock().expect("lock");
        imports.iter().map(|(_, job)| job.clone()).collect()
    }
}

#[tokio::test]
async fn a_call_without_options_is_a_preview_of_everything_that_keeps_what_is_here() {
    let f = host(PASSPHRASE);
    let origin = run();
    let handle = f.import_passphrase(&origin).await;

    let report = f
        .import_call(json!({ "path": source(), "passphrase": handle }), &origin)
        .await
        .expect("previewed");

    assert_eq!(report["applied"], json!(false));
    let jobs = f.imports();
    assert_eq!(jobs.len(), 1);
    let job = &jobs[0];
    assert_eq!(job.mode, ImportMode::Preview);
    assert!(!job.applies());
    assert_eq!(job.conflicts, ImportConflicts::Skip);
    assert!(job.categories.is_empty() && !job.apply_settings);
    assert_eq!(job.passphrase.expose_secret(), PASSPHRASE);
    assert_eq!(job.path, std::path::PathBuf::from(source()));
    let shown = format!("{job:?}{report}");
    assert!(
        !shown.contains(PASSPHRASE) && !shown.contains(&handle),
        "{shown}"
    );
}

#[tokio::test]
async fn the_options_of_an_apply_reach_the_host_as_asked() {
    let f = host(PASSPHRASE);
    let origin = run();
    let handle = f.import_passphrase(&origin).await;

    let report = f
        .import_call(
            json!({ "path": source(), "passphrase": handle, "mode": "apply",
                    "categories": ["folders_and_sessions"], "apply_settings": true,
                    "conflicts": "overwrite" }),
            &origin,
        )
        .await
        .expect("applied");

    assert_eq!(report["applied"], json!(true));
    assert_eq!(
        report["counts"],
        json!([{ "kind": "session", "created": 2, "updated": 0, "skipped": 0 }])
    );
    let job = &f.imports()[0];
    assert!(job.applies() && job.apply_settings);
    assert_eq!(job.conflicts, ImportConflicts::Overwrite);
    assert_eq!(job.categories, [ExportCategory::FoldersAndSessions]);
}

#[tokio::test]
async fn a_bad_path_passphrase_or_option_never_reaches_the_host() {
    let f = host(PASSPHRASE);
    let (mine, other) = (run(), run());
    let handle = f.import_passphrase(&mine).await;
    let foreign = f.import_passphrase(&other).await;
    let empty = host("");
    let empty_handle = empty.import_passphrase(&mine).await;

    let refused = [
        (
            &f,
            json!({ "path": "restore.txexport", "passphrase": handle }),
            &mine,
        ),
        (&f, json!({ "path": "", "passphrase": handle }), &mine),
        (
            &f,
            json!({ "path": source(), "passphrase": foreign }),
            &mine,
        ),
        (
            &f,
            json!({ "path": source(), "passphrase": PASSPHRASE }),
            &mine,
        ),
        (
            &f,
            json!({ "path": source(), "passphrase": handle }),
            &CallOrigin::anonymous(),
        ),
        (
            &f,
            json!({ "path": source(), "passphrase": handle, "mode": "force" }),
            &mine,
        ),
        (
            &f,
            json!({ "path": source(), "passphrase": handle, "conflicts": "rename" }),
            &mine,
        ),
        (
            &empty,
            json!({ "path": source(), "passphrase": empty_handle }),
            &mine,
        ),
    ];

    for (fixture, params, origin) in refused {
        let err = fixture
            .import_call(params.clone(), origin)
            .await
            .expect_err(&params.to_string());
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{params}: {err}");
        assert!(!err.message.contains(PASSPHRASE), "{err}");
    }
    assert!(f.imports().is_empty() && empty.imports().is_empty());
}
