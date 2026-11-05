use transitus_core::logging::Secret;

use super::*;
use crate::api::export::ExportCategory;
use crate::api::host::RunKey;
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
    CallOrigin::new("backup.lua", true).with_run(RunKey::generate())
}

fn target() -> String {
    std::env::temp_dir()
        .join("backup.txexport")
        .to_str()
        .expect("utf-8 temp folder")
        .to_owned()
}

impl Fixture {
    async fn export_call(
        &self,
        method: &str,
        params: Value,
        origin: &CallOrigin,
    ) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    async fn typed_passphrase(&self, origin: &CallOrigin) -> String {
        let asked = self
            .export_call("ui.secret", json!({ "min_length": 0 }), origin)
            .await
            .expect("asked");
        asked["handle"].as_str().expect("a handle").to_owned()
    }

    fn exports(&self) -> Vec<ExportJob> {
        let exports = self.host.exports.lock().expect("lock");
        exports.iter().map(|(_, job)| job.clone()).collect()
    }
}

#[tokio::test]
async fn the_host_gets_the_passphrase_of_the_handle_and_the_script_gets_only_counts() {
    let f = host(PASSPHRASE);
    let origin = run();
    let handle = f.typed_passphrase(&origin).await;

    let written = f
        .export_call(
            "export.write",
            json!({ "categories": ["button_bars", "settings"], "path": target(),
                    "force": true, "passphrase": handle }),
            &origin,
        )
        .await
        .expect("written");

    assert_eq!(
        written,
        json!({ "path": target(), "counts": [{ "kind": "session", "count": 3 }] })
    );
    let exports = f.exports();
    assert_eq!(exports.len(), 1);
    let job = &exports[0];
    assert_eq!(job.passphrase.expose_secret(), PASSPHRASE);
    assert_eq!(
        job.categories,
        [ExportCategory::ButtonBars, ExportCategory::Settings]
    );
    assert!(job.force);
    assert_eq!(job.path, std::path::PathBuf::from(target()));
    let shown = format!("{job:?}{written}");
    assert!(
        !shown.contains(PASSPHRASE) && !shown.contains(&handle),
        "{shown}"
    );
}

#[tokio::test]
async fn categories_and_force_default_to_everything_and_no_replacing() {
    let f = host(PASSPHRASE);
    let origin = run();
    let handle = f.typed_passphrase(&origin).await;

    f.export_call(
        "export.write",
        json!({ "path": target(), "passphrase": handle }),
        &origin,
    )
    .await
    .expect("written");

    let job = &f.exports()[0];
    assert!(job.categories.is_empty() && !job.force);
    assert!(job.includes(ExportCategory::FoldersAndSessions));
}

#[tokio::test]
async fn a_bad_path_or_passphrase_never_reaches_the_host() {
    let f = host(PASSPHRASE);
    let (mine, other) = (run(), run());
    let handle = f.typed_passphrase(&mine).await;
    let foreign = f.typed_passphrase(&other).await;
    let empty = host("");
    let empty_handle = empty.typed_passphrase(&mine).await;

    let refused = [
        (
            &f,
            json!({ "path": "backup.txexport", "passphrase": handle }),
            &mine,
        ),
        (&f, json!({ "path": "", "passphrase": handle }), &mine),
        (
            &f,
            json!({ "path": target(), "passphrase": foreign }),
            &mine,
        ),
        (
            &f,
            json!({ "path": target(), "passphrase": "sec_nothandle" }),
            &mine,
        ),
        (
            &f,
            json!({ "path": target(), "passphrase": handle }),
            &CallOrigin::anonymous(),
        ),
        (
            &empty,
            json!({ "path": target(), "passphrase": empty_handle }),
            &mine,
        ),
    ];

    for (fixture, params, origin) in refused {
        let err = fixture
            .export_call("export.write", params.clone(), origin)
            .await
            .expect_err(&params.to_string());
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{params}: {err}");
        assert!(!err.message.contains(PASSPHRASE), "{err}");
    }
    assert!(f.exports().is_empty() && empty.exports().is_empty());
}

#[tokio::test]
async fn the_passphrase_is_a_handle_and_cannot_be_given_as_text_in_the_request() {
    let f = host(PASSPHRASE);

    let err = f
        .export_call(
            "export.write",
            json!({ "path": target(), "passphrase": PASSPHRASE }),
            &run(),
        )
        .await
        .expect_err("plain text refused");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert!(!err.message.contains(PASSPHRASE), "{err}");
    assert!(f.exports().is_empty());
}

#[tokio::test]
async fn a_run_report_naming_the_passphrase_shows_it_masked() {
    let f = host(PASSPHRASE);
    let origin = run();
    f.typed_passphrase(&origin).await;

    let masked = f.api.secrets().mask(
        origin.run().expect("run"),
        &format!("exported with {PASSPHRASE}"),
    );

    assert_eq!(masked, "exported with <secret>");
}
