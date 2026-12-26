use super::*;

use crate::automation::local_api::LocalApi;
use crate::automation::local_api::test_support::{TestEndpoint, client_token, runtime};

/// An app whose automation API is open and whose local API server listens at `local_api`'s
/// endpoint, started the way `boot` starts it.
fn app_serving(dir: &tempfile::TempDir, enabled: bool, locked: bool, local_api: LocalApi) -> App {
    let mut effective = SettingsModel::load(dir.path()).effective().clone();
    effective.local_api_enabled = enabled;
    let locked = LockedFields {
        local_api_enabled: locked,
        ..LockedFields::default()
    };
    let settings =
        SettingsModel::from_resolved(dir.path().to_owned(), effective, locked, Vec::new());
    let mut app = App::with_parts(
        settings,
        ThemeCatalog::builtin(),
        VaultAtStart::default(),
        ChildWindows::default(),
    )
    .0;
    let _ = app.automation.open(
        dir.path(),
        dir.path(),
        &dir.path().join("scripts"),
        locked,
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut app.panels,
    );
    app.automation.set_local_api(local_api);
    app.sync_local_api();
    app
}

fn toggle_local_api(app: &mut App, enabled: bool) {
    let _ = app.update(Message::Settings(
        settings_screen::Message::LocalApiToggled(enabled),
    ));
}

fn serves(rt: &tokio::runtime::Runtime, fixture: &TestEndpoint) -> bool {
    rt.block_on(transitus_script::rpc::RpcClient::open(&fixture.endpoint))
        .is_ok()
}

#[test]
fn the_local_api_starts_with_the_app_when_enabled() {
    let (rt, dir, fixture) = (
        runtime(),
        tempfile::tempdir().expect("tempdir"),
        TestEndpoint::new(),
    );
    let _guard = rt.enter();

    let app = app_serving(&dir, true, false, fixture.local_api());

    assert!(app.automation.local_api_running());
    assert!(serves(&rt, &fixture));
    assert!(app.automation.authenticator().is_some());
    let token = client_token(&app.automation.authenticator().expect("authenticator"));
    let listed = rt.block_on(async {
        let mut client =
            transitus_script::rpc::RpcClient::connect(&fixture.endpoint, &token).await?;
        client.call("sessions.list", serde_json::json!({})).await
    });
    assert_eq!(listed.expect("sessions"), serde_json::json!([]));
}

#[test]
fn a_policy_that_turns_the_local_api_off_keeps_it_down() {
    let (rt, dir, fixture) = (
        runtime(),
        tempfile::tempdir().expect("tempdir"),
        TestEndpoint::new(),
    );
    let _guard = rt.enter();

    let mut app = app_serving(&dir, false, true, fixture.local_api());
    toggle_local_api(&mut app, true);

    assert!(!app.automation.local_api_running());
    assert!(!serves(&rt, &fixture));
    assert!(!app.settings.effective().local_api_enabled);
}

#[test]
fn the_settings_toggle_stops_and_starts_the_server_live() {
    let (rt, dir, fixture) = (
        runtime(),
        tempfile::tempdir().expect("tempdir"),
        TestEndpoint::new(),
    );
    let _guard = rt.enter();
    let mut app = app_serving(&dir, true, false, fixture.local_api());

    toggle_local_api(&mut app, false);

    assert!(!app.settings.effective().local_api_enabled);
    assert!(!app.automation.local_api_running());
    assert!(!serves(&rt, &fixture), "the endpoint is released");

    toggle_local_api(&mut app, true);

    assert!(app.automation.local_api_running());
    assert!(serves(&rt, &fixture));
}

#[test]
fn a_locked_local_api_toggle_cannot_stop_the_server() {
    let (rt, dir, fixture) = (
        runtime(),
        tempfile::tempdir().expect("tempdir"),
        TestEndpoint::new(),
    );
    let _guard = rt.enter();
    let mut app = app_serving(&dir, true, true, fixture.local_api());

    toggle_local_api(&mut app, false);

    assert!(app.settings.effective().local_api_enabled);
    assert!(app.automation.local_api_running());
    assert!(serves(&rt, &fixture));
}

#[test]
fn closing_the_main_window_stops_the_local_api_and_frees_its_endpoint() {
    let (rt, dir, fixture) = (
        runtime(),
        tempfile::tempdir().expect("tempdir"),
        TestEndpoint::new(),
    );
    let _guard = rt.enter();
    let mut app = app_serving(&dir, true, false, fixture.local_api());
    let main = app.windows.main_window();

    let _ = app.update(Message::Windows(window_modes::Message::Window(
        windows::Message::Event(main, window::Event::Closed),
    )));

    assert!(app.windows.is_shutting_down());
    assert!(!app.automation.local_api_running());
    assert!(!serves(&rt, &fixture));
}

#[test]
fn a_local_api_that_cannot_start_shows_a_notice_and_the_app_carries_on() {
    let (rt, dir) = (runtime(), tempfile::tempdir().expect("tempdir"));
    let _guard = rt.enter();
    let no_keyring = LocalApi::new(
        Box::new(|| {
            Err(transitus_script::rpc::AuthError::Keyring(
                "unavailable".into(),
            ))
        }),
        Box::new(|| Err(transitus_script::rpc::RpcError::NoRuntimeDir)),
    );

    let app = app_serving(&dir, true, false, no_keyring);

    assert!(!app.automation.local_api_running());
    assert!(app.sessions.has_prompt());
    drop(app.view(app.windows.main_window()));
}

#[test]
fn resetting_local_api_starts_the_server() {
    let (rt, dir, fixture) = (
        runtime(),
        tempfile::tempdir().expect("tempdir"),
        TestEndpoint::new(),
    );
    let _guard = rt.enter();
    let mut app = app_serving(&dir, true, false, fixture.local_api());
    toggle_local_api(&mut app, false);
    assert!(!app.automation.local_api_running());

    // The default is on, so putting it back starts the server again.
    let _ = app.update(Message::Settings(settings_screen::Message::ResetRow(
        settings_screen::RowId::LocalApi,
    )));

    assert!(app.settings.effective().local_api_enabled);
    assert!(app.automation.local_api_running());
    assert!(serves(&rt, &fixture));
}
