//! The Properties window over the app's vault through its script host: a secret parameter bound
//! to a script secret shows only the secret's name, a locked vault is not read, and a confirmed
//! Allow adds the window's script to the secret's allowed list, logged without the value.

use std::sync::atomic::AtomicBool;

use iced::futures::StreamExt;
use transitus_core::model::ScriptEntry;
use transitus_script::api::{EngineId, FormField, FormFieldType};
use transitus_script::host::{AskMode, ResultWindow};

use super::script_secrets::{host, identity, lock, name, vault_with};
use super::*;
use crate::automation::caps::{CapsDetails, ConsentState, GrantStatus, ParamSummary};
use crate::automation::panel::{Location, ScriptDetails};
use crate::automation::script_windows::properties::{Message as Props, PropertiesWindow};
use crate::automation::script_windows::secrets::{HostVault, SecretVault};
use crate::credential_origin::probe::texts;
use crate::session_lock::UnlockHub;
use crate::session_lock::tests::Capture;

const VALUE: &str = "nbt_props-0626-value";
const SCRIPT: &str = "props/backup.lua";

/// The window of `props/backup.lua`, whose secret parameter `token` is bound to `netbox`.
fn window(vault: Arc<dyn SecretVault>) -> PropertiesWindow {
    let token = FormField {
        name: "token".to_owned(),
        field_type: FormFieldType::Secret,
        label: None,
        description: None,
        default: None,
        required: Some(true),
        choices: None,
        min: None,
        max: None,
        pattern: None,
        max_length: None,
        multiline: None,
    };
    let mut entry = ScriptEntry::default();
    entry.parameter_mut("token").secret = Some(name("netbox"));
    let caps = CapsDetails {
        permissions: Vec::new(),
        extras: Vec::new(),
        description: None,
        parameters: vec![ParamSummary {
            name: "token".to_owned(),
            label: None,
            kind: crate::strings::script_props_kind(FormFieldType::Secret),
            required: true,
            default: None,
            declared_default: None,
            description: None,
            field: token,
        }],
        ask: AskMode::Missing,
        result_window: ResultWindow::Never,
        declared_ask: AskMode::Missing,
        declared_result_window: ResultWindow::Never,
        identity: Some(identity(SCRIPT)),
        stale: Vec::new(),
        entry,
        settings_problem: None,
        grant: GrantStatus::Manifest,
        consent: ConsentState::NotRequired,
        consent_review: None,
        consent_revoke: None,
        error: None,
        pending: false,
        needs_vault: false,
    };
    PropertiesWindow::new(
        "backup.lua".to_owned(),
        ScriptDetails {
            display_name: "backup.lua".to_owned(),
            location: Location::Library,
            path: PathBuf::from("props").join("backup.lua"),
            engine: EngineId::Lua,
            caps,
        },
    )
    .with_secrets(Some(vault))
}

fn host_vault(slot: &VaultSlot, hub: &UnlockHub) -> Arc<dyn SecretVault> {
    Arc::new(HostVault::new(
        host(slot, hub),
        Arc::new(AtomicBool::new(false)),
    ))
}

fn allowed(slot: &VaultSlot) -> Vec<String> {
    let vault = slot.get().expect("vault");
    let vault = vault.lock().expect("vault");
    vault
        .script_secret_allowed(&name("netbox"))
        .expect("allowed")
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Runs `task` and feeds what it publishes back to `window`.
async fn settle(window: &mut PropertiesWindow, task: iced::Task<Props>) {
    let Some(stream) = iced_runtime::task::into_stream(task) else {
        return;
    };
    let answers: Vec<Props> = stream
        .filter_map(|action| async move {
            match action {
                iced_runtime::Action::Output(message) => Some(message),
                _ => None,
            }
        })
        .collect()
        .await;
    for answer in answers {
        let _ = window.update(answer);
    }
}

fn shows_no_value(window: &PropertiesWindow) -> Vec<String> {
    let shown = texts(window.view());
    assert!(!shown.iter().any(|text| text.contains(VALUE)), "{shown:?}");
    shown
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_allow_adds_this_script_and_no_value_is_shown_or_logged() {
    let capture = Capture::global();
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[("netbox", VALUE, "props/other.lua")]);
    let (hub, _asked) = UnlockHub::new();
    let mut window = window(host_vault(&slot, &hub));

    let shown = shows_no_value(&window);
    let warning = crate::strings::script_props_secret_not_allowed("netbox");
    assert!(shown.contains(&warning), "{shown:?}");
    assert!(shown.contains(&crate::strings::script_props_allow("netbox")));

    let _ = window.update(Props::Allow(name("netbox")));
    shows_no_value(&window);
    assert_eq!(
        allowed(&slot),
        ["props/other.lua"],
        "asked, not yet granted"
    );
    let confirmed = window.update(Props::ConfirmAllow).task;
    settle(&mut window, confirmed).await;

    assert_eq!(allowed(&slot), ["props/other.lua", SCRIPT]);
    let shown = shows_no_value(&window);
    assert!(!shown.contains(&warning), "{shown:?}");
    let logged = capture.logged();
    assert!(
        logged
            .lines()
            .any(|line| line.contains("allowed list widened")
                && line.contains(SCRIPT)
                && line.contains("netbox")),
        "{logged}"
    );
    assert!(!logged.contains(VALUE), "{logged}");
}

#[test]
fn a_locked_vault_offers_its_unlock_and_shows_no_names() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(
        dir.path(),
        &[("netbox", VALUE, SCRIPT), ("ldap", VALUE, SCRIPT)],
    );
    lock(&slot);
    let (hub, _asked) = UnlockHub::new();
    let window = window(host_vault(&slot, &hub));

    let shown = shows_no_value(&window);
    assert!(shown.contains(&crate::strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE.to_owned()));
    assert!(!shown.iter().any(|text| text.contains("ldap")), "{shown:?}");
    assert!(!shown.contains(&crate::strings::script_props_allow("netbox")));
}
