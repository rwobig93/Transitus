//! Parameter defaults read from vault entry fields in the window: read before the run decides,
//! shown in its form, falling back when the entry is gone, and a locked vault unlocked once per
//! run or failing the run by name.

use std::time::Instant;

use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, RunScope, ScriptEntry, ScriptSettings, VaultField, VaultRef,
};
use transitus_script::api::{CallOrigin, FormValue};
use transitus_script::host::Parameters;
use transitus_vault::{CustomField, EntryKind, VaultEntry};

use super::parameters::{Rig, lua, no_tab};
use super::script_secrets::{host, identity, vault_with};
use super::*;
use crate::automation::parameters::{Asking, Decision, Declared};
use crate::session::test_support::LockedLogin;
use crate::session_lock::UnlockHub;

const PASSWORD: &str = "pw-0475-never-shown";
const DECLARED: &str = "[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n\
                        [[parameter]]\nname = \"account\"\ntype = \"string\"\n";
const PRINTS: &str = "print(transitus.args.folder)";

fn bind(entry: &mut ScriptEntry, parameter: &str, id: CredentialRef, field: VaultField) {
    entry.parameter_mut(parameter).vault = Some(VaultRef { entry: id, field });
}

/// `job.lua` declaring `folder` and `account`, with `entry` applied.
fn declared(ask: &str, entry: &ScriptEntry) -> Declared {
    let source = lua("", &format!("ask = \"{ask}\"\n{DECLARED}"), PRINTS);
    Declared::of(Parameters::parse(&source, "--").expect("parameters"))
        .with_settings(entry, &RunScope::default())
}

/// Puts an entry with a host, a username and a custom `Folder` field in the vault of `slot`.
fn put_entry(slot: &VaultSlot) -> CredentialRef {
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())))
        .with_username("deploy")
        .and_then(|entry| entry.with_host("web.example"))
        .and_then(|entry| entry.with_fields(&[CustomField::new("Folder", "/srv/web")]))
        .expect("entry");
    let id = entry.id;
    slot.get()
        .expect("vault")
        .lock()
        .expect("vault")
        .put_entry(&entry)
        .expect("put");
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panel_run_reads_the_vault_field_before_it_decides_and_the_script_gets_the_text() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[]);
    let id = put_entry(&slot);
    let mut rig = Rig::with_vault(no_tab(), slot, |_| {});
    rig.write("job.lua", &lua("", DECLARED, PRINTS));
    ScriptSettings::in_config_dir(rig.h.dir.path())
        .update(&identity("job.lua"), |entry| {
            bind(entry, "folder", id, VaultField::Custom("Folder".into()));
        })
        .expect("settings");

    let task = rig.run("job.lua");
    assert!(
        !rig.automation.has_prompt(),
        "the vault field is the value of the required parameter"
    );
    assert!(!rig.attempted, "not attempted before the vault is read");
    let delivered = rig.deliver(task);
    let attempted = rig.attempted;
    let (succeeded, lines) = rig.finished().await;

    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["/srv/web"]);
    assert!(attempted, "the run was attempted once the vault was read");
    assert!(!format!("{delivered:?}").contains(PASSWORD));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_form_shows_the_vault_field_and_a_gone_entry_falls_back_to_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let slot = vault_with(dir.path(), &[]);
    let id = put_entry(&slot);
    let (hub, _asked) = UnlockHub::new();
    let gui = host(&slot, &hub);
    let mut entry = ScriptEntry::default();
    bind(&mut entry, "folder", id, VaultField::Host);
    bind(&mut entry, "account", id, VaultField::Username);
    let mut gone = ScriptEntry::default();
    bind(
        &mut gone,
        "folder",
        CredentialRef::random(),
        VaultField::Host,
    );
    let origin = CallOrigin::new("job.lua", true);
    let read = |entry: &ScriptEntry| {
        let declared = declared("always", entry);
        let requests = declared.vault_requests(&BTreeMap::new());
        declared.read_vault(requests, &gui, &origin)
    };

    let shown = read(&entry).await.expect("read");
    let fallen = read(&gone).await.expect("read");

    let Decision::Ask(fields) = shown.decide(&BTreeMap::new(), Asking::ByScript) else {
        panic!("ask = always opens the form");
    };
    let defaults: Vec<_> = fields.iter().map(|field| field.default.clone()).collect();
    assert_eq!(
        defaults,
        [
            Some(FormValue::Text("web.example".into())),
            Some(FormValue::Text("deploy".into()))
        ]
    );
    assert_eq!(fallen.stale().len(), 1);
    assert!(
        fallen.stale()[0].reason.contains("no longer exists"),
        "{:?}",
        fallen.stale()
    );
    let Decision::Ask(fields) = fallen.decide(&BTreeMap::new(), Asking::ByScript) else {
        panic!("ask = always opens the form");
    };
    assert_eq!(fields[0].default, None, "no value: the form asks for it");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_field_of_a_vault_that_cannot_be_read_takes_the_next_default_and_says_why() {
    let (hub, _asked) = UnlockHub::new();
    let unopened = VaultSlot::default();
    unopened.mark_unopened();
    let cases = [
        (unopened, "the vault could not be opened"),
        (VaultSlot::default(), "there is no vault"),
    ];
    let mut entry = ScriptEntry::default();
    bind(
        &mut entry,
        "folder",
        CredentialRef::random(),
        VaultField::Host,
    );
    let source = lua(
        "",
        "[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n\
         default = \"/srv/next\"\n",
        PRINTS,
    );

    for (slot, reason) in cases {
        let declared = Declared::of(Parameters::parse(&source, "--").expect("parameters"))
            .with_settings(&entry, &RunScope::default());
        let requests = declared.vault_requests(&BTreeMap::new());

        let read = declared
            .read_vault(
                requests,
                &host(&slot, &hub),
                &CallOrigin::new("job.lua", true),
            )
            .await
            .expect("the run is not refused");

        let reasons: Vec<_> = read.stale().iter().map(|stale| &stale.reason).collect();
        assert_eq!(reasons, [reason]);
        let Decision::Run(args) = read.decide(&BTreeMap::new(), Asking::ByScript) else {
            panic!("the next default stands in");
        };
        assert_eq!(args["folder"], "/srv/next");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_vault_is_unlocked_once_per_run_and_a_skip_fails_the_run_by_name() {
    let mut login = LockedLogin::new(Some("deploy"), PASSWORD);
    let (events, _) = mpsc::unbounded_channel();
    let gui = Arc::new(GuiHost::new(events, login.slot()).with_unlock(Some(login.hub.clone())));
    let mut entry = ScriptEntry::default();
    bind(&mut entry, "folder", login.id, VaultField::Username);
    bind(&mut entry, "account", login.id, VaultField::Username);
    let origin = CallOrigin::new("job.lua", true);
    let read = |gui: Arc<GuiHost>| {
        let declared = declared("missing", &entry);
        let requests = declared.vault_requests(&BTreeMap::new());
        let origin = origin.clone();
        tokio::spawn(async move { declared.read_vault(requests, &gui, &origin).await })
    };

    let unlocked = read(gui.clone());
    login.request().await;
    login.answer_at(true, Instant::now());
    let declared = unlocked.await.expect("task").expect("unlocked");
    let once = !login.has_request();
    login.lock();
    let skipped = read(gui);
    login.request().await;
    login.answer_at(false, Instant::now());
    let reason = skipped.await.expect("task").expect_err("skipped");

    assert!(once, "one unlock request for both parameters");
    assert!(
        reason.contains("`folder`") && reason.contains("locked"),
        "{reason}"
    );
    let Decision::Run(args) = declared.decide(&BTreeMap::new(), Asking::ByScript) else {
        panic!("every value is known");
    };
    assert_eq!(args["folder"], "deploy");
    assert_eq!(args["account"], "deploy");
    assert!(!format!("{args:?}{declared:?}").contains(PASSWORD));
}
