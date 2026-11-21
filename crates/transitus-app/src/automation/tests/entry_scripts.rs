//! `vault.resolve` of an entry that lists the scripts allowed to read it.

use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, ScriptIdentity};
use transitus_script::api::{CallOrigin, ErrorKind};
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use crate::automation::host::GuiHost;
use crate::session_lock::VaultSlot;

const PASSWORD: &str = "s3cret-for-a-only";

struct Rig {
    _dir: tempfile::TempDir,
    host: Arc<GuiHost>,
    vault: Arc<Mutex<Vault>>,
    entry: CredentialRef,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("vault");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())));
        vault.put_entry(&entry).expect("entry");
        let vault = Arc::new(Mutex::new(vault));
        let slot = VaultSlot::with_sources(Some(Arc::clone(&vault)), Default::default());
        let (events, _rx) = mpsc::unbounded_channel();
        Self {
            _dir: dir,
            host: Arc::new(GuiHost::new(events, slot)),
            vault,
            entry: entry.id,
        }
    }

    fn allow_only(&self, scripts: &[&str]) {
        let scripts: Vec<ScriptIdentity> = scripts.iter().map(|script| identity(script)).collect();
        self.vault
            .lock()
            .expect("vault")
            .set_allowed_scripts(self.entry, &scripts)
            .expect("allowed scripts");
    }

    async fn read_as(&self, script: Option<&str>) -> Result<Secret<String>, ErrorKind> {
        let origin = CallOrigin::new("run", false).with_script(script.map(identity));
        self.host
            .password_as(&origin, self.entry)
            .await
            .map_err(|err| err.kind)
    }
}

fn identity(script: &str) -> ScriptIdentity {
    ScriptIdentity::parse(script).expect("identity")
}

#[tokio::test]
async fn an_entry_restricted_to_script_a_is_refused_to_script_b_and_to_a_caller_without_a_script() {
    let rig = Rig::new();
    rig.allow_only(&["net/a.lua"]);

    let a = rig.read_as(Some("net/a.lua")).await.expect("a is listed");

    assert_eq!(a.expose_secret(), PASSWORD);
    for caller in [Some("net/b.lua"), None] {
        assert_eq!(
            rig.read_as(caller).await.err(),
            Some(ErrorKind::PermissionDenied),
            "{caller:?}"
        );
    }
}

#[tokio::test]
async fn an_entry_without_a_list_is_read_by_every_script_and_clearing_the_list_lifts_it() {
    let rig = Rig::new();

    rig.read_as(Some("net/b.lua")).await.expect("no list");
    rig.allow_only(&["net/a.lua"]);
    assert!(rig.read_as(Some("net/b.lua")).await.is_err());
    rig.allow_only(&[]);

    rig.read_as(Some("net/b.lua")).await.expect("list cleared");
}
