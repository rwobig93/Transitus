//! Locking every live source at the end of a process. A test binary of its own: the call
//! locks every source the process unlocked, also those of other tests.

mod support;

use std::time::Duration;

use support::{DataDir, Fake, PASSWORD, password, script};
use transitus_vault::{CredentialSource, SourceState};

#[test]
fn an_unlocked_source_that_is_still_alive_gets_bw_lock() {
    let mut slow_lock = script();
    slow_lock["sleep_ms"] = serde_json::json!({ "lock": 800 });
    let fake = Fake::new(slow_lock);
    let source = fake.source(DataDir::Isolated);
    source.unlock(password(PASSWORD)).expect("unlock");

    assert!(transitus_vault_bitwarden::lock_all_and_wait(
        Duration::from_secs(20)
    ));
    assert!(fake.finished("lock"));
    assert_eq!(fake.calls_named("lock").len(), 1);
    assert_eq!(source.state(), SourceState::Locked);

    assert!(transitus_vault_bitwarden::lock_all_and_wait(
        Duration::from_secs(20)
    ));
    drop(source);
    assert_eq!(fake.calls_named("lock").len(), 1);
}
