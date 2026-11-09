//! The process-wide wait for `bw lock` calls, which a process runs after its final lock. A
//! test binary of its own: the wait sees every lock the process started.

mod support;

use std::time::{Duration, Instant};

use support::{DataDir, Fake, PASSWORD, password, script};
use transitus_vault::CredentialSource;

#[test]
fn the_process_waits_for_background_locks_with_a_bound() {
    let mut slow_lock = script();
    slow_lock["sleep_ms"] = serde_json::json!({ "lock": 2000 });
    let fake = Fake::new(slow_lock);
    let source = fake.source(DataDir::Isolated);
    source.unlock(password(PASSWORD)).expect("unlock");
    assert!(transitus_vault_bitwarden::wait_for_locks(Duration::ZERO));

    source.lock();
    let started = Instant::now();
    assert!(!transitus_vault_bitwarden::wait_for_locks(
        Duration::from_millis(200)
    ));
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert!(transitus_vault_bitwarden::wait_for_locks(
        Duration::from_secs(20)
    ));
    assert!(fake.finished("lock"));
}
