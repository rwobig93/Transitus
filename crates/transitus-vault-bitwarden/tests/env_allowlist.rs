//! Variables of the parent process never reach `bw` unless allowlisted. The parent test
//! re-runs this test binary with hostile variables set (setting them in this process would
//! need `unsafe`), and the child test does the checking.

mod support;

use std::process::Command;

use support::{DataDir, Fake, GITHUB, PASSWORD, SESSION, password, script};
use transitus_vault::{CredentialSource, ExternalKind};
use transitus_vault_bitwarden::{DATA_DIR_VAR, INHERITED_ENV, SESSION_VAR};
use uuid::Uuid;

const CHILD_MARKER: &str = "TRANSITUS_FAKE_BW_ENV_CHILD";
const HOSTILE: &[(&str, &str)] = &[
    ("NODE_OPTIONS", "--require /tmp/evil.js"),
    ("NODE_EXTRA_CA_CERTS", "/tmp/evil.pem"),
    ("BW_SESSION", "planted-session"),
    ("BW_PASSWORD", "planted-password"),
    ("BW_CLIENTSECRET", "planted-secret"),
    (DATA_DIR_VAR, "/tmp/planted-data-dir"),
];

#[test]
fn hostile_parent_variables_never_reach_bw() {
    let mut child = Command::new(std::env::current_exe().expect("test binary"));
    child.args([
        "--exact",
        "child_sees_only_allowlisted_variables",
        "--ignored",
        "--test-threads=1",
    ]);
    child.env(CHILD_MARKER, "1");
    for (name, value) in HOSTILE {
        child.env(name, value);
    }
    let output = child.output().expect("run the child test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child test failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "the child test did not run:\n{stdout}"
    );
}

#[test]
#[ignore = "run by hostile_parent_variables_never_reach_bw"]
fn child_sees_only_allowlisted_variables() {
    if std::env::var_os(CHILD_MARKER).is_none() {
        return;
    }
    for mode in [DataDir::UserDefault, DataDir::Isolated] {
        let fake = Fake::new(script());
        let source = fake.source(mode);
        source.unlock(password(PASSWORD)).expect("unlock");
        source
            .fetch(
                Uuid::parse_str(GITHUB).expect("uuid"),
                ExternalKind::Password,
            )
            .expect("fetch");
        let calls = fake.calls();
        assert!(calls.len() >= 3, "{mode:?}");
        for call in calls {
            for (name, value) in &call.env {
                let allowed = INHERITED_ENV
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(name))
                    || name == DATA_DIR_VAR && mode == DataDir::Isolated
                    || name == SESSION_VAR && value == SESSION
                    || name.starts_with("TRANSITUS_BW_") && value == PASSWORD
                    || cfg!(windows) && name == "NoDefaultCurrentDirectoryInExePath";
                assert!(allowed, "{mode:?}: `{name}` reached {:?}", call.args);
            }
            for (name, _) in HOSTILE {
                if *name == DATA_DIR_VAR && mode == DataDir::Isolated {
                    let expected = fake.data_dir.to_string_lossy();
                    assert_eq!(call.env(name), Some(expected.as_ref()));
                } else if *name == SESSION_VAR {
                    assert_ne!(call.env(name), Some("planted-session"));
                } else {
                    assert_eq!(call.env(name), None, "{mode:?}: {name}");
                }
            }
        }
    }
}
