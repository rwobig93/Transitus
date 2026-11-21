use std::path::Path;

use super::*;
use crate::settings::policy::toml::load_from_directory;

/// Acceptance criterion: a Linux policy directory owned by a non-root
/// user is ignored (logged and skipped) rather than honored. unix-only:
/// the root-ownership check has no meaning on Windows, and a tempdir on
/// this Windows host has no unix uid to assert against. When the test
/// process itself runs as root (e.g. CI containers), `tempfile` hands
/// back a root-owned directory, which the check under test would honor,
/// so this reassigns ownership to a non-root uid first, proving the
/// check regardless of the running uid. Outside root this reassignment
/// is a no-op path: the tempdir is already non-root-owned.
#[test]
fn non_root_owned_policy_directory_is_ignored() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let policy_file = dir.path().join("10-policy.toml");
    std::fs::write(&policy_file, "session_logging_default = true\n").expect("write policy file");

    let running_as_root = std::fs::metadata(dir.path())
        .expect("tempdir metadata")
        .uid()
        == 0;
    if running_as_root {
        const NON_ROOT_UID: u32 = 65534;
        std::os::unix::fs::chown(dir.path(), Some(NON_ROOT_UID), Some(NON_ROOT_UID))
            .expect("chown tempdir to non-root uid");
        std::os::unix::fs::chown(&policy_file, Some(NON_ROOT_UID), Some(NON_ROOT_UID))
            .expect("chown policy file to non-root uid");
    }

    let (policy, issues) = load_from_directory(dir.path());

    assert_eq!(policy, AdminPolicy::default());
    assert_eq!(
        issues.len(),
        1,
        "an ignored directory is reported: {issues:?}"
    );
    assert_eq!(issues[0].key, "policy directory");
    assert!(issues[0].reason.contains("not owned by root"));
}

/// uid used to stand in for an unprivileged user when the tests run as root.
const NON_ROOT_UID: u32 = 65534;

/// Makes a tempdir for the trust-check tests, or `None` (after saying so)
/// when the process is not root: those tests need a root-owned directory,
/// which an unprivileged user cannot create. CI Linux jobs run as root.
fn root_owned_tempdir(test: &str) -> Option<tempfile::TempDir> {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().expect("tempdir");
    if std::fs::metadata(dir.path())
        .expect("tempdir metadata")
        .uid()
        != 0
    {
        eprintln!("SKIPPED {test}: needs root to create a root-owned directory");
        return None;
    }
    Some(dir)
}

fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("set permissions");
}

/// A root-owned directory that other users can write to lets them add or
/// replace policy files, so it is ignored and reported, whether the extra
/// write bit is group or world. The same directory at 0755 is honored.
#[test]
fn writable_policy_directory_is_ignored() {
    let Some(dir) = root_owned_tempdir("writable_policy_directory_is_ignored") else {
        return;
    };
    std::fs::write(
        dir.path().join("10-policy.toml"),
        "session_logging_default = true\n",
    )
    .expect("write policy file");

    set_mode(dir.path(), 0o755);
    let (policy, issues) = load_from_directory(dir.path());
    assert_eq!(policy.session_logging_default, Some(true));
    assert!(issues.is_empty(), "{issues:?}");

    for mode in [0o777, 0o775, 0o757] {
        set_mode(dir.path(), mode);
        let (policy, issues) = load_from_directory(dir.path());
        assert_eq!(policy, AdminPolicy::default(), "mode {mode:o}");
        assert_eq!(issues.len(), 1, "mode {mode:o}: {issues:?}");
        assert_eq!(issues[0].key, "policy directory");
        assert!(
            issues[0].reason.contains("writable by group or others"),
            "mode {mode:o}: {issues:?}"
        );
    }
}

/// One untrusted file is skipped and reported by name while its
/// root-owned siblings still apply: a file owned by another user, a
/// group-writable and a world-writable file, and a symlink to a good file.
#[test]
fn untrusted_policy_files_are_skipped_while_trusted_siblings_apply() {
    let Some(dir) = root_owned_tempdir("untrusted_policy_files_are_skipped") else {
        return;
    };
    set_mode(dir.path(), 0o755);
    let write = |name: &str, body: &str, mode: u32| {
        let path = dir.path().join(name);
        std::fs::write(&path, body).expect("write policy file");
        set_mode(&path, mode);
        path
    };

    write("10-good.toml", "session_logging_default = true\n", 0o644);
    let foreign = write("20-foreign-owner.toml", "theme = \"Light\"\n", 0o644);
    std::os::unix::fs::chown(&foreign, Some(NON_ROOT_UID), Some(NON_ROOT_UID))
        .expect("chown policy file to non-root uid");
    write(
        "30-group-writable.toml",
        &format!(
            "window_mode = \"SessionList\"\n{}",
            provided_entry("ssh", PROVIDED_A, "Jump")
        ),
        0o664,
    );
    write(
        "40-world-writable.toml",
        "osc52_policy = \"Allow\"\n",
        0o666,
    );
    let target = write("target.txt", "updates_enabled = false\n", 0o644);
    std::os::unix::fs::symlink(&target, dir.path().join("50-symlink.toml"))
        .expect("symlink policy file");
    write("60-good-too.toml", "local_api_enabled = false\n", 0o640);

    let (policy, issues) = load_from_directory(dir.path());

    assert_eq!(policy.session_logging_default, Some(true));
    assert_eq!(policy.local_api_enabled, Some(false));
    assert_eq!(policy.theme, None, "foreign-owned file must be ignored");
    assert_eq!(
        policy.window_mode, None,
        "group-writable file must be ignored"
    );
    assert!(
        policy.protocol_profiles.is_empty(),
        "a profile in a group-writable file must be ignored"
    );
    assert_eq!(
        policy.osc52_policy, None,
        "world-writable file must be ignored"
    );
    assert_eq!(
        policy.updates_enabled, None,
        "symlinked file must be ignored"
    );

    let mut skipped: Vec<(String, &str)> = issues
        .iter()
        .map(|issue| {
            let name = Path::new(&issue.source)
                .file_name()
                .and_then(|name| name.to_str())
                .expect("issue source is a file path")
                .to_string();
            (name, issue.key.as_str())
        })
        .collect();
    skipped.sort();
    assert_eq!(
        skipped,
        [
            ("20-foreign-owner.toml".to_string(), "policy file"),
            ("30-group-writable.toml".to_string(), "policy file"),
            ("40-world-writable.toml".to_string(), "policy file"),
            ("50-symlink.toml".to_string(), "policy file"),
        ]
    );
    assert!(
        issues
            .iter()
            .any(|issue| issue.reason.contains("not owned by root"))
    );
    assert!(
        issues
            .iter()
            .any(|issue| issue.reason.contains("not a regular file"))
    );
}
