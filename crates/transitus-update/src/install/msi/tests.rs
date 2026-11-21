//! The msiexec log parser, the install record and the result read back on the next start.
//!
//! Fixtures in `fixtures/` are msiexec verbose log tails in msiexec's own encoding (UTF-16LE with
//! a byte order mark, CRLF lines). `missing-package.log` is a real log, captured with
//! `msiexec /i C:\nonexistent\nothing.msi /qn /l*v` (msiexec exit 1619, engine status 3); the
//! others follow the same line format for the results the updater maps.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use semver::Version;

use super::record::{MAX_LOG_TAIL_BYTES, parse_exit_status, read_exit_status};
use super::*;

fn v(text: &str) -> Version {
    Version::parse(text).expect("test version")
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/install/msi/fixtures")
        .join(name)
}

fn decode_utf16(bytes: &[u8]) -> String {
    assert_eq!(
        &bytes[..2],
        &[0xFF, 0xFE],
        "msiexec logs start with a UTF-16LE mark"
    );
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16(&units).expect("UTF-16")
}

fn encode_utf16(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes
}

fn fixture_text(name: &str) -> String {
    decode_utf16(&fs::read(fixture(name)).expect("fixture"))
}

#[test]
fn msiexec_log_fixtures_map_to_their_status() {
    for (name, status) in [
        ("success.log", MsiExitStatus::Success),
        ("cancelled.log", MsiExitStatus::Cancelled),
        ("failure.log", MsiExitStatus::Failure),
        (
            "another-install.log",
            MsiExitStatus::AnotherInstallInProgress,
        ),
        ("reboot.log", MsiExitStatus::RebootRequired),
        ("missing-package.log", MsiExitStatus::Other(3)),
    ] {
        assert_eq!(read_exit_status(&fixture(name)), status, "{name}");
    }
    assert_eq!(MsiExitStatus::Failure.code(), Some(1603));
    assert_eq!(
        MsiExitStatus::from_code(3010),
        MsiExitStatus::RebootRequired
    );
    assert_eq!(MsiExitStatus::Unknown.code(), None);
}

#[test]
fn a_log_without_a_byte_order_mark_is_read_as_8_bit_text() {
    let temp = tempfile::tempdir().unwrap();
    let log = temp.path().join("ansi.log");
    fs::write(&log, fixture_text("failure.log")).unwrap();

    assert_eq!(read_exit_status(&log), MsiExitStatus::Failure);
}

#[test]
fn a_missing_truncated_or_malformed_log_is_result_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = temp.path().join(name);
        fs::write(&path, encode_utf16(text)).unwrap();
        path
    };
    let success = fixture_text("success.log");
    let cut = success.find("MainEngineThread").expect("result line");

    let unknown = [
        temp.path().join("missing.log"),
        temp.path().to_path_buf(),
        write("empty.log", ""),
        // msiexec still running, or the log cut off before the result.
        write("truncated.log", &success[..cut]),
        // The result line itself cut off: `0` could be the start of any number.
        write(
            "cut-number.log",
            &success[..cut + "MainEngineThread is returning 0".len()],
        ),
        write("words.log", "MainEngineThread is returning zero\r\n"),
        write("signed.log", "MainEngineThread is returning -1\r\n"),
        write("suffix.log", "MainEngineThread is returning 0x0\r\n"),
        write("huge.log", "MainEngineThread is returning 99999999999\r\n"),
    ];
    for path in unknown {
        assert_eq!(
            read_exit_status(&path),
            MsiExitStatus::Unknown,
            "{}",
            path.display()
        );
    }
    assert_eq!(MsiExitStatus::Unknown.to_string(), "result unknown");
}

#[test]
fn only_the_bounded_tail_of_the_log_is_read() {
    let temp = tempfile::tempdir().unwrap();
    let filler = "MSI (s) (A8:5C) [12:00:04:610]: Executing op: ProgressTotal(Total=1,Type=1,ByteEquivalent=1)\r\n"
        .repeat(MAX_LOG_TAIL_BYTES as usize / 50);

    let early = temp.path().join("early.log");
    fs::write(
        &early,
        encode_utf16(&format!("MainEngineThread is returning 0\r\n{filler}")),
    )
    .unwrap();
    assert_eq!(
        read_exit_status(&early),
        MsiExitStatus::Unknown,
        "a result before the tail is not read"
    );

    // An odd number of filler bytes before the tail must not shift the UTF-16 decoding.
    for pad in ["", "x"] {
        let late = temp.path().join(format!("late{pad}.log"));
        fs::write(
            &late,
            encode_utf16(&format!(
                "{pad}{filler}MSI (c) (3C:28) [12:00:05:161]: MainEngineThread is returning 1603\r\n"
            )),
        )
        .unwrap();
        assert_eq!(
            read_exit_status(&late),
            MsiExitStatus::Failure,
            "pad {pad:?}"
        );
    }
}

#[test]
fn the_last_result_line_wins() {
    assert_eq!(
        parse_exit_status(
            "MSI (s): MainEngineThread is returning 0\r\nMSI (c): MainEngineThread is returning 3010\r\n"
        ),
        Some(MsiExitStatus::RebootRequired)
    );
    assert_eq!(parse_exit_status("no result here\r\n"), None);
}

fn record(dir: &Path) -> MsiInstallRecord {
    MsiInstallRecord {
        from: v("1.0.0"),
        to: v("1.1.0"),
        log: dir.join("transitus-1.1.0-windows-x86_64.msi.log"),
        scope: MsiScope::PerMachine,
        started_at: UNIX_EPOCH + Duration::from_secs(1_790_000_000),
        installed_exe: dir
            .join("Program Files")
            .join("Transitus")
            .join("transitus.exe"),
        msiexec_pid: Some(31337),
        package: Some(dir.join("real").join("transitus-1.1.0-windows-x86_64.msi")),
    }
}

#[test]
fn the_install_record_round_trips() {
    let temp = tempfile::tempdir().unwrap();
    let path = MsiInstallRecord::path_in(temp.path());
    assert_eq!(path, temp.path().join(MSI_PENDING_FILE));
    assert_eq!(MsiInstallRecord::load(&path).unwrap(), None);

    let saved = record(temp.path());
    saved.save(&path).unwrap();
    assert_eq!(MsiInstallRecord::load(&path).unwrap(), Some(saved.clone()));

    let without_pid = MsiInstallRecord {
        msiexec_pid: None,
        scope: MsiScope::PerUser,
        ..saved
    };
    without_pid.save(&path).unwrap();
    assert_eq!(MsiInstallRecord::load(&path).unwrap(), Some(without_pid));
    assert_eq!(
        fs::read_dir(temp.path()).unwrap().count(),
        1,
        "no temporary file is left behind"
    );

    MsiInstallRecord::remove(&path).unwrap();
    MsiInstallRecord::remove(&path).unwrap();
    assert!(!path.exists());
}

#[test]
fn msiexec_gets_plain_paths_without_the_verbatim_prefix() {
    for (given, plain) in [
        (
            r"\\?\C:\Users\me\updates\x.msi",
            r"C:\Users\me\updates\x.msi",
        ),
        (r"\\?\UNC\server\share\x.msi", r"\\server\share\x.msi"),
        (r"C:\Users\me\x.msi", r"C:\Users\me\x.msi"),
        (r"\\?\Volume{0}\x.msi", r"\\?\Volume{0}\x.msi"),
    ] {
        assert_eq!(
            without_verbatim_prefix(PathBuf::from(given)),
            PathBuf::from(plain)
        );
    }
}

#[test]
fn the_held_log_is_next_to_the_package_and_a_record_without_one_still_loads() {
    let temp = tempfile::tempdir().unwrap();
    let path = MsiInstallRecord::path_in(temp.path());
    let saved = record(temp.path());
    assert_eq!(
        saved.held_log(),
        Some(
            temp.path()
                .join("real")
                .join("transitus-1.1.0-windows-x86_64.msi.log")
        )
    );

    let older = MsiInstallRecord {
        package: None,
        ..saved
    };
    older.save(&path).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert!(!text.contains("package"), "{text}");
    let loaded = MsiInstallRecord::load(&path).unwrap().expect("record");
    assert_eq!(loaded, older);
    assert_eq!(loaded.held_log(), None);
}

#[test]
fn a_tampered_or_oversized_record_is_refused() {
    let temp = tempfile::tempdir().unwrap();
    let path = MsiInstallRecord::path_in(temp.path());
    record(temp.path()).save(&path).unwrap();
    let valid: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let elsewhere = temp.path().join("elsewhere").join("x.log");

    for (field, value) in [
        ("schema", serde_json::json!(2)),
        ("to", serde_json::json!("1.0.0")),
        ("to", serde_json::json!("not a version")),
        ("scope", serde_json::json!("everyone")),
        ("log", serde_json::json!(elsewhere)),
        (
            "log",
            serde_json::json!("transitus-1.1.0-windows-x86_64.msi.log"),
        ),
        (
            "log",
            serde_json::json!(temp.path().join("msi-pending.json")),
        ),
        ("installed_exe", serde_json::json!("transitus.exe")),
        ("msiexec_pid", serde_json::json!(-1)),
        (
            "package",
            serde_json::json!("transitus-1.1.0-windows-x86_64.msi"),
        ),
        (
            "package",
            serde_json::json!(temp.path().join("transitus-1.2.0-windows-x86_64.msi")),
        ),
    ] {
        let mut tampered = valid.clone();
        tampered[field] = value.clone();
        fs::write(&path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        let loaded = MsiInstallRecord::load(&path);
        assert!(
            loaded
                .as_ref()
                .is_err_and(|err| err.kind() == std::io::ErrorKind::InvalidData),
            "{field} = {value}: {loaded:?}"
        );
    }

    fs::write(&path, vec![b' '; 64 * 1024]).unwrap();
    assert!(MsiInstallRecord::load(&path).is_err(), "oversized");
}

#[test]
fn the_result_is_success_only_when_the_target_version_runs() {
    let temp = tempfile::tempdir().unwrap();
    let mut failed = record(temp.path());
    failed.log = temp.path().join("transitus-1.1.0-windows-x86_64.msi.log");
    fs::copy(fixture("failure.log"), &failed.log).unwrap();

    assert_eq!(
        failed.install_result(&v("1.1.0")),
        MsiInstallResult::Succeeded {
            version: v("1.1.0")
        },
        "the running version decides, whatever the log says"
    );
    assert_eq!(
        failed.install_result(&v("1.2.0")),
        MsiInstallResult::Succeeded {
            version: v("1.1.0")
        },
        "a newer version than the target also means it is installed"
    );
    assert_eq!(
        failed.install_result(&v("1.0.0")),
        MsiInstallResult::Failed {
            version: v("1.1.0"),
            status: MsiExitStatus::Failure,
            log: failed.log.clone(),
        }
    );

    // A log claiming success while the old version still runs is not a success.
    fs::copy(fixture("success.log"), &failed.log).unwrap();
    assert!(matches!(
        failed.install_result(&v("1.0.0")),
        MsiInstallResult::Failed {
            status: MsiExitStatus::Success,
            ..
        }
    ));
    fs::remove_file(&failed.log).unwrap();
    assert!(matches!(
        failed.install_result(&v("1.0.0")),
        MsiInstallResult::Failed {
            status: MsiExitStatus::Unknown,
            ..
        }
    ));
}

#[test]
fn the_result_is_taken_once_and_a_corrupt_record_is_dropped() {
    let temp = tempfile::tempdir().unwrap();
    let path = MsiInstallRecord::path_in(temp.path());
    let saved = record(temp.path());
    assert_eq!(
        saved.installer_status(),
        MsiExitStatus::Unknown,
        "no log yet"
    );
    fs::copy(fixture("reboot.log"), &saved.log).unwrap();
    assert_eq!(saved.installer_status(), MsiExitStatus::RebootRequired);
    saved.save(&path).unwrap();

    assert_eq!(
        MsiInstallRecord::take_result(&path, &v("1.0.0")),
        Some(MsiInstallResult::Failed {
            version: v("1.1.0"),
            status: MsiExitStatus::RebootRequired,
            log: saved.log.clone(),
        })
    );
    assert!(!path.exists());
    assert_eq!(MsiInstallRecord::take_result(&path, &v("1.0.0")), None);

    fs::write(&path, b"{ not json").unwrap();
    assert_eq!(MsiInstallRecord::take_result(&path, &v("1.1.0")), None);
    assert!(
        !path.exists(),
        "a corrupt record is removed, not reported forever"
    );
}
