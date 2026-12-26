//! Tests of the plain values behind the update UI: which status shows which indicator, the plain
//! text of release notes and the sentence for each class of failure.

use std::path::PathBuf;

use iced::keyboard::key::Named;
use semver::Version;
use transitus_update::install::MsiExitStatus;
use transitus_update::{
    DeferredUntil, InstallDecision, InstallError, UpdateCheckError, UpdateFailure, UpdateInfo,
};

use super::*;
use crate::dialogs::keys::harness::Ui;

fn v(major: u64, minor: u64) -> Version {
    Version::new(major, minor, 0)
}

fn available() -> UpdateStatus {
    UpdateStatus::Available {
        info: Box::new(UpdateInfo {
            version: v(1, 2),
            running: v(1, 1),
            download_size: Some(1024),
            release_notes: None,
            release_notes_markdown: None,
            release_page: None,
            remembered: false,
        }),
        decision: InstallDecision::NotifyOnly,
    }
}

#[test]
fn the_glow_pulses_between_its_trough_and_full_strength_once_per_period() {
    let at = |millis| GlowPulse::level_at(Duration::from_millis(millis));
    let period = GlowPulse::PERIOD.as_millis() as u64;
    assert!((at(0) - 1.0).abs() < 1e-6, "full strength at the start");
    assert!(
        (at(period / 2) - GlowPulse::TROUGH).abs() < 1e-6,
        "weakest halfway"
    );
    assert!((at(period) - at(0)).abs() < 1e-4, "periodic");
    assert!((at(period * 3 + period / 2) - GlowPulse::TROUGH).abs() < 1e-3);
    for millis in (0..period * 2).step_by(25) {
        let level = at(millis);
        assert!(
            (GlowPulse::TROUGH - 1e-6..=1.0 + 1e-6).contains(&level),
            "{millis}: {level}"
        );
    }
}

#[test]
fn the_pulse_starts_at_its_first_tick_and_rests_at_full_strength_before() {
    let mut pulse = GlowPulse::default();
    assert_eq!(pulse.level(), 1.0);
    let start = Instant::now();
    pulse.tick(start);
    assert_eq!(pulse.level(), 1.0, "the first tick is the start");
    pulse.tick(start + GlowPulse::PERIOD / 2);
    assert!((pulse.level() - GlowPulse::TROUGH).abs() < 1e-4);
}

#[test]
fn the_glow_moves_only_with_an_offer_and_when_the_os_allows_motion() {
    assert!(GlowPulse::wanted(true, SystemMotion::Allowed));
    assert!(!GlowPulse::wanted(true, SystemMotion::Reduced));
    assert!(!GlowPulse::wanted(false, SystemMotion::Allowed));
    assert!(!GlowPulse::wanted(false, SystemMotion::Reduced));
}

#[test]
fn only_an_update_that_waits_for_the_user_is_an_offer() {
    let manual = UpdateStatus::ManualInstall {
        version: v(1, 2),
        package: PathBuf::from("transitus.deb"),
    };
    let restart = UpdateStatus::RestartRequired { version: v(1, 2) };
    for (status, label) in [
        (available(), "Update 1.2.0 available"),
        (manual, "Update 1.2.0 downloaded"),
        (restart, "Restart to finish the update"),
    ] {
        let offer = Offer::of_status(&status).unwrap_or_else(|| panic!("{status:?}"));
        assert_eq!(offer.version, "1.2.0", "{status:?}");
        assert_eq!(offer.label, label, "{status:?}");
    }
    for status in [
        UpdateStatus::Disabled,
        UpdateStatus::Idle { last_check: None },
        UpdateStatus::Checking,
        UpdateStatus::UpToDate,
        UpdateStatus::Downloading { done: 1, total: 2 },
        UpdateStatus::Ready,
        UpdateStatus::Applying,
        UpdateStatus::InstallerLaunched { version: v(1, 2) },
        UpdateStatus::Deferred {
            version: v(1, 2),
            until: DeferredUntil::NextStart,
        },
        failed_install(InstallError::Cancelled),
    ] {
        assert_eq!(Offer::of_status(&status), None, "{status:?}");
    }
}

fn failed_install(error: InstallError) -> UpdateStatus {
    UpdateStatus::Failed {
        error: UpdateFailure::Install(error),
        retryable: false,
    }
}

#[test]
fn statuses_with_nothing_to_say_show_no_indicator() {
    for status in [
        UpdateStatus::Disabled,
        UpdateStatus::Idle { last_check: None },
        UpdateStatus::Checking,
        UpdateStatus::UpToDate,
    ] {
        assert_eq!(Indicator::of_status(&status), None, "{status:?}");
    }
}

#[test]
fn each_status_with_news_shows_its_own_text_and_pill_kind() {
    let cases = [
        (available(), PillKind::Active, "Update 1.2.0 available"),
        (
            UpdateStatus::Downloading {
                done: 42,
                total: 100,
            },
            PillKind::Running,
            "Downloading update 42 percent",
        ),
        (
            UpdateStatus::Downloading { done: 5, total: 0 },
            PillKind::Running,
            "Downloading update",
        ),
        (UpdateStatus::Ready, PillKind::Running, "Installing update"),
        (
            UpdateStatus::Applying,
            PillKind::Running,
            "Installing update",
        ),
        (
            UpdateStatus::InstallerLaunched { version: v(1, 2) },
            PillKind::Running,
            "Installing update",
        ),
        (
            UpdateStatus::RestartRequired { version: v(1, 2) },
            PillKind::Success,
            "Restart to finish the update",
        ),
        (
            UpdateStatus::ManualInstall {
                version: v(1, 2),
                package: PathBuf::from("transitus.deb"),
            },
            PillKind::Success,
            "Update 1.2.0 downloaded",
        ),
        (
            UpdateStatus::Deferred {
                version: v(1, 2),
                until: DeferredUntil::NextStart,
            },
            PillKind::Success,
            "Update 1.2.0 installs on next start",
        ),
        (
            UpdateStatus::Deferred {
                version: v(1, 2),
                until: DeferredUntil::SessionsClose,
            },
            PillKind::Success,
            "Update 1.2.0 installs when sessions close",
        ),
    ];
    for (status, kind, text) in cases {
        let indicator = Indicator::of_status(&status).unwrap_or_else(|| panic!("{status:?}"));
        assert_eq!(indicator.text, text, "{status:?}");
        assert_eq!(indicator.kind, kind, "{status:?}");
        assert!(
            !indicator.text.is_empty(),
            "never color alone: {status:?} has words"
        );
    }
}

#[test]
fn a_cancelled_download_reads_as_paused_and_other_failures_as_failed() {
    let paused = Indicator::of_status(&failed_install(InstallError::Cancelled)).expect("paused");
    assert_eq!(paused.text, "Download paused");
    assert_eq!(paused.kind, PillKind::Warning);

    let failed = Indicator::of_status(&failed_install(InstallError::BadPackage("x".to_owned())))
        .expect("failed");
    assert_eq!(failed.text, "Update failed");
    assert_eq!(failed.kind, PillKind::Warning);

    let check = Indicator::of_status(&UpdateStatus::Failed {
        error: UpdateFailure::Check(UpdateCheckError::Network("down".to_owned())),
        retryable: true,
    })
    .expect("check failed");
    assert_eq!(check.text, "Update check failed");
    assert_eq!(check.kind, PillKind::Warning);
}

#[test]
fn the_installer_result_notice_names_the_version_and_the_outcome() {
    let done = Indicator::of_notice(&MsiInstallResult::Succeeded { version: v(1, 2) });
    assert_eq!(done.text, "Update 1.2.0 installed");
    assert_eq!(done.kind, PillKind::Success);

    let failed = Indicator::of_notice(&MsiInstallResult::Failed {
        version: v(1, 2),
        status: MsiExitStatus::Failure,
        log: PathBuf::from("msi.log"),
    });
    assert_eq!(failed.text, "Update 1.2.0 was not installed");
    assert_eq!(failed.kind, PillKind::Warning);
}

#[test]
fn a_right_click_dismisses_the_installer_notice_as_a_notice_and_a_status_as_a_pill() {
    use crate::panels::focus_probe::Probe;

    let right = [iced::Event::Mouse(iced::mouse::Event::ButtonPressed(
        iced::mouse::Button::Right,
    ))];
    let at = iced::Point::new(8.0, 8.0);

    let notice = Indicator::of_notice(&MsiInstallResult::Succeeded { version: v(1, 2) });
    let sent = Probe::new(notice.view()).send_at(&right, at);
    assert!(
        matches!(sent.as_slice(), [Message::DismissNotice]),
        "{sent:?}"
    );

    let status = Indicator::of_status(&available()).expect("indicator");
    let sent = Probe::new(status.view()).send_at(&right, at);
    assert!(
        matches!(sent.as_slice(), [Message::DismissPill]),
        "{sent:?}"
    );
}

#[test]
fn download_percent_is_bounded_and_unknown_without_a_total() {
    assert_eq!(percent(0, 0), None);
    assert_eq!(percent(0, 200), Some(0));
    assert_eq!(percent(50, 200), Some(25));
    assert_eq!(percent(200, 200), Some(100));
    assert_eq!(percent(500, 200), Some(100), "never above 100");
    assert_eq!(percent(u64::MAX, u64::MAX), Some(100));
}

#[test]
fn the_indicator_is_a_focusable_button_that_opens_the_dialog() {
    let indicator = Indicator::of_status(&available()).expect("indicator");
    let mut ui = Ui::new(indicator.view());
    assert_eq!(ui.focusables().len(), 1, "one tab stop");
    ui.tab();
    assert_eq!(ui.focused(), Some(Ui::<Message>::named(INDICATOR_ID)));
    assert_eq!(ui.tap(Named::Enter), vec![Message::Open]);
    assert_eq!(ui.tap(Named::Space), vec![Message::Open]);
}

#[test]
fn the_indicator_is_drawn_as_a_pill_of_its_kind_with_its_text() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    for (status, kind) in [
        (available(), PillKind::Active),
        (UpdateStatus::Ready, PillKind::Running),
        (
            UpdateStatus::RestartRequired { version: v(1, 2) },
            PillKind::Success,
        ),
        (
            failed_install(InstallError::BadPackage("x".to_owned())),
            PillKind::Warning,
        ),
    ] {
        let indicator = Indicator::of_status(&status).expect("indicator");
        assert_eq!(
            collect::<Part, Message>(indicator.view()),
            [Part::Pill(kind, indicator.text.clone())],
            "{status:?}"
        );
    }
}

#[test]
fn notes_lose_control_characters_and_keep_their_lines() {
    let raw = "Fixes\r\n- one\r- two\n\ttabbed\x1b[31m red\x07\x00 end";
    let clean = PlainText::clean(raw);
    assert_eq!(clean, "Fixes\n- one\n- two\n    tabbed[31m red end");
    assert!(!clean.chars().any(|c| c.is_control() && c != '\n'));
}

#[test]
fn notes_lose_characters_that_reorder_text() {
    let clean = PlainText::clean("safe \u{202e}gnp.exe\u{202c} \u{2066}x\u{2069}\u{200b}\u{feff}");
    assert_eq!(clean, "safe gnp.exe x");
}

#[test]
fn markup_and_links_stay_literal_text() {
    let raw = "<b>bold</b> [click](https://evil.example) <a href=\"x\">y</a>";
    assert_eq!(
        PlainText::clean(raw),
        raw,
        "no markup is interpreted or removed"
    );
}

#[test]
fn notes_are_cut_at_the_size_bound_on_a_character_boundary() {
    let long = "\u{20ac}".repeat(MAX_RELEASE_NOTES_BYTES);
    let clean = PlainText::clean(&long);
    assert!(clean.len() <= MAX_RELEASE_NOTES_BYTES, "{}", clean.len());
    assert!(clean.len() > MAX_RELEASE_NOTES_BYTES - 4);
    assert!(clean.chars().all(|c| c == '\u{20ac}'));

    let exact = "a".repeat(MAX_RELEASE_NOTES_BYTES);
    assert_eq!(PlainText::clean(&exact), exact);
    assert_eq!(
        PlainText::clean(&format!("{exact}b")).len(),
        MAX_RELEASE_NOTES_BYTES
    );
}

#[test]
fn notes_of_only_control_characters_are_empty() {
    assert_eq!(PlainText::clean("\x1b\x00\x07 \n\t"), "");
}

fn class_of(error: UpdateFailure) -> FailureClass {
    FailureClass::of(&error)
}

#[test]
fn every_error_class_has_a_short_sentence_and_actions() {
    let path = PathBuf::from("updates");
    let cases = [
        (
            UpdateFailure::Check(UpdateCheckError::Network("x".to_owned())),
            FailureClass::Network,
        ),
        (
            UpdateFailure::Check(UpdateCheckError::Incomplete {
                received: 1,
                expected: 2,
            }),
            FailureClass::Network,
        ),
        (
            UpdateFailure::Check(UpdateCheckError::HttpStatus(503)),
            FailureClass::Server,
        ),
        (
            UpdateFailure::Check(UpdateCheckError::RateLimited { retry_after: None }),
            FailureClass::Server,
        ),
        (
            UpdateFailure::Check(UpdateCheckError::InvalidTag("x".to_owned())),
            FailureClass::InvalidRelease,
        ),
        (
            UpdateFailure::Check(UpdateCheckError::ManifestVersionMismatch {
                release: v(1, 2),
                manifest: v(1, 3),
            }),
            FailureClass::Rejected,
        ),
        (
            UpdateFailure::Install(InstallError::Download(UpdateCheckError::Network(
                "x".to_owned(),
            ))),
            FailureClass::Network,
        ),
        (
            UpdateFailure::Install(InstallError::BadPackage("x".to_owned())),
            FailureClass::Rejected,
        ),
        (
            UpdateFailure::Install(InstallError::VersionMismatch {
                release: v(1, 2),
                manifest: v(1, 3),
            }),
            FailureClass::Rejected,
        ),
        (
            UpdateFailure::Install(InstallError::Disabled),
            FailureClass::Policy,
        ),
        (
            UpdateFailure::Install(InstallError::NotInstallable("dev")),
            FailureClass::Unsupported,
        ),
        (
            UpdateFailure::Install(InstallError::NoMatchingAsset {
                kind: "deb",
                os: "linux",
                arch: "x86_64",
            }),
            FailureClass::NoPackage,
        ),
        (
            UpdateFailure::Install(InstallError::Cancelled),
            FailureClass::Paused,
        ),
        (
            UpdateFailure::Install(InstallError::NotWritable {
                path: path.clone(),
                message: "denied".to_owned(),
            }),
            FailureClass::NotWritable(path.clone()),
        ),
        (
            UpdateFailure::Install(InstallError::InsufficientSpace {
                path: path.clone(),
                needed: 10,
                available: 1,
            }),
            FailureClass::NoSpace {
                path: path.clone(),
                needed: 10,
                available: 1,
            },
        ),
        (
            UpdateFailure::Install(InstallError::ElevationDeclined),
            FailureClass::Elevation,
        ),
        (
            UpdateFailure::Install(InstallError::RestartPending),
            FailureClass::RestartPending,
        ),
        (
            UpdateFailure::Install(InstallError::ApplyInProgress),
            FailureClass::ApplyInProgress,
        ),
        (
            UpdateFailure::Install(InstallError::ApplyFailed("x".to_owned())),
            FailureClass::Apply,
        ),
        (
            UpdateFailure::Install(InstallError::RollbackIncomplete {
                rollback: path.clone(),
                message: "x".to_owned(),
            }),
            FailureClass::RollbackIncomplete(path),
        ),
    ];
    for (error, class) in cases {
        assert_eq!(class_of(error.clone()), class, "{error:?}");
        let sentence = class.sentence();
        assert!(!sentence.is_empty(), "{class:?}");
        assert!(sentence.len() < 200, "short: {sentence}");
    }
}

#[test]
fn the_sentences_never_echo_what_the_server_or_the_error_said() {
    let class = class_of(UpdateFailure::Install(InstallError::BadPackage(
        "SECRET-DETAIL".to_owned(),
    )));
    assert!(!class.sentence().contains("SECRET-DETAIL"));
    let class = class_of(UpdateFailure::Check(UpdateCheckError::Network(
        "SECRET-DETAIL".to_owned(),
    )));
    assert!(!class.sentence().contains("SECRET-DETAIL"));
}

#[test]
fn integrity_and_signature_failures_say_rejected_and_nothing_changed() {
    let sentence = FailureClass::Rejected.sentence();
    assert!(sentence.contains("rejected"), "{sentence}");
    assert!(sentence.contains("Nothing was changed"), "{sentence}");
    assert!(FailureClass::Rejected.is_rejection());
    assert!(!FailureClass::Network.is_rejection());
}

#[test]
fn an_incomplete_rollback_names_where_the_previous_files_are() {
    let class = FailureClass::RollbackIncomplete(PathBuf::from("C:/Apps/Transitus/previous"));
    assert!(class.sentence().contains("previous"));
    assert!(class.sentence().contains("Apps"));
}

#[test]
fn installer_failures_say_what_to_do_next() {
    for status in [
        MsiExitStatus::RebootRequired,
        MsiExitStatus::Cancelled,
        MsiExitStatus::Failure,
        MsiExitStatus::AnotherInstallInProgress,
        MsiExitStatus::Other(1),
        MsiExitStatus::Unknown,
    ] {
        assert!(!installer_next_step(status).is_empty(), "{status:?}");
    }
    assert!(installer_next_step(MsiExitStatus::RebootRequired).contains("Restart Windows"));
}

#[test]
fn the_installer_log_folder_is_the_parent_of_its_log() {
    let failed = MsiInstallResult::Failed {
        version: v(1, 2),
        status: MsiExitStatus::Failure,
        log: PathBuf::from("updates").join("msi.log"),
    };
    assert_eq!(installer_log_dir(&failed), Some(Path::new("updates")));
    assert_eq!(
        installer_log_dir(&MsiInstallResult::Succeeded { version: v(1, 2) }),
        None
    );
}
