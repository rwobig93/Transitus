use std::path::PathBuf;

use transitus_core::model::{RdpDriveShare, RdpSmartCardShare};
use transitus_display::PointerButton;

use super::*;

const READER: &str = "Test Reader 0";

fn settings(folder: Option<PathBuf>) -> RdpChannelSettings {
    RdpChannelSettings {
        clipboard: ClipboardSharing::Both,
        drive: folder.map(RdpDriveShare::new),
        smartcard: Some(RdpSmartCardShare {
            reader: READER.into(),
            sign_in_without_nla: false,
        }),
        ..RdpChannelSettings::default()
    }
}

fn signing_in() -> RdpChannelSettings {
    RdpChannelSettings {
        smartcard: Some(RdpSmartCardShare {
            reader: READER.into(),
            sign_in_without_nla: true,
        }),
        ..RdpChannelSettings::default()
    }
}

/// Acceptance: a session asking for smart card sign-in gets a reader that turns
/// NLA off for it; under the admin policy it keeps NLA and its reader, and a session that
/// turned NLA off by itself keeps its reader too.
#[test]
fn smart_card_sign_in_follows_the_session_and_the_admin_policy() {
    let (config, channels, notice) = TabChannels::plan(&signing_in(), RdpChannelGate::default());
    let share = config.smartcard.as_ref().expect("the reader");
    assert!(share.signs_in_without_nla() && channels.signs_in_with_card());
    assert!(channels.shares_smartcard() && notice.is_none());

    let (config, channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
    assert!(!config.smartcard.expect("the reader").signs_in_without_nla());
    assert!(!channels.signs_in_with_card());

    let forbidden = RdpChannelGate {
        smartcard_nla_fallback: false,
        ..RdpChannelGate::default()
    };
    let (config, channels, notice) = TabChannels::plan(&signing_in(), forbidden);
    let share = config.smartcard.as_ref().expect("the reader stays");
    assert!(!share.signs_in_without_nla() && !channels.signs_in_with_card());
    assert!(notice.is_none());

    // A session without sign-in (for example a TLS-only one) keeps its reader, no notice.
    let (config, channels, notice) = TabChannels::plan(&settings(None), forbidden);
    assert_eq!(
        config.smartcard.as_ref().map(SmartCardShare::reader),
        Some(READER)
    );
    assert!(channels.shares_smartcard() && !channels.signs_in_with_card());
    assert!(notice.is_none());

    // Smart card redirection itself forbidden: no reader, and no notice.
    let no_cards = RdpChannelGate {
        smartcard_redirection: false,
        ..forbidden
    };
    let (config, _, notice) = TabChannels::plan(&signing_in(), no_cards);
    assert!(config.smartcard.is_none() && notice.is_none());
}

#[test]
fn only_the_clipboard_is_shared_unless_the_session_asks() {
    let (config, channels, notice) =
        TabChannels::plan(&RdpChannelSettings::default(), RdpChannelGate::default());
    assert_eq!(
        config,
        ChannelConfig {
            clipboard: ClipboardSharing::Both,
            ..ChannelConfig::default()
        }
    );
    assert!(!channels.shares_drive() && notice.is_none());
    assert!(!channels.shares_smartcard());

    let no_clipboard = RdpChannelGate {
        clipboard: false,
        ..RdpChannelGate::default()
    };
    let (config, _, _) = TabChannels::plan(&RdpChannelSettings::default(), no_clipboard);
    assert_eq!(config, ChannelConfig::default(), "the admin lock wins");
}

/// Acceptance: a channel the admin policy turns off stays off whatever the
/// session says.
#[test]
fn the_admin_policy_wins_over_the_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let wanted = settings(Some(dir.path().to_owned()));

    let (config, channels, _) = TabChannels::plan(&wanted, RdpChannelGate::default());
    assert_eq!(config.clipboard, ClipboardSharing::Both);
    assert!(config.drive.is_some() && channels.shares_drive());
    assert_eq!(
        config.smartcard.as_ref().map(SmartCardShare::reader),
        Some(READER)
    );
    assert!(channels.shares_smartcard());

    let off = RdpChannelGate {
        clipboard: false,
        drive_redirection: false,
        smartcard_redirection: false,
        smartcard_nla_fallback: false,
        tls_only: false,
        ..RdpChannelGate::default()
    };
    let (config, mut channels, notice) = TabChannels::plan(&wanted, off);
    assert_eq!(config, ChannelConfig::default());
    assert!(!channels.shares_drive() && notice.is_none());
    assert!(!channels.shares_smartcard());
    assert!(!channels.wants_local(&[click()]));
}

/// Audio output is off unless the session turns it on, and the admin lock turns it off
/// whatever the session says.
#[test]
fn audio_output_follows_the_session_and_the_admin_lock_forces_it_off() {
    let (config, channels, _) =
        TabChannels::plan(&RdpChannelSettings::default(), RdpChannelGate::default());
    assert!(!config.audio_output && !channels.uses(Tightened::RdpAudioOutput));

    let playing = RdpChannelSettings {
        audio_output: true,
        ..RdpChannelSettings::default()
    };
    let (config, channels, _) = TabChannels::plan(&playing, RdpChannelGate::default());
    assert!(config.audio_output && channels.uses(Tightened::RdpAudioOutput));

    let locked = RdpChannelGate {
        audio_output: false,
        ..RdpChannelGate::default()
    };
    let (config, channels, notice) = TabChannels::plan(&playing, locked);
    assert!(!config.audio_output, "the admin lock wins");
    assert!(!channels.uses(Tightened::RdpAudioOutput) && notice.is_none());
    assert_eq!(
        config.clipboard,
        ClipboardSharing::Both,
        "only audio is off"
    );
}

/// H.264 reaches the connection only when the session turns it on and the policy allows
/// it; the library place comes from the caller, and none leaves the classic codecs.
#[test]
fn h264_follows_the_session_and_the_admin_lock_forces_it_off() {
    let library = || Some(H264Library::at("/data/openh264/libopenh264.so"));
    let (mut config, mut channels, _) =
        TabChannels::plan(&RdpChannelSettings::default(), RdpChannelGate::default());
    channels.offer_h264(&mut config, library());
    assert_eq!(config.h264, None, "off by default");
    assert!(!channels.uses(Tightened::RdpH264));

    let drawing = RdpChannelSettings {
        h264: true,
        ..RdpChannelSettings::default()
    };
    let (mut config, mut channels, _) = TabChannels::plan(&drawing, RdpChannelGate::default());
    assert_eq!(config.h264, None, "named by offer_h264 only");
    channels.offer_h264(&mut config, library());
    assert_eq!(config.h264, library());
    assert!(channels.uses(Tightened::RdpH264));
    assert_eq!(channels.h264_unavailable(), None);

    let locked = RdpChannelGate {
        h264: false,
        ..RdpChannelGate::default()
    };
    let (mut config, mut channels, _) = TabChannels::plan(&drawing, locked);
    channels.offer_h264(&mut config, library());
    assert_eq!(config.h264, None, "the admin lock wins");
    assert!(!channels.uses(Tightened::RdpH264));
    assert_eq!(
        config.clipboard,
        ClipboardSharing::Both,
        "only H.264 is off"
    );

    let (mut config, mut channels, _) = TabChannels::plan(&drawing, RdpChannelGate::default());
    channels.offer_h264(&mut config, None);
    assert_eq!(config.h264, None);
    assert_eq!(
        channels.h264_unavailable(),
        Some(&H264Unavailable::UnsupportedPlatform)
    );
    channels.connected_h264(Some(H264Unavailable::Missing {
        path: "/data/openh264/libopenh264.so".into(),
    }));
    assert!(matches!(
        channels.h264_unavailable(),
        Some(H264Unavailable::Missing { .. })
    ));
}

/// The pipeline option is independent of H.264 and of the H.264 admin lock.
#[test]
fn the_graphics_pipeline_follows_the_session_whatever_happens_to_h264() {
    let (_, channels, _) =
        TabChannels::plan(&RdpChannelSettings::default(), RdpChannelGate::default());
    assert!(!channels.graphics_pipeline(), "off by default");

    let drawing = RdpChannelSettings {
        graphics_pipeline: true,
        ..RdpChannelSettings::default()
    };
    let (_, channels, _) = TabChannels::plan(&drawing, RdpChannelGate::default());
    assert!(channels.graphics_pipeline());

    let both = RdpChannelSettings {
        h264: true,
        ..drawing
    };
    let locked = RdpChannelGate {
        h264: false,
        ..RdpChannelGate::default()
    };
    let (_, channels, _) = TabChannels::plan(&both, locked);
    assert!(channels.graphics_pipeline(), "the H.264 lock leaves it on");

    let (mut config, mut channels, _) = TabChannels::plan(&both, RdpChannelGate::default());
    channels.offer_h264(&mut config, None);
    assert!(!channels.uses(Tightened::RdpH264));
    assert!(
        channels.graphics_pipeline(),
        "no library keeps the pipeline"
    );
}

#[test]
fn a_read_only_folder_is_shared_read_only_and_the_admin_gate_still_applies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut wanted = settings(Some(dir.path().to_owned()));
    let (config, channels, _) = TabChannels::plan(&wanted, RdpChannelGate::default());
    assert!(!config.drive.expect("shared").is_read_only());
    assert!(channels.shares_drive() && !channels.shares_drive_read_only());

    if let Some(drive) = wanted.drive.as_mut() {
        drive.read_only = true;
    }
    let (config, channels, _) = TabChannels::plan(&wanted, RdpChannelGate::default());
    assert!(config.drive.expect("shared").is_read_only() && channels.shares_drive());
    assert!(channels.shares_drive_read_only());

    let no_drive = RdpChannelGate {
        drive_redirection: false,
        ..RdpChannelGate::default()
    };
    let (config, channels, _) = TabChannels::plan(&wanted, no_drive);
    assert!(config.drive.is_none() && !channels.shares_drive());
    assert!(!channels.shares_drive_read_only());
}

#[test]
fn a_folder_that_cannot_be_shared_is_left_out_with_the_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, channels, notice) = TabChannels::plan(
        &settings(Some(dir.path().join("gone"))),
        RdpChannelGate::default(),
    );
    assert!(config.drive.is_none() && !channels.shares_drive());
    assert!(notice.is_some());
    assert_eq!(
        config.clipboard,
        ClipboardSharing::Both,
        "the rest still connects"
    );
}

fn click() -> RemoteInputEvent {
    RemoteInputEvent::PointerButton {
        button: PointerButton::Left,
        pressed: true,
        x: 1,
        y: 1,
    }
}

#[test]
fn only_a_click_with_sending_on_reads_the_local_clipboard() {
    let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
    assert!(channels.wants_local(&[click()]));
    let release = RemoteInputEvent::PointerButton {
        button: PointerButton::Left,
        pressed: false,
        x: 1,
        y: 1,
    };
    assert!(!channels.wants_local(&[release]));
    channels.clipboard = ClipboardSharing::FromRemote;
    assert!(!channels.wants_local(&[click()]));
}

#[test]
fn a_refocus_right_after_a_click_does_not_read_again() {
    let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
    let start = Instant::now();
    assert!(channels.read_due(start));
    assert!(
        !channels.read_due(start + READ_DEBOUNCE / 2),
        "same gesture"
    );
    assert!(
        channels.read_due(start + READ_DEBOUNCE),
        "a later one reads"
    );

    let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
    assert!(channels.wants_local(&[click()]));
    assert!(!channels.wants_refocus(), "the click just read it");
}

#[test]
fn a_refocus_reads_only_with_sending_on() {
    let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
    assert!(channels.wants_refocus());
    for sharing in [ClipboardSharing::FromRemote, ClipboardSharing::Off] {
        let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
        channels.clipboard = sharing;
        assert!(!channels.wants_refocus(), "{sharing:?}");
    }
}

fn key(scancode: Scancode, text: Option<char>, pressed: bool) -> RemoteInputEvent {
    RemoteInputEvent::Key(KeyEvent {
        scancode: Some(scancode),
        text,
        altgraph: false,
        pressed,
    })
}

const CTRL: Scancode = Scancode::CONTROL_LEFT;
const A: Scancode = Scancode::new(0x1E);

fn ctrl_v() -> [RemoteInputEvent; 2] {
    [key(CTRL, None, true), key(PasteBarrier::V, Some('v'), true)]
}

/// Acceptance: the keys of a paste wait for the server to take the local text, then go
/// in their order, followed by what was typed meanwhile.
#[test]
fn a_paste_chord_holds_its_input_until_the_offer_is_answered() {
    let mut barrier = PasteBarrier::default();
    let [ctrl, v] = ctrl_v();
    let admitted = barrier.admit(vec![ctrl, v], true);
    assert_eq!(admitted.send, [ctrl], "keys before the chord go at once");
    let hold = admitted.hold.expect("a hold");

    let later = vec![
        key(PasteBarrier::V, Some('v'), false),
        key(CTRL, None, false),
        key(A, Some('a'), true),
    ];
    assert_eq!(barrier.admit(later.clone(), true), Admitted::default());
    barrier.offered();
    assert!(
        barrier.read(hold).is_empty(),
        "the offer is not answered yet"
    );
    assert!(barrier.is_holding());

    let mut expected = vec![v];
    expected.extend(later);
    assert_eq!(barrier.answered(), expected);
    assert!(!barrier.is_holding());
    let up = key(A, Some('a'), false);
    assert_eq!(barrier.admit(vec![up], true).send, [up]);
    assert!(
        barrier.answered().is_empty(),
        "nothing held, nothing pending"
    );
}

#[test]
fn an_unchanged_clipboard_releases_on_the_read_and_an_earlier_offer_is_awaited() {
    let mut barrier = PasteBarrier::default();
    let [ctrl, v] = ctrl_v();
    let hold = barrier.admit(vec![ctrl, v], true).hold.expect("a hold");
    assert_eq!(barrier.read(hold), [v], "nothing to offer: go");

    // A click offered the text just before; the paste waits for that answer.
    barrier.offered();
    let v_again = key(PasteBarrier::V, Some('v'), true);
    let hold = barrier
        .admit(vec![v_again], true)
        .hold
        .expect("ctrl still down");
    assert!(barrier.read(hold).is_empty());
    assert_eq!(barrier.answered(), [v_again]);
}

#[test]
fn every_paste_chord_holds_and_nothing_else_does() {
    let insert = key(PasteBarrier::INSERT, None, true);
    let shift = key(Scancode::SHIFT_RIGHT, None, true);
    let ctrl_right = key(Scancode::CONTROL_RIGHT, None, true);
    let v = key(PasteBarrier::V, Some('V'), true);
    let pastes = [
        vec![shift, insert],
        vec![ctrl_right, shift, v],
        // A layout with V elsewhere: the typed text decides.
        vec![
            key(CTRL, None, true),
            key(Scancode::new(0x34), Some('v'), true),
        ],
        // No text (an IME, a dead key state): the key position decides.
        vec![key(CTRL, None, true), key(PasteBarrier::V, None, true)],
    ];
    for input in pastes {
        let mut barrier = PasteBarrier::default();
        let last = *input.last().expect("a key");
        let admitted = barrier.admit(input.clone(), true);
        assert!(admitted.hold.is_some(), "{input:?}");
        assert_eq!(barrier.release(), [last]);
    }

    let typing = [
        vec![v],
        vec![ctrl_right, insert],
        vec![shift, key(A, Some('A'), true)],
        vec![key(CTRL, None, true), key(PasteBarrier::V, Some('k'), true)],
        vec![key(CTRL, None, true), key(CTRL, None, false), v],
        vec![
            key(CTRL, None, true),
            key(PasteBarrier::V, Some('v'), false),
        ],
        vec![
            key(CTRL, None, true),
            click(),
            RemoteInputEvent::PointerMove { x: 2, y: 2 },
        ],
    ];
    for input in typing {
        let mut barrier = PasteBarrier::default();
        let admitted = barrier.admit(input.clone(), true);
        assert_eq!(admitted.send, input);
        assert!(admitted.hold.is_none() && !barrier.is_holding());
    }

    let mut barrier = PasteBarrier::default();
    let admitted = barrier.admit(ctrl_v().to_vec(), false);
    assert_eq!(admitted.send, ctrl_v(), "sending is off: never held");
    assert!(admitted.hold.is_none());
}

/// Keys never stick: the fallback and a release let the held input go, and a stale
/// fallback or read does not touch a later hold.
#[test]
fn the_fallback_and_a_release_let_the_held_input_go() {
    let mut barrier = PasteBarrier::default();
    let [ctrl, v] = ctrl_v();
    let first = barrier.admit(vec![ctrl, v], true).hold.expect("a hold");
    barrier.offered();
    assert!(barrier.expired(first + 1).is_empty(), "not this hold");
    assert_eq!(barrier.expired(first), [v]);
    assert!(barrier.read(first).is_empty() && barrier.answered().is_empty());

    let v_again = key(PasteBarrier::V, Some('v'), true);
    let second = barrier.admit(vec![v_again], true).hold.expect("a new hold");
    assert_ne!(first, second);
    assert!(barrier.expired(first).is_empty() && barrier.read(first).is_empty());
    assert!(barrier.is_holding());
    assert_eq!(barrier.release(), [v_again]);
    assert!(barrier.release().is_empty() && barrier.expired(second).is_empty());
}

#[test]
fn a_paste_holds_only_with_sending_on_and_counts_as_the_read_of_a_refocus() {
    let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
    let admitted = channels.admit(ctrl_v().to_vec());
    assert!(admitted.hold.is_some() && channels.holds_input());
    assert!(!channels.wants_refocus(), "the paste just read it");
    channels.release(None);
    assert!(!channels.holds_input());

    let (_, mut channels, _) = TabChannels::plan(&settings(None), RdpChannelGate::default());
    channels.clipboard = ClipboardSharing::FromRemote;
    let admitted = channels.admit(ctrl_v().to_vec());
    assert_eq!(admitted.send, ctrl_v());
    assert!(admitted.hold.is_none() && !channels.holds_input());
}

#[test]
fn consecutive_pointer_moves_keep_only_the_last_and_other_events_keep_their_order() {
    let mv = |x, y| RemoteInputEvent::PointerMove { x, y };
    let press = click();
    let [ctrl, v] = ctrl_v();
    let input = vec![
        mv(1, 1),
        mv(2, 2),
        mv(3, 3),
        press,
        mv(4, 4),
        ctrl,
        mv(5, 5),
        mv(6, 6),
        v,
    ];
    assert_eq!(
        PointerCoalescer::coalesce(input),
        [mv(3, 3), press, mv(4, 4), ctrl, mv(6, 6), v]
    );
    assert!(PointerCoalescer::coalesce(Vec::new()).is_empty());
}
