use super::*;
use crate::model::{
    RdpSettings,
    session::{RdpDisplayOverrides, RdpSessionConfig},
};

#[test]
fn a_drive_share_saved_before_the_read_only_flag_stays_read_and_write() {
    let older: RdpChannelSettings =
        toml::from_str("[drive]\npath = \"/home/me/share\"\n").expect("an older share loads");
    let share = older.drive.clone().expect("share");
    assert!(!share.read_only);
    assert_eq!(share, RdpDriveShare::new("/home/me/share"));
    let resaved = toml::to_string(&older).expect("serialize");
    assert!(!resaved.contains("read_only"), "{resaved}");

    let read_only = RdpDriveShare {
        read_only: true,
        ..share
    };
    let text = toml::to_string(&read_only).expect("serialize");
    assert!(text.contains("read_only = true"), "{text}");
    assert_eq!(toml::from_str::<RdpDriveShare>(&text).unwrap(), read_only);
}

/// Owner decision: an RDP session without an explicit clipboard choice shares both ways; a
/// saved choice, Off included, is kept.
#[test]
fn rdp_clipboard_defaults_to_both_unless_the_session_saved_a_choice() {
    let unset = toml::from_str::<RdpChannelSettings>("[drive]\npath = \"/srv\"\n")
        .expect("channels without a clipboard");
    assert_eq!(unset.clipboard, ClipboardSharing::Both);
    assert_eq!(unset.drive, Some(RdpDriveShare::new("/srv")));
    let off = toml::from_str::<RdpChannelSettings>("clipboard = \"Off\"\n").expect("off");
    assert_eq!(off.clipboard, ClipboardSharing::Off);
    assert_eq!(VncClipboard::default(), VncClipboard::Off, "VNC stays off");
}

#[test]
fn rdp_channels_round_trip_and_the_gate_turns_off_what_policy_forbids() {
    let channels = RdpChannelSettings {
        clipboard: ClipboardSharing::Both,
        drive: Some(RdpDriveShare::new("/home/me/share")),
        smartcard: Some(RdpSmartCardShare {
            reader: "Yubico YubiKey OTP+FIDO+CCID 0".into(),
            sign_in_without_nla: false,
        }),
        ..RdpChannelSettings::default()
    };
    let text = toml::to_string(&channels).expect("serialize");
    assert_eq!(
        toml::from_str::<RdpChannelSettings>(&text).expect("deserialize"),
        channels
    );

    assert_eq!(RdpChannelGate::default().apply(&channels), channels);
    let no_clipboard = RdpChannelGate {
        clipboard: false,
        ..RdpChannelGate::default()
    }
    .apply(&channels);
    assert_eq!(no_clipboard.clipboard, ClipboardSharing::Off);
    assert_eq!(no_clipboard.drive, channels.drive);
    let no_drive = RdpChannelGate {
        drive_redirection: false,
        ..RdpChannelGate::default()
    }
    .apply(&channels);
    assert_eq!(no_drive.drive, None);
    assert_eq!(no_drive.clipboard, ClipboardSharing::Both);
    assert_eq!(no_drive.smartcard, channels.smartcard);
    // The smart card switch turns off the smart card and nothing else.
    let no_smartcard = RdpChannelGate {
        smartcard_redirection: false,
        ..RdpChannelGate::default()
    }
    .apply(&channels);
    assert_eq!(no_smartcard.smartcard, None);
    assert_eq!(no_smartcard.drive, channels.drive);
}

#[test]
fn the_gate_forbids_webauthn_redirection_and_forces_the_prompt() {
    let asking = RdpChannelSettings {
        smartcard: Some(RdpSmartCardShare {
            reader: "Reader 0".into(),
            sign_in_without_nla: false,
        }),
        webauthn: true,
        webauthn_prompt: false,
        ..RdpChannelSettings::default()
    };
    assert_eq!(
        RdpChannelGate::default().apply(&asking),
        asking,
        "the default gate changes nothing"
    );

    let no_webauthn = RdpChannelGate {
        webauthn_redirection: false,
        ..RdpChannelGate::default()
    }
    .apply(&asking);
    assert!(!no_webauthn.webauthn);
    assert_eq!(
        RdpChannelSettings {
            webauthn: true,
            ..no_webauthn
        },
        asking,
        "only redirection changed"
    );

    let forced = RdpChannelGate {
        webauthn_prompt_forced: true,
        ..RdpChannelGate::default()
    }
    .apply(&asking);
    assert!(forced.webauthn_prompt && forced.webauthn);
}

#[test]
fn webauthn_defaults_to_off_with_the_prompt_on_and_round_trips() {
    let older: RdpChannelSettings = toml::from_str(
        "clipboard = \"Both\"
",
    )
    .expect("an older table");
    assert!(!older.webauthn && older.webauthn_prompt);
    let units = RdpChannelOverrides::default();
    assert_eq!((units.webauthn, units.webauthn_prompt), (None, None));

    let set = RdpChannelSettings {
        webauthn: true,
        webauthn_prompt: false,
        ..RdpChannelSettings::default()
    };
    let text = toml::to_string(&set).expect("serialize");
    assert_eq!(toml::from_str::<RdpChannelSettings>(&text).unwrap(), set);
    let overrides = RdpChannelOverrides::from(set);
    assert_eq!(overrides.webauthn, Some(true));
    assert_eq!(overrides.webauthn_prompt, Some(false));
}

#[test]
fn audio_output_defaults_to_off_and_the_gate_forbids_only_it() {
    let older: RdpChannelSettings =
        toml::from_str("clipboard = \"Both\"\n").expect("an older table");
    assert!(!older.audio_output);
    assert_eq!(RdpChannelOverrides::default().audio_output, None);
    assert!(!RdpSettings::builtin().channels().audio_output);

    let playing = RdpChannelSettings {
        webauthn: true,
        audio_output: true,
        ..RdpChannelSettings::default()
    };
    let text = toml::to_string(&playing).expect("serialize");
    assert_eq!(
        toml::from_str::<RdpChannelSettings>(&text).unwrap(),
        playing
    );
    assert_eq!(
        RdpChannelOverrides::from(playing.clone()).audio_output,
        Some(true)
    );
    assert_eq!(RdpChannelGate::default().apply(&playing), playing);

    let silenced = RdpChannelGate {
        audio_output: false,
        ..RdpChannelGate::default()
    }
    .apply(&playing);
    assert!(!silenced.audio_output);
    assert_eq!(
        RdpChannelSettings {
            audio_output: true,
            ..silenced
        },
        playing,
        "only audio output changed"
    );
}

#[test]
fn h264_defaults_to_off_and_the_gate_forbids_only_it() {
    let older: RdpChannelSettings =
        toml::from_str("clipboard = \"Both\"\n").expect("an older table");
    assert!(!older.h264);
    assert_eq!(RdpChannelOverrides::default().h264, None);
    assert!(!RdpSettings::builtin().channels().h264);

    let drawing = RdpChannelSettings {
        audio_output: true,
        h264: true,
        ..RdpChannelSettings::default()
    };
    let text = toml::to_string(&drawing).expect("serialize");
    assert_eq!(
        toml::from_str::<RdpChannelSettings>(&text).unwrap(),
        drawing
    );
    assert_eq!(RdpChannelOverrides::from(drawing.clone()).h264, Some(true));
    assert_eq!(RdpChannelGate::default().apply(&drawing), drawing);

    let classic = RdpChannelGate {
        h264: false,
        ..RdpChannelGate::default()
    }
    .apply(&drawing);
    assert!(!classic.h264);
    assert_eq!(
        RdpChannelSettings {
            h264: true,
            ..classic
        },
        drawing,
        "only H.264 changed"
    );
}

/// Smart card sign-in without NLA is per session, off for sessions saved before it,
/// and the admin policy turns it off without taking the reader from a TLS-only session.
#[test]
fn the_smart_card_nla_fallback_is_per_session_and_the_policy_forbids_it() {
    let text = "[smartcard]\nreader = \"Reader 0\"\n";
    let older: RdpChannelSettings = toml::from_str(text).expect("a 7-11 share loads");
    assert_eq!(
        older.smartcard.as_ref().map(|s| s.sign_in_without_nla),
        Some(false)
    );
    let allowed = RdpChannelGate::default();
    assert!(!allowed.signs_in_with_card(&older));

    let signing_in = RdpChannelSettings {
        smartcard: Some(RdpSmartCardShare {
            reader: "Reader 0".into(),
            sign_in_without_nla: true,
        }),
        ..RdpChannelSettings::default()
    };
    let text = toml::to_string(&signing_in).expect("serialize");
    assert_eq!(
        toml::from_str::<RdpChannelSettings>(&text).expect("deserialize"),
        signing_in
    );
    assert!(allowed.signs_in_with_card(&signing_in));
    assert_eq!(allowed.apply(&signing_in), signing_in);
    assert_eq!(allowed.apply(&older), older);

    let forbidden = RdpChannelGate {
        smartcard_nla_fallback: false,
        ..RdpChannelGate::default()
    };
    assert!(!forbidden.signs_in_with_card(&signing_in));
    assert_eq!(
        forbidden.apply(&signing_in),
        older,
        "the reader stays, without the sign-in: the session keeps NLA"
    );
    // The gate does not see the session's security, so a TLS-only session (NLA off by its
    // own setting) keeps its reader exactly like any other.
    assert_eq!(
        forbidden.apply(&older),
        older,
        "the policy does not take the reader from a session without sign-in"
    );
}

#[test]
fn the_gate_permits_tls_only_unless_the_policy_forbids_it() {
    assert!(RdpChannelGate::default().permits(RdpSecurity::TlsOnly));
    let forbidden = RdpChannelGate {
        tls_only: false,
        ..RdpChannelGate::default()
    };
    assert!(forbidden.permits(RdpSecurity::Nla));
    assert!(!forbidden.permits(RdpSecurity::TlsOnly));
}

#[test]
fn the_gate_requires_a_gateway_only_when_the_policy_says_so() {
    assert!(RdpChannelGate::default().permits_route(false));
    let required = RdpChannelGate {
        gateway_required: true,
        ..RdpChannelGate::default()
    };
    assert!(!required.permits_route(false));
    assert!(required.permits_route(true));
}

/// Every gate acts on the resolved channels: a unit the session leaves unset is restricted
/// as its baseline value would be.
#[test]
fn each_gate_restricts_the_baseline_of_an_unset_unit() {
    let unset = RdpSessionConfig {
        host: "win.example".into(),
        port: Some(3389),
        display: RdpDisplayOverrides::default(),
        credential: None,
        proxy: None,
        security: None,
        connect_timeout_secs: None,
        connect_attempts: None,
        channels: RdpChannelOverrides::default(),
        action_bar: None,
        action_bar_position: None,
        gateway: None,
    }
    .settings();
    let channels = unset.channels();
    assert_eq!(channels, RdpChannelSettings::default());

    let allowed = RdpChannelGate::default();
    assert_eq!(allowed.apply(&channels).clipboard, ClipboardSharing::Both);
    let no_clipboard = RdpChannelGate {
        clipboard: false,
        ..allowed
    };
    assert_eq!(
        no_clipboard.apply(&channels).clipboard,
        ClipboardSharing::Off
    );
    for gate in [
        RdpChannelGate {
            drive_redirection: false,
            ..allowed
        },
        RdpChannelGate {
            smartcard_redirection: false,
            ..allowed
        },
        RdpChannelGate {
            smartcard_nla_fallback: false,
            ..allowed
        },
    ] {
        let applied = gate.apply(&channels);
        assert_eq!((applied.drive, applied.smartcard), (None, None), "{gate:?}");
        assert!(!gate.signs_in_with_card(&channels), "{gate:?}");
    }
    let no_tls_only = RdpChannelGate {
        tls_only: false,
        ..allowed
    };
    assert!(no_tls_only.permits(unset.security));
}
