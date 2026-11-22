use super::*;

#[test]
fn a_stored_vnc_display_without_a_scale_still_loads_as_smart() {
    assert_eq!(VncDisplaySettings::default().scale, VncScaleMode::Smart);
    let stored: VncDisplaySettings = toml::from_str("security = \"Auto\"").expect("display");
    assert_eq!(stored.scale, VncScaleMode::Smart);
    let pinned: VncSessionConfig =
        toml::from_str("host = \"kvm\"\n[display]\nscale = \"Smart\"\n").expect("session");
    assert_eq!(pinned.display_settings().scale, VncScaleMode::Smart);
}

#[test]
fn vnc_settings_saved_before_they_existed_load_as_safe_defaults_and_round_trip() {
    let old: VncSessionConfig =
        toml::from_str("host = \"kvm\"\nport = 5900\n[display]\n").expect("old session");
    let display = old.display_settings();
    assert_eq!(
        display,
        VncDisplaySettings {
            scale: VncScaleMode::Fit,
            ..VncDisplaySettings::default()
        },
        "an unset scale inherits the fit baseline"
    );
    assert_eq!(display.clipboard, VncClipboard::Off);
    assert!(!display.allow_plaintext_credentials && !display.view_only);

    let config = VncSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: "kvm".into(),
        port: Some(5901),
        display: VncDisplaySettings {
            security: VncSecurityPreference::VeNCrypt,
            allow_plaintext_credentials: false,
            username: Some("ops".into()),
            view_only: true,
            scale: VncScaleMode::Fit,
            clipboard: VncClipboard::FromRemote,
        }
        .into(),
        credential: None,
        proxy: None,
        action_bar: None,
        allow_cleartext_credential: None,
    };
    let text = toml::to_string(&config).expect("serialize");
    assert_eq!(toml::from_str::<VncSessionConfig>(&text).unwrap(), config);
    let clipboard = config.display_settings().clipboard;
    assert!(clipboard.from_remote() && !clipboard.to_remote());
}
