//! Saving, deleting or changing the default of a protocol, color or highlight profile reaches the
//! terminal tabs that are already open: colors, highlight rules, input options and tab titles
//! follow, connection units wait for the next connect, and nothing reconnects.

use std::path::Path;

use transitus_core::model::{
    PortForwardSpec, ProfileChoice, ProtocolConfig, Session, SshProtocolProfile,
    TelnetProtocolProfile,
};
use transitus_core::profiles::{ProfileKind, Profiles};
use transitus_core::tab_title::{TabTitle, TabTitleMode};
use transitus_term::osc::Rgb;

use super::protocol_profiles::{bare_ssh, bare_telnet, quick_in, store_profile};
use super::{QuickProtocol, Recolour, TabId, saved, telnet_config};
use crate::widgets::terminal::{InputConfig, SharedInputConfig};

fn shade(value: u8) -> Rgb {
    Rgb::new(value, value, value)
}

/// What the tab strip draws for `tab`.
fn label_of(f: &Recolour, tab: TabId) -> String {
    let window = f.windows.find_tab(tab).expect("tab window");
    f.windows
        .workspace(window)
        .expect("workspace")
        .tabs()
        .find(|candidate| candidate.id() == tab)
        .expect("tab")
        .label_parts()
        .main
        .to_owned()
}

fn input_of(f: &mut Recolour, tab: TabId) -> InputConfig {
    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .input_config()
}

/// An SSH session that names its user, so it opens a tab without asking.
fn ssh_session(name: &str) -> Session {
    let mut config = bare_ssh(name);
    config.username = Some("admin".into());
    saved(name, ProtocolConfig::Ssh(config))
}

fn telnet_session(name: &str) -> Session {
    saved(name, ProtocolConfig::Telnet(bare_telnet(name)))
}

fn clear_default<P: transitus_core::profiles::ProfileKind>(dir: &Path) {
    Profiles::<P>::open(dir)
        .expect("profiles")
        .set_default(None)
        .expect("clear the default");
}

#[test]
fn the_colour_of_the_ssh_default_profile_recolours_the_tabs_that_inherit_it() {
    let mut f = Recolour::new();
    let own_colour = f.store(None, 90);
    let mut own = ssh_session("own");
    own.terminal.color_profile = Some(ProfileChoice::Use(own_colour.id));
    let inheriting = f.open_saved(&ssh_session("router"));
    let owner = f.open_saved(&own);
    assert_eq!(f.background(inheriting), f.app_background());
    assert_eq!(f.background(owner), shade(90));

    let colour = f.store(None, 10);
    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.terminal.color_profile = Some(ProfileChoice::Use(colour.id));
    store_profile(f.dir.path(), &profile, true);
    f.reapply();
    assert_eq!(f.background(inheriting), shade(10));
    assert_eq!(f.background(owner), shade(90), "its own colour stays");

    f.store(Some(colour.id), 70);
    f.reapply();
    assert_eq!(f.background(inheriting), shade(70), "the colour profile");

    clear_default::<SshProtocolProfile>(f.dir.path());
    f.reapply();
    assert_eq!(f.background(inheriting), f.app_background(), "built-in");
    assert_eq!(f.background(owner), shade(90));
}

#[test]
fn a_saved_highlight_profile_reaches_the_open_tabs_that_use_it() {
    use transitus_core::model::{HighlightProfile, HighlightRule, TextStyle};

    let mut f = Recolour::new();
    let mut profile = HighlightProfile::blank("errors".to_owned());
    store_profile(f.dir.path(), &profile, false);
    let mut session = telnet_session("switch");
    session.terminal.highlight_profile = Some(ProfileChoice::Use(profile.id));
    let tab = f.open_saved(&session);
    let rule_count = |f: &mut Recolour| {
        f.windows
            .terminal_mut(tab)
            .expect("terminal")
            .highlight_mut()
            .active_profile()
            .map_or(0, |profile| profile.rule_count())
    };
    assert_eq!(rule_count(&mut f), 0, "no rules: nothing to highlight");

    profile.rules.push(HighlightRule {
        regex: "ERROR".to_owned(),
        enabled: true,
        fg: None,
        bg: None,
        style: TextStyle::BOLD,
    });
    store_profile(f.dir.path(), &profile, false);
    f.reapply();

    assert_eq!(rule_count(&mut f), 1);
}

#[test]
fn the_telnet_default_changes_only_the_input_of_telnet_tabs_and_not_those_with_their_own() {
    let mut f = Recolour::new();
    let shared = SharedInputConfig::default();
    f.sessions.set_input_config(shared.clone());
    let mut own = telnet_session("own");
    own.terminal.copy_on_select = Some(false);
    let inheriting = f.open_saved(&telnet_session("switch"));
    let owner = f.open_saved(&own);
    let ssh = f.open_saved(&ssh_session("router"));
    let quick = f.open(quick_in(f.dir.path(), QuickProtocol::Telnet, "box.lan"));
    assert!(!input_of(&mut f, inheriting).copy_on_select);

    let mut profile = TelnetProtocolProfile::empty("Lab".into());
    profile.terminal.copy_on_select = Some(true);
    store_profile(f.dir.path(), &profile, true);
    f.reapply();

    assert!(input_of(&mut f, inheriting).copy_on_select);
    assert!(input_of(&mut f, quick).copy_on_select, "the quick tab too");
    assert!(!input_of(&mut f, owner).copy_on_select, "its own value");
    assert!(!input_of(&mut f, ssh).copy_on_select, "not a Telnet tab");

    shared.set(InputConfig {
        confirm_multiline_paste: false,
        ..InputConfig::default()
    });
    assert!(
        !input_of(&mut f, ssh).confirm_multiline_paste,
        "an untouched tab still follows the Settings"
    );

    clear_default::<TelnetProtocolProfile>(f.dir.path());
    f.reapply();
    let back = input_of(&mut f, inheriting);
    assert!(!back.copy_on_select, "the built-in value again");
    assert!(
        !back.confirm_multiline_paste,
        "and the tab follows the Settings again"
    );
}

#[test]
fn a_tab_title_template_of_the_default_profile_renders_again_in_the_tabs_of_that_protocol_only() {
    let mut f = Recolour::new();
    let telnet = f.open_saved(&saved("switch", telnet_config("lab.lan", 23)));
    let ssh = f.open_saved(&ssh_session("router"));
    let ssh_before = label_of(&f, ssh);
    assert_eq!(label_of(&f, telnet), "switch");

    let mut profile = TelnetProtocolProfile::empty("Lab".into());
    profile.tab_title.tab_title = TabTitle {
        mode: TabTitleMode::Template,
        template: "T-{host}:{port}".into(),
    };
    store_profile(f.dir.path(), &profile, true);
    f.reapply();

    assert_eq!(label_of(&f, telnet), "T-lab.lan:23");
    assert_eq!(label_of(&f, ssh), ssh_before);

    clear_default::<TelnetProtocolProfile>(f.dir.path());
    f.reapply();
    assert_eq!(label_of(&f, telnet), "switch", "the built-in title");
}

#[test]
fn connection_units_of_a_profile_change_no_open_tab_and_reconnect_nothing() {
    let mut f = Recolour::new();
    let tab = f.open_saved(&ssh_session("router"));
    let before = f.sessions.entries[&tab].spec.clone();
    let generation = f.sessions.entries[&tab].generation;

    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.endpoint.port = Some(2222);
    profile.login.user_name = Some("root".into());
    profile.ssh_extras.forwards = Some(vec![PortForwardSpec::Dynamic {
        bind_addr: "127.0.0.1".into(),
        bind_port: 1080,
        allow_non_loopback_bind: false,
        socks_auth_required: false,
        credential: None,
    }]);
    store_profile(f.dir.path(), &profile, true);
    f.reapply();

    let after = &f.sessions.entries[&tab];
    assert_eq!(after.spec, before, "nothing the tab holds changed");
    assert_eq!(after.generation, generation, "no reconnect");
}

#[test]
fn a_tab_whose_saved_session_is_gone_keeps_what_it_has() {
    let mut f = Recolour::new();
    let colour = f.store(None, 10);
    let mut session = telnet_session("switch");
    session.terminal.color_profile = Some(ProfileChoice::Use(colour.id));
    let tab = f.open_saved(&session);
    assert_eq!(f.background(tab), shade(10));

    let store = transitus_core::storage::TypedStore::<Session>::open(f.dir.path(), 5)
        .expect("session store");
    store.delete(session.id).expect("delete the session");
    f.reapply();

    assert_eq!(f.background(tab), shade(10));
}
