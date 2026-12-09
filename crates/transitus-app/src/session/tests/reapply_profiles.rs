//! Saving, deleting or changing the default of a protocol, color, highlight or key mapping
//! profile reaches the terminal tabs that are already open: colors, highlight rules, input
//! options (the key map included) and tab titles follow, connection units wait for the next
//! connect, and nothing reconnects.

use std::path::Path;

use transitus_core::model::{
    PortForwardSpec, ProfileChoice, ProtocolConfig, Session, SshProtocolProfile,
    TelnetProtocolProfile,
};
use transitus_core::profiles::{ProfileKind, Profiles};
use transitus_core::tab_title::{TabTitle, TabTitleMode};
use transitus_term::osc::Rgb;
use transitus_term::scrollback::ScrollbackConfig;

use super::protocol_profiles::{bare_ssh, bare_telnet, quick_in, store_profile};
use super::{QuickProtocol, Recolour, TabId, saved, telnet_config};
use crate::widgets::terminal::InputConfig;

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
        group: None,
    });
    store_profile(f.dir.path(), &profile, false);
    f.reapply();

    assert_eq!(rule_count(&mut f), 1);
}

/// The name of the highlight profile `tab` highlights with.
fn highlight_of(f: &mut Recolour, tab: TabId) -> Option<String> {
    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .highlight_mut()
        .active_profile()
        .map(|profile| profile.name().to_owned())
}

/// A highlight profile named `name` with one rule, so a terminal has something to highlight.
fn with_rule(name: &str) -> transitus_core::model::HighlightProfile {
    use transitus_core::model::{HighlightProfile, HighlightRule, TextStyle};

    let mut profile = HighlightProfile::blank(name.to_owned());
    profile.rules.push(HighlightRule {
        regex: "ERROR".to_owned(),
        enabled: true,
        fg: None,
        bg: None,
        style: TextStyle::BOLD,
        group: None,
    });
    profile
}

#[test]
fn the_highlight_of_the_telnet_default_profile_reaches_the_open_tabs_that_inherit_it() {
    let mut f = Recolour::new();
    let own_rules = with_rule("own");
    store_profile(f.dir.path(), &own_rules, false);
    let mut own = telnet_session("own");
    own.terminal.highlight_profile = Some(ProfileChoice::Use(own_rules.id));
    let inheriting = f.open_saved(&telnet_session("switch"));
    let owner = f.open_saved(&own);
    let ssh = f.open_saved(&ssh_session("router"));
    let quick = f.open(quick_in(f.dir.path(), QuickProtocol::Telnet, "box.lan"));
    assert_eq!(highlight_of(&mut f, inheriting), None, "starts off");

    // The default highlight is a unit of the protocol default profile, not a highlight default.
    let rules = with_rule("errors");
    store_profile(f.dir.path(), &rules, false);
    let mut profile = TelnetProtocolProfile::empty("Lab".into());
    profile.terminal.highlight_profile = Some(ProfileChoice::Use(rules.id));
    store_profile(f.dir.path(), &profile, true);
    f.reapply();

    assert_eq!(highlight_of(&mut f, inheriting).as_deref(), Some("errors"));
    assert_eq!(highlight_of(&mut f, quick).as_deref(), Some("errors"));
    assert_eq!(highlight_of(&mut f, owner).as_deref(), Some("own"));
    assert_eq!(highlight_of(&mut f, ssh), None, "not a Telnet tab");

    profile.terminal.highlight_profile = None;
    store_profile(f.dir.path(), &profile, true);
    f.reapply();
    assert_eq!(highlight_of(&mut f, inheriting), None, "the unit unset");
    assert_eq!(highlight_of(&mut f, quick), None);
    assert_eq!(highlight_of(&mut f, owner).as_deref(), Some("own"));
}

#[test]
fn the_telnet_default_changes_only_the_input_of_telnet_tabs_and_not_those_with_their_own() {
    let mut f = Recolour::new();
    let mut own = telnet_session("own");
    own.terminal.copy_on_select = Some(true);
    let inheriting = f.open_saved(&telnet_session("switch"));
    let owner = f.open_saved(&own);
    let ssh = f.open_saved(&ssh_session("router"));
    let quick = f.open(quick_in(f.dir.path(), QuickProtocol::Telnet, "box.lan"));
    assert!(input_of(&mut f, inheriting).copy_on_select);

    let mut profile = TelnetProtocolProfile::empty("Lab".into());
    profile.terminal.copy_on_select = Some(false);
    store_profile(f.dir.path(), &profile, true);
    f.reapply();

    assert!(!input_of(&mut f, inheriting).copy_on_select);
    assert!(!input_of(&mut f, quick).copy_on_select, "the quick tab too");
    assert!(input_of(&mut f, owner).copy_on_select, "its own value");
    assert!(input_of(&mut f, ssh).copy_on_select, "not a Telnet tab");

    clear_default::<TelnetProtocolProfile>(f.dir.path());
    f.reapply();
    assert_eq!(
        input_of(&mut f, inheriting),
        InputConfig::default(),
        "the built-in values again"
    );
}

#[test]
fn the_paste_question_answer_is_saved_where_the_tab_reads_it_and_reaches_its_siblings() {
    let mut f = Recolour::new();
    let mut profile = TelnetProtocolProfile::empty("Default".into());
    profile.terminal.copy_on_select = Some(true);
    store_profile(f.dir.path(), &profile, true);
    let mut own = telnet_session("own");
    own.terminal.confirm_multiline_paste = Some(true);
    let pasting = f.open_saved(&telnet_session("switch"));
    let sibling = f.open_saved(&telnet_session("router"));
    let owner = f.open_saved(&own);
    let ssh = f.open_saved(&ssh_session("box"));
    let (effective, locked, _) =
        transitus_core::settings::load_effective(f.dir.path()).expect("settings");

    f.sessions
        .set_paste_question(pasting, false, &effective, &locked, &mut f.windows);

    let stored = Profiles::<TelnetProtocolProfile>::open(f.dir.path())
        .expect("profiles")
        .store
        .load(profile.id)
        .expect("load");
    assert_eq!(stored.terminal.confirm_multiline_paste, Some(false));
    assert_eq!(stored.terminal.copy_on_select, Some(true), "the rest stays");
    assert!(!input_of(&mut f, pasting).confirm_multiline_paste);
    assert!(
        !input_of(&mut f, sibling).confirm_multiline_paste,
        "a tab on the same profile"
    );
    assert!(
        input_of(&mut f, owner).confirm_multiline_paste,
        "its own value"
    );
    assert!(
        input_of(&mut f, ssh).confirm_multiline_paste,
        "another protocol"
    );

    f.sessions
        .set_paste_question(owner, false, &effective, &locked, &mut f.windows);
    let stored = transitus_core::storage::TypedStore::<Session>::open(f.dir.path(), 5)
        .expect("session store")
        .load(own.id)
        .expect("load")
        .into_value();
    assert_eq!(stored.terminal.confirm_multiline_paste, Some(false));
    assert!(!input_of(&mut f, owner).confirm_multiline_paste);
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

fn units_of(f: &mut Recolour, tab: TabId) -> (bool, ScrollbackConfig) {
    let terminal = f.windows.terminal_mut(tab).expect("terminal");
    (
        terminal.default_cursor_blink(),
        terminal.scrollback_config(),
    )
}

#[test]
fn a_tab_opens_with_the_cursor_blink_and_scrollback_its_session_resolves_to() {
    let mut f = Recolour::new();
    let builtin = f.open_saved(&ssh_session("router"));
    assert_eq!(
        units_of(&mut f, builtin),
        (true, ScrollbackConfig::default())
    );

    let mut own = ssh_session("own");
    own.terminal.cursor_blink = Some(false);
    own.terminal.scrollback_lines = Some(100);
    let own = f.open_saved(&own);
    assert_eq!(
        units_of(&mut f, own),
        (false, ScrollbackConfig::for_lines(100))
    );

    let mut huge = ssh_session("huge");
    huge.terminal.scrollback_lines = Some(u32::MAX);
    let huge = f.open_saved(&huge);
    assert_eq!(
        units_of(&mut f, huge).1,
        ScrollbackConfig::for_lines(100_000),
        "a value above the maximum is clamped"
    );

    let mut zero = ssh_session("zero");
    zero.terminal.scrollback_lines = Some(0);
    let zero = f.open_saved(&zero);
    assert_eq!(units_of(&mut f, zero).1, ScrollbackConfig::for_lines(0));
}

#[test]
fn the_cursor_blink_and_scrollback_of_the_default_profile_reach_new_and_open_tabs() {
    let mut f = Recolour::new();
    let mut own = ssh_session("own");
    own.terminal.scrollback_lines = Some(100);
    let inheriting = f.open_saved(&ssh_session("router"));
    let owner = f.open_saved(&own);
    let telnet = f.open_saved(&telnet_session("switch"));

    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.terminal.cursor_blink = Some(false);
    profile.terminal.scrollback_lines = Some(2000);
    store_profile(f.dir.path(), &profile, true);
    let new = f.open_saved(&ssh_session("new"));
    assert_eq!(
        units_of(&mut f, new),
        (false, ScrollbackConfig::for_lines(2000))
    );
    assert_eq!(
        units_of(&mut f, inheriting),
        (true, ScrollbackConfig::default()),
        "nothing until it is asked"
    );

    f.reapply();
    assert_eq!(
        units_of(&mut f, inheriting),
        (false, ScrollbackConfig::for_lines(2000))
    );
    assert_eq!(
        units_of(&mut f, owner),
        (false, ScrollbackConfig::for_lines(100)),
        "its own scrollback stays"
    );
    assert_eq!(
        units_of(&mut f, telnet),
        (true, ScrollbackConfig::default())
    );

    clear_default::<SshProtocolProfile>(f.dir.path());
    f.reapply();
    assert_eq!(
        units_of(&mut f, inheriting),
        (true, ScrollbackConfig::default())
    );
}

#[test]
fn shrinking_the_scrollback_of_an_open_tab_evicts_history_and_keeps_the_screen() {
    let mut f = Recolour::new();
    let tab = f.open_saved(&ssh_session("router"));
    let lines: String = (0..300).map(|n| format!("line {n}\r\n")).collect();
    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .feed(lines.as_bytes());

    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.terminal.scrollback_lines = Some(10);
    store_profile(f.dir.path(), &profile, true);
    f.reapply();

    let terminal = f.windows.terminal_mut(tab).expect("terminal");
    assert_eq!(
        terminal.scrollback_config(),
        ScrollbackConfig::for_lines(10)
    );
    assert_eq!(terminal.history_lines(), 10);
}

fn text_blink_of(f: &mut Recolour, tab: TabId) -> bool {
    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .text_motion()
        .0
}

#[test]
fn a_tab_opens_with_the_blinking_text_switch_its_session_resolves_to() {
    let mut f = Recolour::new();
    let builtin = f.open_saved(&ssh_session("router"));
    assert!(text_blink_of(&mut f, builtin), "the baseline is on");

    let mut off = ssh_session("off");
    off.terminal.text_blink = Some(false);
    let off = f.open_saved(&off);
    assert!(!text_blink_of(&mut f, off));

    let quick = f.open(quick_in(f.dir.path(), QuickProtocol::Telnet, "box.lan"));
    assert!(
        text_blink_of(&mut f, quick),
        "a quick connect uses the baseline"
    );
}

#[test]
fn the_blinking_text_switch_of_a_profile_reaches_new_and_open_tabs() {
    let mut f = Recolour::new();
    let inheriting = f.open_saved(&ssh_session("router"));
    let mut own = ssh_session("own");
    own.terminal.text_blink = Some(true);
    let owner = f.open_saved(&own);
    let quick = f.open(quick_in(f.dir.path(), QuickProtocol::Telnet, "box.lan"));

    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.terminal.text_blink = Some(false);
    store_profile(f.dir.path(), &profile, true);
    let mut telnet = TelnetProtocolProfile::empty("Lab".into());
    telnet.terminal.text_blink = Some(false);
    store_profile(f.dir.path(), &telnet, true);
    let new = f.open_saved(&ssh_session("new"));
    assert!(
        !text_blink_of(&mut f, new),
        "a profile value with no session value"
    );
    assert!(
        text_blink_of(&mut f, inheriting),
        "nothing until it is asked"
    );

    f.reapply();
    assert!(!text_blink_of(&mut f, inheriting));
    assert!(
        !text_blink_of(&mut f, quick),
        "the quick tab follows the default profile of its protocol"
    );
    assert!(text_blink_of(&mut f, owner), "its own value stays");

    clear_default::<SshProtocolProfile>(f.dir.path());
    f.reapply();
    assert!(text_blink_of(&mut f, inheriting));
}

#[test]
fn the_os_reduced_motion_reaches_open_and_later_tabs_and_leaves_the_switch_alone() {
    let mut f = Recolour::new();
    let open = f.open_saved(&ssh_session("router"));

    f.sessions.set_reduced_motion(true, &mut f.windows);
    let later = f.open_saved(&ssh_session("later"));
    for tab in [open, later] {
        let terminal = f.windows.terminal_mut(tab).expect("terminal");
        assert_eq!(terminal.text_motion(), (true, true));
    }

    f.sessions.set_reduced_motion(false, &mut f.windows);
    let terminal = f.windows.terminal_mut(open).expect("terminal");
    assert_eq!(terminal.text_motion(), (true, false));
    let reopened = f.open_saved(&ssh_session("again"));
    let terminal = f.windows.terminal_mut(reopened).expect("terminal");
    assert_eq!(terminal.text_motion(), (true, false));
}

/// Reapplies the profiles with the application's terminal font size set to `size`.
fn reapply_with_app_font_size(f: &mut Recolour, size: f32) {
    let (mut effective, locked, _) =
        transitus_core::settings::load_effective(f.dir.path()).expect("settings");
    effective.typography.terminal_font_size = size;
    f.sessions
        .reapply_profiles(&effective, &locked, &mut f.windows);
}

fn font_size_of(f: &mut Recolour, tab: TabId) -> f32 {
    f.windows.terminal_mut(tab).expect("terminal").font().size
}

#[test]
fn a_settings_font_size_reaches_the_open_tabs_that_inherit_it_and_not_the_ones_that_set_their_own()
{
    let mut f = Recolour::new();
    let inheriting = f.open_saved(&ssh_session("router"));
    let mut own = ssh_session("own");
    own.terminal.font_size = Some(30.0);
    let owner = f.open_saved(&own);
    let quick = f.open(quick_in(f.dir.path(), QuickProtocol::Telnet, "box.lan"));
    assert_eq!(font_size_of(&mut f, owner), 30.0);

    reapply_with_app_font_size(&mut f, 20.0);

    assert_eq!(font_size_of(&mut f, inheriting), 20.0);
    assert_eq!(font_size_of(&mut f, quick), 20.0);
    assert_eq!(font_size_of(&mut f, owner), 30.0, "its own size stays");
}

#[test]
fn a_profile_font_reaches_the_open_tabs_of_its_protocol() {
    let mut f = Recolour::new();
    let ssh = f.open_saved(&ssh_session("router"));
    let telnet = f.open_saved(&telnet_session("switch"));
    let before = font_size_of(&mut f, telnet);

    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.typography.font_size = Some(24.0);
    profile.typography.font_family = transitus_core::model::FontFamily::new("Test Mono");
    store_profile(f.dir.path(), &profile, true);
    f.reapply();

    let font = f
        .windows
        .terminal_mut(ssh)
        .expect("terminal")
        .font()
        .clone();
    assert_eq!((font.size, font.family.as_str()), (24.0, "Test Mono"));
    assert_eq!(font_size_of(&mut f, telnet), before, "another protocol");
}

#[test]
fn a_zoomed_tab_keeps_its_zoom_through_a_settings_change() {
    let mut f = Recolour::new();
    let tab = f.open_saved(&ssh_session("router"));
    f.windows.terminal_mut(tab).expect("terminal").zoom_by(2);
    let zoomed = font_size_of(&mut f, tab);
    assert!(zoomed > 14.0);

    reapply_with_app_font_size(&mut f, 20.0);
    assert_eq!(font_size_of(&mut f, tab), zoomed);

    let terminal = f.windows.terminal_mut(tab).expect("terminal");
    terminal.set_zoom(None);
    assert_eq!(
        terminal.font().size,
        20.0,
        "reset returns to the new setting"
    );
}

/// Zooms `tab` by `steps` and reports it to the sessions like the workspace does; the stamp of
/// the settle message the report schedules.
fn zoom(f: &mut Recolour, tab: TabId, steps: i32) -> u64 {
    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .zoom_by(steps);
    report_zoom(f, tab)
}

/// Reports the zoom `tab` has now; returns the stamp of the settle message it schedules.
fn report_zoom(f: &mut Recolour, tab: TabId) -> u64 {
    let size = f.windows.terminal_mut(tab).expect("terminal").zoom();
    let window = f.windows.find_tab(tab).expect("tab window");
    let (effective, locked, _) =
        transitus_core::settings::load_effective(f.dir.path()).expect("settings");
    let _ = f.sessions.on_workspace_event(
        window,
        crate::workspace::Event::TerminalZoomed { tab, size },
        &effective,
        &locked,
        &mut f.windows,
    );
    f.sessions.entries.get(&tab).expect("entry").zoom_stamp
}

fn settle(f: &mut Recolour, tab: TabId, stamp: u64) {
    let (effective, locked, _) =
        transitus_core::settings::load_effective(f.dir.path()).expect("settings");
    let _ = f.sessions.update(
        super::Message::ZoomSettled { tab, stamp },
        &effective,
        &locked,
        &mut f.windows,
    );
}

fn stored_size(f: &Recolour, session: &Session) -> Option<f32> {
    crate::session::spec::SavedSession::read(f.dir.path(), session.id)
        .expect("read")
        .session
        .terminal
        .font_size
}

#[test]
fn a_settled_zoom_is_written_into_the_saved_session_and_nothing_else_changes() {
    let mut f = Recolour::new();
    let mut session = ssh_session("router");
    session.terminal.scrollback_lines = Some(777);
    let tab = f.open_saved(&session);
    assert_eq!(stored_size(&f, &session), None);

    let stamp = zoom(&mut f, tab, 2);
    assert_eq!(
        stored_size(&f, &session),
        None,
        "nothing is written before the delay"
    );
    settle(&mut f, tab, stamp);

    let zoomed = f.windows.terminal_mut(tab).expect("terminal").zoom();
    assert!(zoomed.is_some());
    assert_eq!(stored_size(&f, &session), zoomed);
    let read = crate::session::spec::SavedSession::read(f.dir.path(), session.id).expect("read");
    assert_eq!(read.session.terminal.scrollback_lines, Some(777));
}

#[test]
fn many_zoom_steps_write_once_for_the_last_one() {
    let mut f = Recolour::new();
    let session = ssh_session("router");
    let tab = f.open_saved(&session);

    let first = zoom(&mut f, tab, 1);
    let second = zoom(&mut f, tab, 1);
    let last = zoom(&mut f, tab, 1);
    settle(&mut f, tab, first);
    settle(&mut f, tab, second);
    assert_eq!(
        stored_size(&f, &session),
        None,
        "an older timer writes nothing"
    );
    settle(&mut f, tab, last);
    assert_eq!(
        stored_size(&f, &session),
        f.windows.terminal_mut(tab).expect("terminal").zoom()
    );
}

#[test]
fn a_zoom_reset_clears_the_stored_size_and_the_tab_returns_to_the_inherited_one() {
    let mut f = Recolour::new();
    let session = ssh_session("router");
    let tab = f.open_saved(&session);
    let inherited = font_size_of(&mut f, tab);
    let stamp = zoom(&mut f, tab, 2);
    settle(&mut f, tab, stamp);
    assert!(stored_size(&f, &session).is_some());

    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .set_zoom(None);
    let stamp = report_zoom(&mut f, tab);
    settle(&mut f, tab, stamp);

    assert_eq!(stored_size(&f, &session), None);
    assert_eq!(font_size_of(&mut f, tab), inherited);
}

#[test]
fn a_quick_connect_keeps_its_zoom_on_the_tab_and_schedules_no_write() {
    let mut f = Recolour::new();
    let (effective, locked, _) =
        transitus_core::settings::load_effective(f.dir.path()).expect("settings");
    let spec = quick_in(f.dir.path(), QuickProtocol::Telnet, "127.0.0.1:23");
    let _ = f
        .sessions
        .connect_spec(spec, None, &effective, &locked, &mut f.windows);
    let tab = f.sessions.tabs().last().expect("tab");

    let stamp = zoom(&mut f, tab, 2);

    assert_eq!(stamp, 0, "no write is scheduled");
    assert!(
        f.windows
            .terminal_mut(tab)
            .expect("terminal")
            .zoom()
            .is_some()
    );
}

#[test]
fn the_key_mapping_a_session_resolves_to_reaches_new_and_open_tabs() {
    use transitus_core::model::{
        ChordKey, KeyBinding, KeyChord, KeyMappingProfile, KeyMappingProfileId,
    };
    use transitus_core::profiles::builtin_key_mapping::{get, id_of};

    use crate::widgets::terminal::KeyMap;

    let mut f = Recolour::new();
    let gear = id_of("network-gear").expect("built-in");
    let gear_map = KeyMap::of(get(gear).expect("built-in"));
    let mut own = telnet_session("switch");
    own.terminal.key_mapping_profile = Some(ProfileChoice::Use(gear));
    let mut off = ssh_session("off");
    off.terminal.key_mapping_profile = Some(ProfileChoice::Off);
    let owner = f.open_saved(&own);
    let without = f.open_saved(&off);
    let inheriting = f.open_saved(&ssh_session("router"));
    let quick = f.open(quick_in(f.dir.path(), QuickProtocol::Telnet, "box.lan"));
    assert_eq!(*input_of(&mut f, owner).key_map, gear_map);
    assert!(!gear_map.is_empty());
    for tab in [without, inheriting, quick] {
        assert!(
            input_of(&mut f, tab).key_map.is_empty(),
            "no mapping, or the built-in Default, binds nothing"
        );
    }

    let mapping = KeyMappingProfile {
        id: KeyMappingProfileId::random(),
        name: "Lab".into(),
        bindings: vec![KeyBinding::send(
            KeyChord::plain(ChordKey::F(5)),
            "reload\r",
        )],
        schema_version: KeyMappingProfile::SCHEMA_VERSION,
    };
    store_profile(f.dir.path(), &mapping, false);
    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.terminal.key_mapping_profile = Some(ProfileChoice::Use(mapping.id));
    store_profile(f.dir.path(), &profile, true);
    f.reapply();
    let lab_map = KeyMap::of(&mapping);
    assert_eq!(*input_of(&mut f, inheriting).key_map, lab_map);
    assert_eq!(
        *input_of(&mut f, owner).key_map,
        gear_map,
        "its own mapping"
    );
    assert!(input_of(&mut f, without).key_map.is_empty(), "its own Off");
    assert!(input_of(&mut f, quick).key_map.is_empty(), "not an SSH tab");
    let later = f.open_saved(&ssh_session("core"));
    assert_eq!(*input_of(&mut f, later).key_map, lab_map);

    let mut gone = ssh_session("edge");
    gone.terminal.key_mapping_profile = Some(ProfileChoice::Use(KeyMappingProfileId::random()));
    let edge = f.open_saved(&gone);
    assert_eq!(
        *input_of(&mut f, edge).key_map,
        lab_map,
        "a mapping that is gone is replaced by the default profile's"
    );
}
