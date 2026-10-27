//! A tab that connects again uses the properties its session holds in the store now: the host,
//! the port and the color and highlight profiles, whichever path restarts it.

use transitus_core::model::{
    ColorProfile, ColorProfileId, HighlightProfile, HighlightRule, ProfileChoice, Rgb, TextStyle,
};
use transitus_core::profiles::{ProfileKind, Profiles};

use super::{
    BarAction, ConnectSpec, Harness, Message, QuickProtocol, Recording, RecordingTransport,
    Session, TabId, TypedStore, bar, connect, is_connected, quick, saved, states_until,
    telnet_config,
};
use transitus_term::scrollback::ScrollbackConfig;

use crate::widgets::terminal::TerminalTheme;

fn color_profile(background: u8) -> ColorProfile {
    ColorProfile {
        id: ColorProfileId::random(),
        name: "colors".to_owned(),
        palette: [Rgb::default(); 16],
        background: grey(background),
        foreground: grey(250),
        cursor: Rgb { r: 200, g: 0, b: 0 },
        schema_version: ColorProfile::SCHEMA_VERSION,
    }
}

fn highlight_rules(patterns: &[&str]) -> Vec<HighlightRule> {
    patterns
        .iter()
        .map(|pattern| HighlightRule {
            regex: (*pattern).to_owned(),
            enabled: true,
            fg: Some(Rgb { r: 255, g: 0, b: 0 }.into()),
            bg: None,
            style: TextStyle::BOLD,
            group: None,
        })
        .collect()
}

fn grey(level: u8) -> Rgb {
    Rgb {
        r: level,
        g: level,
        b: level,
    }
}

fn save_colors(h: &Harness, profile: &ColorProfile) {
    TypedStore::<ColorProfile>::open(h.dir.path(), 1)
        .expect("color store")
        .save(profile)
        .expect("save the colors");
}

fn save_highlights(h: &Harness, profile: &HighlightProfile) {
    Profiles::<HighlightProfile>::open(h.dir.path())
        .expect("highlight store")
        .store
        .save(profile)
        .expect("save the rules");
}

fn save_session(h: &Harness, session: &Session) {
    TypedStore::<Session>::open(h.dir.path(), 5)
        .expect("session store")
        .save(session)
        .expect("save the session");
}

/// Connects the saved `session` in a new tab.
async fn connect_saved(h: &mut Harness, session: &Session) -> TabId {
    save_session(h, session);
    h.sessions.set_data_dir(h.dir.path());
    let before: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    let tab = h
        .sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a session tab opened");
    states_until(h, tab, is_connected).await;
    tab
}

/// The background the tab's terminal draws on the default app theme.
fn background(h: &mut Harness, tab: TabId) -> Rgb {
    let drawn = h
        .windows
        .terminal_mut(tab)
        .expect("terminal")
        .effective_theme(TerminalTheme::default())
        .background;
    Rgb {
        r: drawn.r,
        g: drawn.g,
        b: drawn.b,
    }
}

/// The rule count of the highlight profile the tab's terminal uses.
fn highlighting(h: &mut Harness, tab: TabId) -> Option<usize> {
    h.windows
        .terminal_mut(tab)
        .expect("terminal")
        .highlight_mut()
        .active_profile()
        .map(|profile| profile.rule_count())
}

/// Ends the host key override question for `host:port`, as the dialog does when it succeeds.
fn override_done(h: &mut Harness, host: &str, port: u16) {
    let _ = h.sessions.update(
        Message::OverrideDone {
            host: host.to_owned(),
            port,
            result: Ok(String::new()),
        },
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_reads_the_color_and_highlight_profiles_again() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let mut colors = color_profile(20);
    let mut rules = HighlightProfile::blank("marks".to_owned());
    rules.rules = highlight_rules(&["a"]);
    save_colors(&h, &colors);
    save_highlights(&h, &rules);
    let mut session = saved("switch", telnet_config("old.lan", 23));
    session.terminal.color_profile = Some(ProfileChoice::Use(colors.id));
    session.terminal.highlight_profile = Some(ProfileChoice::Use(rules.id));
    let tab = connect_saved(&mut h, &session).await;
    assert_eq!(background(&mut h, tab), grey(20));
    assert_eq!(highlighting(&mut h, tab), Some(1));

    colors.background = grey(60);
    rules.rules = highlight_rules(&["a", "b"]);
    save_colors(&h, &colors);
    save_highlights(&h, &rules);
    assert_eq!(
        background(&mut h, tab),
        grey(20),
        "a connected tab keeps what it has"
    );
    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);

    assert_eq!(background(&mut h, tab), grey(60));
    assert_eq!(highlighting(&mut h, tab), Some(2));
    states_until(&mut h, tab, is_connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_drops_the_profiles_the_session_no_longer_chooses() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let colors = color_profile(20);
    let mut rules = HighlightProfile::blank("marks".to_owned());
    rules.rules = highlight_rules(&["a"]);
    save_colors(&h, &colors);
    save_highlights(&h, &rules);
    let mut session = saved("switch", telnet_config("old.lan", 23));
    session.terminal.color_profile = Some(ProfileChoice::Use(colors.id));
    session.terminal.highlight_profile = Some(ProfileChoice::Use(rules.id));
    let tab = connect_saved(&mut h, &session).await;
    let app = TerminalTheme::default().background;

    session.terminal.color_profile = None;
    session.terminal.highlight_profile = None;
    save_session(&h, &session);
    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);

    assert_eq!(
        background(&mut h, tab),
        Rgb {
            r: app.r,
            g: app.g,
            b: app.b
        }
    );
    assert_eq!(highlighting(&mut h, tab), None);
    states_until(&mut h, tab, is_connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_key_override_restarts_a_saved_tab_with_the_session_as_it_is_now() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let mut session = saved("switch", telnet_config("old.lan", 23));
    let tab = connect_saved(&mut h, &session).await;
    session.protocol = telnet_config("new.lan", 2323);
    save_session(&h, &session);
    bar(&mut h, tab, BarAction::Disconnect);

    override_done(&mut h, "old.lan", 23);

    assert_eq!(
        h.sessions.spec(tab).and_then(ConnectSpec::host_port),
        Some(("new.lan", 2323))
    );
    assert_eq!(
        h.sessions.status(tab).expect("status").endpoint(),
        "new.lan:2323"
    );
    states_until(&mut h, tab, is_connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_key_override_restarts_a_quick_tab_with_the_spec_it_has() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    h.sessions.set_data_dir(h.dir.path());
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;
    let before = h.sessions.spec(tab).cloned();
    let (host, port) = before
        .as_ref()
        .and_then(ConnectSpec::host_port)
        .map(|(host, port)| (host.to_owned(), port))
        .expect("a host");
    bar(&mut h, tab, BarAction::Disconnect);

    override_done(&mut h, &host, port);

    assert_eq!(h.sessions.spec(tab).cloned(), before);
    assert!(!h.sessions.has_prompt());
    states_until(&mut h, tab, is_connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_key_override_keeps_the_spec_of_a_deleted_session_and_says_so() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let session = saved("switch", telnet_config("old.lan", 23));
    let tab = connect_saved(&mut h, &session).await;
    TypedStore::<Session>::open(h.dir.path(), 5)
        .expect("session store")
        .delete(session.id)
        .expect("delete");
    bar(&mut h, tab, BarAction::Disconnect);

    override_done(&mut h, "old.lan", 23);

    assert!(h.sessions.has_prompt(), "a notice tells why");
    assert_eq!(
        h.sessions.spec(tab).and_then(ConnectSpec::host_port),
        Some(("old.lan", 23))
    );
    states_until(&mut h, tab, is_connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_reads_the_cursor_blink_and_scrollback_again() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let mut session = saved("switch", telnet_config("old.lan", 23));
    session.terminal.cursor_blink = Some(false);
    session.terminal.scrollback_lines = Some(100);
    let tab = connect_saved(&mut h, &session).await;
    let units = |h: &mut Harness| {
        let terminal = h.windows.terminal_mut(tab).expect("terminal");
        (
            terminal.default_cursor_blink(),
            terminal.scrollback_config(),
        )
    };
    assert_eq!(units(&mut h), (false, ScrollbackConfig::for_lines(100)));

    session.terminal.cursor_blink = Some(true);
    session.terminal.scrollback_lines = Some(5000);
    save_session(&h, &session);
    assert_eq!(
        units(&mut h),
        (false, ScrollbackConfig::for_lines(100)),
        "a connected tab keeps what it has"
    );
    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);

    assert_eq!(units(&mut h), (true, ScrollbackConfig::for_lines(5000)));
    states_until(&mut h, tab, is_connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_reads_the_blinking_text_switch_again() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let mut session = saved("switch", telnet_config("old.lan", 23));
    session.terminal.text_blink = Some(false);
    let tab = connect_saved(&mut h, &session).await;
    let blink = |h: &mut Harness| {
        h.windows
            .terminal_mut(tab)
            .expect("terminal")
            .text_motion()
            .0
    };
    assert!(!blink(&mut h), "a saved value of off opens the tab steady");

    session.terminal.text_blink = Some(true);
    save_session(&h, &session);
    assert!(!blink(&mut h), "a connected tab keeps what it has");
    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);

    assert!(blink(&mut h));
    states_until(&mut h, tab, is_connected).await;
}
