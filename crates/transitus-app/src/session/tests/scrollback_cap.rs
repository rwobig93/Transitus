//! The administrator's cap on terminal history reaches every tab: new tabs and reconnects start
//! with it, open tabs follow when it changes (a smaller history evicts the oldest lines at once,
//! a lifted cap gives the tab its own limit back for new output), and a cap of 0 keeps nothing.

use transitus_core::model::{ProtocolConfig, Session};
use transitus_term::scrollback::ScrollbackConfig;

use super::protocol_profiles::bare_ssh;
use super::{Recolour, TabId, saved};

/// An SSH session that names its user, so it opens a tab without asking, and keeps `lines`.
fn session_keeping(name: &str, lines: Option<u32>) -> Session {
    let mut config = bare_ssh(name);
    config.username = Some("admin".into());
    let mut session = saved(name, ProtocolConfig::Ssh(config));
    session.terminal.scrollback_lines = lines;
    session
}

fn config_of(f: &mut Recolour, tab: TabId) -> ScrollbackConfig {
    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .scrollback_config()
}

fn history_of(f: &mut Recolour, tab: TabId) -> usize {
    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .history_lines()
}

fn print(f: &mut Recolour, tab: TabId, lines: usize) {
    let text: String = (0..lines).map(|n| format!("line {n}\r\n")).collect();
    f.windows
        .terminal_mut(tab)
        .expect("terminal")
        .feed(text.as_bytes());
}

#[test]
fn a_cap_evicts_the_history_of_an_open_tab_at_once_and_lifting_it_restores_the_stored_limit() {
    let mut f = Recolour::new();
    let tab = f.open_saved(&session_keeping("big", Some(50_000)));
    print(&mut f, tab, 20_000);
    assert!(history_of(&mut f, tab) > 19_000, "no cap yet");

    f.sessions.set_scrollback_cap(Some(10_000), &mut f.windows);
    assert_eq!(config_of(&mut f, tab), ScrollbackConfig::for_lines(10_000));
    assert_eq!(history_of(&mut f, tab), 10_000, "evicted at once");
    print(&mut f, tab, 5_000);
    assert_eq!(history_of(&mut f, tab), 10_000, "held to the cap");

    f.sessions.set_scrollback_cap(None, &mut f.windows);
    assert_eq!(config_of(&mut f, tab), ScrollbackConfig::for_lines(50_000));
    assert_eq!(history_of(&mut f, tab), 10_000, "what was evicted is gone");
    print(&mut f, tab, 15_000);
    assert!(
        history_of(&mut f, tab) > 24_000,
        "the stored limit holds again for new output"
    );
}

#[test]
fn a_new_tab_opens_under_the_cap_and_a_value_below_it_is_untouched() {
    let mut f = Recolour::new();
    f.sessions.set_scrollback_cap(Some(10_000), &mut f.windows);

    let big = f.open_saved(&session_keeping("big", Some(50_000)));
    let small = f.open_saved(&session_keeping("small", Some(100)));
    let builtin = f.open_saved(&session_keeping("builtin", None));
    let huge = f.open_saved(&session_keeping("huge", Some(u32::MAX)));

    assert_eq!(config_of(&mut f, big), ScrollbackConfig::for_lines(10_000));
    assert_eq!(config_of(&mut f, small), ScrollbackConfig::for_lines(100));
    assert_eq!(
        config_of(&mut f, builtin),
        ScrollbackConfig::for_lines(10_000),
        "the built-in 10,000 equals the cap"
    );
    assert_eq!(config_of(&mut f, huge), ScrollbackConfig::for_lines(10_000));

    f.sessions.set_scrollback_cap(Some(500), &mut f.windows);
    assert_eq!(config_of(&mut f, big), ScrollbackConfig::for_lines(500));
    assert_eq!(config_of(&mut f, small), ScrollbackConfig::for_lines(100));
}

#[test]
fn a_cap_of_zero_keeps_no_history_and_no_cap_changes_nothing() {
    let mut f = Recolour::new();
    let before = f.open_saved(&session_keeping("before", Some(300)));
    print(&mut f, before, 200);
    assert!(history_of(&mut f, before) > 100);

    f.sessions.set_scrollback_cap(Some(0), &mut f.windows);
    assert_eq!(config_of(&mut f, before), ScrollbackConfig::for_lines(0));
    assert_eq!(history_of(&mut f, before), 0);
    let after = f.open_saved(&session_keeping("after", Some(300)));
    print(&mut f, after, 200);
    assert_eq!(history_of(&mut f, after), 0, "a new tab keeps none either");

    f.sessions.set_scrollback_cap(None, &mut f.windows);
    let free = f.open_saved(&session_keeping("free", Some(300)));
    assert_eq!(config_of(&mut f, free), ScrollbackConfig::for_lines(300));
    f.sessions.set_scrollback_cap(None, &mut f.windows);
    assert_eq!(
        config_of(&mut f, free),
        ScrollbackConfig::for_lines(300),
        "setting the same cap again touches nothing"
    );
}

#[test]
fn reapplying_profiles_keeps_the_cap() {
    let mut f = Recolour::new();
    let tab = f.open_saved(&session_keeping("big", Some(50_000)));
    f.sessions.set_scrollback_cap(Some(10_000), &mut f.windows);

    f.reapply();

    assert_eq!(config_of(&mut f, tab), ScrollbackConfig::for_lines(10_000));
}
