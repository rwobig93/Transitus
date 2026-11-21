//! A VNC tab that was split when the layout was saved splits again after a restore, but only
//! over the same local monitors and only once it is shown and connected.

use transitus_display::Monitor;

use super::*;

const ONE_MONITOR: [i32; 4] = [0, 0, 1920, 1080];

fn one_monitor() -> Vec<Monitor> {
    vec![Monitor {
        name: String::new(),
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        scale: 1.0,
        primary: true,
    }]
}

/// Saves a layout of one quick VNC tab per port, each recorded as split over `split_over`.
fn save_split_layout(config: &Path, ports: &[u16], split_over: [i32; 4]) {
    let mut windows = windows();
    windows.load_persisted(config);
    for port in ports {
        let content = Content::Placeholder {
            kind: crate::vnc::tab::KIND.into(),
        };
        let _ = windows.open_session("desk", Some(quick_key(*port)), content);
    }
    for tab in tab_ids(&windows, windows.main_window()) {
        windows.set_tab_split_monitors(tab, vec![split_over]);
    }
}

fn is_split(windows: &mut WindowModes, tab: TabId) -> bool {
    windows
        .display_tab_mut::<VncTab>(tab)
        .is_some_and(|(_, vnc)| vnc.split_source().is_some())
}

/// The layout in `config` restored over a one-monitor machine; the tabs are not yet pumped.
fn restored(
    data: &Data,
    config: &Path,
) -> (
    WindowModes,
    window::Id,
    VncSessions,
    mpsc::UnboundedReceiver<Message>,
) {
    let (mut windows, main) = relaunched(config);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut vnc = VncSessions {
        monitor_source: one_monitor,
        ..VncSessions::default()
    };
    let hub = vnc.hub_rx.take();
    let result = vnc.restore(main, &env, &mut windows);
    assert!(result.notices.is_empty(), "{:?}", result.notices);
    (windows, main, vnc, hub)
}

/// Everything the config directory holds, as text.
fn saved_files(config: &Path) -> String {
    std::fs::read_dir(config)
        .expect("config dir")
        .filter_map(|entry| std::fs::read_to_string(entry.ok()?.path()).ok())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tab_saved_as_split_splits_again_over_the_same_monitors_once_connected() {
    let data = Data::new();
    let (addr, _pointer) = position_server().await;
    let config = tempfile::tempdir().expect("tempdir");
    save_split_layout(config.path(), &[addr.port()], ONE_MONITOR);
    assert!(saved_files(config.path()).contains("split_monitors"));

    let (mut windows, main, mut vnc, mut hub) = restored(&data, config.path());
    let tab = only_tab(&windows);
    assert_eq!(windows.tab_split_monitors(tab), [ONE_MONITOR]);
    assert!(!is_split(&mut windows, tab), "not before it is connected");

    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        is_split(windows, tab)
    })
    .await;
    assert_eq!(vnc.monitors.screen_count(tab), 2);
    assert!(vnc.resplit.is_empty(), "split once");
    assert_eq!(
        windows.tab_split_monitors(tab),
        [ONE_MONITOR],
        "still saved"
    );

    // The monitor windows closing by hand ends the split for good.
    let group = vnc.monitors.group_of(tab).expect("the split's windows");
    vnc.monitor_groups_closed(&[group], &mut windows);
    assert!(windows.tab_split_monitors(tab).is_empty());
    assert!(!saved_files(config.path()).contains("split_monitors"));
    assert_eq!(tab_ids(&windows, main), [tab]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_monitors_leave_a_restored_tab_spanning() {
    let data = Data::new();
    let (addr, _pointer) = position_server().await;
    let config = tempfile::tempdir().expect("tempdir");
    save_split_layout(config.path(), &[addr.port()], [0, 0, 2560, 1440]);

    let (mut windows, _main, mut vnc, mut hub) = restored(&data, config.path());
    let tab = only_tab(&windows);
    assert_eq!(vnc.resplit.len(), 1);

    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected
    })
    .await;

    assert!(vnc.resplit.is_empty(), "the wait ended at the connect");
    assert!(!is_split(&mut windows, tab));
    assert!(vnc.monitors.group_of(tab).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_tab_behind_another_splits_when_it_is_first_shown_and_connected() {
    let data = Data::new();
    let (first_addr, _first) = position_server().await;
    let (second_addr, _second) = position_server().await;
    let config = tempfile::tempdir().expect("tempdir");
    save_split_layout(
        config.path(),
        &[first_addr.port(), second_addr.port()],
        ONE_MONITOR,
    );

    let (mut windows, main, mut vnc, mut hub) = restored(&data, config.path());
    let (shown, hidden) = shown_and_hidden(&windows, main);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        is_split(windows, shown)
    })
    .await;
    assert!(!is_split(&mut windows, hidden));
    assert!(vnc.resplit.contains_key(&hidden), "still waiting");

    show(&mut windows, main, hidden);
    resize(&mut vnc, &mut windows, hidden);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        is_split(windows, hidden)
    })
    .await;
    assert!(vnc.resplit.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_span_before_the_connect_cancels_the_split() {
    use super::super::multimonitor::Request;

    let data = Data::new();
    let (addr, _pointer) = position_server().await;
    let config = tempfile::tempdir().expect("tempdir");
    save_split_layout(config.path(), &[addr.port()], ONE_MONITOR);
    let (mut windows, _main, mut vnc, mut hub) = restored(&data, config.path());
    let tab = only_tab(&windows);

    let _ = vnc.update(
        Message::Monitors {
            tab,
            request: Request::Span,
        },
        &mut windows,
    );
    assert!(windows.tab_split_monitors(tab).is_empty());
    assert!(vnc.resplit.is_empty());

    let painted = |windows: &mut WindowModes| {
        windows
            .display_tab_mut::<VncTab>(tab)
            .is_some_and(|(_, vnc)| {
                vnc.framebuffer().lock().pixels().get((31 + 32) * 4) == Some(&31)
            })
    };
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected && painted(windows)
    })
    .await;
    assert!(!is_split(&mut windows, tab));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_tab_with_the_app_keeps_its_saved_split() {
    let data = Data::new();
    let (addr, _pointer) = position_server().await;
    let config = tempfile::tempdir().expect("tempdir");
    save_split_layout(config.path(), &[addr.port()], ONE_MONITOR);
    let (mut windows, _main, mut vnc, mut hub) = restored(&data, config.path());
    let tab = only_tab(&windows);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        is_split(windows, tab)
    })
    .await;
    let group = vnc.monitors.group_of(tab).expect("the split's windows");

    // The app closes the tab and, with it, its monitor windows; the windows' closing reaches
    // the sessions after that.
    let _ = vnc.on_workspace_event(
        &workspace::Event::TabClosed { tab, session: None },
        &mut windows,
    );
    vnc.monitor_groups_closed(&[group], &mut windows);

    assert!(vnc.monitors.group_of(tab).is_none());
    assert_eq!(windows.tab_split_monitors(tab), [ONE_MONITOR]);
}
