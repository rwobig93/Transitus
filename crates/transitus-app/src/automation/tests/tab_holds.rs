//! The tabs a run started in the GUI holds: who holds what, what a second launch, a broadcast
//! and a closed tab do about it.

use transitus_core::broadcast::SendTarget;
use transitus_script::api::{BroadcastCaller, LocalShellAccess};

use super::parameters::{FOLDER, Rig, lua, no_tab, pressed};
use super::run_updates::settle;
use super::*;

/// A script that waits on a host call the test has not answered yet, so its run goes on until
/// the test lets it.
const WAITING: &str =
    "-- transitus:capabilities\n-- api = [\"tabs:read\"]\ntransitus.tabs.list()\nprint('done')\n";

async fn held() -> (Rig, TabId) {
    let (h, tab, _transport) = connected().await;
    let rig = Rig::new(h);
    rig.write("wait.lua", WAITING);
    (rig, tab)
}

fn holder(rig: &Rig, tab: TabId) -> Option<holds::Hold> {
    rig.automation.holds.holder(api::TabId(tab.get()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_drawer_run_holds_its_terminal_tab_until_it_ends() {
    let (mut rig, tab) = held().await;

    let _ = rig.run("wait.lua");

    let hold = holder(&rig, tab).expect("held while it runs");
    assert_eq!((hold.run, hold.script.as_str()), (RunId(1), "wait.lua"));
    settle(&mut rig, true).await;
    assert_eq!(holder(&rig, tab), None, "released at the end");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_bound_to_no_tab_holds_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write("wait.lua", WAITING);

    let _ = rig.run("wait.lua");

    assert_eq!(rig.automation.holds.release_run(RunId(1)), []);
    settle(&mut rig, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_terminal_and_vnc_tabs_can_be_held() {
    let (mut rig, terminal) = held().await;
    let main = rig.h.windows.main_window();
    let display = rig
        .h
        .windows
        .workspace_mut(main)
        .expect("main workspace")
        .open_content(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
    let can_hold = |rig: &Rig, tab: TabId| {
        holds::can_hold(&rig.h.windows, &rig.h.sessions, api::TabId(tab.get()))
    };

    assert!(can_hold(&rig, terminal));
    assert!(!can_hold(&rig, display));

    let _ = rig.run("wait.lua");
    assert_eq!(
        rig.automation.holds.release_run(RunId(1)),
        [],
        "the active tab is a remote display"
    );
    settle(&mut rig, true).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_with_tabs_any_holds_only_the_tabs_it_writes_to() {
    let (mut rig, tab) = held().await;
    rig.write(
        "any.lua",
        &format!(
            "-- transitus:capabilities\n-- api = [\"tabs:write\", \"tabs:any\"]\n\
             transitus.tabs.send_text{{ tab = {}, text = 'x' }}\ntransitus.tabs.list()\n",
            tab.get()
        ),
    );
    rig.allow("any.lua");

    let _ = rig.run("any.lua");

    assert_eq!(holder(&rig, tab), None, "nothing is held at the start");
    while holder(&rig, tab).is_none() {
        let event = tokio::time::timeout(Duration::from_secs(20), rig.rx.recv())
            .await
            .expect("the run reports")
            .expect("open");
        let _ = rig.update(Message::Event(event));
    }
    assert_eq!(
        holder(&rig, tab).map(|hold| (hold.run, hold.script)),
        Some((RunId(1), "any.lua".to_owned())),
        "held once it wrote to the tab"
    );
    settle(&mut rig, true).await;
    assert_eq!(holder(&rig, tab), None, "released at the end");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_without_tab_scopes_holds_nothing() {
    let (mut rig, tab) = held().await;
    rig.write(
        "sessions.lua",
        "-- transitus:capabilities\n-- api = [\"sessions:read\"]\ntransitus.sessions.list()\n",
    );
    rig.allow("sessions.lua");

    let _ = rig.run("sessions.lua");

    assert_eq!(holder(&rig, tab), None);
    assert_eq!(rig.panel().run_count(), 1, "the run is in the history");
    settle(&mut rig, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_launch_on_a_held_tab_is_refused_with_a_notice_and_spawns_nothing() {
    let (mut rig, tab) = held().await;
    rig.write("other.lua", "print('x')\n");
    let _ = rig.run("wait.lua");

    let second = rig.run("other.lua");

    assert_eq!(second.units(), 0);
    assert_eq!(rig.panel().run_count(), 1, "only the first run");
    assert_eq!(
        rig.notice(),
        Some(strings::scripts_tab_busy("wait.lua")),
        "the notice names the running script"
    );
    assert!(rig.attempted, "the press counts for Close on action");
    assert_eq!(holder(&rig, tab).map(|hold| hold.run), Some(RunId(1)));
    settle(&mut rig, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_button_hook_on_a_held_tab_is_refused_in_the_bar() {
    let (mut rig, tab) = held().await;
    rig.write("other.lua", "print('x')\n");
    let _ = rig.run("wait.lua");

    let _ = rig.update(pressed("other.lua", &[], false, Some(tab)));

    assert_eq!(
        rig.bar_notice(),
        Some(strings::scripts_tab_busy("wait.lua"))
    );
    assert_eq!(rig.panel().run_count(), 1);
    settle(&mut rig, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_form_answered_after_the_tab_became_held_starts_nothing() {
    let (mut rig, _tab) = held().await;
    rig.write("form.lua", &lua("", FOLDER, "print(transitus.args.folder)"));
    let form = rig.run("form.lua");
    assert!(rig.automation.has_prompt(), "the form is open");
    let _ = rig.run("wait.lua");
    assert_eq!(rig.panel().run_count(), 1);

    rig.answer([
        prompt::Message::Edit(0, prompt::Edit::Text("Lab".into())),
        prompt::Message::Submit,
    ]);
    rig.deliver(form);

    assert_eq!(rig.panel().run_count(), 1, "the form's run did not start");
    assert_eq!(rig.notice(), Some(strings::scripts_tab_busy("wait.lua")));
    settle(&mut rig, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_names_the_holder_and_a_broadcast_leaves_a_held_tab_out_for_everyone_else() {
    let (mut rig, tab) = held().await;
    let _ = rig.run("wait.lua");
    let hold = holder(&rig, tab).expect("held");
    let host = rig.automation.host.clone().expect("host");
    let tab_number = api::TabId(tab.get());
    let broadcast = |rig: &mut Rig, run: Option<api::RunKey>| {
        let mut rdp = RdpSessions::default();
        let mut live = Live {
            sessions: &mut rig.h.sessions,
            rdp: &mut rdp,
            windows: &mut rig.h.windows,
            data_dir: None,
            holds: rig.automation.holds.clone(),
        };
        ask(
            |reply| {
                HostCall::Broadcast(
                    SendTarget::AllTabsInWindow,
                    host::Bytes(b"x".to_vec()),
                    BroadcastCaller {
                        local_shells: LocalShellAccess::Refused,
                        run,
                    },
                    reply,
                )
            },
            &mut live,
        )
        .expect("broadcast")
    };

    let named = host.tab_holder(tab_number).expect("holder");
    assert_eq!(
        (named.run, named.label),
        (hold.key.clone(), "wait.lua".to_owned())
    );
    assert_eq!(broadcast(&mut rig, None), [], "an anonymous caller");
    assert_eq!(
        broadcast(&mut rig, Some(api::RunKey::generate())),
        [],
        "another run"
    );
    assert_eq!(
        broadcast(&mut rig, Some(hold.key)),
        [tab_number],
        "the holder"
    );
    settle(&mut rig, true).await;
    assert_eq!(
        broadcast(&mut rig, None),
        [tab_number],
        "free again once the run ended"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tab_that_is_gone_cancels_its_run_and_releases_the_hold() {
    let (mut rig, tab) = held().await;
    let _ = rig.run("wait.lua");
    let cancel = rig.panel().run(RunId(1)).expect("run").cancel.clone();
    assert!(!cancel.is_cancelled());

    rig.automation.tab_closed(
        tab,
        rig.panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()),
    );

    assert!(cancel.is_cancelled());
    assert!(rig.panel().run(RunId(1)).expect("run").cancel_requested);
    assert_eq!(holder(&rig, tab), None);
    settle(&mut rig, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_a_tab_that_holds_nothing_changes_nothing() {
    let (mut rig, tab) = held().await;

    rig.automation.tab_closed(
        tab,
        rig.panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()),
    );

    assert_eq!(rig.panel().run_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_tab_shows_its_run_with_progress_and_a_cancel_request() {
    let (mut rig, tab) = held().await;
    let _ = rig.run("wait.lua");
    let key = api::TabId(tab.get());
    let views = |rig: &Rig, reduced| {
        rig.automation.hold_views(
            reduced,
            rig.panels.host::<ScriptsPanel>(&ScriptsPanel::panel_id()),
        )
    };

    let shown = views(&rig, false).remove(&key).expect("the held tab");
    assert_eq!((shown.run, shown.script.as_str()), (1, "wait.lua"));
    assert_eq!((shown.fraction, shown.message.as_deref()), (None, None));
    assert!(!shown.still && !shown.cancelling);

    rig.panel().set_progress(
        RunId(1),
        api::RunProgress {
            fraction: Some(0.4),
            message: Some("copying".to_owned()),
        },
    );
    rig.panel().update(panel::Message::Cancel(RunId(1)));
    let shown = views(&rig, true).remove(&key).expect("the held tab");
    assert_eq!(
        (shown.fraction, shown.message.as_deref()),
        (Some(0.4), Some("copying"))
    );
    assert!(shown.still, "reduced motion");
    assert!(shown.cancelling, "Cancel was asked for");

    let without_panel = rig.automation.hold_views(false, None);
    assert_eq!(
        without_panel.keys().copied().collect::<Vec<_>>(),
        [key],
        "the lock does not depend on the drawer"
    );
    settle(&mut rig, true).await;
    assert!(
        views(&rig, false).is_empty(),
        "nothing is held after the end"
    );
}

#[test]
fn a_run_thread_that_panics_still_reports_its_end() {
    let (events, mut rx) = mpsc::unbounded_channel();
    let thread = std::thread::spawn(move || {
        let _end = RunEnd {
            run: RunId(4),
            events,
            succeeded: false,
            declined: false,
        };
        panic!("an engine bug");
    });
    assert!(thread.join().is_err(), "the thread panicked");

    assert!(matches!(
        rx.try_recv(),
        Ok(Event::Run(
            RunId(4),
            RunEvent::Finished { succeeded: false }
        ))
    ));
}
