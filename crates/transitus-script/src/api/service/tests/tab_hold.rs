use uuid::Uuid;

use super::*;
use crate::api::TabAccess;

/// Tabs 1 and 2 are open; run `holder` holds tab 1.
fn held_by(holder: &RunKey) -> Fixture {
    let host = FakeHost {
        open: vec![TabId(1), TabId(2)],
        command_output: Some(CommandOutput {
            mode: crate::api::CommandMode::Shell,
            stdout: "ok\n".into(),
            stderr: String::new(),
            exit_status: Some(0),
            signal: None,
            truncated: false,
            completed_by: crate::api::CompletedBy::Exit,
        }),
        ..FakeHost::default()
    };
    host.holders.lock().expect("lock").insert(
        TabId(1),
        TabHolder {
            run: holder.clone(),
            label: "nightly.lua".into(),
        },
    );
    fixture_with(LockedFields::default(), host)
}

/// A caller that is run `run`, allowed to reach every tab.
fn run(run: &RunKey) -> CallOrigin {
    CallOrigin::new("other.lua", false)
        .with_run(run.clone())
        .with_tab_access(TabAccess::Any)
}

/// Every call that writes to tab `tab`.
fn writes(tab: u64) -> [(&'static str, Value); 5] {
    [
        ("tabs.send_text", json!({ "tab": tab, "text": "ls\r" })),
        ("tabs.send_keys", json!({ "tab": tab, "keys": ["Enter"] })),
        (
            "tabs.run_command",
            json!({ "tab": tab, "command": "id", "timeout_ms": 5000, "mode": "shell" }),
        ),
        (
            "button_bars.invoke",
            json!({ "tab": tab, "bar": Uuid::nil(), "button": 0 }),
        ),
        ("tabs.disconnect", json!({ "tab": tab })),
    ]
}

fn asked(f: &Fixture) -> usize {
    f.host.sent.lock().expect("lock").len() + f.host.commands.lock().expect("lock").len()
}

#[tokio::test]
async fn a_tab_held_by_one_run_refuses_every_write_from_anyone_else() {
    let holder = RunKey::generate();
    let f = held_by(&holder);
    let callers = [
        ("another run", run(&RunKey::generate())),
        ("an anonymous caller", CallOrigin::anonymous()),
    ];

    for (who, origin) in &callers {
        for (method, params) in writes(1) {
            let err = f
                .call_with(origin, method, params)
                .await
                .expect_err("tab is busy");
            assert_eq!(err.kind, ErrorKind::TabBusy, "{who}: {method}");
            assert_eq!(
                err.message, "tab 1 is in use by the script nightly.lua until it ends",
                "{who}: {method}"
            );
        }
    }
    assert_eq!(asked(&f), 0, "the host was never asked to write");
}

#[tokio::test]
async fn a_bound_run_that_is_not_the_holder_is_refused_too() {
    let f = held_by(&RunKey::generate());
    let origin = CallOrigin::new("other.lua", false)
        .with_run(RunKey::generate())
        .with_tab_access(TabAccess::Bound(TabId(1)));

    let err = f
        .call_with(
            &origin,
            "tabs.send_text",
            json!({ "tab": 1, "text": "ls\r" }),
        )
        .await
        .expect_err("busy");

    assert_eq!(err.kind, ErrorKind::TabBusy);
}

#[tokio::test]
async fn the_holder_itself_writes_to_its_tab() {
    let holder = RunKey::generate();
    let f = held_by(&holder);
    let origin = run(&holder);

    for (method, params) in writes(1) {
        f.call_with(&origin, method, params)
            .await
            .unwrap_or_else(|err| panic!("{method}: {err}"));
    }
    assert_eq!(
        asked(&f),
        3,
        "send_text, send_keys and run_command reached the host"
    );
}

#[tokio::test]
async fn reads_and_other_tabs_are_not_held() {
    let f = held_by(&RunKey::generate());
    let other = run(&RunKey::generate());

    for (method, params) in [
        ("tabs.read_screen", json!({ "tab": 1 })),
        ("tabs.read_scrollback", json!({ "tab": 1, "lines": 5 })),
        ("tabs.list", Value::Null),
    ] {
        f.call_with(&other, method, params)
            .await
            .unwrap_or_else(|err| panic!("{method}: {err}"));
    }
    for (method, params) in writes(2) {
        f.call_with(&other, method, params)
            .await
            .unwrap_or_else(|err| panic!("{method}: {err}"));
    }
}

#[tokio::test(start_paused = true)]
async fn waiting_on_a_held_tab_is_a_read() {
    let f = held_by(&RunKey::generate());

    let err = f
        .call_with(
            &run(&RunKey::generate()),
            "tabs.wait_for",
            json!({ "tab": 1, "pattern": "login:", "timeout_ms": 1000 }),
        )
        .await
        .expect_err("times out");

    assert_eq!(err.kind, ErrorKind::Timeout);
}

#[tokio::test]
async fn a_tab_without_a_holder_is_open_to_everyone() {
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            open: vec![TabId(1)],
            ..FakeHost::default()
        },
    );

    f.call_with(
        &run(&RunKey::generate()),
        "tabs.send_text",
        json!({ "tab": 1, "text": "ls\r" }),
    )
    .await
    .expect("sent");

    assert_eq!(asked(&f), 1);
}

#[tokio::test]
async fn a_broadcast_tells_the_host_which_run_and_local_shell_access_it_comes_from() {
    let f = held_by(&RunKey::generate());
    let caller = RunKey::generate();
    let origin = run(&caller).with_local_shells(LocalShellAccess::Allowed);
    let target = json!({ "kind": "all_tabs_in_window" });

    f.call_with(
        &origin,
        "broadcast.send",
        json!({ "target": target, "text": "x" }),
    )
    .await
    .expect("broadcast");
    f.call("broadcast.send", json!({ "target": target, "text": "x" }))
        .await
        .expect("anonymous broadcast");

    let callers = f.host.broadcast_callers.lock().expect("lock");
    assert_eq!(
        *callers,
        [
            BroadcastCaller {
                local_shells: LocalShellAccess::Allowed,
                run: Some(caller),
            },
            BroadcastCaller {
                local_shells: CallOrigin::anonymous().local_shells(),
                run: None,
            },
        ]
    );
}

fn acquired(f: &Fixture) -> Vec<(RunKey, TabId)> {
    f.host.acquired.lock().expect("lock").clone()
}

#[tokio::test]
async fn a_tabs_any_run_acquires_each_tab_it_writes_to_and_none_it_reads() {
    let f = held_by(&RunKey::generate());
    let key = RunKey::generate();
    let origin = run(&key);

    f.call_with(&origin, "tabs.read_screen", json!({ "tab": 2 }))
        .await
        .expect("read");
    assert_eq!(acquired(&f), [], "a read acquires nothing");
    f.call_with(
        &origin,
        "tabs.send_text",
        json!({ "tab": 2, "text": "ls\r" }),
    )
    .await
    .expect("write");

    assert_eq!(acquired(&f), [(key, TabId(2))]);
}

#[tokio::test]
async fn a_refused_write_and_a_bound_run_acquire_nothing() {
    let f = held_by(&RunKey::generate());
    let bound = CallOrigin::new("other.lua", false)
        .with_run(RunKey::generate())
        .with_tab_access(TabAccess::Bound(TabId(2)));

    f.call_with(
        &run(&RunKey::generate()),
        "tabs.send_text",
        json!({ "tab": 1, "text": "ls\r" }),
    )
    .await
    .expect_err("tab 1 is busy");
    f.call_with(
        &bound,
        "tabs.send_text",
        json!({ "tab": 2, "text": "ls\r" }),
    )
    .await
    .expect("bound write");

    assert_eq!(acquired(&f), []);
}
