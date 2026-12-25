use std::thread;
use std::time::{Duration, Instant};

use transitus_core::logging::Secret;

use crate::api::{CancelToken, ErrorKind, RunKey, SecretValue, TabId};
use crate::host::test_support::{Fixture, Lang, SECRET, TYPED, USERNAME, lua_literal};
use crate::host::{Limits, LogStream};

fn run(fixture: &Fixture, source: &str) -> Result<(), crate::api::ScriptError> {
    fixture
        .run_lua(source, Limits::default(), CancelToken::new())
        .0
}

fn small(max_steps: u64, memory_bytes: usize) -> Limits {
    Limits {
        max_steps,
        memory_bytes,
        ..Limits::default()
    }
}

#[test]
fn filesystem_process_and_network_are_denied_without_a_manifest() {
    let fixture = Fixture::new();

    for source in [
        r#"transitus.fs.read{ path = "notes.txt" }"#,
        r#"transitus.fs.write{ path = "notes.txt", text = "x" }"#,
        r#"transitus.process.exec{ program = "ping", args = { "127.0.0.1" } }"#,
        r#"transitus.net.tcp_exchange{ host = "127.0.0.1", port = 80, timeout_ms = 100 }"#,
    ] {
        let err = run(&fixture, source).expect_err(source);
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{source}: {err}");
    }
}

#[test]
fn the_sandbox_has_no_ambient_io_module_loading_or_environment_access() {
    let fixture = Fixture::new();

    let result = run(
        &fixture,
        r#"
        for _, name in ipairs({ "require", "loadstring", "load", "dofile", "loadfile",
                                "getfenv", "setfenv", "io", "package", "debug" }) do
            assert(_G[name] == nil, name)
        end
        assert(os.execute == nil and os.getenv == nil and os.remove == nil and os.exit == nil)
        assert(not pcall(function() string.len = nil end), "libraries are read-only")
        "#,
    );

    result.expect("sandboxed");
}

#[test]
fn the_instruction_limit_ends_an_endless_loop() {
    let fixture = Fixture::new();

    let (result, _) = fixture.run_lua(
        "while true do end",
        small(10_000, 16 << 20),
        CancelToken::new(),
    );

    let err = result.expect_err("stopped");
    assert_eq!(err.kind, ErrorKind::ResourceLimit);
    assert!(err.message.contains("instruction"), "{}", err.message);
}

#[test]
fn a_script_cannot_catch_its_way_past_a_limit() {
    let fixture = Fixture::new();
    let source = r#"
        local caught = 0
        while true do
            pcall(function() while true do end end)
            caught += 1
        end
    "#;

    let (result, _) = fixture.run_lua(source, small(10_000, 16 << 20), CancelToken::new());

    assert_eq!(result.expect_err("stopped").kind, ErrorKind::ResourceLimit);
}

#[test]
fn a_memory_bomb_is_stopped_by_the_memory_limit() {
    let fixture = Fixture::new();
    let bomb = r#"
        local hoard = {}
        while true do hoard[#hoard + 1] = string.rep("x", 65536) .. #hoard end
    "#;
    let caught = r#"
        local hoard = {}
        while true do
            pcall(function() hoard[#hoard + 1] = string.rep("x", 1000000) .. #hoard end)
        end
    "#;

    let (bombed, _) = fixture.run_lua(bomb, small(1_000_000, 8 << 20), CancelToken::new());
    let (looped, _) = fixture.run_lua(caught, small(1_000_000, 8 << 20), CancelToken::new());

    let bombed = bombed.expect_err("stopped");
    assert_eq!(bombed.kind, ErrorKind::ResourceLimit);
    assert!(bombed.message.contains("memory"), "{}", bombed.message);
    // Catching the memory error only leads to the instruction limit.
    assert_eq!(looped.expect_err("stopped").kind, ErrorKind::ResourceLimit);
}

#[test]
fn cancelling_stops_a_running_loop_within_a_bounded_time() {
    let fixture = Fixture::new();
    let cancel = CancelToken::new();
    let canceller = {
        let cancel = cancel.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            cancel.cancel();
        })
    };
    let started = Instant::now();

    let (result, _) = fixture.run_lua(
        "local n = 0 while true do n += 1 end",
        Limits::default(),
        cancel,
    );

    canceller.join().expect("canceller");
    assert_eq!(result.expect_err("cancelled").kind, ErrorKind::Cancelled);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn the_wall_clock_limit_ends_a_blocked_api_call() {
    let fixture = Fixture::new();
    let limits = Limits {
        wall_clock: Duration::from_millis(300),
        ..Limits::default()
    };
    let started = Instant::now();

    let (result, _) = fixture.run_lua(
        "-- transitus:capabilities\n-- api = [\"tabs:read\", \"tabs:any\"]\n\
         transitus.tabs.wait_for{ tab = 1, pattern = \"$ \", timeout_ms = 60000 }",
        limits,
        CancelToken::new(),
    );

    let err = result.expect_err("stopped");
    assert_eq!(err.kind, ErrorKind::ResourceLimit, "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn the_api_is_callable_with_tables_and_returns_tables() {
    let fixture = Fixture::new();
    let source = r#"
        -- transitus:capabilities
        -- api = ["sessions:read", "sessions:write", "tabs:write", "tabs:any"]
        local folder = transitus.folders.create{ name = "lab" }
        local session = transitus.sessions.create{
            name = "core-sw1", folder = folder.id,
            protocol = { protocol = "Telnet", host = "10.0.0.1", port = 23, terminal_type = "xterm" },
        }
        session.name = "core-sw2"
        transitus.sessions.update{ session = session }
        local listed = transitus.sessions.list{ folder = folder.id }
        print(#listed, listed[1].name, #listed[1].tags, transitus.api.version().major)
        transitus.tabs.send_text{ tab = 7, text = "show run\r" }
        print(transitus.args.target)
    "#;

    let (result, log) = fixture.run_lua(source, Limits::default(), CancelToken::new());

    result.expect("ran");
    assert_eq!(
        log.lines(),
        [
            (LogStream::Output, "1\tcore-sw2\t0\t1".to_owned()),
            (LogStream::Output, "core-sw1".to_owned()),
        ]
    );
    assert_eq!(fixture.host.sent.lock().expect("lock")[0].0, TabId(7));
}

#[test]
fn an_api_error_keeps_its_kind_and_a_lua_error_its_location() {
    let fixture = Fixture::new();

    let missing = run(
        &fixture,
        "-- transitus:capabilities\n-- api = [\"sessions:read\"]\n\
         transitus.sessions.get{ id = \"6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10\" }",
    )
    .expect_err("missing");
    let failed = run(&fixture, "local x = 1\nerror(\"boom\")").expect_err("error");
    let syntax = run(&fixture, "local = 1").expect_err("syntax");

    assert_eq!(missing.kind, ErrorKind::NotFound);
    assert_eq!(failed.kind, ErrorKind::Script);
    assert!(failed.message.contains("boom"), "{}", failed.message);
    assert_eq!(
        failed.frames.first().and_then(|frame| frame.line),
        Some(2),
        "{failed:?}"
    );
    assert_eq!(syntax.kind, ErrorKind::Script);
}

#[test]
fn a_vault_secret_needs_its_capability_and_never_reaches_the_log() {
    let fixture = Fixture::new();
    let id = fixture.host.credential.0;
    let use_secret = format!(
        r#"
        local secret = transitus.vault.resolve{{ id = "{id}" }}
        print(secret, tostring(secret))
        assert(not pcall(function() return secret .. "" end), "no concatenation")
        assert(not pcall(function() return secret.value end), "no fields")
        local ok, err = pcall(transitus.sessions.list, {{ folder = secret }})
        assert(not ok, "not as another param")
        print(err)
        transitus.tabs.send_text{{ tab = 1, text = secret }}
        "#
    );
    let granted = format!(
        "-- transitus:capabilities\n-- api = [\"tabs:write\", \"tabs:any\"]\n-- vault = [\"{id}\"]\n{use_secret}"
    );

    let denied = run(&fixture, &use_secret).expect_err("no capability");
    let (result, log) = fixture.run_lua(&granted, Limits::default(), CancelToken::new());

    assert_eq!(denied.kind, ErrorKind::PermissionDenied);
    result.expect("granted");
    assert_eq!(fixture.sent_text(), [SECRET]);
    let lines = log.lines();
    assert_eq!(lines[0].1, "<secret>\t<secret>");
    assert!(
        lines.iter().all(|(_, text)| !text.contains(SECRET)),
        "{lines:?}"
    );
}

const SECRET_SCOPES: &str = "-- transitus:capabilities\n-- api = [\"ui:prompt\", \"tabs:exec\", \"tabs:write\", \"tabs:any\"]\n";

#[test]
fn a_secret_handle_stays_opaque_and_is_typed_only_by_run_command() {
    let fixture = Fixture::running_commands();
    let run = RunKey::generate();
    let source = format!(
        r#"{SECRET_SCOPES}
        local answer = transitus.ui.secret{{ label = "sudo password", confirm = true }}
        assert(answer.submitted)
        local handle = answer.handle
        print(handle, tostring(handle), type(handle))
        assert(not pcall(function() return handle .. "" end), "no concatenation")
        assert(not pcall(function() return "" .. handle end), "no concatenation")
        assert(not pcall(function() return handle + 1 end), "no arithmetic")
        assert(not pcall(function() return handle.id end), "no fields")
        assert(not pcall(function() return handle[1] end), "no index")
        local ok, err = pcall(transitus.tabs.send_text, {{ tab = 1, text = handle }})
        assert(not ok)
        print(err)
        ok, err = pcall(transitus.tabs.run_command, {{ tab = 1, command = handle, timeout_ms = 50 }})
        assert(not ok)
        local _, thrown = pcall(error, handle)
        print(thrown)
        local out = transitus.tabs.run_command{{
            tab = 1, command = "sudo -S -p '' id -u", mode = "shell", timeout_ms = 5000,
            secret_input = {{ handle = handle, prompt = "(?i)password" }},
        }}
        print(out.stdout)
        transitus.tabs.run_command{{ tab = 1, command = "sudo -k", mode = "shell", timeout_ms = 5000 }}
        "#
    );

    let traced = fixture.run_traced("sudo.lua", &source, &run, &[]);

    traced.result.as_ref().expect("ran");
    assert_eq!(traced.log[0], "<secret>\t<secret>\tuserdata");
    assert_eq!(traced.log[2], "<secret>");
    assert_eq!(fixture.typed_secrets(), [Some(TYPED.to_owned()), None]);
    traced.assert_nothing_leaked();
    assert_eq!(fixture.api.secrets().held(&run), 0, "forgotten at the end");
}

#[test]
fn a_secret_parameter_in_args_and_a_form_secret_are_typed_and_forgotten_with_the_run() {
    let fixture = Fixture::running_commands();
    let run = RunKey::generate();
    let other = RunKey::generate();
    let typed = |text: &str| SecretValue::new(Secret::new(text.to_owned()));
    let handle = fixture
        .api
        .secrets()
        .keep(&run, vec![typed(TYPED)])
        .expect("kept")[0]
        .clone();
    let foreign = fixture
        .api
        .secrets()
        .keep(&other, vec![typed("other")])
        .expect("kept")[0]
        .clone();
    let source = format!(
        r#"{SECRET_SCOPES}
        local function sudo(handle)
            return transitus.tabs.run_command{{
                tab = 1, command = "sudo -S -p '' true", mode = "shell", timeout_ms = 5000,
                secret_input = {{ handle = handle, prompt = "word" }},
            }}
        end
        sudo(transitus.args.password)
        local form = transitus.ui.form{{ fields = {{
            {{ name = "user", type = "string", default = "root" }},
            {{ name = "pw", type = "secret", required = true }},
        }} }}
        print(tostring(form.values.pw))
        sudo(form.values.pw)
        local ok, err = pcall(sudo, transitus.args.foreign)
        print(ok, err)
        "#
    );

    let traced = fixture.run_traced(
        "params.lua",
        &source,
        &run,
        &[
            ("password", handle.expose_id()),
            ("foreign", foreign.expose_id()),
        ],
    );

    traced.result.as_ref().expect("ran");
    assert_eq!(traced.log[0], "<secret>");
    assert!(
        traced.log[1].starts_with("false") && traced.log[1].contains("unknown secret handle"),
        "{:?}",
        traced.log
    );
    assert_eq!(
        fixture.typed_secrets(),
        [Some(TYPED.to_owned()), Some(TYPED.to_owned())]
    );
    assert_eq!(fixture.api.secrets().held(&run), 0);
    assert_eq!(
        fixture.api.secrets().held(&other),
        1,
        "another run keeps its own"
    );
}

#[test]
fn a_failed_or_unattended_run_keeps_no_secret() {
    let fixture = Fixture::running_commands();
    let run = RunKey::generate();

    let failed = fixture.run_traced(
        "fails.lua",
        &format!("{SECRET_SCOPES}transitus.ui.secret{{}}\nerror('boom')"),
        &run,
        &[],
    );

    assert_eq!(failed.result.expect_err("failed").kind, ErrorKind::Script);
    assert_eq!(fixture.host.prompts.lock().expect("lock").len(), 1);
    assert_eq!(fixture.api.secrets().held(&run), 0);
}

#[test]
fn vault_list_names_only_the_entries_the_manifest_lists() {
    let fixture = Fixture::new();
    let listed = fixture.host.credential.0;
    let unlisted = fixture.host.unlisted.0;
    let body = r#"
        for _, entry in ipairs(transitus.vault.list()) do
            print(entry.id, tostring(entry.username))
        end
        "#;
    let header = "-- transitus:capabilities\n-- api = [\"vault:list\"]\n";
    let granted = format!("{header}-- vault = [\"{listed}\"]\n{body}");
    let ids_only = format!("{header}{body}");

    let (result, log) = fixture.run_lua(&granted, Limits::default(), CancelToken::new());
    let (plain_result, plain_log) =
        fixture.run_lua(&ids_only, Limits::default(), CancelToken::new());

    result.expect("granted");
    plain_result.expect("ids only");
    let texts = |log: &crate::host::MemoryLog| -> Vec<String> {
        log.lines().into_iter().map(|(_, text)| text).collect()
    };
    assert_eq!(
        texts(&log),
        [format!("{listed}\t{USERNAME}"), format!("{unlisted}\tnil")]
    );
    assert_eq!(
        texts(&plain_log),
        [format!("{listed}\tnil"), format!("{unlisted}\tnil")]
    );
}

#[test]
fn a_filesystem_grant_does_not_reach_outside_by_relative_paths() {
    let fixture = Fixture::new();
    let root = fixture.dir.path();
    std::fs::create_dir(root.join("allowed")).expect("allowed");
    std::fs::create_dir(root.join("secret")).expect("secret");
    std::fs::write(root.join("secret/key.txt"), "key").expect("key");
    let absolute = root
        .join("secret/key.txt")
        .display()
        .to_string()
        .replace('\\', "/");
    let manifest = "-- transitus:capabilities\n-- filesystem = [\"allowed\"]\n";

    let written = run(
        &fixture,
        &format!(
            "{manifest}transitus.fs.write{{ path = \"allowed/out.txt\", text = \"ok\" }}\n\
             assert(transitus.fs.read{{ path = \"allowed/out.txt\" }} == \"ok\")"
        ),
    );
    written.expect("inside");
    for path in ["allowed/../secret/key.txt", "secret/key.txt", &absolute] {
        let err = run(
            &fixture,
            &format!("{manifest}transitus.fs.read{{ path = \"{path}\" }}"),
        )
        .expect_err(path);
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{path}: {err}");
    }
}

/// The statement calling API method `method` with `params`, for the gating cases.
fn lua_call(method: &str, params: &serde_json::Value) -> String {
    if params.is_null() {
        format!("transitus.{method}()\n")
    } else {
        format!("transitus.{method}({})\n", lua_literal(params))
    }
}

const LUA: Lang = Lang {
    comment: "--",
    call: lua_call,
    run,
};

#[test]
fn every_api_method_needs_its_scope() {
    LUA.assert_every_method_needs_its_scope();
}

#[test]
fn a_bound_run_acts_on_its_tab_only() {
    LUA.assert_a_bound_run_acts_on_its_tab_only();
}

#[test]
fn a_telnet_session_is_no_tcp_client_without_write_scopes() {
    LUA.assert_a_telnet_session_is_no_tcp_client();
}

#[test]
fn a_script_cannot_overwrite_itself_a_neighbour_or_a_module() {
    LUA.assert_a_script_cannot_write_scripts();
}

#[test]
fn a_profile_drive_share_needs_the_same_grant_as_a_session() {
    LUA.assert_a_profile_drive_share_needs_the_same_grant();
}

#[test]
fn an_rdp_drive_share_needs_a_matching_filesystem_grant() {
    LUA.assert_a_drive_share_needs_a_filesystem_grant();
}

#[test]
fn run_info_tells_a_script_its_tab_without_any_scope() {
    let mut fixture = Fixture::new();
    fixture.tab = Some(TabId(4));

    let bound = run(
        &fixture,
        r#"
        local info = transitus.run.info()
        assert(info.tab == 4 and info.any_tab == false and info.label == "script.lua")
        "#,
    );
    fixture.tab = None;
    let unbound = run(
        &fixture,
        "local info = transitus.run.info() assert(info.tab == nil and info.any_tab == false)",
    );

    bound.expect("bound run");
    unbound.expect("unbound run");
}
