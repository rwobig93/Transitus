use std::thread;
use std::time::{Duration, Instant};

use transitus_core::logging::Secret;

use crate::api::{CancelToken, ErrorKind, RunKey, ScriptError, SecretValue, TabId};
use crate::host::test_support::{
    Fixture, Lang, SCRIPT_SECRET, SECRET, SECRETS_LINE, TYPED, write_script,
};
use crate::host::{EngineRegistry, Limits, LogStream, MemoryLog};
use std::sync::Arc;

impl Fixture {
    /// Runs `source` as `script.js` with the built-in engines.
    fn run_js(
        &self,
        source: &str,
        limits: Limits,
        cancel: CancelToken,
    ) -> (Result<(), ScriptError>, Arc<MemoryLog>) {
        let path = write_script(self.dir.path(), "script.js", source);
        let log = Arc::new(MemoryLog::default());
        let host = self.script_host().with_limits(limits);
        let mut request = self.request(&path, log.clone());
        request.cancel = cancel;
        request.args.insert("target".into(), "core-sw1".into());
        (host.run(request), log)
    }
}

fn run(fixture: &Fixture, source: &str) -> Result<(), ScriptError> {
    fixture
        .run_js(source, Limits::default(), CancelToken::new())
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
fn the_registry_routes_js_files_to_this_engine() {
    let registry = EngineRegistry::builtin();

    let routed = registry
        .resolve(std::path::Path::new("deploy.JS"))
        .expect("js");

    assert_eq!(routed.engine(), crate::api::EngineId::JavaScript);
}

#[test]
fn filesystem_process_and_network_are_denied_without_a_manifest() {
    let fixture = Fixture::new();

    for source in [
        r#"await transitus.fs.read({ path: "notes.txt" })"#,
        r#"await transitus.fs.write({ path: "notes.txt", text: "x" })"#,
        r#"await transitus.process.exec({ program: "ping", args: ["127.0.0.1"] })"#,
        r#"await transitus.net.tcp_exchange({ host: "127.0.0.1", port: 80, timeout_ms: 100 })"#,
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
        for (const name of ["require", "process", "std", "os", "Deno", "fetch", "setTimeout", "readFile"]) {
            if (typeof globalThis[name] !== "undefined") throw new Error(name);
        }
        let blocked = false;
        try { await import("fs"); } catch { blocked = true; }
        if (!blocked) throw new Error("dynamic import loaded a module");
        "#,
    );

    result.expect("sandboxed");
}

#[test]
fn eval_stays_inside_the_sandbox() {
    let fixture = Fixture::new();

    let err = run(
        &fixture,
        r#"
        const escaped = eval("typeof require === 'undefined' && typeof process === 'undefined'");
        if (!escaped) throw new Error("eval reached a global it should not");
        await new Function("return transitus.fs.read({ path: 'x' })")();
        "#,
    )
    .expect_err("denied");

    assert_eq!(err.kind, ErrorKind::PermissionDenied);
}

#[test]
fn the_step_limit_ends_an_endless_loop() {
    let fixture = Fixture::new();

    let (result, _) = fixture.run_js("while (true) {}", small(100, 16 << 20), CancelToken::new());

    let err = result.expect_err("stopped");
    assert_eq!(err.kind, ErrorKind::ResourceLimit);
    assert!(err.message.contains("instruction"), "{}", err.message);
}

#[test]
fn a_script_cannot_catch_its_way_past_a_limit() {
    let fixture = Fixture::new();
    let source = r"
        while (true) {
            try { while (true) {} } catch (err) {} finally {}
        }
    ";

    let (result, _) = fixture.run_js(source, small(100, 16 << 20), CancelToken::new());

    assert_eq!(result.expect_err("stopped").kind, ErrorKind::ResourceLimit);
}

#[test]
fn a_script_cannot_await_its_way_past_a_stop() {
    let fixture = Fixture::new();
    let limits = Limits {
        wall_clock: Duration::from_millis(200),
        ..Limits::default()
    };
    let source = r#"
        // transitus:capabilities
        // api = ["tabs:read", "tabs:any"]
        while (true) {
            try { await transitus.tabs.wait_for({ tab: 1, pattern: '$ ', timeout_ms: 60000 }); }
            catch (err) {}
        }
    "#;

    let (result, _) = fixture.run_js(source, limits, CancelToken::new());

    assert_eq!(result.expect_err("stopped").kind, ErrorKind::ResourceLimit);
}

#[test]
fn a_memory_bomb_is_stopped_by_the_memory_limit() {
    let fixture = Fixture::new();
    let bomb = r#"
        const hoard = [];
        while (true) hoard.push("x".repeat(65536) + hoard.length);
    "#;
    let caught = r#"
        const hoard = [];
        while (true) {
            try { hoard.push("x".repeat(1000000) + hoard.length); } catch (err) {}
        }
    "#;

    let (bombed, _) = fixture.run_js(bomb, small(1_000_000, 8 << 20), CancelToken::new());
    let (looped, _) = fixture.run_js(caught, small(10, 8 << 20), CancelToken::new());

    let bombed = bombed.expect_err("stopped");
    assert_eq!(bombed.kind, ErrorKind::ResourceLimit);
    assert!(bombed.message.contains("memory"), "{}", bombed.message);
    // Catching the memory error only leads to the step limit.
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

    let (result, _) = fixture.run_js(
        "let n = 0; while (true) { n += 1; }",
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

    let (result, _) = fixture.run_js(
        "// transitus:capabilities\n// api = [\"tabs:read\", \"tabs:any\"]\n\
         await transitus.tabs.wait_for({ tab: 1, pattern: \"$ \", timeout_ms: 60000 })",
        limits,
        CancelToken::new(),
    );

    let err = result.expect_err("stopped");
    assert_eq!(err.kind, ErrorKind::ResourceLimit, "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn the_api_is_callable_with_objects_and_returns_objects() {
    let fixture = Fixture::new();
    let source = r#"
        // transitus:capabilities
        // api = ["sessions:read", "sessions:write", "tabs:write", "tabs:any"]
        const folder = await transitus.folders.create({ name: "lab" });
        const session = await transitus.sessions.create({
            name: "core-sw1", folder: folder.id,
            protocol: { protocol: "Telnet", host: "10.0.0.1", port: 23, terminal_type: "xterm" },
        });
        session.name = "core-sw2";
        await transitus.sessions.update({ session });
        const listed = await transitus.sessions.list({ folder: folder.id });
        const version = await transitus.api.version();
        console.log(listed.length, listed[0].name, listed[0].tags.length, version.major);
        await transitus.tabs.send_text({ tab: 7, text: "show run\r" });
        console.log(transitus.args.target, { a: [1, 2] });
        const [first, second] = await Promise.all([
            transitus.folders.list(), transitus.sessions.list(),
        ]);
        console.log(first.length, second.length);
    "#;

    let (result, log) = fixture.run_js(source, Limits::default(), CancelToken::new());

    result.expect("ran");
    assert_eq!(
        log.lines(),
        [
            (LogStream::Output, "1 core-sw2 0 1".to_owned()),
            (LogStream::Output, r#"core-sw1 {"a":[1,2]}"#.to_owned()),
            (LogStream::Output, "1 1".to_owned()),
        ]
    );
    assert_eq!(fixture.host.sent.lock().expect("lock")[0].0, TabId(7));
}

#[test]
fn an_api_error_rejects_with_its_kind_and_can_be_caught() {
    let fixture = Fixture::new();
    let source = r#"
        // transitus:capabilities
        // api = ["sessions:read"]
        try {
            await transitus.sessions.get({ id: "6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10" });
        } catch (err) {
            console.log(err.name, err.kind, err instanceof Error);
        }
        try {
            await transitus.sessions.get({ id: transitus.args });
        } catch (err) {
            console.log(err.kind);
        }
    "#;

    let (result, log) = fixture.run_js(source, Limits::default(), CancelToken::new());

    result.expect("ran");
    assert_eq!(log.lines()[0].1, "ApiError not_found true");
    assert_eq!(log.lines()[1].1, "invalid_request");
}

#[test]
fn output_queued_before_an_uncaught_throw_reaches_the_log() {
    let fixture = Fixture::new();

    let (result, log) = fixture.run_js(
        r#"console.log("a"); console.log("b", 2); throw new Error("c");"#,
        Limits::default(),
        CancelToken::new(),
    );

    let err = result.expect_err("thrown");
    assert_eq!(err.message, "c");
    assert_eq!(
        log.lines(),
        [
            (LogStream::Output, "a".to_owned()),
            (LogStream::Output, "b 2".to_owned()),
            (LogStream::Error, "JavaScript: c".to_owned()),
        ]
    );
}

#[test]
fn an_unhandled_rejection_fails_the_run_with_its_kind_and_line() {
    let fixture = Fixture::new();
    // Two lines, so the script's own lines start at 3.
    let manifest = "// transitus:capabilities\n// api = [\"sessions:read\"]\n";

    let missing = run(
        &fixture,
        &format!("{manifest}const x = 1;\ntransitus.sessions.get({{ id: \"6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10\" }});\nawait new Promise(() => {{}});"),
    )
    .expect_err("missing");
    let floating = run(
        &fixture,
        &format!("{manifest}(async () => {{\n  await transitus.folders.list();\n  throw new TypeError(\"boom\");\n}})();"),
    )
    .expect_err("floating");
    let awaited = run(
        &fixture,
        &format!("{manifest}const x = 1;\nawait transitus.sessions.get({{ id: \"6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10\" }});"),
    )
    .expect_err("awaited");

    assert_eq!(missing.kind, ErrorKind::NotFound, "{missing:?}");
    assert_eq!(awaited.kind, ErrorKind::NotFound);
    assert_eq!(
        awaited.frames.first().and_then(|frame| frame.line),
        Some(4),
        "{awaited:?}"
    );
    assert_eq!(floating.kind, ErrorKind::Script);
    assert_eq!(floating.message, "TypeError: boom");
    assert_eq!(
        floating.frames.first().and_then(|frame| frame.line),
        Some(5),
        "{floating:?}"
    );
}

#[test]
fn a_thrown_error_and_a_syntax_error_are_script_errors_with_a_location() {
    let fixture = Fixture::new();

    let failed = run(&fixture, "const x = 1;\nthrow new Error(\"boom\");").expect_err("error");
    let syntax = run(&fixture, "const = 1;").expect_err("syntax");
    let plain = run(&fixture, "throw \"just text\"").expect_err("plain");

    assert_eq!(failed.kind, ErrorKind::Script);
    assert_eq!(failed.message, "boom");
    assert_eq!(
        failed.frames.first().and_then(|frame| frame.line),
        Some(2),
        "{failed:?}"
    );
    assert_eq!(
        failed
            .frames
            .first()
            .and_then(|frame| frame.source.as_deref()),
        Some("script.js")
    );
    assert_eq!(syntax.kind, ErrorKind::Script);
    assert!(
        syntax.message.starts_with("SyntaxError"),
        "{}",
        syntax.message
    );
    assert_eq!(plain.message, "just text");
}

const SECRET_SCOPES: &str = "// transitus:capabilities\n// api = [\"ui:prompt\", \"tabs:exec\", \"tabs:write\", \"tabs:any\"]\n";

#[test]
fn a_secret_handle_stays_opaque_and_is_typed_only_by_run_command() {
    let fixture = Fixture::running_commands();
    let run = RunKey::generate();
    let source = format!(
        r#"{SECRET_SCOPES}
        const answer = await transitus.ui.secret({{ label: "sudo password" }});
        const handle = answer.handle;
        console.log(handle, String(handle), `${{handle}}`, JSON.stringify(handle), [handle], {{ handle }});
        for (const attempt of [() => handle + "", () => "" + handle, () => handle * 2, () => +handle]) {{
            let threw = false;
            try {{ attempt(); }} catch {{ threw = true; }}
            if (!threw) throw new Error("a handle was turned into other values");
        }}
        if (Object.keys(handle).length !== 0 || handle.id !== undefined || handle.handle !== undefined) {{
            throw new Error("a handle has fields");
        }}
        let refused = false;
        try {{
            await transitus.tabs.send_text({{ tab: 1, text: handle }});
        }} catch (err) {{
            refused = true;
            console.log(err.kind, err.message);
        }}
        if (!refused) throw new Error("a handle was sent as text");
        const out = await transitus.tabs.run_command({{
            tab: 1, command: "sudo -S -p '' id -u", mode: "shell", timeout_ms: 5000,
            secret_input: {{ handle, prompt: "(?i)password" }},
        }});
        console.log(out.stdout.trim());
        await transitus.tabs.run_command({{ tab: 1, command: "sudo -k", mode: "shell", timeout_ms: 5000 }});
        throw handle;
        "#
    );

    let traced = fixture.run_traced("sudo.js", &source, &run, &[]);

    traced.result.as_ref().expect_err("the thrown handle");
    assert_eq!(
        traced.log[0],
        "<secret> <secret> <secret> \"<secret>\" [\"<secret>\"] {\"handle\":\"<secret>\"}"
    );
    assert!(
        traced.log[1].starts_with("invalid_request"),
        "{:?}",
        traced.log
    );
    assert_eq!(traced.log[2], "root");
    assert_eq!(fixture.typed_secrets(), [Some(TYPED.to_owned()), None]);
    traced.assert_nothing_leaked();
    assert_eq!(fixture.api.secrets().held(&run), 0, "forgotten at the end");
}

#[test]
fn a_form_secret_and_a_secret_parameter_are_typed_in_javascript_too() {
    let fixture = Fixture::running_commands();
    let run = RunKey::generate();
    let handle = fixture
        .api
        .secrets()
        .keep(&run, vec![SecretValue::new(Secret::new(TYPED.to_owned()))])
        .expect("kept")[0]
        .clone();
    let source = format!(
        r#"{SECRET_SCOPES}
        const sudo = (handle) => transitus.tabs.run_command({{
            tab: 1, command: "sudo -S -p '' true", mode: "shell", timeout_ms: 5000,
            secret_input: {{ handle, prompt: "word" }},
        }});
        await sudo(transitus.args.password);
        const form = await transitus.ui.form({{ fields: [
            {{ name: "user", type: "string", default: "root" }},
            {{ name: "pw", type: "secret", required: true }},
        ] }});
        console.log(String(form.values.pw));
        await sudo(form.values.pw);
        "#
    );

    let traced = fixture.run_traced(
        "params.mjs",
        &source,
        &run,
        &[("password", handle.expose_id())],
    );

    traced.result.as_ref().expect("ran");
    assert_eq!(traced.log[0], "<secret>");
    assert_eq!(
        fixture.typed_secrets(),
        [Some(TYPED.to_owned()), Some(TYPED.to_owned())]
    );
    traced.assert_nothing_leaked();
    assert_eq!(fixture.api.secrets().held(&run), 0);
}

#[test]
fn a_vault_secret_needs_its_capability_and_never_reaches_the_log() {
    let fixture = Fixture::new();
    let id = fixture.host.credential.0;
    let use_secret = format!(
        r#"
        const secret = await transitus.vault.resolve({{ id: "{id}" }});
        console.log(secret, String(secret), `${{secret}}`, [secret], {{ secret }});
        for (const attempt of [() => secret + "", () => "" + secret, () => secret * 2]) {{
            let threw = false;
            try {{ attempt(); }} catch {{ threw = true; }}
            if (!threw) throw new Error("a secret was turned into other values");
        }}
        if (JSON.stringify(secret) !== "{{}}" || Object.keys(secret).length !== 0) {{
            throw new Error("a secret has fields");
        }}
        try {{
            await transitus.sessions.list({{ folder: secret }});
            throw new Error("accepted as another param");
        }} catch (err) {{
            console.log(err.kind);
        }}
        await transitus.tabs.send_text({{ tab: 1, text: secret }});
        "#
    );
    let granted = format!(
        "// transitus:capabilities\n// api = [\"tabs:write\", \"tabs:any\"]\n// vault = [\"{id}\"]\n{use_secret}"
    );

    let denied = run(&fixture, &use_secret).expect_err("no capability");
    let (result, log) = fixture.run_js(&granted, Limits::default(), CancelToken::new());

    assert_eq!(denied.kind, ErrorKind::PermissionDenied);
    result.expect("granted");
    assert_eq!(fixture.sent_text(), [SECRET]);
    let lines = log.lines();
    assert_eq!(
        lines[0].1,
        "<secret> <secret> <secret> [{}] {\"secret\":{}}"
    );
    assert_eq!(lines[1].1, "invalid_request");
    assert!(
        lines.iter().all(|(_, text)| !text.contains(SECRET)),
        "{lines:?}"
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
    let manifest = "// transitus:capabilities\n// filesystem = [\"allowed\"]\n";

    let written = run(
        &fixture,
        &format!(
            "{manifest}await transitus.fs.write({{ path: \"allowed/out.txt\", text: \"ok\" }});\n\
             if (await transitus.fs.read({{ path: \"allowed/out.txt\" }}) !== \"ok\") throw new Error(\"read back\");"
        ),
    );
    written.expect("inside");
    for path in ["allowed/../secret/key.txt", "secret/key.txt", &absolute] {
        let err = run(
            &fixture,
            &format!("{manifest}await transitus.fs.read({{ path: \"{path}\" }});"),
        )
        .expect_err(path);
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{path}: {err}");
    }
}

#[test]
fn a_wait_for_rejects_at_its_timeout_and_never_stays_pending() {
    let fixture = Fixture::new();
    let source = r#"
        // transitus:capabilities
        // api = ["tabs:read", "tabs:any"]
        const started = Date.now();
        try {
            await transitus.tabs.wait_for({ tab: 1, pattern: "$ ", timeout_ms: 100 });
            console.log("matched");
        } catch (err) {
            console.log(err.kind, Date.now() - started < 5000);
        }
    "#;

    let (result, log) = fixture.run_js(source, Limits::default(), CancelToken::new());

    result.expect("ran");
    assert_eq!(log.lines()[0].1, "timeout true");
}

#[test]
fn an_endless_chain_of_promise_turns_is_stopped_too() {
    let fixture = Fixture::new();

    let (result, _) = fixture.run_js(
        "const spin = async () => { for (;;) await null; }; await spin();",
        small(100, 16 << 20),
        CancelToken::new(),
    );

    assert_eq!(result.expect_err("stopped").kind, ErrorKind::ResourceLimit);
}

#[test]
fn runaway_recursion_is_a_script_error_not_a_crash() {
    let fixture = Fixture::new();

    let err = run(&fixture, "const f = () => f() + 1; f();").expect_err("overflow");

    assert_eq!(err.kind, ErrorKind::Script);
    assert!(err.message.contains("call stack"), "{}", err.message);
}

#[test]
fn calls_made_without_await_still_run_in_order() {
    let fixture = Fixture::new();

    let (result, _) = fixture.run_js(
        "// transitus:capabilities\n// api = [\"tabs:write\", \"tabs:any\"]\n\
         transitus.tabs.send_text({ tab: 1, text: 'a' }); transitus.tabs.send_text({ tab: 1, text: 'b' });",
        Limits::default(),
        CancelToken::new(),
    );

    result.expect("ran");
    assert_eq!(fixture.sent_text(), ["a", "b"]);
}

/// The statement calling API method `method` with `params`, for the gating cases.
fn js_call(method: &str, params: &serde_json::Value) -> String {
    if params.is_null() {
        format!("await transitus.{method}();\n")
    } else {
        format!("await transitus.{method}({params});\n")
    }
}

const JS: Lang = Lang {
    comment: "//",
    call: js_call,
    run,
};

#[test]
fn every_api_method_needs_its_scope() {
    JS.assert_every_method_needs_its_scope();
}

#[test]
fn a_bound_run_acts_on_its_tab_only() {
    JS.assert_a_bound_run_acts_on_its_tab_only();
}

#[test]
fn a_telnet_session_is_no_tcp_client_without_write_scopes() {
    JS.assert_a_telnet_session_is_no_tcp_client();
}

#[test]
fn a_script_cannot_overwrite_itself_a_neighbour_or_a_module() {
    JS.assert_a_script_cannot_write_scripts();
}

#[test]
fn a_profile_drive_share_needs_the_same_grant_as_a_session() {
    JS.assert_a_profile_drive_share_needs_the_same_grant();
}

#[test]
fn an_rdp_drive_share_needs_a_matching_filesystem_grant() {
    JS.assert_a_drive_share_needs_a_filesystem_grant();
}

#[test]
fn a_script_secret_reaches_the_script_as_its_identity_and_never_shows_in_its_output() {
    let fixture = Fixture::new();
    let source = format!(
        "// transitus:capabilities\n// api = [\"secrets:read\", \"secrets:write\"]\n// {SECRETS_LINE}\n\
         const {{ value }} = await transitus.secrets.get({{ name: 'netbox' }});\n\
         console.log('token', value, value.length);\n\
         await transitus.secrets.set({{ name: 'netbox', value: 'nbt_rotated' }});\n\
         console.log('now nbt_rotated');\n\
         await transitus.api.version();\n\
         throw new Error('refused ' + value);"
    );

    let (result, log) = fixture.run_js(&source, Limits::default(), CancelToken::new());

    let err = result.expect_err("the script throws");
    let lines: Vec<String> = log.lines().into_iter().map(|(_, line)| line).collect();
    assert_eq!(
        lines[..2],
        [
            format!("token <secret> {}", SCRIPT_SECRET.len()),
            "now <secret>".to_owned()
        ]
    );
    assert!(err.message.contains("refused <secret>"), "{err}");
    assert!(!format!("{lines:?}{err}").contains(SCRIPT_SECRET));
    assert_eq!(
        fixture.script_secret_calls(),
        [
            ("script.js".to_owned(), "netbox".to_owned(), None),
            (
                "script.js".to_owned(),
                "netbox".to_owned(),
                Some("nbt_rotated".to_owned())
            ),
        ]
    );
}

#[test]
fn run_info_tells_a_script_its_tab_without_any_scope() {
    let mut fixture = Fixture::new();
    fixture.tab = Some(TabId(4));

    let bound = run(
        &fixture,
        r#"
        const info = await transitus.run.info();
        if (info.tab !== 4 || info.any_tab !== false || info.label !== "script.js") throw new Error(JSON.stringify(info));
        "#,
    );
    fixture.tab = None;
    let unbound = run(
        &fixture,
        "const info = await transitus.run.info(); if (info.tab !== null || info.any_tab) throw new Error('bound');",
    );

    bound.expect("bound run");
    unbound.expect("unbound run");
}
