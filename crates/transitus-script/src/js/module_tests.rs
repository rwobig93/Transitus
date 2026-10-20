//! `.mjs` scripts: top-level `await`, relative imports and the confinement of the loader.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::api::{CancelToken, ErrorKind, ScriptError};
use crate::host::test_support::{Fixture, manifest};
use crate::host::{EngineRegistry, Limits, LogStream, MemoryLog, ScriptHost};
use crate::rpc::Scope;

/// A scripts folder inside the fixture's temp folder; files one level up are outside it.
struct Tree<'a> {
    fixture: &'a Fixture,
    scripts: PathBuf,
}

impl<'a> Tree<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        let scripts = fixture.dir.path().join("scripts");
        fs::create_dir_all(&scripts).expect("scripts folder");
        Self { fixture, scripts }
    }

    /// Writes `source` at `name` below the scripts folder (`../x` lands outside it).
    fn write(&self, name: &str, source: &str) -> PathBuf {
        let path = self.scripts.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("folders");
        fs::write(&path, source).expect("write");
        path
    }

    fn run_with(
        &self,
        entry: &Path,
        library: Option<&Path>,
        limits: Limits,
        cancel: CancelToken,
    ) -> (Result<(), ScriptError>, Arc<MemoryLog>) {
        let log = Arc::new(MemoryLog::default());
        let mut host = ScriptHost::new(self.fixture.api.clone(), EngineRegistry::builtin())
            .with_limits(limits);
        if let Some(library) = library {
            host = host.with_module_root(library);
        }
        let mut request = self.fixture.request(entry, log.clone());
        request.cancel = cancel;
        (host.run(request), log)
    }

    fn run(&self, entry: &Path) -> Result<(), ScriptError> {
        self.run_with(entry, None, Limits::default(), CancelToken::new())
            .0
    }
}

fn output(log: &MemoryLog) -> Vec<String> {
    log.lines()
        .into_iter()
        .filter(|(stream, _)| *stream == LogStream::Output)
        .map(|(_, line)| line)
        .collect()
}

fn quoted(text: &str) -> String {
    serde_json::to_string(text).expect("json string")
}

#[test]
fn an_mjs_script_uses_top_level_await_and_a_relative_import() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    tree.write(
        "lib.mjs",
        "export const x = 41;\nexport async function later() { return 1; }\n",
    );
    let main = tree.write(
        "main.mjs",
        "import { x, later } from \"./lib.mjs\";\nconst one = await later();\nconsole.log(String(x + one));\n",
    );

    let (result, log) = tree.run_with(&main, None, Limits::default(), CancelToken::new());

    result.expect("module run");
    assert_eq!(output(&log), ["42"]);
}

#[test]
fn a_js_script_still_cannot_import_anything() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    tree.write("lib.mjs", "export const x = 1;");
    let static_import = tree.write("static.js", "import { x } from \"./lib.mjs\";\n");
    let dynamic_import = tree.write("dynamic.js", "await import(\"./lib.mjs\");\n");

    for script in [static_import, dynamic_import] {
        let err = tree.run(&script).expect_err("no modules in a script");
        assert_eq!(err.kind, ErrorKind::Script, "{err}");
    }
}

#[test]
fn imports_that_leave_the_folder_or_are_not_relative_mjs_files_are_refused() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    let outside = tree.write("../outside.mjs", "export const x = 1;");
    tree.write("data.js", "export const x = 1;");
    let elsewhere = fixture.dir.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("elsewhere");
    fs::write(elsewhere.join("far.mjs"), "export const x = 1;").expect("far");
    link_dir(&elsewhere, &tree.scripts.join("link"));
    let absolute = outside.display().to_string();
    let specifiers = [
        "../outside.mjs",
        absolute.as_str(),
        "https://example.test/y.mjs",
        "file:///etc/y.mjs",
        "./data.js",
        "./link/far.mjs",
        "./sub/../../outside.mjs",
        "left-pad",
        "./missing.mjs",
    ];

    for specifier in specifiers {
        let main = tree.write(
            "main.mjs",
            &format!(
                "import {{ x }} from {};\nconsole.log('loaded');\n",
                quoted(specifier)
            ),
        );

        let (result, log) = tree.run_with(&main, None, Limits::default(), CancelToken::new());

        let err = result.expect_err(specifier);
        assert_eq!(err.kind, ErrorKind::Script, "{specifier}: {err}");
        assert!(
            err.message.contains(specifier),
            "{specifier} is not named in: {}",
            err.message
        );
        assert!(output(&log).is_empty(), "{specifier} ran the script");
    }
}

#[test]
fn a_dynamic_import_is_confined_like_a_static_one() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    tree.write("../outside.mjs", "export const x = 1;");
    let main = tree.write(
        "main.mjs",
        "let refused = false;\ntry { await import(\"../outside.mjs\"); } catch { refused = true; }\nif (!refused) throw new Error(\"escaped\");\n",
    );

    tree.run(&main)
        .expect("the escape is an exception the script can catch");
}

#[test]
fn modules_import_each_other_up_and_down_inside_the_folder() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    tree.write("top.mjs", "export const top = 'top';");
    tree.write(
        "sub/mid.mjs",
        "import { top } from \"../top.mjs\";\nexport const mid = top + '-mid';",
    );
    let main = tree.write(
        "main.mjs",
        "import { mid } from \"./sub/mid.mjs\";\nconsole.log(mid);\n",
    );

    let (result, log) = tree.run_with(&main, None, Limits::default(), CancelToken::new());

    result.expect("run");
    assert_eq!(output(&log), ["top-mid"]);
}

#[test]
fn the_library_folder_is_the_root_of_a_script_inside_it() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    tree.write("shared.mjs", "export const name = 'shared';");
    let main = tree.write(
        "tools/main.mjs",
        "import { name } from \"../shared.mjs\";\nconsole.log(name);\n",
    );

    let (inside, log) = tree.run_with(
        &main,
        Some(&tree.scripts),
        Limits::default(),
        CancelToken::new(),
    );
    let (alone, _) = tree.run_with(&main, None, Limits::default(), CancelToken::new());
    // A script outside the library gets only its own folder, whatever the library is.
    let stray = tree.write("../other/stray.mjs", "import \"../scripts/shared.mjs\";");
    let (stranger, _) = tree.run_with(
        &stray,
        Some(&tree.scripts),
        Limits::default(),
        CancelToken::new(),
    );

    inside.expect("inside the library");
    assert_eq!(output(&log), ["shared"]);
    assert!(
        alone
            .expect_err("own folder only")
            .message
            .contains("../shared.mjs")
    );
    assert!(stranger.is_err());
}

#[test]
fn a_run_loads_at_most_the_module_cap() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    let cap = super::modules::MAX_MODULES;
    for count in [cap, cap + 1] {
        let mut source = String::new();
        for index in 0..count {
            tree.write(
                &format!("m{index}.mjs"),
                &format!("export const v{index} = {index};"),
            );
            source.push_str(&format!("import \"./m{index}.mjs\";\n"));
        }
        let main = tree.write("main.mjs", &source);

        let result = tree.run(&main);

        if count == cap {
            result.expect("exactly the cap");
        } else {
            let err = result.expect_err("over the cap");
            assert!(err.message.contains("at most"), "{err}");
        }
    }
}

#[test]
fn a_capability_manifest_in_an_mjs_header_grants_like_in_a_js_header() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    let call = "const sessions = await transitus.sessions.list();\nconsole.log(String(sessions.length));\n";
    let granted = tree.write(
        "granted.mjs",
        &format!("{}{call}", manifest("//", &[Scope::SessionsRead], &[])),
    );
    let denied = tree.write("denied.mjs", call);

    let (result, log) = tree.run_with(&granted, None, Limits::default(), CancelToken::new());
    let err = tree.run(&denied).expect_err("no manifest");

    result.expect("granted");
    assert_eq!(output(&log), ["0"]);
    assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
}

#[test]
fn failures_end_a_module_with_the_kinds_of_the_script_equivalents() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    tree.write("spin.mjs", "while (true) {}");
    let cases = [
        ("throw new Error('boom');", ErrorKind::Script, "boom"),
        (
            "await Promise.reject(new Error('nope'));",
            ErrorKind::Script,
            "nope",
        ),
        (
            "Promise.reject(new Error('later'));",
            ErrorKind::Script,
            "later",
        ),
        (
            "await transitus.fs.read({ path: 'notes.txt' });",
            ErrorKind::PermissionDenied,
            "",
        ),
        (
            "import \"./spin.mjs\";",
            ErrorKind::ResourceLimit,
            "instruction",
        ),
        ("while (true) {}", ErrorKind::ResourceLimit, "instruction"),
    ];

    for (source, kind, text) in cases {
        let main = tree.write("main.mjs", source);
        let limits = Limits {
            max_steps: 100,
            ..Limits::default()
        };

        let (result, _) = tree.run_with(&main, None, limits, CancelToken::new());

        let err = result.expect_err(source);
        assert_eq!(err.kind, kind, "{source}: {err}");
        assert!(err.message.contains(text), "{source}: {err}");
    }
}

#[test]
fn cancelling_stops_a_module_that_spins() {
    let fixture = Fixture::new();
    let tree = Tree::new(&fixture);
    tree.write("spin.mjs", "export const x = 1; while (true) {}");
    let main = tree.write("main.mjs", "import \"./spin.mjs\";");
    let cancel = CancelToken::new();
    cancel.cancel();

    let (result, _) = tree.run_with(&main, None, Limits::default(), cancel);

    assert_eq!(result.expect_err("cancelled").kind, ErrorKind::Cancelled);
}

#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("symlink");
}

/// A junction: unlike a symlink it needs no privilege on Windows.
#[cfg(windows)]
fn link_dir(target: &Path, link: &Path) {
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("mklink");
    assert!(status.success(), "mklink /J failed");
}
