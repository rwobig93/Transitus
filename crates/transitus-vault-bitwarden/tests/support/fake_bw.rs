//! A stand-in for the Bitwarden CLI, for this crate's integration tests.
//!
//! It reads `script.json` from the folder it is started from (its argv[0], so a symlink in a
//! test's temp folder works), appends one JSON line per call to `calls.jsonl` there (argv
//! and the whole environment), then answers like `bw` would:
//!
//! - `version`, `status` (`unlocked` / `locked` / `unauthenticated`), `password`, `session`
//!   and `items` (full item objects) describe the account. `status` reads `unlocked` when
//!   `BW_SESSION` holds the session key.
//! - `sleep_ms`, `stdout_bytes` and `stderr_bytes`, keyed by call (`--version`, `status`,
//!   `unlock`, `get`, `list`, `lock`), delay a call (and leave `<call>.finished` once the
//!   delay is over), flood stdout instead of answering, or add stderr noise.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

fn main() -> ExitCode {
    let mut argv = env::args();
    let program = PathBuf::from(argv.next().unwrap_or_default());
    let args: Vec<String> = argv.collect();
    let dir = program
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let script: Value = fs::read(dir.join("script.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_else(|| json!({}));
    log(&dir, &args);

    let call = call_name(&args);
    if let Some(ms) = script["sleep_ms"][call].as_u64() {
        thread::sleep(Duration::from_millis(ms));
        let _ = fs::write(dir.join(format!("{call}.finished")), b"");
    }
    if let Some(bytes) = script["stderr_bytes"][call].as_u64() {
        flood(&mut io::stderr(), b'e', bytes);
    }
    if let Some(bytes) = script["stdout_bytes"][call].as_u64() {
        flood(&mut io::stdout(), b'x', bytes);
        return ExitCode::SUCCESS;
    }
    match answer(call, &args, &script) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn call_name(args: &[String]) -> &str {
    args.iter()
        .map(String::as_str)
        .find(|arg| !arg.starts_with("--") || *arg == "--version")
        .unwrap_or("")
}

fn log(dir: &std::path::Path, args: &[String]) {
    let env: BTreeMap<String, String> = env::vars().collect();
    let line = json!({ "args": args, "env": env });
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("calls.jsonl"))
    {
        let _ = writeln!(file, "{line}");
    }
}

fn flood(out: &mut impl Write, byte: u8, count: u64) {
    let chunk = [byte; 8192];
    let mut left = count;
    while left > 0 {
        let take = left.min(chunk.len() as u64) as usize;
        if out.write_all(&chunk[..take]).is_err() {
            return;
        }
        left -= take as u64;
    }
    let _ = out.flush();
}

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|at| args.get(at + 1))
        .map(String::as_str)
}

fn text(script: &Value, key: &str) -> String {
    script[key].as_str().unwrap_or_default().to_owned()
}

fn has_session(script: &Value) -> bool {
    let session = text(script, "session");
    !session.is_empty() && env::var("BW_SESSION").ok() == Some(session)
}

fn status(script: &Value) -> String {
    let status = script["status"].as_str().unwrap_or("locked");
    if status == "locked" && has_session(script) {
        "unlocked".to_owned()
    } else {
        status.to_owned()
    }
}

fn answer(call: &str, args: &[String], script: &Value) -> Result<String, String> {
    match call {
        "--version" => Ok(format!("{}\n", text(script, "version"))),
        "status" => Ok(json!({
            "serverUrl": null,
            "lastSync": null,
            "userEmail": null,
            "userId": null,
            "status": status(script),
        })
        .to_string()),
        "unlock" => unlock(args, script),
        "get" | "list" => {
            if status(script) == "unauthenticated" {
                return Err("You are not logged in.".to_owned());
            }
            if !has_session(script) {
                return Err("Vault is locked.".to_owned());
            }
            if call == "get" {
                get_item(args, script)
            } else {
                list_items(args, script)
            }
        }
        "lock" => Ok("Your vault is locked.".to_owned()),
        _ => Err(format!("unknown command {call}")),
    }
}

fn unlock(args: &[String], script: &Value) -> Result<String, String> {
    if !args.iter().any(|arg| arg == "--nointeraction") || !args.iter().any(|arg| arg == "--raw") {
        return Err("expected --raw and --nointeraction".to_owned());
    }
    if status(script) == "unauthenticated" {
        return Err("You are not logged in.".to_owned());
    }
    let variable = option(args, "--passwordenv").ok_or("Master password is required.")?;
    let password = env::var(variable).unwrap_or_default();
    if password.is_empty() {
        return Err("Master password is required.".to_owned());
    }
    if password == text(script, "password") {
        Ok(text(script, "session"))
    } else {
        Err("Invalid master password.".to_owned())
    }
}

fn items(script: &Value) -> Vec<Value> {
    script["items"].as_array().cloned().unwrap_or_default()
}

fn get_item(args: &[String], script: &Value) -> Result<String, String> {
    let id = args.get(2).ok_or("Not found.")?;
    items(script)
        .into_iter()
        .find(|item| item["id"].as_str() == Some(id.as_str()))
        .map(|item| item.to_string())
        .ok_or_else(|| "Not found.".to_owned())
}

fn list_items(args: &[String], script: &Value) -> Result<String, String> {
    let term = option(args, "--search").unwrap_or_default().to_lowercase();
    let found: Vec<Value> = items(script)
        .into_iter()
        .filter(|item| {
            item["name"]
                .as_str()
                .is_some_and(|name| name.to_lowercase().contains(&term))
        })
        .collect();
    Ok(Value::Array(found).to_string())
}
