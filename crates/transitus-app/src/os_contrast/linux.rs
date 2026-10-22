//! Linux high-contrast detection (see `os_contrast`): the portal first, then GNOME's setting.
//! Both are read by running a short-lived tool with a time limit, so a missing tool, a missing
//! session bus or a hung portal costs at most [`TIME_LIMIT`] and ends as "not detected".

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{SystemContrast, parse_gsettings_bool, parse_portal_flag};

/// Longest a single tool may run before it is killed and its answer ignored.
const TIME_LIMIT: Duration = Duration::from_millis(750);

/// `High` when the portal or GNOME says high contrast is on, else `Normal`. The brightness is not
/// known on this platform; the light/dark mode picks it.
pub fn detect() -> SystemContrast {
    let on = portal_contrast()
        .or_else(gsettings_high_contrast)
        .unwrap_or(false);
    if on {
        SystemContrast::High
    } else {
        SystemContrast::Normal
    }
}

/// `org.freedesktop.appearance contrast` through the settings portal: `ReadOne` (portal v2, plain
/// value) and, for older portals, `Read` (value wrapped in a variant).
fn portal_contrast() -> Option<bool> {
    ["ReadOne", "Read"].into_iter().find_map(|method| {
        let method = format!("org.freedesktop.portal.Settings.{method}");
        let output = run(
            "gdbus",
            &[
                "call",
                "--session",
                "--dest",
                "org.freedesktop.portal.Desktop",
                "--object-path",
                "/org/freedesktop/portal/desktop",
                "--method",
                &method,
                "org.freedesktop.appearance",
                "contrast",
            ],
        )?;
        parse_portal_flag(&output)
    })
}

/// GNOME's `org.gnome.desktop.a11y.interface high-contrast`.
fn gsettings_high_contrast() -> Option<bool> {
    let output = run(
        "gsettings",
        &["get", "org.gnome.desktop.a11y.interface", "high-contrast"],
    )?;
    parse_gsettings_bool(&output)
}

/// Runs `program` and returns its stdout when it exits successfully within [`TIME_LIMIT`].
pub(crate) fn run(program: &str, args: &[&str]) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + TIME_LIMIT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut output = String::new();
    child.stdout.take()?.read_to_string(&mut output).ok()?;
    Some(output)
}
