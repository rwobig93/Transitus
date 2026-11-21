//! Reading desktop appearance settings on Linux for `os_contrast` and `os_motion`: the settings
//! portal and GNOME's `gsettings`. Both run a short-lived tool with a time limit, so a missing
//! tool, a missing session bus or a hung portal costs at most [`TIME_LIMIT`] and ends as "not
//! detected".

#[cfg(all(unix, not(target_os = "macos")))]
use std::io::Read;
#[cfg(all(unix, not(target_os = "macos")))]
use std::process::{Command, Stdio};
#[cfg(all(unix, not(target_os = "macos")))]
use std::time::{Duration, Instant};

/// Longest a single tool may run before it is killed and its answer ignored.
#[cfg(all(unix, not(target_os = "macos")))]
const TIME_LIMIT: Duration = Duration::from_millis(750);

/// The settings portal, `org.freedesktop.portal.Settings`.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) struct PortalSettings;

#[cfg(all(unix, not(target_os = "macos")))]
impl PortalSettings {
    /// A key of type `u` in `namespace` read as a flag: `Some(true)` when it is 1. Tries `ReadOne`
    /// (portal v2, plain value) and, for older portals, `Read` (value wrapped in a variant).
    pub(crate) fn read_flag(namespace: &str, key: &str) -> Option<bool> {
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
                    namespace,
                    key,
                ],
            )?;
            parse_portal_flag(&output)
        })
    }
}

/// GNOME's settings, read with `gsettings`.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) struct Gsettings;

#[cfg(all(unix, not(target_os = "macos")))]
impl Gsettings {
    /// A boolean key of `schema`.
    pub(crate) fn read_bool(schema: &str, key: &str) -> Option<bool> {
        let output = run("gsettings", &["get", schema, key])?;
        parse_gsettings_bool(&output)
    }
}

/// Runs `program` and returns its stdout when it exits successfully within [`TIME_LIMIT`].
#[cfg(all(unix, not(target_os = "macos")))]
fn run(program: &str, args: &[&str]) -> Option<String> {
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

/// The value of a `gdbus call ... Settings.Read(One)` answer for a portal key of type `u`
/// (`contrast`, and `reduced-motion` for `os_motion`): `(<uint32 1>,)` or the nested
/// `(<<uint32 1>>,)`. `Some(true)` is "more contrast" or "reduced motion"; anything else the
/// portal may send (0, or values newer than the spec) is "no preference".
pub(crate) fn parse_portal_flag(output: &str) -> Option<bool> {
    let rest = output.split("uint32").nth(1)?;
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    Some(digits.parse::<u32>().ok()? == 1)
}

/// The answer of `gsettings get <schema> <key>` for a boolean: `true` or `false` on a line of its
/// own.
pub(crate) fn parse_gsettings_bool(output: &str) -> Option<bool> {
    match output.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_answers_are_parsed_for_both_reply_shapes() {
        assert_eq!(parse_portal_flag("(<uint32 1>,)\n"), Some(true));
        assert_eq!(parse_portal_flag("(<<uint32 1>>,)\n"), Some(true));
        assert_eq!(parse_portal_flag("(<uint32 0>,)\n"), Some(false));
        assert_eq!(parse_portal_flag("(<uint32 7>,)\n"), Some(false));
        assert_eq!(parse_portal_flag(""), None);
        assert_eq!(parse_portal_flag("Error: no such key"), None);
        assert_eq!(parse_portal_flag("(<uint32 >,)"), None);
    }

    #[test]
    fn gsettings_answers_are_parsed() {
        assert_eq!(parse_gsettings_bool("true\n"), Some(true));
        assert_eq!(parse_gsettings_bool("false\n"), Some(false));
        assert_eq!(parse_gsettings_bool("'true'"), None);
        assert_eq!(parse_gsettings_bool(""), None);
    }
}
