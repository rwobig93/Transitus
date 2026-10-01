//! Anything that ended a run as the one [`ScriptError`] shape, keeping an API error's kind and
//! the stack frames QuickJS reported.

use rquickjs::{Coerced, Ctx, Value};
use serde_json::Value as Json;

use crate::api::{EngineId, ErrorKind, Frame, ScriptError};
use crate::host::{Budget, Stop};

/// The `name` of the error a rejected API call carries; its `kind` is the [`ErrorKind`].
pub const API_ERROR: &str = "ApiError";

pub fn kind_name(kind: ErrorKind) -> String {
    match serde_json::to_value(kind) {
        Ok(Json::String(name)) => name,
        _ => String::new(),
    }
}

fn kind_from_name(name: &str) -> Option<ErrorKind> {
    serde_json::from_value(Json::String(name.to_owned())).ok()
}

/// The error for an engine failure that was not a JavaScript exception.
pub fn failure(ctx: &Ctx<'_>, err: rquickjs::Error, budget: &Budget) -> ScriptError {
    if let Some(stop) = budget.stopped() {
        return stop.to_error(EngineId::JavaScript);
    }
    match err {
        rquickjs::Error::Exception => thrown(ctx, &ctx.catch(), budget),
        rquickjs::Error::Allocation => budget.stop(Stop::Memory).to_error(EngineId::JavaScript),
        other => ScriptError::new(EngineId::JavaScript, ErrorKind::Script, other.to_string()),
    }
}

/// The error for a thrown or rejected value. A run that was stopped reports its first stop,
/// whatever the script saw, and QuickJS's out-of-memory error is the memory limit.
pub fn thrown(ctx: &Ctx<'_>, value: &Value<'_>, budget: &Budget) -> ScriptError {
    if let Some(stop) = budget.stopped() {
        return stop.to_error(EngineId::JavaScript);
    }
    let Some(object) = value.as_object() else {
        let text = value.as_string().and_then(|text| text.to_string().ok());
        let message = text.unwrap_or_else(|| format!("a {} was thrown", value.type_of().as_str()));
        return ScriptError::new(EngineId::JavaScript, ErrorKind::Script, message);
    };
    let text = |key: &str| {
        object
            .get::<_, Option<Coerced<String>>>(key)
            .ok()
            .flatten()
            .map(|text| text.0)
            .unwrap_or_default()
    };
    let (name, message, stack) = (text("name"), text("message"), text("stack"));
    // Reading the properties may have thrown (a getter); the error is already ours.
    let _ = ctx.catch();
    if name == "InternalError" && message.contains("out of memory") {
        return budget.stop(Stop::Memory).to_error(EngineId::JavaScript);
    }
    let kind = (name == API_ERROR)
        .then(|| kind_from_name(&text("kind")))
        .flatten();
    let message = match name.as_str() {
        "" | "Error" | API_ERROR => message,
        _ => format!("{name}: {message}"),
    };
    let error = ScriptError::new(
        EngineId::JavaScript,
        kind.unwrap_or(ErrorKind::Script),
        message,
    );
    error.with_frames(stack.lines().filter_map(frame).collect())
}

/// A `    at function (source:line:column)` line of QuickJS's stack, or `    at source:line`.
fn frame(line: &str) -> Option<Frame> {
    let text = line.trim().strip_prefix("at ")?;
    let (function, location) = match text.strip_suffix(')').and_then(|t| t.split_once(" (")) {
        Some((function, location)) => (Some(function), location),
        None => (None, text),
    };
    let (rest, last) = location.rsplit_once(':')?;
    let last: u32 = last.parse().ok()?;
    let (source, line, column) = match rest.rsplit_once(':') {
        Some((source, line)) if line.parse::<u32>().is_ok() => {
            (source, line.parse().ok()?, Some(last))
        }
        _ => (rest, last, None),
    };
    Some(Frame {
        function: function
            .filter(|name| !name.starts_with('<'))
            .map(str::to_owned),
        source: Some(source.to_owned()),
        line: Some(line),
        column,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_read_with_and_without_a_function_and_a_column() {
        let named = frame("    at main (update.js:12:5)").expect("named");
        let bare = frame("    at update.js:3").expect("bare");
        let anonymous = frame("    at <anonymous> (update.js:7)").expect("anonymous");

        assert_eq!(named.function.as_deref(), Some("main"));
        assert_eq!((named.line, named.column), (Some(12), Some(5)));
        assert_eq!(
            (bare.function, bare.line, bare.column),
            (None, Some(3), None)
        );
        assert_eq!(anonymous.function, None);
        assert_eq!(anonymous.source.as_deref(), Some("update.js"));
        assert_eq!(frame("    at fetch (native)"), None);
    }
}
