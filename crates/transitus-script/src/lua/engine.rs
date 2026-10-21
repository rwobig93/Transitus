use std::str::FromStr;

use mlua::chunk::ChunkMode;
use mlua::{Lua, LuaOptions, Scope, StdLib, Table, Value, Variadic, VmState};
use transitus_core::model::CredentialRef;
use uuid::Uuid;

use super::convert::{self, LuaSecret};
use crate::api::{ApiError, EngineId, ErrorKind, Frame, ScriptError};
use crate::host::{Budget, HandleSlots, RunContext, ScriptEngine, Stop};

/// Globals a Luau state has that a script must not: `require` reads modules from disk
/// (mlua installs a filesystem `require` by default), `loadstring` compiles code at run time,
/// and `getfenv`/`setfenv` reach into other functions' environments.
const REMOVED_GLOBALS: [&str; 4] = ["require", "loadstring", "getfenv", "setfenv"];

/// Lua scripts (`.lua`, `.luau`) in Luau's sandbox mode: the standard libraries are read-only,
/// each run gets its own global table, there is no `io`, `package`, `debug` or module loading,
/// and Luau's `os` has only clock and date functions. The `transitus` global carries the API
/// (`transitus.sessions.create{...}`, as in the generated `api.luals.lua`), the gated
/// `fs`/`process`/`net` operations, `vault.resolve` and the run's `args`; `print` writes to the
/// run's log.
pub struct LuaEngine;

impl ScriptEngine for LuaEngine {
    fn id(&self) -> EngineId {
        EngineId::Lua
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["lua", "luau"]
    }

    fn comment_prefix(&self) -> &'static str {
        "--"
    }

    fn run(&self, context: &RunContext<'_>) -> Result<(), ScriptError> {
        let lua = Lua::new_with(StdLib::ALL_SAFE ^ StdLib::DEBUG, LuaOptions::default())
            .map_err(|err| script_error(&err, context.budget))?;
        execute(&lua, context).map_err(|err| script_error(&err, context.budget))
    }
}

fn execute(lua: &Lua, context: &RunContext<'_>) -> mlua::Result<()> {
    let globals = lua.globals();
    for name in REMOVED_GLOBALS {
        globals.raw_set(name, Value::Nil)?;
    }
    lua.set_memory_limit(context.budget.limits().memory_bytes)?;
    let budget = context.budget.clone();
    lua.set_interrupt(move |_| {
        budget.tick().map_err(mlua::Error::external)?;
        Ok(VmState::Continue)
    });
    let name = context.script.name();
    lua.scope(|scope| {
        globals.raw_set("transitus", api_table(lua, scope, context)?)?;
        globals.raw_set("print", print_function(scope, context)?)?;
        lua.sandbox(true)?;
        lua.load(context.script.source())
            .set_name(format!("={name}"))
            .set_mode(ChunkMode::Text)
            .exec()
    })
}

fn print_function<'s>(
    scope: &'s Scope<'s, '_>,
    context: &'s RunContext<'_>,
) -> mlua::Result<mlua::Function> {
    scope.create_function(move |_, values: Variadic<Value>| {
        let parts = values
            .iter()
            .map(Value::to_string)
            .collect::<mlua::Result<Vec<_>>>()?;
        context.log.print(&parts.join("\t"));
        Ok(())
    })
}

/// The `transitus` table: one function per method, in its namespace table.
fn api_table<'s>(
    lua: &Lua,
    scope: &'s Scope<'s, '_>,
    context: &'s RunContext<'_>,
) -> mlua::Result<Table> {
    let root = lua.create_table()?;
    for method in RunContext::methods() {
        let function = scope.create_function(move |lua, params: Option<Value>| {
            let params = convert::params(lua, method, params.unwrap_or(Value::Nil))?;
            let slots = HandleSlots::of(method, &params);
            let result = context
                .call(method, params)
                .map_err(mlua::Error::external)?;
            convert::result_to_lua(lua, result, &slots)
        })?;
        register(lua, &root, method, function)?;
    }
    let resolve = scope.create_function(move |lua, params: Table| {
        let id: String = params.get("id")?;
        let id = Uuid::from_str(&id)
            .map(CredentialRef)
            .map_err(|_| mlua::Error::external(ApiError::invalid("`id` is not a vault id")))?;
        let secret = context.resolve_secret(id).map_err(mlua::Error::external)?;
        lua.create_userdata(LuaSecret(secret))
    })?;
    register(lua, &root, RunContext::RESOLVE_SECRET, resolve)?;
    let args = lua.create_table()?;
    for (key, value) in context.args {
        args.raw_set(key.as_str(), value.as_str())?;
    }
    root.raw_set("args", args)?;
    Ok(root)
}

/// Puts `function` at `root.<namespace>.<name>` for a `<namespace>.<name>` method.
fn register(lua: &Lua, root: &Table, method: &str, function: mlua::Function) -> mlua::Result<()> {
    let (namespace, name) = method.split_once('.').unwrap_or(("", method));
    let table = match root.raw_get::<Option<Table>>(namespace)? {
        Some(table) => table,
        None => {
            let table = lua.create_table()?;
            root.raw_set(namespace, &table)?;
            table
        }
    };
    table.raw_set(name, function)
}

/// The one error shape for anything that ended the run, keeping an API error's kind and the
/// location Lua reported.
fn script_error(err: &mlua::Error, budget: &Budget) -> ScriptError {
    if let Some(stop) = err.downcast_ref::<Stop>() {
        return stop.to_error(EngineId::Lua);
    }
    if is_memory(err) {
        return budget.stop(Stop::Memory).to_error(EngineId::Lua);
    }
    let (message, traceback) = message_and_traceback(err);
    let frames = frames(&message, traceback.as_deref());
    let error = match err.downcast_ref::<ApiError>() {
        Some(api) => ScriptError::from_api(EngineId::Lua, api.clone()),
        None => ScriptError::new(EngineId::Lua, ErrorKind::Script, message),
    };
    error.with_frames(frames)
}

fn is_memory(err: &mlua::Error) -> bool {
    match err {
        mlua::Error::MemoryError(_) => true,
        mlua::Error::CallbackError { cause, .. }
        | mlua::Error::WithContext { cause, .. }
        | mlua::Error::BadArgument { cause, .. } => is_memory(cause),
        _ => false,
    }
}

/// Lua's own message and the stack traceback that came with it, without mlua's wrapping.
fn message_and_traceback(err: &mlua::Error) -> (String, Option<String>) {
    const TRACEBACK: &str = "stack traceback:\n";
    match err {
        mlua::Error::SyntaxError { message, .. } => (message.clone(), None),
        mlua::Error::RuntimeError(message) => match message.split_once(&format!("\n{TRACEBACK}")) {
            Some((head, trace)) => (head.to_owned(), Some(trace.to_owned())),
            None => (message.clone(), None),
        },
        mlua::Error::CallbackError { cause, traceback } => {
            let (message, inner) = message_and_traceback(cause);
            let outer = traceback.strip_prefix(TRACEBACK).unwrap_or(traceback);
            (message, inner.or_else(|| Some(outer.to_owned())))
        }
        mlua::Error::WithContext { cause, .. } => message_and_traceback(cause),
        other => (other.to_string(), None),
    }
}

/// The script's frames, innermost first: from the traceback, else the message's location.
fn frames(message: &str, traceback: Option<&str>) -> Vec<Frame> {
    match traceback {
        Some(trace) => trace.lines().filter_map(location).collect(),
        None => location(message).into_iter().collect(),
    }
}

/// A `source:line: ...` location, with the function of an `in function 'name'` line.
fn location(text: &str) -> Option<Frame> {
    let (source, rest) = text.trim().split_once(':')?;
    let (line, rest) = rest.split_once(':')?;
    let line = line.parse().ok()?;
    if source.is_empty() || source.starts_with('[') {
        return None;
    }
    let function = rest
        .trim()
        .strip_prefix("in function '")
        .and_then(|name| name.strip_suffix('\''))
        .map(str::to_owned);
    Some(Frame {
        function,
        source: Some(source.to_owned()),
        line: Some(line),
        column: None,
    })
}
