//! The globals of a script: `transitus` (one function per API method, each returning a
//! Promise), `transitus.args` and `console`. Nothing here touches the host; every function
//! queues its request for the event loop.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::str::FromStr;

use rquickjs::function::{Opt, Rest};
use rquickjs::{Coerced, Ctx, Exception, FromJs, Function, Object, Promise, Value};
use serde_json::Value as Json;
use transitus_core::model::CredentialRef;
use uuid::Uuid;

use super::convert::{self, JsSecret};
use super::queue::{Op, Queue, Request, Settle};
use crate::api::ApiError;
use crate::host::RunContext;

/// The `console` functions; all of them print a line to the run's log.
const CONSOLE: [&str; 5] = ["log", "info", "warn", "error", "debug"];

pub struct Bindings {
    queue: Rc<Queue>,
}

impl Bindings {
    pub fn new(queue: Rc<Queue>) -> Self {
        Self { queue }
    }

    pub fn install<'js>(
        &self,
        ctx: &Ctx<'js>,
        args: &BTreeMap<String, String>,
    ) -> rquickjs::Result<()> {
        let root = Object::new(ctx.clone())?;
        for method in RunContext::methods() {
            let queue = Rc::clone(&self.queue);
            let function = Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, params: Opt<Value<'js>>| {
                    let request = convert::params(&ctx, method, params.0)
                        .map(|params| Request::Method(method, params));
                    submit(&queue, &ctx, request)
                },
            )?;
            register(ctx, &root, method, function)?;
        }
        let queue = Rc::clone(&self.queue);
        let resolve = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, params: Opt<Value<'js>>| {
                let request = convert::params(&ctx, RunContext::RESOLVE_SECRET, params.0)
                    .and_then(|params| secret_id(&params))
                    .map(Request::Secret);
                submit(&queue, &ctx, request)
            },
        )?;
        register(ctx, &root, RunContext::RESOLVE_SECRET, resolve)?;
        let args_object = Object::new(ctx.clone())?;
        for (key, value) in args {
            args_object.set(key.as_str(), value.as_str())?;
        }
        root.set("args", args_object)?;
        let globals = ctx.globals();
        globals.set("transitus", root)?;
        globals.set("console", self.console(ctx)?)
    }

    fn console<'js>(&self, ctx: &Ctx<'js>) -> rquickjs::Result<Object<'js>> {
        let console = Object::new(ctx.clone())?;
        for name in CONSOLE {
            let queue = Rc::clone(&self.queue);
            let print = Function::new(
                ctx.clone(),
                move |ctx: Ctx<'js>, values: Rest<Value<'js>>| -> rquickjs::Result<()> {
                    let parts = values
                        .0
                        .iter()
                        .map(|value| render(&ctx, value))
                        .collect::<rquickjs::Result<Vec<_>>>()?;
                    let line = parts.join(" ");
                    let cost = line.len() + 64;
                    if !queue.has_room(cost) {
                        return Err(too_much(&ctx));
                    }
                    queue.push(cost, Op::Print(line));
                    Ok(())
                },
            )?;
            console.set(name, print)?;
        }
        Ok(console)
    }
}

/// Puts `function` at `root.<namespace>.<name>` for a `<namespace>.<name>` method.
fn register<'js>(
    ctx: &Ctx<'js>,
    root: &Object<'js>,
    method: &str,
    function: Function<'js>,
) -> rquickjs::Result<()> {
    let (namespace, name) = method.split_once('.').unwrap_or(("", method));
    let table = match root.get::<_, Option<Object>>(namespace)? {
        Some(table) => table,
        None => {
            let table = Object::new(ctx.clone())?;
            root.set(namespace, table.clone())?;
            table
        }
    };
    table.set(name, function.with_name(name)?)
}

/// The promise of a request: queued for the event loop, or already rejected when the
/// arguments were not valid.
fn submit<'js>(
    queue: &Queue,
    ctx: &Ctx<'js>,
    request: Result<Request, ApiError>,
) -> rquickjs::Result<Promise<'js>> {
    let request = match request {
        Ok(request) => request,
        Err(err) => {
            let (promise, settle) = Settle::open(ctx)?;
            settle.reject(ctx, &err)?;
            return Ok(promise);
        }
    };
    let cost = request.cost();
    if !queue.has_room(cost) {
        return Err(too_much(ctx));
    }
    let (promise, settle) = Settle::open(ctx)?;
    queue.push(cost, Op::Call(request, settle));
    Ok(promise)
}

fn secret_id(params: &Json) -> Result<CredentialRef, ApiError> {
    params
        .get("id")
        .and_then(Json::as_str)
        .and_then(|id| Uuid::from_str(id).ok())
        .map(CredentialRef)
        .ok_or_else(|| ApiError::invalid("`id` is not a vault id"))
}

fn too_much(ctx: &Ctx<'_>) -> rquickjs::Error {
    Exception::throw_range(
        ctx,
        "too many pending API calls or too much output; await the calls",
    )
}

/// A console argument as text: strings as they are, plain objects and arrays as JSON, the
/// rest as JavaScript would write them (a secret as `<secret>`).
fn render<'js>(ctx: &Ctx<'js>, value: &Value<'js>) -> rquickjs::Result<String> {
    if let Some(text) = value.as_string() {
        return text.to_string();
    }
    let plain = value.is_array() || (value.is_object() && !value.is_error());
    if plain
        && !JsSecret::is_secret(value)
        && let Some(json) = ctx.json_stringify(value.clone())?
    {
        return json.to_string();
    }
    Ok(Coerced::<String>::from_js(ctx, value.clone())?.0)
}
