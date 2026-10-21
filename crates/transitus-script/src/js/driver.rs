//! The event loop of a run: it alternates between the script's turns (QuickJS's promise jobs)
//! and the operations the script queued, performing each through the [`RunContext`], which is
//! where the capabilities and limits are enforced, and settling its promise.
//!
//! API calls run concurrently: the calls at the head of the queue, up to
//! [`EventLoop::MAX_IN_FLIGHT`], are started in the order the script made them and settled as
//! each finishes, so `Promise.all` over them takes about as long as the slowest. Every other
//! operation (output, the gated `fs`/`process`/`net` methods, `vault.resolve`, and the API's
//! [`serial`](crate::api::MethodInfo::serial) methods such as `ui.confirm`) waits for the
//! calls started before it and runs alone, in queue order.

use rquickjs::{Class, Context, Ctx, Runtime, Value};

use super::convert::{self, JsSecret};
use super::error;
use super::queue::{Op, Queue, Request, Settle};
use super::rejections::Rejections;
use crate::api::{ApiError, EngineId, Request as ApiRequest, ScriptError};
use crate::host::{CallSet, HandleSlots, RunContext};

pub struct EventLoop<'a> {
    context: &'a RunContext<'a>,
    js: &'a Context,
    runtime: &'a Runtime,
    queue: &'a Queue,
    rejections: &'a Rejections,
}

impl<'a> EventLoop<'a> {
    /// The most API calls of one run in flight at once.
    pub const MAX_IN_FLIGHT: usize = 4;

    pub fn new(
        context: &'a RunContext<'a>,
        js: &'a Context,
        runtime: &'a Runtime,
        queue: &'a Queue,
        rejections: &'a Rejections,
    ) -> Self {
        Self {
            context,
            js,
            runtime,
            queue,
            rejections,
        }
    }

    /// Runs until the script has nothing left to do; the first error (an exception nobody
    /// caught, a rejection nobody handled, or a stop of the run) ends it, dropping the calls
    /// still in flight.
    pub fn run(&self) -> Result<(), ScriptError> {
        let mut calls = CallSet::default();
        let result = self.turns(&mut calls);
        // The engine aborts on values still held from outside when the runtime is dropped.
        if !calls.is_empty() {
            self.js.with(|ctx| {
                while let Some(settle) = calls.abandon() {
                    settle.release(&ctx);
                }
            });
        }
        result
    }

    fn turns(&self, calls: &mut CallSet<'a, Settle>) -> Result<(), ScriptError> {
        let limit = if self.context.concurrent_calls() {
            Self::MAX_IN_FLIGHT
        } else {
            1
        };
        loop {
            self.drain_jobs()?;
            if let Some(err) = self.unhandled() {
                return Err(err);
            }
            if calls.len() < limit
                && let Some((method, params, settle)) = self.queue.pop_method(|method| {
                    !RunContext::runs_alone(method) && !ApiRequest::is_serial(method)
                })
            {
                self.check_budget()?;
                match self.context.start(method, params) {
                    Ok(call) => calls.push(settle, call),
                    Err(err) => self.settle(settle, Err(err), json_to_js)?,
                }
                continue;
            }
            if !calls.is_empty() {
                match calls.next(self.context) {
                    Ok((settle, result)) => self.settle(settle, result, json_to_js)?,
                    // As a single call's promise would, each one in flight rejects with the
                    // stop; the next turn or budget check ends the run.
                    Err(stop) => {
                        while let Some(settle) = calls.abandon() {
                            self.settle(settle, Err(stop.clone()), json_to_js)?;
                        }
                    }
                }
                continue;
            }
            let Some(op) = self.queue.pop() else {
                return Ok(());
            };
            self.check_budget()?;
            self.perform(op)?;
        }
    }

    fn check_budget(&self) -> Result<(), ScriptError> {
        self.context
            .budget
            .check()
            .map_err(|stop| stop.to_error(EngineId::JavaScript))
    }

    fn drain_jobs(&self) -> Result<(), ScriptError> {
        while self.runtime.is_job_pending() {
            if let Err(job) = self.runtime.execute_pending_job() {
                return Err(job.0.with(|ctx| {
                    let thrown = ctx.catch();
                    error::thrown(&ctx, &thrown, self.context.budget)
                }));
            }
        }
        Ok(())
    }

    fn unhandled(&self) -> Option<ScriptError> {
        self.js.with(|ctx| {
            let reason = self.rejections.first(&ctx)?;
            Some(error::thrown(&ctx, &reason, self.context.budget))
        })
    }

    fn perform(&self, op: Op) -> Result<(), ScriptError> {
        match op {
            Op::Print(line) => {
                self.context.log.print(&line);
                Ok(())
            }
            // The methods whose results hold secret handles (`ui.secret`, `ui.form`) are
            // serial, so they always come this way.
            Op::Call(Request::Method(method, params), settle) => {
                let slots = HandleSlots::of(method, &params);
                let result = self.context.call(method, params);
                self.settle(settle, result, |ctx, json| {
                    convert::result_to_js(ctx, json, &slots)
                })
            }
            Op::Call(Request::Secret(id), settle) => {
                let result = self.context.resolve_secret(id);
                self.settle(settle, result, |ctx, secret| {
                    Class::instance(ctx.clone(), JsSecret::new(secret)).map(Class::into_value)
                })
            }
        }
    }

    /// Resolves the promise with the result converted to a JavaScript value, or rejects it
    /// with the API error.
    fn settle<T>(
        &self,
        settle: Settle,
        result: Result<T, ApiError>,
        convert: impl for<'js> FnOnce(&Ctx<'js>, T) -> rquickjs::Result<Value<'js>>,
    ) -> Result<(), ScriptError> {
        self.js.with(|ctx| {
            let settled = match result {
                Ok(value) => convert(&ctx, value).and_then(|value| settle.resolve(&ctx, value)),
                Err(err) => settle.reject(&ctx, &err),
            };
            settled.map_err(|err| error::failure(&ctx, err, self.context.budget))
        })
    }
}

fn json_to_js<'js>(ctx: &Ctx<'js>, json: serde_json::Value) -> rquickjs::Result<Value<'js>> {
    convert::to_js(ctx, &json)
}
