//! The event loop of a run: it alternates between the script's turns (QuickJS's promise jobs)
//! and the operations the script queued, performing each through the [`RunContext`], which is
//! where the capabilities and limits are enforced, and settling its promise.

use rquickjs::{Class, Context, Ctx, Runtime, Value};

use super::convert::{self, JsSecret};
use super::error;
use super::queue::{Op, Queue, Request, Settle};
use super::rejections::Rejections;
use crate::api::{ApiError, EngineId, ScriptError};
use crate::host::RunContext;

pub struct EventLoop<'a> {
    context: &'a RunContext<'a>,
    js: &'a Context,
    runtime: &'a Runtime,
    queue: &'a Queue,
    rejections: &'a Rejections,
}

impl<'a> EventLoop<'a> {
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
    /// caught, a rejection nobody handled, or a stop of the run) ends it.
    pub fn run(&self) -> Result<(), ScriptError> {
        loop {
            self.drain_jobs()?;
            if let Some(err) = self.unhandled() {
                return Err(err);
            }
            let Some(op) = self.queue.pop() else {
                return Ok(());
            };
            self.context
                .budget
                .check()
                .map_err(|stop| stop.to_error(EngineId::JavaScript))?;
            self.perform(op)?;
        }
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
            Op::Call(Request::Method(method, params), settle) => {
                let result = self.context.call(method, params);
                self.settle(settle, result, |ctx, json| convert::to_js(ctx, &json))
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
