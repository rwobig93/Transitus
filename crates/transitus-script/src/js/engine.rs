use std::rc::Rc;

use rquickjs::context::EvalOptions;
use rquickjs::{Context, Promise, Runtime};

use super::api::Bindings;
use super::driver::EventLoop;
use super::error;
use super::interrupt::RuntimeLimits;
use super::queue::Queue;
use super::rejections::Rejections;
use crate::api::{EngineId, ErrorKind, ScriptError};
use crate::host::{RunContext, ScriptEngine};

/// JavaScript scripts (`.js`) in a fresh QuickJS runtime per run, as a strict-mode
/// script with top-level `await`. QuickJS has no filesystem, process, network or module
/// access of its own (the `loader` feature is off, so `import` fails), no timers and no
/// `std`/`os` modules; the `transitus` global carries the API (every call returns a Promise,
/// as in the generated `api.d.ts`), the gated `fs`/`process`/`net` operations, `vault.resolve`
/// and the run's `args`, and `console` writes to the run's log.
///
/// Calls are performed one at a time by the event loop (`driver.rs`) between the script's
/// turns, in the order the script made them, so `Promise.all` over API calls runs them in
/// sequence.
pub struct JsEngine;

impl ScriptEngine for JsEngine {
    fn id(&self) -> EngineId {
        EngineId::JavaScript
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["js"]
    }

    fn comment_prefix(&self) -> &'static str {
        "//"
    }

    fn run(&self, context: &RunContext<'_>) -> Result<(), ScriptError> {
        let unavailable = |err: rquickjs::Error| {
            ScriptError::new(
                EngineId::JavaScript,
                ErrorKind::Unavailable,
                err.to_string(),
            )
        };
        let runtime = Runtime::new().map_err(unavailable)?;
        RuntimeLimits(context.budget).apply(&runtime);
        let rejections = Rc::new(Rejections::default());
        rejections.track(&runtime);
        let js = Context::full(&runtime).map_err(unavailable)?;
        let queue = Rc::new(Queue::default());

        let started = js.with(|ctx| {
            Bindings::new(Rc::clone(&queue))
                .install(&ctx, context.args)
                .and_then(|()| {
                    let mut options = EvalOptions::default();
                    options.promise = true;
                    options.filename = Some(context.script.name());
                    ctx.eval_with_options::<Promise, _>(context.script.source(), options)
                        .map(|_| ())
                })
                .map_err(|err| error::failure(&ctx, err, context.budget))
        });
        let result = started
            .and_then(|()| EventLoop::new(context, &js, &runtime, &queue, &rejections).run());
        // The engine aborts on values still held from outside when the runtime is dropped.
        js.with(|ctx| {
            queue.release(&ctx);
            rejections.release(&ctx);
        });
        result
    }
}
