use std::rc::Rc;

use rquickjs::context::EvalOptions;
use rquickjs::{Context, Module, Promise, Runtime};

use super::api::Bindings;
use super::driver::EventLoop;
use super::error;
use super::interrupt::RuntimeLimits;
use super::modules::ModuleFiles;
use super::queue::Queue;
use super::rejections::Rejections;
use crate::api::{EngineId, ErrorKind, ScriptError};
use crate::host::{RunContext, ScriptEngine};

/// JavaScript scripts in a fresh QuickJS runtime per run: `.js` as a strict-mode script with
/// top-level `await`, `.mjs` as an ES module that may also `import` other `.mjs` files by
/// relative path from the run's module root (`modules.rs`). QuickJS has no filesystem,
/// process, network or module access of its own (a `.js` script has no loader, so `import`
/// fails), no timers and no `std`/`os` modules; the `transitus` global carries the API (every call returns a Promise,
/// as in the generated `api.d.ts`), the gated `fs`/`process`/`net` operations, `vault.resolve`
/// and the run's `args`, and `console` writes to the run's log.
///
/// The event loop (`driver.rs`) starts API calls in the order the script made them and runs up
/// to 4 at once when the backend allows it, so `Promise.all` over API calls takes about as long
/// as the slowest; calls that are not awaited one by one may finish in any order. Output, the
/// gated operations and `vault.resolve` wait for the calls made before them.
pub struct JsEngine;

impl ScriptEngine for JsEngine {
    fn id(&self) -> EngineId {
        EngineId::JavaScript
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["js", "mjs"]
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
        let files = (context.script.extension().as_deref() == Some("mjs"))
            .then(|| ModuleFiles::new(context.module_root))
            .transpose()
            .map_err(|err| {
                ScriptError::new(
                    EngineId::JavaScript,
                    ErrorKind::Unavailable,
                    format!("the module folder could not be read: {err}"),
                )
            })?;
        if let Some(files) = &files {
            files.install(&runtime);
        }
        let rejections = Rc::new(Rejections::default());
        rejections.track(&runtime);
        let js = Context::full(&runtime).map_err(unavailable)?;
        let queue = Rc::new(Queue::default());

        let started = js.with(|ctx| {
            Bindings::new(Rc::clone(&queue))
                .install(&ctx, context.args)
                .and_then(|()| match &files {
                    Some(files) => {
                        let name = files
                            .entry_name(context.script.path())
                            .unwrap_or_else(|| context.script.name());
                        Module::evaluate(ctx.clone(), name, context.script.source()).map(|_| ())
                    }
                    None => {
                        let mut options = EvalOptions::default();
                        options.promise = true;
                        options.filename = Some(context.script.name());
                        ctx.eval_with_options::<Promise, _>(context.script.source(), options)
                            .map(|_| ())
                    }
                })
                .map_err(|err| error::failure(&ctx, err, context.budget))
        });
        let result = started
            .and_then(|()| EventLoop::new(context, &js, &runtime, &queue, &rejections).run());
        // The engine aborts on values still held from outside when the runtime is dropped.
        js.with(|ctx| {
            queue.flush_output(&ctx, |line| context.log.print(line));
            rejections.release(&ctx);
        });
        result
    }
}
