//! Promises that were rejected and that no code has handled, as Node treats them: the run
//! fails with the first one once the script's microtasks have settled.

use std::cell::RefCell;
use std::rc::Rc;

use rquickjs::{Ctx, Persistent, Runtime, Value};

type Saved = Persistent<Value<'static>>;

#[derive(Default)]
pub struct Rejections {
    /// The rejected promise and its reason, oldest first.
    unhandled: RefCell<Vec<(Saved, Saved)>>,
}

impl Rejections {
    /// Starts tracking the rejections of `runtime`.
    pub fn track(self: &Rc<Self>, runtime: &Runtime) {
        let this = Rc::clone(self);
        runtime.set_host_promise_rejection_tracker(Some(Box::new(
            move |ctx, promise, reason, handled| {
                let mut unhandled = this.unhandled.borrow_mut();
                if handled {
                    unhandled.retain(|(saved, _)| {
                        saved
                            .clone()
                            .restore(&ctx)
                            .is_ok_and(|saved| saved != promise)
                    });
                } else {
                    unhandled.push((
                        Persistent::save(&ctx, promise),
                        Persistent::save(&ctx, reason),
                    ));
                }
            },
        )));
    }

    /// The reason of the oldest rejection nobody handled.
    pub fn first<'js>(&self, ctx: &Ctx<'js>) -> Option<Value<'js>> {
        let (_, reason) = self.unhandled.borrow().first()?.clone();
        reason.restore(ctx).ok()
    }

    /// Gives the saved values back to the engine; the run must call it before the runtime is
    /// dropped, or the engine aborts on values still held from outside.
    pub fn release(&self, ctx: &Ctx<'_>) {
        for (promise, reason) in self.unhandled.take() {
            let _ = promise.restore(ctx);
            let _ = reason.restore(ctx);
        }
    }
}
