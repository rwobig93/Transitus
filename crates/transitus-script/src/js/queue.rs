//! What a script asked the host for and has not been answered yet. The script runs inside
//! QuickJS, which cannot borrow the run's context, so each API call and each line of output is
//! queued here and the engine's event loop (`driver.rs`) starts them in order and settles the
//! promises between the script's turns.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use rquickjs::{Ctx, Function, Object, Persistent, Promise, Value};
use serde_json::Value as Json;
use transitus_core::model::CredentialRef;

use crate::api::ApiError;

/// The promise of one pending call: how to settle it, and an error object made at the call so
/// its stack points at the script line that made the call.
pub struct Settle {
    resolve: Persistent<Function<'static>>,
    reject: Persistent<Function<'static>>,
    error: Persistent<Object<'static>>,
}

impl Settle {
    /// A new pending promise and what settles it.
    pub fn open<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<(Promise<'js>, Self)> {
        let (promise, resolve, reject) = ctx.promise()?;
        let error = rquickjs::Exception::from_message(ctx.clone(), "")?.into_object();
        let settle = Self {
            resolve: Persistent::save(ctx, resolve),
            reject: Persistent::save(ctx, reject),
            error: Persistent::save(ctx, error),
        };
        Ok((promise, settle))
    }

    pub fn resolve<'js>(self, ctx: &Ctx<'js>, value: Value<'js>) -> rquickjs::Result<()> {
        let resolve = self.resolve.restore(ctx)?;
        drop(self.reject.restore(ctx)?);
        drop(self.error.restore(ctx)?);
        resolve.call((value,))
    }

    /// Rejects with an `ApiError` that keeps the kind, so a script can branch on `err.kind`.
    pub fn reject(self, ctx: &Ctx<'_>, err: &ApiError) -> rquickjs::Result<()> {
        drop(self.resolve.restore(ctx)?);
        let reject = self.reject.restore(ctx)?;
        let error = self.error.restore(ctx)?;
        error.set("name", super::error::API_ERROR)?;
        error.set("message", err.message.as_str())?;
        error.set("kind", super::error::kind_name(err.kind))?;
        reject.call((error,))
    }

    pub fn release(self, ctx: &Ctx<'_>) {
        // Restoring hands the values back to the engine, which frees them.
        let _ = self.resolve.restore(ctx);
        let _ = self.reject.restore(ctx);
        let _ = self.error.restore(ctx);
    }
}

pub enum Request {
    /// A method of `RunContext::methods` and its params.
    Method(&'static str, Json),
    /// `vault.resolve`.
    Secret(CredentialRef),
}

impl Request {
    /// About what it holds in Rust memory.
    pub fn cost(&self) -> usize {
        match self {
            Self::Method(_, params) => params.to_string().len() + 64,
            Self::Secret(_) => 64,
        }
    }
}

pub enum Op {
    Print(String),
    Call(Request, Settle),
}

/// The pending operations in the order the script made them, with a cap on what they hold in
/// Rust memory (the script's own memory is capped by the engine's limit, this is outside it).
#[derive(Default)]
pub struct Queue {
    ops: RefCell<VecDeque<(usize, Op)>>,
    bytes: Cell<usize>,
}

impl Queue {
    pub const MAX_BYTES: usize = 16 * 1024 * 1024;

    pub fn has_room(&self, cost: usize) -> bool {
        self.bytes.get().saturating_add(cost) <= Self::MAX_BYTES
    }

    pub fn push(&self, cost: usize, op: Op) {
        self.bytes.set(self.bytes.get() + cost);
        self.ops.borrow_mut().push_back((cost, op));
    }

    pub fn pop(&self) -> Option<Op> {
        let (cost, op) = self.ops.borrow_mut().pop_front()?;
        self.bytes.set(self.bytes.get() - cost);
        Some(op)
    }

    /// The first operation, if it is a call of a method `accept` takes.
    pub fn pop_method(
        &self,
        accept: impl FnOnce(&str) -> bool,
    ) -> Option<(&'static str, Json, Settle)> {
        let mut ops = self.ops.borrow_mut();
        let (cost, op) = ops.pop_front()?;
        match op {
            Op::Call(Request::Method(method, params), settle) if accept(method) => {
                self.bytes.set(self.bytes.get() - cost);
                Some((method, params, settle))
            }
            op => {
                ops.push_front((cost, op));
                None
            }
        }
    }

    /// Hands the output still queued to `print` in order and gives the pending promises' values
    /// back to the engine; the run must call it before the runtime is dropped, or the engine
    /// aborts on values still held from outside. A run that ends on an error before its event
    /// loop reached the output (an uncaught synchronous `throw`) would lose the output
    /// otherwise.
    pub fn flush_output(&self, ctx: &Ctx<'_>, mut print: impl FnMut(&str)) {
        while let Some(op) = self.pop() {
            match op {
                Op::Print(line) => print(&line),
                Op::Call(_, settle) => settle.release(ctx),
            }
        }
    }
}
