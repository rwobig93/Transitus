//! The JavaScript engine (8-6): QuickJS-NG through rquickjs, implementing the host's
//! [`ScriptEngine`](crate::host::ScriptEngine).

mod api;
#[cfg(test)]
mod concurrency_tests;
mod convert;
mod driver;
mod engine;
mod error;
mod interrupt;
#[cfg(test)]
mod module_tests;
mod modules;
mod queue;
mod rejections;
#[cfg(test)]
mod tests;

pub use engine::JsEngine;
