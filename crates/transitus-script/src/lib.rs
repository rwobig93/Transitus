//! Scripting and automation: the language-neutral automation API model that the Lua and
//! JavaScript engines and the JSON-RPC server adapt.

#![warn(clippy::unwrap_used, clippy::expect_used)]

pub mod api;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod host;
pub mod js;
pub mod lua;
pub mod python;
pub mod rpc;
