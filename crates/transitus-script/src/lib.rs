//! Scripting and automation: the language-neutral automation API model (8-1) that the Lua and
//! JavaScript engines and the JSON-RPC server adapt.

pub mod api;
pub mod host;
pub mod js;
pub mod lua;
pub mod python;
pub mod rpc;
