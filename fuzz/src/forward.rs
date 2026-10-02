//! `transitus_ssh::forward`, reduced to the SOCKS5 server parser (`forward/socks.rs`), which
//! imports only std, tokio and transitus-core.

#[path = "../../crates/transitus-ssh/src/forward/socks.rs"]
#[allow(dead_code)]
pub mod socks;
