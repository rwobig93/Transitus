//! `transitus_ssh::forward`, reduced to the SOCKS5 server parser (`forward/socks.rs`), which
//! imports only std, tokio, transitus-core and `crate::socks5_wire` (compiled in by `lib.rs`).

#[path = "../../crates/transitus-ssh/src/forward/socks.rs"]
#[allow(dead_code)]
pub mod socks;
