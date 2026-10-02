//! `transitus_ssh::x11`, reduced to the wire format (`x11/proto.rs`), the display and Xauthority
//! discovery (`x11/display.rs`) and the error type they share (`x11/error.rs`). They import only
//! std, tokio, zeroize and `super::error::X11Error`, which is why the error type lives in its own
//! file in transitus-ssh.

#[path = "../../crates/transitus-ssh/src/x11/display.rs"]
#[allow(dead_code)]
pub mod display;
#[path = "../../crates/transitus-ssh/src/x11/error.rs"]
pub mod error;
#[path = "../../crates/transitus-ssh/src/x11/proto.rs"]
#[allow(dead_code)]
pub mod proto;

pub use error::X11Error;
