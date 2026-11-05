//! Shared FIDO security key transport for the SSH security key signer and the RDP WebAuthn
//! redirection: HID device enumeration, CTAPHID framing, touch-to-select among several keys,
//! PIN tokens and panic-isolated blocking execution. Application protocols (SSH sk-* signing,
//! MS-RDPEWA) stay in their own crates.
//!
//! PIN tokens are obtained through ctap-hid-fido2 on the device path before the CTAPHID channel
//! of this crate is opened (see [`pin`]); this crate does not implement PIN/UV auth protocol
//! key agreement itself.
//!
//! Nothing here logs report contents, CBOR, PINs or tokens.

pub mod blocking;
pub mod ctaphid;
pub mod error;
pub mod hid;
pub mod pin;
pub mod select;

pub use blocking::run_blocking;
pub use error::FidoError;
