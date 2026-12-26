//! Shared FIDO security key transport for the SSH security key signer and the RDP WebAuthn
//! redirection: HID device enumeration, CTAPHID framing, CTAP2 over NFC (PC/SC) and BLE (BlueZ),
//! opening a key on any of them, touch-to-select among several keys, PIN tokens, getAssertion with
//! a caller-computed client data hash, credential management and panic-isolated blocking
//! execution.
//! Application protocols (SSH sk-* signing, MS-RDPEWA) stay in their own crates.
//!
//! PIN tokens come from this crate's PIN/UV auth protocol 1 over any [`ctap::CtapChannel`]
//! ([`pin::ClientPin`]). CTAP1 (U2F) is spoken over USB only, and only to sign with a key handle
//! that exists already ([`u2f`]); everything else is CTAP2.
//!
//! Nothing here logs report, APDU or BLE fragment contents, CBOR, PINs or tokens.

pub mod assertion;
pub mod ble;
pub mod blocking;
pub mod credman;
pub mod ctap;
pub mod ctaphid;
pub mod error;
pub mod hid;
pub mod nfc;
pub mod open;
pub mod pin;
pub mod select;
pub mod u2f;

pub use blocking::run_blocking;
pub use error::FidoError;
