//! Shared smart card platform-access layer: PC/SC reader/card access
//! ([`pcsc`](mod@pcsc)) and PKCS#11 module loading/discovery
//! ([`pkcs11`](mod@pkcs11)), consumed by 5-14 (SSH smart card auth) and
//! later RDP smart card redirection. This crate implements neither -
//! it exposes discovery, session/PIN plumbing and APDU/PKCS#11 primitives
//! only.

pub mod pcsc;
pub mod pin;
pub mod pkcs11;
