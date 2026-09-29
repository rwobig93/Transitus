//! [`PinPrompt`]: the async callback UI consumers (5-14 SSH auth, later RDP
//! smart card redirection) implement to supply a PIN. This crate never
//! hardcodes a prompt UI and never logs PIN material.

use std::future::Future;

use cryptoki::types::AuthPin;
use zeroize::Zeroizing;

/// Context passed to [`PinPrompt::prompt`] so a UI can render a meaningful
/// dialog (which token, how many attempts are left before the token locks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRequest {
    pub token_label: String,
    /// `None` when the token/driver does not report a retry counter.
    pub attempts_remaining: Option<u32>,
}

impl PinRequest {
    pub fn new(token_label: impl Into<String>) -> Self {
        Self {
            token_label: token_label.into(),
            attempts_remaining: None,
        }
    }

    pub fn with_attempts_remaining(mut self, attempts_remaining: u32) -> Self {
        self.attempts_remaining = Some(attempts_remaining);
        self
    }
}

/// What a [`PinPrompt`] implementation returns: the entered PIN, or an
/// explicit user cancellation (distinct from an I/O error - callers use this
/// to abort the auth attempt without retrying).
pub enum PinOutcome {
    Pin(AuthPin),
    Cancelled,
}

/// Async PIN callback. Implemented by UI consumers; this crate only ever
/// calls it, never a concrete UI type of its own.
///
/// ## async-trait mechanism
/// Declared as `fn prompt(..) -> impl Future<Output = ..> + Send` rather
/// than `async fn`, matching [`transitus_proto`]'s `Transport` convention:
/// plain `async fn` in a trait does not add a `Send` bound to the returned
/// future, and PKCS#11 login (this crate's own async call site) may run on
/// a multi-thread executor. Implementations may still write ordinary
/// `async fn` bodies, as [`MockPinPrompt`] does below.
///
/// [`transitus_proto`]: https://docs.rs/transitus-proto
pub trait PinPrompt: Send + Sync {
    fn prompt(&self, request: &PinRequest) -> impl Future<Output = PinOutcome> + Send;
}

/// Test-only [`PinPrompt`] that returns a fixed PIN or cancels immediately,
/// proving `PinPrompt` is a trait rather than a concrete UI type.
pub struct MockPinPrompt {
    pin: Option<Zeroizing<String>>,
}

impl MockPinPrompt {
    pub fn returning_pin(pin: impl Into<String>) -> Self {
        Self {
            pin: Some(Zeroizing::new(pin.into())),
        }
    }

    pub fn cancelling() -> Self {
        Self { pin: None }
    }
}

impl PinPrompt for MockPinPrompt {
    async fn prompt(&self, _request: &PinRequest) -> PinOutcome {
        match &self.pin {
            Some(pin) => PinOutcome::Pin(AuthPin::new(pin.as_str().into())),
            None => PinOutcome::Cancelled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_pin_prompt_returns_the_configured_pin() {
        let prompt = MockPinPrompt::returning_pin("123456");
        let request = PinRequest::new("test token").with_attempts_remaining(3);

        match prompt.prompt(&request).await {
            PinOutcome::Pin(_) => {}
            PinOutcome::Cancelled => panic!("expected a PIN, got Cancelled"),
        }
    }

    #[tokio::test]
    async fn mock_pin_prompt_can_simulate_cancellation() {
        let prompt = MockPinPrompt::cancelling();
        let request = PinRequest::new("test token");

        match prompt.prompt(&request).await {
            PinOutcome::Cancelled => {}
            PinOutcome::Pin(_) => panic!("expected Cancelled, got a PIN"),
        }
    }
}
