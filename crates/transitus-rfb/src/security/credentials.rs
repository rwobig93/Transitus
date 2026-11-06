use std::fmt;

use zeroize::Zeroizing;

/// Credentials offered to whichever security type the server negotiates. `Debug` never prints
/// the password (the logging layer redaction rule) and the password buffer is zeroed on drop.
#[derive(Clone, Default)]
pub struct Credentials {
    username: Option<String>,
    password: Option<Zeroizing<Vec<u8>>>,
}

impl Credentials {
    /// No username, no password: only `None`-style types can be negotiated.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    pub fn with_password(mut self, password: impl Into<Vec<u8>>) -> Self {
        self.password = Some(Zeroizing::new(password.into()));
        self
    }

    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    pub fn password(&self) -> Option<&[u8]> {
        self.password.as_deref().map(Vec::as_slice)
    }

    pub(crate) fn has_username(&self) -> bool {
        self.username.is_some()
    }

    pub(crate) fn has_password(&self) -> bool {
        self.password.is_some()
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_contains_the_password() {
        let credentials = Credentials::new()
            .with_username("alice")
            .with_password("hunter2");
        let debug = format!("{credentials:?}");
        assert!(debug.contains("alice"));
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("hunter2"));
    }
}
