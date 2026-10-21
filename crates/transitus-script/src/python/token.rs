use std::time::Duration;

use transitus_core::logging::Secret;

use crate::api::{ApiError, ErrorKind};
use crate::rpc::{
    AuthError, Authenticator, MAX_SCOPED_TTL, RunClaims, Scope, ScopedToken, TokenId,
};

/// Issues and revokes the short-lived scoped tokens Python runs get. [`Authenticator`] does it
/// in process (the GUI, or a headless server the CLI starts); the CLI implements it over
/// `rpc.issue_token` / `rpc.revoke_token` with the owner token against a live GUI (8-4). Both
/// are called from the run's own blocking thread.
pub trait TokenIssuer: Send + Sync {
    /// A token allowing only `scopes` (never empty) for `ttl` (at most [`MAX_SCOPED_TTL`]),
    /// whose calls are made as the run `claims` name. An issuer must keep the claims: a token
    /// that forgets `attended = false` lets an unattended run open dialogs.
    fn issue(
        &self,
        scopes: &[Scope],
        ttl: Duration,
        claims: &RunClaims,
    ) -> Result<IssuedToken, ApiError>;

    /// Ends the token at once.
    fn revoke(&self, id: &TokenId) -> Result<(), ApiError>;
}

/// A scoped token as the runner holds it: the id to revoke it by and the secret text the child
/// authenticates with, which never appears in `Debug` output.
#[derive(Debug)]
pub struct IssuedToken {
    id: TokenId,
    token: Secret<String>,
}

impl IssuedToken {
    /// `token` is the full `<id>.<secret>` text `rpc.issue_token` returns.
    pub fn new(id: TokenId, token: Secret<String>) -> Self {
        Self { id, token }
    }

    pub fn id(&self) -> &TokenId {
        &self.id
    }

    pub fn expose(&self) -> &str {
        self.token.expose_secret()
    }
}

impl From<ScopedToken> for IssuedToken {
    fn from(token: ScopedToken) -> Self {
        Self::new(token.id().clone(), Secret::new(token.expose().to_owned()))
    }
}

impl TokenIssuer for Authenticator {
    fn issue(
        &self,
        scopes: &[Scope],
        ttl: Duration,
        claims: &RunClaims,
    ) -> Result<IssuedToken, ApiError> {
        self.issue_scoped_for(scopes, ttl, claims.clone())
            .map(IssuedToken::from)
            .map_err(|err| {
                let kind = match err {
                    AuthError::InvalidGrant => ErrorKind::InvalidRequest,
                    _ => ErrorKind::Unavailable,
                };
                ApiError::new(kind, format!("no token for the Python run: {err}"))
            })
    }

    fn revoke(&self, id: &TokenId) -> Result<(), ApiError> {
        Authenticator::revoke(self, id);
        Ok(())
    }
}

/// The token of one run, revoked when dropped - whichever way the run ends.
pub(super) struct Grant<'a> {
    issuer: &'a dyn TokenIssuer,
    token: IssuedToken,
}

impl<'a> Grant<'a> {
    /// Slack past the run's wall clock, so the token outlives a run that ends at its limit.
    const SLACK: Duration = Duration::from_secs(60);

    /// A token for `scopes` living as long as the run may (capped at [`MAX_SCOPED_TTL`]),
    /// for the run `claims` name.
    pub(super) fn issue(
        issuer: &'a dyn TokenIssuer,
        scopes: &[Scope],
        wall_clock: Duration,
        claims: &RunClaims,
    ) -> Result<Self, ApiError> {
        let ttl = wall_clock.saturating_add(Self::SLACK).min(MAX_SCOPED_TTL);
        let token = issuer.issue(scopes, ttl, claims)?;
        Ok(Self { issuer, token })
    }

    pub(super) fn token(&self) -> &IssuedToken {
        &self.token
    }
}

impl Drop for Grant<'_> {
    fn drop(&mut self) {
        if let Err(err) = self.issuer.revoke(self.token.id()) {
            tracing::warn!(
                error = %err,
                "Python runner: revoking the run's token failed; it still expires on its own"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::RunKey;
    use crate::rpc::BearerToken;

    fn claims() -> RunClaims {
        RunClaims::new("job.py", false, RunKey::generate())
    }

    #[test]
    fn a_grant_lives_past_the_wall_clock_and_is_revoked_when_dropped() {
        let auth = Authenticator::new(BearerToken::generate().expect("token"));
        let grant = Grant::issue(&auth, &[Scope::TabsRead], Duration::from_secs(5), &claims())
            .expect("issue");
        let text = grant.token().expose().to_owned();

        assert!(auth.authenticate(&text).is_some());
        assert!(!format!("{:?}", grant.token()).contains(&text));
        drop(grant);

        assert!(auth.authenticate(&text).is_none());
    }

    #[test]
    fn the_lifetime_is_capped_and_an_empty_grant_is_refused() {
        let auth = Authenticator::new(BearerToken::generate().expect("token"));

        let long =
            Grant::issue(&auth, &[Scope::TabsRead], Duration::MAX, &claims()).expect("capped");
        let empty = Grant::issue(&auth, &[], Duration::from_secs(5), &claims())
            .err()
            .expect("empty");

        assert!(auth.authenticate(long.token().expose()).is_some());
        assert_eq!(empty.kind, ErrorKind::InvalidRequest);
    }
}
