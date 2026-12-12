//! The guard every signed-in operation takes: an access token Stratus issued,
//! in `Authorization: Bearer`.
//!
//! A handler taking `Auth<AccessToken>` cannot be reached without one, and the
//! API document says so. The token is looked up in the state store on every
//! request, so a revoked session stops working at once.

use kynos::error::rejection::AuthRejection;
use kynos::prelude::*;
use kynos::security::carrier::BearerToken;
use kynos::security::carrier::presented::Presented;
use kynos::security::{Authenticator, Head};
use tracing::error;

use super::AuthService;
use super::user::User;

/// An access token Stratus issued at sign-in or refresh.
///
/// `unavailable`: when the state store cannot be read, a request is answered
/// 503 rather than 401, so a client does not sign its user out over an
/// outage.
#[derive(SecurityScheme)]
#[security(bearer, unavailable)]
#[security(
    credential = Caller,
    description = "An access token Stratus issued at sign-in or refresh"
)]
pub struct AccessToken;

/// Who a request comes from: a signed-in user, through one of their
/// sessions.
#[derive(Debug, Clone)]
pub struct Caller {
    /// The session the access token belongs to
    pub session_id: i64,
    /// The session's user
    pub user: User,
}

impl<C: Sync> Authenticator<AccessToken, C> for AuthService {
    type Error = AuthRejection;

    async fn authenticate(
        &self,
        presented: Presented<BearerToken>,
        _: Head<'_>,
        _: &C,
    ) -> Result<Caller, AuthRejection> {
        let token = presented.require()?;
        match self.caller(token.as_str()) {
            Ok(Some(caller)) => Ok(caller),
            // Unknown, expired and revoked tokens are refused alike.
            Ok(None) => Err(AuthRejection::unauthenticated()),
            Err(e) => {
                error!("Failed to look up an access token: {}", e);
                Err(AuthRejection::unavailable::<AccessToken>())
            }
        }
    }
}
