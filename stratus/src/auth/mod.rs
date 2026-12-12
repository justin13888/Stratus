//! Who is calling: sign-in through OpenID Connect, and the sessions Stratus
//! issues once the identity provider has said who a user is.
//!
//! OpenID Connect is the only sign-in. The provider is asked who the user is
//! and which groups they are in ([`oidc`]); Stratus then issues its own
//! short-lived access token and a refresh token bound to the device
//! ([`session`]). Users are created on first sign-in, keyed by issuer and
//! subject ([`user`]). Every signed-in operation takes the
//! [`AccessToken`](middleware::AccessToken) guard.
//!
//! The provider's word on a user's groups is trusted for
//! `sessions.identity_max_age`. A refresh after that asks the provider again,
//! with the provider refresh token kept from sign-in, and ends the session if
//! the provider refuses or answers for someone else. So a user removed from a
//! group, or disabled, at the provider loses access within
//! `identity_max_age` plus `access_token_lifetime`.
//!
//! OpenID Connect is identity only: nothing it yields unlocks an E2EE key.

pub mod middleware;
pub mod oidc;
pub mod provider;
pub mod session;
pub mod user;

use std::sync::Arc;

use kynos::prelude::*;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use crate::config::SessionsConfig;
use crate::db::{DbError, Store};
pub use middleware::{AccessToken, Caller};
use oidc::{Oidc, OidcError};
use session::{Issued, Lifetimes, NewSession, Reconfirmed, Redemption};
pub use user::User;

/// Seconds since the Unix epoch, as sessions record time.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The system clock.
fn system_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Sign-in and sessions: what the auth endpoints and the access-token guard
/// share.
#[derive(Clone)]
pub struct AuthService(Arc<Inner>);

struct Inner {
    store: Arc<Store>,
    oidc: Option<Oidc>,
    lifetimes: Lifetimes,
    admin_group: Option<String>,
    clock: Clock,
    /// The directory a test's store lives in, removed with the service.
    #[cfg(test)]
    _dir: Option<tempfile::TempDir>,
}

impl AuthService {
    /// Sign-in through `oidc`, or none when it is not configured, with
    /// sessions kept in `store`.
    pub fn new(
        store: Arc<Store>,
        oidc: Option<Oidc>,
        sessions: &SessionsConfig,
        admin_group: Option<String>,
    ) -> Self {
        Self(Arc::new(Inner {
            store,
            oidc,
            lifetimes: Lifetimes::from(sessions),
            admin_group,
            clock: Arc::new(system_clock),
            #[cfg(test)]
            _dir: None,
        }))
    }

    /// Seconds since the Unix epoch, by the service's clock.
    pub fn now(&self) -> i64 {
        (self.0.clock)()
    }

    /// The state store sessions are kept in.
    pub fn store(&self) -> &Arc<Store> {
        &self.0.store
    }

    fn oidc(&self) -> Result<&Oidc, AuthError> {
        self.0.oidc.as_ref().ok_or(AuthError::NotConfigured)
    }

    /// The caller an access token belongs to, while it is live.
    pub fn caller(&self, access_token: &str) -> Result<Option<Caller>, DbError> {
        let now = self.now();
        let admin_group = self.0.admin_group.as_deref();
        self.0.store.transaction(|tx| {
            let Some((session_id, user_id)) = session::authenticate(tx, access_token, now)? else {
                return Ok(None);
            };
            Ok(user::load(tx, user_id, admin_group)?.map(|user| Caller { session_id, user }))
        })
    }

    /// Start a sign-in for a device, on a request from `client`.
    async fn start_sign_in(
        &self,
        request: &SignInRequest,
        client: Option<std::net::IpAddr>,
    ) -> Result<oidc::Started, SignInError> {
        session::check_device_secret(&request.device_secret).map_err(AuthError::BadRequest)?;
        let started = self
            .oidc()?
            .start(
                &request.redirect_uri,
                session::hash(&request.device_secret),
                oidc::ClientKey::of(client),
                self.now(),
            )
            .await?;
        Ok(started)
    }

    /// Complete a sign-in: create the user on their first, and start a
    /// session for the device.
    async fn complete_sign_in(&self, request: &CompleteSignIn) -> Result<Issued, AuthError> {
        session::check_device_secret(&request.device_secret).map_err(AuthError::BadRequest)?;
        let device_name = request.device_name.trim();
        if device_name.is_empty() || device_name.chars().count() > session::MAX_DEVICE_NAME {
            return Err(AuthError::BadRequest(
                "device_name must be 1 to 64 characters",
            ));
        }
        let device_hash = session::hash(&request.device_secret);
        let confirmed = self
            .oidc()?
            .complete(&request.state, &request.code, device_hash, self.now())
            .await?;
        let now = self.now();
        let lifetimes = self.0.lifetimes;
        let issued = self.0.store.transaction(|tx| {
            let user_id = user::record(tx, &confirmed.user, now)?;
            session::create(
                tx,
                &NewSession {
                    user_id,
                    device_hash,
                    device_name,
                    idp_refresh_token: confirmed.refresh_token.as_deref(),
                },
                now,
                lifetimes,
            )
        })?;
        info!(
            "User {:?} ({}) signed in on {:?}; session {}",
            confirmed.user.username, confirmed.user.sub, device_name, issued.session_id
        );
        Ok(issued)
    }

    /// Trade a refresh token for new tokens, confirming the user with the
    /// identity provider when the last confirmation is too old.
    async fn refresh(&self, request: &RefreshRequest) -> Result<Issued, AuthError> {
        let now = self.now();
        let lifetimes = self.0.lifetimes;
        let redeemed = self.0.store.transaction(|tx| {
            session::redeem(tx, &request.refresh_token, &request.device_secret, now)
        })?;
        let Redemption::Live(redeemed) = redeemed else {
            return Err(AuthError::SessionEnded);
        };

        let due = now - redeemed.identity_checked_at >= lifetimes.identity_max_age;
        let confirmed = if due {
            Some(self.reconfirm(&redeemed).await?)
        } else {
            None
        };

        let now = self.now();
        let issued = self.0.store.transaction(|tx| {
            let reconfirmed = match &confirmed {
                Some(confirmed) => {
                    user::record(tx, &confirmed.user, now)?;
                    Some(Reconfirmed {
                        idp_refresh_token: confirmed.refresh_token.as_deref(),
                    })
                }
                None => None,
            };
            session::rotate(tx, &redeemed, reconfirmed, now, lifetimes)
        })?;
        // A concurrent refresh rotated the token first.
        issued.ok_or(AuthError::SessionEnded)
    }

    /// Ask the identity provider again who a session's user is, ending the
    /// session when it will not say.
    async fn reconfirm(
        &self,
        redeemed: &session::Redeemable,
    ) -> Result<oidc::Confirmed, AuthError> {
        let end = |reason: &str| -> AuthError {
            warn!(
                "Session {} ended: the identity provider did not confirm its user: {}",
                redeemed.session_id, reason
            );
            match self
                .0
                .store
                .transaction(|tx| session::revoke(tx, redeemed.session_id))
            {
                Ok(()) => AuthError::SessionEnded,
                Err(e) => e.into(),
            }
        };
        let (Some(oidc), Some(refresh_token)) =
            (self.0.oidc.as_ref(), redeemed.idp_refresh_token.as_deref())
        else {
            return Err(end("no provider refresh token is held"));
        };
        match oidc
            .reconfirm(refresh_token, &redeemed.iss, &redeemed.sub)
            .await
        {
            Ok(confirmed) => Ok(confirmed),
            Err(OidcError::Unavailable(e)) => {
                warn!("Identity provider unavailable for a refresh: {}", e);
                Err(AuthError::ProviderUnavailable)
            }
            Err(e) => Err(end(&e.to_string())),
        }
    }

    /// End the caller's session `session_id`.
    fn revoke(&self, caller: &Caller, session_id: i64) -> Result<(), AuthError> {
        let user_id = caller.user.id;
        let removed = self
            .0
            .store
            .transaction(|tx| session::revoke_owned(tx, user_id, session_id))?;
        if removed {
            info!(
                "User {:?} ended session {}",
                caller.user.username, session_id
            );
            Ok(())
        } else {
            Err(AuthError::NoSuchSession)
        }
    }

    /// The caller's live sessions.
    fn sessions(&self, caller: &Caller) -> Result<Vec<session::Listed>, AuthError> {
        let now = self.now();
        let user_id = caller.user.id;
        Ok(self
            .0
            .store
            .transaction(|tx| session::list(tx, user_id, now))?)
    }
}

/// Why an auth operation did not succeed.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum AuthError {
    /// The request is malformed. The detail says how.
    #[error("{0}")]
    #[problem(status = 400, title = "Bad request")]
    BadRequest(&'static str),

    /// No sign-in waits under the `state` for this device.
    #[error("the sign-in is unknown, expired, or was started by another device")]
    #[problem(status = 400, title = "Sign-in not recognised")]
    UnknownSignIn,

    /// The identity provider refused the code, or its ID token failed a
    /// check.
    #[error("the identity provider did not confirm the sign-in")]
    #[problem(status = 400, title = "Sign-in rejected")]
    Rejected,

    /// The refresh token is not live, or the session has ended: sign in
    /// again.
    #[error("the session has ended; sign in again")]
    #[problem(status = 400, title = "Session ended")]
    SessionEnded,

    /// The caller has no session with that ID.
    #[error("no such session")]
    #[problem(status = 404, title = "Not found")]
    NoSuchSession,

    /// The identity provider could not be asked. Try again later.
    #[error("the identity provider could not be reached")]
    #[problem(status = 502, title = "Identity provider unavailable")]
    ProviderUnavailable,

    /// The server has no identity provider configured, or too many sign-ins
    /// are waiting.
    #[error("sign-in is not available on this server")]
    #[problem(status = 503, title = "Sign-in unavailable")]
    NotConfigured,

    /// The state store failed.
    #[error("the server could not complete the operation")]
    #[problem(status = 500, title = "Internal error")]
    Internal,
}

impl From<DbError> for AuthError {
    fn from(error: DbError) -> Self {
        error!("State store error during sign-in: {}", error);
        AuthError::Internal
    }
}

impl From<OidcError> for AuthError {
    fn from(error: OidcError) -> Self {
        match error {
            OidcError::BadRedirect(reason) => AuthError::BadRequest(reason),
            OidcError::UnknownSignIn => AuthError::UnknownSignIn,
            // Only starting a sign-in reports a busy client, and
            // `SignInError` answers it with a 429 before it gets here.
            OidcError::Busy | OidcError::ClientBusy => AuthError::NotConfigured,
            OidcError::Rejected(reason) => {
                warn!("Sign-in rejected: {}", reason);
                AuthError::Rejected
            }
            OidcError::Unavailable(e) => {
                warn!("Identity provider unavailable: {}", e);
                AuthError::ProviderUnavailable
            }
        }
    }
}

/// Why starting a sign-in did not succeed: as any auth operation, or
/// because the client has too many sign-ins waiting, which no other
/// operation answers.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum SignInError {
    #[error(transparent)]
    Auth(#[from] AuthError),

    /// This client has too many sign-ins waiting to be completed. Complete
    /// one, or wait for them to expire.
    #[error("too many sign-ins from this client are waiting to be completed")]
    #[problem(status = 429, title = "Too many sign-ins")]
    TooManySignIns,
}

impl From<OidcError> for SignInError {
    fn from(error: OidcError) -> Self {
        match error {
            OidcError::ClientBusy => SignInError::TooManySignIns,
            other => SignInError::Auth(other.into()),
        }
    }
}

/// What starting a sign-in takes.
#[derive(Debug, Schema, Deserialize)]
pub struct SignInRequest {
    /// The device's loopback listener, which the browser is sent back to:
    /// `http://127.0.0.1:PORT/PATH` or `http://[::1]:PORT/PATH`.
    pub redirect_uri: String,
    /// A secret the device made up and keeps: 43 to 128 characters of
    /// `A-Z`, `a-z`, `0-9`, `-`, `.`, `_` and `~`. Completing the sign-in and
    /// every refresh need it.
    pub device_secret: String,
}

/// A started sign-in.
#[derive(Debug, Schema, Serialize)]
pub struct SignInStarted {
    /// Open this in the system browser.
    pub authorization_url: String,
    /// The `state` the redirect will carry back, to check it against.
    pub state: String,
    /// Seconds left to complete the sign-in.
    pub expires_in: i64,
}

/// What completing a sign-in takes: what the browser brought back to the
/// redirect URI, and the device's secret.
#[derive(Debug, Schema, Deserialize)]
pub struct CompleteSignIn {
    /// The `state` parameter of the redirect
    pub state: String,
    /// The `code` parameter of the redirect
    pub code: String,
    /// The secret the sign-in was started with
    pub device_secret: String,
    /// What the user calls this device, shown in their session list: 1 to
    /// 64 characters.
    pub device_name: String,
}

/// What a refresh takes.
#[derive(Debug, Schema, Deserialize)]
pub struct RefreshRequest {
    /// The session's current refresh token
    pub refresh_token: String,
    /// The secret the session was started with
    pub device_secret: String,
}

/// The tokens of a session (RFC 6749 section 5.1's names).
#[derive(Debug, Schema, Serialize)]
pub struct Tokens {
    /// Present as `Authorization: Bearer` on every request.
    pub access_token: String,
    /// Always `Bearer`.
    pub token_type: String,
    /// Seconds until the access token expires.
    pub expires_in: i64,
    /// Trade for new tokens at `/auth/refresh`; replaced by each refresh.
    pub refresh_token: String,
    /// The session's ID
    pub session_id: i64,
    /// Seconds until the session ends, however often it refreshes.
    pub session_expires_in: i64,
}

impl Tokens {
    fn new(issued: Issued, now: i64) -> Self {
        Self {
            access_token: issued.access_token,
            token_type: "Bearer".to_string(),
            expires_in: (issued.access_expires_at - now).max(0),
            refresh_token: issued.refresh_token,
            session_id: issued.session_id,
            session_expires_in: (issued.session_expires_at - now).max(0),
        }
    }
}

/// The signed-in user.
#[derive(Debug, Schema, Serialize)]
pub struct Me {
    /// The user's ID
    pub id: i64,
    /// The username the identity provider last asserted
    pub username: String,
    /// The identity provider groups the user was last confirmed in
    pub groups: Vec<String>,
    /// Whether the user is in the administrators' group
    pub admin: bool,
    /// The session this request came through
    pub session_id: i64,
}

/// A session of the signed-in user.
#[derive(Debug, Schema, Serialize)]
pub struct SessionInfo {
    /// The session's ID
    pub id: i64,
    /// What the device was named at sign-in
    pub device_name: String,
    /// When the session started, in seconds since the Unix epoch
    pub created_at: i64,
    /// When the session was last used, to the minute
    pub last_seen_at: i64,
    /// When the session ends, however often it refreshes
    pub expires_at: i64,
    /// Whether this request came through it
    pub current: bool,
}

/// The signed-in user's sessions.
#[derive(Debug, Schema, Serialize)]
pub struct Sessions {
    /// Newest first
    pub sessions: Vec<SessionInfo>,
}

/// What `/auth/sessions/{id}` captures.
#[derive(Schema, PathParams)]
pub struct SessionPath {
    /// The session's ID
    pub id: i64,
}

/// Starts a sign-in through the identity provider.
///
/// Open the returned URL in the system browser. The provider redirects back
/// to `redirect_uri` with `code` and `state`; complete the sign-in with them.
/// One client address may have only a few sign-ins waiting at once.
#[kynos::post("/auth/sign-in")]
pub async fn start_sign_in(
    Inject(auth): Inject<AuthService>,
    forwarded: kynos::http::forwarded::Forwarded,
    Json(request): Json<SignInRequest>,
) -> Result<Json<SignInStarted>, SignInError> {
    let started = auth.start_sign_in(&request, forwarded.client()).await?;
    Ok(Json(SignInStarted {
        authorization_url: started.authorization_url,
        state: started.state,
        expires_in: started.expires_in,
    }))
}

/// Completes a sign-in, starting a session for the device.
///
/// The user is created on their first sign-in.
#[kynos::post("/auth/sign-in/complete")]
pub async fn complete_sign_in(
    Inject(auth): Inject<AuthService>,
    Json(request): Json<CompleteSignIn>,
) -> Result<Json<Tokens>, AuthError> {
    let issued = auth.complete_sign_in(&request).await?;
    Ok(Json(Tokens::new(issued, auth.now())))
}

/// Trades a refresh token for new tokens.
///
/// Both tokens are replaced. Presenting a replaced refresh token, or the
/// current one with another device secret, ends the session.
#[kynos::post("/auth/refresh")]
pub async fn refresh(
    Inject(auth): Inject<AuthService>,
    Json(request): Json<RefreshRequest>,
) -> Result<Json<Tokens>, AuthError> {
    let issued = auth.refresh(&request).await?;
    Ok(Json(Tokens::new(issued, auth.now())))
}

/// Ends the session this request comes through.
#[kynos::post("/auth/sign-out")]
pub async fn sign_out(
    Auth(caller): Auth<AccessToken>,
    Inject(auth): Inject<AuthService>,
) -> Result<NoContent, AuthError> {
    auth.revoke(&caller, caller.session_id)?;
    Ok(NoContent)
}

/// Describes the signed-in user.
#[kynos::get("/auth/me")]
pub async fn me(Auth(caller): Auth<AccessToken>) -> Json<Me> {
    Json(Me {
        id: caller.user.id,
        username: caller.user.username,
        groups: caller.user.groups,
        admin: caller.user.admin,
        session_id: caller.session_id,
    })
}

/// Lists the signed-in user's sessions.
#[kynos::get("/auth/sessions")]
pub async fn list_sessions(
    Auth(caller): Auth<AccessToken>,
    Inject(auth): Inject<AuthService>,
) -> Result<Json<Sessions>, AuthError> {
    let sessions = auth
        .sessions(&caller)?
        .into_iter()
        .map(|s| SessionInfo {
            current: s.id == caller.session_id,
            id: s.id,
            device_name: s.device_name,
            created_at: s.created_at,
            last_seen_at: s.last_seen_at,
            expires_at: s.expires_at,
        })
        .collect();
    Ok(Json(Sessions { sessions }))
}

/// Ends one of the signed-in user's sessions.
#[kynos::delete("/auth/sessions/{id}")]
pub async fn revoke_session(
    Auth(caller): Auth<AccessToken>,
    Inject(auth): Inject<AuthService>,
    Path(path): Path<SessionPath>,
) -> Result<NoContent, AuthError> {
    auth.revoke(&caller, path.id)?;
    Ok(NoContent)
}

#[cfg(test)]
pub mod testing {
    //! An auth service over a temporary store, for tests that need a
    //! signed-in caller.

    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;

    /// A clock tests move by hand.
    #[derive(Clone, Default)]
    pub struct ManualClock(Arc<AtomicI64>);

    impl ManualClock {
        pub fn set(&self, now: i64) {
            self.0.store(now, Ordering::SeqCst);
        }
        pub fn advance(&self, by: i64) {
            self.0.fetch_add(by, Ordering::SeqCst);
        }
    }

    /// A service over a new temporary store, signing in through `oidc`.
    pub fn service(oidc: Option<Oidc>, clock: Option<ManualClock>) -> AuthService {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join(crate::db::FILE_NAME)).unwrap());
        let clock: Clock = match clock {
            Some(clock) => Arc::new(move || clock.0.load(Ordering::SeqCst)),
            None => Arc::new(system_clock),
        };
        AuthService(Arc::new(Inner {
            store,
            oidc,
            lifetimes: Lifetimes::from(&SessionsConfig::default()),
            admin_group: Some("admins".to_string()),
            clock,
            _dir: Some(dir),
        }))
    }

    impl AuthService {
        /// Sign `username` in as if the provider had confirmed them, and
        /// return the access token.
        pub fn sign_in_as(&self, username: &str, groups: &[&str]) -> String {
            let now = self.now();
            let lifetimes = self.0.lifetimes;
            self.0
                .store
                .transaction(|tx| {
                    let user_id = user::record(
                        tx,
                        &user::Asserted {
                            iss: "https://idp.test".to_string(),
                            sub: format!("sub-{username}"),
                            username: username.to_string(),
                            groups: groups.iter().map(|g| g.to_string()).collect(),
                        },
                        now,
                    )?;
                    session::create(
                        tx,
                        &NewSession {
                            user_id,
                            device_hash: session::hash(oidc::tests::DEVICE),
                            device_name: "test",
                            idp_refresh_token: None,
                        },
                        now,
                        lifetimes,
                    )
                })
                .unwrap()
                .access_token
        }
    }
}

#[cfg(test)]
mod tests {
    use kynos::http::StatusCode;
    use kynos::test::TestClient;
    use serde_json::json;

    use super::oidc::tests::{DEVICE, FakeIdp, REDIRECT, claims};
    use super::testing::{ManualClock, service};
    use super::*;

    fn client(auth: AuthService) -> TestClient<crate::App> {
        let app = crate::App::new(
            &std::collections::HashMap::new(),
            crate::metrics::MetricsHandle::detached(),
            auth,
        );
        let router = crate::router(&crate::middleware::MiddlewareConfig::default(), 1024).unwrap();
        TestClient::new(router.build(app).unwrap())
    }

    /// Sign in through the fake provider, as a device does, returning the
    /// token response.
    async fn sign_in(client: &TestClient<crate::App>, idp: &FakeIdp) -> serde_json::Value {
        let started = client
            .post("/auth/sign-in")
            .json(&json!({"redirect_uri": REDIRECT, "device_secret": DEVICE}))
            .send()
            .await;
        started.assert_status(StatusCode::OK);
        let url: String = started.json_at("/authorization_url");
        let (code, state) = idp.authorize(&url);
        let tokens = client
            .post("/auth/sign-in/complete")
            .json(&json!({
                "state": state, "code": code, "device_secret": DEVICE, "device_name": "laptop",
            }))
            .send()
            .await;
        tokens.assert_status(StatusCode::OK);
        tokens.assert_header("cache-control", "no-store");
        tokens.json()
    }

    async fn fixture() -> (FakeIdp, ManualClock, TestClient<crate::App>) {
        let idp = FakeIdp::start().await;
        let clock = ManualClock::default();
        clock.set(system_clock());
        let auth = service(Some(Oidc::new(&idp.config()).unwrap()), Some(clock.clone()));
        (idp, clock, client(auth))
    }

    #[tokio::test]
    async fn test_sign_in_issues_tokens_that_identify_the_user() {
        let (idp, _clock, client) = fixture().await;
        let tokens = sign_in(&client, &idp).await;
        assert_eq!(tokens["token_type"], "Bearer");
        assert_eq!(tokens["expires_in"], 600);
        let access = tokens["access_token"].as_str().unwrap();

        let me = client.get("/auth/me").bearer(access).send().await;
        me.assert_status(StatusCode::OK);
        assert_eq!(me.json_at::<String>("/username"), "alice");
        assert_eq!(me.json_at::<Vec<String>>("/groups"), ["admins", "staff"]);
        assert!(me.json_at::<bool>("/admin"));

        // The same subject signing in again is the same user.
        let again = sign_in(&client, &idp).await;
        let me_again = client
            .get("/auth/me")
            .bearer(again["access_token"].as_str().unwrap())
            .send()
            .await;
        assert_eq!(me_again.json_at::<i64>("/id"), me.json_at::<i64>("/id"));
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_signed_in_operations_refuse_a_missing_or_unknown_token() {
        let (_idp, _clock, client) = fixture().await;
        client
            .get("/auth/me")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client
            .get("/auth/me")
            .bearer("stratus_at_forged")
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_bad_sign_in_requests_are_refused() {
        let (_idp, _clock, client) = fixture().await;
        client
            .post("/auth/sign-in")
            .json(&json!({"redirect_uri": "https://evil.example/cb", "device_secret": DEVICE}))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client
            .post("/auth/sign-in")
            .json(&json!({"redirect_uri": REDIRECT, "device_secret": "short"}))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client
            .post("/auth/sign-in/complete")
            .json(&json!({
                "state": "unknown", "code": "c", "device_secret": DEVICE, "device_name": "d",
            }))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_sign_in_without_a_provider_is_unavailable() {
        let client = client(service(None, None));
        client
            .post("/auth/sign-in")
            .json(&json!({"redirect_uri": REDIRECT, "device_secret": DEVICE}))
            .send()
            .await
            .assert_status(StatusCode::SERVICE_UNAVAILABLE);
        client.assert_conformance();
    }

    /// A client with too many sign-ins waiting is told so with a 429, not
    /// the 503 the total cap answers.
    #[tokio::test]
    async fn test_a_client_with_too_many_waiting_sign_ins_is_refused() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap().with_pending_caps(100, 1);
        let client = client(service(Some(oidc), None));
        let start = || {
            client
                .post("/auth/sign-in")
                .json(&json!({"redirect_uri": REDIRECT, "device_secret": DEVICE}))
                .send()
        };
        start().await.assert_status(StatusCode::OK);
        let refused = start().await;
        refused.assert_status(StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refused.json_at::<String>("/title"), "Too many sign-ins");
        client.assert_conformance();
    }

    /// Only starting a sign-in documents the per-client 429; every other
    /// operation's 429 is the rate limit alone.
    #[test]
    fn test_only_starting_a_sign_in_documents_too_many_sign_ins() {
        let router = crate::router(&crate::middleware::MiddlewareConfig::default(), 1024).unwrap();
        let document: serde_json::Value =
            serde_json::from_str(&router.openapi().unwrap().to_canonical_json().unwrap()).unwrap();
        let mut documenting = Vec::new();
        for item in document["paths"].as_object().unwrap().values() {
            for operation in item.as_object().unwrap().values() {
                let Some(mut response) = operation.pointer("/responses/429") else {
                    continue;
                };
                if let Some(reference) = response.get("$ref") {
                    let name = reference.as_str().unwrap().rsplit('/').next().unwrap();
                    response = &document["components"]["responses"][name];
                }
                let description = response["description"].as_str().unwrap();
                if description.contains("Too many sign-ins") {
                    documenting.push(operation["operationId"].as_str().unwrap().to_string());
                }
            }
        }
        assert_eq!(documenting, ["start_sign_in"]);
    }

    #[tokio::test]
    async fn test_a_provider_rejection_is_refused() {
        let (idp, _clock, client) = fixture().await;
        idp.id_tokens(|iss, _| claims(iss, "subject-1", Some("wrong-nonce")));
        let started = client
            .post("/auth/sign-in")
            .json(&json!({"redirect_uri": REDIRECT, "device_secret": DEVICE}))
            .send()
            .await;
        let (code, state) = idp.authorize(&started.json_at::<String>("/authorization_url"));
        client
            .post("/auth/sign-in/complete")
            .json(&json!({
                "state": state, "code": code, "device_secret": DEVICE, "device_name": "d",
            }))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_access_tokens_expire_and_refresh_replaces_them() {
        let (idp, clock, client) = fixture().await;
        let tokens = sign_in(&client, &idp).await;
        let access = tokens["access_token"].as_str().unwrap().to_string();
        let refresh_token = tokens["refresh_token"].as_str().unwrap().to_string();

        clock.advance(600);
        client
            .get("/auth/me")
            .bearer(&access)
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);

        let refreshed = client
            .post("/auth/refresh")
            .json(&json!({"refresh_token": refresh_token, "device_secret": DEVICE}))
            .send()
            .await;
        refreshed.assert_status(StatusCode::OK);
        let new_access: String = refreshed.json_at("/access_token");
        client
            .get("/auth/me")
            .bearer(&new_access)
            .send()
            .await
            .assert_status(StatusCode::OK);
        // Within identity_max_age, the provider was not asked again.
        let grants = idp
            .state
            .lock()
            .unwrap()
            .token_requests
            .iter()
            .filter(|r| r["grant_type"] == "refresh_token")
            .count();
        assert_eq!(grants, 0);

        // The replaced refresh token ends the session.
        client
            .post("/auth/refresh")
            .json(&json!({"refresh_token": refresh_token, "device_secret": DEVICE}))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client
            .get("/auth/me")
            .bearer(&new_access)
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client.assert_conformance();
    }

    /// A user removed from a group at the provider loses it at the first
    /// refresh after identity_max_age.
    #[tokio::test]
    async fn test_a_removed_group_is_dropped_when_the_identity_is_confirmed_again() {
        let (idp, clock, client) = fixture().await;
        let tokens = sign_in(&client, &idp).await;
        idp.id_tokens(|iss, nonce| {
            let mut c = claims(iss, "subject-1", nonce);
            c["groups"] = json!(["staff"]);
            c
        });

        clock.advance(3_600);
        let refreshed = client
            .post("/auth/refresh")
            .json(&json!({"refresh_token": tokens["refresh_token"], "device_secret": DEVICE}))
            .send()
            .await;
        refreshed.assert_status(StatusCode::OK);
        let me = client
            .get("/auth/me")
            .bearer(&refreshed.json_at::<String>("/access_token"))
            .send()
            .await;
        assert_eq!(me.json_at::<Vec<String>>("/groups"), ["staff"]);
        assert!(!me.json_at::<bool>("/admin"));
        let requests = idp.state.lock().unwrap().token_requests.clone();
        let last = requests.last().unwrap();
        assert_eq!(last["grant_type"], "refresh_token");
        assert_eq!(last["refresh_token"], "idp-refresh-2");
    }

    /// A user the provider no longer vouches for is signed out.
    #[tokio::test]
    async fn test_a_session_ends_when_the_provider_refuses_to_confirm() {
        let (idp, clock, client) = fixture().await;
        let tokens = sign_in(&client, &idp).await;
        idp.behaviour.lock().unwrap().refuse_refresh = true;
        clock.advance(3_600);
        client
            .post("/auth/refresh")
            .json(&json!({"refresh_token": tokens["refresh_token"], "device_secret": DEVICE}))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        // The session is gone: once the provider vouches again, the old
        // refresh token still does not work.
        idp.behaviour.lock().unwrap().refuse_refresh = false;
        client
            .post("/auth/refresh")
            .json(&json!({"refresh_token": tokens["refresh_token"], "device_secret": DEVICE}))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }

    /// Without a provider refresh token the user cannot be confirmed again,
    /// so the session ends once confirmation is due: that bounds how long a
    /// removed group keeps its access.
    #[tokio::test]
    async fn test_a_session_without_a_provider_refresh_token_ends_when_confirmation_is_due() {
        let (idp, clock, client) = fixture().await;
        idp.behaviour.lock().unwrap().issue_refresh_token = false;
        let stale = sign_in(&client, &idp).await;
        clock.advance(3_600);
        let fresh = sign_in(&client, &idp).await;
        let fresh_access = fresh["access_token"].as_str().unwrap();

        let refused = client
            .post("/auth/refresh")
            .json(&json!({"refresh_token": stale["refresh_token"], "device_secret": DEVICE}))
            .send()
            .await;
        refused.assert_status(StatusCode::BAD_REQUEST);
        assert_eq!(refused.json_at::<String>("/title"), "Session ended");
        // The provider was not asked: there was nothing to ask it with.
        let refresh_grants = idp
            .state
            .lock()
            .unwrap()
            .token_requests
            .iter()
            .filter(|r| r["grant_type"] == "refresh_token")
            .count();
        assert_eq!(refresh_grants, 0);
        // The stale session is gone; the fresh one is all that is left.
        let listed = client
            .get("/auth/sessions")
            .bearer(fresh_access)
            .send()
            .await;
        listed.assert_status(StatusCode::OK);
        let ids: Vec<i64> = listed
            .json_at::<Vec<serde_json::Value>>("/sessions")
            .iter()
            .map(|s| s["id"].as_i64().unwrap())
            .collect();
        assert_eq!(ids, [fresh["session_id"].as_i64().unwrap()]);
        client
            .post("/auth/refresh")
            .json(&json!({"refresh_token": stale["refresh_token"], "device_secret": DEVICE}))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client.assert_conformance();
    }

    /// A provider that cannot be reached when confirmation is due is not a
    /// reason to sign the user out: the refresh answers 502, the session and
    /// its refresh token stay, and a later refresh succeeds.
    #[tokio::test]
    async fn test_an_unreachable_provider_keeps_the_session_when_confirmation_is_due() {
        let (idp, clock, client) = fixture().await;
        let tokens = sign_in(&client, &idp).await;
        idp.behaviour.lock().unwrap().token_endpoint_down = true;
        clock.advance(3_600);
        let refresh = || {
            client
                .post("/auth/refresh")
                .json(&json!({"refresh_token": tokens["refresh_token"], "device_secret": DEVICE}))
                .send()
        };
        let unavailable = refresh().await;
        unavailable.assert_status(StatusCode::BAD_GATEWAY);
        assert_eq!(
            unavailable.json_at::<String>("/title"),
            "Identity provider unavailable"
        );

        idp.behaviour.lock().unwrap().token_endpoint_down = false;
        let refreshed = refresh().await;
        refreshed.assert_status(StatusCode::OK);
        assert_eq!(
            refreshed.json_at::<i64>("/session_id"),
            tokens["session_id"].as_i64().unwrap()
        );
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_refresh_with_another_device_secret_ends_the_session() {
        let (idp, _clock, client) = fixture().await;
        let tokens = sign_in(&client, &idp).await;
        client
            .post("/auth/refresh")
            .json(&json!({
                "refresh_token": tokens["refresh_token"],
                "device_secret": "another-device-secret-of-at-least-forty-three",
            }))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        client
            .post("/auth/refresh")
            .json(&json!({"refresh_token": tokens["refresh_token"], "device_secret": DEVICE}))
            .send()
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_sessions_are_listed_and_revoked() {
        let (idp, _clock, client) = fixture().await;
        let laptop = sign_in(&client, &idp).await;
        let phone = sign_in(&client, &idp).await;
        let laptop_token = laptop["access_token"].as_str().unwrap();
        let phone_token = phone["access_token"].as_str().unwrap();

        let listed = client
            .get("/auth/sessions")
            .bearer(laptop_token)
            .send()
            .await;
        listed.assert_status(StatusCode::OK);
        let sessions: Vec<serde_json::Value> = listed.json_at("/sessions");
        assert_eq!(sessions.len(), 2);
        let current: Vec<bool> = sessions
            .iter()
            .map(|s| s["current"].as_bool().unwrap())
            .collect();
        assert_eq!(current.iter().filter(|c| **c).count(), 1);

        // Revoking the phone's session from the laptop.
        client
            .delete(&format!("/auth/sessions/{}", phone["session_id"]))
            .bearer(laptop_token)
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        client
            .get("/auth/me")
            .bearer(phone_token)
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client
            .delete("/auth/sessions/999999")
            .bearer(laptop_token)
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);

        client
            .post("/auth/sign-out")
            .bearer(laptop_token)
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        client
            .get("/auth/me")
            .bearer(laptop_token)
            .send()
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
        client.assert_conformance();
    }

    /// Another user's session cannot be revoked, nor its existence learned.
    #[tokio::test]
    async fn test_another_users_session_is_not_found() {
        let auth = service(None, None);
        let alice = auth.sign_in_as("alice", &[]);
        let bob = auth.sign_in_as("bob", &[]);
        let client = client(auth.clone());
        let bob_session = client
            .get("/auth/me")
            .bearer(&bob)
            .send()
            .await
            .json_at::<i64>("/session_id");
        client
            .delete(&format!("/auth/sessions/{bob_session}"))
            .bearer(&alice)
            .send()
            .await
            .assert_status(StatusCode::NOT_FOUND);
        client
            .get("/auth/me")
            .bearer(&bob)
            .send()
            .await
            .assert_status(StatusCode::OK);
    }
}
