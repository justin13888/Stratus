//! Sign-in through OpenID Connect: the authorization code flow with PKCE,
//! `state` and `nonce`, for native apps signing in through the system browser
//! (RFC 8252).
//!
//! 1. The device asks Stratus to start a sign-in, naming its loopback
//!    redirect URI and its device secret. Stratus makes up the `state`, the
//!    `nonce` and the PKCE verifier, keeps them, and answers with the
//!    provider's authorization URL.
//! 2. The device opens that URL in the system browser. The provider signs the
//!    user in and redirects the browser to the device's loopback listener
//!    with a code and the `state`.
//! 3. The device hands the code, the `state` and its device secret to
//!    Stratus. Stratus redeems the code with its PKCE verifier and verifies
//!    the ID token: signature, issuer, audience, expiry and `nonce`.
//!
//! The PKCE verifier never leaves Stratus, and a sign-in completes only with
//! the device secret that started it, so a code intercepted on the loopback
//! redirect is useless to whoever intercepted it.
//!
//! The provider only says who the user is. Nothing it sends is kept as a
//! credential for the user's data, and nothing it sends unlocks an E2EE key.

use std::collections::HashMap;
use std::sync::Mutex;

use jsonwebtoken::{Algorithm, Validation};
use serde_json::{Map, Value};
use tracing::warn;

use super::provider::{Client, Provider, ProviderError};
use super::session::{self, Hash};
use super::user::Asserted;
use crate::config::OidcConfig;

/// How long a started sign-in waits for the device to complete it.
pub const SIGN_IN_TTL: i64 = 10 * 60;

/// The most sign-ins that may be waiting at once.
pub const MAX_PENDING: usize = 10_000;

/// The most sign-ins one client address may have waiting at once, so that
/// one caller cannot fill [`MAX_PENDING`] and lock everyone else out.
pub const MAX_PENDING_PER_CLIENT: usize = 32;

/// The most sign-ins one IPv6 /48 may have waiting at once. A /48 is what a
/// tunnel broker hands out for free, and holds 65,536 /64s, so without this
/// one caller could fill [`MAX_PENDING`] from 313 /64s of it.
pub const MAX_PENDING_PER_SITE: usize = 256;

/// How far the provider's clock may be from Stratus's, in seconds.
const LEEWAY: u64 = 60;

/// The longest subject OpenID Connect allows (Core section 2).
const MAX_SUBJECT: usize = 255;

/// The algorithms an ID token may be signed with: asymmetric ones only, so
/// neither `none` nor a key derived from the client secret is ever accepted.
const ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Why a sign-in or confirmation did not succeed.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// The redirect URI is not a loopback one.
    #[error("{0}")]
    BadRedirect(&'static str),

    /// No sign-in is waiting under that `state` for that device.
    #[error("the sign-in is unknown, expired, or was started by another device")]
    UnknownSignIn,

    /// Too many sign-ins are waiting.
    #[error("too many sign-ins are in progress")]
    Busy,

    /// Too many sign-ins started from this client's address are waiting.
    #[error("too many sign-ins from this client are in progress")]
    ClientBusy,

    /// The provider refused, or what it sent does not prove who the user is.
    #[error("the identity provider did not confirm the user: {0}")]
    Rejected(String),

    /// The provider could not be asked.
    #[error(transparent)]
    Unavailable(ProviderError),
}

impl From<ProviderError> for OidcError {
    fn from(error: ProviderError) -> Self {
        match error {
            ProviderError::Refused(reason) => OidcError::Rejected(reason),
            other => OidcError::Unavailable(other),
        }
    }
}

/// A sign-in waiting for the device to complete it.
struct Pending {
    nonce: String,
    verifier: String,
    redirect_uri: String,
    device_hash: Hash,
    expires_at: i64,
    /// Where the sign-in was started from, counted against
    /// [`MAX_PENDING_PER_CLIENT`] and [`MAX_PENDING_PER_SITE`].
    client: ClientKey,
}

/// The address a sign-in is counted under: an IPv4 address, or the /64 an
/// IPv6 address is in, since one host is commonly handed a whole /64.
/// Requests that resolve to no address share one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientKey(Option<std::net::IpAddr>);

impl ClientKey {
    /// The key of a request from `address`, as the router resolved it.
    pub fn of(address: Option<std::net::IpAddr>) -> Self {
        Self(address.map(|address| mask_v6(address.to_canonical(), 64)))
    }

    /// The wider key this one is also counted under: the /48 of an IPv6
    /// key, and the key itself otherwise.
    fn site(self) -> Self {
        Self(self.0.map(|address| mask_v6(address, 48)))
    }
}

/// `address` with all but its first `bits` bits cleared, if it is IPv6.
fn mask_v6(address: std::net::IpAddr, bits: u32) -> std::net::IpAddr {
    use std::net::{IpAddr, Ipv6Addr};
    match address {
        IpAddr::V6(v6) => {
            let prefix = u128::from(v6) & !(u128::MAX >> bits);
            IpAddr::V6(Ipv6Addr::from(prefix))
        }
        v4 => v4,
    }
}

/// A started sign-in, as the device needs it.
#[derive(Debug)]
pub struct Started {
    pub authorization_url: String,
    pub state: String,
    pub expires_in: i64,
}

/// What the provider confirmed.
#[derive(Debug)]
pub struct Confirmed {
    pub user: Asserted,
    /// The provider's refresh token, for confirming the user again.
    pub refresh_token: Option<String>,
}

/// The configured OpenID Connect client.
pub struct Oidc {
    provider: Provider,
    client_id: String,
    client_secret: Option<String>,
    scope: String,
    username_claim: String,
    groups_claim: String,
    pending: Mutex<HashMap<String, Pending>>,
    /// [`MAX_PENDING`], [`MAX_PENDING_PER_CLIENT`] and
    /// [`MAX_PENDING_PER_SITE`], lowered by tests.
    max_pending: usize,
    max_pending_per_client: usize,
    max_pending_per_site: usize,
}

impl Oidc {
    /// The client `config` describes. Reads the client secret file.
    pub fn new(config: &OidcConfig) -> eyre::Result<Self> {
        let client_secret = match &config.client_secret_file {
            Some(file) => {
                let secret = std::fs::read_to_string(file)
                    .map_err(|e| eyre::eyre!("Failed to read {file:?}: {e}"))?;
                Some(secret.trim().to_string())
            }
            None => None,
        };
        let mut scopes = vec!["openid"];
        scopes.extend(
            config
                .scopes
                .iter()
                .map(String::as_str)
                .filter(|s| *s != "openid"),
        );
        Ok(Self {
            provider: Provider::new(&config.issuer)?,
            client_id: config.client_id.clone(),
            client_secret,
            scope: scopes.join(" "),
            username_claim: config.username_claim.clone(),
            groups_claim: config.groups_claim.clone(),
            pending: Mutex::new(HashMap::new()),
            max_pending: MAX_PENDING,
            max_pending_per_client: MAX_PENDING_PER_CLIENT,
            max_pending_per_site: MAX_PENDING_PER_SITE,
        })
    }

    /// Lower the caps on waiting sign-ins, so a test can reach them.
    #[cfg(test)]
    pub fn with_pending_caps(mut self, total: usize, per_client: usize) -> Self {
        self.max_pending = total;
        self.max_pending_per_client = per_client;
        self
    }

    /// Lower the cap on waiting sign-ins per IPv6 /48, so a test can reach it.
    #[cfg(test)]
    pub fn with_pending_site_cap(mut self, per_site: usize) -> Self {
        self.max_pending_per_site = per_site;
        self
    }

    fn client(&self) -> Client<'_> {
        Client {
            id: &self.client_id,
            secret: self.client_secret.as_deref(),
        }
    }

    /// Start a sign-in for the device holding the secret hashed as
    /// `device_hash`, which will receive the code at `redirect_uri`, on a
    /// request from `client`.
    pub async fn start(
        &self,
        redirect_uri: &str,
        device_hash: Hash,
        client: ClientKey,
        now: i64,
    ) -> Result<Started, OidcError> {
        check_loopback(redirect_uri)?;
        let discovery = self.provider.discovery().await?;
        let state = session::random_secret();
        let nonce = session::random_secret();
        let verifier = session::random_secret();

        let mut url = url::Url::parse(&discovery.authorization_endpoint).map_err(|e| {
            OidcError::Unavailable(ProviderError::Protocol(format!(
                "the authorization endpoint is not a URL: {e}"
            )))
        })?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", &self.scope)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &session::pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256");

        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.retain(|_, p| p.expires_at > now);
        if pending.values().filter(|p| p.client == client).count() >= self.max_pending_per_client {
            return Err(OidcError::ClientBusy);
        }
        let site = client.site();
        if pending.values().filter(|p| p.client.site() == site).count() >= self.max_pending_per_site
        {
            return Err(OidcError::ClientBusy);
        }
        if pending.len() >= self.max_pending {
            return Err(OidcError::Busy);
        }
        pending.insert(
            state.clone(),
            Pending {
                nonce,
                verifier,
                redirect_uri: redirect_uri.to_string(),
                device_hash,
                expires_at: now + SIGN_IN_TTL,
                client,
            },
        );
        Ok(Started {
            authorization_url: url.into(),
            state,
            expires_in: SIGN_IN_TTL,
        })
    }

    /// Complete the sign-in started under `state`, redeeming `code`. Only the
    /// device that started it, holding the secret hashed as `device_hash`,
    /// can. A sign-in is completed at most once, whatever the outcome.
    pub async fn complete(
        &self,
        state: &str,
        code: &str,
        device_hash: Hash,
        now: i64,
    ) -> Result<Confirmed, OidcError> {
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(state)
            .ok_or(OidcError::UnknownSignIn)?;
        if pending.expires_at <= now
            || !kynos::security::constant_time_eq(&pending.device_hash, &device_hash)
        {
            return Err(OidcError::UnknownSignIn);
        }
        let token = self
            .provider
            .token(
                &self.client(),
                &[
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", &pending.redirect_uri),
                    ("code_verifier", &pending.verifier),
                ],
            )
            .await?;
        let id_token = token
            .id_token
            .ok_or_else(|| OidcError::Rejected("the token response has no ID token".into()))?;
        let claims = self.verify(&id_token, Some(&pending.nonce)).await?;
        Ok(Confirmed {
            user: self.asserted(&claims)?,
            refresh_token: token.refresh_token,
        })
    }

    /// Ask the provider again who the user `iss`/`sub` is and which groups
    /// they are in, with the provider refresh token from their sign-in.
    pub async fn reconfirm(
        &self,
        refresh_token: &str,
        iss: &str,
        sub: &str,
    ) -> Result<Confirmed, OidcError> {
        if iss != self.provider.issuer() {
            return Err(OidcError::Rejected(
                "the user signed in through another issuer".into(),
            ));
        }
        let token = self
            .provider
            .token(
                &self.client(),
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh_token),
                ],
            )
            .await?;
        // OpenID Connect Core section 12.2: a refreshed ID token, when sent,
        // names the same subject; it carries no nonce to check. Without one,
        // the userinfo endpoint answers for the new access token.
        let claims = match &token.id_token {
            Some(id_token) => self.verify(id_token, None).await?,
            None => self.provider.userinfo(&token.access_token).await?,
        };
        let user = self.asserted(&claims)?;
        if user.sub != sub {
            return Err(OidcError::Rejected(
                "the provider answered for another subject".into(),
            ));
        }
        Ok(Confirmed {
            user,
            refresh_token: token
                .refresh_token
                .or_else(|| Some(refresh_token.to_string())),
        })
    }

    /// The claims of `id_token`, once its signature, issuer, audience,
    /// authorized party, expiry and, where expected, nonce are checked.
    async fn verify(
        &self,
        id_token: &str,
        nonce: Option<&str>,
    ) -> Result<Map<String, Value>, OidcError> {
        let reject = |reason: String| OidcError::Rejected(reason);
        let header = jsonwebtoken::decode_header(id_token)
            .map_err(|e| reject(format!("the ID token is malformed: {e}")))?;
        if !ALGORITHMS.contains(&header.alg) {
            return Err(reject(format!(
                "the ID token is signed with {:?}",
                header.alg
            )));
        }
        let key = self
            .provider
            .key(header.kid.as_deref(), header.alg)
            .await
            .map_err(|e| match e {
                ProviderError::Protocol(reason) => reject(reason),
                other => OidcError::Unavailable(other),
            })?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.set_issuer(&[self.provider.issuer()]);
        validation.set_audience(&[&self.client_id]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "aud", "sub"]);
        validation.leeway = LEEWAY;
        let claims = jsonwebtoken::decode::<Map<String, Value>>(id_token, &key, &validation)
            .map_err(|e| reject(format!("the ID token is not valid: {e}")))?
            .claims;

        // Core section 3.1.3.7: with several audiences the authorized party
        // must be named, and wherever it is named it must be this client.
        let several_audiences = claims
            .get("aud")
            .and_then(Value::as_array)
            .is_some_and(|aud| aud.len() > 1);
        match claims.get("azp") {
            Some(azp) if azp.as_str() != Some(self.client_id.as_str()) => {
                return Err(reject("the ID token was issued to another client".into()));
            }
            None if several_audiences => {
                return Err(reject("the ID token names no authorized party".into()));
            }
            _ => {}
        }
        if let Some(expected) = nonce {
            let matches = claims
                .get("nonce")
                .and_then(Value::as_str)
                .is_some_and(|got| {
                    kynos::security::constant_time_eq(got.as_bytes(), expected.as_bytes())
                });
            if !matches {
                return Err(reject("the ID token's nonce does not match".into()));
            }
        }
        Ok(claims)
    }

    /// Who `claims` say the user is.
    fn asserted(&self, claims: &Map<String, Value>) -> Result<Asserted, OidcError> {
        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|sub| !sub.is_empty() && sub.len() <= MAX_SUBJECT)
            .ok_or_else(|| OidcError::Rejected("the subject is missing or invalid".into()))?;
        let username = match claims.get(&self.username_claim).and_then(Value::as_str) {
            Some(username) if !username.is_empty() => username.to_string(),
            _ => {
                warn!(
                    "Claim {:?} is missing for subject {:?}; using the subject as the username",
                    self.username_claim, sub
                );
                sub.to_string()
            }
        };
        let mut groups: Vec<String> = match claims.get(&self.groups_claim) {
            Some(Value::Array(values)) => values
                .iter()
                .filter_map(Value::as_str)
                .filter(|g| !g.is_empty())
                .map(String::from)
                .collect(),
            Some(Value::String(group)) if !group.is_empty() => vec![group.clone()],
            _ => Vec::new(),
        };
        groups.sort();
        groups.dedup();
        Ok(Asserted {
            iss: self.provider.issuer().to_string(),
            sub: sub.to_string(),
            username,
            groups,
        })
    }
}

/// Refuse a redirect URI that is not a loopback one: `http`, an IP loopback
/// literal, and an explicit port (RFC 8252 sections 7.3 and 8.3; `localhost`
/// is refused, as section 8.3 recommends).
fn check_loopback(redirect_uri: &str) -> Result<(), OidcError> {
    const REASON: &str =
        "redirect_uri must be http://127.0.0.1:PORT/... or http://[::1]:PORT/..., with no fragment";
    let url = url::Url::parse(redirect_uri).map_err(|_| OidcError::BadRedirect(REASON))?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    let valid = url.scheme() == "http"
        && loopback
        && url.port().is_some()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    if valid {
        Ok(())
    } else {
        Err(OidcError::BadRedirect(REASON))
    }
}

#[cfg(test)]
pub mod tests {
    //! A fake identity provider, served over plain HTTP on a loopback port,
    //! and the flow's tests against it.

    use std::sync::Arc;

    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    pub const CLIENT_ID: &str = "stratus";
    pub const DEVICE: &str = "a-device-secret-of-at-least-forty-three-characters";
    pub const REDIRECT: &str = "http://127.0.0.1:49152/callback";

    /// The client address of a sign-in no test counts.
    const ANYWHERE: ClientKey = ClientKey(None);

    /// A signing key the fake provider publishes under `kid`.
    pub struct SigningKey {
        pub kid: String,
        encoding: EncodingKey,
        jwk: Value,
    }

    impl SigningKey {
        pub fn generate(kid: &str) -> Self {
            use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &aws_lc_rs::rand::SystemRandom::new(),
            )
            .unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
            // An uncompressed P-256 point: 0x04, then x, then y.
            let raw = pair.public_key().as_ref();
            let (x, y) = raw[1..].split_at(32);
            let b64 = |bytes: &[u8]| {
                use base64::Engine as _;
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
            };
            Self {
                kid: kid.to_string(),
                encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
                jwk: json!({
                    "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                    "kid": kid, "x": b64(x), "y": b64(y),
                }),
            }
        }

        pub fn sign(&self, claims: &Value) -> String {
            let mut header = Header::new(Algorithm::ES256);
            header.kid = Some(self.kid.clone());
            jsonwebtoken::encode(&header, claims, &self.encoding).unwrap()
        }
    }

    /// Makes the ID token the token endpoint returns.
    pub type MakeIdToken = Box<dyn Fn(&IdpState, Option<&str>) -> Option<String> + Send>;

    /// Makes an ID token's claims, or the whole token, from the issuer and
    /// the nonce.
    pub type MakeClaims = Box<dyn Fn(&str, Option<&str>) -> Value + Send>;

    /// What the fake provider does, changeable while it runs.
    pub struct Behaviour {
        pub keys: Vec<SigningKey>,
        /// The ID token the token endpoint returns, given the nonce of the
        /// authorization request it redeems (none on a refresh).
        pub id_token: MakeIdToken,
        /// Whether the token endpoint refuses refresh tokens.
        pub refuse_refresh: bool,
        /// Whether the token endpoint issues a refresh token.
        pub issue_refresh_token: bool,
        /// Whether the token endpoint fails as a provider that is down does,
        /// with a 503 and no OAuth error.
        pub token_endpoint_down: bool,
        /// The client secret the token endpoint requires, by
        /// `client_secret_basic` or `client_secret_post`. Without one the
        /// client is public and names itself by `client_id` in the form.
        pub client_secret: Option<String>,
        /// The discovery document's `token_endpoint_auth_methods_supported`.
        pub auth_methods: Option<Vec<String>>,
        /// Claims userinfo answers with.
        pub userinfo: Value,
    }

    /// The fake provider's view of the requests it has seen.
    #[derive(Default)]
    pub struct IdpState {
        /// `code` to the nonce, PKCE challenge and redirect URI of the
        /// authorization request that issued it.
        pub codes: HashMap<String, (String, String, String)>,
        pub token_requests: Vec<HashMap<String, String>>,
        /// The `Authorization` header of each token request, in order.
        pub token_authorizations: Vec<Option<String>>,
        pub jwks_fetches: usize,
    }

    /// A fake provider on a loopback port.
    pub struct FakeIdp {
        pub issuer: String,
        pub behaviour: Arc<Mutex<Behaviour>>,
        pub state: Arc<Mutex<IdpState>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for FakeIdp {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Claims a well-behaved provider puts in an ID token.
    pub fn claims(issuer: &str, sub: &str, nonce: Option<&str>) -> Value {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({
            "iss": issuer, "sub": sub, "aud": CLIENT_ID, "iat": now, "exp": now + 300,
            "preferred_username": "alice", "groups": ["staff", "admins"],
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        claims
    }

    impl FakeIdp {
        pub async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let issuer = format!("http://{}", listener.local_addr().unwrap());
            let key = SigningKey::generate("k1");
            let behaviour = Arc::new(Mutex::new(Behaviour {
                keys: vec![key],
                id_token: Box::new({
                    let issuer = issuer.clone();
                    move |idp: &IdpState, nonce: Option<&str>| {
                        let _ = idp;
                        Some(claims(&issuer, "subject-1", nonce).to_string())
                    }
                }),
                refuse_refresh: false,
                issue_refresh_token: true,
                token_endpoint_down: false,
                client_secret: None,
                auth_methods: None,
                userinfo: json!({"sub": "subject-1", "preferred_username": "alice", "groups": ["staff"]}),
            }));
            let state = Arc::new(Mutex::new(IdpState::default()));
            let task = {
                let issuer = issuer.clone();
                let behaviour = behaviour.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    loop {
                        let Ok((stream, _)) = listener.accept().await else {
                            return;
                        };
                        let (issuer, behaviour, state) =
                            (issuer.clone(), behaviour.clone(), state.clone());
                        tokio::spawn(serve(stream, issuer, behaviour, state));
                    }
                })
            };
            Self {
                issuer,
                behaviour,
                state,
                task,
            }
        }

        pub fn config(&self) -> OidcConfig {
            OidcConfig {
                issuer: self.issuer.clone(),
                client_id: CLIENT_ID.to_string(),
                client_secret_file: None,
                scopes: vec!["openid".into(), "profile".into()],
                username_claim: "preferred_username".into(),
                groups_claim: "groups".into(),
                admin_group: Some("admins".into()),
            }
        }

        /// Make the ID tokens the token endpoint returns those of `make`,
        /// which is given the nonce and returns the claims to sign with the
        /// first key, or the whole token when it returns a string.
        pub fn id_tokens(&self, make: impl Fn(&str, Option<&str>) -> Value + Send + 'static) {
            let issuer = self.issuer.clone();
            self.behaviour.lock().unwrap().id_token =
                Box::new(move |_, nonce| match make(&issuer, nonce) {
                    Value::String(token) => Some(token),
                    Value::Null => None,
                    claims => Some(claims.to_string()),
                });
        }

        /// Act as the browser: follow `authorization_url` to the provider,
        /// which approves at once and returns the code for the redirect.
        pub fn authorize(&self, authorization_url: &str) -> (String, String) {
            let url = url::Url::parse(authorization_url).unwrap();
            let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
            let code = session::random_secret();
            self.state.lock().unwrap().codes.insert(
                code.clone(),
                (
                    query["nonce"].clone(),
                    query["code_challenge"].clone(),
                    query["redirect_uri"].clone(),
                ),
            );
            (code, query["state"].clone())
        }
    }

    /// Answer one HTTP/1.1 connection.
    async fn serve(
        mut stream: tokio::net::TcpStream,
        issuer: String,
        behaviour: Arc<Mutex<Behaviour>>,
        state: Arc<Mutex<IdpState>>,
    ) {
        let mut buffer = Vec::new();
        let (head, body) = loop {
            let mut chunk = [0u8; 4096];
            let Ok(n) = stream.read(&mut chunk).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buffer.extend_from_slice(&chunk[..n]);
            let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buffer[..end]).to_string();
            let length = head
                .lines()
                .find_map(|l| {
                    let (name, value) = l.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while buffer.len() < end + 4 + length {
                let Ok(n) = stream.read(&mut chunk).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                buffer.extend_from_slice(&chunk[..n]);
            }
            break (head, buffer[end + 4..end + 4 + length].to_vec());
        };
        let path = head.split(' ').nth(1).unwrap_or("").to_string();
        let authorization = head.lines().find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.trim().to_string())
        });
        let (status, response) = respond(
            &path,
            authorization.as_deref(),
            &body,
            &issuer,
            &behaviour,
            &state,
        );
        let reply = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response}",
            response.len()
        );
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    /// Whether a token request authenticates as the client `behaviour`
    /// expects: by `client_secret_basic` or `client_secret_post` when it has
    /// a secret, by `client_id` in the form when it is public.
    fn client_authenticated(
        authorization: Option<&str>,
        form: &HashMap<String, String>,
        behaviour: &Behaviour,
    ) -> bool {
        let field = |name: &str| form.get(name).map(String::as_str);
        let Some(secret) = &behaviour.client_secret else {
            return authorization.is_none() && field("client_id") == Some(CLIENT_ID);
        };
        match authorization {
            // RFC 6749 section 2.3.1: each part is form-encoded, then the
            // pair is base64-encoded.
            Some(header) => {
                use base64::Engine as _;
                let Some(encoded) = header.strip_prefix("Basic ") else {
                    return false;
                };
                let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
                    return false;
                };
                let decoded = String::from_utf8_lossy(&decoded).to_string();
                let Some((id, given)) = decoded.split_once(':') else {
                    return false;
                };
                let decode = |part: &str| -> String {
                    url::form_urlencoded::parse(format!("x={part}").as_bytes())
                        .next()
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default()
                };
                field("client_secret").is_none()
                    && decode(id) == CLIENT_ID
                    && decode(given) == *secret
            }
            None => {
                field("client_id") == Some(CLIENT_ID)
                    && field("client_secret") == Some(secret.as_str())
            }
        }
    }

    fn respond(
        path: &str,
        authorization: Option<&str>,
        body: &[u8],
        issuer: &str,
        behaviour: &Mutex<Behaviour>,
        state: &Mutex<IdpState>,
    ) -> (&'static str, String) {
        match path {
            "/.well-known/openid-configuration" => {
                let mut discovery = json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "jwks_uri": format!("{issuer}/jwks"),
                    "userinfo_endpoint": format!("{issuer}/userinfo"),
                    "code_challenge_methods_supported": ["S256"],
                });
                if let Some(methods) = &behaviour.lock().unwrap().auth_methods {
                    discovery["token_endpoint_auth_methods_supported"] = json!(methods);
                }
                ("200 OK", discovery.to_string())
            }
            "/jwks" => {
                state.lock().unwrap().jwks_fetches += 1;
                let keys: Vec<Value> = behaviour
                    .lock()
                    .unwrap()
                    .keys
                    .iter()
                    .map(|k| k.jwk.clone())
                    .collect();
                ("200 OK", json!({ "keys": keys }).to_string())
            }
            "/userinfo" => ("200 OK", behaviour.lock().unwrap().userinfo.to_string()),
            "/token" => {
                let form: HashMap<String, String> =
                    url::form_urlencoded::parse(body).into_owned().collect();
                let mut idp = state.lock().unwrap();
                idp.token_requests.push(form.clone());
                idp.token_authorizations
                    .push(authorization.map(str::to_string));
                let behaviour = behaviour.lock().unwrap();
                if behaviour.token_endpoint_down {
                    return ("503 Service Unavailable", "{}".to_string());
                }
                if !client_authenticated(authorization, &form, &behaviour) {
                    return (
                        "401 Unauthorized",
                        json!({"error": "invalid_client"}).to_string(),
                    );
                }
                let invalid_grant = (
                    "400 Bad Request",
                    json!({"error": "invalid_grant"}).to_string(),
                );
                let nonce = match form.get("grant_type").map(String::as_str) {
                    Some("authorization_code") => {
                        let Some((nonce, challenge, redirect)) =
                            form.get("code").and_then(|c| idp.codes.remove(c))
                        else {
                            return invalid_grant;
                        };
                        let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                        if session::pkce_challenge(&verifier) != challenge
                            || form.get("redirect_uri") != Some(&redirect)
                        {
                            return invalid_grant;
                        }
                        Some(nonce)
                    }
                    Some("refresh_token") if !behaviour.refuse_refresh => None,
                    _ => return invalid_grant,
                };
                let id_token = (behaviour.id_token)(&idp, nonce.as_deref()).map(|t| {
                    // A JSON object is claims to sign; anything else is sent
                    // as it is.
                    match serde_json::from_str::<Value>(&t) {
                        Ok(claims @ Value::Object(_)) => behaviour.keys[0].sign(&claims),
                        _ => t,
                    }
                });
                let mut response = json!({
                    "access_token": "idp-access", "token_type": "Bearer", "id_token": id_token,
                });
                if behaviour.issue_refresh_token {
                    response["refresh_token"] = "idp-refresh-2".into();
                }
                ("200 OK", response.to_string())
            }
            _ => ("404 Not Found", "{}".to_string()),
        }
    }

    fn now() -> i64 {
        1_000
    }

    async fn sign_in(oidc: &Oidc, idp: &FakeIdp) -> Result<Confirmed, OidcError> {
        let started = oidc
            .start(REDIRECT, session::hash(DEVICE), ANYWHERE, now())
            .await?;
        let (code, state) = idp.authorize(&started.authorization_url);
        assert_eq!(state, started.state);
        oidc.complete(&state, &code, session::hash(DEVICE), now())
            .await
    }

    #[tokio::test]
    async fn test_sign_in_with_pkce_state_and_nonce() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap();
        let started = oidc
            .start(REDIRECT, session::hash(DEVICE), ANYWHERE, now())
            .await
            .unwrap();
        let url = url::Url::parse(&started.authorization_url).unwrap();
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(url.path(), "/authorize");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["scope"], "openid profile");
        assert_eq!(query["redirect_uri"], REDIRECT);
        assert!(query["nonce"].len() >= 43);

        let (code, state) = idp.authorize(&started.authorization_url);
        let confirmed = oidc
            .complete(&state, &code, session::hash(DEVICE), now())
            .await
            .unwrap();
        assert_eq!(confirmed.user.sub, "subject-1");
        assert_eq!(confirmed.user.iss, idp.issuer);
        assert_eq!(confirmed.user.username, "alice");
        assert_eq!(confirmed.user.groups, ["admins", "staff"]);
        assert_eq!(confirmed.refresh_token.as_deref(), Some("idp-refresh-2"));

        // The verifier went to the provider, and never in the URL.
        let requests = &idp.state.lock().unwrap().token_requests;
        assert!(
            !started
                .authorization_url
                .contains(&requests[0]["code_verifier"])
        );
    }

    #[tokio::test]
    async fn test_a_sign_in_completes_once_and_only_from_its_device() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap();
        let started = oidc
            .start(REDIRECT, session::hash(DEVICE), ANYWHERE, now())
            .await
            .unwrap();
        let (code, state) = idp.authorize(&started.authorization_url);
        let other = session::hash("another-device-secret-of-at-least-forty-three");
        assert!(matches!(
            oidc.complete(&state, &code, other, now()).await,
            Err(OidcError::UnknownSignIn)
        ));
        // The attempt used the sign-in up.
        assert!(matches!(
            oidc.complete(&state, &code, session::hash(DEVICE), now())
                .await,
            Err(OidcError::UnknownSignIn)
        ));
        assert!(idp.state.lock().unwrap().token_requests.is_empty());
    }

    #[tokio::test]
    async fn test_an_expired_sign_in_is_unknown() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap();
        let started = oidc
            .start(REDIRECT, session::hash(DEVICE), ANYWHERE, now())
            .await
            .unwrap();
        let (code, state) = idp.authorize(&started.authorization_url);
        assert!(matches!(
            oidc.complete(&state, &code, session::hash(DEVICE), now() + SIGN_IN_TTL)
                .await,
            Err(OidcError::UnknownSignIn)
        ));
    }

    /// One client filling its share of waiting sign-ins does not keep
    /// another from starting one; completing or expiring sign-ins frees the
    /// share again.
    #[tokio::test]
    async fn test_one_client_cannot_exhaust_the_waiting_sign_ins() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap().with_pending_caps(100, 2);
        let flooder = ClientKey::of(Some("2001:db8::1".parse().unwrap()));
        let start = |client: ClientKey, at: i64| {
            let oidc = &oidc;
            async move {
                oidc.start(REDIRECT, session::hash(DEVICE), client, at)
                    .await
            }
        };
        let first = start(flooder, now()).await.unwrap();
        start(flooder, now()).await.unwrap();
        // Another address in the same /64 is the same client.
        let neighbour = ClientKey::of(Some("2001:db8::2".parse().unwrap()));
        assert!(matches!(
            start(neighbour, now()).await,
            Err(OidcError::ClientBusy)
        ));
        start(ClientKey::of(Some("192.0.2.7".parse().unwrap())), now())
            .await
            .unwrap();
        start(
            ClientKey::of(Some("2001:db8:0:1::1".parse().unwrap())),
            now(),
        )
        .await
        .unwrap();

        // Completing a sign-in, even unsuccessfully, frees its place.
        let _ = oidc
            .complete(&first.state, "unknown-code", session::hash(DEVICE), now())
            .await;
        start(flooder, now()).await.unwrap();
        // So does expiring.
        start(flooder, now() + SIGN_IN_TTL).await.unwrap();
    }

    /// The cap on all waiting sign-ins still holds across clients.
    #[tokio::test]
    async fn test_waiting_sign_ins_are_capped_in_total() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap().with_pending_caps(2, 2);
        for address in ["192.0.2.1", "192.0.2.2"] {
            oidc.start(
                REDIRECT,
                session::hash(DEVICE),
                ClientKey::of(Some(address.parse().unwrap())),
                now(),
            )
            .await
            .unwrap();
        }
        assert!(matches!(
            oidc.start(
                REDIRECT,
                session::hash(DEVICE),
                ClientKey::of(Some("192.0.2.3".parse().unwrap())),
                now()
            )
            .await,
            Err(OidcError::Busy)
        ));
    }

    /// A caller holding a whole IPv6 /48 cannot fill the waiting sign-ins by
    /// spreading them over its /64s, and its /48 filling up does not keep
    /// another /48 or an IPv4 client from starting one.
    #[tokio::test]
    async fn test_one_ipv6_48_cannot_exhaust_the_waiting_sign_ins() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config())
            .unwrap()
            .with_pending_caps(100, 2)
            .with_pending_site_cap(3);
        let start = |address: &str| {
            let oidc = &oidc;
            let client = ClientKey::of(Some(address.parse().unwrap()));
            async move {
                oidc.start(REDIRECT, session::hash(DEVICE), client, now())
                    .await
            }
        };
        start("2001:db8:0:1::1").await.unwrap();
        start("2001:db8:0:2::1").await.unwrap();
        start("2001:db8:0:2::2").await.unwrap();
        // A fresh /64 in the same /48 is refused once the /48 is full.
        assert!(matches!(
            start("2001:db8:0:3::1").await,
            Err(OidcError::ClientBusy)
        ));
        start("2001:db8:1::1").await.unwrap();
        start("192.0.2.7").await.unwrap();
    }

    #[test]
    fn test_client_keys_group_an_ipv6_64_within_its_48() {
        let key = |a: &str| ClientKey::of(Some(a.parse().unwrap()));
        assert_eq!(
            key("2001:db8:0:1::1").site(),
            key("2001:db8:0:ffff::1").site()
        );
        assert_ne!(key("2001:db8:0::1").site(), key("2001:db8:1::1").site());
        assert_eq!(key("192.0.2.1").site(), key("192.0.2.1"));
        assert_ne!(key("192.0.2.1").site(), key("192.0.2.2").site());
        assert_eq!(ANYWHERE.site(), ANYWHERE);
    }

    #[test]
    fn test_client_keys_group_an_ipv6_64() {
        let key = |a: &str| ClientKey::of(Some(a.parse().unwrap()));
        assert_eq!(key("2001:db8::1"), key("2001:db8::ffff:1"));
        assert_ne!(key("2001:db8::1"), key("2001:db8:0:1::1"));
        assert_ne!(key("192.0.2.1"), key("192.0.2.2"));
        assert_eq!(key("::ffff:192.0.2.1"), key("192.0.2.1"));
        assert_eq!(ClientKey::of(None), ANYWHERE);
    }

    #[tokio::test]
    async fn test_only_loopback_redirects_are_accepted() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap();
        for redirect in [
            "http://localhost:4000/cb",
            "https://127.0.0.1:4000/cb",
            "http://127.0.0.1/cb",
            "http://example.com:4000/cb",
            "http://127.0.0.1:4000/cb#x",
            "http://u@127.0.0.1:4000/cb",
            "not a url",
        ] {
            assert!(
                matches!(
                    oidc.start(redirect, session::hash(DEVICE), ANYWHERE, now())
                        .await,
                    Err(OidcError::BadRedirect(_))
                ),
                "{redirect}"
            );
        }
        assert!(
            oidc.start(
                "http://[::1]:4000/cb",
                session::hash(DEVICE),
                ANYWHERE,
                now()
            )
            .await
            .is_ok()
        );
    }

    /// Each broken ID token is refused, whatever rule it breaks.
    #[tokio::test]
    async fn test_id_tokens_failing_a_check_are_rejected() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap();
        let rogue = SigningKey::generate("k1");
        let cases: Vec<(&str, MakeClaims)> = vec![
            (
                "wrong nonce",
                Box::new(|iss, _| claims(iss, "s", Some("other"))),
            ),
            ("no nonce", Box::new(|iss, _| claims(iss, "s", None))),
            (
                "wrong issuer",
                Box::new(|_, n| claims("https://evil", "s", n)),
            ),
            (
                "wrong audience",
                Box::new(|iss, n| {
                    let mut c = claims(iss, "s", n);
                    c["aud"] = "someone-else".into();
                    c
                }),
            ),
            (
                "several audiences and no azp",
                Box::new(|iss, n| {
                    let mut c = claims(iss, "s", n);
                    c["aud"] = json!([CLIENT_ID, "other"]);
                    c
                }),
            ),
            (
                "azp of another client",
                Box::new(|iss, n| {
                    let mut c = claims(iss, "s", n);
                    c["azp"] = "other".into();
                    c
                }),
            ),
            (
                "expired",
                Box::new(|iss, n| {
                    let mut c = claims(iss, "s", n);
                    c["exp"] = 1_000.into();
                    c
                }),
            ),
            (
                "no subject",
                Box::new(|iss, n| {
                    let mut c = claims(iss, "s", n);
                    c.as_object_mut().unwrap().remove("sub");
                    c
                }),
            ),
            (
                "signed by an unpublished key",
                Box::new(move |iss, n| Value::String(rogue.sign(&claims(iss, "s", n)))),
            ),
            (
                "unsigned",
                Box::new(|iss, n| {
                    use base64::Engine as _;
                    let b64 = |v: &Value| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
                    };
                    Value::String(format!(
                        "{}.{}.",
                        b64(&json!({"alg": "none", "kid": "k1"})),
                        b64(&claims(iss, "s", n))
                    ))
                }),
            ),
            ("missing", Box::new(|_, _| Value::Null)),
        ];
        for (name, make) in cases {
            idp.id_tokens(make);
            let result = sign_in(&oidc, &idp).await;
            assert!(
                matches!(result, Err(OidcError::Rejected(_))),
                "{name}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_a_refused_code_is_rejected() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap();
        let started = oidc
            .start(REDIRECT, session::hash(DEVICE), ANYWHERE, now())
            .await
            .unwrap();
        let (_, state) = idp.authorize(&started.authorization_url);
        assert!(matches!(
            oidc.complete(&state, "forged-code", session::hash(DEVICE), now())
                .await,
            Err(OidcError::Rejected(_))
        ));
    }

    /// A confidential client sends its secret by `client_secret_basic`, each
    /// part form-encoded, unless the provider lists only
    /// `client_secret_post`; the code redemption and the refresh both carry
    /// it, and a wrong secret is refused.
    #[tokio::test]
    async fn test_a_confidential_client_sends_its_secret_as_the_provider_takes_it() {
        const SECRET: &str = "s3cret: with+symbols";
        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("client_secret");
        std::fs::write(&secret_file, format!("{SECRET}\n")).unwrap();

        let idp = FakeIdp::start().await;
        idp.behaviour.lock().unwrap().client_secret = Some(SECRET.to_string());
        let mut config = idp.config();
        config.client_secret_file = Some(secret_file.clone());

        // No methods listed: client_secret_basic, which RFC 8414 defaults to.
        let oidc = Oidc::new(&config).unwrap();
        let confirmed = sign_in(&oidc, &idp).await.unwrap();
        oidc.reconfirm(
            confirmed.refresh_token.as_deref().unwrap(),
            &idp.issuer,
            "subject-1",
        )
        .await
        .unwrap();
        {
            let state = idp.state.lock().unwrap();
            assert_eq!(state.token_authorizations.len(), 2);
            for (form, authorization) in
                state.token_requests.iter().zip(&state.token_authorizations)
            {
                use base64::Engine as _;
                let expected = base64::engine::general_purpose::STANDARD
                    .encode(format!("{CLIENT_ID}:s3cret%3A+with%2Bsymbols"));
                assert_eq!(
                    authorization.as_deref(),
                    Some(&*format!("Basic {expected}"))
                );
                assert!(!form.contains_key("client_secret"));
            }
        }

        // Only client_secret_post listed: the secret goes in the form.
        idp.behaviour.lock().unwrap().auth_methods = Some(vec!["client_secret_post".into()]);
        let oidc = Oidc::new(&config).unwrap();
        sign_in(&oidc, &idp).await.unwrap();
        {
            let state = idp.state.lock().unwrap();
            let form = state.token_requests.last().unwrap();
            assert_eq!(form["client_id"], CLIENT_ID);
            assert_eq!(form["client_secret"], SECRET);
            assert_eq!(state.token_authorizations.last().unwrap(), &None);
        }

        // The provider refuses a wrong secret.
        idp.behaviour.lock().unwrap().client_secret = Some("another".to_string());
        assert!(matches!(
            sign_in(&oidc, &idp).await,
            Err(OidcError::Rejected(reason)) if reason.contains("invalid_client")
        ));
    }

    /// A token naming a key the set does not hold yet fetches the set again,
    /// which is how the provider's rotation is followed.
    #[tokio::test]
    async fn test_a_rotated_key_is_fetched() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap();
        sign_in(&oidc, &idp).await.unwrap();
        assert_eq!(idp.state.lock().unwrap().jwks_fetches, 1);

        // Wait out the refetch floor without sleeping the test: pretend the
        // set was fetched long ago.
        oidc.provider
            .age_keys(super::super::provider::KEYS_MIN_REFETCH)
            .await;
        idp.behaviour
            .lock()
            .unwrap()
            .keys
            .insert(0, SigningKey::generate("k2"));
        let confirmed = sign_in(&oidc, &idp).await.unwrap();
        assert_eq!(confirmed.user.sub, "subject-1");
        assert_eq!(idp.state.lock().unwrap().jwks_fetches, 2);

        // An unknown key right after a fetch does not fetch again.
        idp.behaviour
            .lock()
            .unwrap()
            .keys
            .insert(0, SigningKey::generate("k3"));
        assert!(matches!(
            sign_in(&oidc, &idp).await,
            Err(OidcError::Rejected(_))
        ));
        assert_eq!(idp.state.lock().unwrap().jwks_fetches, 2);
    }

    #[tokio::test]
    async fn test_reconfirm_reads_groups_again() {
        let idp = FakeIdp::start().await;
        let oidc = Oidc::new(&idp.config()).unwrap();
        // The refreshed ID token drops a group.
        idp.id_tokens(|iss, _| {
            let mut c = claims(iss, "subject-1", None);
            c["groups"] = json!(["staff"]);
            c
        });
        let confirmed = oidc
            .reconfirm("idp-refresh", &idp.issuer, "subject-1")
            .await
            .unwrap();
        assert_eq!(confirmed.user.groups, ["staff"]);
        assert_eq!(confirmed.refresh_token.as_deref(), Some("idp-refresh-2"));

        // Without an ID token, userinfo answers.
        idp.id_tokens(|_, _| Value::Null);
        idp.behaviour.lock().unwrap().userinfo =
            json!({"sub": "subject-1", "preferred_username": "al", "groups": []});
        let confirmed = oidc
            .reconfirm("idp-refresh", &idp.issuer, "subject-1")
            .await
            .unwrap();
        assert_eq!(confirmed.user.username, "al");
        assert!(confirmed.user.groups.is_empty());

        // Another subject is refused, and so is a refused refresh token.
        assert!(matches!(
            oidc.reconfirm("idp-refresh", &idp.issuer, "subject-2")
                .await,
            Err(OidcError::Rejected(_))
        ));
        idp.behaviour.lock().unwrap().refuse_refresh = true;
        assert!(matches!(
            oidc.reconfirm("idp-refresh", &idp.issuer, "subject-1")
                .await,
            Err(OidcError::Rejected(_))
        ));
    }

    #[tokio::test]
    async fn test_discovery_naming_another_issuer_is_refused() {
        let idp = FakeIdp::start().await;
        let mut config = idp.config();
        // The same server, under an issuer it does not claim.
        config.issuer = format!("{}/", idp.issuer);
        let oidc = Oidc::new(&config).unwrap();
        assert!(matches!(
            oidc.start(REDIRECT, session::hash(DEVICE), ANYWHERE, now())
                .await,
            Err(OidcError::Unavailable(ProviderError::Protocol(_)))
        ));
    }

    #[tokio::test]
    async fn test_an_unreachable_provider_is_unavailable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let mut config = FakeIdp::start().await.config();
        config.issuer = issuer;
        let oidc = Oidc::new(&config).unwrap();
        assert!(matches!(
            oidc.start(REDIRECT, session::hash(DEVICE), ANYWHERE, now())
                .await,
            Err(OidcError::Unavailable(_))
        ));
    }

    #[test]
    fn test_claims_map_to_a_user() {
        let config = OidcConfig {
            issuer: "https://idp".into(),
            client_id: CLIENT_ID.into(),
            client_secret_file: None,
            scopes: vec![],
            username_claim: "name".into(),
            groups_claim: "roles".into(),
            admin_group: None,
        };
        let oidc = Oidc::new(&config).unwrap();
        assert_eq!(oidc.scope, "openid");
        let user = oidc
            .asserted(
                json!({"sub": "s", "name": "Al", "roles": ["b", "a", "b", 3]})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(user.username, "Al");
        assert_eq!(user.groups, ["a", "b"]);
        let user = oidc
            .asserted(json!({"sub": "s", "roles": "solo"}).as_object().unwrap())
            .unwrap();
        assert_eq!(user.username, "s");
        assert_eq!(user.groups, ["solo"]);
        assert!(
            oidc.asserted(json!({"sub": ""}).as_object().unwrap())
                .is_err()
        );
        assert!(
            oidc.asserted(json!({"sub": "x".repeat(256)}).as_object().unwrap())
                .is_err()
        );
    }
}
