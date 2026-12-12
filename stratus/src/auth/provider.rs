//! The identity provider, as Stratus talks to it: its discovery document,
//! its signing keys, and its token and userinfo endpoints.
//!
//! The discovery document is fetched on first use and kept. The signing keys
//! are kept for [`KEYS_MAX_AGE`], and fetched again early when a token names
//! a key the set does not hold, which is how a provider's key rotation is
//! followed; that early fetch happens at most once per
//! [`KEYS_MIN_REFETCH`], so tokens naming unknown keys cannot make Stratus
//! hammer the provider.

use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use tokio::sync::Mutex;

/// How long a fetched key set is trusted before it is fetched again.
pub const KEYS_MAX_AGE: Duration = Duration::from_secs(60 * 60);

/// The shortest time between two fetches of the key set.
pub const KEYS_MIN_REFETCH: Duration = Duration::from_secs(30);

/// How long one request to the provider may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Why the provider did not give what was asked.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// The provider could not be reached, or did not answer in time.
    #[error("the identity provider could not be reached: {0}")]
    Unreachable(String),

    /// The provider answered with something OpenID Connect does not allow.
    #[error("the identity provider answered unexpectedly: {0}")]
    Protocol(String),

    /// The provider refused the request, with an OAuth 2.0 error.
    #[error("the identity provider refused: {0}")]
    Refused(String),
}

impl From<reqwest::Error> for ProviderError {
    fn from(error: reqwest::Error) -> Self {
        if error.is_decode() {
            ProviderError::Protocol(error.to_string())
        } else {
            ProviderError::Unreachable(error.to_string())
        }
    }
}

/// The parts of the provider's discovery document Stratus uses.
#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    pub code_challenge_methods_supported: Option<Vec<String>>,
}

/// What the token endpoint answers (RFC 6749 section 5.1, OpenID Connect
/// Core section 3.1.3.3).
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
}

/// An OAuth 2.0 error answer (RFC 6749 section 5.2).
#[derive(Debug, Deserialize)]
struct ErrorResponse {
    error: String,
}

/// The client credentials Stratus presents at the token endpoint.
pub struct Client<'a> {
    pub id: &'a str,
    pub secret: Option<&'a str>,
}

/// The key set, and when it was fetched.
#[derive(Default)]
struct Keys {
    set: JwkSet,
    fetched_at: Option<Instant>,
}

/// The configured identity provider.
pub struct Provider {
    http: reqwest::Client,
    issuer: String,
    discovery: Mutex<Option<Arc<Discovery>>>,
    keys: Mutex<Keys>,
}

impl Provider {
    /// The provider whose issuer identifier is `issuer`.
    pub fn new(issuer: &str) -> Result<Self, ProviderError> {
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .user_agent(concat!("stratus/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ProviderError::Unreachable(e.to_string()))?;
        Ok(Self {
            http,
            issuer: issuer.to_string(),
            discovery: Mutex::new(None),
            keys: Mutex::new(Keys::default()),
        })
    }

    /// The issuer identifier every ID token must name.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The provider's discovery document, fetched once and kept.
    ///
    /// Refused when it names another issuer (OpenID Connect Discovery
    /// section 4.3), or offers PKCE without S256.
    pub async fn discovery(&self) -> Result<Arc<Discovery>, ProviderError> {
        let mut cached = self.discovery.lock().await;
        if let Some(discovery) = cached.as_ref() {
            return Ok(discovery.clone());
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let discovery: Discovery = self
            .http
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if discovery.issuer != self.issuer {
            return Err(ProviderError::Protocol(format!(
                "the discovery document names issuer {:?}, not {:?}",
                discovery.issuer, self.issuer
            )));
        }
        if let Some(methods) = &discovery.code_challenge_methods_supported
            && !methods.iter().any(|m| m == "S256")
        {
            return Err(ProviderError::Protocol(
                "the provider does not support PKCE with S256".to_string(),
            ));
        }
        let discovery = Arc::new(discovery);
        *cached = Some(discovery.clone());
        Ok(discovery)
    }

    /// The key that verifies a token signed with `alg` under `kid`.
    pub async fn key(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
    ) -> Result<DecodingKey, ProviderError> {
        let mut keys = self.keys.lock().await;
        let stale = keys
            .fetched_at
            .is_none_or(|fetched| fetched.elapsed() >= KEYS_MAX_AGE);
        if stale {
            self.fetch_keys(&mut keys).await?;
        }
        if let Some(jwk) = find_key(&keys.set, kid, alg) {
            return decoding_key(jwk);
        }
        // An unknown key may be one the provider has just rotated in.
        let may_refetch = keys
            .fetched_at
            .is_none_or(|fetched| fetched.elapsed() >= KEYS_MIN_REFETCH);
        if !stale && may_refetch {
            self.fetch_keys(&mut keys).await?;
            if let Some(jwk) = find_key(&keys.set, kid, alg) {
                return decoding_key(jwk);
            }
        }
        Err(ProviderError::Protocol(format!(
            "no signing key {kid:?} for {alg:?} in the provider's key set"
        )))
    }

    /// Pretend the key set was fetched `by` earlier than it was.
    #[cfg(test)]
    pub async fn age_keys(&self, by: Duration) {
        let mut keys = self.keys.lock().await;
        keys.fetched_at = keys.fetched_at.and_then(|at| at.checked_sub(by));
    }

    async fn fetch_keys(&self, keys: &mut Keys) -> Result<(), ProviderError> {
        let discovery = self.discovery().await?;
        let set: JwkSet = self
            .http
            .get(&discovery.jwks_uri)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        keys.set = set;
        keys.fetched_at = Some(Instant::now());
        Ok(())
    }

    /// Call the token endpoint with `form`, authenticating as `client`.
    pub async fn token(
        &self,
        client: &Client<'_>,
        form: &[(&str, &str)],
    ) -> Result<TokenResponse, ProviderError> {
        let discovery = self.discovery().await?;
        let mut form: Vec<(&str, &str)> = form.to_vec();
        let mut request = self.http.post(&discovery.token_endpoint);
        match client.secret {
            None => form.push(("client_id", client.id)),
            Some(secret) if prefers_post(&discovery) => {
                form.push(("client_id", client.id));
                form.push(("client_secret", secret));
            }
            // RFC 6749 section 2.3.1: each part is form-encoded first.
            Some(secret) => {
                request = request.basic_auth(form_encode(client.id), Some(form_encode(secret)));
            }
        }
        let response = request.form(&form).send().await?;
        let status = response.status();
        if status.is_success() {
            let token: TokenResponse = response.json().await?;
            if !token.token_type.eq_ignore_ascii_case("bearer") {
                return Err(ProviderError::Protocol(format!(
                    "token type {:?} is not Bearer",
                    token.token_type
                )));
            }
            return Ok(token);
        }
        let body = response.bytes().await?;
        match serde_json::from_slice::<ErrorResponse>(&body) {
            Ok(error) if status.is_client_error() => Err(ProviderError::Refused(error.error)),
            _ => Err(ProviderError::Unreachable(format!(
                "the token endpoint answered {status}"
            ))),
        }
    }

    /// The claims the userinfo endpoint returns for `access_token`.
    pub async fn userinfo(
        &self,
        access_token: &str,
    ) -> Result<serde_json::Map<String, serde_json::Value>, ProviderError> {
        let discovery = self.discovery().await?;
        let Some(endpoint) = &discovery.userinfo_endpoint else {
            return Err(ProviderError::Protocol(
                "the provider has no userinfo endpoint".to_string(),
            ));
        };
        let response = self
            .http
            .get(endpoint)
            .bearer_auth(access_token)
            .send()
            .await?;
        if response.status().is_client_error() {
            return Err(ProviderError::Refused(format!(
                "userinfo answered {}",
                response.status()
            )));
        }
        Ok(response.error_for_status()?.json().await?)
    }
}

/// Whether the provider takes client credentials in the form body only.
/// Without a list, RFC 8414 says `client_secret_basic` is what it supports.
fn prefers_post(discovery: &Discovery) -> bool {
    discovery
        .token_endpoint_auth_methods_supported
        .as_ref()
        .is_some_and(|methods| {
            methods.iter().any(|m| m == "client_secret_post")
                && !methods.iter().any(|m| m == "client_secret_basic")
        })
}

/// `value` in `application/x-www-form-urlencoded` form.
fn form_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// The signing key in `set` for a token naming `kid` and `alg`.
///
/// A token naming no key is matched only where exactly one signing key could
/// have signed it.
fn find_key<'a>(set: &'a JwkSet, kid: Option<&str>, alg: Algorithm) -> Option<&'a Jwk> {
    let usable = |jwk: &&Jwk| {
        jwk.common.public_key_use != Some(PublicKeyUse::Encryption)
            && jwk
                .common
                .key_algorithm
                .is_none_or(|key_alg| key_algorithm_is(key_alg, alg))
            && family_matches(&jwk.algorithm, alg)
    };
    match kid {
        Some(kid) => set
            .keys
            .iter()
            .filter(|jwk| jwk.common.key_id.as_deref() == Some(kid))
            .find(usable),
        None => {
            let mut candidates = set.keys.iter().filter(usable);
            let only = candidates.next()?;
            candidates.next().is_none().then_some(only)
        }
    }
}

fn key_algorithm_is(key_alg: KeyAlgorithm, alg: Algorithm) -> bool {
    key_alg == KeyAlgorithm::from(alg)
}

fn family_matches(parameters: &AlgorithmParameters, alg: Algorithm) -> bool {
    use Algorithm::*;
    match parameters {
        AlgorithmParameters::RSA(_) => matches!(alg, RS256 | RS384 | RS512 | PS256 | PS384 | PS512),
        AlgorithmParameters::EllipticCurve(_) => matches!(alg, ES256 | ES384),
        AlgorithmParameters::OctetKeyPair(_) => matches!(alg, EdDSA),
        // A symmetric key is the client secret's business, never a
        // provider's published key; and a kind this build does not know
        // verifies nothing.
        _ => false,
    }
}

fn decoding_key(jwk: &Jwk) -> Result<DecodingKey, ProviderError> {
    DecodingKey::from_jwk(jwk)
        .map_err(|e| ProviderError::Protocol(format!("unusable signing key: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsa_jwk(kid: &str, alg: Option<&str>) -> serde_json::Value {
        let mut jwk = serde_json::json!({"kty": "RSA", "kid": kid, "n": "AQAB", "e": "AQAB"});
        if let Some(alg) = alg {
            jwk["alg"] = alg.into();
        }
        jwk
    }

    fn set(keys: Vec<serde_json::Value>) -> JwkSet {
        serde_json::from_value(serde_json::json!({ "keys": keys })).unwrap()
    }

    #[test]
    fn test_find_key_by_kid_and_algorithm() {
        let keys = set(vec![rsa_jwk("a", Some("RS256")), rsa_jwk("b", None)]);
        assert!(find_key(&keys, Some("a"), Algorithm::RS256).is_some());
        assert!(find_key(&keys, Some("a"), Algorithm::RS384).is_none());
        assert!(find_key(&keys, Some("a"), Algorithm::ES256).is_none());
        assert!(find_key(&keys, Some("b"), Algorithm::PS256).is_some());
        assert!(find_key(&keys, Some("c"), Algorithm::RS256).is_none());
    }

    /// Without a `kid`, a key is chosen only when exactly one could sign.
    #[test]
    fn test_find_key_without_kid_needs_one_candidate() {
        let one = set(vec![rsa_jwk("a", Some("RS256"))]);
        assert!(find_key(&one, None, Algorithm::RS256).is_some());
        let two = set(vec![rsa_jwk("a", None), rsa_jwk("b", None)]);
        assert!(find_key(&two, None, Algorithm::RS256).is_none());
    }

    #[test]
    fn test_encryption_and_symmetric_keys_never_verify() {
        let mut enc = rsa_jwk("a", None);
        enc["use"] = "enc".into();
        let oct = serde_json::json!({"kty": "oct", "kid": "h", "k": "c2VjcmV0"});
        let keys = set(vec![enc, oct]);
        assert!(find_key(&keys, Some("a"), Algorithm::RS256).is_none());
        assert!(find_key(&keys, Some("h"), Algorithm::HS256).is_none());
    }

    #[test]
    fn test_client_credentials_go_where_the_provider_takes_them() {
        let mut discovery: Discovery = serde_json::from_value(serde_json::json!({
            "issuer": "https://idp", "authorization_endpoint": "https://idp/a",
            "token_endpoint": "https://idp/t", "jwks_uri": "https://idp/k",
        }))
        .unwrap();
        assert!(!prefers_post(&discovery));
        discovery.token_endpoint_auth_methods_supported = Some(vec!["client_secret_post".into()]);
        assert!(prefers_post(&discovery));
        discovery.token_endpoint_auth_methods_supported = Some(vec![
            "client_secret_post".into(),
            "client_secret_basic".into(),
        ]);
        assert!(!prefers_post(&discovery));
        assert_eq!(form_encode("a b:c"), "a+b%3Ac");
    }
}
