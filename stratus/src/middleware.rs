//! The interceptor stack every operation runs under.
//!
//! Each entry is a kynos `Interceptor`, so the responses and headers it can
//! add are declared in the API document for every operation it covers; none is
//! a tower layer, so the document stays authoritative. Request metrics and
//! the access log are observers: they change no response and declare nothing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use kynos::Router;
use kynos::http::forwarded::{ProxyHeader, TrustedProxies};
use kynos::middleware::compression::Compression;
use kynos::middleware::limits::timeout::Timeout;
use kynos::middleware::rate_limit::RateLimit;
use kynos::middleware::rate_limit::key::ByClientAddress;
use kynos::middleware::rate_limit::quota::{Quota, Quotas};
use kynos::middleware::rate_limit::store::RateLimitStore;
use kynos::middleware::security_headers::{
    DenyFraming, Hsts, SecurityHeaders, StrictTransportSecurity,
};
use kynos::middleware::stamp::Stamp;
use kynos::middleware::trace::{Level, Trace};
use kynos::{HeaderParams, Result};
use tracing::info;

use crate::config;

/// Configuration for building the middleware stack
#[derive(Debug, Clone)]
pub struct MiddlewareConfig {
    /// Sent as the `Server` header on every response.
    pub server_name: String,

    pub hsts_max_age: Duration,
    pub hsts_include_subdomains: bool,

    pub compression_min_size: u64,

    pub rate_limiting_enabled: bool,
    /// Requests per minute per client address
    pub rate_limit: u32,
    /// Extra burst requests allowed
    pub rate_limit_burst: u32,
    pub trust_proxy_headers: bool,

    pub request_timeout: Duration,

    pub metrics_enabled: bool,
    pub access_log_enabled: bool,
}

impl MiddlewareConfig {
    /// Create middleware config from application config
    pub fn from_app_config(
        security: &config::SecurityConfig,
        network: &config::NetworkConfig,
        logging: &config::LoggingConfig,
        server_name: &str,
    ) -> Self {
        Self {
            server_name: server_name.to_string(),
            hsts_max_age: Duration::from_secs(security.hsts_max_age),
            hsts_include_subdomains: security.hsts_include_subdomains,
            compression_min_size: security.compression_min_size,
            rate_limiting_enabled: security.rate_limiting_enabled,
            rate_limit: security.rate_limit,
            rate_limit_burst: security.rate_limit_burst,
            trust_proxy_headers: security.trust_proxy_headers,
            request_timeout: Duration::from_secs(network.request_timeout),
            metrics_enabled: true,
            access_log_enabled: logging.access_log,
        }
    }
}

impl Default for MiddlewareConfig {
    /// The stack the default configuration builds.
    fn default() -> Self {
        Self::from_app_config(
            &config::SecurityConfig::default(),
            &config::NetworkConfig::default(),
            &config::LoggingConfig::default(),
            "Stratus",
        )
    }
}

/// The `Server` header every response carries.
#[derive(HeaderParams)]
pub struct ServerHeader {
    /// The configured server name.
    #[header(rename = "Server")]
    server: String,
}

/// The interceptors every operation runs under, outermost first.
///
/// `main::router` mounts them in this order: the server and security headers
/// outermost, so nothing answers without them; the timeout outside the rate
/// limit, so a request the limiter refuses is still bounded.
pub struct Stack {
    pub server_header: Stamp<ServerHeader>,
    pub security_headers: SecurityHeaders<Hsts, DenyFraming>,
    pub compression: Compression,
    pub timeout: Timeout,
    pub rate_limit: RateLimit<Quotas<ByClientAddress, Counters>>,
}

impl Stack {
    pub fn new(config: &MiddlewareConfig) -> Result<Self> {
        let mut hsts = StrictTransportSecurity::max_age(config.hsts_max_age);
        if config.hsts_include_subdomains {
            hsts = hsts.include_subdomains();
        }

        info!(
            "Interceptors: compression (min {} bytes), timeout {:?}, rate limit {}",
            config.compression_min_size,
            config.request_timeout,
            if config.rate_limiting_enabled {
                format!(
                    "{} req/min per client (burst {})",
                    config.rate_limit, config.rate_limit_burst
                )
            } else {
                "off".to_string()
            }
        );

        Ok(Self {
            server_header: Stamp::new(ServerHeader {
                server: config.server_name.clone(),
            })?,
            security_headers: SecurityHeaders::new()
                .strict_transport_security(hsts)
                .deny_framing(),
            compression: Compression::new().min_size(config.compression_min_size),
            timeout: Timeout::new(config.request_timeout),
            rate_limit: RateLimit::new(rate_limit_policy(config)),
        })
    }
}

/// Set the router-wide policies and observers `config` asks for.
///
/// Neither changes the API document: an observer declares nothing, and which
/// proxies are trusted only changes which address a request is counted under.
pub fn observe<C: Send + Sync + 'static>(
    router: Router<C>,
    config: &MiddlewareConfig,
) -> Router<C> {
    let mut router = router;
    if config.trust_proxy_headers {
        // The entry the nearest proxy appended, and nothing a client wrote
        // before it.
        router = router.trusted_proxies(TrustedProxies::hops(ProxyHeader::XForwarded, 1));
    }
    if config.metrics_enabled {
        router = router.observe(crate::metrics::RequestMetrics);
    }
    if config.access_log_enabled {
        router = router.observe(Trace::new().level(Level::Info));
        info!("Access logging enabled");
    }
    router
}

/// The per-client quota, or none when rate limiting is off.
///
/// The limiter is mounted either way, so the API document is the same for
/// every configuration: with no quota every request is allowed.
fn rate_limit_policy(config: &MiddlewareConfig) -> Quotas<ByClientAddress, Counters> {
    let quotas = Quotas::new(ByClientAddress, Counters::default());
    if config.rate_limiting_enabled {
        quotas.quota(
            Quota::per_minute("per-client", u64::from(config.rate_limit.max(1)))
                .burst(u64::from(config.rate_limit_burst)),
        )
    } else {
        quotas
    }
}

/// In-process rate-limit counters, each expiring its `ttl` after creation.
#[derive(Debug, Default)]
pub struct Counters {
    entries: DashMap<String, (u64, Instant)>,
    /// Increments since expired entries were last swept.
    since_sweep: AtomicUsize,
}

/// How many increments pass between sweeps of expired counters.
const SWEEP_EVERY: usize = 1024;

impl Counters {
    fn sweep(&self, now: Instant) {
        self.entries.retain(|_, (_, expires)| *expires > now);
    }
}

/// An in-process map does not fail.
#[derive(Debug, thiserror::Error)]
#[error("unreachable: an in-process counter map does not fail")]
pub enum Never {}

impl RateLimitStore for Counters {
    type Error = Never;

    async fn read(&self, key: &str) -> std::result::Result<u64, Never> {
        let now = Instant::now();
        Ok(self
            .entries
            .get(key)
            .filter(|entry| entry.1 > now)
            .map_or(0, |entry| entry.0))
    }

    async fn increment(
        &self,
        key: &str,
        by: u64,
        ttl: Duration,
    ) -> std::result::Result<u64, Never> {
        let now = Instant::now();
        if self.since_sweep.fetch_add(1, Ordering::Relaxed) >= SWEEP_EVERY {
            self.since_sweep.store(0, Ordering::Relaxed);
            self.sweep(now);
        }
        let mut entry = self.entries.entry(key.to_owned()).or_insert((0, now + ttl));
        if entry.1 <= now {
            *entry = (0, now + ttl);
        }
        entry.0 += by;
        Ok(entry.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_counters_count_and_expire() {
        let counters = Counters::default();
        assert_eq!(counters.read("a").await.unwrap(), 0);
        assert_eq!(
            counters
                .increment("a", 2, Duration::from_secs(60))
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            counters
                .increment("a", 1, Duration::from_secs(60))
                .await
                .unwrap(),
            3
        );
        assert_eq!(counters.read("a").await.unwrap(), 3);

        // An expired counter reads as zero and restarts.
        counters.increment("b", 5, Duration::ZERO).await.unwrap();
        assert_eq!(counters.read("b").await.unwrap(), 0);
        assert_eq!(
            counters
                .increment("b", 1, Duration::from_secs(60))
                .await
                .unwrap(),
            1
        );
    }

    #[test]
    fn test_middleware_config_from_app_config() {
        let security = config::SecurityConfig {
            rate_limiting_enabled: true,
            rate_limit: 7,
            ..config::SecurityConfig::default()
        };
        let network = config::NetworkConfig {
            request_timeout: 9,
            ..config::NetworkConfig::default()
        };
        let logging = config::LoggingConfig::default();
        let cfg = MiddlewareConfig::from_app_config(&security, &network, &logging, "Test");
        assert_eq!(cfg.server_name, "Test");
        assert!(cfg.rate_limiting_enabled);
        assert_eq!(cfg.rate_limit, 7);
        assert_eq!(cfg.request_timeout, Duration::from_secs(9));
    }
}
