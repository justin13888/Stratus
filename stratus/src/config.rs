use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;

use crate::errors::ConfigError;

/// Log level
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// Returns all log level variants
    #[allow(dead_code)]
    pub const fn all() -> [LogLevel; 5] {
        [
            LogLevel::Trace,
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warn,
            LogLevel::Error,
        ]
    }
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogLevel::Trace => write!(f, "trace"),
            LogLevel::Debug => write!(f, "debug"),
            LogLevel::Info => write!(f, "info"),
            LogLevel::Warn => write!(f, "warn"),
            LogLevel::Error => write!(f, "error"),
        }
    }
}

/// Main server configuration loaded from TOML file
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Server-wide settings
    pub server: ServerSettings,

    /// TLS/SSL configuration
    pub tls: TlsConfig,

    /// HTTP/2 specific settings
    #[serde(default)]
    pub http2: Http2Config,

    /// Logging configuration
    #[serde(default)]
    pub logging: LoggingConfig,

    /// Network and connection settings
    #[serde(default)]
    pub network: NetworkConfig,

    /// Security and authentication settings
    #[serde(default)]
    pub security: SecurityConfig,

    /// Directory shares configuration (similar to Samba shares)
    #[serde(default)]
    pub shares: HashMap<String, ShareConfig>,
}

/// Core server settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    /// Server bind address
    #[serde(default = "default_bind_address")]
    pub bind_address: IpAddr,

    /// Server port
    #[serde(default = "default_port")]
    pub port: u16,

    /// Server name/identifier
    #[serde(default = "default_server_name")]
    pub server_name: String,

    /// Working directory for the server
    #[serde(default)]
    pub workdir: Option<PathBuf>,
}

/// TLS configuration.
///
/// The API is served over HTTP/2 and TLS only. The certificate and key are read
/// from files, typically a mounted cert-manager secret, and reloaded when
/// either changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Path to the PEM certificate chain
    pub cert_file: PathBuf,

    /// Path to the PEM private key
    pub key_file: PathBuf,
}

/// HTTP/2 specific configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http2Config {
    /// Initial connection window size (bytes)
    #[serde(default = "default_connection_window_size")]
    pub initial_connection_window_size: u32,

    /// Initial stream window size (bytes)
    #[serde(default = "default_stream_window_size")]
    pub initial_stream_window_size: u32,

    /// Maximum concurrent streams per connection
    #[serde(default = "default_max_concurrent_streams")]
    pub max_concurrent_streams: u32,

    /// Keepalive ping interval (seconds, 0 to disable)
    #[serde(default = "default_keepalive_interval")]
    pub keepalive_interval: u64,

    /// Keepalive ping acknowledgement timeout (seconds)
    #[serde(default = "default_keepalive_timeout")]
    pub keepalive_timeout: u64,
}

/// Logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Log level
    #[serde(default)]
    pub level: LogLevel,

    /// Log file path (optional, logs to stdout if not specified)
    #[serde(default)]
    pub file: Option<PathBuf>,

    /// Enable per-request access logging (method, route, status, duration)
    #[serde(default = "default_false")]
    pub access_log: bool,
}

/// Network and connection settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// Maximum number of concurrent connections.
    ///
    /// Enforced by each server generation on its own: while a generation
    /// replaced by a certificate reload drains (for up to
    /// `connection_timeout`), its connections and the new generation's
    /// together may exceed this.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// How long a graceful shutdown or certificate reload waits for in-flight
    /// requests to drain (seconds)
    #[serde(default = "default_connection_timeout")]
    pub connection_timeout: u64,

    /// Request timeout (seconds): how long a handler may take to produce a
    /// response head
    #[serde(default = "default_request_timeout")]
    pub request_timeout: u64,

    /// Largest upload body accepted, whatever the share allows (bytes). An
    /// upload is held in memory while it is received.
    #[serde(default = "default_max_request_size")]
    pub max_request_size: u64,

    /// Enable TCP keepalive
    #[serde(default = "default_true")]
    pub tcp_keepalive: bool,

    /// TCP keepalive interval (seconds)
    #[serde(default = "default_tcp_keepalive_interval")]
    pub tcp_keepalive_interval: u64,

    /// Enable TCP nodelay (disable Nagle's algorithm)
    #[serde(default = "default_true")]
    pub tcp_nodelay: bool,

    /// Listen backlog size
    #[serde(default = "default_listen_backlog")]
    pub listen_backlog: u32,
}

/// Security settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// HSTS max-age in seconds (default: 2 years)
    #[serde(default = "default_hsts_max_age")]
    pub hsts_max_age: u64,

    /// HSTS includeSubDomains directive
    #[serde(default = "default_true")]
    pub hsts_include_subdomains: bool,

    /// Enable rate limiting
    #[serde(default = "default_false")]
    pub rate_limiting_enabled: bool,

    /// Rate limit: requests per minute per client address
    #[serde(default = "default_rate_limit")]
    pub rate_limit: u32,

    /// Rate limit burst: extra requests allowed above the steady-state rate
    #[serde(default = "default_rate_limit_burst")]
    pub rate_limit_burst: u32,

    /// Believe the `X-Forwarded-For` entry the nearest proxy appends when
    /// resolving the client address (enable behind one trusted reverse proxy)
    #[serde(default = "default_false")]
    pub trust_proxy_headers: bool,

    /// Minimum response size worth compressing (bytes)
    #[serde(default = "default_compression_min_size")]
    pub compression_min_size: u64,
}

/// Directory share configuration (similar to Samba shares)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareConfig {
    /// Human-readable description of the share
    #[serde(default)]
    pub description: Option<String>,

    /// Filesystem path to share
    pub path: PathBuf,

    /// Whether the share is enabled
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Whether the share's directories can be listed
    #[serde(default = "default_true")]
    pub browseable: bool,

    /// Whether the share is read-only
    #[serde(default = "default_false")]
    pub read_only: bool,

    /// List of users/groups with read access (empty = all authenticated users)
    #[serde(default)]
    pub read_list: Vec<String>,

    /// List of users/groups with write access (empty = all authenticated users if not read_only)
    #[serde(default)]
    pub write_list: Vec<String>,

    /// List of users/groups with admin access (can modify share settings)
    #[serde(default)]
    pub admin_list: Vec<String>,

    /// List of users/groups explicitly denied access
    #[serde(default)]
    pub deny_list: Vec<String>,

    /// Allow guest/anonymous access
    #[serde(default = "default_false")]
    pub guest_ok: bool,

    /// Maximum number of concurrent connections to this share
    #[serde(default)]
    pub max_connections: Option<usize>,

    /// Hide dot files (files starting with '.')
    #[serde(default = "default_false")]
    pub hide_dot_files: bool,

    /// Follow symbolic links
    #[serde(default = "default_false")]
    pub follow_symlinks: bool,

    /// File patterns to exclude (glob patterns)
    #[serde(default)]
    pub exclude_patterns: Vec<String>,

    /// File patterns to include (empty = all files)
    #[serde(default)]
    pub include_patterns: Vec<String>,

    /// Enable versioning/snapshots
    #[serde(default = "default_false")]
    pub versioning: bool,

    /// Maximum file size allowed for upload (bytes, 0 = unlimited)
    #[serde(default)]
    pub max_file_size: u64,

    /// Enable file locking
    /// TODO: Wire up — implement advisory locks on write operations (open for write, upload, delete)
    #[serde(default = "default_true")]
    pub file_locking: bool,

    /// Custom mount point/URL path (defaults to share name)
    /// TODO: Wire up — register share routes under mount_point instead of the share name key
    #[serde(default)]
    pub mount_point: Option<String>,
}

// Default value functions
fn default_bind_address() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}

fn default_port() -> u16 {
    443
}

fn default_server_name() -> String {
    "Stratus".to_string()
}

fn default_connection_window_size() -> u32 {
    1024 * 1024 * 4 // 4MB
}

fn default_stream_window_size() -> u32 {
    1024 * 1024 * 2 // 2MB
}

fn default_max_concurrent_streams() -> u32 {
    128
}

fn default_keepalive_interval() -> u64 {
    60 // seconds
}

fn default_keepalive_timeout() -> u64 {
    20 // seconds
}

fn default_max_connections() -> usize {
    10000
}

fn default_connection_timeout() -> u64 {
    60
}

fn default_request_timeout() -> u64 {
    30
}

fn default_max_request_size() -> u64 {
    100 * 1024 * 1024 // 100MB
}

fn default_tcp_keepalive_interval() -> u64 {
    60
}

fn default_listen_backlog() -> u32 {
    1024
}

fn default_rate_limit() -> u32 {
    60
}

/// HSTS max-age: 2 years in seconds (730 days × 86 400 s/day).
/// Exceeds the 1-year minimum required for HSTS preload list eligibility.
pub const HSTS_TWO_YEARS_SECS: u64 = 63_072_000;

fn default_hsts_max_age() -> u64 {
    HSTS_TWO_YEARS_SECS
}

fn default_rate_limit_burst() -> u32 {
    10
}

fn default_compression_min_size() -> u64 {
    1024 // 1KB
}

fn default_true() -> bool {
    true
}

fn default_false() -> bool {
    false
}

// Implementation defaults
impl Default for Http2Config {
    fn default() -> Self {
        Self {
            initial_connection_window_size: default_connection_window_size(),
            initial_stream_window_size: default_stream_window_size(),
            max_concurrent_streams: default_max_concurrent_streams(),
            keepalive_interval: default_keepalive_interval(),
            keepalive_timeout: default_keepalive_timeout(),
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::default(),
            file: None,
            access_log: default_true(),
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            max_connections: default_max_connections(),
            connection_timeout: default_connection_timeout(),
            request_timeout: default_request_timeout(),
            max_request_size: default_max_request_size(),
            tcp_keepalive: default_true(),
            tcp_keepalive_interval: default_tcp_keepalive_interval(),
            tcp_nodelay: default_true(),
            listen_backlog: default_listen_backlog(),
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            hsts_max_age: default_hsts_max_age(),
            hsts_include_subdomains: default_true(),
            rate_limiting_enabled: default_false(),
            rate_limit: default_rate_limit(),
            rate_limit_burst: default_rate_limit_burst(),
            trust_proxy_headers: default_false(),
            compression_min_size: default_compression_min_size(),
        }
    }
}

impl ServerConfig {
    /// Load configuration from a TOML file
    pub fn from_file(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let path = path.into();

        if !path.exists() {
            return Err(ConfigError::FileNotFound(path));
        }

        let contents = std::fs::read_to_string(&path)
            .map_err(|e| ConfigError::ParseError(format!("Failed to read file: {}", e)))?;

        let config: ServerConfig = toml::from_str(&contents)
            .map_err(|e| ConfigError::ParseError(format!("TOML syntax error: {}", e)))?;

        config.validate()?;
        Ok(config)
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), ConfigError> {
        // Validate TLS files exist
        if !self.tls.cert_file.exists() {
            return Err(ConfigError::CertNotFound(self.tls.cert_file.clone()));
        }
        if !self.tls.key_file.exists() {
            return Err(ConfigError::KeyNotFound(self.tls.key_file.clone()));
        }

        // Validate share paths exist and reject unimplemented options
        for (name, share) in &self.shares {
            if !share.path.exists() {
                return Err(ConfigError::SharePathNotFound {
                    share: name.clone(),
                    path: share.path.clone(),
                });
            }
            if !share.path.is_dir() {
                return Err(ConfigError::SharePathNotDirectory {
                    share: name.clone(),
                    path: share.path.clone(),
                });
            }
            if share.versioning {
                return Err(ConfigError::UnsupportedShareOption {
                    share: name.clone(),
                    reason: "versioning is not yet implemented",
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example documents every option, so it must parse as it stands:
    /// `deny_unknown_fields` refuses one that no longer exists.
    #[test]
    fn test_example_config_parses() {
        let text = include_str!("../config.example.toml");
        let config: ServerConfig = toml::from_str(text).unwrap();
        assert!(config.shares.contains_key("test"));
    }

    /// Every commented-out option in the example parses too.
    #[test]
    fn test_example_config_options_parse_uncommented() {
        let text = include_str!("../config.example.toml");
        let mut section = String::new();
        let mut uncommented = String::new();
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('[') {
                section = line.to_string();
            }
            // `# key = value` under a top-level section, not the share examples.
            if let Some(option) = line.strip_prefix("# ")
                && !section.starts_with("[shares")
                && option.contains(" = ")
                && option
                    .split(" = ")
                    .next()
                    .unwrap()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_')
            {
                uncommented.push_str(option);
            } else {
                uncommented.push_str(line);
            }
            uncommented.push('\n');
        }
        let config: ServerConfig = toml::from_str(&uncommented).unwrap();
        assert!(config.logging.access_log);
    }
}
