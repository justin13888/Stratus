use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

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

    /// Security settings
    #[serde(default)]
    pub security: SecurityConfig,

    /// Sign-in through an OpenID Connect provider. Without it nobody can sign
    /// in, so every share request is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcConfig>,

    /// How long signed-in sessions and their tokens last
    #[serde(default)]
    pub sessions: SessionsConfig,

    /// How long deleted entries are kept in their volume's trash
    #[serde(default)]
    pub trash: TrashConfig,

    /// The volumes shares live on, by name
    #[serde(default)]
    pub volumes: BTreeMap<String, VolumeConfig>,

    /// The shares, by name
    #[serde(default)]
    pub shares: BTreeMap<String, ShareConfig>,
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

    /// Largest range one write may carry (bytes). Larger files are written
    /// as several ranges. A range streams to its write journal as it
    /// arrives, so this bounds how long one request takes, not memory.
    ///
    /// A range must arrive within `request_timeout`, so the two go together:
    /// the defaults, 8 MiB in 30 seconds, need about 280 KB/s. Raise this
    /// only with the timeout, or with links fast enough to carry it.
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

/// The OpenID Connect provider users sign in through.
///
/// The provider only says who a user is. Stratus issues its own tokens, and
/// nothing the provider sends unlocks an E2EE key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// The issuer identifier, exactly as the provider's discovery document
    /// and ID tokens state it. Must be `https`, or `http` on a loopback
    /// address for local testing.
    pub issuer: String,

    /// The client ID Stratus is registered under at the provider
    pub client_id: String,

    /// A file holding the client secret, for a confidential client. Without
    /// it Stratus signs in as a public client, with PKCE alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<PathBuf>,

    /// The scopes requested at sign-in. `openid` is always requested. A
    /// provider that issues refresh tokens only for `offline_access` needs it
    /// here, or sessions end every `sessions.identity_max_age`.
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,

    /// The ID token claim whose value is shown as the username. Never used to
    /// identify a user: that is the issuer and subject.
    #[serde(default = "default_username_claim")]
    pub username_claim: String,

    /// The ID token claim listing the user's groups, as an array of strings
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,

    /// Members of this provider group are administrators. Without it nobody
    /// is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_group: Option<String>,
}

/// How long sessions and their tokens last, in seconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionsConfig {
    /// How long an access token is accepted for
    #[serde(default = "default_access_token_lifetime")]
    pub access_token_lifetime: u64,

    /// How long a session lasts from sign-in, however often it refreshes
    #[serde(default = "default_session_lifetime")]
    pub session_lifetime: u64,

    /// How long the identity provider's word on a user and their groups is
    /// trusted. A refresh after this asks the provider again, and ends the
    /// session if the provider refuses. A user removed from a group at the
    /// provider loses what it gave them within this plus
    /// `access_token_lifetime`.
    #[serde(default = "default_identity_max_age")]
    pub identity_max_age: u64,
}

/// How long deleted entries are kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrashConfig {
    /// How many days an entry stays in the trash after it was deleted,
    /// before it is purged for good. 0 keeps the trash forever.
    #[serde(default = "default_trash_retention_days")]
    pub retention_days: u64,
}

impl TrashConfig {
    /// How long an entry stays in the trash, or none to keep it forever.
    pub fn retention(&self) -> Option<std::time::Duration> {
        (self.retention_days > 0).then(|| {
            std::time::Duration::from_secs(self.retention_days.saturating_mul(24 * 60 * 60))
        })
    }
}

impl Default for TrashConfig {
    fn default() -> Self {
        Self {
            retention_days: default_trash_retention_days(),
        }
    }
}

fn default_trash_retention_days() -> u64 {
    30
}

/// A volume: a directory tree Stratus serves shares from, declared as
/// `[volumes.<name>]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeConfig {
    /// Where the volume is mounted on the server
    pub path: PathBuf,

    /// Where each user's home is on the volume: a relative folder ending in
    /// `/{username}`, such as `users/{username}`. Every signed-in user then
    /// reaches their own home, and nobody else's, through the share named
    /// [`HOME_SHARE`]. At most one volume may declare it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homes: Option<String>,
}

/// How a share's files are stored. Fixed when the share is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareMode {
    /// Files are stored as they are sent.
    Plaintext,
    /// Files are encrypted end to end by the clients. Not implemented yet:
    /// a share declaring it is refused at startup.
    E2ee,
}

/// A share: one folder of a volume, declared as `[shares.<name>]`.
///
/// Who may use a share is not configured here: grants live in the database
/// (#6).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareConfig {
    /// The name of the volume the share lives on
    pub volume: String,

    /// The share's folder, relative to the volume's path
    pub folder: PathBuf,

    /// How the share's files are stored
    pub mode: ShareMode,
}

/// A share as handlers see it: where its files are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    /// The share's directory: its volume's path joined with its folder. For
    /// the home share, the folder the homes are in.
    pub path: PathBuf,
    /// Whether this is the home share, which serves each caller the home in
    /// `path` that belongs to them, and takes no grants.
    pub homes: bool,
    /// The root of the volume the share is on, whose reserved folder holds
    /// the share's trash.
    pub volume: PathBuf,
    /// Where the write journals of the share's files are kept: the
    /// [`JOURNAL_FOLDER`] of its volume's [`RESERVED_FOLDER`], on the same
    /// filesystem as the share.
    pub journals: PathBuf,
}

/// The folder of a volume's [`RESERVED_FOLDER`] holding write journals.
pub const JOURNAL_FOLDER: &str = "journal";

/// The journal folder of the volume at `volume`.
fn journals_of(volume: &Path) -> PathBuf {
    volume.join(RESERVED_FOLDER).join(JOURNAL_FOLDER)
}

/// The directory beside a volume's data that holds server state (trash,
/// write journals). No share may be, or be inside, it.
pub const RESERVED_FOLDER: &str = ".stratus";

/// The share each signed-in user reaches their own home through, where a
/// volume declares `homes`. No configured share may take the name while one
/// does.
pub const HOME_SHARE: &str = "home";

/// What a volume's `homes` template ends in: the user's home folder is named
/// by their username.
const HOMES_PLACEHOLDER: &str = "/{username}";

/// The longest volume or share name accepted.
const MAX_NAME_LEN: usize = 64;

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
    8 * 1024 * 1024 // 8 MiB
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

fn default_oidc_scopes() -> Vec<String> {
    ["openid", "profile", "offline_access"]
        .map(String::from)
        .to_vec()
}

fn default_username_claim() -> String {
    "preferred_username".to_string()
}

fn default_groups_claim() -> String {
    "groups".to_string()
}

fn default_access_token_lifetime() -> u64 {
    10 * 60
}

fn default_session_lifetime() -> u64 {
    30 * 24 * 60 * 60
}

fn default_identity_max_age() -> u64 {
    60 * 60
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

impl Default for SessionsConfig {
    fn default() -> Self {
        Self {
            access_token_lifetime: default_access_token_lifetime(),
            session_lifetime: default_session_lifetime(),
            identity_max_age: default_identity_max_age(),
        }
    }
}

impl OidcConfig {
    /// Refuse a provider configuration sign-in could not work with.
    fn validate(&self) -> Result<(), ConfigError> {
        let bad = |reason: String| Err(ConfigError::BadOidc(reason));
        let issuer = match url::Url::parse(&self.issuer) {
            Ok(issuer) => issuer,
            Err(e) => return bad(format!("issuer {:?} is not a URL: {e}", self.issuer)),
        };
        let loopback = match issuer.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(domain)) => domain == "localhost",
            None => false,
        };
        let secure = issuer.scheme() == "https" || (issuer.scheme() == "http" && loopback);
        if !secure || issuer.query().is_some() || issuer.fragment().is_some() {
            return bad(format!(
                "issuer {:?} must be an https URL with no query or fragment",
                self.issuer
            ));
        }
        if self.client_id.is_empty() {
            return bad("client_id is empty".to_string());
        }
        if self.username_claim.is_empty() || self.groups_claim.is_empty() {
            return bad("username_claim and groups_claim must name a claim".to_string());
        }
        if let Some(file) = &self.client_secret_file
            && !file.is_file()
        {
            return bad(format!("client_secret_file {file:?} is not a file"));
        }
        Ok(())
    }
}

impl SessionsConfig {
    /// Refuse lifetimes that cannot nest: an access token outliving its
    /// session, or a lifetime of zero.
    fn validate(&self) -> Result<(), ConfigError> {
        let bad = |reason: &str| Err(ConfigError::BadSessions(reason.to_string()));
        if self.access_token_lifetime == 0
            || self.session_lifetime == 0
            || self.identity_max_age == 0
        {
            return bad("every lifetime must be at least one second");
        }
        if self.access_token_lifetime > self.session_lifetime {
            return bad("access_token_lifetime must not exceed session_lifetime");
        }
        // Stored as SQLite integers of Unix seconds.
        if self.session_lifetime > i64::MAX as u64 / 2
            || self.identity_max_age > i64::MAX as u64 / 2
        {
            return bad("a lifetime is too large");
        }
        Ok(())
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
        if let Some(oidc) = &self.oidc {
            oidc.validate()?;
        }
        self.sessions.validate()?;

        let mut volume_roots = Vec::with_capacity(self.volumes.len());
        for (name, volume) in &self.volumes {
            check_name("volume", name)?;
            let root = existing_directory(&volume.path).map_err(|found| match found {
                Found::Nothing => ConfigError::VolumePathNotFound {
                    volume: name.clone(),
                    path: volume.path.clone(),
                },
                Found::NotDirectory => ConfigError::VolumePathNotDirectory {
                    volume: name.clone(),
                    path: volume.path.clone(),
                },
            })?;
            volume_roots.push((name, root));
        }
        if let Some((first, second)) = overlapping(&volume_roots) {
            return Err(ConfigError::OverlappingVolumes {
                first: first.clone(),
                second: second.clone(),
            });
        }

        let home_share = HOME_SHARE.to_string();
        let mut share_roots = Vec::with_capacity(self.shares.len() + 1);
        for (name, template) in self
            .volumes
            .iter()
            .filter_map(|(name, volume)| Some((name, volume.homes.as_ref()?)))
        {
            let bad_homes = |reason| ConfigError::BadHomes {
                volume: name.clone(),
                template: template.clone(),
                reason,
            };
            if !share_roots.is_empty() {
                return Err(bad_homes("another volume already declares homes"));
            }
            let folder = homes_folder(template).map_err(bad_homes)?;
            let root = existing_directory(&self.volumes[name].path.join(folder))
                .map_err(|_| bad_homes("its folder must exist and be a directory"))?;
            let volume_root = volume_roots
                .iter()
                .find_map(|(volume, root)| (*volume == name).then_some(root))
                .expect("every volume's root was resolved");
            let resolved = root
                .strip_prefix(volume_root)
                .map_err(|_| bad_homes("its folder resolves outside its volume"))?;
            check_folder(resolved).map_err(bad_homes)?;
            // The homes' folder overlaps no share: a share holding it would
            // serve every home to whoever it grants.
            share_roots.push((&home_share, root));
        }
        // The name is taken only where a volume declares homes: without
        // them a share may still be called `home`.
        let declares_homes = !share_roots.is_empty();

        for (name, share) in &self.shares {
            check_name("share", name)?;
            if declares_homes && *name == home_share {
                return Err(ConfigError::ReservedShareName(name.clone()));
            }
            let (volume, volume_root) = volume_roots
                .iter()
                .find(|(volume, _)| **volume == share.volume)
                .ok_or_else(|| ConfigError::UnknownVolume {
                    share: name.clone(),
                    volume: share.volume.clone(),
                })?;
            if share.mode == ShareMode::E2ee {
                return Err(ConfigError::UnsupportedShareOption {
                    share: name.clone(),
                    reason: "E2EE shares are not implemented yet",
                });
            }
            let bad_folder = |reason| ConfigError::BadFolder {
                share: name.clone(),
                folder: share.folder.clone(),
                reason,
            };
            check_folder(&share.folder).map_err(bad_folder)?;

            let path = self.volumes[*volume].path.join(&share.folder);
            let root = existing_directory(&path).map_err(|found| match found {
                Found::Nothing => ConfigError::SharePathNotFound {
                    share: name.clone(),
                    path: path.clone(),
                },
                Found::NotDirectory => ConfigError::SharePathNotDirectory {
                    share: name.clone(),
                    path: path.clone(),
                },
            })?;
            // The folder may pass through a symlink: what it resolves to must
            // still be a folder of its volume.
            let resolved = root
                .strip_prefix(volume_root)
                .map_err(|_| bad_folder("it resolves outside its volume"))?;
            check_folder(resolved).map_err(bad_folder)?;
            share_roots.push((name, root));
        }
        if let Some((first, second)) = overlapping(&share_roots) {
            return Err(ConfigError::OverlappingShares {
                first: first.clone(),
                second: second.clone(),
            });
        }

        Ok(())
    }

    /// The configured shares as handlers see them, with the home share where
    /// a volume declares homes. Call it on a configuration
    /// [`validate`](Self::validate) accepted: a share on an unknown volume,
    /// and an invalid homes template, are left out.
    pub fn resolve_shares(&self) -> HashMap<String, Share> {
        let shares = self.shares.iter().filter_map(|(name, share)| {
            let volume = self.volumes.get(&share.volume)?;
            Some((
                name.clone(),
                Share {
                    path: volume.path.join(&share.folder),
                    homes: false,
                    volume: volume.path.clone(),
                    journals: journals_of(&volume.path),
                },
            ))
        });
        let homes = self.volumes.values().filter_map(|volume| {
            let folder = homes_folder(volume.homes.as_deref()?).ok()?;
            Some((
                HOME_SHARE.to_string(),
                Share {
                    path: volume.path.join(folder),
                    homes: true,
                    volume: volume.path.clone(),
                    journals: journals_of(&volume.path),
                },
            ))
        });
        shares.chain(homes).collect()
    }
}

/// Why a path is not an existing directory.
enum Found {
    Nothing,
    NotDirectory,
}

/// `path` with every symlink resolved, where it is an existing directory.
fn existing_directory(path: &Path) -> Result<PathBuf, Found> {
    let resolved = path.canonicalize().map_err(|_| Found::Nothing)?;
    if resolved.is_dir() {
        Ok(resolved)
    } else {
        Err(Found::NotDirectory)
    }
}

/// Refuse a volume or share name that is not 1 to 64 lowercase ASCII
/// letters, digits, `-` and `_`. A share's name is a URL path segment and a
/// metric label.
fn check_name(kind: &'static str, name: &str) -> Result<(), ConfigError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(ConfigError::BadName {
            kind,
            name: name.to_string(),
        })
    }
}

/// Refuse a share folder that is not a plain relative path below its volume's
/// root, or that is the reserved server-state folder or inside it.
fn check_folder(folder: &Path) -> Result<(), &'static str> {
    let mut components = folder.components().peekable();
    match components.peek() {
        None => return Err("it is the volume's root"),
        Some(Component::Normal(first)) if *first == RESERVED_FOLDER => {
            return Err("it is reserved for server state");
        }
        _ => {}
    }
    if components.all(|c| matches!(c, Component::Normal(_))) {
        Ok(())
    } else {
        Err("it must be a relative path with no '.' or '..'")
    }
}

/// The folder a `homes` template keeps the homes in: the template with its
/// trailing `/{username}` removed, which must be a share folder in its own
/// right.
fn homes_folder(template: &str) -> Result<&Path, &'static str> {
    let folder = template
        .strip_suffix(HOMES_PLACEHOLDER)
        .ok_or("it must end in '/{username}'")?;
    if folder.contains(['{', '}']) {
        return Err("only its last component may be '{username}'");
    }
    let folder = Path::new(folder);
    check_folder(folder)?;
    Ok(folder)
}

/// Two of `roots` where one is, or is inside, the other.
fn overlapping<'a>(roots: &[(&'a String, PathBuf)]) -> Option<(&'a String, &'a String)> {
    roots.iter().enumerate().find_map(|(i, (first, a))| {
        roots[i + 1..]
            .iter()
            .find(|(_, b)| a.starts_with(b) || b.starts_with(a))
            .map(|(second, _)| (*first, *second))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeSet;

    const EXAMPLE: &str = include_str!("../config.example.toml");

    /// The example with every commented-out `# key = value` option enabled.
    fn uncommented_example() -> String {
        let mut uncommented = String::new();
        for line in EXAMPLE.lines() {
            let line = line.trim();
            match line.strip_prefix("# ") {
                Some(option)
                    if option.split_once(" = ").is_some_and(|(key, _)| {
                        key.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                    }) =>
                {
                    uncommented.push_str(option)
                }
                _ => uncommented.push_str(line),
            }
            uncommented.push('\n');
        }
        uncommented
    }

    /// Every dotted key path in `value`, tables included.
    fn key_paths(value: &toml::Value) -> BTreeSet<String> {
        fn walk(value: &toml::Value, prefix: &str, out: &mut BTreeSet<String>) {
            if let toml::Value::Table(table) = value {
                for (key, value) in table {
                    let path = format!("{prefix}{key}");
                    walk(value, &format!("{path}."), out);
                    out.insert(path);
                }
            }
        }
        let mut out = BTreeSet::new();
        walk(value, "", &mut out);
        out
    }

    /// The example parses as it stands.
    #[test]
    fn test_example_config_parses() {
        let config: ServerConfig = toml::from_str(EXAMPLE).unwrap();
        assert_eq!(config.volumes["local"].path, Path::new("./test"));
        assert_eq!(config.shares["files"].mode, ShareMode::Plaintext);
    }

    /// The example is checked against the schema: with its commented-out
    /// options enabled it names exactly the keys the schema has, no more (the
    /// schema refuses unknown keys) and no fewer (serializing what was parsed
    /// writes every field back).
    #[test]
    fn test_example_config_documents_the_schema() {
        let text = uncommented_example();
        let config: ServerConfig = toml::from_str(&text).unwrap();
        let documented = key_paths(&toml::from_str(&text).unwrap());
        let schema = key_paths(&toml::Value::try_from(&config).unwrap());
        assert_eq!(documented, schema);
        assert!(config.logging.access_log);
        assert!(config.server.workdir.is_some());
        let oidc = config.oidc.unwrap();
        assert!(oidc.client_secret_file.is_some() && oidc.admin_group.is_some());
    }

    /// The Kubernetes base's config parses against the schema and puts its
    /// files where the StatefulSet mounts them.
    #[test]
    fn test_kubernetes_config_parses() {
        let config: ServerConfig =
            toml::from_str(include_str!("../../deploy/k8s/base/config.toml")).unwrap();
        assert_eq!(
            config.server.workdir.as_deref(),
            Some(Path::new("/var/lib/stratus"))
        );
        assert!(config.tls.cert_file.starts_with("/etc/stratus/tls"));
        assert!(config.tls.key_file.starts_with("/etc/stratus/tls"));
        assert_eq!(config.volumes["data"].path, Path::new("/srv/stratus/data"));
        assert_eq!(config.shares["files"].volume, "data");
    }

    /// A temporary directory holding TLS files and a volume, to write
    /// configurations against.
    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("cert.pem"), "").unwrap();
            std::fs::write(dir.path().join("key.pem"), "").unwrap();
            std::fs::create_dir(dir.path().join("vol")).unwrap();
            Self { dir }
        }

        /// A path inside the fixture.
        fn path(&self, relative: &str) -> PathBuf {
            self.dir.path().join(relative)
        }

        /// Create the directory `relative` inside the fixture.
        fn mkdir(&self, relative: &str) {
            std::fs::create_dir_all(self.path(relative)).unwrap();
        }

        /// Load a configuration of `rest` after a valid server and TLS
        /// section, as startup does.
        fn load(&self, rest: &str) -> Result<ServerConfig, ConfigError> {
            let text = format!(
                "[server]\n[tls]\ncert_file = {:?}\nkey_file = {:?}\n{rest}",
                self.path("cert.pem"),
                self.path("key.pem"),
            );
            let file = self.path("config.toml");
            std::fs::write(&file, text).unwrap();
            ServerConfig::from_file(file)
        }

        /// A volume named `vol` at the fixture's `vol` directory.
        fn volume(&self) -> String {
            format!("[volumes.vol]\npath = {:?}\n", self.path("vol"))
        }
    }

    /// A plaintext share `name` on volume `vol` at `folder`.
    fn share(name: &str, folder: &str) -> String {
        format!("[shares.{name}]\nvolume = \"vol\"\nfolder = {folder:?}\nmode = \"plaintext\"\n")
    }

    #[test]
    fn test_shares_resolve_to_their_volume_folder() {
        let fx = Fixture::new();
        fx.mkdir("vol/photos/2024");
        fx.mkdir("vol/docs");
        let config = fx
            .load(&format!(
                "{}{}{}",
                fx.volume(),
                share("photos", "photos/2024"),
                share("docs", "docs")
            ))
            .unwrap();
        let shares = config.resolve_shares();
        assert_eq!(shares.len(), 2);
        assert_eq!(shares["photos"].path, fx.path("vol").join("photos/2024"));
        assert_eq!(shares["docs"].path, fx.path("vol").join("docs"));
        assert_eq!(
            shares["docs"].journals,
            fx.path("vol").join(".stratus/journal")
        );
    }

    /// Unknown keys, and the options this schema dropped, stop startup.
    #[test]
    fn test_unknown_and_removed_keys_are_refused() {
        let fx = Fixture::new();
        fx.mkdir("vol/s");
        let base = format!("{}{}", fx.volume(), share("s", "s"));
        for extra in [
            "guest_ok = true",
            "read_list = [\"alice\"]",
            "write_list = []",
            "admin_list = []",
            "deny_list = []",
            "read_only = true",
            "enabled = true",
            "browseable = true",
            "path = \"/srv\"",
            "follow_symlinks = true",
            "hide_dot_files = true",
            "max_file_size = 4",
            "max_connections = 4",
            "file_locking = true",
            "mount_point = \"/x\"",
            "versioning = true",
            "description = \"d\"",
        ] {
            let result = fx.load(&format!("{base}{extra}\n"));
            assert!(
                matches!(result, Err(ConfigError::ParseError(_))),
                "{extra}: {result:?}"
            );
        }
        for section in [
            "[bogus]\n",
            "[volumes.vol2]\npath = \"/\"\nenabled = true\n",
        ] {
            let result = fx.load(&format!("{base}{section}"));
            assert!(
                matches!(result, Err(ConfigError::ParseError(_))),
                "{section}: {result:?}"
            );
        }
    }

    /// A share states its mode: there is no default to drift from.
    #[test]
    fn test_share_mode_is_required() {
        let fx = Fixture::new();
        fx.mkdir("vol/s");
        let result = fx.load(&format!(
            "{}[shares.s]\nvolume = \"vol\"\nfolder = \"s\"\n",
            fx.volume()
        ));
        assert!(
            matches!(result, Err(ConfigError::ParseError(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_e2ee_share_is_refused_until_implemented() {
        let fx = Fixture::new();
        fx.mkdir("vol/s");
        let result = fx.load(&format!(
            "{}[shares.s]\nvolume = \"vol\"\nfolder = \"s\"\nmode = \"e2ee\"\n",
            fx.volume()
        ));
        assert!(
            matches!(result, Err(ConfigError::UnsupportedShareOption { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn test_share_on_unknown_volume_is_refused() {
        let fx = Fixture::new();
        let result = fx.load(&share("s", "s"));
        assert!(
            matches!(result, Err(ConfigError::UnknownVolume { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn test_bad_names_are_refused() {
        let fx = Fixture::new();
        fx.mkdir("vol/s");
        for rest in [
            format!("{}{}", fx.volume(), share("Upper", "s")),
            format!("{}{}", fx.volume(), share("\"with space\"", "s")),
            format!("{}{}", fx.volume(), share(&"a".repeat(65), "s")),
            format!("[volumes.\"a.b\"]\npath = {:?}\n", fx.path("vol")),
        ] {
            let result = fx.load(&rest);
            assert!(
                matches!(result, Err(ConfigError::BadName { .. })),
                "{rest}: {result:?}"
            );
        }
    }

    /// A folder is a plain relative path strictly inside its volume, and not
    /// the reserved server-state folder.
    #[test]
    fn test_bad_folders_are_refused() {
        let fx = Fixture::new();
        fx.mkdir("vol/.stratus/x");
        for folder in [
            "",
            ".",
            "..",
            "../vol",
            "a/../..",
            "/etc",
            ".stratus",
            ".stratus/x",
        ] {
            let result = fx.load(&format!("{}{}", fx.volume(), share("s", folder)));
            assert!(
                matches!(result, Err(ConfigError::BadFolder { .. })),
                "{folder:?}: {result:?}"
            );
        }
    }

    /// A folder reached through a symlink must still resolve to a folder of
    /// its volume.
    #[test]
    fn test_folder_symlink_leaving_its_volume_is_refused() {
        let fx = Fixture::new();
        fx.mkdir("outside");
        fx.mkdir("vol/.stratus");
        std::os::unix::fs::symlink(fx.path("outside"), fx.path("vol/out")).unwrap();
        std::os::unix::fs::symlink(fx.path("vol"), fx.path("vol/root")).unwrap();
        std::os::unix::fs::symlink(fx.path("vol/.stratus"), fx.path("vol/state")).unwrap();
        for folder in ["out", "root", "state"] {
            let result = fx.load(&format!("{}{}", fx.volume(), share("s", folder)));
            assert!(
                matches!(result, Err(ConfigError::BadFolder { .. })),
                "{folder}: {result:?}"
            );
        }
    }

    #[test]
    fn test_missing_directories_are_refused() {
        let fx = Fixture::new();
        std::fs::write(fx.path("vol/file"), "").unwrap();

        let result = fx.load(&format!("{}{}", fx.volume(), share("s", "missing")));
        assert!(
            matches!(result, Err(ConfigError::SharePathNotFound { .. })),
            "{result:?}"
        );
        let result = fx.load(&format!("{}{}", fx.volume(), share("s", "file")));
        assert!(
            matches!(result, Err(ConfigError::SharePathNotDirectory { .. })),
            "{result:?}"
        );
        let result = fx.load(&format!(
            "[volumes.v]\npath = {:?}\n",
            fx.path("no-such-volume")
        ));
        assert!(
            matches!(result, Err(ConfigError::VolumePathNotFound { .. })),
            "{result:?}"
        );
        let result = fx.load(&format!("[volumes.v]\npath = {:?}\n", fx.path("vol/file")));
        assert!(
            matches!(result, Err(ConfigError::VolumePathNotDirectory { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn test_overlapping_shares_are_refused() {
        let fx = Fixture::new();
        fx.mkdir("vol/a/b");
        for (first, second) in [("a", "a/b"), ("a", "a"), ("a/b", "a")] {
            let result = fx.load(&format!(
                "{}{}{}",
                fx.volume(),
                share("one", first),
                share("two", second)
            ));
            assert!(
                matches!(result, Err(ConfigError::OverlappingShares { .. })),
                "{first} {second}: {result:?}"
            );
        }
    }

    #[test]
    fn test_oidc_issuer_must_be_https_or_loopback() {
        let fx = Fixture::new();
        let oidc = |issuer: &str| format!("[oidc]\nissuer = {issuer:?}\nclient_id = \"s\"\n");
        for good in [
            "https://idp.example/realms/home",
            "http://127.0.0.1:8080",
            "http://[::1]:8080/x",
            "http://localhost:9000",
        ] {
            let config = fx.load(&oidc(good)).unwrap();
            assert_eq!(config.oidc.unwrap().scopes[0], "openid");
        }
        for bad in [
            "http://idp.example",
            "https://idp.example/?a=b",
            "https://idp.example/#f",
            "idp.example",
        ] {
            let result = fx.load(&oidc(bad));
            assert!(
                matches!(result, Err(ConfigError::BadOidc(_))),
                "{bad}: {result:?}"
            );
        }
        let result = fx.load("[oidc]\nissuer = \"https://idp\"\nclient_id = \"\"\n");
        assert!(matches!(result, Err(ConfigError::BadOidc(_))), "{result:?}");
        let result = fx.load(&format!(
            "{}client_secret_file = {:?}\n",
            oidc("https://idp"),
            fx.path("missing-secret")
        ));
        assert!(matches!(result, Err(ConfigError::BadOidc(_))), "{result:?}");
    }

    #[test]
    fn test_session_lifetimes_must_nest() {
        let fx = Fixture::new();
        for bad in [
            "access_token_lifetime = 0",
            "identity_max_age = 0",
            "access_token_lifetime = 100\nsession_lifetime = 50",
            "session_lifetime = 9223372036854775807",
        ] {
            let result = fx.load(&format!("[sessions]\n{bad}\n"));
            assert!(
                matches!(result, Err(ConfigError::BadSessions(_))),
                "{bad}: {result:?}"
            );
        }
        let config = fx.load("").unwrap();
        assert!(config.oidc.is_none());
        assert_eq!(config.sessions.access_token_lifetime, 600);
    }

    /// Volume `vol` declaring `homes = template`.
    fn homes(fx: &Fixture, template: &str) -> String {
        format!("{}homes = {template:?}\n", fx.volume())
    }

    #[test]
    fn test_homes_resolve_to_the_home_share() {
        let fx = Fixture::new();
        fx.mkdir("vol/users");
        fx.mkdir("vol/docs");
        let config = fx
            .load(&format!(
                "{}{}",
                homes(&fx, "users/{username}"),
                share("docs", "docs")
            ))
            .unwrap();
        let shares = config.resolve_shares();
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[HOME_SHARE].path, fx.path("vol").join("users"));
        assert!(shares[HOME_SHARE].homes);
        assert!(!shares["docs"].homes);
    }

    #[test]
    fn test_bad_homes_templates_are_refused() {
        let fx = Fixture::new();
        fx.mkdir("vol/users/x");
        fx.mkdir("vol/.stratus");
        fx.mkdir("outside");
        std::os::unix::fs::symlink(fx.path("outside"), fx.path("vol/out")).unwrap();
        for template in [
            "users",
            "{username}",
            "/{username}",
            "users/{username}/files",
            "users/{username}x",
            "{username}/{username}",
            "users/{group}/{username}",
            "../users/{username}",
            "/srv/users/{username}",
            ".stratus/{username}",
            "missing/{username}",
            "out/{username}",
        ] {
            let result = fx.load(&homes(&fx, template));
            assert!(
                matches!(result, Err(ConfigError::BadHomes { .. })),
                "{template}: {result:?}"
            );
        }
        fx.load(&homes(&fx, "users/x/{username}")).unwrap();
    }

    #[test]
    fn test_only_one_volume_declares_homes() {
        let fx = Fixture::new();
        fx.mkdir("vol/users");
        fx.mkdir("vol2/users");
        let result = fx.load(&format!(
            "{}[volumes.vol2]\npath = {:?}\nhomes = \"users/{{username}}\"\n",
            homes(&fx, "users/{username}"),
            fx.path("vol2")
        ));
        assert!(
            matches!(result, Err(ConfigError::BadHomes { .. })),
            "{result:?}"
        );
    }

    /// No share may hold the homes or sit among them, and none may take the
    /// home share's name.
    #[test]
    fn test_shares_stay_clear_of_the_homes() {
        let fx = Fixture::new();
        fx.mkdir("vol/users/alice");
        for folder in ["users", "users/alice"] {
            let result = fx.load(&format!(
                "{}{}",
                homes(&fx, "users/{username}"),
                share("s", folder)
            ));
            assert!(
                matches!(result, Err(ConfigError::OverlappingShares { .. })),
                "{folder}: {result:?}"
            );
        }
        fx.mkdir("vol/h");
        let result = fx.load(&format!(
            "{}{}",
            homes(&fx, "users/{username}"),
            share(HOME_SHARE, "h")
        ));
        assert!(
            matches!(result, Err(ConfigError::ReservedShareName(_))),
            "{result:?}"
        );
    }

    /// Without a volume declaring homes, `home` is an ordinary share name:
    /// a configuration that already uses it still starts.
    #[test]
    fn test_home_is_an_ordinary_share_name_without_homes() {
        let fx = Fixture::new();
        fx.mkdir("vol/h");
        let config = fx
            .load(&format!("{}{}", fx.volume(), share(HOME_SHARE, "h")))
            .unwrap();
        let shares = config.resolve_shares();
        assert!(!shares[HOME_SHARE].homes);
        assert_eq!(shares[HOME_SHARE].path, fx.path("vol").join("h"));
    }

    #[test]
    fn test_overlapping_volumes_are_refused() {
        let fx = Fixture::new();
        fx.mkdir("vol/inner");
        let result = fx.load(&format!(
            "{}[volumes.inner]\npath = {:?}\n",
            fx.volume(),
            fx.path("vol/inner")
        ));
        assert!(
            matches!(result, Err(ConfigError::OverlappingVolumes { .. })),
            "{result:?}"
        );
    }
}
