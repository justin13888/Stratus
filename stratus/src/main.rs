use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use eyre::{Result, eyre};
use kynos::middleware::limits::body_size::BodySize;
use kynos::openapi::Info;
use kynos::prelude::*;
use kynos::router::sealed::Sealed;
use kynos::router::service::Service;
use kynos::server::Running;
use kynos::server::protocol::http2::{Http2Config, Http2FlowControl, Http2KeepAlive};
use kynos::server::shutdown::Shutdown;
use kynos::server::tcp::TcpKeepAlive;
use listenfd::ListenFd;
use serde::Serialize;
use tracing::{error, info, warn};

mod adopt;
mod auth;
mod config;
mod db;
mod errors;
mod leases;
mod logging;
mod metrics;
mod middleware;
mod names;
mod network;
mod shares;
mod tls;
mod vfs;
mod watcher;

#[cfg(test)]
mod path_props;
#[cfg(test)]
mod test_utils;

use auth::{AccessToken, AuthService};
use config::ServerConfig;
use metrics::MetricsHandle;
use shares::LocalShares;

/// The version of the API contract the emitted OpenAPI document states.
///
/// Bumped when the contract changes, independently of the crate's version, so
/// a release does not by itself change the checked-in document.
pub const API_VERSION: &str = "0.1.0";

/// What handlers are given: everything a request may need, built once.
#[derive(Clone, Provider)]
pub struct App {
    shares: LocalShares,
    /// Sign-in and sessions; the authenticator of every signed-in operation.
    #[provide(authenticates = AccessToken, provided)]
    auth: AuthService,
    health: HealthProbe,
    metrics: MetricsHandle,
}

impl App {
    fn new(
        shares: &HashMap<String, config::Share>,
        metrics: MetricsHandle,
        auth: AuthService,
    ) -> Self {
        let health = HealthProbe(Arc::new(
            shares
                .iter()
                .map(|(name, share)| (name.clone(), share.path.clone()))
                .collect(),
        ));
        Self {
            shares: LocalShares::new(
                shares.clone(),
                vfs::backend::LocalFs::new(),
                auth.store().clone(),
            ),
            auth,
            health,
            metrics,
        }
    }
}

/// The paths of the shares, which `/health` checks are reachable.
#[derive(Clone)]
pub struct HealthProbe(Arc<Vec<(String, PathBuf)>>);

/// What `/health` reports.
#[derive(Schema, Serialize)]
pub struct HealthReport {
    /// `ok` when every share is reachable, `degraded` otherwise.
    status: HealthStatus,
    /// The shares whose directory cannot be reached.
    unavailable_shares: Vec<String>,
}

/// The server's overall health.
#[derive(Schema, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Degraded,
}

/// What `/health` answers with.
#[derive(Reply)]
pub enum Health {
    /// Every share is reachable.
    #[reply(status = 200, description = "every share is reachable")]
    Ok(HealthReport),
    /// At least one share is unreachable.
    #[reply(status = 503, description = "a share is unreachable")]
    Degraded(HealthReport),
}

/// Reports whether the server can reach every share.
#[kynos::get("/health")]
async fn health(Inject(probe): Inject<HealthProbe>) -> Health {
    let mut unavailable = Vec::new();
    for (name, path) in probe.0.as_ref() {
        if tokio::fs::metadata(path).await.is_err() {
            unavailable.push(name.clone());
        }
    }
    if unavailable.is_empty() {
        Health::Ok(HealthReport {
            status: HealthStatus::Ok,
            unavailable_shares: vec![],
        })
    } else {
        Health::Degraded(HealthReport {
            status: HealthStatus::Degraded,
            unavailable_shares: unavailable,
        })
    }
}

/// Every operation the server answers, under the interceptor stack.
///
/// The API document is this router's description, so everything that shapes
/// it is fixed here or in `middleware`; configuration only tunes values.
pub fn router(middleware: &middleware::MiddlewareConfig, max_upload: u64) -> Result<Sealed<App>> {
    let stack = middleware::Stack::new(middleware)
        .map_err(|e| eyre!("Failed to build the interceptors: {e}"))?;
    let router = middleware::observe(Router::<App>::new(), middleware)
        .info(Info::new("Stratus", API_VERSION))
        .intercept(stack.server_header)
        .intercept(stack.security_headers)
        .intercept(stack.compression)
        .intercept(stack.timeout)
        .intercept(stack.rate_limit)
        .mount(kynos::routes![
            health,
            metrics::render_metrics,
            auth::start_sign_in,
            auth::complete_sign_in,
            auth::refresh,
            auth::sign_out,
            auth::me,
            auth::list_sessions,
            auth::revoke_session,
            shares::list_share_root,
            shares::list_share_directory,
            shares::get_entry,
            shares::nodes::get_root,
            shares::nodes::get_node,
            shares::nodes::list_children,
            shares::nodes::lookup_child,
            shares::nodes::read_content,
            shares::nodes::tree::create_directory,
            shares::nodes::tree::move_node,
            shares::nodes::trash::delete_node,
            shares::nodes::trash::list_trash,
            shares::nodes::trash::restore_trash_item,
            shares::nodes::feed::watch_changes,
            shares::nodes::leases::acquire_lease,
            shares::nodes::leases::renew_lease,
            shares::nodes::leases::release_lease,
            shares::list_grants,
            shares::set_grant,
            shares::revoke_grant,
        ])
        // The guard first, then the limit: a caller without a token is
        // refused from the head, before the limit buffers the body.
        .group(
            Group::new("/")
                .guard_first()
                .intercept(BodySize::new(max_upload))
                .mount(kynos::routes![shares::put_entry]),
        );
    Ok(router.seal())
}

/// How to invoke the binary.
const USAGE: &str = "usage: stratus [adopt [--dry-run] | reconcile | grants ...]";

/// What the command line asks for. Every command reads `./config.toml`.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// `stratus`: serve the configured shares.
    Serve,
    /// `stratus adopt [--dry-run]`: adopt every configured volume, or with
    /// `--dry-run` only report what adoption would do.
    Adopt { dry_run: bool },
    /// `stratus reconcile`: repair drift on every adopted volume and report
    /// it as an error.
    Reconcile,
    /// `stratus grants ...`: list, set or revoke a share's grants, or show
    /// the record of changes to them, in the state store directly.
    Grants(shares::grants::GrantsCommand),
}

/// The command the arguments after the program name ask for.
fn parse_command(args: &[String]) -> Result<Command> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => Ok(Command::Serve),
        ["adopt"] => Ok(Command::Adopt { dry_run: false }),
        ["adopt", "--dry-run"] => Ok(Command::Adopt { dry_run: true }),
        ["reconcile"] => Ok(Command::Reconcile),
        ["grants", rest @ ..] => shares::grants::GrantsCommand::parse(rest)
            .map(Command::Grants)
            .ok_or_else(|| eyre!("usage: {}", shares::grants::USAGE)),
        _ => Err(eyre!("{USAGE}")),
    }
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    color_eyre::install()?;
    // Load environment variables from .env file if present
    dotenvy::dotenv().ok();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = parse_command(&args)?;
    let config = ServerConfig::from_file("./config.toml")?;
    match command {
        Command::Serve => run_server(config).await.map(|()| ExitCode::SUCCESS),
        Command::Adopt { dry_run } => Ok(exit_code(adopt::run(&config.volumes, dry_run))),
        Command::Reconcile => Ok(exit_code(adopt::reconcile::run(&config.volumes))),
        Command::Grants(grants) => {
            let workdir = config
                .server
                .workdir
                .clone()
                .unwrap_or_else(|| PathBuf::from("."));
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            shares::grants::run_cli(
                &grants,
                &config.resolve_shares(),
                &workdir,
                rustix::process::getuid().as_raw(),
                now,
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The exit code of a command that succeeded or not.
fn exit_code(success: bool) -> ExitCode {
    if success {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Serve the shares `config` declares until a shutdown signal.
async fn run_server(config: ServerConfig) -> Result<()> {
    let shares = config.resolve_shares();

    let ServerConfig {
        server: server_settings,
        tls: tls_config,
        http2: http2_config,
        logging: logging_config,
        network: network_config,
        security: security_config,
        oidc: oidc_config,
        sessions: sessions_config,
        trash: trash_config,
        volumes,
        shares: _,
    } = config;

    logging::init_logger(&logging_config)?;

    info!("Configuration loaded successfully");
    info!(
        "Server: {}:{}",
        server_settings.bind_address, server_settings.port
    );
    info!(
        "HTTP/2: max_concurrent_streams={}, keepalive={}s",
        http2_config.max_concurrent_streams, http2_config.keepalive_interval
    );
    info!(
        "Network: max_connections={}, timeout={}s",
        network_config.max_connections, network_config.connection_timeout
    );
    info!(
        "Volumes: {} configured; shares: {} configured",
        volumes.len(),
        shares.len()
    );

    let metrics_handle = MetricsHandle(metrics::init_metrics_exporter()?);

    let workdir = server_settings
        .workdir
        .as_deref()
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(workdir)
        .map_err(|e| eyre!("Failed to create working directory {:?}: {}", workdir, e))?;
    info!("Working directory: {:?}", workdir);

    let (store, _snapshots) = db::start(workdir).map_err(|e| {
        eyre!(
            "Failed to open the state store {:?}: {}",
            workdir.join(db::FILE_NAME),
            e
        )
    })?;

    let oidc = match &oidc_config {
        Some(oidc_config) => {
            info!(
                "Sign-in: OpenID Connect through {} as client {:?}",
                oidc_config.issuer, oidc_config.client_id
            );
            Some(auth::oidc::Oidc::new(oidc_config)?)
        }
        None => {
            warn!("No [oidc] section: nobody can sign in, so every share request is refused");
            None
        }
    };
    let auth = AuthService::new(
        store,
        oidc,
        &sessions_config,
        oidc_config.and_then(|c| c.admin_group),
    );

    for (name, share) in &shares {
        info!("Share '{}': {:?}", name, share.path);
    }
    // Detached: serving never waits for the scans.
    drop(adopt::reconcile::at_startup(&volumes));

    let middleware_config = middleware::MiddlewareConfig::from_app_config(
        &security_config,
        &network_config,
        &logging_config,
        &server_settings.server_name,
    );
    let app = App::new(&shares, metrics_handle, auth);
    // Held while the server runs: the change feeds stop when it is dropped.
    let _watching = shares::nodes::feed::watch(&app.shares);
    shares::nodes::trash::purge_periodically(app.shares.clone(), trash_config.retention());
    let service = router(&middleware_config, network_config.max_request_size)?
        .build(app)
        .map_err(|e| eyre!("Failed to build the service: {e}"))?;

    let bind_addr = SocketAddr::from((server_settings.bind_address, server_settings.port));
    let listener = acquire_listener(bind_addr, &network_config)?;
    info!("Server listening on {}", listener.local_addr()?);

    let transport = Transport::new(&http2_config, &network_config)?;
    serve(
        service,
        listener,
        &tls_config,
        &transport,
        Shutdown::signals(),
    )
    .await
}

/// The transport settings every server generation is given.
#[derive(Debug, Clone)]
struct Transport {
    http2: Http2Config,
    max_connections: NonZeroUsize,
    tcp_keepalive: Option<TcpKeepAlive>,
    drain: Duration,
}

impl Transport {
    fn new(http2: &config::Http2Config, network: &config::NetworkConfig) -> Result<Self> {
        let keep_alive = (http2.keepalive_interval > 0).then(|| {
            Http2KeepAlive::new(
                Duration::from_secs(http2.keepalive_interval),
                Duration::from_secs(http2.keepalive_timeout),
            )
        });
        Ok(Self {
            http2: Http2Config::default()
                .max_concurrent_streams(http2.max_concurrent_streams)
                .flow_control(Http2FlowControl::Fixed {
                    initial_stream_window_size: http2.initial_stream_window_size,
                    initial_connection_window_size: http2.initial_connection_window_size,
                })
                .keep_alive(keep_alive),
            max_connections: NonZeroUsize::new(network.max_connections)
                .ok_or_else(|| eyre!("network.max_connections must be at least 1"))?,
            tcp_keepalive: network.tcp_keepalive.then(|| {
                TcpKeepAlive::default().idle(Duration::from_secs(network.tcp_keepalive_interval))
            }),
            drain: Duration::from_secs(network.connection_timeout),
        })
    }
}

/// Start one server generation on `listener` with the certificate in `tls`.
async fn start(
    service: &Service<App>,
    listener: &std::net::TcpListener,
    tls: kynos::server::tls::TlsConfig,
    transport: &Transport,
    shutdown: &Shutdown,
) -> Result<Running<App>> {
    let listener = listener
        .try_clone()
        .map_err(|e| eyre!("Failed to share the listening socket: {e}"))?;
    let bound = kynos::server::Server::new(service.clone())
        .listener(listener)
        .tls(tls)
        .http2(transport.http2)
        .max_connections(transport.max_connections)
        .tcp_keepalive(transport.tcp_keepalive)
        .shutdown_timeout(transport.drain)
        .graceful_shutdown(shutdown.clone())
        .prepare()
        .await
        .map_err(|e| eyre!("Failed to start the server: {e}"))?;
    Ok(bound.spawn())
}

/// Serve HTTP/2 over TLS on `listener` until `shutdown` begins.
///
/// When the certificate or key file changes, a new generation is started on
/// the same socket with the new certificate and the previous one drains: new
/// connections get the new certificate, and requests in flight finish. A
/// certificate that fails to load or build keeps the running generation.
///
/// Each generation enforces `max_connections` on its own, so during a drain
/// the open connections may exceed it: kynos offers no cap shared between
/// servers, nor a certificate swapped under a running one.
async fn serve(
    service: Service<App>,
    listener: std::net::TcpListener,
    tls_config: &config::TlsConfig,
    transport: &Transport,
    shutdown: Shutdown,
) -> Result<()> {
    let mut draining = tokio::task::JoinSet::new();
    let mut current = start(
        &service,
        &listener,
        tls::load(tls_config)?,
        transport,
        &shutdown,
    )
    .await?;
    info!("Server ready to accept HTTP/2 over TLS connections");

    let mut reloads = match tls::watch(tls_config) {
        Ok(rx) => {
            info!("TLS cert hot-reloading enabled");
            Some(rx)
        }
        Err(e) => {
            warn!("Failed to start TLS cert watcher: {}", e);
            warn!("TLS certificates will not be hot-reloaded on changes");
            None
        }
    };

    loop {
        tokio::select! {
            begun = shutdown.begun() => {
                begun.map_err(|e| eyre!("Failed to listen for shutdown signals: {e}"))?;
                info!("Shutting down; draining for up to {:?}", transport.drain);
                break;
            }
            Some(()) = async {
                match reloads.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                let next = match tls::load(tls_config) {
                    Ok(tls) => start(&service, &listener, tls, transport, &shutdown).await,
                    Err(e) => Err(e),
                };
                match next {
                    Ok(next) => {
                        let previous = std::mem::replace(&mut current, next);
                        draining.spawn(async move {
                            if let Err(e) = previous.shutdown().await {
                                warn!("Previous server generation stopped with an error: {e}");
                            }
                        });
                        info!("TLS certificates reloaded successfully");
                    }
                    Err(e) => {
                        error!("Failed to reload TLS certificates: {}", e);
                        error!("Keeping existing TLS configuration");
                    }
                }
            }
        }
    }

    let stopped = current
        .shutdown()
        .await
        .map_err(|e| eyre!("Server error: {e}"));
    // Generations replaced by a reload are draining under the same shutdown;
    // returning before them would cut their connections off.
    while draining.join_next().await.is_some() {}
    info!("Server stopped: {:?}", stopped?);
    Ok(())
}

/// Obtain a bound TCP listener, preferring a systemfd-passed socket (for
/// zero-downtime dev reloads) and falling back to a freshly configured socket.
fn acquire_listener(
    bind_addr: SocketAddr,
    network_config: &config::NetworkConfig,
) -> Result<std::net::TcpListener> {
    let mut listenfd = ListenFd::from_env();
    match listenfd
        .take_tcp_listener(0)
        .map_err(|e| eyre!("Failed to check systemfd listener: {}", e))?
    {
        Some(listener) => {
            info!("Using systemfd listener");
            Ok(listener)
        }
        None => network::configure_socket(bind_addr, network_config),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use http_body_util::{BodyExt, Empty};
    use kynos::http::StatusCode;
    use kynos::test::TestClient;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use tokio_rustls::rustls::{self, ClientConfig, DigitallySignedStruct, SignatureScheme};

    use super::*;
    use crate::middleware::MiddlewareConfig;
    use crate::test_utils::share_at;

    /// The router the default configuration builds.
    fn default_router() -> Sealed<App> {
        router(
            &MiddlewareConfig::default(),
            config::NetworkConfig::default().max_request_size,
        )
        .unwrap()
    }

    #[test]
    fn test_parse_command() {
        let parse = |args: &[&str]| {
            parse_command(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).ok()
        };
        assert_eq!(parse(&[]), Some(Command::Serve));
        assert_eq!(parse(&["adopt"]), Some(Command::Adopt { dry_run: false }));
        assert_eq!(parse(&["reconcile"]), Some(Command::Reconcile));
        assert_eq!(
            parse(&["grants", "list", "docs"]),
            Some(Command::Grants(shares::grants::GrantsCommand::List {
                share: "docs".to_string()
            }))
        );
        assert_eq!(parse(&["grants", "list"]), None);
        assert_eq!(
            parse(&["adopt", "--dry-run"]),
            Some(Command::Adopt { dry_run: true })
        );
        for bad in [
            &["--dry-run"][..],
            &["adopt", "-n"],
            &["adopt", "x", "y"],
            &["serve"],
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    fn app(shares: HashMap<String, config::Share>) -> App {
        App::new(
            &shares,
            MetricsHandle::detached(),
            auth::testing::service(None, None),
        )
    }

    fn client(shares: HashMap<String, config::Share>) -> TestClient<App> {
        TestClient::new(default_router().build(app(shares)).unwrap())
    }

    /// The document is the router's description, checked in at the
    /// repository root. Regenerate it with `KYNOS_UPDATE_DOCUMENTS=1`.
    #[test]
    fn test_openapi_document_is_checked_in() {
        let document = default_router().openapi().unwrap();
        let json = document.to_canonical_json().unwrap();
        assert!(
            !json.contains("x-kynos-document-not-authoritative"),
            "the document is stamped non-authoritative"
        );
        assert!(!json.contains("x-kynos-opaque"), "an operation is opaque");
        kynos::test::document::assert_file_matches("../openapi.json", &document);
    }

    /// Configuration tunes values; it never changes the contract.
    #[test]
    fn test_document_does_not_depend_on_configuration() {
        let tuned = MiddlewareConfig {
            server_name: "Elsewhere".to_string(),
            hsts_max_age: Duration::from_secs(60),
            hsts_include_subdomains: false,
            compression_min_size: 1,
            rate_limiting_enabled: true,
            rate_limit: 5,
            rate_limit_burst: 0,
            trust_proxy_headers: true,
            request_timeout: Duration::from_secs(1),
            metrics_enabled: false,
            access_log_enabled: true,
        };
        let default = default_router().openapi().unwrap().to_canonical_json();
        let tuned = router(&tuned, 1)
            .unwrap()
            .openapi()
            .unwrap()
            .to_canonical_json();
        assert_eq!(default.unwrap(), tuned.unwrap());
    }

    #[tokio::test]
    async fn test_health_no_shares() {
        let client = client(HashMap::new());
        let report = client.get("/health").send().await;
        report.assert_status(StatusCode::OK);
        assert_eq!(report.json_at::<String>("/status"), "ok");
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_health_with_accessible_share() {
        let dir = tempfile::tempdir().unwrap();
        let mut shares = HashMap::new();
        shares.insert("test".to_string(), share_at(dir.path()));
        let client = client(shares);
        client
            .get("/health")
            .send()
            .await
            .assert_status(StatusCode::OK);
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_health_with_missing_share() {
        let mut shares = HashMap::new();
        shares.insert(
            "missing".to_string(),
            share_at("/nonexistent/path/that/does/not/exist"),
        );
        let client = client(shares);
        let report = client.get("/health").send().await;
        report.assert_status(StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(report.json_at::<String>("/status"), "degraded");
        assert_eq!(
            report.json_at::<Vec<String>>("/unavailable_shares"),
            ["missing"]
        );
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_metrics_endpoint() {
        let client = client(HashMap::new());
        client
            .get("/metrics")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .assert_content_type("text/plain");
        client.assert_conformance();
    }

    #[tokio::test]
    async fn test_interceptors_stamp_every_response() {
        let client = client(HashMap::new());
        client
            .get("/health")
            .send()
            .await
            .assert_header("server", "Stratus")
            .assert_header("x-content-type-options", "nosniff")
            .assert_header("x-frame-options", "DENY")
            // RFC 6797 forbids HSTS over plain HTTP, which the test client
            // speaks; the TLS test checks it is sent there.
            .assert_no_header("strict-transport-security");
    }

    #[tokio::test]
    async fn test_rate_limit_refuses_past_the_quota() {
        let cfg = MiddlewareConfig {
            rate_limiting_enabled: true,
            rate_limit: 1,
            rate_limit_burst: 0,
            ..MiddlewareConfig::default()
        };
        let service = router(&cfg, 1024)
            .unwrap()
            .build(app(HashMap::new()))
            .unwrap();
        let client = TestClient::new(service);
        client
            .get("/health")
            .send()
            .await
            .assert_status(StatusCode::OK);
        client
            .get("/health")
            .send()
            .await
            .assert_status(StatusCode::TOO_MANY_REQUESTS);
        client.assert_conformance();
    }

    // ---- HTTP/2 over TLS, end to end ----

    /// Accepts whatever certificate the server presents: these tests check
    /// the protocol, not the chain.
    #[derive(Debug)]
    struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    /// A TLS client offering `alpn`.
    fn connector(alpn: &[&[u8]]) -> TlsConnector {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        TlsConnector::from(Arc::new(config))
    }

    /// Handshake with `addr`, returning the stream once it is established.
    async fn handshake(
        addr: SocketAddr,
        alpn: &[&[u8]],
    ) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        connector(alpn)
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    }

    /// The certificate the server at `addr` presents now.
    async fn presented_certificate(addr: SocketAddr) -> Vec<u8> {
        let stream = handshake(addr, &[b"h2"]).await.unwrap();
        stream.get_ref().1.peer_certificates().unwrap()[0].to_vec()
    }

    /// A server on a loopback port, its certificate files, and the trigger
    /// that stops it.
    struct Served {
        addr: SocketAddr,
        dir: tempfile::TempDir,
        /// An access token of a signed-in user.
        token: String,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    impl Served {
        async fn start() -> Self {
            Self::start_with(HashMap::new()).await
        }

        /// Serve `shares`, with an administrator signed in.
        async fn start_with(shares: HashMap<String, config::Share>) -> Self {
            let dir = tempfile::tempdir().unwrap();
            write_certificate(dir.path());
            let tls_config = config::TlsConfig {
                cert_file: dir.path().join("cert.pem"),
                key_file: dir.path().join("key.pem"),
            };
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let transport = Transport::new(
                &config::Http2Config::default(),
                &config::NetworkConfig::default(),
            )
            .unwrap();
            let app = app(shares);
            // An administrator, who may use every share without a grant.
            let token = app.auth.sign_in_as("alice", &["admins"]);
            let service = default_router().build(app).unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let shutdown = Shutdown::on(async move {
                let _ = stopped.await;
            });
            let task = tokio::spawn(async move {
                serve(service, listener, &tls_config, &transport, shutdown).await
            });
            // The first generation is spawned before `serve` reaches its loop;
            // a handshake succeeds once it accepts.
            for _ in 0..100 {
                if handshake(addr, &[b"h2"]).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Self {
                addr,
                dir,
                token,
                stop: Some(stop),
                task,
            }
        }

        async fn stop(mut self) {
            drop(self.stop.take());
            self.task.await.unwrap().unwrap();
        }

        /// Write a new certificate and wait until new connections get it.
        async fn reload_certificate(&self) {
            let before = presented_certificate(self.addr).await;
            write_certificate(self.dir.path());
            for _ in 0..200 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if presented_certificate(self.addr).await != before {
                    return;
                }
            }
            panic!("the new certificate was never presented");
        }
    }

    /// An HTTP/2 request sender on a new connection to `addr`.
    async fn h2_sender(
        addr: SocketAddr,
    ) -> hyper::client::conn::http2::SendRequest<Empty<bytes::Bytes>> {
        let stream = handshake(addr, &[b"h2"]).await.unwrap();
        let (sender, connection) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(stream),
        )
        .await
        .unwrap();
        tokio::spawn(connection);
        sender
    }

    fn write_certificate(dir: &Path) {
        let (cert, key) = crate::tls::tests::self_signed();
        std::fs::write(dir.join("cert.pem"), cert).unwrap();
        std::fs::write(dir.join("key.pem"), key).unwrap();
    }

    #[tokio::test]
    async fn test_serves_http2_over_tls() {
        let served = Served::start().await;

        let stream = handshake(served.addr, &[b"h2", b"http/1.1"]).await.unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

        let (mut sender, connection) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(stream),
        )
        .await
        .unwrap();
        tokio::spawn(connection);
        let request =
            hyper::Request::get(format!("https://localhost:{}/health", served.addr.port()))
                .body(Empty::<bytes::Bytes>::new())
                .unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.version(), hyper::Version::HTTP_2);
        assert_eq!(
            response.headers()["strict-transport-security"],
            "max-age=63072000; includeSubDomains"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("\"ok\""));

        served.stop().await;
    }

    #[tokio::test]
    async fn test_refuses_http1_over_tls() {
        let served = Served::start().await;
        // A client that cannot speak HTTP/2 shares no protocol with the
        // server, so the handshake fails.
        assert!(handshake(served.addr, &[b"http/1.1"]).await.is_err());
        served.stop().await;
    }

    #[tokio::test]
    async fn test_refuses_plaintext() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let served = Served::start().await;
        let mut tcp = tokio::net::TcpStream::connect(served.addr).await.unwrap();
        tcp.write_all(b"GET /health HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut reply)).await;
        assert!(
            !String::from_utf8_lossy(&reply).contains("HTTP/1.1 200"),
            "a plaintext request was answered"
        );
        served.stop().await;
    }

    #[tokio::test]
    async fn test_reloads_the_certificate_when_its_files_change() {
        let served = Served::start().await;
        let before = presented_certificate(served.addr).await;

        write_certificate(served.dir.path());

        let mut after = before.clone();
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            after = presented_certificate(served.addr).await;
            if after != before {
                break;
            }
        }
        assert_ne!(after, before, "the new certificate was never presented");
        served.stop().await;
    }

    /// A download in flight on a generation a reload replaced finishes, even
    /// once shutdown has begun, and the server stops only after it does.
    #[tokio::test]
    async fn test_request_in_flight_on_a_replaced_generation_completes() {
        let share = tempfile::tempdir().unwrap();
        // Far past the HTTP/2 flow-control windows, so the server cannot
        // finish sending it until the client reads.
        let content: Vec<u8> = (0..32 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        std::fs::write(share.path().join("big.bin"), &content).unwrap();
        let mut served =
            Served::start_with(HashMap::from([("s".to_string(), share_at(share.path()))])).await;

        let mut sender = h2_sender(served.addr).await;
        let request = hyper::Request::get(format!(
            "https://localhost:{}/shares/s/entries/big.bin",
            served.addr.port()
        ))
        .header("authorization", format!("Bearer {}", served.token))
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        served.reload_certificate().await;
        drop(served.stop.take());
        // The current generation has nothing in flight and stops at once;
        // the server must still wait for the replaced one.
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut served.task)
                .await
                .is_err(),
            "the server stopped with a download in flight"
        );

        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(body == content, "the download was cut short or corrupted");
        tokio::time::timeout(Duration::from_secs(30), served.task)
            .await
            .expect("the server did not stop once its connections drained")
            .unwrap()
            .unwrap();
    }

    /// The generated client lists and reads a share from a running server,
    /// over HTTP/2 and TLS, using nothing but the API document's operations,
    /// and gets a retired ID back as the typed stale-ID problem.
    #[tokio::test]
    async fn test_generated_client_lists_and_reads_a_share() {
        use stratus_client::{ListChildrenParams, ReadContentResponse};

        let share = tempfile::tempdir().unwrap();
        std::fs::create_dir(share.path().join("docs")).unwrap();
        std::fs::write(share.path().join("docs/guide.md"), "the guide").unwrap();
        std::fs::write(share.path().join("docs/notes.txt"), "notes").unwrap();
        std::fs::write(share.path().join("readme.md"), "hello").unwrap();
        let served =
            Served::start_with(HashMap::from([("s".to_string(), share_at(share.path()))])).await;

        let certificate = std::fs::read(served.dir.path().join("cert.pem")).unwrap();
        let http = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(&certificate).unwrap()])
            .build()
            .unwrap();
        let client = stratus_client::Client::with_client(
            http,
            &format!("https://localhost:{}", served.addr.port()),
        )
        .unwrap()
        .with_access_token(stratus_client::SecretString::from(served.token.clone()));

        let root = client.get_root("s").await.unwrap().into_inner();
        let listing = client
            .list_children("s", root.id.clone(), None)
            .await
            .unwrap()
            .into_inner();
        let names: Vec<_> = listing.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["docs", "readme.md"]);

        // Read a file the listing gave the ID of.
        let readme = &listing.entries[1];
        match client
            .read_content("s", readme.id.clone(), None)
            .await
            .unwrap()
            .into_inner()
        {
            ReadContentResponse::Status200(body) => assert_eq!(&body[..], b"hello"),
            other => panic!("expected the whole file, got {other:?}"),
        }

        // Look a directory up by name and page through it.
        let docs = client
            .lookup_child("s", root.id.clone(), "docs")
            .await
            .unwrap()
            .into_inner();
        let mut names = Vec::new();
        let mut cursor = None;
        loop {
            let page = client
                .list_children(
                    "s",
                    docs.id.clone(),
                    ListChildrenParams {
                        cursor: cursor.clone(),
                        limit: Some(1),
                    },
                )
                .await
                .unwrap()
                .into_inner();
            names.extend(page.entries.into_iter().map(|e| e.name));
            cursor = page.next_cursor.into_option();
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(names, ["guide.md", "notes.txt"]);

        // A gone entry's ID is answered with the stale-ID problem.
        std::fs::remove_file(share.path().join("readme.md")).unwrap();
        let error = client.get_node("s", readme.id.clone()).await.unwrap_err();
        let stratus_client::Error::Api(answer) = &error else {
            panic!("expected the stale-ID problem, got {error:?}");
        };
        let stratus_client::GetNodeError::Status410(stale) = answer.inner() else {
            panic!("expected the stale-ID problem, got {error:?}");
        };
        assert!(stale.epoch > readme.epoch, "the epoch did not move");

        served.stop().await;
    }

    #[tokio::test]
    async fn test_keeps_the_certificate_when_the_new_one_is_invalid() {
        let served = Served::start().await;
        let before = presented_certificate(served.addr).await;

        std::fs::write(served.dir.path().join("cert.pem"), "not a certificate").unwrap();
        // Longer than the watcher's debounce, so a reload has been attempted.
        tokio::time::sleep(Duration::from_millis(
            crate::watcher::WATCHER_DEBOUNCE_MS * 3,
        ))
        .await;

        assert_eq!(presented_certificate(served.addr).await, before);
        served.stop().await;
    }
}
