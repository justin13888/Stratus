use std::collections::HashMap;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use eyre::{Result, eyre};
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
///
/// No `BodySize` limit covers the write operations: one would read a chunked
/// body whole before the handler checked who may write it. A ranged write
/// holds its body to the range it declares as the body arrives, and the
/// largest range is the shares' own setting (`ShareState::max_range`).
pub fn router(middleware: &middleware::MiddlewareConfig) -> Result<Sealed<App>> {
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
            shares::nodes::get_root,
            shares::nodes::get_node,
            shares::nodes::list_children,
            shares::nodes::lookup_child,
            shares::nodes::read_content,
            shares::nodes::tree::move_node,
            shares::nodes::trash::delete_node,
            shares::nodes::trash::list_trash,
            shares::nodes::trash::restore_trash_item,
            shares::nodes::feed::watch_changes,
            shares::nodes::leases::acquire_lease,
            shares::nodes::leases::renew_lease,
            shares::nodes::leases::release_lease,
            shares::nodes::writes::create_child,
            shares::nodes::writes::write_range,
            shares::nodes::writes::get_journal,
            shares::nodes::writes::commit_write,
            shares::list_grants,
            shares::set_grant,
            shares::revoke_grant,
        ]);
    Ok(router.seal())
}

/// How to invoke the binary.
const USAGE: &str = "usage: stratus [adopt [--dry-run] | reconcile | grants ... | health]";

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
    /// `stratus health`: ask the server this configuration describes for
    /// `/health`, succeeding only when it answers that every share is
    /// reachable. A container healthcheck runs it, as the image has no shell
    /// or HTTP client of its own.
    Health,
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
        ["health"] => Ok(Command::Health),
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
        Command::Health => {
            let addr = probe_address(config.server.bind_address, config.server.port);
            match probe_health(addr).await {
                Ok(()) => {
                    println!("healthy");
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("unhealthy: {e}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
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

/// How long `stratus health` waits for an answer, inside the 3-second
/// timeout the Compose healthcheck gives it, so a hung server is reported as
/// such rather than the probe being killed.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Where a probe on the same host reaches a server bound to `bind:port`: the
/// loopback address of the same family when it listens on every address.
fn probe_address(bind: std::net::IpAddr, port: u16) -> SocketAddr {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let ip = match bind {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, port)
}

/// Ask the server at `addr` for `/health` over HTTP/2 and TLS, succeeding
/// only on a success status.
///
/// The certificate is not verified: the probe checks the server answers, and
/// the certificate is often self-signed or names a host other than the
/// address probed.
async fn probe_health(addr: SocketAddr) -> Result<()> {
    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .tls_danger_accept_invalid_certs(true)
        .no_proxy()
        .timeout(PROBE_TIMEOUT)
        .build()?;
    let response = client
        .get(format!("https://{addr}/health"))
        .send()
        .await
        .map_err(|e| eyre!("no answer from {addr}: {e}"))?;
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else {
        let body = response.text().await.unwrap_or_default();
        Err(eyre!("{addr} answered {status}: {body}"))
    }
}

/// Finish or discard every write journal a previous run left in `dirs`
/// (`vfs::journal::recover`). Fails, so the server does not start, where a
/// committed write could not be finished: its file may hold part of it.
fn recover_journals(dirs: &[PathBuf]) -> Result<()> {
    let mut dirs: Vec<&PathBuf> = dirs.iter().collect();
    dirs.sort();
    dirs.dedup();
    for dir in dirs {
        let recovered = vfs::journal::recover(dir, open_for_recovery)
            .map_err(|e| eyre!("Failed to recover the write journals in {:?}: {}", dir, e))?;
        if !recovered.kept.is_empty() {
            return Err(eyre!(
                "Committed writes in {:?} could not be finished, and their files may hold \
                 part of them: {:?}. Fix what the log names and start again.",
                dir,
                recovered.kept
            ));
        }
    }
    Ok(())
}

/// Open the file a commit record names for recovery to write, beneath its
/// share's root as every write is. A file that is gone, or no longer a
/// regular file, is `NotFound`; a root that cannot be opened is not, so a
/// volume missing its share keeps its writes.
fn open_for_recovery(root: &Path, names: &[Vec<u8>]) -> std::io::Result<std::fs::File> {
    let root = vfs::beneath::Root::open(root)
        .map_err(|e| std::io::Error::other(format!("the share's root: {e}")))?;
    match root.open_file_for_write(names) {
        Ok(Ok((file, _))) => Ok(file),
        Ok(Err(_)) => Err(std::io::ErrorKind::NotFound.into()),
        Err(e) if vfs::beneath::is_gone(&e) => Err(std::io::ErrorKind::NotFound.into()),
        Err(e) => Err(e),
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
    // Before the scans and before serving: no file is read, listed or written
    // while a write committed before a crash is part-way into it.
    let journal_dirs: Vec<PathBuf> = shares.values().map(|s| s.journals.clone()).collect();
    tokio::task::spawn_blocking(move || recover_journals(&journal_dirs))
        .await
        .map_err(|e| eyre!("Recovering the write journals failed to run: {e}"))??;
    // Detached: serving never waits for the scans.
    drop(adopt::reconcile::at_startup(&volumes));

    let middleware_config = middleware::MiddlewareConfig::from_app_config(
        &security_config,
        &network_config,
        &logging_config,
        &server_settings.server_name,
    );
    let mut app = App::new(&shares, metrics_handle, auth);
    app.shares.max_range = network_config.max_request_size;
    // Held while the server runs: the change feeds stop when it is dropped.
    let _watching = shares::nodes::feed::watch(&app.shares);
    shares::nodes::trash::purge_periodically(app.shares.clone(), trash_config.retention());
    let service = router(&middleware_config)?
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

    /// A share at `<dir>/share` holding `sub/file` with `old`, and a write
    /// of `new` over it committed, then stopped at the commit point as a
    /// crash stops it. Answers the journal folder.
    async fn crashed_commit(dir: &Path, old: &[u8], new: &'static [u8]) -> PathBuf {
        use vfs::journal::{Journal, Ranges, Step, Target};

        std::fs::create_dir_all(dir.join("share/sub")).unwrap();
        std::fs::write(dir.join("share/sub/file"), old).unwrap();
        let journals = dir.join("journal");
        let journal = Journal::create(&journals, "j").unwrap();
        let body = futures::stream::iter([Ok::<_, String>(bytes::Bytes::from_static(new))]);
        journal
            .write_range(0, new.len() as u64, body)
            .await
            .unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join("share/sub/file"))
            .unwrap();
        let at = Target {
            root: dir.join("share"),
            names: vec![b"sub".to_vec(), b"file".to_vec()],
        };
        let ranges = Ranges::covering([(0, new.len() as u64)]);
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            journal.commit_observed(&ranges, &file, new.len() as u64, &at, &mut |step| {
                assert!(step != Step::Committed, "crashed at the commit point");
            })
        }));
        assert!(crashed.is_err());
        journals
    }

    /// Startup finishes a write committed before a crash, beneath the
    /// share's root, and refuses to start where it cannot.
    #[tokio::test]
    async fn test_startup_finishes_committed_writes() {
        let dir = tempfile::tempdir().unwrap();
        let journals = crashed_commit(dir.path(), b"old file", b"new").await;
        recover_journals(&[journals.clone(), journals.clone()]).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("share/sub/file")).unwrap(),
            b"new"
        );
        assert_eq!(std::fs::read_dir(&journals).unwrap().count(), 0);

        // A share root that cannot be opened keeps the write, and the server
        // does not start.
        let dir = tempfile::tempdir().unwrap();
        let journals = crashed_commit(dir.path(), b"old file", b"new").await;
        std::fs::rename(dir.path().join("share"), dir.path().join("away")).unwrap();
        assert!(recover_journals(std::slice::from_ref(&journals)).is_err());
        assert_eq!(std::fs::read_dir(&journals).unwrap().count(), 2);
        std::fs::rename(dir.path().join("away"), dir.path().join("share")).unwrap();
        recover_journals(std::slice::from_ref(&journals)).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("share/sub/file")).unwrap(),
            b"new"
        );
    }

    /// Recovery never follows a symlink swapped in on the way to the file:
    /// the write is discarded, and what the symlink points at is untouched.
    #[tokio::test]
    async fn test_startup_recovery_never_follows_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let journals = crashed_commit(dir.path(), b"old file", b"new").await;
        std::fs::create_dir(dir.path().join("outside")).unwrap();
        std::fs::write(dir.path().join("outside/file"), b"outside").unwrap();
        std::fs::rename(dir.path().join("share/sub"), dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside"), dir.path().join("share/sub"))
            .unwrap();
        recover_journals(std::slice::from_ref(&journals)).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("outside/file")).unwrap(),
            b"outside"
        );
        assert_eq!(
            std::fs::read(dir.path().join("moved/file")).unwrap(),
            b"old file"
        );
        assert_eq!(std::fs::read_dir(&journals).unwrap().count(), 0);
    }

    /// The router the default configuration builds.
    fn default_router() -> Sealed<App> {
        router(&MiddlewareConfig::default()).unwrap()
    }

    #[test]
    fn test_parse_command() {
        let parse = |args: &[&str]| {
            parse_command(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).ok()
        };
        assert_eq!(parse(&[]), Some(Command::Serve));
        assert_eq!(parse(&["adopt"]), Some(Command::Adopt { dry_run: false }));
        assert_eq!(parse(&["reconcile"]), Some(Command::Reconcile));
        assert_eq!(parse(&["health"]), Some(Command::Health));
        assert_eq!(parse(&["health", "x"]), None);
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
        let tuned = router(&tuned)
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
        let service = router(&cfg).unwrap().build(app(HashMap::new())).unwrap();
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
            Self::start_app(app(shares)).await
        }

        /// Serve `app`, with an administrator signed in.
        async fn start_app(app: App) -> Self {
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

    /// The `id` of the node `request` describes, sent on `sender`.
    async fn node_id(
        sender: &mut hyper::client::conn::http2::SendRequest<Empty<bytes::Bytes>>,
        request: hyper::Request<Empty<bytes::Bytes>>,
    ) -> String {
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let node: serde_json::Value = serde_json::from_slice(&body).unwrap();
        node["id"].as_str().unwrap().to_string()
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

    #[test]
    fn test_probe_address_uses_loopback_for_unspecified() {
        let probe = |bind: &str| probe_address(bind.parse().unwrap(), 8443).to_string();
        assert_eq!(probe("0.0.0.0"), "127.0.0.1:8443");
        assert_eq!(probe("::"), "[::1]:8443");
        assert_eq!(probe("10.0.0.5"), "10.0.0.5:8443");
        assert_eq!(probe("127.0.0.1"), "127.0.0.1:8443");
    }

    #[tokio::test]
    async fn test_probe_health_succeeds_against_a_healthy_server() {
        let served = Served::start().await;
        probe_health(served.addr).await.unwrap();
        served.stop().await;
    }

    #[tokio::test]
    async fn test_probe_health_fails_when_a_share_is_unreachable() {
        let mut shares = HashMap::new();
        shares.insert(
            "missing".to_string(),
            share_at("/nonexistent/path/that/does/not/exist"),
        );
        let served = Served::start_with(shares).await;
        let error = probe_health(served.addr).await.unwrap_err().to_string();
        assert!(error.contains("503"), "{error}");
        served.stop().await;
    }

    #[tokio::test]
    async fn test_probe_health_fails_when_nothing_listens() {
        // Bound and dropped, so nothing listens on it.
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let error = probe_health(addr).await.unwrap_err().to_string();
        assert!(error.contains("no answer"), "{error}");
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
        let get = |path: String| {
            hyper::Request::get(format!("https://localhost:{}{path}", served.addr.port()))
                .header("authorization", format!("Bearer {}", served.token))
                .body(Empty::<bytes::Bytes>::new())
                .unwrap()
        };
        // Resolve the file's node ID from the share's root, by name.
        let root = node_id(&mut sender, get("/shares/s/root".to_string())).await;
        let id = node_id(
            &mut sender,
            get(format!("/shares/s/nodes/{root}/children/big.bin")),
        )
        .await;
        let response = sender
            .send_request(get(format!("/shares/s/nodes/{id}/content")))
            .await
            .unwrap();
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

    /// What the ranged-write test sends: any body, boxed.
    type Sent = http_body_util::combinators::BoxBody<bytes::Bytes, std::convert::Infallible>;

    /// An HTTP/2 connection to `addr` sending [`Sent`] bodies, and the task
    /// driving it, which drops the connection when aborted.
    async fn h2_connect(
        addr: SocketAddr,
    ) -> (
        hyper::client::conn::http2::SendRequest<Sent>,
        tokio::task::JoinHandle<()>,
    ) {
        let stream = handshake(addr, &[b"h2"]).await.unwrap();
        let (sender, connection) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(stream),
        )
        .await
        .unwrap();
        let task = tokio::spawn(async move {
            let _ = connection.await;
        });
        (sender, task)
    }

    /// Send `method uri` with `body`, as the signed-in administrator of
    /// `served`, and read the answer as JSON where it is any.
    async fn send(
        sender: &mut hyper::client::conn::http2::SendRequest<Sent>,
        served: &Served,
        (method, uri): (&str, String),
        content_type: &str,
        body: Sent,
    ) -> (StatusCode, serde_json::Value) {
        let request = hyper::Request::builder()
            .method(method)
            .uri(format!("https://localhost:{}{uri}", served.addr.port()))
            .header("authorization", format!("Bearer {}", served.token))
            .header("content-type", content_type)
            .body(body)
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    fn json_body(value: serde_json::Value) -> Sent {
        http_body_util::Full::new(bytes::Bytes::from(value.to_string())).boxed()
    }

    /// The byte at `position` of the file the ranged-write test writes.
    fn pattern(position: u64) -> u8 {
        (position % 251) as u8
    }

    /// `length` bytes of the pattern from `offset`, as frames of a MiB made
    /// only as they are sent.
    fn pattern_frames(
        offset: u64,
        length: u64,
    ) -> impl futures::Stream<
        Item = Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>,
    > + Send
    + Sync
    + 'static {
        const FRAME: u64 = 1024 * 1024;
        futures::stream::iter((0..length.div_ceil(FRAME)).map(move |i| {
            let start = offset + i * FRAME;
            let end = (start + FRAME).min(offset + length);
            Ok(hyper::body::Frame::data(
                (start..end).map(pattern).collect::<bytes::Bytes>(),
            ))
        }))
    }

    /// A file several times the largest range is written in ranges over
    /// HTTP/2 and TLS; the connection drops halfway through one, and the
    /// client resumes on a new connection from the ranges the server
    /// acknowledged, then commits. No range is ever held whole: the client
    /// makes each frame as it is sent, and the server journals each as it
    /// arrives.
    #[tokio::test]
    async fn test_a_large_write_resumes_after_a_disconnect() {
        const RANGE: u64 = 8 * 1024 * 1024;
        const SIZE: u64 = 5 * RANGE;
        let share = tempfile::tempdir().unwrap();
        let mut app = app(HashMap::from([("s".to_string(), share_at(share.path()))]));
        app.shares.max_range = RANGE;
        let served = Served::start_app(app).await;
        let (mut h2, connection) = h2_connect(served.addr).await;

        let empty = || http_body_util::Empty::new().boxed();
        let (status, root) = send(
            &mut h2,
            &served,
            ("GET", "/shares/s/root".into()),
            "application/json",
            empty(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, file) = send(
            &mut h2,
            &served,
            (
                "POST",
                format!("/shares/s/nodes/{}/children", root["id"].as_str().unwrap()),
            ),
            "application/json",
            json_body(serde_json::json!({ "name": "big.bin", "kind": "file" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (id, base) = (
            file["id"].as_str().unwrap().to_string(),
            file["version"].as_str().unwrap().to_string(),
        );
        let (status, lease) = send(
            &mut h2,
            &served,
            ("POST", format!("/shares/s/nodes/{id}/leases")),
            "application/json",
            json_body(serde_json::json!({ "mode": "exclusive" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let held = format!(
            "lease={}&fencing_token={}",
            lease["id"].as_str().unwrap(),
            lease["fencing_token"]
        );
        let range_uri = |offset: u64, length: u64| {
            format!(
                "/shares/s/nodes/{id}/content?{held}&base_version={base}\
                 &offset={offset}&length={length}"
            )
        };
        let journal_uri = format!("/shares/s/nodes/{id}/journal?{held}");
        let octets = "application/octet-stream";

        for i in 0..2 {
            let body = http_body_util::StreamBody::new(pattern_frames(i * RANGE, RANGE)).boxed();
            let (status, _) = send(
                &mut h2,
                &served,
                ("PUT", range_uri(i * RANGE, RANGE)),
                octets,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }

        // Half of the third range is sent, and then the connection drops.
        let (frames, rest) = futures::channel::mpsc::unbounded();
        for frame in futures::executor::block_on_stream(pattern_frames(2 * RANGE, RANGE / 2)) {
            frames.unbounded_send(frame).unwrap();
        }
        let request = hyper::Request::put(format!(
            "https://localhost:{}{}",
            served.addr.port(),
            range_uri(2 * RANGE, RANGE)
        ))
        .header("authorization", format!("Bearer {}", served.token))
        .header("content-type", octets)
        .body(http_body_util::StreamBody::new(rest).boxed())
        .unwrap();
        let in_flight = tokio::spawn(h2.send_request(request));
        let (mut watcher, watching) = h2_connect(served.addr).await;
        let journal_status = |sender: &mut hyper::client::conn::http2::SendRequest<Sent>| {
            let uri = journal_uri.clone();
            let served = &served;
            let mut sender = sender.clone();
            async move { send(&mut sender, served, ("GET", uri), octets, empty()).await }
        };
        // The range is being written while its journal is busy.
        let mut busy = false;
        for _ in 0..500 {
            if journal_status(&mut watcher).await.0 == StatusCode::CONFLICT {
                busy = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(busy, "the third range never reached the server");
        connection.abort();
        drop(frames);
        let _ = in_flight.await;

        // On a new connection, the client asks what was acknowledged: the
        // first two ranges, none of the third.
        let mut acknowledged = serde_json::Value::Null;
        for _ in 0..500 {
            let (status, journal) = journal_status(&mut watcher).await;
            if status == StatusCode::OK {
                acknowledged = journal;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            acknowledged["ranges"],
            serde_json::json!([{ "offset": 0, "length": 2 * RANGE }])
        );
        for i in 2..5 {
            let body = http_body_util::StreamBody::new(pattern_frames(i * RANGE, RANGE)).boxed();
            let (status, _) = send(
                &mut watcher,
                &served,
                ("PUT", range_uri(i * RANGE, RANGE)),
                octets,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }
        let (status, committed) = send(
            &mut watcher,
            &served,
            ("POST", format!("/shares/s/nodes/{id}/commit")),
            "application/json",
            json_body(serde_json::json!({
                "lease": lease["id"],
                "fencing_token": lease["fencing_token"],
                "base_version": base,
                "ranges": [{ "offset": 0, "length": SIZE }],
                "size": SIZE,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{committed}");
        assert_eq!(committed["size"], SIZE);
        assert_ne!(committed["version"].as_str().unwrap(), base);

        let mut written =
            std::io::BufReader::new(std::fs::File::open(share.path().join("big.bin")).unwrap());
        let mut chunk = vec![0; 1024 * 1024];
        let mut position = 0;
        while position < SIZE {
            std::io::Read::read_exact(&mut written, &mut chunk).unwrap();
            assert!(
                chunk
                    .iter()
                    .enumerate()
                    .all(|(i, byte)| *byte == pattern(position + i as u64)),
                "the file differs in the MiB at {position}"
            );
            position += chunk.len() as u64;
        }
        assert_eq!(
            std::fs::metadata(share.path().join("big.bin"))
                .unwrap()
                .len(),
            SIZE
        );
        drop(watcher);
        watching.abort();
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
