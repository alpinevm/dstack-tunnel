use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use dstack_tunnel::app_id::AppId;
use dstack_tunnel::default_crypto_provider;
use dstack_tunnel::dstack::{
    DEFAULT_CERT_REFRESH_SECS, DEFAULT_CERT_TTL_SECS, DEFAULT_DSTACK_SOCKET,
    DEFAULT_STARTUP_ATTEMPTS, DstackCertFetcher, DstackError, LiveCertResolver, MAX_CERT_TTL_SECS,
    MIN_CERT_TTL_SECS, TunnelRole,
};
use dstack_tunnel::proxy::{
    BoundHealthServer, BoundTunnel, TunnelPsk, TunnelTuning, probe_health, resolve_client_sni,
    validate_upstream,
};
use dstack_tunnel::verifier::KmsRootCa;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const MAX_LIMIT: usize = 65_536;
const MAX_TIMEOUT_SECS: u64 = 300;
const MAX_DRAIN_SECS: u64 = 600;
const MAX_WORKER_THREADS: usize = 256;

#[derive(Debug, Parser)]
#[command(
    name = "dstack-tunnel",
    about = "Attested mTLS TCP tunnel between Phala dstack CVMs"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Terminate inbound dstack mTLS and forward plaintext to a local upstream.
    Server {
        #[command(flatten)]
        common: CommonArgs,
    },
    /// Accept local plaintext connections and forward over outbound dstack mTLS.
    Client {
        #[command(flatten)]
        common: CommonArgs,
        /// Optional TLS DNS SNI override (defaults to the hostname in `--upstream`;
        /// required when `--upstream` is an IP literal).
        #[arg(long)]
        sni: Option<String>,
    },
    /// Probe a local `--health-listen` HTTP readiness endpoint (for Docker healthchecks).
    Probe {
        /// Local health endpoint address (e.g. `127.0.0.1:15432`).
        addr: SocketAddr,
    },
}

/// Trust-policy and runtime arguments.
#[derive(Debug, Args)]
struct CommonArgs {
    /// Local address to listen on (e.g. `0.0.0.0:5434` or `127.0.0.1:5432`).
    #[arg(long)]
    listen: SocketAddr,

    /// Upstream `host:port` to forward traffic to.
    #[arg(long)]
    upstream: String,

    /// Path to the pinned dstack KMS Root CA PEM file for this CVM's own KMS
    /// (also used to verify peers unless `--peer-kms-ca` is specified).
    #[arg(long)]
    kms_ca: PathBuf,

    /// Optional path to a separate pinned dstack KMS Root CA PEM file for
    /// verifying remote peers (for cross-KMS tunnels such as `eth` <->
    /// `fast-eth`). Defaults to `--kms-ca` when omitted.
    #[arg(long)]
    peer_kms_ca: Option<PathBuf>,

    /// Optional symmetric pre-shared key(s) (1 or 2 64-char hex keys, comma-
    /// or newline-delimited) for channel-bound `HMAC-SHA3-256` auth on top of
    /// TLS 1.3 mTLS (key 1 = active, optional key 2 = rotation).
    #[arg(long)]
    psk: Option<TunnelPsk>,

    /// Allowed peer dstack `app_id`s (40-char hex, optional `0x` prefix).
    /// May be specified multiple times or comma-delimited.
    #[arg(long = "allow-app", value_delimiter = ',', required = true)]
    allow_apps: Vec<AppId>,

    /// Path to the local dstack guest agent Unix socket.
    #[arg(long, default_value = DEFAULT_DSTACK_SOCKET)]
    dstack_socket: PathBuf,

    /// Optional local HTTP readiness endpoint (e.g. `127.0.0.1:15432`) that
    /// answers `200 OK` while the listener is up and the active cert is valid,
    /// without dialing upstream.
    #[arg(long)]
    health_listen: Option<SocketAddr>,

    /// Certificate CN passed to `/GetTlsKey` (informational; authentication
    /// uses `PHALA_RATLS_APP_ID`).
    #[arg(long, default_value = "dstack-tunnel")]
    subject: String,

    /// Lifetime of each KMS-issued leaf certificate in seconds (`180..=31536000`).
    #[arg(long, default_value_t = DEFAULT_CERT_TTL_SECS)]
    cert_ttl_secs: u64,

    /// Background certificate refresh cadence in seconds (defaults to
    /// `min(3600, cert_ttl_secs / 2)` for a ~23h KMS outage budget at default TTL).
    #[arg(long)]
    cert_refresh_secs: Option<u64>,

    /// Maximum concurrent authenticated proxied connections (`1..=65536`).
    #[arg(long, default_value_t = 256)]
    max_connections: usize,

    /// Maximum concurrent in-flight pre-auth TLS handshakes in `server` mode (`1..=65536`).
    #[arg(long, default_value_t = 64)]
    max_handshakes: usize,

    /// TLS handshake timeout in seconds (`1..=300`).
    #[arg(long, default_value_t = 10)]
    handshake_timeout_secs: u64,

    /// Upstream TCP connect timeout in seconds (`1..=300`).
    #[arg(long, default_value_t = 10)]
    connect_timeout_secs: u64,

    /// Graceful shutdown drain window in seconds (`1..=600`).
    #[arg(long, default_value_t = 5)]
    drain_grace_secs: u64,

    /// Tokio worker thread count (`1..=256`, defaults to `min(available_cpus, 8)`).
    #[arg(long)]
    worker_threads: Option<usize>,

    /// Log filter directive (`RUST_LOG`).
    #[arg(long, env = "RUST_LOG", default_value = "info")]
    log_level: String,
}

fn validate_args(
    common: &CommonArgs,
    role: TunnelRole,
    sni: Option<&str>,
) -> Result<Duration, String> {
    match role {
        TunnelRole::Server => {
            validate_upstream(&common.upstream)
                .map_err(|detail| format!("invalid --upstream `{}`: {detail}", common.upstream))?;
        }
        TunnelRole::Client => {
            resolve_client_sni(&common.upstream, sni).map_err(|error| error.to_string())?;
        }
    }
    if common.health_listen == Some(common.listen) {
        return Err("--health-listen must differ from --listen".to_owned());
    }
    if !(MIN_CERT_TTL_SECS..=MAX_CERT_TTL_SECS).contains(&common.cert_ttl_secs) {
        return Err(format!(
            "--cert-ttl-secs must be between {MIN_CERT_TTL_SECS} and {MAX_CERT_TTL_SECS}"
        ));
    }
    let refresh_secs = common.cert_refresh_secs.unwrap_or_else(|| {
        DEFAULT_CERT_REFRESH_SECS
            .min(common.cert_ttl_secs / 2)
            .max(1)
    });
    if refresh_secs == 0 || refresh_secs >= common.cert_ttl_secs {
        return Err(format!(
            "--cert-refresh-secs ({refresh_secs}) must be >= 1 and < --cert-ttl-secs ({})",
            common.cert_ttl_secs
        ));
    }
    if !(1..=MAX_LIMIT).contains(&common.max_connections) {
        return Err(format!(
            "--max-connections must be between 1 and {MAX_LIMIT}"
        ));
    }
    if !(1..=MAX_LIMIT).contains(&common.max_handshakes) {
        return Err(format!(
            "--max-handshakes must be between 1 and {MAX_LIMIT}"
        ));
    }
    if !(1..=MAX_TIMEOUT_SECS).contains(&common.handshake_timeout_secs) {
        return Err(format!(
            "--handshake-timeout-secs must be between 1 and {MAX_TIMEOUT_SECS}"
        ));
    }
    if !(1..=MAX_TIMEOUT_SECS).contains(&common.connect_timeout_secs) {
        return Err(format!(
            "--connect-timeout-secs must be between 1 and {MAX_TIMEOUT_SECS}"
        ));
    }
    if !(1..=MAX_DRAIN_SECS).contains(&common.drain_grace_secs) {
        return Err(format!(
            "--drain-grace-secs must be between 1 and {MAX_DRAIN_SECS}"
        ));
    }
    if let Some(threads) = common.worker_threads
        && !(1..=MAX_WORKER_THREADS).contains(&threads)
    {
        return Err(format!(
            "--worker-threads must be between 1 and {MAX_WORKER_THREADS}"
        ));
    }
    Ok(Duration::from_secs(refresh_secs))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let (common, role, sni) = match cli.command {
        Command::Server { common } => (common, TunnelRole::Server, None),
        Command::Client { common, sni } => (common, TunnelRole::Client, sni),
        Command::Probe { addr } => {
            probe_health(addr, Duration::from_secs(2))?;
            return Ok(());
        }
    };

    let refresh_interval = validate_args(&common, role, sni.as_deref())?;
    let drain_grace = Duration::from_secs(common.drain_grace_secs);
    let worker_threads = common.worker_threads.unwrap_or_else(|| {
        std::thread::available_parallelism().map_or(2, |cpus| cpus.get().min(8))
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()?;

    let result = runtime.block_on(run(common, role, sni, refresh_interval));
    // Bound blocking-pool teardown (e.g., stuck system DNS lookups) so the
    // process exits deterministically after draining connections.
    runtime.shutdown_timeout(drain_grace.saturating_add(Duration::from_secs(2)));
    result
}

async fn run(
    common: CommonArgs,
    role: TunnelRole,
    sni: Option<String>,
    refresh_interval: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    init_logger(&common.log_level)?;

    let kms_ca_pem = fs::read(&common.kms_ca).map_err(|error| {
        format!(
            "failed to read KMS CA file `{}`: {error}",
            common.kms_ca.display()
        )
    })?;
    let local_kms_ca = KmsRootCa::from_pem(&kms_ca_pem)?;
    let peer_kms_ca = match &common.peer_kms_ca {
        Some(path) => {
            let pem = fs::read(path).map_err(|error| {
                format!(
                    "failed to read peer KMS CA file `{}`: {error}",
                    path.display()
                )
            })?;
            KmsRootCa::from_pem(&pem)?
        }
        None => local_kms_ca.clone(),
    };
    let psk = common.psk;
    let psk_keys = psk.as_ref().map_or(0, TunnelPsk::key_count);
    let provider = default_crypto_provider();

    let shutdown = CancellationToken::new();
    let shutdown_wait = shutdown.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received; draining dstack-tunnel");
        shutdown_wait.cancel();
    });

    let fetcher = DstackCertFetcher::new(
        common.dstack_socket,
        common.subject,
        role,
        Duration::from_secs(common.cert_ttl_secs),
        local_kms_ca,
        Arc::clone(&provider),
    );
    let (resolver, self_app_id) = match LiveCertResolver::initialize_with_retries(
        fetcher,
        DEFAULT_STARTUP_ATTEMPTS,
        shutdown.clone(),
    )
    .await
    {
        Ok(pair) => pair,
        Err(DstackError::Cancelled) => return Ok(()),
        Err(error) => return Err(error.into()),
    };

    let tuning = TunnelTuning {
        max_connections: common.max_connections,
        max_handshakes: common.max_handshakes,
        handshake_timeout: Duration::from_secs(common.handshake_timeout_secs),
        connect_timeout: Duration::from_secs(common.connect_timeout_secs),
        drain_grace: Duration::from_secs(common.drain_grace_secs),
    };

    let tunnel = match role {
        TunnelRole::Server => BoundTunnel::bind_server(
            common.listen,
            common.upstream.clone(),
            peer_kms_ca,
            common.allow_apps.iter().copied(),
            Arc::clone(&resolver),
            provider,
            psk,
            tuning,
        )?,
        TunnelRole::Client => BoundTunnel::bind_client(
            common.listen,
            common.upstream.clone(),
            sni.as_deref(),
            peer_kms_ca,
            common.allow_apps.iter().copied(),
            Arc::clone(&resolver),
            provider,
            psk,
            tuning,
        )?,
    };

    let mut health_task = if let Some(health_addr) = common.health_listen {
        let server = BoundHealthServer::bind(health_addr, Arc::clone(&resolver))?;
        tracing::info!(health_listen = %server.local_addr(), "dstack-tunnel health endpoint listening");
        Some(tokio::spawn(server.run(shutdown.clone())))
    } else {
        None
    };

    tracing::info!(
        role = ?role,
        %self_app_id,
        listen = %tunnel.local_addr(),
        upstream = %common.upstream,
        allowed_peers = common.allow_apps.len(),
        psk_keys,
        cert_ttl_secs = common.cert_ttl_secs,
        cert_refresh_secs = refresh_interval.as_secs(),
        max_connections = common.max_connections,
        max_handshakes = common.max_handshakes,
        "dstack-tunnel listening"
    );

    let mut refresh_task = resolver.spawn_refresh_loop(refresh_interval, shutdown.clone());
    let mut tunnel_task = tokio::spawn(tunnel.run(shutdown.clone()));

    let mut unexpected_exit: Option<String> = None;
    tokio::select! {
        res = &mut tunnel_task => {
            if let Err(err) = res {
                unexpected_exit = Some(format!("tunnel task panicked: {err}"));
            }
            shutdown.cancel();
            let _ = refresh_task.await;
            if let Some(task) = health_task {
                let _ = task.await;
            }
        }
        res = &mut refresh_task => {
            match res {
                Err(err) => {
                    unexpected_exit = Some(format!("certificate refresh task panicked: {err}"));
                    shutdown.cancel();
                }
                Ok(()) if !shutdown.is_cancelled() => {
                    unexpected_exit = Some("certificate refresh task exited unexpectedly".to_owned());
                    shutdown.cancel();
                }
                Ok(()) => {}
            }
            let _ = tunnel_task.await;
            if let Some(task) = health_task {
                let _ = task.await;
            }
        }
        res = async {
            match health_task.as_mut() {
                Some(task) => task.await,
                None => std::future::pending().await,
            }
        } => {
            match res {
                Err(err) => {
                    unexpected_exit = Some(format!("health endpoint task panicked: {err}"));
                    shutdown.cancel();
                }
                Ok(()) if !shutdown.is_cancelled() => {
                    unexpected_exit = Some("health endpoint task exited unexpectedly".to_owned());
                    shutdown.cancel();
                }
                Ok(()) => {}
            }
            let _ = tunnel_task.await;
            let _ = refresh_task.await;
        }
    }

    if let Some(reason) = unexpected_exit {
        tracing::error!("{reason}");
        return Err(reason.into());
    }
    Ok(())
}

fn init_logger(log_level: &str) -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_new(log_level)
        .map_err(|error| format!("invalid log filter `{log_level}`: {error}"))?;
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_line_number(true),
        )
        .try_init()
        .map_err(|error| format!("failed to initialize logger: {error}"))?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        match (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) {
            (Ok(mut sigterm), Ok(mut sigint)) => {
                tokio::select! {
                    _ = sigterm.recv() => {},
                    _ = sigint.recv() => {},
                }
            }
            (Ok(mut sigterm), Err(error)) => {
                tracing::error!(%error, "failed to install SIGINT handler; waiting for SIGTERM only");
                let _ = sigterm.recv().await;
            }
            (Err(error), Ok(mut sigint)) => {
                tracing::error!(%error, "failed to install SIGTERM handler; waiting for SIGINT only");
                let _ = sigint.recv().await;
            }
            (Err(sigterm_error), Err(sigint_error)) => {
                tracing::error!(
                    %sigterm_error,
                    %sigint_error,
                    "failed to install unix signal handlers; falling back to Ctrl+C"
                );
                if let Err(error) = tokio::signal::ctrl_c().await {
                    tracing::error!(%error, "failed to wait for Ctrl+C shutdown signal");
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "failed to wait for Ctrl+C shutdown signal");
        }
    }
}
