use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{DnsName, ServerName};
use rustls::server::NoServerSessionStorage;
use rustls::{ClientConfig, ServerConfig};
use snafu::{ResultExt, Snafu, ensure};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional_with_sizes,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::app_id::AppId;
use crate::dstack::LiveCertResolver;
use crate::verifier::{DstackPeerVerifier, KmsRootCa, VerifierError};

/// Bidirectional proxy buffer size (64 KiB matches four max-size TLS 1.3
/// records without inflating per-connection RSS).
const COPY_BUFFER_BYTES: usize = 64 * 1024;
const LISTEN_BACKLOG: i32 = 1024;
const KEEPALIVE_IDLE: Duration = Duration::from_mins(1);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_RETRIES: u32 = 3;
const HEALTH_IO_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTH_MAX_CONNS: usize = 16;
const HEALTH_MAX_REQ_BYTES: usize = 4 * 1024;

#[derive(Debug, Snafu)]
pub enum ProxyError {
    #[snafu(display("peer verifier configuration error: {source}"))]
    Verifier { source: VerifierError },

    #[snafu(display("failed to build TLS configuration: {source}"))]
    TlsConfig { source: rustls::Error },

    #[snafu(display("invalid TLS DNS SNI `{sni}`: {detail}"))]
    InvalidSni { sni: String, detail: String },

    #[snafu(display("invalid upstream `{upstream}`: {detail}"))]
    InvalidUpstream { upstream: String, detail: String },

    #[snafu(display("invalid tunnel tuning configuration: {detail}"))]
    InvalidTuning { detail: String },

    #[snafu(display("failed to bind TCP listener on `{addr}`: {source}"))]
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },
}

/// Parses `upstream` in `<host>:<port>` (or `[<ipv6>]:<port>`) form and
/// returns `(host, port)` with a non-empty host and a port in `1..=65535`.
pub fn parse_upstream(upstream: &str) -> Result<(&str, u16), String> {
    if upstream.is_empty() || upstream.chars().any(char::is_whitespace) {
        return Err("must be a non-empty host:port without whitespace".to_owned());
    }
    let (host, port_str) = if let Some(rest) = upstream.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once("]:") else {
            return Err("bracketed IPv6 upstream must have format `[addr]:port`".to_owned());
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid bracketed IPv6 address".to_owned());
        }
        (ipv6, tail)
    } else {
        let Some((host, port)) = upstream.rsplit_once(':') else {
            return Err("missing `:port` suffix".to_owned());
        };
        if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') {
            return Err("host must be non-empty (wrap IPv6 addresses in `[...]`)".to_owned());
        }
        (host, port)
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port `{port_str}`"))?;
    if port == 0 {
        return Err("port must be between 1 and 65535".to_owned());
    }
    Ok((host, port))
}

/// Validates that `upstream` has the form `<host>:<port>` (or `[<ipv6>]:<port>`)
/// with a non-empty host and a port in `1..=65535`.
pub fn validate_upstream(upstream: &str) -> Result<(), String> {
    parse_upstream(upstream).map(|_| ())
}

/// Resolves the TLS DNS SNI for `client` mode: uses `sni` when explicitly
/// provided, otherwise derives the hostname from `upstream` (rejecting IP
/// literals unless an explicit DNS `--sni` override is supplied).
pub fn resolve_client_sni(
    upstream: &str,
    sni: Option<&str>,
) -> Result<DnsName<'static>, ProxyError> {
    let (host, _) = parse_upstream(upstream).map_err(|detail| ProxyError::InvalidUpstream {
        upstream: upstream.to_owned(),
        detail,
    })?;
    match sni {
        Some(explicit) => {
            DnsName::try_from(explicit.to_owned()).map_err(|error| ProxyError::InvalidSni {
                sni: explicit.to_owned(),
                detail: format!("must be a valid DNS hostname (IP literals are rejected): {error}"),
            })
        }
        None => DnsName::try_from(host.to_owned()).map_err(|error| ProxyError::InvalidSni {
            sni: host.to_owned(),
            detail: format!(
                "upstream host is not a valid DNS hostname; pass `--sni <hostname>` when dialing an IP literal: {error}"
            ),
        }),
    }
}

/// Shared runtime limits and timeouts for both `server` and `client` tunnels.
#[derive(Debug, Clone, Copy)]
pub struct TunnelTuning {
    /// Maximum concurrent authenticated proxied connections.
    pub max_connections: usize,
    /// Maximum concurrent in-flight pre-auth TLS handshakes (`server` mode).
    pub max_handshakes: usize,
    /// Deadline for completing a TLS handshake.
    pub handshake_timeout: Duration,
    /// Deadline for dialing upstream.
    pub connect_timeout: Duration,
    /// Grace window to drain in-flight connections on shutdown before aborting.
    pub drain_grace: Duration,
}

impl Default for TunnelTuning {
    fn default() -> Self {
        Self {
            max_connections: 256,
            max_handshakes: 64,
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            drain_grace: Duration::from_secs(5),
        }
    }
}

impl TunnelTuning {
    fn validate(&self) -> Result<(), ProxyError> {
        ensure!(
            self.max_connections >= 1,
            InvalidTuningSnafu {
                detail: "max_connections must be at least 1".to_owned(),
            }
        );
        ensure!(
            self.max_handshakes >= 1,
            InvalidTuningSnafu {
                detail: "max_handshakes must be at least 1".to_owned(),
            }
        );
        ensure!(
            !self.handshake_timeout.is_zero(),
            InvalidTuningSnafu {
                detail: "handshake_timeout must be non-zero".to_owned(),
            }
        );
        ensure!(
            !self.connect_timeout.is_zero(),
            InvalidTuningSnafu {
                detail: "connect_timeout must be non-zero".to_owned(),
            }
        );
        ensure!(
            !self.drain_grace.is_zero(),
            InvalidTuningSnafu {
                detail: "drain_grace must be non-zero".to_owned(),
            }
        );
        Ok(())
    }
}

/// A bound tunnel listener ready to serve connections until `shutdown` fires.
pub struct BoundTunnel {
    listener: TcpListener,
    local_addr: SocketAddr,
    mode: TunnelMode,
    tuning: TunnelTuning,
}

enum TunnelMode {
    Server {
        acceptor: TlsAcceptor,
        upstream: String,
    },
    Client {
        connector: TlsConnector,
        upstream: String,
        sni: ServerName<'static>,
    },
}

enum ConnFailure {
    /// Handshake rejection, auth failure, capacity exhaustion, or upstream dial error.
    Setup(String),
    /// Mid-stream I/O error after authentication succeeded (e.g. peer reset).
    Relay(String),
}

impl BoundTunnel {
    /// Binds an inbound mTLS terminator (`server` mode): terminates TLS 1.3
    /// mTLS from allowed dstack peer apps (with session resumption disabled so
    /// every connection runs full certificate verification) and forwards
    /// plaintext to `upstream`.
    pub fn bind_server(
        listen: SocketAddr,
        upstream: String,
        kms_ca: KmsRootCa,
        allowed_apps: impl IntoIterator<Item = AppId>,
        cert_resolver: Arc<LiveCertResolver>,
        provider: Arc<CryptoProvider>,
        tuning: TunnelTuning,
    ) -> Result<Self, ProxyError> {
        tuning.validate()?;
        validate_upstream(&upstream).map_err(|detail| ProxyError::InvalidUpstream {
            upstream: upstream.clone(),
            detail,
        })?;
        let verifier = Arc::new(
            DstackPeerVerifier::new(kms_ca, allowed_apps, Arc::clone(&provider))
                .context(VerifierSnafu)?,
        );
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context(TlsConfigSnafu)?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(cert_resolver);
        // Disable TLS 1.3 session resumption completely so every new connection
        // executes full peer certificate + expiry + allowlist verification.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        assert!(
            !config.ticketer.enabled(),
            "stateless TLS ticket resumption must remain disabled"
        );

        let acceptor = TlsAcceptor::from(Arc::new(config));
        let (listener, local_addr) = bind_listener(listen)?;
        Ok(Self {
            listener,
            local_addr,
            mode: TunnelMode::Server { acceptor, upstream },
            tuning,
        })
    }

    /// Binds an outbound mTLS initiator (`client` mode): accepts plaintext
    /// connections on `listen`, dials `upstream` over TLS 1.3 mTLS with DNS SNI
    /// (defaulting to the hostname from `upstream` when `sni` is `None`, with
    /// session resumption disabled), and verifies the peer against `kms_ca` +
    /// `allowed_apps`.
    pub fn bind_client(
        listen: SocketAddr,
        upstream: String,
        sni: Option<&str>,
        kms_ca: KmsRootCa,
        allowed_apps: impl IntoIterator<Item = AppId>,
        cert_resolver: Arc<LiveCertResolver>,
        provider: Arc<CryptoProvider>,
        tuning: TunnelTuning,
    ) -> Result<Self, ProxyError> {
        tuning.validate()?;
        let dns_name = resolve_client_sni(&upstream, sni)?;
        let server_name = ServerName::DnsName(dns_name);
        let verifier = Arc::new(
            DstackPeerVerifier::new(kms_ca, allowed_apps, Arc::clone(&provider))
                .context(VerifierSnafu)?,
        );
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context(TlsConfigSnafu)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(cert_resolver);
        // Disable client-side session resumption so every connection performs a
        // full server certificate verification.
        config.resumption = Resumption::disabled();

        let connector = TlsConnector::from(Arc::new(config));
        let (listener, local_addr) = bind_listener(listen)?;
        Ok(Self {
            listener,
            local_addr,
            mode: TunnelMode::Client {
                connector,
                upstream,
                sni: server_name,
            },
            tuning,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Runs the accept loop until `shutdown` is cancelled, immediately closes
    /// the listening socket, then waits up to `tuning.drain_grace` for
    /// in-flight connections to drain cleanly.
    pub async fn run(self, shutdown: CancellationToken) {
        let conn_permits = Arc::new(Semaphore::new(self.tuning.max_connections));
        let handshake_permits = Arc::new(Semaphore::new(self.tuning.max_handshakes));
        let mode = Arc::new(self.mode);
        let is_server_mode = matches!(*mode, TunnelMode::Server { .. });
        let mut active = tokio::task::JoinSet::new();

        loop {
            // In `server` mode, gate accept() on the dedicated pre-auth
            // handshake semaphore so stalled/unauthenticated internet traffic
            // can never starve authenticated upstream slots (`conn_permits`).
            // In `client` mode (trusted local callers), gate directly on
            // `conn_permits`.
            let accept_semaphore = if is_server_mode {
                Arc::clone(&handshake_permits)
            } else {
                Arc::clone(&conn_permits)
            };

            let permit = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(joined) = active.join_next(), if !active.is_empty() => {
                    log_task_join(joined);
                    continue;
                }
                acquired = accept_semaphore.acquire_owned() => match acquired {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };

            let accepted = tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    drop(permit);
                    break;
                }
                Some(joined) = active.join_next(), if !active.is_empty() => {
                    drop(permit);
                    log_task_join(joined);
                    continue;
                }
                result = self.listener.accept() => result,
            };

            let (inbound, peer_addr) = match accepted {
                Ok(pair) => pair,
                Err(error) => {
                    drop(permit);
                    tracing::warn!(%error, "accept failed");
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                    continue;
                }
            };
            configure_tcp_socket(&inbound);

            let mode = Arc::clone(&mode);
            let conn_permits = Arc::clone(&conn_permits);
            let tuning = self.tuning;
            active.spawn(async move {
                let result = match mode.as_ref() {
                    TunnelMode::Server { acceptor, upstream } => {
                        handle_server(
                            inbound,
                            peer_addr,
                            acceptor,
                            upstream,
                            permit,
                            conn_permits,
                            tuning,
                        )
                        .await
                    }
                    TunnelMode::Client {
                        connector,
                        upstream,
                        sni,
                    } => {
                        let _conn_permit = permit;
                        handle_client(inbound, connector, upstream, sni, tuning).await
                    }
                };
                match result {
                    Ok(()) => {}
                    Err(ConnFailure::Setup(reason)) => {
                        tracing::warn!(%peer_addr, %reason, "tunnel connection rejected or failed setup");
                    }
                    Err(ConnFailure::Relay(reason)) => {
                        tracing::debug!(%peer_addr, %reason, "tunnel stream ended with I/O error");
                    }
                }
            });
        }

        // Stop accepting new TCP connections immediately while existing
        // streams drain so callers receive prompt ECONNREFUSED instead of
        // hanging in the kernel listen backlog.
        drop(self.listener);

        let drain = async {
            while let Some(joined) = active.join_next().await {
                log_task_join(joined);
            }
        };
        if tokio::time::timeout(self.tuning.drain_grace, drain)
            .await
            .is_err()
        {
            tracing::warn!(
                remaining = active.len(),
                grace = ?self.tuning.drain_grace,
                "drain grace elapsed; aborting remaining tunnel connections"
            );
            active.abort_all();
        }
    }
}

async fn handle_server(
    inbound: TcpStream,
    peer_addr: SocketAddr,
    acceptor: &TlsAcceptor,
    upstream: &str,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
    conn_permits: Arc<Semaphore>,
    tuning: TunnelTuning,
) -> Result<(), ConnFailure> {
    // Authenticate peer while holding only a pre-auth handshake permit.
    let tls_result = tokio::time::timeout(tuning.handshake_timeout, acceptor.accept(inbound)).await;
    let mut tls_in = match tls_result {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            drop(handshake_permit);
            return Err(ConnFailure::Setup(format!(
                "TLS accept handshake rejected {peer_addr}: {error}"
            )));
        }
        Err(_) => {
            drop(handshake_permit);
            return Err(ConnFailure::Setup(format!(
                "TLS accept handshake timed out for {peer_addr}"
            )));
        }
    };

    // Fail fast BEFORE dropping `handshake_permit` so total live sockets/tasks
    // are strictly bounded by `max_connections + max_handshakes` with zero
    // unbounded post-handshake waiting queue.
    let conn_permit = conn_permits.try_acquire_owned();
    drop(handshake_permit);
    let _conn_permit = conn_permit.map_err(|_| {
        ConnFailure::Setup(format!(
            "authenticated connection limit reached; rejecting {peer_addr}"
        ))
    })?;

    let mut out = connect_tcp(upstream, tuning.connect_timeout).await?;
    relay(&mut tls_in, &mut out).await
}

async fn handle_client(
    mut inbound: TcpStream,
    connector: &TlsConnector,
    upstream: &str,
    sni: &ServerName<'static>,
    tuning: TunnelTuning,
) -> Result<(), ConnFailure> {
    let raw_out = connect_tcp(upstream, tuning.connect_timeout).await?;
    let mut tls_out = tokio::time::timeout(
        tuning.handshake_timeout,
        connector.connect(sni.clone(), raw_out),
    )
    .await
    .map_err(|_| ConnFailure::Setup(format!("TLS connect handshake timed out to {upstream}")))?
    .map_err(|error| {
        ConnFailure::Setup(format!(
            "TLS connect handshake failed to {upstream}: {error}"
        ))
    })?;

    relay(&mut inbound, &mut tls_out).await
}

async fn connect_tcp(upstream: &str, timeout: Duration) -> Result<TcpStream, ConnFailure> {
    let stream = tokio::time::timeout(timeout, TcpStream::connect(upstream))
        .await
        .map_err(|_| ConnFailure::Setup(format!("upstream TCP connect to `{upstream}` timed out")))?
        .map_err(|error| {
            ConnFailure::Setup(format!(
                "upstream TCP connect to `{upstream}` failed: {error}"
            ))
        })?;
    configure_tcp_socket(&stream);
    Ok(stream)
}

async fn relay<A, B>(a: &mut A, b: &mut B) -> Result<(), ConnFailure>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional_with_sizes(a, b, COPY_BUFFER_BYTES, COPY_BUFFER_BYTES)
        .await
        .map(|_| ())
        .map_err(|error| ConnFailure::Relay(format!("stream relay error: {error}")))
}

fn log_task_join(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result
        && error.is_panic()
    {
        tracing::error!(%error, "tunnel connection task panicked");
    }
}

/// Lightweight local HTTP readiness server (`--health-listen`) that verifies
/// the tunnel is running and its active dstack KMS certificate is currently
/// valid (`not_before <= now < not_after`) without opening any upstream
/// connections.
pub struct BoundHealthServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    resolver: Arc<LiveCertResolver>,
}

impl BoundHealthServer {
    pub fn bind(addr: SocketAddr, resolver: Arc<LiveCertResolver>) -> Result<Self, ProxyError> {
        let (listener, local_addr) = bind_listener(addr)?;
        if !local_addr.ip().is_loopback() {
            tracing::warn!(
                health_listen = %local_addr,
                "--health-listen is bound to a non-loopback address; prefer 127.0.0.1"
            );
        }
        Ok(Self {
            listener,
            local_addr,
            resolver,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn run(self, shutdown: CancellationToken) {
        let permits = Arc::new(Semaphore::new(HEALTH_MAX_CONNS));
        let mut active = tokio::task::JoinSet::new();

        loop {
            let permit = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(joined) = active.join_next(), if !active.is_empty() => {
                    log_task_join(joined);
                    continue;
                }
                acquired = Arc::clone(&permits).acquire_owned() => match acquired {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };

            let accepted = tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    drop(permit);
                    break;
                }
                Some(joined) = active.join_next(), if !active.is_empty() => {
                    drop(permit);
                    log_task_join(joined);
                    continue;
                }
                result = self.listener.accept() => result,
            };

            let Ok((mut stream, _)) = accepted else {
                drop(permit);
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
                continue;
            };

            let resolver = Arc::clone(&self.resolver);
            active.spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(HEALTH_IO_TIMEOUT, async {
                    if !read_http_request_head(&mut stream).await {
                        return;
                    }
                    let remaining = resolver.remaining_validity();
                    let response = if resolver.is_healthy() {
                        let body = format!("ok remaining_secs={}\n", remaining.as_secs());
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        let body = "certificate invalid or expired\n";
                        format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                })
                .await;
            });
        }

        drop(self.listener);
        active.abort_all();
    }
}

/// Reads an HTTP request header block until `\r\n\r\n` (capped at 4 KiB).
/// Returns `true` iff a non-empty HTTP request header was received cleanly.
async fn read_http_request_head(stream: &mut TcpStream) -> bool {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0_u8; 512];
    while buf.len() < HEALTH_MAX_REQ_BYTES {
        let Ok(n) = stream.read(&mut chunk).await else {
            return false;
        };
        if n == 0 {
            return false;
        }
        let keep = n.min(HEALTH_MAX_REQ_BYTES - buf.len());
        buf.extend_from_slice(&chunk[..keep]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return true;
        }
    }
    false
}

/// Probes a `dstack-tunnel` `--health-listen` HTTP endpoint and succeeds only
/// when it responds with exact HTTP `200` status within `timeout`.
pub fn probe_health(addr: SocketAddr, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, timeout)
        .map_err(|error| format!("failed to connect to health endpoint {addr}: {error}"))?;

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(format!("timed out probing health endpoint {addr}"));
    }
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|error| format!("failed to set write timeout for {addr}: {error}"))?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|error| format!("failed to write health probe to {addr}: {error}"))?;

    let mut reader = BufReader::new(stream.take(256));
    let mut status_line = String::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("timed out reading health response from {addr}"));
        }
        reader
            .get_ref()
            .get_ref()
            .set_read_timeout(Some(remaining))
            .map_err(|error| format!("failed to set read timeout for {addr}: {error}"))?;
        match reader.read_line(&mut status_line) {
            Ok(_) => break,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => {
                return Err(format!(
                    "failed to read health response from {addr}: {error}"
                ));
            }
        }
    }

    let trimmed = status_line.trim_end_matches(['\r', '\n']);
    let healthy = trimmed == "HTTP/1.1 200"
        || trimmed.starts_with("HTTP/1.1 200 ")
        || trimmed == "HTTP/1.0 200"
        || trimmed.starts_with("HTTP/1.0 200 ");
    if healthy {
        Ok(())
    } else {
        Err(format!(
            "health endpoint {addr} returned unhealthy status: `{trimmed}`"
        ))
    }
}

fn bind_listener(addr: SocketAddr) -> Result<(TcpListener, SocketAddr), ProxyError> {
    let domain = Domain::for_address(addr);
    let socket =
        Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).context(BindSnafu { addr })?;
    socket.set_reuse_address(true).context(BindSnafu { addr })?;
    socket.set_nonblocking(true).context(BindSnafu { addr })?;
    socket.bind(&addr.into()).context(BindSnafu { addr })?;
    socket.listen(LISTEN_BACKLOG).context(BindSnafu { addr })?;
    let std_listener: std::net::TcpListener = socket.into();
    let local_addr = std_listener.local_addr().context(BindSnafu { addr })?;
    let listener = TcpListener::from_std(std_listener).context(BindSnafu { addr })?;
    Ok((listener, local_addr))
}

fn configure_tcp_socket(stream: &TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!(%error, "failed to enable TCP_NODELAY on tunnel socket");
    }
    let keepalive = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_RETRIES);
    if let Err(error) = SockRef::from(stream).set_tcp_keepalive(&keepalive) {
        tracing::debug!(%error, "failed to configure TCP keepalive on tunnel socket");
    }
}
