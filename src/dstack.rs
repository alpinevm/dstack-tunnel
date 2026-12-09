use std::fmt;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use snafu::{ResultExt, Snafu, ensure};
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;

use crate::app_id::AppId;
use crate::verifier::{
    KmsRootCa, PeerRole, VerifiedChain, extract_app_ca_intermediate, verify_dstack_chain,
};

/// Default dstack guest agent Unix socket path on dstack OS >= 0.5.
pub const DEFAULT_DSTACK_SOCKET: &str = "/var/run/dstack.sock";

/// Default requested leaf certificate lifetime (24 hours).
pub const DEFAULT_CERT_TTL_SECS: u64 = 86_400;
/// Default background refresh cadence (1 hour), providing a ~23h KMS outage budget
/// against the default 24h TTL.
pub const DEFAULT_CERT_REFRESH_SECS: u64 = 3_600;
/// Minimum allowed `--cert-ttl-secs` (3 minutes = 3x the 60s RPC timeout so
/// continuous renewal always has an issuance budget).
pub const MIN_CERT_TTL_SECS: u64 = 180;
/// Maximum allowed `--cert-ttl-secs` (365 days; well below dstack's year-9999 cap).
pub const MAX_CERT_TTL_SECS: u64 = 31_536_000;
/// Default bounded startup attempts when fetching the initial certificate.
pub const DEFAULT_STARTUP_ATTEMPTS: usize = 5;

const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Covers slow hardware TDX quote + PCCS + KMS RPC without client abandonment
/// piling up serialized agent locks.
const SOCKET_RPC_TIMEOUT: Duration = Duration::from_mins(1);
const CLOCK_SKEW_MARGIN: Duration = Duration::from_mins(5);
const MIN_FRESH_REMAINING: Duration = Duration::from_secs(1);
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(2);
const MAX_RETRY_BACKOFF: Duration = Duration::from_mins(1);

#[derive(Debug, Snafu)]
pub enum DstackError {
    #[snafu(display("failed to connect to dstack socket `{}`: {source}", path.display()))]
    ConnectSocket {
        path: PathBuf,
        source: std::io::Error,
    },

    #[snafu(display("timed out calling dstack socket `{}` after {timeout:?}", path.display()))]
    RpcTimeout { path: PathBuf, timeout: Duration },

    #[snafu(display("dstack HTTP handshake failed: {source}"))]
    HttpHandshake { source: hyper::Error },

    #[snafu(display("dstack HTTP request failed: {source}"))]
    HttpRequest { source: hyper::Error },

    #[snafu(display("dstack /GetTlsKey returned HTTP {status} ({body_len} bytes; body redacted)"))]
    UnexpectedStatus { status: StatusCode, body_len: usize },

    #[snafu(display("dstack /GetTlsKey response body could not be read: {detail}"))]
    ReadBody { detail: String },

    #[snafu(display("dstack /GetTlsKey response was not valid JSON ({category})"))]
    DecodeResponse { category: &'static str },

    #[snafu(display("dstack /GetTlsKey returned an unreadable private key PEM ({kind})"))]
    ReadPrivateKeyPem { kind: std::io::ErrorKind },

    #[snafu(display("dstack /GetTlsKey returned no private key"))]
    MissingPrivateKey,

    #[snafu(display("dstack /GetTlsKey returned an invalid private key"))]
    LoadPrivateKey,

    #[snafu(display("dstack /GetTlsKey private key does not match leaf certificate: {source}"))]
    KeyCertMismatch { source: rustls::Error },

    #[snafu(display("dstack /GetTlsKey returned an unreadable certificate chain PEM: {source}"))]
    ReadCertChainPem { source: std::io::Error },

    #[snafu(display("dstack /GetTlsKey returned an empty certificate chain"))]
    EmptyCertChain,

    #[snafu(display(
        "dstack /GetTlsKey returned a certificate that failed self-verification: {source}"
    ))]
    SelfVerification { source: rustls::Error },

    #[snafu(display(
        "dstack /GetTlsKey returned a certificate not currently valid for at least 1s"
    ))]
    InsufficientRemainingValidity,

    #[snafu(display(
        "dstack /GetTlsKey changed local app_id from {expected} to {actual} during rotation"
    ))]
    SelfAppIdChanged { expected: AppId, actual: AppId },

    #[snafu(display("dstack initialization cancelled before obtaining a certificate"))]
    Cancelled,
}

/// Request payload matching `GetTlsKeyArgs` in `Dstack-TEE/dstack` `v0.5.12`.
#[derive(Debug, Clone, Serialize)]
pub struct GetTlsKeyRequest {
    pub subject: String,
    pub alt_names: Vec<String>,
    pub usage_ra_tls: bool,
    pub usage_server_auth: bool,
    pub usage_client_auth: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<u64>,
    pub with_app_info: bool,
}

/// Response payload matching `GetTlsKeyResponse` in `Dstack-TEE/dstack` `v0.5.12`.
#[derive(Clone, Deserialize)]
pub struct GetTlsKeyResponse {
    pub key: String,
    pub certificate_chain: Vec<String>,
}

impl fmt::Debug for GetTlsKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetTlsKeyResponse")
            .field("key", &"<redacted>")
            .field("certificate_chain_len", &self.certificate_chain.len())
            .finish()
    }
}

/// Role this tunnel plays, governing the EKU requested from dstack and verified
/// on our own freshly issued certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRole {
    Server,
    Client,
}

impl TunnelRole {
    const fn peer_role(self) -> PeerRole {
        match self {
            Self::Server => PeerRole::Server,
            Self::Client => PeerRole::Client,
        }
    }
}

/// Aborts a spawned hyper HTTP/1 connection driver on drop (including timeout,
/// early error return, or cancellation).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Configuration for fetching TLS identity certificates from the local dstack
/// guest agent Unix socket.
#[derive(Debug, Clone)]
pub struct DstackCertFetcher {
    socket_path: PathBuf,
    subject: String,
    role: TunnelRole,
    cert_ttl: Duration,
    kms_ca: KmsRootCa,
    provider: Arc<CryptoProvider>,
}

impl DstackCertFetcher {
    pub fn new(
        socket_path: PathBuf,
        subject: String,
        role: TunnelRole,
        cert_ttl: Duration,
        kms_ca: KmsRootCa,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            socket_path,
            subject,
            role,
            cert_ttl,
            kms_ca,
            provider,
        }
    }

    pub fn cert_ttl(&self) -> Duration {
        self.cert_ttl
    }

    pub async fn fetch(&self) -> Result<(Arc<CertifiedKey>, VerifiedChain), DstackError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let req_body = GetTlsKeyRequest {
            subject: self.subject.clone(),
            alt_names: Vec::new(),
            usage_ra_tls: false,
            usage_server_auth: self.role == TunnelRole::Server,
            usage_client_auth: self.role == TunnelRole::Client,
            not_before: Some(now_secs.saturating_sub(CLOCK_SKEW_MARGIN.as_secs())),
            not_after: Some(now_secs.saturating_add(self.cert_ttl.as_secs())),
            with_app_info: false,
        };
        let response = tokio::time::timeout(SOCKET_RPC_TIMEOUT, self.post_get_tls_key(&req_body))
            .await
            .map_err(|_| DstackError::RpcTimeout {
                path: self.socket_path.clone(),
                timeout: SOCKET_RPC_TIMEOUT,
            })??;
        self.parse_and_verify(&response)
    }

    async fn post_get_tls_key(
        &self,
        body: &GetTlsKeyRequest,
    ) -> Result<GetTlsKeyResponse, DstackError> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .context(ConnectSocketSnafu {
                path: self.socket_path.clone(),
            })?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io).await.context(HttpHandshakeSnafu)?;
        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            if let Err(error) = conn.await {
                tracing::debug!(%error, "dstack unix http connection closed");
            }
        }));

        let payload = serde_json::to_vec(body).expect("GetTlsKeyRequest serializes to JSON");
        let request = Request::builder()
            .method(Method::POST)
            .uri("/GetTlsKey")
            .header(header::HOST, "dstack")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::from(payload)))
            .expect("static HTTP request builder is valid");

        let response = sender
            .send_request(request)
            .await
            .context(HttpRequestSnafu)?;
        let status = response.status();
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|error| DstackError::ReadBody {
                detail: error.to_string(),
            })?
            .to_bytes();

        if status != StatusCode::OK {
            return Err(DstackError::UnexpectedStatus {
                status,
                body_len: bytes.len(),
            });
        }

        serde_json::from_slice(&bytes).map_err(|error| DstackError::DecodeResponse {
            category: json_error_category(&error),
        })
    }

    fn parse_and_verify(
        &self,
        response: &GetTlsKeyResponse,
    ) -> Result<(Arc<CertifiedKey>, VerifiedChain), DstackError> {
        let mut key_reader = BufReader::new(response.key.as_bytes());
        let private_key = rustls_pemfile::private_key(&mut key_reader)
            .map_err(|error| DstackError::ReadPrivateKeyPem { kind: error.kind() })?
            .ok_or(DstackError::MissingPrivateKey)?;
        let signing_key = self
            .provider
            .key_provider
            .load_private_key(private_key)
            .map_err(|_| DstackError::LoadPrivateKey)?;

        let mut all_certs: Vec<CertificateDer<'static>> = Vec::new();
        for pem_block in &response.certificate_chain {
            let mut reader = BufReader::new(pem_block.as_bytes());
            for cert in rustls_pemfile::certs(&mut reader) {
                all_certs.push(cert.context(ReadCertChainPemSnafu)?);
            }
        }
        ensure!(!all_certs.is_empty(), EmptyCertChainSnafu);

        // Enforce exact `[leaf, app_ca]` or `[leaf, app_ca, kms_root]` shape
        // (matching any re-issued same-key root by subject + SPKI) and strip
        // the redundant root so wire handshakes only transmit `[leaf, app_ca]`.
        let app_ca_der = extract_app_ca_intermediate(&self.kms_ca, &all_certs[1..])
            .context(SelfVerificationSnafu)?
            .clone();
        let wire_chain = vec![all_certs[0].clone(), app_ca_der];

        let now = SystemTime::now();
        let now_unix =
            UnixTime::since_unix_epoch(now.duration_since(UNIX_EPOCH).unwrap_or_default());
        let verified = verify_dstack_chain(
            &self.kms_ca,
            &self.provider,
            &wire_chain[0],
            &wire_chain[1..],
            now_unix,
            self.role.peer_role(),
        )
        .context(SelfVerificationSnafu)?;

        // Ensure the certificate is valid *now* (nanosecond-accurate) with at
        // least 1s remaining so we never publish an immediately-unhealthy cert.
        let valid_now = now >= verified.not_before
            && verified
                .not_after
                .duration_since(now)
                .is_ok_and(|rem| rem >= MIN_FRESH_REMAINING);
        ensure!(valid_now, InsufficientRemainingValiditySnafu);

        let certified = CertifiedKey::new(wire_chain, signing_key);
        certified.keys_match().context(KeyCertMismatchSnafu)?;

        Ok((Arc::new(certified), verified))
    }
}

fn json_error_category(error: &serde_json::Error) -> &'static str {
    match error.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "data",
        serde_json::error::Category::Eof => "eof",
    }
}

#[derive(Debug)]
struct ActiveCert {
    certified: Arc<CertifiedKey>,
    not_before: SystemTime,
    not_after: SystemTime,
}

impl ActiveCert {
    fn is_valid_at(&self, now: SystemTime) -> bool {
        now >= self.not_before && now < self.not_after
    }

    fn remaining_at(&self, now: SystemTime) -> Duration {
        if !self.is_valid_at(now) {
            return Duration::ZERO;
        }
        self.not_after.duration_since(now).unwrap_or(Duration::ZERO)
    }
}

/// Lock-free certificate resolver backed by [`ArcSwap`], serving both TLS
/// server (`accept`) and client (`connect`) handshakes while a background task
/// rotates KMS certificates on a decoupled schedule before expiry.
#[derive(Debug)]
pub struct LiveCertResolver {
    current: ArcSwap<ActiveCert>,
    self_app_id: AppId,
    fetcher: DstackCertFetcher,
}

impl LiveCertResolver {
    /// Fetches and validates the initial certificate synchronously once before
    /// the tunnel starts accepting traffic.
    pub async fn initialize(fetcher: DstackCertFetcher) -> Result<(Arc<Self>, AppId), DstackError> {
        let (initial, verified) = fetcher.fetch().await?;
        let resolver = Arc::new(Self {
            current: ArcSwap::new(Arc::new(ActiveCert {
                certified: initial,
                not_before: verified.not_before,
                not_after: verified.not_after,
            })),
            self_app_id: verified.app_id,
            fetcher,
        });
        Ok((resolver, verified.app_id))
    }

    /// Fetches and validates the initial certificate with bounded exponential
    /// backoff retries (tolerant of cold-boot TDX quote / KMS contention) and
    /// clean cancellation on `shutdown`.
    pub async fn initialize_with_retries(
        fetcher: DstackCertFetcher,
        max_attempts: usize,
        shutdown: CancellationToken,
    ) -> Result<(Arc<Self>, AppId), DstackError> {
        let attempts = max_attempts.max(1);
        let mut backoff = INITIAL_RETRY_BACKOFF;
        for attempt in 1..=attempts {
            let result = tokio::select! {
                () = shutdown.cancelled() => return Err(DstackError::Cancelled),
                result = fetcher.fetch() => result,
            };
            match result {
                Ok((initial, verified)) => {
                    let resolver = Arc::new(Self {
                        current: ArcSwap::new(Arc::new(ActiveCert {
                            certified: initial,
                            not_before: verified.not_before,
                            not_after: verified.not_after,
                        })),
                        self_app_id: verified.app_id,
                        fetcher,
                    });
                    return Ok((resolver, verified.app_id));
                }
                Err(error) if attempt == attempts => return Err(error),
                Err(error) => {
                    tracing::warn!(
                        attempt,
                        max_attempts = attempts,
                        retry_in = ?backoff,
                        %error,
                        "initial dstack /GetTlsKey fetch failed; retrying"
                    );
                    tokio::select! {
                        () = shutdown.cancelled() => return Err(DstackError::Cancelled),
                        () = tokio::time::sleep(backoff) => {}
                    }
                    backoff = (backoff * 2).min(MAX_RETRY_BACKOFF);
                }
            }
        }
        unreachable!("attempts >= 1 guarantees loop returns")
    }

    /// Fetches a fresh certificate from dstack and atomically swaps it in.
    /// Existing TLS connections stay open; new handshakes use the rotated cert.
    /// Rejects any unexpected change in `self_app_id` without replacing the
    /// active certificate.
    pub async fn refresh_once(&self) -> Result<AppId, DstackError> {
        let (next, verified) = self.fetcher.fetch().await?;
        ensure!(
            verified.app_id == self.self_app_id,
            SelfAppIdChangedSnafu {
                expected: self.self_app_id,
                actual: verified.app_id,
            }
        );
        self.current.store(Arc::new(ActiveCert {
            certified: next,
            not_before: verified.not_before,
            not_after: verified.not_after,
        }));
        Ok(verified.app_id)
    }

    /// Returns the currently active certified key (for diagnostics/tests).
    pub fn current_cert(&self) -> Arc<CertifiedKey> {
        Arc::clone(&self.current.load().certified)
    }

    /// Returns the earliest expiration time (`notAfter`) of the currently
    /// active `[leaf, app_ca]` certificate chain.
    pub fn current_not_after(&self) -> SystemTime {
        self.current.load().not_after
    }

    /// Returns remaining validity of the active certificate chain (`Duration::ZERO`
    /// if expired or not yet valid after a backward clock jump).
    pub fn remaining_validity(&self) -> Duration {
        self.current.load().remaining_at(SystemTime::now())
    }

    /// Returns `true` iff `not_before <= now < not_after` on the currently
    /// active certificate chain. Used identically by readiness probes and TLS
    /// certificate resolution.
    pub fn is_healthy(&self) -> bool {
        self.current.load().is_valid_at(SystemTime::now())
    }

    /// Spawns a background task that refreshes the certificate every
    /// `refresh_interval` (clamped against the actual parsed earliest chain
    /// expiry), retrying with capped exponential backoff while keeping the
    /// active cert live during KMS outages.
    pub fn spawn_refresh_loop(
        self: &Arc<Self>,
        refresh_interval: Duration,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let resolver = Arc::clone(self);
        tokio::spawn(async move {
            let mut short_cert_backoff = INITIAL_RETRY_BACKOFF;
            loop {
                let remaining = resolver.remaining_validity();
                let sleep_for = if remaining <= INITIAL_RETRY_BACKOFF.saturating_mul(2) {
                    // Guard against spinning `/GetTlsKey` at 1 Hz if the KMS or
                    // clock skew keeps returning near-expiry or pre-notBefore certs.
                    let delay = short_cert_backoff;
                    short_cert_backoff = (short_cert_backoff * 2).min(MAX_RETRY_BACKOFF);
                    delay
                } else {
                    short_cert_backoff = INITIAL_RETRY_BACKOFF;
                    refresh_interval
                        .min(remaining / 2)
                        .max(INITIAL_RETRY_BACKOFF)
                };
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep(sleep_for) => {}
                }
                let mut backoff = INITIAL_RETRY_BACKOFF;
                loop {
                    let result = tokio::select! {
                        () = shutdown.cancelled() => return,
                        result = resolver.refresh_once() => result,
                    };
                    match result {
                        Ok(app_id) => {
                            let remaining_secs = resolver.remaining_validity().as_secs();
                            tracing::info!(
                                %app_id,
                                remaining_secs,
                                "rotated dstack TLS certificate"
                            );
                            break;
                        }
                        Err(error) => {
                            let remaining = resolver.remaining_validity();
                            let warn_threshold = refresh_interval.saturating_mul(2);
                            let capped_backoff = if !remaining.is_zero() && remaining < backoff {
                                (remaining / 2).max(INITIAL_RETRY_BACKOFF)
                            } else {
                                backoff
                            };
                            if remaining.is_zero() {
                                tracing::error!(
                                    %error,
                                    retry_in = ?capped_backoff,
                                    "active dstack TLS certificate is NOT currently valid; new handshakes will fail until KMS recovers"
                                );
                            } else if remaining <= warn_threshold {
                                tracing::error!(
                                    %error,
                                    remaining_secs = remaining.as_secs(),
                                    retry_in = ?capped_backoff,
                                    "active dstack TLS certificate is nearing expiry; failed to rotate"
                                );
                            } else {
                                tracing::warn!(
                                    %error,
                                    remaining_secs = remaining.as_secs(),
                                    retry_in = ?capped_backoff,
                                    "failed to rotate dstack TLS certificate; keeping active cert"
                                );
                            }
                            tokio::select! {
                                () = shutdown.cancelled() => return,
                                () = tokio::time::sleep(capped_backoff) => {}
                            }
                            backoff = (backoff * 2).min(MAX_RETRY_BACKOFF);
                        }
                    }
                }
            }
        })
    }
}

impl ResolvesServerCert for LiveCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let active = self.current.load();
        active
            .is_valid_at(SystemTime::now())
            .then(|| Arc::clone(&active.certified))
    }
}

impl ResolvesClientCert for LiveCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let active = self.current.load();
        active
            .is_valid_at(SystemTime::now())
            .then(|| Arc::clone(&active.certified))
    }

    fn has_certs(&self) -> bool {
        self.is_healthy()
    }
}
