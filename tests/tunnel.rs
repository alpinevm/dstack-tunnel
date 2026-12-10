use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use dstack_tunnel::app_id::AppId;
use dstack_tunnel::default_crypto_provider;
use dstack_tunnel::dstack::{
    DstackCertFetcher, DstackError, GetTlsKeyResponse, LiveCertResolver, TunnelRole,
};
use dstack_tunnel::proxy::{
    BoundHealthServer, BoundTunnel, ProxyError, TunnelPsk, TunnelTuning, probe_health,
    resolve_client_sni, validate_upstream,
};
use dstack_tunnel::verifier::{
    APP_CA_USAGE, APP_CUSTOM_USAGE, DstackPeerVerifier, KmsRootCa, PHALA_RATLS_APP_ID_OID,
    PHALA_RATLS_CERT_USAGE_OID, PeerRole, VerifierError, verify_dstack_chain,
};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, body::Incoming};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use rustls::{ClientConfig, HandshakeKind, ServerConfig};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

const POSTGRES_APP: &str = "1111111111111111111111111111111111111111";
const API_BLUE_APP: &str = "2222222222222222222222222222222222222222";
const ROGUE_APP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    assert!(bytes.len() < 128, "test helper encodes short DER lengths");
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.push(0x04);
    out.push(u8::try_from(bytes.len()).expect("len < 128"));
    out.extend_from_slice(bytes);
    out
}

fn push_ext(params: &mut CertificateParams, oid: &[u64], value: &[u8]) {
    params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            oid,
            der_octet_string(value),
        ));
}

struct MockCa {
    cert: Certificate,
    key: KeyPair,
}

impl MockCa {
    fn new_kms_root(cn: &str) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        Self::kms_root_with_key(cn, key, None)
    }

    fn kms_root_with_key(cn: &str, key: KeyPair, not_after_secs: Option<u64>) -> Self {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "Dstack");
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        if let Some(secs) = not_after_secs {
            params.not_after = (UNIX_EPOCH + Duration::from_secs(secs)).into();
        }
        let cert = params.self_signed(&key).unwrap();
        Self { cert, key }
    }

    /// Re-mints the self-signed KMS root certificate with the EXACT same
    /// keypair and subject DN but a fresh `notAfter` and ECDSA signature,
    /// mirroring `Dstack-TEE/dstack` `kms/src/main.rs` (`update_certs`).
    fn reissue_same_key(&self, cn: &str, not_after_secs: u64) -> Certificate {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "Dstack");
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        params.not_after = (UNIX_EPOCH + Duration::from_secs(not_after_secs)).into();
        params.self_signed(&self.key).unwrap()
    }

    fn issue_app_ca(&self, app_id: AppId, usage: &[u8]) -> Self {
        self.issue_app_ca_with_ku(app_id, usage, true)
    }

    fn issue_app_ca_with_ku(&self, app_id: AppId, usage: &[u8], key_cert_sign: bool) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "Dstack");
        dn.push(DnType::CommonName, "Dstack App CA");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = if key_cert_sign {
            vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::CrlSign,
            ]
        } else {
            vec![KeyUsagePurpose::DigitalSignature]
        };
        push_ext(&mut params, PHALA_RATLS_APP_ID_OID, app_id.as_bytes());
        push_ext(&mut params, PHALA_RATLS_CERT_USAGE_OID, usage);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Self { cert, key }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder mirrors certificate profile knobs"
    )]
    fn issue_leaf_with_ku(
        &self,
        subject: &str,
        app_id: AppId,
        usage: &[u8],
        server_auth: bool,
        client_auth: bool,
        include_digital_signature: bool,
        not_before: Option<u64>,
        not_after: Option<u64>,
    ) -> (Certificate, KeyPair) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, subject);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        if include_digital_signature {
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        } else {
            params.key_usages = Vec::new();
        }
        if server_auth {
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ServerAuth);
        }
        if client_auth {
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth);
        }
        if let Some(secs) = not_before {
            params.not_before = (UNIX_EPOCH + Duration::from_secs(secs)).into();
        }
        if let Some(secs) = not_after {
            params.not_after = (UNIX_EPOCH + Duration::from_secs(secs)).into();
        }
        push_ext(&mut params, PHALA_RATLS_APP_ID_OID, app_id.as_bytes());
        push_ext(&mut params, PHALA_RATLS_CERT_USAGE_OID, usage);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert, key)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder mirrors certificate profile knobs"
    )]
    fn issue_leaf(
        &self,
        subject: &str,
        app_id: AppId,
        usage: &[u8],
        server_auth: bool,
        client_auth: bool,
        not_before: Option<u64>,
        not_after: Option<u64>,
    ) -> (Certificate, KeyPair) {
        self.issue_leaf_with_ku(
            subject,
            app_id,
            usage,
            server_auth,
            client_auth,
            true,
            not_before,
            not_after,
        )
    }

    fn kms_root_ca(&self) -> KmsRootCa {
        KmsRootCa::from_pem(self.cert.pem().as_bytes()).unwrap()
    }
}

#[derive(Deserialize)]
struct MockGetTlsKeyArgs {
    subject: String,
    usage_server_auth: bool,
    usage_client_auth: bool,
    not_before: Option<u64>,
    not_after: Option<u64>,
}

struct MockAgentBehavior {
    override_root_pem: Option<String>,
    override_not_after_delta_secs: Option<u64>,
    corrupt_private_key: AtomicBool,
    switch_app_after_first: Option<AppId>,
    fail_first_n: AtomicUsize,
}

impl Default for MockAgentBehavior {
    fn default() -> Self {
        Self {
            override_root_pem: None,
            override_not_after_delta_secs: None,
            corrupt_private_key: AtomicBool::new(false),
            switch_app_after_first: None,
            fail_first_n: AtomicUsize::new(0),
        }
    }
}

struct MockDstackAgent {
    socket_path: PathBuf,
    issued: Arc<AtomicUsize>,
    _dir: tempfile::TempDir,
    shutdown: CancellationToken,
}

impl MockDstackAgent {
    fn spawn(kms_root: Arc<MockCa>, app_id: AppId) -> Self {
        Self::spawn_with_behavior(kms_root, app_id, Arc::new(MockAgentBehavior::default()))
    }

    fn spawn_with_behavior(
        kms_root: Arc<MockCa>,
        app_id: AppId,
        behavior: Arc<MockAgentBehavior>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("dstack.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let app_ca = Arc::new(kms_root.issue_app_ca(app_id, APP_CA_USAGE));
        let alt_app_ca = behavior
            .switch_app_after_first
            .map(|alt| Arc::new(kms_root.issue_app_ca(alt, APP_CA_USAGE)));
        let issued = Arc::new(AtomicUsize::new(0));
        let issued_clone = Arc::clone(&issued);
        let shutdown = CancellationToken::new();
        let shutdown_clone = shutdown.clone();

        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = shutdown_clone.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else {
                    break;
                };
                let kms_root = Arc::clone(&kms_root);
                let app_ca = Arc::clone(&app_ca);
                let alt_app_ca = alt_app_ca.clone();
                let issued = Arc::clone(&issued_clone);
                let behavior = Arc::clone(&behavior);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let kms_root = Arc::clone(&kms_root);
                        let app_ca = Arc::clone(&app_ca);
                        let alt_app_ca = alt_app_ca.clone();
                        let issued = Arc::clone(&issued);
                        let behavior = Arc::clone(&behavior);
                        async move {
                            if req.uri().path() != "/GetTlsKey" {
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"not found")))
                                        .unwrap(),
                                );
                            }
                            let bytes = req.into_body().collect().await?.to_bytes();
                            let args: MockGetTlsKeyArgs = serde_json::from_slice(&bytes).unwrap();
                            let should_fail = loop {
                                let cur = behavior.fail_first_n.load(Ordering::SeqCst);
                                let Some(next) = cur.checked_sub(1) else {
                                    break false;
                                };
                                if behavior
                                    .fail_first_n
                                    .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                                    .is_ok()
                                {
                                    break true;
                                }
                            };
                            if should_fail {
                                return Ok(Response::builder()
                                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                                    .body(Full::new(Bytes::from_static(b"SECRET_BODY_DO_NOT_LEAK")))
                                    .unwrap());
                            }
                            let call_num = issued.fetch_add(1, Ordering::SeqCst);

                            let (use_app_id, use_ca) = if call_num >= 1
                                && let (Some(alt_id), Some(alt_ca)) =
                                    (behavior.switch_app_after_first, &alt_app_ca)
                            {
                                (alt_id, alt_ca)
                            } else {
                                (app_id, &app_ca)
                            };

                            let not_after = match behavior.override_not_after_delta_secs {
                                Some(delta) => Some(
                                    SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .unwrap()
                                        .as_secs()
                                        + delta,
                                ),
                                None => args.not_after,
                            };

                            let (leaf, key) = use_ca.issue_leaf(
                                &args.subject,
                                use_app_id,
                                APP_CUSTOM_USAGE,
                                args.usage_server_auth,
                                args.usage_client_auth,
                                args.not_before,
                                not_after,
                            );
                            let returned_key =
                                if behavior.corrupt_private_key.load(Ordering::SeqCst) {
                                    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
                                        .unwrap()
                                        .serialize_pem()
                                } else {
                                    key.serialize_pem()
                                };
                            let root_pem = behavior
                                .override_root_pem
                                .clone()
                                .unwrap_or_else(|| kms_root.cert.pem());

                            let body = serde_json::to_vec(&json!({
                                "key": returned_key,
                                "certificate_chain": [
                                    leaf.pem(),
                                    use_ca.cert.pem(),
                                    root_pem,
                                ],
                            }))
                            .unwrap();
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap())
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, service).await;
                });
            }
        });

        Self {
            socket_path,
            issued,
            _dir: dir,
            shutdown,
        }
    }
}

impl Drop for MockDstackAgent {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn spawn_echo_server(shutdown: CancellationToken) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = shutdown.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            let _ = stream.set_nodelay(true);
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 64 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, connections)
}

#[tokio::test]
async fn allowed_peers_proxy_traffic_bidirectionally_and_strip_root_ca() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();

    let pg_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), pg_app);
    let api_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let shutdown = CancellationToken::new();
    let (echo_addr, echo_conns) = spawn_echo_server(shutdown.clone()).await;

    let provider = default_crypto_provider();
    let (server_resolver, server_id) = LiveCertResolver::initialize(DstackCertFetcher::new(
        pg_agent.socket_path.clone(),
        "postgres".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    assert_eq!(server_id, pg_app);
    assert_eq!(
        server_resolver.current_cert().cert.len(),
        2,
        "wire chain must strip the redundant KMS root CA and transmit only [leaf, app_ca]"
    );

    let accept_tunnel = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        Arc::clone(&server_resolver),
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let accept_addr = accept_tunnel.local_addr();
    let accept_task = tokio::spawn(accept_tunnel.run(shutdown.clone()));

    let (client_resolver, client_id) = LiveCertResolver::initialize(DstackCertFetcher::new(
        api_agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    assert_eq!(client_id, api_app);

    let connect_tunnel = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        accept_addr.to_string(),
        Some("1111111111111111111111111111111111111111-5434s.dstack.example"),
        kms_ca,
        [pg_app],
        client_resolver,
        provider,
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let connect_addr = connect_tunnel.local_addr();
    let connect_task = tokio::spawn(connect_tunnel.run(shutdown.clone()));

    let mut joins = Vec::new();
    for i in 0_u8..16 {
        joins.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(connect_addr).await.unwrap();
            let payload = vec![i.wrapping_add(1); 128 * 1024];
            stream.write_all(&payload).await.unwrap();
            let mut received = vec![0_u8; payload.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload);
        }));
    }
    for join in joins {
        join.await.unwrap();
    }
    assert_eq!(echo_conns.load(Ordering::SeqCst), 16);

    shutdown.cancel();
    accept_task.await.unwrap();
    connect_task.await.unwrap();
}

#[tokio::test]
async fn rejects_disallowed_app_id_signed_by_same_kms_without_touching_upstream() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();
    let rogue_app: AppId = ROGUE_APP.parse().unwrap();

    let pg_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), pg_app);
    let rogue_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), rogue_app);
    let shutdown = CancellationToken::new();
    let (echo_addr, echo_conns) = spawn_echo_server(shutdown.clone()).await;

    let provider = default_crypto_provider();
    let (server_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        pg_agent.socket_path.clone(),
        "postgres".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let accept_tunnel = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        server_resolver,
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let accept_addr = accept_tunnel.local_addr();
    let accept_task = tokio::spawn(accept_tunnel.run(shutdown.clone()));

    let (rogue_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        rogue_agent.socket_path.clone(),
        "rogue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let connect_tunnel = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        accept_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca,
        [pg_app],
        rogue_resolver,
        provider,
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let connect_addr = connect_tunnel.local_addr();
    let connect_task = tokio::spawn(connect_tunnel.run(shutdown.clone()));

    let mut client = TcpStream::connect(connect_addr).await.unwrap();
    let _ = client.write_all(b"ping").await;
    let mut reply = [0_u8; 4];
    assert!(
        client.read_exact(&mut reply).await.is_err(),
        "rogue app must be rejected at TLS handshake"
    );
    assert_eq!(
        echo_conns.load(Ordering::SeqCst),
        0,
        "upstream must never receive a connection from a rejected peer"
    );

    shutdown.cancel();
    accept_task.await.unwrap();
    connect_task.await.unwrap();
}

#[tokio::test]
async fn connect_rejects_server_with_unexpected_app_id() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();
    let rogue_app: AppId = ROGUE_APP.parse().unwrap();

    let rogue_server_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), rogue_app);
    let api_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let shutdown = CancellationToken::new();
    let (echo_addr, echo_conns) = spawn_echo_server(shutdown.clone()).await;

    let provider = default_crypto_provider();
    let (server_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        rogue_server_agent.socket_path.clone(),
        "impostor".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let accept_tunnel = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        server_resolver,
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let accept_addr = accept_tunnel.local_addr();
    let accept_task = tokio::spawn(accept_tunnel.run(shutdown.clone()));

    let (client_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        api_agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let connect_tunnel = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        accept_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca,
        [pg_app],
        client_resolver,
        provider,
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let connect_addr = connect_tunnel.local_addr();
    let connect_task = tokio::spawn(connect_tunnel.run(shutdown.clone()));

    let mut client = TcpStream::connect(connect_addr).await.unwrap();
    let _ = client.write_all(b"ping").await;
    let mut reply = [0_u8; 4];
    assert!(client.read_exact(&mut reply).await.is_err());
    assert_eq!(echo_conns.load(Ordering::SeqCst), 0);

    shutdown.cancel();
    accept_task.await.unwrap();
    connect_task.await.unwrap();
}

#[tokio::test]
async fn live_cert_rotation_presents_new_cert_on_wire_and_disables_resumption() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();

    let pg_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), pg_app);
    let api_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let shutdown = CancellationToken::new();
    let (echo_addr, _) = spawn_echo_server(shutdown.clone()).await;

    let provider = default_crypto_provider();
    let (server_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        pg_agent.socket_path.clone(),
        "postgres".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let accept_tunnel = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        Arc::clone(&server_resolver),
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let accept_addr = accept_tunnel.local_addr();
    let accept_task = tokio::spawn(accept_tunnel.run(shutdown.clone()));

    let (client_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        api_agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();

    // Direct inspecting client (even WITH client-side session cache enabled)
    // proves the server sends zero TLS 1.3 tickets and presents the rotated
    // certificate bytes on the wire.
    let verifier =
        Arc::new(DstackPeerVerifier::new(kms_ca.clone(), [pg_app], Arc::clone(&provider)).unwrap());
    let mut inspect_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(
            Arc::clone(&client_resolver) as Arc<dyn rustls::client::ResolvesClientCert>
        );
    inspect_cfg.resumption = Resumption::in_memory_sessions(32);
    let inspect_connector = TlsConnector::from(Arc::new(inspect_cfg));
    let sni = ServerName::DnsName(DnsName::try_from("postgres.dstack.local".to_owned()).unwrap());

    let raw1 = TcpStream::connect(accept_addr).await.unwrap();
    let mut tls1 = inspect_connector.connect(sni.clone(), raw1).await.unwrap();
    let wire_leaf_before = tls1.get_ref().1.peer_certificates().unwrap()[0].clone();
    assert_eq!(wire_leaf_before, server_resolver.current_cert().cert[0]);
    tls1.write_all(b"before").await.unwrap();
    let mut buf = [0_u8; 6];
    tls1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"before");

    // Rotate both server and client certificates live.
    assert_eq!(server_resolver.refresh_once().await.unwrap(), pg_app);
    assert_eq!(client_resolver.refresh_once().await.unwrap(), api_app);
    let expected_rotated_leaf = server_resolver.current_cert().cert[0].clone();
    assert_ne!(expected_rotated_leaf, wire_leaf_before);
    assert_eq!(pg_agent.issued.load(Ordering::SeqCst), 2);
    assert_eq!(api_agent.issued.load(Ordering::SeqCst), 2);

    // Existing stream stays uninterrupted.
    tls1.write_all(b"after!").await.unwrap();
    tls1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"after!");

    // New handshake MUST perform a full handshake (no resumption) and present
    // the exact rotated server certificate on the wire.
    let raw2 = TcpStream::connect(accept_addr).await.unwrap();
    let mut tls2 = inspect_connector.connect(sni, raw2).await.unwrap();
    let wire_leaf_after = tls2.get_ref().1.peer_certificates().unwrap()[0].clone();
    assert_eq!(wire_leaf_after, expected_rotated_leaf);
    assert_ne!(wire_leaf_after, wire_leaf_before);
    tls2.write_all(b"fresh!").await.unwrap();
    tls2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"fresh!");

    drop(tls1);
    drop(tls2);
    shutdown.cancel();
    accept_task.await.unwrap();
}

#[tokio::test]
async fn reissued_same_key_kms_root_succeeds_while_different_key_same_dn_fails() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Simulate `kms/src/main.rs` `update_certs`: same key + same DN, different
    // `notAfter` and fresh ECDSA signature (different DER bytes).
    let reissued_root = kms_root.reissue_same_key("Dstack KMS CA", now_secs + 5 * 365 * 86_400);
    assert_ne!(reissued_root.der().as_ref(), kms_root.cert.der().as_ref());

    let behavior = Arc::new(MockAgentBehavior {
        override_root_pem: Some(reissued_root.pem()),
        ..Default::default()
    });
    let pg_agent = MockDstackAgent::spawn_with_behavior(Arc::clone(&kms_root), pg_app, behavior);
    let provider = default_crypto_provider();

    // Fetcher must accept `[leaf, app_ca, reissued_root]` and strip to `[leaf, app_ca]`.
    let (resolver, app_id) = LiveCertResolver::initialize(DstackCertFetcher::new(
        pg_agent.socket_path.clone(),
        "postgres".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    assert_eq!(app_id, pg_app);
    assert_eq!(resolver.current_cert().cert.len(), 2);

    // Verifier must accept `[leaf, app_ca, reissued_root]` directly as well.
    let app_ca = kms_root.issue_app_ca(pg_app, APP_CA_USAGE);
    let (leaf, _) = app_ca.issue_leaf("pg", pg_app, APP_CUSTOM_USAGE, true, false, None, None);
    let leaf_der = CertificateDer::from(leaf.der().to_vec());
    let app_ca_der = CertificateDer::from(app_ca.cert.der().to_vec());
    let reissued_der = CertificateDer::from(reissued_root.der().to_vec());
    let verified = verify_dstack_chain(
        &kms_ca,
        &provider,
        &leaf_der,
        &[app_ca_der.clone(), reissued_der],
        UnixTime::now(),
        PeerRole::Server,
    )
    .unwrap();
    assert_eq!(verified.app_id, pg_app);

    // A trailing root with the SAME Subject DN but a DIFFERENT key MUST fail.
    let fake_same_dn_root = MockCa::new_kms_root("Dstack KMS CA");
    let fake_root_der = CertificateDer::from(fake_same_dn_root.cert.der().to_vec());
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &leaf_der,
            &[app_ca_der, fake_root_der],
            UnixTime::now(),
            PeerRole::Server,
        )
        .is_err(),
        "trailing root with same DN but different SPKI must be rejected"
    );
}

#[tokio::test]
async fn rejects_mismatched_key_cert_and_self_app_id_change_on_rotation() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();
    let rogue_app: AppId = ROGUE_APP.parse().unwrap();
    let provider = default_crypto_provider();

    // 1. Private key mismatch must fail `keys_match()` at fetch time.
    let corrupt_behavior = Arc::new(MockAgentBehavior {
        corrupt_private_key: AtomicBool::new(true),
        ..Default::default()
    });
    let bad_key_agent =
        MockDstackAgent::spawn_with_behavior(Arc::clone(&kms_root), api_app, corrupt_behavior);
    let err = LiveCertResolver::initialize(DstackCertFetcher::new(
        bad_key_agent.socket_path.clone(),
        "api".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap_err();
    assert!(
        matches!(err, DstackError::KeyCertMismatch { .. }),
        "expected KeyCertMismatch, got {err:?}"
    );

    // 2. Unexpected self-app_id change during rotation must be rejected without
    //    clobbering the active certificate.
    let switch_behavior = Arc::new(MockAgentBehavior {
        switch_app_after_first: Some(rogue_app),
        ..Default::default()
    });
    let switch_agent =
        MockDstackAgent::spawn_with_behavior(Arc::clone(&kms_root), api_app, switch_behavior);
    let (resolver, initial_id) = LiveCertResolver::initialize(DstackCertFetcher::new(
        switch_agent.socket_path.clone(),
        "api".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca,
        provider,
    ))
    .await
    .unwrap();
    assert_eq!(initial_id, api_app);
    let original_leaf = resolver.current_cert().cert[0].clone();

    let err = resolver.refresh_once().await.unwrap_err();
    assert!(
        matches!(
            err,
            DstackError::SelfAppIdChanged {
                expected,
                actual
            } if expected == api_app && actual == rogue_app
        ),
        "expected SelfAppIdChanged, got {err:?}"
    );
    assert_eq!(resolver.current_cert().cert[0], original_leaf);
}

#[tokio::test]
async fn failed_refresh_preserves_currently_active_certificate() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();
    let agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let provider = default_crypto_provider();

    let (resolver, app_id) = LiveCertResolver::initialize(DstackCertFetcher::new(
        agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca,
        provider,
    ))
    .await
    .unwrap();
    assert_eq!(app_id, api_app);
    let original_leaf = resolver.current_cert().cert[0].clone();

    drop(agent);
    assert!(resolver.refresh_once().await.is_err());
    assert_eq!(resolver.current_cert().cert[0], original_leaf);
}

#[tokio::test]
async fn preauth_handshake_saturation_does_not_starve_authenticated_connections() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();

    let pg_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), pg_app);
    let api_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let shutdown = CancellationToken::new();
    let (echo_addr, echo_conns) = spawn_echo_server(shutdown.clone()).await;

    let provider = default_crypto_provider();
    let (server_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        pg_agent.socket_path.clone(),
        "postgres".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let accept_tunnel = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        server_resolver,
        Arc::clone(&provider),
        None,
        TunnelTuning {
            max_connections: 1,
            max_handshakes: 2,
            handshake_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(2),
            drain_grace: Duration::from_secs(1),
        },
    )
    .unwrap();
    let accept_addr = accept_tunnel.local_addr();
    let accept_task = tokio::spawn(accept_tunnel.run(shutdown.clone()));

    let (client_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        api_agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let connect_tunnel = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        accept_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca,
        [pg_app],
        client_resolver,
        provider,
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let connect_addr = connect_tunnel.local_addr();
    let connect_task = tokio::spawn(connect_tunnel.run(shutdown.clone()));

    // Hold a stalled pre-auth slowloris socket OPEN (do not wait for its 5s
    // timeout!) and prove an authenticated client still completes quickly
    // using the remaining handshake slot without touching upstream for slowloris.
    let _slowloris = TcpStream::connect(accept_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(echo_conns.load(Ordering::SeqCst), 0);

    let mut client1 = tokio::time::timeout(Duration::from_millis(500), async {
        let mut s = TcpStream::connect(connect_addr).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        let mut reply = [0_u8; 2];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"hi");
        s
    })
    .await
    .expect("authenticated client must succeed promptly while slowloris is actively stalled");
    assert_eq!(echo_conns.load(Ordering::SeqCst), 1);

    // `client1` now occupies `max_connections = 1`. A second authenticated
    // connection must fail fast (`try_acquire_owned`) instead of queuing
    // behind `conn_permits` and must NOT dial upstream.
    tokio::time::timeout(Duration::from_millis(500), async {
        let mut client2 = TcpStream::connect(connect_addr).await.unwrap();
        let _ = client2.write_all(b"no").await;
        let mut reply = [0_u8; 2];
        assert!(
            client2.read_exact(&mut reply).await.is_err(),
            "connection beyond max_connections must fail fast"
        );
    })
    .await
    .expect("over-capacity authenticated peer must fail fast without waiting in a queue");
    assert_eq!(echo_conns.load(Ordering::SeqCst), 1);

    // `client1` remains completely unaffected while `_slowloris` is still open.
    client1.write_all(b"ok").await.unwrap();
    let mut reply = [0_u8; 2];
    client1.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    drop(client1);

    // Once `client1` closes, the single authenticated slot is immediately free again.
    tokio::time::sleep(Duration::from_millis(40)).await;
    tokio::time::timeout(Duration::from_millis(500), async {
        let mut client3 = TcpStream::connect(connect_addr).await.unwrap();
        client3.write_all(b"go").await.unwrap();
        let mut reply = [0_u8; 2];
        client3.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"go");
    })
    .await
    .expect("freed connection slot must accept new authenticated peers");
    assert_eq!(echo_conns.load(Ordering::SeqCst), 2);

    shutdown.cancel();
    accept_task.await.unwrap();
    connect_task.await.unwrap();
}

#[tokio::test]
async fn health_endpoint_tracks_cert_expiry_without_dialing_upstream() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();

    // Issue a 2-second leaf so we can observe healthy -> expired transition.
    let behavior = Arc::new(MockAgentBehavior {
        override_not_after_delta_secs: Some(2),
        ..Default::default()
    });
    let agent = MockDstackAgent::spawn_with_behavior(Arc::clone(&kms_root), api_app, behavior);
    let provider = default_crypto_provider();
    let (resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_mins(3),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();

    let shutdown = CancellationToken::new();
    let (echo_addr, echo_conns) = spawn_echo_server(shutdown.clone()).await;
    let tunnel = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca,
        [pg_app],
        Arc::clone(&resolver),
        provider,
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let tunnel_task = tokio::spawn(tunnel.run(shutdown.clone()));

    let health = BoundHealthServer::bind("127.0.0.1:0".parse().unwrap(), resolver).unwrap();
    let health_addr = health.local_addr();
    let health_task = tokio::spawn(health.run(shutdown.clone()));

    let ok_res =
        tokio::task::spawn_blocking(move || probe_health(health_addr, Duration::from_secs(2)))
            .await
            .unwrap();
    assert!(ok_res.is_ok(), "expected 200 OK while cert is valid");
    assert_eq!(
        echo_conns.load(Ordering::SeqCst),
        0,
        "health probes must never dial upstream"
    );

    tokio::time::sleep(Duration::from_millis(2_300)).await;

    let expired_err =
        tokio::task::spawn_blocking(move || probe_health(health_addr, Duration::from_secs(2)))
            .await
            .unwrap()
            .expect_err("expected 503 once active certificate has expired");
    assert!(
        expired_err.contains("503"),
        "expected HTTP 503 status after expiry, got: {expired_err}"
    );
    assert_eq!(
        echo_conns.load(Ordering::SeqCst),
        0,
        "expired health probes must never dial upstream"
    );

    // Also verify `probe_health` handles fragmented 200 responses and rejects
    // spoofed status codes like `HTTP/1.1 2000`.
    let fake_2000 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_2000_addr = fake_2000.local_addr().unwrap();
    let fake_task = tokio::spawn(async move {
        let (mut s, _) = fake_2000.accept().await.unwrap();
        let mut buf = [0_u8; 256];
        let _ = s.read(&mut buf).await;
        let _ = s
            .write_all(b"HTTP/1.1 2000 Weird\r\nContent-Length: 0\r\n\r\n")
            .await;
    });
    let res =
        tokio::task::spawn_blocking(move || probe_health(fake_2000_addr, Duration::from_secs(2)))
            .await
            .unwrap();
    assert!(res.is_err(), "HTTP/1.1 2000 must not be treated as 200 OK");
    fake_task.await.unwrap();

    let frag_200 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let frag_200_addr = frag_200.local_addr().unwrap();
    let frag_task = tokio::spawn(async move {
        let (mut s, _) = frag_200.accept().await.unwrap();
        let mut buf = [0_u8; 256];
        let _ = s.read(&mut buf).await;
        let _ = s.write_all(b"HTTP/1.1 ").await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = s.write_all(b"200 OK\r\nContent-Length: 0\r\n\r\n").await;
    });
    let res =
        tokio::task::spawn_blocking(move || probe_health(frag_200_addr, Duration::from_secs(2)))
            .await
            .unwrap();
    assert!(res.is_ok(), "fragmented HTTP/1.1 200 OK must succeed");
    frag_task.await.unwrap();

    shutdown.cancel();
    health_task.await.unwrap();
    tunnel_task.await.unwrap();
}

#[tokio::test]
async fn half_close_delivers_server_response_after_client_eof() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();

    let pg_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), pg_app);
    let api_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let shutdown = CancellationToken::new();

    // Upstream server reads until client EOF, then writes its response.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let accepted = tokio::select! {
            () = upstream_shutdown.cancelled() => return,
            res = upstream_listener.accept() => res,
        };
        let Ok((mut stream, _)) = accepted else {
            return;
        };
        let mut req = Vec::new();
        stream.read_to_end(&mut req).await.unwrap();
        assert_eq!(&req, b"request-before-fin");
        stream.write_all(b"response-after-fin").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let provider = default_crypto_provider();
    let (server_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        pg_agent.socket_path.clone(),
        "postgres".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let accept_tunnel = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        upstream_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        server_resolver,
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let accept_addr = accept_tunnel.local_addr();
    let accept_task = tokio::spawn(accept_tunnel.run(shutdown.clone()));

    let (client_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        api_agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let connect_tunnel = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        accept_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca,
        [pg_app],
        client_resolver,
        provider,
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let connect_addr = connect_tunnel.local_addr();
    let connect_task = tokio::spawn(connect_tunnel.run(shutdown.clone()));

    let mut client = TcpStream::connect(connect_addr).await.unwrap();
    client.write_all(b"request-before-fin").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    assert_eq!(&reply, b"response-after-fin");

    shutdown.cancel();
    accept_task.await.unwrap();
    connect_task.await.unwrap();
}

#[tokio::test]
async fn rejects_ip_literal_sni_and_zero_tuning_limits() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();
    let api_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let provider = default_crypto_provider();
    let (client_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        api_agent.socket_path.clone(),
        "api".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();

    // Explicit IP literal SNI must be rejected because gateway routing requires DNS SNI.
    let err = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:5432".to_owned(),
        Some("127.0.0.1"),
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .err()
    .unwrap();
    assert!(matches!(err, ProxyError::InvalidSni { .. }));

    // IP literal upstream without explicit `--sni` must also be rejected.
    let err = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:5432".to_owned(),
        None,
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .err()
    .unwrap();
    assert!(matches!(err, ProxyError::InvalidSni { .. }));

    // DNS hostname upstream without explicit `--sni` derives SNI automatically.
    let derived = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        "1111111111111111111111111111111111111111-5434s.dstack.example:443".to_owned(),
        None,
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    drop(derived);

    // Zero limits/timeouts must be rejected.
    for bad in [
        TunnelTuning {
            max_connections: 0,
            ..Default::default()
        },
        TunnelTuning {
            max_handshakes: 0,
            ..Default::default()
        },
        TunnelTuning {
            handshake_timeout: Duration::ZERO,
            ..Default::default()
        },
        TunnelTuning {
            connect_timeout: Duration::ZERO,
            ..Default::default()
        },
        TunnelTuning {
            drain_grace: Duration::ZERO,
            ..Default::default()
        },
    ] {
        let err = BoundTunnel::bind_client(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:5432".to_owned(),
            Some("postgres.dstack.local"),
            kms_ca.clone(),
            [pg_app],
            Arc::clone(&client_resolver),
            Arc::clone(&provider),
            None,
            bad,
        )
        .err()
        .unwrap();
        assert!(matches!(err, ProxyError::InvalidTuning { .. }));
    }
}

#[test]
fn verifier_rejects_forged_chains_missing_eku_missing_ku_wrong_ca_and_expired_certs() {
    let provider = default_crypto_provider();
    let kms_root = MockCa::new_kms_root("Dstack KMS CA");
    let other_root = MockCa::new_kms_root("Attacker KMS CA");
    let kms_ca = kms_root.kms_root_ca();

    let allowed_app: AppId = API_BLUE_APP.parse().unwrap();
    let rogue_app: AppId = ROGUE_APP.parse().unwrap();
    let allowed_ca = kms_root.issue_app_ca(allowed_app, APP_CA_USAGE);
    let rogue_ca = kms_root.issue_app_ca(rogue_app, APP_CA_USAGE);
    let now = UnixTime::now();

    // 1. Baseline valid chain succeeds (with or without trailing root CA).
    let (valid_leaf, _) = allowed_ca.issue_leaf(
        "api",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        None,
        None,
    );
    let valid_leaf_der = CertificateDer::from(valid_leaf.der().to_vec());
    let allowed_ca_der = CertificateDer::from(allowed_ca.cert.der().to_vec());
    let root_der = CertificateDer::from(kms_root.cert.der().to_vec());
    assert_eq!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &valid_leaf_der,
            std::slice::from_ref(&allowed_ca_der),
            now,
            PeerRole::Client,
        )
        .unwrap()
        .app_id,
        allowed_app
    );
    assert_eq!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &valid_leaf_der,
            &[allowed_ca_der.clone(), root_der],
            now,
            PeerRole::Client,
        )
        .unwrap()
        .app_id,
        allowed_app
    );

    // 2. Rogue App CA forging a leaf that claims allowed_app MUST fail.
    let (forged_leaf, _) = rogue_ca.issue_leaf(
        "forged",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        None,
        None,
    );
    let forged_leaf_der = CertificateDer::from(forged_leaf.der().to_vec());
    let rogue_ca_der = CertificateDer::from(rogue_ca.cert.der().to_vec());
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &forged_leaf_der,
            &[rogue_ca_der],
            now,
            PeerRole::Client,
        )
        .is_err()
    );

    // 3. Leaf signed directly by KMS root CA while supplying unrelated App CA MUST fail.
    let (direct_leaf, _) = kms_root.issue_leaf(
        "direct",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        None,
        None,
    );
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &CertificateDer::from(direct_leaf.der().to_vec()),
            std::slice::from_ref(&allowed_ca_der),
            now,
            PeerRole::Client,
        )
        .is_err()
    );

    // 4. Same app_id signed by a different KMS root CA MUST fail.
    let other_app_ca = other_root.issue_app_ca(allowed_app, APP_CA_USAGE);
    let (other_leaf, _) = other_app_ca.issue_leaf(
        "other",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        None,
        None,
    );
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &CertificateDer::from(other_leaf.der().to_vec()),
            &[CertificateDer::from(other_app_ca.cert.der().to_vec())],
            now,
            PeerRole::Client,
        )
        .is_err()
    );

    // 5. Wrong PHALA_RATLS_CERT_USAGE on leaf or App CA MUST fail.
    let (bad_usage_leaf, _) =
        allowed_ca.issue_leaf("bad", allowed_app, APP_CA_USAGE, false, true, None, None);
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &CertificateDer::from(bad_usage_leaf.der().to_vec()),
            std::slice::from_ref(&allowed_ca_der),
            now,
            PeerRole::Client,
        )
        .is_err()
    );
    let bad_ca = kms_root.issue_app_ca(allowed_app, b"app:wrong");
    let (leaf_under_bad_ca, _) = bad_ca.issue_leaf(
        "bad-ca",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        None,
        None,
    );
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &CertificateDer::from(leaf_under_bad_ca.der().to_vec()),
            &[CertificateDer::from(bad_ca.cert.der().to_vec())],
            now,
            PeerRole::Client,
        )
        .is_err()
    );

    // 6. Client-only leaf presented as server cert (wrong EKU) MUST fail.
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &valid_leaf_der,
            std::slice::from_ref(&allowed_ca_der),
            now,
            PeerRole::Server,
        )
        .is_err()
    );

    // 6b. Leaf with NO EKU at all MUST fail for both Client and Server roles.
    let (no_eku_leaf, _) = allowed_ca.issue_leaf(
        "no-eku",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        false,
        None,
        None,
    );
    let no_eku_der = CertificateDer::from(no_eku_leaf.der().to_vec());
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &no_eku_der,
            std::slice::from_ref(&allowed_ca_der),
            now,
            PeerRole::Client,
        )
        .is_err(),
        "EKU-less leaf must be rejected for Client role"
    );
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &no_eku_der,
            std::slice::from_ref(&allowed_ca_der),
            now,
            PeerRole::Server,
        )
        .is_err(),
        "EKU-less leaf must be rejected for Server role"
    );

    // 6c. Leaf missing `digitalSignature` KeyUsage MUST fail.
    let (no_ku_leaf, _) = allowed_ca.issue_leaf_with_ku(
        "no-ku",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        false,
        None,
        None,
    );
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &CertificateDer::from(no_ku_leaf.der().to_vec()),
            std::slice::from_ref(&allowed_ca_der),
            now,
            PeerRole::Client,
        )
        .is_err(),
        "leaf missing digitalSignature KeyUsage must be rejected"
    );

    // 7. Expired leaf certificate MUST fail.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (expired_leaf, _) = allowed_ca.issue_leaf(
        "expired",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        Some(now_secs - 7200),
        Some(now_secs - 3600),
    );
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &CertificateDer::from(expired_leaf.der().to_vec()),
            &[allowed_ca_der],
            now,
            PeerRole::Client,
        )
        .is_err()
    );

    // 8. Empty allowlist MUST be rejected at construction.
    assert!(matches!(
        DstackPeerVerifier::new(kms_ca.clone(), [], Arc::clone(&provider)),
        Err(VerifierError::EmptyAllowlist)
    ));

    // 9. Missing intermediate (0 intermediates) or extra intermediate MUST fail.
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &valid_leaf_der,
            &[],
            now,
            PeerRole::Client,
        )
        .is_err()
    );
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &valid_leaf_der,
            &[
                CertificateDer::from(allowed_ca.cert.der().to_vec()),
                CertificateDer::from(rogue_ca.cert.der().to_vec()),
            ],
            now,
            PeerRole::Client,
        )
        .is_err()
    );

    // 10. KMS CA PEM with 0 or 2 certificates MUST be rejected.
    assert!(matches!(
        KmsRootCa::from_pem(b""),
        Err(VerifierError::WrongKmsCaCount { count: 0 })
    ));
    let double_pem = format!("{}\n{}", kms_root.cert.pem(), other_root.cert.pem());
    assert!(matches!(
        KmsRootCa::from_pem(double_pem.as_bytes()),
        Err(VerifierError::WrongKmsCaCount { count: 2 })
    ));

    // 11. `GetTlsKeyResponse` Debug impl MUST NOT leak the private key PEM.
    let resp = GetTlsKeyResponse {
        key: "-----BEGIN PRIVATE KEY-----\nSUPER_SECRET_MATERIAL\n-----END PRIVATE KEY-----"
            .to_owned(),
        certificate_chain: vec!["cert1".to_owned(), "cert2".to_owned()],
    };
    let debug_out = format!("{resp:?}");
    assert!(
        !debug_out.contains("SUPER_SECRET_MATERIAL"),
        "Debug output must redact private key PEM: {debug_out}"
    );
}

#[test]
fn verifies_real_captured_phala_kms_get_tls_key_chain() {
    // Public certificate chain (zero private keys) captured from a live
    // `dstack-dev-0.5.12` CVM on Phala Cloud (`dstack-pha1-prod5.phala.network`,
    // `app_id = cea2929fb4252d6ab13315e969f961a1e5bd46db`, 2026-12-08T06:05Z).
    let raw = include_str!("fixtures/phala_real_chain.json");
    let pems: Vec<String> = serde_json::from_str(raw).unwrap();
    assert_eq!(
        pems.len(),
        3,
        "real KMS GetTlsKey returns [leaf, app_ca, root]"
    );

    let parse_one = |pem: &str| -> CertificateDer<'static> {
        let mut reader = std::io::BufReader::new(pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(certs.len(), 1);
        certs.into_iter().next().unwrap()
    };

    let leaf = parse_one(&pems[0]);
    let app_ca = parse_one(&pems[1]);
    let root = parse_one(&pems[2]);
    let kms_ca = KmsRootCa::from_pem(pems[2].as_bytes()).unwrap();
    let provider = default_crypto_provider();
    let expected_app: AppId = "cea2929fb4252d6ab13315e969f961a1e5bd46db".parse().unwrap();

    // Valid timestamp inside the leaf's [2026-12-08T06:00:12Z, 2026-12-09T06:05:12Z] window.
    let valid_time = UnixTime::since_unix_epoch(Duration::from_secs(1_796_710_000));
    let expired_time = UnixTime::since_unix_epoch(Duration::from_secs(1_796_800_000));

    // Must verify both `[leaf, app_ca]` and `[leaf, app_ca, root]`.
    let verified_2 = verify_dstack_chain(
        &kms_ca,
        &provider,
        &leaf,
        std::slice::from_ref(&app_ca),
        valid_time,
        PeerRole::Server,
    )
    .unwrap();
    assert_eq!(verified_2.app_id, expected_app);

    let verified_3 = verify_dstack_chain(
        &kms_ca,
        &provider,
        &leaf,
        &[app_ca.clone(), root],
        valid_time,
        PeerRole::Server,
    )
    .unwrap();
    assert_eq!(verified_3.app_id, expected_app);
    assert_eq!(verified_2.not_after, verified_3.not_after);

    // Server-auth-only real leaf must be rejected for Client role and after expiry.
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &leaf,
            std::slice::from_ref(&app_ca),
            valid_time,
            PeerRole::Client,
        )
        .is_err()
    );
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &leaf,
            &[app_ca],
            expired_time,
            PeerRole::Server,
        )
        .is_err()
    );
}

#[tokio::test]
async fn connect_disables_client_resumption_against_ticket_issuing_server() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();

    let pg_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), pg_app);
    let api_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let provider = default_crypto_provider();

    let (server_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        pg_agent.socket_path.clone(),
        "postgres".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let (client_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        api_agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();

    // Intentionally configure a TLS 1.3 server WITH stateless tickets enabled
    // to prove `BoundTunnel::bind_client` (`Resumption::disabled()`) ignores
    // tickets and performs a full handshake on every connection.
    let verifier = Arc::new(
        DstackPeerVerifier::new(kms_ca.clone(), [api_app], Arc::clone(&provider)).unwrap(),
    );
    let mut ticket_server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(server_resolver);
    ticket_server_cfg.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().unwrap();
    ticket_server_cfg.send_tls13_tickets = 2;
    let acceptor = TlsAcceptor::from(Arc::new(ticket_server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let mut kinds = Vec::new();
        for _ in 0..2 {
            let (raw, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(raw).await.unwrap();
            kinds.push(tls.get_ref().1.handshake_kind());
            let mut buf = [0_u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(&buf).await.unwrap();
        }
        kinds
    });

    let shutdown = CancellationToken::new();
    let connect_tunnel = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca,
        [pg_app],
        client_resolver,
        provider,
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let connect_addr = connect_tunnel.local_addr();
    let connect_task = tokio::spawn(connect_tunnel.run(shutdown.clone()));

    for _ in 0..2 {
        let mut s = TcpStream::connect(connect_addr).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut reply = [0_u8; 4];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
    }

    let kinds = server_task.await.unwrap();
    assert_eq!(
        kinds,
        vec![Some(HandshakeKind::Full), Some(HandshakeKind::Full)],
        "connect tunnel must force a full handshake even when server issues TLS 1.3 tickets"
    );

    shutdown.cancel();
    connect_task.await.unwrap();
}

#[test]
fn validate_upstream_accepts_valid_and_rejects_malformed() {
    for valid in [
        "127.0.0.1:5432",
        "postgres:5432",
        "example.phala.network:443",
        "[::1]:5432",
        "[2001:db8::1]:443",
    ] {
        assert!(
            validate_upstream(valid).is_ok(),
            "expected `{valid}` to be valid"
        );
    }

    for invalid in [
        "",
        "postgres",
        "postgres:0",
        "postgres:70000",
        "postgres:abc",
        ":5432",
        "::1:5432",
        "[not-ipv6]:5432",
        "[::1]",
        "postgres:5432 ",
        " postgres:5432",
        "foo]:5432",
        "foo[:5432",
    ] {
        assert!(
            validate_upstream(invalid).is_err(),
            "expected `{invalid}` to be rejected"
        );
    }

    assert_eq!(
        resolve_client_sni(
            "1111111111111111111111111111111111111111-5434s.dstack.example:443",
            None
        )
        .unwrap()
        .as_ref(),
        "1111111111111111111111111111111111111111-5434s.dstack.example"
    );
    assert_eq!(
        resolve_client_sni("127.0.0.1:5434", Some("postgres.dstack.local"))
            .unwrap()
            .as_ref(),
        "postgres.dstack.local"
    );
    assert!(matches!(
        resolve_client_sni("127.0.0.1:5434", None),
        Err(ProxyError::InvalidSni { .. })
    ));
    assert!(matches!(
        resolve_client_sni("[::1]:5434", None),
        Err(ProxyError::InvalidSni { .. })
    ));
}

#[tokio::test]
async fn initialize_with_retries_recovers_redacts_body_and_honors_cancellation() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();
    let provider = default_crypto_provider();

    // 1. Non-200 error MUST redact body bytes so no sensitive agent output reaches logs.
    let redact_behavior = Arc::new(MockAgentBehavior {
        fail_first_n: AtomicUsize::new(1),
        ..Default::default()
    });
    let redact_agent =
        MockDstackAgent::spawn_with_behavior(Arc::clone(&kms_root), api_app, redact_behavior);
    let err = LiveCertResolver::initialize(DstackCertFetcher::new(
        redact_agent.socket_path.clone(),
        "api".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        DstackError::UnexpectedStatus {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            body_len: 23,
        }
    ));
    assert!(
        !err.to_string().contains("SECRET_BODY_DO_NOT_LEAK"),
        "error display must not leak response body: {err}"
    );

    // 2. Transient failure recovers cleanly via `initialize_with_retries`.
    let recover_behavior = Arc::new(MockAgentBehavior {
        fail_first_n: AtomicUsize::new(1),
        ..Default::default()
    });
    let recover_agent =
        MockDstackAgent::spawn_with_behavior(Arc::clone(&kms_root), api_app, recover_behavior);
    let shutdown = CancellationToken::new();
    let (_, app_id) = LiveCertResolver::initialize_with_retries(
        DstackCertFetcher::new(
            recover_agent.socket_path.clone(),
            "api".to_owned(),
            TunnelRole::Client,
            Duration::from_hours(1),
            kms_ca.clone(),
            Arc::clone(&provider),
        ),
        3,
        shutdown,
    )
    .await
    .unwrap();
    assert_eq!(app_id, api_app);

    // 3. Cancellation during startup retry sleep exits promptly with `Cancelled`.
    let cancel_behavior = Arc::new(MockAgentBehavior {
        fail_first_n: AtomicUsize::new(10),
        ..Default::default()
    });
    let cancel_agent =
        MockDstackAgent::spawn_with_behavior(Arc::clone(&kms_root), api_app, cancel_behavior);
    let cancel_token = CancellationToken::new();
    let cancel_trigger = cancel_token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        cancel_trigger.cancel();
    });
    let cancelled = tokio::time::timeout(
        Duration::from_secs(1),
        LiveCertResolver::initialize_with_retries(
            DstackCertFetcher::new(
                cancel_agent.socket_path.clone(),
                "api".to_owned(),
                TunnelRole::Client,
                Duration::from_hours(1),
                kms_ca,
                provider,
            ),
            5,
            cancel_token,
        ),
    )
    .await
    .expect("initialize_with_retries must abort promptly on shutdown cancellation")
    .unwrap_err();
    assert!(matches!(cancelled, DstackError::Cancelled));
}

#[test]
fn verifier_enforces_app_ca_key_usage_strict_der_and_redacted_usage_errors() {
    let provider = default_crypto_provider();
    let kms_root = MockCa::new_kms_root("Dstack KMS CA");
    let kms_ca = kms_root.kms_root_ca();
    let allowed_app: AppId = API_BLUE_APP.parse().unwrap();
    let now = UnixTime::now();

    // 1. App CA missing `keyCertSign` MUST be rejected.
    let ca_no_kcs = kms_root.issue_app_ca_with_ku(allowed_app, APP_CA_USAGE, false);
    let (leaf_under_no_kcs, _) = ca_no_kcs.issue_leaf(
        "api",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        None,
        None,
    );
    let err = verify_dstack_chain(
        &kms_ca,
        &provider,
        &CertificateDer::from(leaf_under_no_kcs.der().to_vec()),
        &[CertificateDer::from(ca_no_kcs.cert.der().to_vec())],
        now,
        PeerRole::Client,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("keyCertSign"),
        "expected keyCertSign error, got: {err}"
    );

    // 2. Trailing garbage bytes on KMS root, trailing root, App CA, or leaf MUST fail.
    let mut padded_root = kms_root.cert.der().to_vec();
    padded_root.push(0x00);
    assert!(KmsRootCa::from_der(&CertificateDer::from(padded_root.clone())).is_err());

    let valid_ca = kms_root.issue_app_ca(allowed_app, APP_CA_USAGE);
    let (valid_leaf, _) = valid_ca.issue_leaf(
        "api",
        allowed_app,
        APP_CUSTOM_USAGE,
        false,
        true,
        None,
        None,
    );
    let valid_leaf_der = CertificateDer::from(valid_leaf.der().to_vec());
    let valid_ca_der = CertificateDer::from(valid_ca.cert.der().to_vec());
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &valid_leaf_der,
            &[valid_ca_der.clone(), CertificateDer::from(padded_root)],
            now,
            PeerRole::Client,
        )
        .is_err(),
        "trailing DER bytes on trailing root must be rejected"
    );

    let mut padded_ca = valid_ca.cert.der().to_vec();
    padded_ca.push(0x00);
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &valid_leaf_der,
            &[CertificateDer::from(padded_ca)],
            now,
            PeerRole::Client,
        )
        .is_err(),
        "trailing DER bytes on App CA must be rejected"
    );

    let mut padded_leaf = valid_leaf.der().to_vec();
    padded_leaf.push(0x00);
    assert!(
        verify_dstack_chain(
            &kms_ca,
            &provider,
            &CertificateDer::from(padded_leaf),
            std::slice::from_ref(&valid_ca_der),
            now,
            PeerRole::Client,
        )
        .is_err(),
        "trailing DER bytes on leaf must be rejected"
    );

    // 3. Untrusted usage extension strings MUST NOT be echoed into error messages.
    let (injected_leaf, _) = valid_ca.issue_leaf(
        "api",
        allowed_app,
        b"INJECTED_LOG_LINE\nFAKE",
        false,
        true,
        None,
        None,
    );
    let usage_err = verify_dstack_chain(
        &kms_ca,
        &provider,
        &CertificateDer::from(injected_leaf.der().to_vec()),
        std::slice::from_ref(&valid_ca_der),
        now,
        PeerRole::Client,
    )
    .unwrap_err()
    .to_string();
    assert!(
        !usage_err.contains("INJECTED_LOG_LINE"),
        "usage error must not echo untrusted peer strings: {usage_err}"
    );
}

#[test]
fn psk_parsing_validates_format_and_redacts_secrets() {
    let k1 = "1111111111111111111111111111111111111111111111111111111111111111";
    let k2 = "0x2222222222222222222222222222222222222222222222222222222222222222";
    let k3 = "3333333333333333333333333333333333333333333333333333333333333333";

    // 1 key and 2 keys (comma- or newline-delimited, optional 0x prefix) parse cleanly and redact Debug.
    let one = TunnelPsk::parse(&format!("\n  {k1}  \n")).unwrap();
    assert_eq!(one.key_count(), 1);
    assert!(
        !format!("{one:?}").contains("11111111"),
        "Debug must redact PSK bytes"
    );

    let two_lines = TunnelPsk::parse(&format!("{k1}\n\n{k2}\n")).unwrap();
    assert_eq!(two_lines.key_count(), 2);

    let two_commas: TunnelPsk = format!("{k2}, {k1}").parse().unwrap();
    assert_eq!(two_commas.key_count(), 2);

    // Reject empty, empty comma tokens (e.g. `,k1` or `k1,`), >2 keys, duplicate keys,
    // all-zero key, and malformed hex (redacting secret).
    assert!(matches!(
        TunnelPsk::parse("  \n\n "),
        Err(ProxyError::InvalidPsk { .. })
    ));
    assert!(matches!(
        TunnelPsk::parse(&format!(",{k1}")),
        Err(ProxyError::InvalidPsk { .. })
    ));
    assert!(matches!(
        TunnelPsk::parse(&format!("{k1},")),
        Err(ProxyError::InvalidPsk { .. })
    ));
    assert!(matches!(
        TunnelPsk::parse(&format!("{k1}\n{k2}\n{k3}")),
        Err(ProxyError::InvalidPsk { .. })
    ));
    assert!(matches!(
        TunnelPsk::parse(&format!("{k1}\n0x{k1}")),
        Err(ProxyError::InvalidPsk { .. })
    ));
    assert!(matches!(
        TunnelPsk::parse("0000000000000000000000000000000000000000000000000000000000000000"),
        Err(ProxyError::InvalidPsk { .. })
    ));
    let bad_err = TunnelPsk::parse("SUPER_SECRET_NOT_HEX")
        .unwrap_err()
        .to_string();
    assert!(
        !bad_err.contains("SUPER_SECRET_NOT_HEX"),
        "parse error must not echo key material: {bad_err}"
    );
}

#[tokio::test]
async fn psk_authenticates_matching_peers_supports_rotation_and_rejects_mismatches() {
    let kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let kms_ca = kms_root.kms_root_ca();
    let pg_app: AppId = POSTGRES_APP.parse().unwrap();
    let api_app: AppId = API_BLUE_APP.parse().unwrap();

    let pg_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), pg_app);
    let api_agent = MockDstackAgent::spawn(Arc::clone(&kms_root), api_app);
    let shutdown = CancellationToken::new();
    let (echo_addr, echo_conns) = spawn_echo_server(shutdown.clone()).await;
    let provider = default_crypto_provider();

    let (server_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        pg_agent.socket_path.clone(),
        "postgres".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let (client_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        api_agent.socket_path.clone(),
        "api-blue".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();

    let k1_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let k2_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let k3_hex = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let psk_k1 = TunnelPsk::parse(k1_hex).unwrap();
    let psk_k2 = TunnelPsk::parse(k2_hex).unwrap();
    let psk_k3 = TunnelPsk::parse(k3_hex).unwrap();
    let psk_rot = TunnelPsk::parse(&format!("{k2_hex}\n{k1_hex}")).unwrap();

    // 1. Server with single PSK [k1].
    let server_k1 = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        Arc::clone(&server_resolver),
        Arc::clone(&provider),
        Some(psk_k1.clone()),
        TunnelTuning::default(),
    )
    .unwrap();
    let server_k1_addr = server_k1.local_addr();
    let server_k1_task = tokio::spawn(server_k1.run(shutdown.clone()));

    // 1a. Matching client [k1] succeeds end-to-end.
    let client_ok = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_k1_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        Some(psk_k1.clone()),
        TunnelTuning::default(),
    )
    .unwrap();
    let client_ok_addr = client_ok.local_addr();
    let client_ok_task = tokio::spawn(client_ok.run(shutdown.clone()));

    let mut s = TcpStream::connect(client_ok_addr).await.unwrap();
    s.write_all(b"secret-ok").await.unwrap();
    let mut buf = [0_u8; 9];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"secret-ok");
    drop(s);
    assert_eq!(echo_conns.load(Ordering::SeqCst), 1);

    // 1b. Wrong PSK [k2] rejected with ZERO upstream dials.
    let client_wrong = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_k1_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        Some(psk_k2.clone()),
        TunnelTuning::default(),
    )
    .unwrap();
    let client_wrong_addr = client_wrong.local_addr();
    let client_wrong_task = tokio::spawn(client_wrong.run(shutdown.clone()));

    let mut s = TcpStream::connect(client_wrong_addr).await.unwrap();
    let _ = s.write_all(b"should-fail").await;
    let mut reply = [0_u8; 11];
    assert!(
        s.read_exact(&mut reply).await.is_err(),
        "wrong PSK must be rejected"
    );
    assert_eq!(
        echo_conns.load(Ordering::SeqCst),
        1,
        "wrong PSK must never dial upstream"
    );

    // 1c. Client with NO PSK rejected IMMEDIATELY via ALPN mismatch even without
    //     sending any bytes (no stall on server-speaks-first / short-write protocols)
    //     and with ZERO upstream dials.
    let client_no_psk = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_k1_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let client_no_psk_addr = client_no_psk.local_addr();
    let client_no_psk_task = tokio::spawn(client_no_psk.run(shutdown.clone()));

    tokio::time::timeout(Duration::from_millis(500), async {
        let mut s = TcpStream::connect(client_no_psk_addr).await.unwrap();
        let mut reply = [0_u8; 8];
        assert!(
            s.read_exact(&mut reply).await.is_err(),
            "client without PSK must be rejected immediately via ALPN mismatch"
        );
    })
    .await
    .expect("missing client PSK must reject immediately without waiting for handshake_timeout");
    assert_eq!(
        echo_conns.load(Ordering::SeqCst),
        1,
        "missing client PSK must never dial upstream"
    );

    // 2. Server with NO PSK rejects PSK-requiring client via ALPN BEFORE dialing
    //    upstream (ZERO upstream dials, ZERO stray tag bytes).
    let server_no_psk = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        Arc::clone(&server_resolver),
        Arc::clone(&provider),
        None,
        TunnelTuning::default(),
    )
    .unwrap();
    let server_no_psk_addr = server_no_psk.local_addr();
    let server_no_psk_task = tokio::spawn(server_no_psk.run(shutdown.clone()));

    let client_expect_psk = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_no_psk_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        Some(psk_k1.clone()),
        TunnelTuning::default(),
    )
    .unwrap();
    let client_expect_psk_addr = client_expect_psk.local_addr();
    let client_expect_psk_task = tokio::spawn(client_expect_psk.run(shutdown.clone()));

    tokio::time::timeout(Duration::from_millis(500), async {
        let mut s = TcpStream::connect(client_expect_psk_addr).await.unwrap();
        let _ = s.write_all(b"nope").await;
        let mut reply = [0_u8; 4];
        assert!(
            s.read_exact(&mut reply).await.is_err(),
            "PSK client must be rejected immediately by a non-PSK server"
        );
    })
    .await
    .expect("server without PSK must reject PSK client immediately");
    assert_eq!(
        echo_conns.load(Ordering::SeqCst),
        1,
        "non-PSK server must reject PSK client via ALPN before dialing upstream"
    );

    // 3. Zero-downtime rotation: server [k2, k1] accepts BOTH client [k1] (old)
    //    AND client [k2] (new), while still rejecting client [k3].
    let server_rot = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        kms_ca.clone(),
        [api_app],
        server_resolver,
        Arc::clone(&provider),
        Some(psk_rot),
        TunnelTuning::default(),
    )
    .unwrap();
    let server_rot_addr = server_rot.local_addr();
    let server_rot_task = tokio::spawn(server_rot.run(shutdown.clone()));

    let client_old = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_rot_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        Some(psk_k1),
        TunnelTuning::default(),
    )
    .unwrap();
    let client_old_addr = client_old.local_addr();
    let client_old_task = tokio::spawn(client_old.run(shutdown.clone()));

    let client_new = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_rot_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca.clone(),
        [pg_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        Some(psk_k2),
        TunnelTuning::default(),
    )
    .unwrap();
    let client_new_addr = client_new.local_addr();
    let client_new_task = tokio::spawn(client_new.run(shutdown.clone()));

    let client_bad = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_rot_addr.to_string(),
        Some("postgres.dstack.local"),
        kms_ca,
        [pg_app],
        client_resolver,
        provider,
        Some(psk_k3),
        TunnelTuning::default(),
    )
    .unwrap();
    let client_bad_addr = client_bad.local_addr();
    let client_bad_task = tokio::spawn(client_bad.run(shutdown.clone()));

    let before_rot = echo_conns.load(Ordering::SeqCst);
    for (addr, msg) in [
        (client_old_addr, b"old-key!"),
        (client_new_addr, b"new-key!"),
    ] {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(msg).await.unwrap();
        let mut reply = [0_u8; 8];
        s.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, msg);
    }
    assert_eq!(echo_conns.load(Ordering::SeqCst), before_rot + 2);

    let mut s = TcpStream::connect(client_bad_addr).await.unwrap();
    let _ = s.write_all(b"bad-key!").await;
    let mut reply = [0_u8; 8];
    assert!(s.read_exact(&mut reply).await.is_err());
    assert_eq!(
        echo_conns.load(Ordering::SeqCst),
        before_rot + 2,
        "unmatched PSK during rotation must never dial upstream"
    );

    shutdown.cancel();
    for task in [
        server_k1_task,
        client_ok_task,
        client_wrong_task,
        client_no_psk_task,
        server_no_psk_task,
        client_expect_psk_task,
        server_rot_task,
        client_old_task,
        client_new_task,
        client_bad_task,
    ] {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn cross_kms_tunnel_authenticates_with_separate_peer_kms_ca_and_rejects_wrong_ca() {
    let eth_kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let fast_eth_kms_root = Arc::new(MockCa::new_kms_root("Dstack KMS CA"));
    let eth_kms_ca = eth_kms_root.kms_root_ca();
    let fast_eth_kms_ca = fast_eth_kms_root.kms_root_ca();
    let old_app: AppId = POSTGRES_APP.parse().unwrap();
    let new_app: AppId = API_BLUE_APP.parse().unwrap();

    let old_agent = MockDstackAgent::spawn(Arc::clone(&eth_kms_root), old_app);
    let new_agent = MockDstackAgent::spawn(Arc::clone(&fast_eth_kms_root), new_app);
    let shutdown = CancellationToken::new();
    let (echo_addr, echo_conns) = spawn_echo_server(shutdown.clone()).await;
    let provider = default_crypto_provider();

    // Each side self-verifies against its own KMS root CA.
    let (server_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        old_agent.socket_path.clone(),
        "old-eth".to_owned(),
        TunnelRole::Server,
        Duration::from_hours(1),
        eth_kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();
    let (client_resolver, _) = LiveCertResolver::initialize(DstackCertFetcher::new(
        new_agent.socket_path.clone(),
        "new-fast-eth".to_owned(),
        TunnelRole::Client,
        Duration::from_hours(1),
        fast_eth_kms_ca.clone(),
        Arc::clone(&provider),
    ))
    .await
    .unwrap();

    let psk = TunnelPsk::parse("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .unwrap();

    // Server on eth KMS pins fast-eth KMS CA for incoming peers.
    let server = BoundTunnel::bind_server(
        "127.0.0.1:0".parse().unwrap(),
        echo_addr.to_string(),
        fast_eth_kms_ca.clone(),
        [new_app],
        Arc::clone(&server_resolver),
        Arc::clone(&provider),
        Some(psk.clone()),
        TunnelTuning::default(),
    )
    .unwrap();
    let server_addr = server.local_addr();
    let server_task = tokio::spawn(server.run(shutdown.clone()));

    // Client on fast-eth KMS pins eth KMS CA for the server -> succeeds.
    let client_ok = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_addr.to_string(),
        Some("old.dstack.local"),
        eth_kms_ca,
        [old_app],
        Arc::clone(&client_resolver),
        Arc::clone(&provider),
        Some(psk.clone()),
        TunnelTuning::default(),
    )
    .unwrap();
    let client_ok_addr = client_ok.local_addr();
    let client_ok_task = tokio::spawn(client_ok.run(shutdown.clone()));

    let mut s = TcpStream::connect(client_ok_addr).await.unwrap();
    s.write_all(b"cross-kms").await.unwrap();
    let mut reply = [0_u8; 9];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"cross-kms");
    assert_eq!(echo_conns.load(Ordering::SeqCst), 1);

    // Client pinning the wrong peer CA (its own fast-eth CA instead of eth CA) -> rejected.
    let client_wrong_ca = BoundTunnel::bind_client(
        "127.0.0.1:0".parse().unwrap(),
        server_addr.to_string(),
        Some("old.dstack.local"),
        fast_eth_kms_ca,
        [old_app],
        client_resolver,
        provider,
        Some(psk),
        TunnelTuning::default(),
    )
    .unwrap();
    let client_wrong_ca_addr = client_wrong_ca.local_addr();
    let client_wrong_ca_task = tokio::spawn(client_wrong_ca.run(shutdown.clone()));

    let mut s = TcpStream::connect(client_wrong_ca_addr).await.unwrap();
    let _ = s.write_all(b"nope").await;
    let mut reply = [0_u8; 4];
    assert!(s.read_exact(&mut reply).await.is_err());
    assert_eq!(echo_conns.load(Ordering::SeqCst), 1);

    shutdown.cancel();
    for task in [server_task, client_ok_task, client_wrong_ca_task] {
        task.await.unwrap();
    }
}
