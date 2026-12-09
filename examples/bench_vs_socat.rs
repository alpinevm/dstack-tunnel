//! Head-to-head benchmark: compiled `dstack-tunnel` (`--release`, TLS 1.3,
//! session resumption DISABLED, 2-cert KMS chain + OID checks) vs `socat`
//! (tuned `backlog=1024,nodelay`, 1-cert self-signed P-256 mTLS).
//!
//! Run with:
//! `cargo build --release --bin dstack-tunnel && cargo run --release --example bench_vs_socat`

#![expect(
    clippy::print_stdout,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "benchmark harness prints formatted measurements"
)]

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dstack_tunnel::app_id::AppId;
use dstack_tunnel::verifier::{
    APP_CA_USAGE, APP_CUSTOM_USAGE, PHALA_RATLS_APP_ID_OID, PHALA_RATLS_CERT_USAGE_OID,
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
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;

const SERVER_APP: &str = "1111111111111111111111111111111111111111";
const CLIENT_APP: &str = "2222222222222222222222222222222222222222";

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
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
    fn new_kms_root() -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "Dstack");
        dn.push(DnType::CommonName, "Dstack KMS CA");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key).unwrap();
        Self { cert, key }
    }

    fn issue_app_ca(&self, app_id: AppId) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "Dstack");
        dn.push(DnType::CommonName, "Dstack App CA");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        push_ext(&mut params, PHALA_RATLS_APP_ID_OID, app_id.as_bytes());
        push_ext(&mut params, PHALA_RATLS_CERT_USAGE_OID, APP_CA_USAGE);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Self { cert, key }
    }

    fn issue_leaf(
        &self,
        subject: &str,
        app_id: AppId,
        server_auth: bool,
        client_auth: bool,
    ) -> (Certificate, KeyPair) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, subject);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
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
        push_ext(&mut params, PHALA_RATLS_APP_ID_OID, app_id.as_bytes());
        push_ext(&mut params, PHALA_RATLS_CERT_USAGE_OID, APP_CUSTOM_USAGE);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert, key)
    }
}

fn self_signed_p256(cn: &str) -> (String, String) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

#[derive(Deserialize)]
struct MockGetTlsKeyArgs {
    subject: String,
    usage_server_auth: bool,
    usage_client_auth: bool,
}

fn spawn_mock_agent(
    dir: &Path,
    name: &str,
    kms_root: Arc<MockCa>,
    app_id: AppId,
    shutdown: CancellationToken,
) -> PathBuf {
    let socket_path = dir.join(format!("{name}.sock"));
    let listener = UnixListener::bind(&socket_path).unwrap();
    let app_ca = Arc::new(kms_root.issue_app_ca(app_id));
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = shutdown.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, _)) = accepted else {
                break;
            };
            let kms_root = Arc::clone(&kms_root);
            let app_ca = Arc::clone(&app_ca);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(move |req: Request<Incoming>| {
                    let kms_root = Arc::clone(&kms_root);
                    let app_ca = Arc::clone(&app_ca);
                    async move {
                        let bytes = req.into_body().collect().await?.to_bytes();
                        let args: MockGetTlsKeyArgs = serde_json::from_slice(&bytes).unwrap();
                        let (leaf, key) = app_ca.issue_leaf(
                            &args.subject,
                            app_id,
                            args.usage_server_auth,
                            args.usage_client_auth,
                        );
                        let body = serde_json::to_vec(&json!({
                            "key": key.serialize_pem(),
                            "certificate_chain": [
                                leaf.pem(),
                                app_ca.cert.pem(),
                                kms_root.cert.pem(),
                            ],
                        }))
                        .unwrap();
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, service).await;
            });
        }
    });
    socket_path
}

async fn reserve_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn wait_listening(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("listener on {addr} did not become ready in time");
}

async fn spawn_echo(shutdown: CancellationToken) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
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
    addr
}

/// Reads total Proportional Set Size (`Pss:` from `/proc/<pid>/smaps_rollup`)
/// and `VmRSS:` across `root_pids` and all their direct children.
/// PSS avoids double-counting copy-on-write shared pages in forked `socat` workers.
fn read_mem_tree_kb(root_pids: &[u32]) -> (u64, u64) {
    let mut total_pss_kb = 0_u64;
    let mut total_rss_kb = 0_u64;
    let Ok(entries) = fs::read_dir("/proc") else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(status) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let mut ppid = None;
        let mut rss_kb = 0_u64;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("PPid:") {
                ppid = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u32>().ok());
            } else if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
        let is_target =
            root_pids.contains(&pid) || ppid.is_some_and(|parent| root_pids.contains(&parent));
        if !is_target {
            continue;
        }
        total_rss_kb += rss_kb;
        let pss_kb = fs::read_to_string(entry.path().join("smaps_rollup"))
            .ok()
            .and_then(|smaps| {
                smaps.lines().find_map(|line| {
                    line.strip_prefix("Pss:").and_then(|rest| {
                        rest.split_whitespace()
                            .next()
                            .and_then(|s| s.parse::<u64>().ok())
                    })
                })
            })
            .unwrap_or(rss_kb);
        total_pss_kb += pss_kb;
    }
    (total_pss_kb, total_rss_kb)
}

#[derive(Debug, Clone)]
struct BenchResults {
    name: &'static str,
    full_100_ms: f64,
    full_conns_per_sec: f64,
    serial_p50_us: f64,
    rpc_req_per_sec: f64,
    rpc_p50_us: f64,
    rpc_p95_us: f64,
    rpc_p99_us: f64,
    bulk_1_mb_s: f64,
    bulk_8_mb_s: f64,
    active_pss_mb: f64,
    active_rss_mb: f64,
}

impl BenchResults {
    fn average(a: &Self, b: &Self) -> Self {
        Self {
            name: a.name,
            full_100_ms: f64::midpoint(a.full_100_ms, b.full_100_ms),
            full_conns_per_sec: f64::midpoint(a.full_conns_per_sec, b.full_conns_per_sec),
            serial_p50_us: f64::midpoint(a.serial_p50_us, b.serial_p50_us),
            rpc_req_per_sec: f64::midpoint(a.rpc_req_per_sec, b.rpc_req_per_sec),
            rpc_p50_us: f64::midpoint(a.rpc_p50_us, b.rpc_p50_us),
            rpc_p95_us: f64::midpoint(a.rpc_p95_us, b.rpc_p95_us),
            rpc_p99_us: f64::midpoint(a.rpc_p99_us, b.rpc_p99_us),
            bulk_1_mb_s: f64::midpoint(a.bulk_1_mb_s, b.bulk_1_mb_s),
            bulk_8_mb_s: f64::midpoint(a.bulk_8_mb_s, b.bulk_8_mb_s),
            active_pss_mb: f64::midpoint(a.active_pss_mb, b.active_pss_mb),
            active_rss_mb: f64::midpoint(a.active_rss_mb, b.active_rss_mb),
        }
    }
}

async fn run_suite(name: &'static str, entry: SocketAddr, pids: &[u32]) -> BenchResults {
    // Warm up one connection.
    {
        let mut s = TcpStream::connect(entry).await.unwrap();
        let _ = s.set_nodelay(true);
        s.write_all(b"warmup").await.unwrap();
        let mut buf = [0_u8; 6];
        s.read_exact(&mut buf).await.unwrap();
    }

    // 1. Full mTLS handshake storm: 100 concurrent connect + full TLS 1.3 mTLS
    //    handshake (resumption disabled) + 64B echo.
    let cold_count = 100_usize;
    let t0 = Instant::now();
    let mut joins = Vec::with_capacity(cold_count);
    for _ in 0..cold_count {
        joins.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(entry).await.unwrap();
            let _ = s.set_nodelay(true);
            let msg = [0x42_u8; 64];
            s.write_all(&msg).await.unwrap();
            let mut buf = [0_u8; 64];
            s.read_exact(&mut buf).await.unwrap();
        }));
    }
    for j in joins {
        j.await.unwrap();
    }
    let cold_elapsed = t0.elapsed();
    let full_100_ms = cold_elapsed.as_secs_f64() * 1_000.0;
    let full_conns_per_sec = cold_count as f64 / cold_elapsed.as_secs_f64();

    // 1b. Single-connection uncontended serial RTT: 2,000 x 512B ping-pongs.
    let serial_p50_us = {
        let mut s = TcpStream::connect(entry).await.unwrap();
        let _ = s.set_nodelay(true);
        let payload = vec![0x33_u8; 512];
        let mut reply = vec![0_u8; 512];
        let mut lats = Vec::with_capacity(2_000);
        for _ in 0..2_000 {
            let start = Instant::now();
            s.write_all(&payload).await.unwrap();
            s.read_exact(&mut reply).await.unwrap();
            lats.push(start.elapsed().as_nanos() as u64);
        }
        lats.sort_unstable();
        lats[lats.len() / 2] as f64 / 1_000.0
    };

    // 2. Postgres-style RPC ping-pong: 32 persistent connections x 500 x 512B = 16,000 RPCs.
    let workers = 32_usize;
    let iters = 500_usize;
    let msg_size = 512_usize;
    let mut conns = Vec::with_capacity(workers);
    for _ in 0..workers {
        let mut s = TcpStream::connect(entry).await.unwrap();
        let _ = s.set_nodelay(true);
        // Confirm each tunnel completed full mTLS and upstream dial before sampling memory.
        let probe = [0x11_u8; 16];
        let mut ack = [0_u8; 16];
        s.write_all(&probe).await.unwrap();
        s.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack, probe);
        conns.push(s);
    }
    let (pss_kb, rss_kb) = read_mem_tree_kb(pids);
    let active_pss_mb = pss_kb as f64 / 1024.0;
    let active_rss_mb = rss_kb as f64 / 1024.0;

    let t0 = Instant::now();
    let mut joins = Vec::with_capacity(workers);
    for mut s in conns {
        joins.push(tokio::spawn(async move {
            let payload = vec![0xAB_u8; msg_size];
            let mut reply = vec![0_u8; msg_size];
            let mut lats = Vec::with_capacity(iters);
            for _ in 0..iters {
                let start = Instant::now();
                s.write_all(&payload).await.unwrap();
                s.read_exact(&mut reply).await.unwrap();
                lats.push(start.elapsed().as_nanos() as u64);
            }
            lats
        }));
    }
    let mut all_lats = Vec::with_capacity(workers * iters);
    for j in joins {
        all_lats.extend(j.await.unwrap());
    }
    let rpc_elapsed = t0.elapsed();
    all_lats.sort_unstable();
    let pct = |p: f64| -> f64 {
        let idx = ((all_lats.len() - 1) as f64 * p) as usize;
        all_lats[idx] as f64 / 1_000.0
    };
    let rpc_req_per_sec = (workers * iters) as f64 / rpc_elapsed.as_secs_f64();
    let rpc_p50_us = pct(0.50);
    let rpc_p95_us = pct(0.95);
    let rpc_p99_us = pct(0.99);

    // 3. Bulk single-stream: 256 MiB echoed payload (512 MiB duplex wire traffic).
    let bulk_1_mb_s = bench_bulk(entry, 1, 256 * 1024 * 1024).await;

    // 4. Bulk 8-stream concurrent: 8 x 32 MiB = 256 MiB echoed payload.
    let bulk_8_mb_s = bench_bulk(entry, 8, 32 * 1024 * 1024).await;

    BenchResults {
        name,
        full_100_ms,
        full_conns_per_sec,
        serial_p50_us,
        rpc_req_per_sec,
        rpc_p50_us,
        rpc_p95_us,
        rpc_p99_us,
        bulk_1_mb_s,
        bulk_8_mb_s,
        active_pss_mb,
        active_rss_mb,
    }
}

async fn bench_bulk(entry: SocketAddr, streams: usize, bytes_per_stream: usize) -> f64 {
    let chunk_size = 64 * 1024;
    let t0 = Instant::now();
    let mut joins = Vec::with_capacity(streams);
    for _ in 0..streams {
        joins.push(tokio::spawn(async move {
            let s = TcpStream::connect(entry).await.unwrap();
            let _ = s.set_nodelay(true);
            let (mut reader, mut writer) = s.into_split();
            let write_task = tokio::spawn(async move {
                let chunk = vec![0x5A_u8; chunk_size];
                let mut sent = 0;
                while sent < bytes_per_stream {
                    let n = (bytes_per_stream - sent).min(chunk.len());
                    writer.write_all(&chunk[..n]).await.unwrap();
                    sent += n;
                }
            });
            let mut buf = vec![0_u8; chunk_size];
            let mut recvd = 0;
            while recvd < bytes_per_stream {
                let n = reader.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF during bulk read");
                recvd += n;
            }
            write_task.await.unwrap();
        }));
    }
    for j in joins {
        j.await.unwrap();
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let total_mb = (streams * bytes_per_stream) as f64 / (1024.0 * 1024.0);
    total_mb / elapsed
}

fn dstack_tunnel_bin() -> PathBuf {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.pop();
    path.push("dstack-tunnel");
    assert!(
        path.exists(),
        "build dstack-tunnel first: `cargo build --release --bin dstack-tunnel` (looked at {})",
        path.display()
    );
    path
}

async fn bench_dstack_tunnel(echo_addr: SocketAddr) -> BenchResults {
    let dir = tempfile::tempdir().unwrap();
    let kms_root = Arc::new(MockCa::new_kms_root());
    let kms_ca_path = dir.path().join("kms-ca.pem");
    fs::write(&kms_ca_path, kms_root.cert.pem()).unwrap();

    let server_app: AppId = SERVER_APP.parse().unwrap();
    let client_app: AppId = CLIENT_APP.parse().unwrap();
    let shutdown = CancellationToken::new();
    let server_sock = spawn_mock_agent(
        dir.path(),
        "server",
        Arc::clone(&kms_root),
        server_app,
        shutdown.clone(),
    );
    let client_sock = spawn_mock_agent(
        dir.path(),
        "client",
        Arc::clone(&kms_root),
        client_app,
        shutdown.clone(),
    );

    let accept_port = reserve_port().await;
    let connect_port = reserve_port().await;
    let accept_addr: SocketAddr = format!("127.0.0.1:{accept_port}").parse().unwrap();
    let connect_addr: SocketAddr = format!("127.0.0.1:{connect_port}").parse().unwrap();
    let bin = dstack_tunnel_bin();

    let mut accept_proc: Child = Command::new(&bin)
        .args([
            "accept",
            "--listen",
            &accept_addr.to_string(),
            "--upstream",
            &echo_addr.to_string(),
            "--kms-ca",
            kms_ca_path.to_str().unwrap(),
            "--allow-app",
            CLIENT_APP,
            "--dstack-socket",
            server_sock.to_str().unwrap(),
            "--max-connections",
            "256",
            "--max-handshakes",
            "128",
            "--log-level",
            "warn",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_listening(accept_addr).await;

    let mut connect_proc: Child = Command::new(&bin)
        .args([
            "connect",
            "--listen",
            &connect_addr.to_string(),
            "--upstream",
            &accept_addr.to_string(),
            "--sni",
            "postgres.dstack.local",
            "--kms-ca",
            kms_ca_path.to_str().unwrap(),
            "--allow-app",
            SERVER_APP,
            "--dstack-socket",
            client_sock.to_str().unwrap(),
            "--max-connections",
            "256",
            "--log-level",
            "warn",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_listening(connect_addr).await;

    let pids = [accept_proc.id().unwrap(), connect_proc.id().unwrap()];
    let results = run_suite(
        "dstack-tunnel (TLS1.3 no-resume, 2-cert+OID)",
        connect_addr,
        &pids,
    )
    .await;

    let _ = connect_proc.kill().await;
    let _ = accept_proc.kill().await;
    shutdown.cancel();
    results
}

async fn bench_socat(echo_addr: SocketAddr) -> BenchResults {
    let dir = tempfile::tempdir().unwrap();
    let (srv_cert, srv_key) = self_signed_p256("dstack-server");
    let (cli_cert, cli_key) = self_signed_p256("dstack-client");

    let srv_cert_p = dir.path().join("server.pem");
    let srv_key_p = dir.path().join("server.key");
    let cli_cert_p = dir.path().join("client.pem");
    let cli_key_p = dir.path().join("client.key");
    fs::write(&srv_cert_p, srv_cert).unwrap();
    fs::write(&srv_key_p, srv_key).unwrap();
    fs::write(&cli_cert_p, cli_cert).unwrap();
    fs::write(&cli_key_p, cli_key).unwrap();

    let accept_port = reserve_port().await;
    let connect_port = reserve_port().await;
    let accept_addr: SocketAddr = format!("127.0.0.1:{accept_port}").parse().unwrap();
    let connect_addr: SocketAddr = format!("127.0.0.1:{connect_port}").parse().unwrap();

    // Give socat optimal flags (backlog=1024 + nodelay + silent stderr) so the
    // comparison against dstack-tunnel is apples-to-apples (prod socat without
    // backlog=1024 hits multi-second SYN retransmit stalls under burst).
    let mut accept_proc: Child = Command::new("socat")
        .args([
            &format!(
                "OPENSSL-LISTEN:{accept_port},bind=127.0.0.1,fork,reuseaddr,backlog=1024,nodelay,max-children=256,cert={},key={},cafile={},verify=1",
                srv_cert_p.display(),
                srv_key_p.display(),
                cli_cert_p.display(),
            ),
            &format!("TCP:{echo_addr},nodelay"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_listening(accept_addr).await;

    let mut connect_proc: Child = Command::new("socat")
        .args([
            &format!(
                "TCP-LISTEN:{connect_port},bind=127.0.0.1,fork,reuseaddr,backlog=1024,nodelay,max-children=256"
            ),
            &format!(
                "OPENSSL:{accept_addr},snihost=postgres.dstack.local,commonname=dstack-server,cafile={},cert={},key={},verify=1,nodelay,keepalive,keepidle=60,keepintvl=10,keepcnt=3",
                srv_cert_p.display(),
                cli_cert_p.display(),
                cli_key_p.display(),
            ),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_listening(connect_addr).await;

    let pids = [accept_proc.id().unwrap(), connect_proc.id().unwrap()];
    let results = run_suite("socat (tuned backlog+nodelay, 1-cert)", connect_addr, &pids).await;

    let _ = connect_proc.kill().await;
    let _ = accept_proc.kill().await;
    results
}

#[tokio::main]
async fn main() {
    let socat_ver = std::process::Command::new("socat")
        .arg("-V")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| {
            s.lines()
                .find(|l| l.contains("socat version"))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unknown".to_owned());

    let shutdown = CancellationToken::new();
    let echo_addr = spawn_echo(shutdown.clone()).await;

    // Run two rounds in alternating order (socat->dstack, then dstack->socat)
    // and average to eliminate ordering / CPU frequency warm-up bias.
    let socat_r1 = bench_socat(echo_addr).await;
    let dstack_r1 = bench_dstack_tunnel(echo_addr).await;
    let dstack_r2 = bench_dstack_tunnel(echo_addr).await;
    let socat_r2 = bench_socat(echo_addr).await;
    shutdown.cancel();

    let socat = BenchResults::average(&socat_r1, &socat_r2);
    let dstack = BenchResults::average(&dstack_r1, &dstack_r2);

    println!("\n=== Head-to-Head Benchmark (2-round alternated avg): dstack-tunnel vs socat ===");
    println!("socat: {socat_ver}");
    println!("dstack-tunnel: {}", dstack_tunnel_bin().display());
    println!(
        "Note: TLS 1.3 resumption is DISABLED on both sides; dstack-tunnel verifies a 2-cert KMS chain + OIDs vs socat's 1-cert self-signed.\n"
    );
    println!("| Metric | {} | {} | Delta |", socat.name, dstack.name);
    println!("| --- | ---: | ---: | ---: |");
    println!(
        "| 100 concurrent FULL mTLS handshakes | {:.1} ms ({:.0}/s) | {:.1} ms ({:.0}/s) | {:.2}x faster |",
        socat.full_100_ms,
        socat.full_conns_per_sec,
        dstack.full_100_ms,
        dstack.full_conns_per_sec,
        socat.full_100_ms / dstack.full_100_ms,
    );
    println!(
        "| 1-conn uncontended RTT p50 (512B) | {:.0} µs | {:.0} µs | {:.2}x |",
        socat.serial_p50_us,
        dstack.serial_p50_us,
        socat.serial_p50_us / dstack.serial_p50_us,
    );
    println!(
        "| 32-conn Postgres-style RPC throughput (512B) | {:.0} req/s | {:.0} req/s | {:.2}x |",
        socat.rpc_req_per_sec,
        dstack.rpc_req_per_sec,
        dstack.rpc_req_per_sec / socat.rpc_req_per_sec,
    );
    println!(
        "| 32-conn RPC latency p50 / p95 / p99 | {:.0} / {:.0} / {:.0} µs | {:.0} / {:.0} / {:.0} µs | {:.2}x lower p99 |",
        socat.rpc_p50_us,
        socat.rpc_p95_us,
        socat.rpc_p99_us,
        dstack.rpc_p50_us,
        dstack.rpc_p95_us,
        dstack.rpc_p99_us,
        socat.rpc_p99_us / dstack.rpc_p99_us,
    );
    println!(
        "| Bulk 1-stream echoed payload (256 MiB; 2x wire) | {:.1} MiB/s | {:.1} MiB/s | {:.2}x |",
        socat.bulk_1_mb_s,
        dstack.bulk_1_mb_s,
        dstack.bulk_1_mb_s / socat.bulk_1_mb_s,
    );
    println!(
        "| Bulk 8-stream echoed payload (256 MiB; 2x wire) | {:.1} MiB/s | {:.1} MiB/s | {:.2}x |",
        socat.bulk_8_mb_s,
        dstack.bulk_8_mb_s,
        dstack.bulk_8_mb_s / socat.bulk_8_mb_s,
    );
    println!(
        "| True physical memory PSS @ 32 verified tunnels (VmRSS) | {:.1} MiB ({:.1}) | {:.1} MiB ({:.1}) | {:.2}x less PSS |",
        socat.active_pss_mb,
        socat.active_rss_mb,
        dstack.active_pss_mb,
        dstack.active_rss_mb,
        socat.active_pss_mb / dstack.active_pss_mb,
    );
}
