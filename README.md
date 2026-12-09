# dstack-tunnel

Attested TLS 1.3 mTLS TCP tunnel between [Phala dstack](https://github.com/Dstack-TEE/dstack) Confidential VMs (CVMs).

`dstack-tunnel` eliminates static mTLS private keys in `.env` files by minting short-lived TLS 1.3 certificates directly from the local dstack guest agent (`/var/run/dstack.sock`, `POST /GetTlsKey`), verifying every peer's 2-tier certificate chain (`leaf -> app_ca -> kms_root`) against a pinned dstack KMS Root CA and an explicit `--allow-app` allowlist, and proxying any TCP protocol (Postgres, HTTP/gRPC, Redis, custom RPCs) over dstack's SNI passthrough gateway (`-<port>s.<domain>`).

## How It Works

```text
  Client CVM (app_id = B)                                      Server CVM (app_id = A)
┌─────────────────────────────┐                              ┌─────────────────────────────┐
│ app ──TCP──► dstack-tunnel  │  TLS 1.3 mTLS (SNI: -5434s)  │  dstack-tunnel ──TCP──► svc │
│  (plaintext)  (connect)     ├─────────────────────────────►│    (accept)     (plaintext) │
│                   │         │  peer verified:              │        │                    │
│            /var/run/        │   • pinned KMS Root CA       │   /var/run/                 │
│            dstack.sock      │   • app_id ∈ allowlist       │   dstack.sock               │
└─────────────────────────────┘                              └─────────────────────────────┘
```

1. **Zero static tunnel keys:** Each side obtains ephemeral P-256 keys and KMS-signed certificates directly from `/var/run/dstack.sock` (`POST /GetTlsKey`), rotated lock-free (`ArcSwap`) in the background (default 24h TTL, 1h refresh cadence).
2. **Strict 2-tier KMS chain verification:**
   - Anchors trust exclusively in a pinned KMS Root CA (`--kms-ca`). Handles dstack KMS self-signed root re-issuance by matching `(subject_dn, SPKI)` rather than raw root DER bytes, while stripping the redundant root off the wire (`[leaf, app_ca]`).
   - Enforces exact 2-tier path `leaf -> app_ca -> kms_root` via `rustls-webpki`, checking `app_ca` `KeyUsage::keyCertSign`, leaf `KeyUsage::digitalSignature`, explicit leaf EKU (`serverAuth` / `clientAuth`), and unique primitive universal `OCTET STRING` dstack RA-TLS extensions (`PHALA_RATLS_CERT_USAGE` = `"app:ca"` / `"app:custom"`, `PHALA_RATLS_APP_ID` matching across App CA and leaf and present in `--allow-app`).
3. **Hardened proxy & lifecycle:**
   - **TLS 1.3 only**, session resumption disabled on both client and server so every new TCP connection runs full certificate + expiry + allowlist verification (existing long-lived pooled connections stay open uninterrupted, including across certificate rotations).
   - **Pre-auth DoS isolation:** Separate `max_handshakes` and `max_connections` semaphores with fail-fast `try_acquire_owned()` backpressure — stalled internet sockets cannot starve authenticated streams, and total live sockets/tasks stay strictly bounded by `max_connections + max_handshakes`.
   - **Local readiness endpoint (`--health-listen` + `probe`):** Reports `200 OK` / `503 Service Unavailable` based on live certificate validity (`not_before <= now < not_after`) without dialing upstream.

## Usage

### Server CVM (`accept`)

Terminates inbound dstack mTLS and forwards plaintext to a local service:

```bash
dstack-tunnel accept \
  --listen 0.0.0.0:5434 \
  --upstream postgres:5432 \
  --kms-ca /etc/dstack/kms-root-ca.pem \
  --allow-app 2222222222222222222222222222222222222222 \
  --health-listen 127.0.0.1:15434
```

Expose port `5434` in Docker Compose; the dstack gateway automatically routes TLS SNI `<server-app-id>-5434s.<dstack-domain>` straight through undecrypted (no PROXY protocol).

### Client CVM (`connect`)

Accepts local plaintext connections and forwards over outbound dstack mTLS:

```bash
dstack-tunnel connect \
  --listen 0.0.0.0:5432 \
  --upstream 1111111111111111111111111111111111111111-5434s.dstack-prod.phala.network:443 \
  --sni 1111111111111111111111111111111111111111-5434s.dstack-prod.phala.network \
  --kms-ca /etc/dstack/kms-root-ca.pem \
  --allow-app 1111111111111111111111111111111111111111 \
  --health-listen 127.0.0.1:15432
```

### Container Healthcheck (`probe`)

```yaml
healthcheck:
  test: ["CMD", "dstack-tunnel", "probe", "127.0.0.1:15432"]
  interval: 10s
  timeout: 3s
  retries: 3
```

### Obtaining the Pinned KMS Root CA

Every dstack KMS exposes its Root CA publicly (no API key required) via `GET /prpc/GetMeta?json`, and Ethereum/Base KMS contracts publish the exact root `SubjectPublicKeyInfo` (`caPubkey`) on-chain via `kmsInfo()`:

```bash
# 1. Fetch the Root CA PEM directly from a KMS node (self-signed RA-TLS endpoint)
curl -ks https://kms.dstack-eth-prod4.phala.network/prpc/GetMeta?json \
  | jq -r .ca_cert > kms-root-ca.pem

# 2. Cross-check its SPKI bytes against the on-chain DstackKms contract
openssl x509 -in kms-root-ca.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER | xxd -p -c 0
cast call --rpc-url https://ethereum-rpc.publicnode.com \
  0xd343a3f5593b93D8056aB5D60c433622d7D65a80 \
  "kmsInfo()(bytes,bytes,bytes,bytes)"
```

Embed the verified `kms-root-ca.pem` into your Docker Compose `configs:`.

## Performance vs `socat`

Benchmarked head-to-head (`examples/bench_vs_socat.rs`, 2-round alternated average, TLS 1.3 resumption disabled on `dstack-tunnel`, true physical `PSS` measured across 32 verified idle tunnels):

| Metric (2-vCPU CVM sim, `taskset -c 0,1`) | `dstack-tunnel` | `socat 1.8.0.0` | Speedup |
|---|---:|---:|---:|
| 100 full mTLS handshakes | 119.1 ms | 288.0 ms | **2.42x faster** |
| 1-conn 64B ping-pong RTT | 30 us | 32 us | **1.08x** |
| 16-conn RPC throughput | 73,369 req/s | 42,673 req/s | **1.72x** |
| 16-conn RPC p99 latency | 698 us | 1,352 us | **1.94x lower** |
| 1-stream bulk throughput | 894.8 MiB/s | 438.9 MiB/s | **2.04x** |
| 8-stream bulk throughput | 805.3 MiB/s | 434.9 MiB/s | **1.85x** |
| Physical PSS @ 32 tunnels | 11.6 MiB | 38.4 MiB | **3.29x less RAM** |

Reproduce locally (requires `socat` in `PATH`):

```bash
cargo build --release --bin dstack-tunnel
cargo run --release --example bench_vs_socat
```

## Live Verification

Tested end-to-end across two real Phala Cloud TDX CVMs (`dstack-dev-0.5.12`) over `-5434s` gateway passthrough:
- Real `/var/run/dstack.sock` `POST /GetTlsKey` returns `[leaf, app_ca, root]`; `dstack-tunnel` strips the root and verifies the full chain (public captured chain fixture included in `tests/fixtures/phala_real_chain.json`).
- Confirmed 1.06 ms median inter-CVM RTT and 8x64 KiB concurrent streams cleanly proxied.
- Confirmed wrong server `app_id`, disallowed same-KMS client `app_id`, and direct unauthenticated `openssl s_client` connections are all rejected during the TLS handshake with zero upstream dials.

## Security Model Note

`dstack-tunnel` authenticates peers by **KMS-attested `app_id`** (an application deployed under the pinned KMS). To prevent operator/host environment-variable tampering from turning a legitimate `app_id` into an unauthorized peer, ensure your CVM deployment pins allowed compose hashes (via `DstackApp` on-chain governance) and binds sensitive runtime env vars into the measured compose / pre-launch script.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
