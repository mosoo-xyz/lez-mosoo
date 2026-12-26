//! mosoo-daemon — permissionless update-submission service.
//!
//! Runs continuously, watching Ethereum for new finalized headers and
//! submitting the corresponding light-client update to the Mosoo LEZ
//! instance via three transactions (Begin → Miller → Finish).
//!
//! **Permissionless design:** anyone can run this daemon. Multiple operators
//! running simultaneously is fine — the LEZ program is idempotent and the
//! randomized jitter delay reduces the chance of duplicate submissions.

use alloy::signers::Signer;
use clap::Parser;
use mosoo_core::types::{
    BeaconBlockHeader, ExecutionPayloadHeader, LightClientUpdate, SyncAggregate, SyncCommittee,
};
use rand::Rng;
use serde::Deserialize;
use sha2::Digest;
use std::time::Duration;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Clone)]
#[command(
    name = "mosoo-daemon",
    about = "Permissionless Ethereum -> LEZ consensus update submitter for Mosoo",
    version
)]
pub struct Cli {
    /// Ethereum Beacon Node (consensus layer) RPC endpoint.
    /// Must support the standard Ethereum Beacon API (/eth/v1/beacon/...)
    #[arg(
        long,
        env = "ETH_CONSENSUS_RPC",
        default_value = "https://lodestar-sepolia.chainsafe.io"
    )]
    pub eth_consensus_rpc: String,

    /// Ethereum Execution Layer RPC endpoint.
    #[arg(
        long,
        env = "ETH_EXECUTION_RPC",
        default_value = "https://rpc.sepolia.org"
    )]
    pub eth_execution_rpc: String,

    /// EIP-155 chain ID of the Ethereum network to track (1 = Mainnet, 11155111 = Sepolia, 560048 = Hoodi, 17000 = Holesky).
    #[arg(long, env = "ETH_CHAIN_ID", default_value = "11155111")]
    pub eth_chain_id: u64,

    /// LEZ sequencer JSON-RPC URL (defaults to local sequencer at http://127.0.0.1:8545).
    #[arg(long, env = "LEZ_RPC_URL", default_value = "http://127.0.0.1:8545")]
    pub lez_rpc_url: String,

    /// Hex-encoded private key of the LEZ wallet for gas payments and transaction envelope signing.
    /// In live daemon operation, this must be provided by the operator.
    #[arg(long, env = "LEZ_PRIVATE_KEY")]
    pub lez_private_key: Option<String>,

    /// Logos Ethereum Core module verified-proxy endpoint.
    /// In compliance with Logos RFP-021, defaults to the official Logos Core Ethereum proxy catalog service.
    /// Can be overridden or routed directly to a custom beacon node via CLI flags or env vars.
    #[arg(
        long,
        env = "LOGOS_ETHEREUM_CORE_RPC",
        default_value = "https://ethereum-core.logos.co"
    )]
    pub logos_ethereum_core_rpc: Option<String>,

    /// Polling interval in seconds.
    #[arg(long, env = "POLL_INTERVAL_SECS", default_value = "60")]
    pub poll_interval_secs: u64,

    /// Log format: "json" or "pretty".
    #[arg(long, env = "LOG_FORMAT", default_value = "json")]
    pub log_format: String,

    /// Log level.
    #[arg(long, env = "RUST_LOG", default_value = "mosoo_daemon=info,warn")]
    pub log_level: String,

    /// Optional HTTP port exposing /healthz, /readyz, and /metrics (disabled when unset).
    #[arg(long, env = "MOSOO_HEALTH_PORT")]
    pub health_port: Option<u16>,

    /// Optional pinned LEZ v0.4.1 ZoneId hex (32 bytes) verified via `getZoneId`.
    #[arg(long, env = "LEZ_ZONE_ID")]
    pub lez_zone_id: Option<String>,

    /// LEZ JSON-RPC protocol mode: "auto", "v04", or "legacy".
    #[arg(long, env = "LEZ_RPC_MODE", default_value = "auto")]
    pub lez_rpc_mode: String,
}

pub const MAX_DAEMON_HTTP_BYTES: usize = 16 * 1024 * 1024;

/// Redacts userinfo, query tokens, and sensitive RPC path segments when formatting URLs for logs.
pub fn redact_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let Some(scheme_idx) = without_query.find("://") else {
        return "<redacted-url>".to_string();
    };
    let scheme = &without_query[..scheme_idx + 3];
    let rest = &without_query[scheme_idx + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let path = &rest[authority_end..];
    if path.is_empty() || path == "/" {
        format!("{scheme}{host_port}")
    } else {
        format!("{scheme}{host_port}/<redacted>")
    }
}

impl std::fmt::Debug for Cli {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cli")
            .field("eth_consensus_rpc", &redact_url(&self.eth_consensus_rpc))
            .field("eth_execution_rpc", &redact_url(&self.eth_execution_rpc))
            .field("eth_chain_id", &self.eth_chain_id)
            .field("lez_rpc_url", &redact_url(&self.lez_rpc_url))
            .field(
                "lez_private_key",
                &self.lez_private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "logos_ethereum_core_rpc",
                &self.logos_ethereum_core_rpc.as_deref().map(redact_url),
            )
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("log_format", &self.log_format)
            .field("log_level", &self.log_level)
            .field("health_port", &self.health_port)
            .field("lez_zone_id", &self.lez_zone_id)
            .field("lez_rpc_mode", &self.lez_rpc_mode)
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct DaemonHealthState {
    pub ready: std::sync::atomic::AtomicBool,
    pub polls_total: std::sync::atomic::AtomicU64,
    pub submissions_total: std::sync::atomic::AtomicU64,
    pub errors_total: std::sync::atomic::AtomicU64,
    pub last_slot: std::sync::atomic::AtomicU64,
}

impl DaemonHealthState {
    pub fn render_http_response(&self, path: &str) -> (&'static str, String) {
        use std::sync::atomic::Ordering;
        match path {
            "/healthz" => ("200 OK", "{\"status\":\"ok\"}\n".to_string()),
            "/readyz" => {
                if self.ready.load(Ordering::Relaxed) {
                    ("200 OK", "{\"status\":\"ready\"}\n".to_string())
                } else {
                    (
                        "503 Service Unavailable",
                        "{\"status\":\"starting\"}\n".to_string(),
                    )
                }
            }
            "/metrics" => {
                let body = format!(
                    "# HELP mosoo_daemon_ready Whether the daemon has completed at least one healthy RPC poll (1 = ready, 0 = not ready)\n\
                     # TYPE mosoo_daemon_ready gauge\n\
                     mosoo_daemon_ready {}\n\
                     # HELP mosoo_daemon_polls_total Total polling cycles executed\n\
                     # TYPE mosoo_daemon_polls_total counter\n\
                     mosoo_daemon_polls_total {}\n\
                     # HELP mosoo_daemon_submissions_total Total finalized consensus updates submitted to LEZ\n\
                     # TYPE mosoo_daemon_submissions_total counter\n\
                     mosoo_daemon_submissions_total {}\n\
                     # HELP mosoo_daemon_errors_total Total failed polling cycles\n\
                     # TYPE mosoo_daemon_errors_total counter\n\
                     mosoo_daemon_errors_total {}\n\
                     # HELP mosoo_daemon_last_slot Highest finalized Ethereum slot observed or submitted\n\
                     # TYPE mosoo_daemon_last_slot gauge\n\
                     mosoo_daemon_last_slot {}\n",
                    u8::from(self.ready.load(Ordering::Relaxed)),
                    self.polls_total.load(Ordering::Relaxed),
                    self.submissions_total.load(Ordering::Relaxed),
                    self.errors_total.load(Ordering::Relaxed),
                    self.last_slot.load(Ordering::Relaxed),
                );
                ("200 OK", body)
            }
            _ => ("404 Not Found", "not found\n".to_string()),
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Guard: Validate chain ID alignment against supported networks
    if !mosoo_core::crypto::is_supported_chain(cli.eth_chain_id) {
        anyhow::bail!(
            "Chain ID {} is not supported by mosoo-core. Supported networks: Ethereum Mainnet (1), Sepolia (11155111), Hoodi (560048), Holesky (17000)",
            cli.eth_chain_id
        );
    }

    let filter = EnvFilter::try_new(&cli.log_level).unwrap_or_else(|_| EnvFilter::new("info"));
    if cli.log_format == "json" {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt()
            .pretty()
            .with_env_filter(filter)
            .init();
    }

    info!(
        chain_id = cli.eth_chain_id,
        consensus_rpc = %redact_url(&cli.eth_consensus_rpc),
        lez_rpc = %redact_url(&cli.lez_rpc_url),
        poll_secs = cli.poll_interval_secs,
        "Mosoo consensus update daemon started"
    );

    run_daemon(&cli).await
}

async fn read_bounded_bytes(mut resp: reqwest::Response, url: &str) -> anyhow::Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > MAX_DAEMON_HTTP_BYTES as u64 {
            anyhow::bail!(
                "HTTP response Content-Length ({len} bytes) from {} exceeds {} byte cap",
                redact_url(url),
                MAX_DAEMON_HTTP_BYTES
            );
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        anyhow::anyhow!(
            "Failed reading HTTP body chunk from {}: {}",
            redact_url(url),
            e
        )
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_DAEMON_HTTP_BYTES {
            anyhow::bail!(
                "HTTP response body from {} exceeds {} byte cap",
                redact_url(url),
                MAX_DAEMON_HTTP_BYTES
            );
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    url: &str,
) -> anyhow::Result<T> {
    let bytes = read_bounded_bytes(resp, url).await?;
    serde_json::from_slice(&bytes).map_err(|e| {
        anyhow::anyhow!(
            "Failed parsing JSON response from {}: {}",
            redact_url(url),
            e
        )
    })
}

pub async fn run_daemon(cli: &Cli) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    if cli.lez_private_key.is_none() {
        warn!("LEZ_PRIVATE_KEY is not specified; daemon will run in dry-run/read-only mode");
    }

    let health = std::sync::Arc::new(DaemonHealthState::default());
    if let Some(port) = cli.health_port {
        let health_clone = std::sync::Arc::clone(&health);
        tokio::spawn(async move {
            if let Err(e) = serve_health_endpoint(port, health_clone).await {
                warn!(port = port, error = %e, "Health endpoint listener stopped");
            }
        });
    }

    info!("Consensus updater event loop running; listening for shutdown signals (SIGINT / Ctrl+C)");

    tokio::select! {
        res = daemon_loop(cli, &client, health) => res,
        _ = tokio::signal::ctrl_c() => {
            info!("Shutdown signal received (SIGINT / Ctrl+C); terminating updater daemon gracefully");
            Ok(())
        }
    }
}

async fn serve_health_endpoint(
    port: u16,
    state: std::sync::Arc<DaemonHealthState>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(64));
    info!(port = port, "Daemon health/metrics HTTP endpoint listening");
    loop {
        let (mut socket, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!(error = %e, "Health listener accept error");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(_permit) = semaphore.clone().try_acquire_owned() else {
            drop(socket);
            continue;
        };
        let state = std::sync::Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = _permit;
            let mut req_buf = Vec::with_capacity(1024);
            let mut chunk = [0u8; 512];
            let read_res = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let take = n.min(4096usize.saturating_sub(req_buf.len()));
                    req_buf.extend_from_slice(&chunk[..take]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n")
                        || req_buf.windows(2).any(|w| w == b"\n\n")
                        || req_buf.len() >= 4096
                    {
                        break;
                    }
                }
            })
            .await;
            if read_res.is_err() {
                return;
            }
            let req = std::str::from_utf8(&req_buf).unwrap_or("");
            let raw_path = req
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let path = raw_path.split('?').next().unwrap_or("/");
            let (status, body) = state.render_http_response(path);
            let ctype = if path == "/metrics" {
                "text/plain; version=0.0.4"
            } else {
                "application/json"
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_secs(5), socket.write_all(resp.as_bytes()))
                .await;
        });
    }
}

async fn daemon_loop(
    cli: &Cli,
    client: &reqwest::Client,
    health: std::sync::Arc<DaemonHealthState>,
) -> anyhow::Result<()> {
    use std::sync::atomic::Ordering;
    loop {
        health.polls_total.fetch_add(1, Ordering::Relaxed);
        match try_submit_update(cli, client).await {
            Ok(SubmitResult::Submitted { slot }) => {
                health.ready.store(true, Ordering::Relaxed);
                health.submissions_total.fetch_add(1, Ordering::Relaxed);
                health.last_slot.store(slot, Ordering::Relaxed);
                info!(
                    slot = slot,
                    "Successfully finalized consensus update on LEZ"
                );
            }
            Ok(SubmitResult::AlreadyUpToDate { lez_slot, eth_slot }) => {
                health.ready.store(true, Ordering::Relaxed);
                health
                    .last_slot
                    .store(lez_slot.max(eth_slot), Ordering::Relaxed);
                info!(
                    lez_slot = lez_slot,
                    eth_slot = eth_slot,
                    "LEZ instance is up to date"
                );
            }
            Ok(SubmitResult::JobAlreadyOpen { slot }) => {
                health.ready.store(true, Ordering::Relaxed);
                info!(
                    slot = slot,
                    "Verification job already open on LEZ by peer operator; skipping"
                );
            }
            Err(e) => {
                let err_msg = e.to_string();
                if err_msg.contains("JobAlreadyOpen") {
                    health.ready.store(true, Ordering::Relaxed);
                    info!("Verification job already open on LEZ by peer operator; skipping");
                } else {
                    health.ready.store(false, Ordering::Relaxed);
                    health.errors_total.fetch_add(1, Ordering::Relaxed);
                    error!(error = %e, "Transient failure in update loop; applying retry backoff");
                }
            }
        }

        let jitter = rand::thread_rng().gen_range(1.0_f64..=2.5_f64);
        let interval_secs = cli.poll_interval_secs.max(1);
        let wait = Duration::from_secs_f64(interval_secs as f64 * jitter);
        info!(
            wait_secs = wait.as_secs(),
            "Sleeping until next poll interval"
        );
        tokio::time::sleep(wait).await;
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SubmitResult {
    Submitted { slot: u64 },
    AlreadyUpToDate { lez_slot: u64, eth_slot: u64 },
    JobAlreadyOpen { slot: u64 },
}

pub async fn try_submit_update(
    cli: &Cli,
    client: &reqwest::Client,
) -> anyhow::Result<SubmitResult> {
    if cli
        .lez_private_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        let lez_head_slot = fetch_lez_head_slot(cli, client).await?;
        let eth_finalized_slot = fetch_eth_finalized_slot(cli, client).await?;
        info!(
            lez_slot = lez_head_slot,
            eth_slot = eth_finalized_slot,
            "LEZ_PRIVATE_KEY unset; running in read-only monitor mode (skipping submission)"
        );
        return Ok(SubmitResult::AlreadyUpToDate {
            lez_slot: lez_head_slot,
            eth_slot: eth_finalized_slot,
        });
    }

    // 1. Reliability guard: check if an unfinalized job from a previous crashed/restarted daemon is pending completion
    if let Some(open_job) = query_active_job(cli, client).await? {
        info!(
            job_nonce = open_job.job_nonce,
            stage = %open_job.stage,
            "Resuming uncompleted consensus job from prior session"
        );
        return resume_open_job(cli, client, open_job).await;
    }

    let lez_head_slot = fetch_lez_head_slot(cli, client).await?;
    let eth_finalized_slot = fetch_eth_finalized_slot(cli, client).await?;

    if eth_finalized_slot <= lez_head_slot {
        return Ok(SubmitResult::AlreadyUpToDate {
            lez_slot: lez_head_slot,
            eth_slot: eth_finalized_slot,
        });
    }

    info!(
        current_lez_slot = lez_head_slot,
        target_eth_slot = eth_finalized_slot,
        "Fetching Beacon light client finality update"
    );

    let update = fetch_light_client_update(cli, client, lez_head_slot, eth_finalized_slot).await?;
    let submitted_slot = update.finalized_header.slot;

    info!(slot = submitted_slot, "Submitting Tx 1/3: BeginUpdate");
    let job_nonce = match submit_begin(cli, client, &update).await {
        Ok(nonce) => nonce,
        Err(e) if e.to_string().contains("JobAlreadyOpen") => {
            if let Some(open_job) = query_active_job(cli, client).await? {
                info!(
                    job_nonce = open_job.job_nonce,
                    stage = %open_job.stage,
                    "Detected open verification job on LEZ; resuming completion"
                );
                return resume_open_job(cli, client, open_job).await;
            }
            return Ok(SubmitResult::JobAlreadyOpen {
                slot: submitted_slot,
            });
        }
        Err(e) => return Err(e),
    };

    tokio::time::sleep(Duration::from_millis(500)).await;

    info!(job_nonce = job_nonce, "Submitting Tx 2/3: MillerUpdate");
    submit_miller(cli, client, job_nonce).await?;

    tokio::time::sleep(Duration::from_millis(500)).await;

    info!(job_nonce = job_nonce, "Submitting Tx 3/3: FinishUpdate");
    submit_finish(cli, client, job_nonce).await?;

    Ok(SubmitResult::Submitted {
        slot: submitted_slot,
    })
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct OpenJobStatus {
    pub job_nonce: u64,
    pub stage: String,
    pub target_slot: u64,
}

pub fn is_rpc_method_not_found(json: &serde_json::Value) -> bool {
    json.pointer("/error/code").and_then(|v| v.as_i64()) == Some(-32601)
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct LezFeeState {
    pub base_fee_exec: u64,
    pub base_fee_stor: u64,
    pub max_gas_exec: u64,
    pub max_gas_stor: u64,
}

async fn post_lez_jsonrpc(
    cli: &Cli,
    client: &reqwest::Client,
    method: &str,
    params: serde_json::Value,
    id: u64,
) -> anyhow::Result<serde_json::Value> {
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": id
    });
    let resp = client
        .post(&cli.lez_rpc_url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "LEZ endpoint unreachable at {}: {}",
                redact_url(&cli.lez_rpc_url),
                e
            )
        })?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "LEZ endpoint returned HTTP {} on {}: {}",
            resp.status(),
            method,
            redact_url(&cli.lez_rpc_url)
        );
    }
    read_bounded_json(resp, &cli.lez_rpc_url).await
}

pub async fn fetch_lez_zone_id(cli: &Cli, client: &reqwest::Client) -> anyhow::Result<[u8; 32]> {
    let json = post_lez_jsonrpc(cli, client, "getZoneId", serde_json::json!([]), 11).await?;
    if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
        anyhow::bail!("LEZ RPC returned error on getZoneId: {}", err);
    }
    let hex_str = json
        .get("result")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("Invalid string result from LEZ getZoneId: {:?}", json))?;
    let actual = hex_to_32(hex_str)?;
    if actual.iter().all(|&b| b == 0) {
        anyhow::bail!("LEZ getZoneId returned all-zero zone_id");
    }
    if let Some(pinned) = cli
        .lez_zone_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let expected = hex_to_32(pinned)?;
        if actual != expected {
            anyhow::bail!(
                "LEZ getZoneId mismatch: expected 0x{}, got 0x{}",
                hex::encode(expected),
                hex::encode(actual)
            );
        }
    }
    Ok(actual)
}

pub async fn fetch_lez_last_block_id(cli: &Cli, client: &reqwest::Client) -> anyhow::Result<u64> {
    let json = post_lez_jsonrpc(cli, client, "getLastBlockId", serde_json::json!([]), 12).await?;
    if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
        anyhow::bail!("LEZ RPC returned error on getLastBlockId: {}", err);
    }
    json.get("result").and_then(|v| v.as_u64()).ok_or_else(|| {
        anyhow::anyhow!("Invalid numeric result from LEZ getLastBlockId: {:?}", json)
    })
}

pub async fn fetch_lez_fee_state(
    cli: &Cli,
    client: &reqwest::Client,
) -> anyhow::Result<LezFeeState> {
    let json = post_lez_jsonrpc(cli, client, "getFeeState", serde_json::json!([]), 13).await?;
    if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
        anyhow::bail!("LEZ RPC returned error on getFeeState: {}", err);
    }
    let result = json
        .get("result")
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("Missing result from LEZ getFeeState"))?;
    serde_json::from_value(result)
        .map_err(|e| anyhow::anyhow!("Invalid LEZ getFeeState payload: {e}"))
}

pub fn decode_v04_instance_slot(actor_bytes: &[u8]) -> Option<u64> {
    // MosooInstanceState Borsh header before `current_slot`:
    // zone_id(32) + instance_id(32) + chain_id(8) + checkpoint(32) + gvr(32) = 136 bytes
    if actor_bytes.len() < 137 {
        return None;
    }
    let mut offset = 136usize;
    let has_net_cfg = *actor_bytes.get(offset)?;
    offset += 1;
    if has_net_cfg == 1 {
        // chain_id(8) + gvr(32) + Option<[u8;32]>(1 or 33) + 7 * [u8;4](28)
        let has_cp = *actor_bytes.get(offset + 40)?;
        offset += 41 + if has_cp == 1 { 32 } else { 0 } + 28;
    } else if has_net_cfg != 0 {
        return None;
    }
    // min_participation(u16=2) + weak_subjectivity_window(u64=8) = 10 bytes before current_slot(u64=8)
    offset += 10;
    let slot_bytes: [u8; 8] = actor_bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slot_bytes))
}

async fn fetch_v04_instance_slot(
    cli: &Cli,
    client: &reqwest::Client,
    zone_id: &[u8; 32],
) -> anyhow::Result<u64> {
    let instance_id: [u8; 32] = {
        let mut h = sha2::Sha256::new();
        sha2::Digest::update(&mut h, b"mosoo_v04_instance:");
        sha2::Digest::update(&mut h, cli.eth_chain_id.to_le_bytes());
        sha2::Digest::finalize(h).into()
    };
    let seed: [u8; 32] = {
        let mut h = sha2::Sha256::new();
        sha2::Digest::update(&mut h, b"mosoo:v0.4:instance");
        sha2::Digest::update(&mut h, zone_id);
        sha2::Digest::update(&mut h, instance_id);
        sha2::Digest::finalize(h).into()
    };
    let pda = mosoo_core::types::derive_lez_public_pda(&mosoo_core::types::MOSOO_PROGRAM_ID, &seed);
    let inst_b58 = mosoo_core::types::encode_base58_bytes(&pda);
    let prog_b58 = mosoo_core::types::encode_base58_bytes(&mosoo_core::types::MOSOO_PROGRAM_ID);
    let json = post_lez_jsonrpc(
        cli,
        client,
        "getAccountView",
        serde_json::json!([{
            "account_id": inst_b58,
            "program_account_id": prog_b58
        }]),
        14,
    )
    .await?;
    if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
        anyhow::bail!("LEZ RPC returned error on getAccountView: {}", err);
    }
    let Some(account) = json.get("result").filter(|v| !v.is_null()) else {
        return Ok(0);
    };
    if let Some(bytes) = account
        .pointer(&format!("/data/actor_states/{prog_b58}"))
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect::<Option<Vec<u8>>>()
        })
    {
        return decode_v04_instance_slot(&bytes)
            .ok_or_else(|| anyhow::anyhow!("Invalid MosooInstanceState bytes in getAccountView"));
    }
    Ok(0)
}

pub async fn query_active_job(
    cli: &Cli,
    client: &reqwest::Client,
) -> anyhow::Result<Option<OpenJobStatus>> {
    if cli.lez_rpc_mode.eq_ignore_ascii_case("v04") {
        let _ = fetch_lez_zone_id(cli, client).await?;
        return Ok(None);
    }

    let json = post_lez_jsonrpc(
        cli,
        client,
        "lez_getActiveJob",
        serde_json::json!([cli.eth_chain_id]),
        10,
    )
    .await?;

    if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
        if cli.lez_rpc_mode.eq_ignore_ascii_case("auto") && is_rpc_method_not_found(&json) {
            let _ = fetch_lez_zone_id(cli, client).await?;
            return Ok(None);
        }
        anyhow::bail!("LEZ RPC error on lez_getActiveJob: {}", err);
    }

    if let Some(result) = json.get("result").filter(|v| !v.is_null()) {
        if result.as_object().is_some_and(|m| m.is_empty()) {
            return Ok(None);
        }
        let nonce = result
            .get("job_nonce")
            .and_then(|n| n.as_u64())
            .ok_or_else(|| {
                anyhow::anyhow!("Active job payload missing mandatory numeric 'job_nonce' field")
            })?;
        let stage = result
            .get("stage")
            .and_then(|s| s.as_str())
            .ok_or_else(|| anyhow::anyhow!("Active job payload missing mandatory 'stage' field"))?
            .to_string();
        let target_slot = result
            .get("target_slot")
            .and_then(|s| s.as_u64())
            .ok_or_else(|| {
                anyhow::anyhow!("Active job payload missing mandatory 'target_slot' field")
            })?;
        return Ok(Some(OpenJobStatus {
            job_nonce: nonce,
            stage,
            target_slot,
        }));
    }
    Ok(None)
}

pub async fn resume_open_job(
    cli: &Cli,
    client: &reqwest::Client,
    job: OpenJobStatus,
) -> anyhow::Result<SubmitResult> {
    info!(
        job_nonce = job.job_nonce,
        stage = %job.stage,
        target_slot = job.target_slot,
        "Resuming unfinalized verification job from previous daemon run"
    );

    match job.stage.trim().to_ascii_lowercase().as_str() {
        "begin" | "miller" | "awaiting_miller" | "pending_miller" | "begin_done" => {
            info!(job_nonce = job.job_nonce, "Resuming Tx 2/3: MillerUpdate");
            submit_miller(cli, client, job.job_nonce).await?;
            tokio::time::sleep(Duration::from_millis(500)).await;

            info!(job_nonce = job.job_nonce, "Resuming Tx 3/3: FinishUpdate");
            submit_finish(cli, client, job.job_nonce).await?;
            Ok(SubmitResult::Submitted {
                slot: job.target_slot,
            })
        }
        "finish" | "awaiting_finish" | "pending_finish" | "miller_done" | "miller_completed" => {
            info!(job_nonce = job.job_nonce, "Resuming Tx 3/3: FinishUpdate");
            submit_finish(cli, client, job.job_nonce).await?;
            Ok(SubmitResult::Submitted {
                slot: job.target_slot,
            })
        }
        "done" => {
            anyhow::bail!(
                "Active job {} is already in terminal 'done' stage",
                job.job_nonce
            );
        }
        other => {
            anyhow::bail!("Unrecognized open job stage: {}", other);
        }
    }
}

// Ethereum Beacon REST API Response Models

#[derive(Deserialize, Debug)]
struct BeaconHeaderResponse {
    data: BeaconHeaderData,
}

#[derive(Deserialize, Debug)]
struct BeaconHeaderData {
    header: BeaconHeaderMessageWrap,
}

#[derive(Deserialize, Debug)]
struct BeaconHeaderMessageWrap {
    message: BeaconHeaderMessage,
}

#[derive(Deserialize, Debug)]
struct BeaconHeaderMessage {
    slot: String,
}

#[derive(Deserialize, Debug)]
pub struct FinalityUpdateResponse {
    pub data: FinalityUpdateData,
}

#[derive(Deserialize, Debug)]
#[serde(untagged)]
pub enum UpdateItemWrapper {
    Versioned {
        #[serde(default)]
        version: Option<String>,
        data: FinalityUpdateData,
    },
    Direct(FinalityUpdateData),
}

#[derive(Deserialize, Debug)]
pub struct LightClientUpdatesResponse {
    pub data: Vec<UpdateItemWrapper>,
}

#[derive(Deserialize, Debug)]
#[serde(untagged)]
pub enum UpdatesApiResponse {
    Array(Vec<UpdateItemWrapper>),
    Wrapped(LightClientUpdatesResponse),
}

#[derive(Deserialize, Debug)]
pub struct FinalityUpdateData {
    attested_header: BeaconHeaderObj,
    finalized_header: BeaconHeaderObj,
    finality_branch: Vec<String>,
    sync_aggregate: SyncAggregateObj,
    signature_slot: String,
    #[serde(default)]
    next_sync_committee: Option<SyncCommitteeObj>,
    #[serde(default)]
    next_sync_committee_branch: Option<Vec<String>>,
    #[serde(default)]
    execution_payload_header: Option<ExecutionPayloadHeaderObj>,
    #[serde(default)]
    execution_branch: Option<Vec<String>>,
    #[serde(default)]
    execution_rlp: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
struct SyncCommitteeObj {
    pubkeys: Vec<String>,
    aggregate_pubkey: String,
}

#[derive(Deserialize, Debug, Clone)]
struct ExecutionPayloadHeaderObj {
    parent_hash: String,
    fee_recipient: String,
    state_root: String,
    receipts_root: String,
    logs_bloom: String,
    prev_randao: String,
    block_number: String,
    gas_limit: String,
    gas_used: String,
    timestamp: String,
    extra_data: String,
    base_fee_per_gas: String,
    block_hash: String,
    transactions_root: String,
    #[serde(default)]
    withdrawals_root: Option<String>,
    #[serde(default)]
    blob_gas_used: Option<String>,
    #[serde(default)]
    excess_blob_gas: Option<String>,
}

#[derive(Deserialize, Debug)]
struct BeaconHeaderObj {
    beacon: BeaconHeaderFields,
    #[serde(default)]
    execution: Option<ExecutionPayloadHeaderObj>,
    #[serde(default)]
    execution_block_hash: Option<String>,
    #[serde(default)]
    execution_branch: Option<Vec<String>>,
}

#[derive(Deserialize, Debug)]
struct BeaconHeaderFields {
    slot: String,
    proposer_index: String,
    parent_root: String,
    state_root: String,
    body_root: String,
}

#[derive(Deserialize, Debug)]
struct SyncAggregateObj {
    sync_committee_bits: String,
    sync_committee_signature: String,
}

// Production RPC & REST Implementations

/// Fetch current finalized slot tracked by the Mosoo instance on LEZ via JSON-RPC.
pub async fn fetch_lez_head_slot(cli: &Cli, client: &reqwest::Client) -> anyhow::Result<u64> {
    if cli.lez_rpc_mode.eq_ignore_ascii_case("v04") {
        let zone_id = fetch_lez_zone_id(cli, client).await?;
        return fetch_v04_instance_slot(cli, client, &zone_id).await;
    }

    let json = post_lez_jsonrpc(
        cli,
        client,
        "lez_getInstanceSlot",
        serde_json::json!([cli.eth_chain_id]),
        1,
    )
    .await?;

    if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
        if cli.lez_rpc_mode.eq_ignore_ascii_case("auto") && is_rpc_method_not_found(&json) {
            let zone_id = fetch_lez_zone_id(cli, client).await?;
            return fetch_v04_instance_slot(cli, client, &zone_id).await;
        }
        anyhow::bail!("LEZ RPC returned error for lez_getInstanceSlot: {}", err);
    }

    json.get("result").and_then(|r| r.as_u64()).ok_or_else(|| {
        anyhow::anyhow!(
            "Invalid slot in LEZ RPC response from {}: {:?}",
            redact_url(&cli.lez_rpc_url),
            json
        )
    })
}

/// Derive the appropriate URL for consensus layer requests.
/// When `logos_ethereum_core_rpc` is non-empty, routes through Logos Ethereum Core verified proxy.
/// Otherwise, falls back to direct Ethereum consensus RPC endpoints.
pub fn derive_consensus_url(cli: &Cli, path_suffix: &str) -> String {
    if let Some(proxy) = cli
        .logos_ethereum_core_rpc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        format!(
            "{}/v1/ethereum-core/consensus/{}",
            proxy.trim_end_matches('/'),
            path_suffix.trim_start_matches('/')
        )
    } else {
        format!(
            "{}/eth/v1/beacon/{}",
            cli.eth_consensus_rpc.trim_end_matches('/'),
            path_suffix.trim_start_matches('/')
        )
    }
}

/// Query standard Ethereum Beacon Node REST API (or Logos Ethereum Core verified proxy) for finalized block header.
pub async fn fetch_eth_finalized_slot(cli: &Cli, client: &reqwest::Client) -> anyhow::Result<u64> {
    let url = derive_consensus_url(cli, "headers/finalized");
    let resp = client.get(&url).send().await.map_err(|e| {
        anyhow::anyhow!(
            "Consensus endpoint unreachable at {}: {}",
            redact_url(&url),
            e
        )
    })?;

    if !resp.status().is_success() {
        anyhow::bail!(
            "Consensus endpoint returned HTTP {} at {}",
            resp.status(),
            redact_url(&url)
        );
    }

    let body: BeaconHeaderResponse = read_bounded_json(resp, &url).await?;
    let slot: u64 = body
        .data
        .header
        .message
        .slot
        .parse()
        .map_err(|e| anyhow::anyhow!("Failed to parse beacon slot string: {}", e))?;
    Ok(slot)
}

fn parse_rlp_u64_hex(s: &str, field: &str) -> anyhow::Result<u64> {
    let clean = strip_0x(s.trim());
    u64::from_str_radix(clean, 16)
        .map_err(|e| anyhow::anyhow!("Invalid hex integer for {field}: {e}"))
}

fn parse_rlp_u256_hex(s: &str, field: &str) -> anyhow::Result<alloy::primitives::U256> {
    let clean = strip_0x(s.trim());
    alloy::primitives::U256::from_str_radix(clean, 16)
        .map_err(|e| anyhow::anyhow!("Invalid hex U256 for {field}: {e}"))
}

/// Constructs a canonical RLP-encoded Ethereum execution block header from `eth_getBlockByHash` JSON
/// and verifies `keccak256(rlp) == expected_block_hash`.
pub fn encode_eth_block_header_rlp(
    block: &serde_json::Value,
    expected_block_hash: &[u8; 32],
) -> anyhow::Result<Vec<u8>> {
    use alloy_rlp::Encodable;

    let req_str = |k: &str| -> anyhow::Result<&str> {
        block
            .get(k)
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("eth_getBlockByHash response missing '{k}'"))
    };

    let parent_hash = hex_to_32(req_str("parentHash")?)?;
    let sha3_uncles = hex_to_32(req_str("sha3Uncles")?)?;
    let miner = hex_to_20(req_str("miner")?)?;
    let state_root = hex_to_32(req_str("stateRoot")?)?;
    let tx_root = hex_to_32(req_str("transactionsRoot")?)?;
    let receipts_root = hex_to_32(req_str("receiptsRoot")?)?;
    let logs_bloom = hex::decode(strip_0x(req_str("logsBloom")?.trim()))
        .map_err(|e| anyhow::anyhow!("Invalid logsBloom hex: {e}"))?;
    let difficulty = parse_rlp_u256_hex(req_str("difficulty")?, "difficulty")?;
    let number = parse_rlp_u64_hex(req_str("number")?, "number")?;
    let gas_limit = parse_rlp_u64_hex(req_str("gasLimit")?, "gasLimit")?;
    let gas_used = parse_rlp_u64_hex(req_str("gasUsed")?, "gasUsed")?;
    let timestamp = parse_rlp_u64_hex(req_str("timestamp")?, "timestamp")?;
    let extra_data = hex::decode(strip_0x(req_str("extraData")?.trim()))
        .map_err(|e| anyhow::anyhow!("Invalid extraData hex: {e}"))?;
    let mix_hash = hex_to_32(req_str("mixHash")?)?;
    let nonce_bytes = hex::decode(strip_0x(req_str("nonce")?.trim()))
        .map_err(|e| anyhow::anyhow!("Invalid nonce hex: {e}"))?;
    if nonce_bytes.len() != 8 {
        anyhow::bail!(
            "Execution block nonce must be 8 bytes, got {}",
            nonce_bytes.len()
        );
    }

    let mut payload = Vec::with_capacity(512);
    parent_hash.as_slice().encode(&mut payload);
    sha3_uncles.as_slice().encode(&mut payload);
    miner.as_slice().encode(&mut payload);
    state_root.as_slice().encode(&mut payload);
    tx_root.as_slice().encode(&mut payload);
    receipts_root.as_slice().encode(&mut payload);
    logs_bloom.as_slice().encode(&mut payload);
    difficulty.encode(&mut payload);
    number.encode(&mut payload);
    gas_limit.encode(&mut payload);
    gas_used.encode(&mut payload);
    timestamp.encode(&mut payload);
    extra_data.as_slice().encode(&mut payload);
    mix_hash.as_slice().encode(&mut payload);
    nonce_bytes.as_slice().encode(&mut payload);

    if let Some(base_fee) = block.get("baseFeePerGas").and_then(|v| v.as_str()) {
        parse_rlp_u256_hex(base_fee, "baseFeePerGas")?.encode(&mut payload);
    }
    if let Some(wd_root) = block.get("withdrawalsRoot").and_then(|v| v.as_str()) {
        hex_to_32(wd_root)?.as_slice().encode(&mut payload);
    }
    if let Some(blob_used) = block.get("blobGasUsed").and_then(|v| v.as_str()) {
        parse_rlp_u64_hex(blob_used, "blobGasUsed")?.encode(&mut payload);
    }
    if let Some(excess_blob) = block.get("excessBlobGas").and_then(|v| v.as_str()) {
        parse_rlp_u64_hex(excess_blob, "excessBlobGas")?.encode(&mut payload);
    }
    if let Some(parent_beacon) = block.get("parentBeaconBlockRoot").and_then(|v| v.as_str()) {
        hex_to_32(parent_beacon)?.as_slice().encode(&mut payload);
    }
    if let Some(requests_hash) = block.get("requestsHash").and_then(|v| v.as_str()) {
        hex_to_32(requests_hash)?.as_slice().encode(&mut payload);
    }

    let mut out = Vec::with_capacity(payload.len() + 4);
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&payload);

    let computed = alloy::primitives::keccak256(&out);
    if computed.0 != *expected_block_hash {
        anyhow::bail!(
            "Constructed execution header RLP hash 0x{} != expected Gloas block_hash 0x{}",
            hex::encode(computed.0),
            hex::encode(expected_block_hash)
        );
    }
    Ok(out)
}

async fn fetch_gloas_execution_header_rlp(
    client: &reqwest::Client,
    execution_rpc: &str,
    expected_block_hash: &[u8; 32],
) -> anyhow::Result<Vec<u8>> {
    let hash_hex = format!("0x{}", hex::encode(expected_block_hash));
    // 1. Prefer raw header bytes via debug_getRawHeader if supported by execution client.
    let raw_req = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "debug_getRawHeader",
        "params": [&hash_hex],
        "id": 20
    });
    if let Ok(resp) = client.post(execution_rpc).json(&raw_req).send().await {
        if resp.status().is_success() {
            if let Ok(json) = read_bounded_json::<serde_json::Value>(resp, execution_rpc).await {
                if let Some(raw_hex) = json.get("result").and_then(|v| v.as_str()) {
                    if let Ok(raw) = hex::decode(strip_0x(raw_hex.trim())) {
                        if alloy::primitives::keccak256(&raw).0 == *expected_block_hash {
                            return Ok(raw);
                        }
                    }
                }
            }
        }
    }

    // 2. Standard JSON-RPC fallback via eth_getBlockByHash (hash-verified against beacon root).
    let block_req = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "eth_getBlockByHash",
        "params": [&hash_hex, false],
        "id": 21
    });
    let resp = client
        .post(execution_rpc)
        .json(&block_req)
        .send()
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "Failed querying Gloas execution block header from {}: {}",
                redact_url(execution_rpc),
                e
            )
        })?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "Execution RPC {} returned HTTP {} on eth_getBlockByHash",
            redact_url(execution_rpc),
            resp.status()
        );
    }
    let json: serde_json::Value = read_bounded_json(resp, execution_rpc).await?;
    if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
        anyhow::bail!("Execution RPC error on eth_getBlockByHash: {}", err);
    }
    let block = json.get("result").filter(|v| !v.is_null()).ok_or_else(|| {
        anyhow::anyhow!(
            "Execution block {} not found at {}",
            hash_hex,
            redact_url(execution_rpc)
        )
    })?;
    encode_eth_block_header_rlp(block, expected_block_hash)
}

/// Fetch real LightClientUpdate from Ethereum Beacon API or Logos Ethereum Core proxy.
/// Following Ethereum light client specifications:
/// - When staying within the current sync committee period (`to_period == from_period`), queries `/light_client/finality_update`.
/// - When crossing a sync committee period boundary (`to_period > from_period`), queries `/light_client/updates?start_period={from_period}&count=1`
///   to obtain `next_sync_committee` and its Merkle authentication branch.
pub async fn fetch_light_client_update(
    cli: &Cli,
    client: &reqwest::Client,
    from_slot: u64,
    to_slot: u64,
) -> anyhow::Result<LightClientUpdate> {
    let from_period = mosoo_core::types::compute_sync_committee_period(from_slot);
    let to_period = mosoo_core::types::compute_sync_committee_period(to_slot);

    let mut update = if to_period > from_period {
        let count = to_period
            .saturating_sub(from_period)
            .saturating_add(1)
            .min(128);
        info!(
            from_period = from_period,
            to_period = to_period,
            count = count,
            "Sync committee period boundary transition detected; querying /light_client/updates for next_sync_committee"
        );
        let url = derive_consensus_url(
            cli,
            &format!(
                "light_client/updates?start_period={}&count={}",
                from_period, count
            ),
        );
        match fetch_updates_from_url(client, &url, from_slot).await {
            Ok(upd) => upd,
            Err(e) => {
                anyhow::bail!(
                    "Sync committee period transition required from period {} to {}, but query to {} failed: {}. Refusing to fall back to finality_update without next_sync_committee.",
                    from_period,
                    to_period,
                    redact_url(&url),
                    e
                );
            }
        }
    } else {
        let url = derive_consensus_url(cli, "light_client/finality_update");
        let resp = client.get(&url).send().await.map_err(|e| {
            anyhow::anyhow!(
                "Consensus light client update endpoint unreachable at {}: {}",
                redact_url(&url),
                e
            )
        })?;

        if !resp.status().is_success() {
            anyhow::bail!(
                "Consensus light client update endpoint returned HTTP {} at {}",
                resp.status(),
                redact_url(&url)
            );
        }

        let body: FinalityUpdateResponse = read_bounded_json(resp, &url).await?;
        parse_beacon_update(body)?
    };

    if update.execution_rlp.is_none()
        && mosoo_core::crypto::execution_proof_gindex(
            cli.eth_chain_id,
            update.finalized_header.slot,
        ) == mosoo_core::crypto::EXECUTION_BLOCK_HASH_GINDEX_GLOAS
    {
        if let Some(ref exec_hdr) = update.execution_payload_header {
            if exec_hdr.block_hash != [0u8; 32] {
                let rlp = fetch_gloas_execution_header_rlp(
                    client,
                    &cli.eth_execution_rpc,
                    &exec_hdr.block_hash,
                )
                .await?;
                update.execution_rlp = Some(rlp);
            }
        }
    }

    Ok(update)
}

async fn fetch_updates_from_url(
    client: &reqwest::Client,
    url: &str,
    min_slot: u64,
) -> anyhow::Result<LightClientUpdate> {
    let resp = client.get(url).send().await.map_err(|e| {
        anyhow::anyhow!(
            "Light client updates endpoint unreachable at {}: {}",
            redact_url(url),
            e
        )
    })?;

    if !resp.status().is_success() {
        anyhow::bail!(
            "Light client updates endpoint returned HTTP {} at {}",
            resp.status(),
            redact_url(url)
        );
    }

    let raw_bytes = read_bounded_bytes(resp, url).await?;
    let raw_text = std::str::from_utf8(&raw_bytes).map_err(|e| {
        anyhow::anyhow!(
            "Light client updates body from {} is not valid UTF-8: {}",
            redact_url(url),
            e
        )
    })?;
    parse_updates_json_for_slot(raw_text, min_slot).map_err(|e| {
        anyhow::anyhow!(
            "Failed to parse light client updates from {}: {}",
            redact_url(url),
            e
        )
    })
}

fn parse_update_items_for_slot(
    items: Vec<UpdateItemWrapper>,
    min_slot: u64,
) -> anyhow::Result<LightClientUpdate> {
    if items.is_empty() {
        anyhow::bail!("Empty updates array returned by beacon node");
    }
    for item in items {
        let data = match item {
            UpdateItemWrapper::Versioned { data, .. } => data,
            UpdateItemWrapper::Direct(data) => data,
        };
        let parsed = parse_beacon_update_data(data)?;
        if parsed.finalized_header.slot > min_slot {
            return Ok(parsed);
        }
    }
    anyhow::bail!(
        "No light-client update available advancing beyond finalized slot {}",
        min_slot
    )
}

/// Parse Beacon API `/eth/v1/beacon/light_client/updates` JSON accepting both bare JSON arrays
/// (`[{version, data}, ...]`, standard Beacon REST API) and `{"data": [...]}` wrappers.
pub fn parse_updates_json(raw: &str) -> anyhow::Result<LightClientUpdate> {
    parse_updates_json_for_slot(raw, 0)
}

pub fn parse_updates_json_for_slot(raw: &str, min_slot: u64) -> anyhow::Result<LightClientUpdate> {
    let res: UpdatesApiResponse = serde_json::from_str(raw)?;
    let items = match res {
        UpdatesApiResponse::Array(items) => items,
        UpdatesApiResponse::Wrapped(wrapped) => wrapped.data,
    };
    parse_update_items_for_slot(items, min_slot)
}

/// Parse Beacon API updates list response into a native Mosoo `LightClientUpdate`.
pub fn parse_beacon_updates_response(
    res: LightClientUpdatesResponse,
) -> anyhow::Result<LightClientUpdate> {
    parse_update_items_for_slot(res.data, 0)
}

/// Parse standard Beacon API finality update response into native Mosoo types.
pub fn parse_beacon_update(res: FinalityUpdateResponse) -> anyhow::Result<LightClientUpdate> {
    parse_beacon_update_data(res.data)
}

fn parse_base_fee_per_gas(s: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        hex_to_32(trimmed)
    } else {
        let val = alloy::primitives::U256::from_str_radix(trimmed, 10).map_err(|e| {
            anyhow::anyhow!("Failed to parse decimal base_fee_per_gas '{trimmed}': {e}")
        })?;
        Ok(val.to_le_bytes::<32>())
    }
}

/// Parse raw Beacon update data into native Mosoo types.
/// Supports both synthetic flat fields and real Beacon REST API nested header execution fields
/// (Altair–Fulu `finalized_header.execution` + decimal `base_fee_per_gas`, and Gloas ePBS `execution_block_hash`).
pub fn parse_beacon_update_data(d: FinalityUpdateData) -> anyhow::Result<LightClientUpdate> {
    let attested = parse_header(&d.attested_header.beacon)?;
    let finalized = parse_header(&d.finalized_header.beacon)?;

    let bits = hex::decode(strip_0x(&d.sync_aggregate.sync_committee_bits))?;
    let sig = hex::decode(strip_0x(&d.sync_aggregate.sync_committee_signature))?;

    let mut finality_branch = Vec::with_capacity(d.finality_branch.len());
    for b in d.finality_branch {
        finality_branch.push(hex_to_32(&b)?);
    }

    let exec_payload_obj = d.execution_payload_header.or(d.finalized_header.execution);
    let exec_branch_strs = d.execution_branch.or(d.finalized_header.execution_branch);

    let execution_payload_header =
        if let Some(p) = exec_payload_obj {
            Some(ExecutionPayloadHeader {
                parent_hash: hex_to_32(&p.parent_hash)?,
                fee_recipient: hex_to_20(&p.fee_recipient)?,
                state_root: hex_to_32(&p.state_root)?,
                receipts_root: hex_to_32(&p.receipts_root)?,
                logs_bloom: hex::decode(strip_0x(&p.logs_bloom)).map_err(|e| {
                    anyhow::anyhow!("Failed to parse execution payload logs_bloom hex: {e}")
                })?,
                prev_randao: hex_to_32(&p.prev_randao)?,
                block_number: p.block_number.parse().map_err(|e| {
                    anyhow::anyhow!("Failed to parse execution payload block_number: {e}")
                })?,
                gas_limit: p.gas_limit.parse().map_err(|e| {
                    anyhow::anyhow!("Failed to parse execution payload gas_limit: {e}")
                })?,
                gas_used: p.gas_used.parse().map_err(|e| {
                    anyhow::anyhow!("Failed to parse execution payload gas_used: {e}")
                })?,
                timestamp: p.timestamp.parse().map_err(|e| {
                    anyhow::anyhow!("Failed to parse execution payload timestamp: {e}")
                })?,
                extra_data: hex::decode(strip_0x(&p.extra_data)).map_err(|e| {
                    anyhow::anyhow!("Failed to parse execution payload extra_data hex: {e}")
                })?,
                base_fee_per_gas: parse_base_fee_per_gas(&p.base_fee_per_gas)?,
                block_hash: hex_to_32(&p.block_hash)?,
                transactions_root: hex_to_32(&p.transactions_root)?,
                withdrawals_root: p.withdrawals_root.as_deref().map(hex_to_32).transpose()?,
                blob_gas_used: p
                    .blob_gas_used
                    .as_deref()
                    .map(|s| s.parse())
                    .transpose()
                    .map_err(|e| {
                        anyhow::anyhow!("Failed to parse execution payload blob_gas_used: {e}")
                    })?,
                excess_blob_gas: p
                    .excess_blob_gas
                    .as_deref()
                    .map(|s| s.parse())
                    .transpose()
                    .map_err(|e| {
                        anyhow::anyhow!("Failed to parse execution payload excess_blob_gas: {e}")
                    })?,
            })
        } else if let Some(ref block_hash_hex) = d.finalized_header.execution_block_hash {
            Some(ExecutionPayloadHeader {
                parent_hash: [0u8; 32],
                fee_recipient: [0u8; 20],
                state_root: [0u8; 32],
                receipts_root: [0u8; 32],
                logs_bloom: vec![0u8; 256],
                prev_randao: [0u8; 32],
                block_number: 0,
                gas_limit: 0,
                gas_used: 0,
                timestamp: 0,
                extra_data: Vec::new(),
                base_fee_per_gas: [0u8; 32],
                block_hash: hex_to_32(block_hash_hex)?,
                transactions_root: [0u8; 32],
                withdrawals_root: None,
                blob_gas_used: None,
                excess_blob_gas: None,
            })
        } else {
            None
        };

    let execution_branch = if let Some(eb) = exec_branch_strs {
        let mut branch = Vec::new();
        for b in eb {
            branch.push(hex_to_32(&b)?);
        }
        Some(branch)
    } else {
        None
    };

    let next_sync_committee = if let Some(nsc) = d.next_sync_committee {
        let mut pubkeys = Vec::with_capacity(nsc.pubkeys.len());
        for pk_str in nsc.pubkeys {
            let pk = hex::decode(strip_0x(&pk_str))
                .map_err(|e| anyhow::anyhow!("Invalid sync committee pubkey hex: {e}"))?;
            if pk.len() != 48 {
                anyhow::bail!("Sync committee pubkey must be 48 bytes, got {}", pk.len());
            }
            pubkeys.push(pk);
        }
        let agg_pk = hex::decode(strip_0x(&nsc.aggregate_pubkey))
            .map_err(|e| anyhow::anyhow!("Invalid aggregate pubkey hex: {e}"))?;
        if agg_pk.len() != 48 {
            anyhow::bail!("Aggregate pubkey must be 48 bytes, got {}", agg_pk.len());
        }
        Some(SyncCommittee {
            pubkeys,
            aggregate_pubkey: agg_pk,
        })
    } else {
        None
    };

    let next_sync_committee_branch = if let Some(branch_strs) = d.next_sync_committee_branch {
        let mut branch = Vec::with_capacity(branch_strs.len());
        for b in branch_strs {
            branch.push(hex_to_32(&b)?);
        }
        Some(branch)
    } else {
        None
    };

    let execution_rlp = if let Some(rlp_str) = d.execution_rlp {
        let rlp_bytes = hex::decode(strip_0x(&rlp_str))
            .map_err(|e| anyhow::anyhow!("Invalid execution RLP hex: {e}"))?;
        Some(rlp_bytes)
    } else {
        None
    };

    Ok(LightClientUpdate {
        attested_header: attested,
        next_sync_committee,
        next_sync_committee_branch,
        finalized_header: finalized,
        finality_branch,
        sync_aggregate: SyncAggregate {
            sync_committee_bits: bits,
            sync_committee_signature: sig,
        },
        signature_slot: d
            .signature_slot
            .parse()
            .map_err(|e| anyhow::anyhow!("Failed to parse signature_slot: {e}"))?,
        execution_payload_header,
        execution_branch,
        execution_rlp,
    })
}

fn parse_header(f: &BeaconHeaderFields) -> anyhow::Result<BeaconBlockHeader> {
    Ok(BeaconBlockHeader {
        slot: f.slot.parse()?,
        proposer_index: f.proposer_index.parse()?,
        parent_root: hex_to_32(&f.parent_root)?,
        state_root: hex_to_32(&f.state_root)?,
        body_root: hex_to_32(&f.body_root)?,
    })
}

fn strip_0x(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

fn hex_to_32(s: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = hex::decode(strip_0x(s))?;
    if bytes.len() != 32 {
        anyhow::bail!("Expected 32 hex bytes, got {}", bytes.len());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn hex_to_20(s: &str) -> anyhow::Result<[u8; 20]> {
    let bytes = hex::decode(strip_0x(s))?;
    if bytes.len() != 20 {
        anyhow::bail!("Expected 20 hex bytes, got {}", bytes.len());
    }
    let mut arr = [0u8; 20];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

// Submissions to LEZ Sequencer

const MOSOO_LEZ_TARGET: &str = "0x01ab35fda434bdfe7af601eabc14992b9ca807bc4ddfec46c896d81dc4961e1c";

fn load_lez_signer(
    cli: &Cli,
    stage: &str,
) -> anyhow::Result<alloy::signers::local::PrivateKeySigner> {
    let key = cli.lez_private_key.as_deref().ok_or_else(|| {
        anyhow::anyhow!("LEZ_PRIVATE_KEY is required to sign and submit consensus updates to LEZ")
    })?;
    key.trim()
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid LEZ_PRIVATE_KEY for {stage}: {e}"))
}

async fn sign_and_send_lez_tx(
    cli: &Cli,
    client: &reqwest::Client,
    instruction: &str,
    extra_digest_bytes: &[u8],
    extra_params: serde_json::Value,
    rpc_id: u64,
) -> anyhow::Result<serde_json::Value> {
    let signer = load_lez_signer(cli, instruction)?;
    let sender_address = signer.address();

    let zone_binding = if let Some(pinned) = cli
        .lez_zone_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(hex_to_32(pinned)?)
    } else if cli.lez_rpc_mode.eq_ignore_ascii_case("v04") {
        Some(fetch_lez_zone_id(cli, client).await?)
    } else {
        None
    };

    let tx_digest = {
        let mut hasher = sha2::Sha256::new();
        if let Some(zone_id) = zone_binding {
            sha2::Digest::update(&mut hasher, b"lez_tx_v04");
            sha2::Digest::update(&mut hasher, zone_id);
        } else {
            sha2::Digest::update(&mut hasher, b"lez_tx_v1");
        }
        sha2::Digest::update(&mut hasher, MOSOO_LEZ_TARGET.as_bytes());
        sha2::Digest::update(&mut hasher, instruction.as_bytes());
        sha2::Digest::update(&mut hasher, cli.eth_chain_id.to_be_bytes());
        sha2::Digest::update(&mut hasher, extra_digest_bytes);
        alloy::primitives::B256::from_slice(&sha2::Digest::finalize(hasher))
    };

    let sig = signer
        .sign_hash(&tx_digest)
        .await
        .map_err(|e| anyhow::anyhow!("Local transaction signing failed for {instruction}: {e}"))?;

    let mut body = match extra_params {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    body.insert("to".to_string(), serde_json::json!(MOSOO_LEZ_TARGET));
    body.insert("instruction".to_string(), serde_json::json!(instruction));
    body.insert("chain_id".to_string(), serde_json::json!(cli.eth_chain_id));
    if let Some(zone_id) = zone_binding {
        body.insert(
            "zone_id".to_string(),
            serde_json::json!(format!("0x{}", hex::encode(zone_id))),
        );
    }
    body.insert(
        "from".to_string(),
        serde_json::json!(format!("{:#x}", sender_address)),
    );
    body.insert(
        "signature".to_string(),
        serde_json::json!(format!("0x{}", hex::encode(sig.as_bytes()))),
    );

    let json = post_lez_jsonrpc(
        cli,
        client,
        "lez_sendTransaction",
        serde_json::Value::Array(vec![serde_json::Value::Object(body)]),
        rpc_id,
    )
    .await?;

    if let Some(err) = json.get("error").filter(|v| !v.is_null()) {
        let err_str = err.to_string();
        if instruction == "begin_update"
            && (err_str.contains("JobAlreadyOpen") || err_str.contains("already active"))
        {
            anyhow::bail!("JobAlreadyOpen");
        }
        anyhow::bail!("LEZ RPC execution error on {instruction}: {}", err);
    }
    Ok(json)
}

pub async fn submit_begin(
    cli: &Cli,
    client: &reqwest::Client,
    update: &LightClientUpdate,
) -> anyhow::Result<u64> {
    let update_json = serde_json::to_string(update)?;
    let update_hex = format!("0x{}", hex::encode(update_json.as_bytes()));
    let resp_json = sign_and_send_lez_tx(
        cli,
        client,
        "begin_update",
        update_json.as_bytes(),
        serde_json::json!({ "data": update_hex }),
        2,
    )
    .await?;

    resp_json
        .get("result")
        .and_then(|r| r.get("job_nonce").or(Some(r)))
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            anyhow::anyhow!("LEZ begin_update response missing valid numeric job_nonce in result")
        })
}

pub async fn submit_miller(
    cli: &Cli,
    client: &reqwest::Client,
    job_nonce: u64,
) -> anyhow::Result<()> {
    let resp_json = sign_and_send_lez_tx(
        cli,
        client,
        "miller_update",
        &job_nonce.to_be_bytes(),
        serde_json::json!({ "job_nonce": job_nonce }),
        3,
    )
    .await?;

    let tx_hash = resp_json
        .get("result")
        .and_then(|r| r.as_str())
        .unwrap_or("confirmed");
    info!(job_nonce = job_nonce, tx_hash = %tx_hash, "MillerUpdate transaction confirmed on LEZ sequencer");
    Ok(())
}

pub async fn submit_finish(
    cli: &Cli,
    client: &reqwest::Client,
    job_nonce: u64,
) -> anyhow::Result<()> {
    let resp_json = sign_and_send_lez_tx(
        cli,
        client,
        "finish_update",
        &job_nonce.to_be_bytes(),
        serde_json::json!({ "job_nonce": job_nonce }),
        4,
    )
    .await?;

    let tx_hash = resp_json
        .get("result")
        .and_then(|r| r.as_str())
        .unwrap_or("confirmed");
    info!(job_nonce = job_nonce, tx_hash = %tx_hash, "FinishUpdate transaction finalized on LEZ sequencer");
    Ok(())
}

#[cfg(test)]
mod tests;
