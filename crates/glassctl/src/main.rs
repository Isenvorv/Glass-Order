mod bridge;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use ed25519_dalek::{SigningKey, VerifyingKey};
use glass_model::AcceptedEntry;
use glass_proto::cell::seal_cell_with_ephemeral;
use glass_proto::digest::{
    beacon_commitment, device_id as derive_device_id, format_fingerprint, leaf_hash, next_root,
    ordered_list_hash, ordered_sort_key, ordering_rule_hash, sha256_tagged, validity_rule_hash,
    Hash32,
};
use glass_proto::intent::Intent;
use glass_proto::types::{
    decode_base64url, decode_compact_receipt, decode_receipt_token, encode_base64url,
    encode_compact_receipt, encode_receipt_token, verify_statement, CounterMode, DeviceDescriptor,
    DomainTagged, EpochClose, EpochOpen, EpochState, Receipt, Signed, Status, RECEIPT_TOKEN_LEN,
};
use glass_proto::{MAX_INTENTS_PER_EPOCH, PROTOCOL_VERSION, SUITE_ID};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use x25519_dalek::EphemeralSecret;

const DABAO_VID: u16 = 0x1d50;
const DABAO_PID: u16 = 0x6197;
const TYPE_CUSTOM: u8 = 0x02;
const TYPE_PROBE: u8 = 0x03;
pub(crate) const TYPE_LIVE_TRAP: u8 = 0x04;
/// Answered by `hostlink` itself (bulkhead state + flight recorder). HID only.
const TYPE_DIAG: u8 = 0x05;

const TOPIC_DEVICE_ENROLLED: &str =
    "0xd198710b3879559f028d62e6119bd2758ebd0de4c6591d90ba504c62a8af36c0";
const TOPIC_CLOSE_POSTED: &str =
    "0xc2505b9ea9b0aef8518823bf46c332768b8a8f827caecd04b6247b856f5b7987";
const TOPIC_CLOSE_DATA: &str = "0xe48069b8a05ce43884a4407d3b48fd7e2c37f11f8c320cb8d6ac48d23ad22c2b";
const TOPIC_ORDERED_LIST: &str =
    "0xdaad1d88d8c665f11e976c77f14c09f9d87840fe2e04091afe1e6ad7e3ed9ce7";
const TOPIC_EXECUTED: &str = "0x4a46fdda7faab031b809d0b80711341cea2b6f51b825916341c44878876093a5";

#[derive(Parser)]
#[command(
    name = "glassctl",
    about = "Host CLI for Glass Order v0.2 open-silicon notary"
)]
struct Cli {
    /// Use USB HID (Dabao hardware, VID 1d50 / PID 6197) instead of TCP emulator
    #[arg(long, global = true)]
    hid: bool,

    /// TCP emulator address
    #[arg(long, global = true, default_value = "127.0.0.1:7600")]
    addr: String,

    /// Directory to store enrolled device descriptor
    #[arg(long, global = true, default_value = ".glassctl")]
    state_dir: PathBuf,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Ping,
    Provision,
    Enroll {
        /// Out-of-band 8-word BIP-39 device fingerprint expected from independent serial console or OLED
        #[arg(long, alias = "expect-words")]
        expect: Option<String>,
    },
    Status,
    DevReset,
    Epoch {
        #[command(subcommand)]
        sub: EpochCmd,
    },
    Intent {
        #[command(subcommand)]
        sub: IntentCmd,
    },
    Receipt {
        #[command(subcommand)]
        sub: ReceiptCmd,
    },
    Demo {
        #[command(subcommand)]
        sub: DemoCmd,
    },
    Export {
        #[arg(long)]
        epoch: u64,
        #[arg(long, default_value = "evidence/live")]
        out: PathBuf,
    },
    Verify {
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        block: Option<PathBuf>,
        #[arg(long, alias = "device-id")]
        expect_device: Option<String>,
        #[arg(long)]
        expect_build: Option<String>,
        #[arg(long)]
        allow_unknown_build: bool,
        #[arg(long)]
        prev_close: Option<PathBuf>,
        #[arg(long)]
        witness_counter: Option<u64>,
        #[arg(long)]
        witness: Option<PathBuf>,
        #[arg(long)]
        update_witness: bool,
        #[arg(long)]
        my_receipt: Vec<PathBuf>,
        #[arg(long)]
        witness_receipts: Option<PathBuf>,
        /// Verify directly from on-chain GlassLog logs via JSON-RPC (e.g. http://127.0.0.1:8545)
        #[arg(long)]
        rpc: Option<String>,
        #[arg(long)]
        contract: Option<String>,
        #[arg(long)]
        epoch: Option<u64>,
    },
    /// Run B2 hardware/emulator boundary probes over HID or TCP (keystore slots, canary RAM, I2C draw/map)
    Probe,
    /// Trigger live mid-epoch Sv32 MMU child-process fault + Keystore/I2C denial & OLED alert (`TYPE_LIVE_TRAP`)
    ProbeIsolation,
    /// Print the flight recorder and bulkhead state from `hostlink` (HID only, never blocks on ordererd)
    Diag,
    /// Run pure-Rust crypto timing benchmark and optional end-to-end submit_cell p50/p95 latency (Flaw #11)
    Bench {
        #[arg(long, default_value_t = 1000)]
        hashes: u32,
        #[arg(long, default_value_t = 100)]
        signs: u32,
        /// Measure N sequential encrypted submit_cell round-trips (device must be in Open epoch or idle)
        #[arg(long, default_value_t = 0)]
        e2e: usize,
    },
    /// Execute a board experiment on PID 8 `smoke-runner` / `smoke-posture` over HID (`L14`)
    Smoke {
        /// Smoke name: conformance-ram | bio-fifo | bio-cycles | bio-fence | bio-panel | witness-bench | oled | posture
        name: String,
        #[arg(long, default_value_t = 0x474C_4153)]
        seed: u64,
        #[arg(long, default_value_t = 24)]
        steps: usize,
        #[arg(long, default_value_t = 64)]
        iterations: u32,
        /// Optional path to write JSON smoke response
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Operational edge harnesses: silence | arrival | first-contact | time | silicon | self-report | all
    Problem {
        #[arg(value_name = "NAME")]
        name: String,
        #[arg(long)]
        drop_before_device: bool,
    },
    Host {
        #[command(subcommand)]
        sub: HostCmd,
    },
    /// Serve the local Honesty Machine UI + authenticated loopback API bridge
    Serve {
        #[arg(long, default_value_t = 8787)]
        port: u16,
        #[arg(long, default_value = "web")]
        web_dir: PathBuf,
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        #[arg(long)]
        read_only: bool,
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum HostCmd {
    Execute {
        #[arg(long)]
        accepted: PathBuf,
        #[arg(long, default_value = "honest")]
        mode: String,
        #[arg(long)]
        omit: Option<u64>,
        #[arg(long)]
        inject: Option<String>,
        #[arg(long)]
        reorder: Option<String>,
        #[arg(long)]
        duplicate: Option<u64>,
        #[arg(long, default_value = "block.json")]
        out: PathBuf,
    },
    PostClose {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        contract: String,
        #[arg(long)]
        close: PathBuf,
        /// Optional accepted.json to post full M3 CloseData + OrderedList via postCloseFull
        #[arg(long)]
        accepted: Option<PathBuf>,
    },
    EnrollChain {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        contract: String,
        #[arg(long)]
        descriptor: Option<PathBuf>,
    },
    ExecuteChain {
        #[arg(long, default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long)]
        contract: String,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        block: PathBuf,
    },
}

#[derive(Subcommand)]
enum EpochCmd {
    Open,
    Close,
}

#[derive(Subcommand)]
enum IntentCmd {
    Send {
        #[arg(long)]
        user: String,
        #[arg(long)]
        message: String,
        #[arg(long, default_value_t = 1)]
        nonce: u64,
        /// Optional path to write compact 323-byte receipt QR SVG (M1)
        #[arg(long)]
        qr_out: Option<PathBuf>,
    },
    /// Fetch a previously issued signed receipt read-only by tx_id (F10)
    Get {
        #[arg(long)]
        tx_id: String,
    },
}

#[derive(Subcommand)]
enum ReceiptCmd {
    /// Encode signed receipt JSON into compact base64url (~431 chars) and QR SVG (M1)
    Qr {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum DemoCmd {
    /// Simulate M2 Front-run Roulette with ASCII histogram, chi-square, and negative control
    Roulette {
        #[arg(long, default_value_t = 100_000)]
        trials: usize,
        #[arg(long, default_value_t = 16)]
        intents: usize,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd")]
enum OrdererRequest {
    Ping,
    Provision,
    GetDescriptor,
    OpenEpoch,
    SubmitCell { cell: Vec<u8> },
    GetReceipt { tx_id: Vec<u8> },
    CloseEpoch,
    ExportEpoch { epoch: u64 },
    ChallengeStatus { nonce: Vec<u8> },
    DevArchiveReset,
    BenchCrypto { hashes: u32, signs: u32 },
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind")]
enum OrdererResponse {
    OkPong,
    OkDescriptor {
        descriptor: DeviceDescriptor,
    },
    OkEpochOpen {
        open: Signed<EpochOpen>,
    },
    OkReceipt {
        receipt: Signed<Receipt>,
    },
    OkEpochClose {
        close: Signed<EpochClose>,
    },
    OkExport {
        open: Signed<EpochOpen>,
        accepted: Vec<AcceptedEntry>,
        receipts: Vec<Signed<Receipt>>,
        close: Signed<EpochClose>,
    },
    OkStatus {
        status: Signed<Status>,
    },
    OkReset,
    OkBench {
        hashes: u32,
        hash_ms: u64,
        signs: u32,
        sign_ms: u64,
        sha256_impl: String,
        ed25519_impl: String,
    },
    Busy {
        message: String,
    },
    Err {
        code: u8,
        message: String,
    },
}

fn call_raw_payload(cli: &Cli, payload: &[u8]) -> Result<Vec<u8>, String> {
    call_raw_typed(cli, TYPE_CUSTOM, payload)
}

/// One process-wide device lock. The transport carries a single request at a
/// time and has no way to demultiplex replies, so two concurrent callers (for
/// example the web UI's status poll and a button action served by the bridge)
/// would each read the other's reply; the sequence-tagged bulkhead drops the
/// mismatch and the loser waits until its timeout. Serializing here keeps the
/// wire one-in-one-out without changing any protocol behavior.
static DEVICE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Send one frame with an explicit type byte and return the reply payload
/// (the type byte is stripped). `TYPE_DIAG` is answered by `hostlink` itself.
fn call_raw_typed(cli: &Cli, frame_type: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    let _device = DEVICE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let frame_len = (1 + payload.len()) as u32;
    let mut frame = Vec::with_capacity(4 + 1 + payload.len());
    frame.extend_from_slice(&frame_len.to_be_bytes());
    frame.push(frame_type);
    frame.extend_from_slice(payload);

    let resp_payload = if cli.hid {
        let api = hidapi::HidApi::new().map_err(|e| format!("hidapi init: {e}"))?;
        let dev = api
            .open(DABAO_VID, DABAO_PID)
            .map_err(|e| format!("open Dabao HID ({DABAO_VID:04x}:{DABAO_PID:04x}): {e}"))?;
        for chunk in frame.chunks(64) {
            let mut pkt = [0u8; 65];
            pkt[1..1 + chunk.len()].copy_from_slice(chunk);
            dev.write(&pkt).map_err(|e| format!("hid write: {e}"))?;
        }
        // Opt-in wire trace (`GLASSCTL_HID_TRACE=1`): timestamp every report so a
        // wedge can be attributed to device-silence vs client parsing.
        let trace = std::env::var_os("GLASSCTL_HID_TRACE").is_some();
        let t00 = std::time::Instant::now();
        if trace {
            eprintln!(
                "[hid-trace] wrote frame type=0x{frame_type:02x} len={}",
                frame.len()
            );
        }
        let mut rx = Vec::new();
        let mut expected_len: Option<usize> = None;
        loop {
            let mut buf = [0u8; 64];
            let n = dev
                // Mutating ops (journal sync + signing) can take seconds on
                // RV32/RRAM; abandoning one mid-flight wedges the device's reply
                // path. Wait generously for the first chunk.
                .read_timeout(&mut buf, 120_000)
                .map_err(|e| format!("hid read: {e}"))?;
            if trace {
                eprintln!(
                    "[hid-trace] +{}ms read n={} head={:02x?}",
                    t00.elapsed().as_millis(),
                    n,
                    &buf[..n.min(10)]
                );
            }
            if n == 0 {
                return Err("hid read timeout".into());
            }
            rx.extend_from_slice(&buf[..n]);
            if expected_len.is_none() && rx.len() >= 4 {
                let len = u32::from_be_bytes([rx[0], rx[1], rx[2], rx[3]]) as usize;
                if len == 0 || len > 131_072 {
                    return Err(format!("invalid HID response length: {len}"));
                }
                expected_len = Some(len);
            }
            if let Some(flen) = expected_len {
                if rx.len() >= 4 + flen {
                    if rx[4] != frame_type {
                        return Err(format!("unexpected frame type 0x{:02x}", rx[4]));
                    }
                    break rx[5..4 + flen].to_vec();
                }
            }
        }
    } else {
        let mut stream =
            TcpStream::connect(&cli.addr).map_err(|e| format!("connect {}: {e}", cli.addr))?;
        stream.write_all(&frame).map_err(|e| e.to_string())?;
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        let flen = u32::from_be_bytes(hdr) as usize;
        let mut buf = vec![0u8; flen];
        stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
        if buf[0] != frame_type {
            return Err(format!("unexpected frame type 0x{:02x}", buf[0]));
        }
        buf[1..].to_vec()
    };
    Ok(resp_payload)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SmokeRequest {
    name: String,
    seed: u64,
    steps: usize,
    iterations: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SmokeResponse {
    name: String,
    ok: bool,
    summary: String,
    metrics: serde_json::Value,
}

fn execute_smoke_with_transport<F>(req: &SmokeRequest, send: F) -> Result<SmokeResponse, String>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    let mut payload = Vec::from(&b"SMK1"[..]);
    ciborium::into_writer(req, &mut payload).map_err(|e| e.to_string())?;
    let resp_bytes = send(&payload)?;
    let resp: SmokeResponse =
        ciborium::from_reader(resp_bytes.as_slice()).map_err(|e| format!("bad smoke CBOR: {e}"))?;
    Ok(resp)
}

fn call_device(cli: &Cli, req: &OrdererRequest) -> Result<OrdererResponse, String> {
    let mut payload = Vec::new();
    ciborium::into_writer(req, &mut payload).map_err(|e| e.to_string())?;
    let resp_payload = call_raw_payload(cli, &payload)?;

    let resp: OrdererResponse =
        ciborium::from_reader(resp_payload.as_slice()).map_err(|e| e.to_string())?;
    if let OrdererResponse::Busy { message } = resp {
        return Err(format!("BUSY: {message}"));
    }
    if let OrdererResponse::Err { code, message } = resp {
        return Err(format!("device error (code={code}): {message}"));
    }
    Ok(resp)
}

fn load_descriptor(cli: &Cli) -> Result<DeviceDescriptor, String> {
    let p = cli.state_dir.join("descriptor.json");
    let txt = fs::read_to_string(&p)
        .map_err(|_| "DEVICE_NOT_ENROLLED: run `glassctl enroll`".to_string())?;
    serde_json::from_str(&txt).map_err(|e| e.to_string())
}

fn to_hex_json<T: Serialize>(v: &T) -> serde_json::Value {
    fn convert(val: &mut serde_json::Value) {
        match val {
            serde_json::Value::Object(map) => {
                for (k, child) in map.iter_mut() {
                    if let serde_json::Value::Array(arr) = child {
                        let is_byte_field = k == "signature"
                            || matches!(
                                k.as_str(),
                                "device_id"
                                    | "previous_close_hash"
                                    | "validity_rule_hash"
                                    | "ordering_rule_hash"
                                    | "build_id"
                                    | "boot_report_hash"
                                    | "encryption_epoch_public_key"
                                    | "beacon_commitment"
                                    | "beacon"
                                    | "tx_id"
                                    | "cell_hash"
                                    | "transcript_root"
                                    | "final_transcript_root"
                                    | "ordered_list_hash"
                                    | "challenge_nonce"
                            );
                        if is_byte_field
                            && arr
                                .iter()
                                .all(|x| x.as_u64().map(|n| n <= 255).unwrap_or(false))
                        {
                            let bytes: Vec<u8> =
                                arr.iter().map(|x| x.as_u64().unwrap() as u8).collect();
                            *child = serde_json::Value::String(hex::encode(bytes));
                            continue;
                        }
                    }
                    convert(child);
                }
            }
            serde_json::Value::Array(arr) => {
                for child in arr.iter_mut() {
                    convert(child);
                }
            }
            _ => {}
        }
    }
    let mut j = serde_json::to_value(v).unwrap();
    convert(&mut j);
    j
}

fn parse_signed_flex<T: serde::de::DeserializeOwned>(raw: &str) -> Result<Signed<T>, String> {
    fn normalize(v: &mut serde_json::Value) {
        if let serde_json::Value::Object(map) = v {
            for (k, val) in map.iter_mut() {
                if let serde_json::Value::String(s) = val {
                    let is_hex_bytes = k == "signature"
                        || matches!(
                            k.as_str(),
                            "device_id"
                                | "previous_close_hash"
                                | "validity_rule_hash"
                                | "ordering_rule_hash"
                                | "build_id"
                                | "boot_report_hash"
                                | "encryption_epoch_public_key"
                                | "beacon_commitment"
                                | "beacon"
                                | "tx_id"
                                | "cell_hash"
                                | "transcript_root"
                                | "final_transcript_root"
                                | "ordered_list_hash"
                                | "challenge_nonce"
                        );
                    if is_hex_bytes {
                        if let Ok(bytes) = hex::decode(s.trim_start_matches("0x")) {
                            *val = serde_json::Value::Array(
                                bytes.into_iter().map(serde_json::Value::from).collect(),
                            );
                        }
                    }
                } else {
                    normalize(val);
                }
            }
        }
    }
    let mut v: serde_json::Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    normalize(&mut v);
    serde_json::from_value(v).map_err(|e| e.to_string())
}

fn json_rpc_call(
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let trimmed = rpc_url.trim_start_matches("http://");
    let (host_port, path) = match trimmed.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (trimmed, "/".to_string()),
    };
    let req_body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    })
    .to_string();
    let http_req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        req_body.len(),
        req_body
    );
    let mut stream =
        TcpStream::connect(host_port).map_err(|e| format!("rpc connect {host_port}: {e}"))?;
    stream
        .write_all(http_req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| e.to_string())?;
    let body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .ok_or("malformed HTTP RPC response")?;
    let parsed: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("rpc json: {e} ({body})"))?;
    if let Some(err) = parsed.get("error") {
        return Err(format!("rpc error: {err}"));
    }
    parsed
        .get("result")
        .cloned()
        .ok_or_else(|| "missing rpc result".into())
}

fn abi_u64_word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn hex_to_bytes32(s: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(s.trim_start_matches("0x")).map_err(|e| e.to_string())?;
    b.try_into()
        .map_err(|_| "expected 32 hex bytes".to_string())
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct WitnessStore {
    #[serde(default)]
    counters: BTreeMap<String, u64>,
    #[serde(default)]
    suites: BTreeMap<String, u8>,
}

fn load_witness(path: Option<&Path>) -> Result<WitnessStore, String> {
    if let Some(p) = path {
        if p.exists() {
            let txt = fs::read_to_string(p).map_err(|e| e.to_string())?;
            return serde_json::from_str(&txt).map_err(|e| e.to_string());
        }
    }
    Ok(WitnessStore::default())
}

fn save_witness(path: &Path, w: &WitnessStore) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, serde_json::to_string_pretty(w).unwrap()).map_err(|e| e.to_string())
}

fn check_suite_or_exit(sid: u8, dev_id: &str, witness: &WitnessStore, ctx: &str) {
    if sid != SUITE_ID {
        println!("[FAIL] UNSUPPORTED_SUITE: {ctx} suite={sid}");
        std::process::exit(3);
    }
    let min_suite = *witness.suites.get(dev_id).unwrap_or(&0);
    if sid < min_suite {
        println!("[FAIL] SUITE_DOWNGRADE: {ctx} suite={sid} < witness suite={min_suite}");
        std::process::exit(3);
    }
}

fn load_receipt_input(path: &Path) -> Result<Signed<Receipt>, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        parse_signed_flex(trimmed)
    } else if trimmed.starts_with("GO1.") {
        decode_receipt_token(trimmed)
            .map(|(r, _, _)| r)
            .map_err(|e| format!("receipt token decode: {e}"))
    } else {
        let bytes =
            decode_base64url(trimmed).map_err(|e| format!("base64url receipt decode: {e}"))?;
        if bytes.len() == RECEIPT_TOKEN_LEN {
            decode_receipt_token(trimmed)
                .map(|(r, _, _)| r)
                .map_err(|e| format!("receipt token decode: {e}"))
        } else {
            decode_compact_receipt(&bytes).map_err(|e| format!("compact receipt decode: {e}"))
        }
    }
}

fn validate_open_against_status(
    open: &Signed<EpochOpen>,
    status: &Signed<Status>,
    vk: &VerifyingKey,
    expected_device_id: &[u8; 32],
) -> Result<(), String> {
    verify_statement(open, vk).map_err(|e| format!("cached EpochOpen sig invalid: {e}"))?;
    verify_statement(status, vk).map_err(|e| format!("status sig invalid: {e}"))?;
    if open.body.device_id != *expected_device_id || status.body.device_id != *expected_device_id {
        return Err("DEVICE_NOT_ENROLLED: open/status device_id mismatch".into());
    }
    if status.body.rollback_detected || status.body.state != EpochState::Open {
        return Err(format!(
            "device not in Open state ({:?})",
            status.body.state
        ));
    }
    if open.body.epoch != status.body.epoch {
        return Err(format!(
            "stale EpochOpen: cached epoch {} != device epoch {}",
            open.body.epoch, status.body.epoch
        ));
    }
    if open.body.beacon_commitment != status.body.beacon_commitment {
        return Err("stale or replayed EpochOpen: beacon_commitment != device Status".into());
    }
    if open.body.validity_rule_hash != validity_rule_hash()
        || open.body.ordering_rule_hash != ordering_rule_hash()
    {
        return Err("EpochOpen rule hash mismatch".into());
    }
    Ok(())
}

fn verify_prior_close_link(
    open: &EpochOpen,
    prev_close: Option<&Signed<EpochClose>>,
    vk: &VerifyingKey,
) -> Result<(), String> {
    if open.epoch <= 1 {
        if open.previous_close_hash != [0u8; 32] {
            return Err("epoch 1 previous_close_hash must be zero".into());
        }
        return Ok(());
    }
    let Some(prev) = prev_close else {
        return Err(format!(
            "PREV_CLOSE_MISSING (unattributable): epoch {} references close {}.. for epoch {}, which is unavailable",
            open.epoch,
            hex::encode(&open.previous_close_hash[..6]),
            open.epoch - 1
        ));
    };
    verify_statement(prev, vk)
        .map_err(|e| format!("PREV_CLOSE_MISSING: previous close sig invalid: {e}"))?;
    let expected = sha256_tagged(b"GO-CLOSE-HASH-v2", &[&prev.body.to_signing_bytes()]);
    if prev.body.epoch != open.epoch - 1 || expected != open.previous_close_hash {
        return Err(
            "PREV_CLOSE_MISSING: prior close does not match EpochOpen.previous_close_hash".into(),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_external_receipt(
    r: &Signed<Receipt>,
    label: &str,
    vk: &VerifyingKey,
    expected_dev_id: &Hash32,
    epoch: u64,
    build_id: &Hash32,
    final_ordered_ids: &[Hash32],
    seq_by_tx: &BTreeMap<Hash32, u64>,
    roots_by_seq: Option<&BTreeMap<u64, Hash32>>,
    exec_ids: Option<&[Hash32]>,
    witness: &WitnessStore,
) -> bool {
    let dev_hex = hex::encode(expected_dev_id);
    check_suite_or_exit(
        r.body.suite_id,
        &dev_hex,
        witness,
        &format!("receipt {label}"),
    );

    let sig_ok = verify_statement(r, vk).is_ok();
    let seq = r.body.sequence;
    let mut meta_ok = r.body.protocol_version == PROTOCOL_VERSION
        && r.body.device_id == *expected_dev_id
        && r.body.epoch == epoch
        && r.body.validity_rule_hash == validity_rule_hash()
        && r.body.ordering_rule_hash == ordering_rule_hash()
        && r.body.build_id == *build_id;
    if let Some(roots) = roots_by_seq {
        if let Some(exp_root) = roots.get(&seq) {
            meta_ok &= r.body.transcript_root == *exp_root;
        }
    }
    let auth_ok = sig_ok && meta_ok;
    let tx_hex = hex::encode(r.body.tx_id);
    println!(
        "RECEIPT_AUTHENTIC ({label}): {} (acceptance seq {seq}, tx {}...)",
        if auth_ok { "YES" } else { "NO" },
        &tx_hex[..12]
    );

    let pos_opt = final_ordered_ids.iter().position(|id| id == &r.body.tx_id);
    let in_close = pos_opt.is_some();
    if let Some(pos0) = pos_opt {
        let acc_seq = seq_by_tx.get(&r.body.tx_id).copied().unwrap_or(seq);
        println!(
            "INCLUDED_IN_FINAL_CLOSE ({label}): YES (acceptance seq {acc_seq}, final shuffled pos {})",
            pos0 + 1
        );
    } else {
        println!(
            "[FAIL] OMISSION_AT_CLOSE ({label}): authentic receipt for {}... missing from signed close",
            &tx_hex[..12]
        );
        println!("INCLUDED_IN_FINAL_CLOSE ({label}): NO");
    }

    let exec_ok = if let Some(ex) = exec_ids {
        let in_ex = ex.contains(&r.body.tx_id);
        println!(
            "PRESENT_IN_EXECUTION ({label}): {}",
            if in_ex { "YES" } else { "NO" }
        );
        if !in_ex && in_close {
            println!(
                "[FAIL] omission: held receipt {}... excluded from execution",
                &tx_hex[..12]
            );
        }
        in_ex
    } else {
        println!("PRESENT_IN_EXECUTION ({label}): UNCHECKED (no executed block provided)");
        true
    };
    auth_ok && in_close && exec_ok
}

#[allow(clippy::too_many_arguments)]
fn verify_rpc_cmd(
    rpc_url: &str,
    contract: &str,
    epoch: u64,
    expect_device: Option<&str>,
    bundle: Option<&Path>,
    prev_close: Option<&Path>,
    witness_path: Option<&Path>,
    update_witness: bool,
    my_receipts: &[PathBuf],
) -> Result<(), String> {
    let mut witness = load_witness(witness_path)?;
    let pinned_str = expect_device
        .ok_or("--expect-device <DEVICE_ID_HEX> (or enrolled descriptor) required with --rpc")?
        .trim_start_matches("0x")
        .to_lowercase();
    let pinned_bytes = hex_to_bytes32(&pinned_str)?;

    let logs = json_rpc_call(
        rpc_url,
        "eth_getLogs",
        serde_json::json!([{
            "fromBlock": "0x0",
            "toBlock": "latest",
            "address": contract
        }]),
    )?;
    let arr = logs.as_array().ok_or("eth_getLogs result not array")?;

    let mut enrolled_keys: Option<([u8; 32], [u8; 32], u8)> = None;
    let mut closes_posted: HashSet<(String, String, String)> = HashSet::new();
    let mut close_datas: HashSet<(Vec<u8>, Vec<u8>)> = HashSet::new();
    let mut ordered_lists: Vec<Vec<[u8; 32]>> = Vec::new();
    let mut executed: BTreeMap<(u64, u64), (u64, [u8; 32])> = BTreeMap::new();
    let mut ok = true;

    for log in arr {
        let topics = log["topics"].as_array().ok_or("missing topics")?;
        if topics.is_empty() {
            continue;
        }
        let t0 = topics[0].as_str().unwrap_or("");
        let data = hex::decode(log["data"].as_str().unwrap_or("").trim_start_matches("0x"))
            .map_err(|e| e.to_string())?;
        if t0.eq_ignore_ascii_case(TOPIC_DEVICE_ENROLLED) && topics.len() >= 2 {
            let log_dev = topics[1]
                .as_str()
                .unwrap_or("")
                .trim_start_matches("0x")
                .to_lowercase();
            if enrolled_keys.is_none() && log_dev == pinned_str && data.len() >= 96 {
                let spk: [u8; 32] = data[0..32].try_into().unwrap();
                let epk: [u8; 32] = data[32..64].try_into().unwrap();
                let sid = data[95];
                if derive_device_id(&spk, &epk, sid) == pinned_bytes {
                    enrolled_keys = Some((spk, epk, sid));
                }
            }
        } else if t0.eq_ignore_ascii_case(TOPIC_CLOSE_POSTED) && topics.len() >= 3 {
            let log_epoch = u64::from_str_radix(
                topics[2].as_str().unwrap_or("0").trim_start_matches("0x"),
                16,
            )
            .unwrap_or(0);
            if log_epoch == epoch && data.len() >= 64 {
                let dev = topics[1]
                    .as_str()
                    .unwrap_or("")
                    .trim_start_matches("0x")
                    .to_lowercase();
                closes_posted.insert((dev, hex::encode(&data[0..32]), hex::encode(&data[32..64])));
            }
        } else if t0.eq_ignore_ascii_case(TOPIC_CLOSE_DATA) && topics.len() >= 3 {
            let log_epoch = u64::from_str_radix(
                topics[2].as_str().unwrap_or("0").trim_start_matches("0x"),
                16,
            )
            .unwrap_or(0);
            if log_epoch == epoch && data.len() >= 64 {
                let off_c = u64::from_be_bytes(data[24..32].try_into().unwrap()) as usize;
                let off_s = u64::from_be_bytes(data[56..64].try_into().unwrap()) as usize;
                if off_c + 32 <= data.len() && off_s + 32 <= data.len() {
                    let len_c = u64::from_be_bytes(data[off_c + 24..off_c + 32].try_into().unwrap())
                        as usize;
                    let len_s = u64::from_be_bytes(data[off_s + 24..off_s + 32].try_into().unwrap())
                        as usize;
                    if off_c + 32 + len_c <= data.len() && off_s + 32 + len_s <= data.len() {
                        close_datas.insert((
                            data[off_c + 32..off_c + 32 + len_c].to_vec(),
                            data[off_s + 32..off_s + 32 + len_s].to_vec(),
                        ));
                    }
                }
            }
        } else if t0.eq_ignore_ascii_case(TOPIC_ORDERED_LIST) && topics.len() >= 2 {
            let log_epoch = u64::from_str_radix(
                topics[1].as_str().unwrap_or("0").trim_start_matches("0x"),
                16,
            )
            .unwrap_or(0);
            if log_epoch == epoch && data.len() >= 32 {
                let off_arr = u64::from_be_bytes(data[24..32].try_into().unwrap()) as usize;
                if off_arr + 32 <= data.len() {
                    let n = u64::from_be_bytes(data[off_arr + 24..off_arr + 32].try_into().unwrap())
                        as usize;
                    if n <= MAX_INTENTS_PER_EPOCH * 4 && off_arr + 32 + 32 * n <= data.len() {
                        let items = (0..n)
                            .map(|i| {
                                data[off_arr + 32 + 32 * i..off_arr + 64 + 32 * i]
                                    .try_into()
                                    .unwrap()
                            })
                            .collect();
                        ordered_lists.push(items);
                    }
                }
            }
        } else if t0.eq_ignore_ascii_case(TOPIC_EXECUTED) && topics.len() >= 4 {
            let log_epoch = u64::from_str_radix(
                topics[1].as_str().unwrap_or("0").trim_start_matches("0x"),
                16,
            )
            .unwrap_or(0);
            if log_epoch == epoch {
                let idx = u64::from_str_radix(
                    topics[2].as_str().unwrap_or("0").trim_start_matches("0x"),
                    16,
                )
                .unwrap_or(0);
                let tx_id = hex_to_bytes32(topics[3].as_str().unwrap_or(""))?;
                let blk_n = u64::from_str_radix(
                    log["blockNumber"]
                        .as_str()
                        .unwrap_or("0x0")
                        .trim_start_matches("0x"),
                    16,
                )
                .unwrap_or(0);
                let log_n = u64::from_str_radix(
                    log["logIndex"]
                        .as_str()
                        .unwrap_or("0x0")
                        .trim_start_matches("0x"),
                    16,
                )
                .unwrap_or(0);
                executed.insert((blk_n, log_n), (idx, tx_id));
            }
        }
    }

    let Some((spk, _epk, sid)) = enrolled_keys else {
        println!(
            "[FAIL] INCOMPLETE / DEVICE_NOT_ENROLLED: no valid DeviceEnrolled log for {pinned_str}"
        );
        return Err("missing DeviceEnrolled".into());
    };
    check_suite_or_exit(sid, &pinned_str, &witness, "on-chain DeviceEnrolled");
    let vk = VerifyingKey::from_bytes(&spk).map_err(|e| e.to_string())?;
    println!(
        "[ok] on-chain DeviceEnrolled keys derive pinned device_id ({}..)",
        &pinned_str[..12]
    );

    // Flaw #5: filter unauthenticated GlassLog spam before checking EQUIVOCATION or INCOMPLETE.
    let mut valid_close_datas: HashSet<(Vec<u8>, Vec<u8>)> = HashSet::new();
    let mut spam_events = 0usize;
    let mut valid_close_pairs: HashSet<(String, String)> = HashSet::new();
    let mut valid_list_hashes: HashSet<[u8; 32]> = HashSet::new();
    for (c_bytes, s_bytes) in &close_datas {
        let Ok(c_body) = EpochClose::decode_fixed(c_bytes) else {
            spam_events += 1;
            continue;
        };
        if c_body.suite_id != sid {
            spam_events += 1;
            continue;
        }
        let signed_close = Signed {
            body: c_body.clone(),
            signature: s_bytes.clone(),
        };
        if verify_statement(&signed_close, &vk).is_err()
            || c_body.protocol_version != PROTOCOL_VERSION
            || c_body.device_id != pinned_bytes
            || c_body.epoch != epoch
            || c_body.validity_rule_hash != validity_rule_hash()
            || c_body.ordering_rule_hash != ordering_rule_hash()
        {
            spam_events += 1;
            continue;
        }
        let chash = hex::encode(sha256_tagged(b"GO-CLOSE-HASH-v2", &[c_bytes]));
        valid_close_pairs.insert((chash, hex::encode(c_body.ordered_list_hash)));
        valid_list_hashes.insert(c_body.ordered_list_hash);
        valid_close_datas.insert((c_bytes.clone(), s_bytes.clone()));
    }

    let valid_closes_posted: HashSet<(String, String, String)> = closes_posted
        .iter()
        .filter(|(dev, ch, lh)| {
            let keep = dev == &pinned_str && valid_close_pairs.contains(&(ch.clone(), lh.clone()));
            if !keep {
                spam_events += 1;
            }
            keep
        })
        .cloned()
        .collect();
    let valid_ordered_lists: Vec<Vec<[u8; 32]>> = ordered_lists
        .iter()
        .filter(|items| {
            let keep = valid_list_hashes.contains(&ordered_list_hash(items));
            if !keep {
                spam_events += 1;
            }
            keep
        })
        .cloned()
        .collect();
    if spam_events > 0 {
        println!("[info] ignored {spam_events} unauthenticated/spam GlassLog event(s)");
    }

    if valid_closes_posted.is_empty()
        || valid_close_datas.is_empty()
        || valid_ordered_lists.is_empty()
    {
        println!("[FAIL] INCOMPLETE: missing authenticated ClosePosted/CloseData/OrderedList logs for epoch {epoch}");
        return Err("INCOMPLETE".into());
    }
    let unique_lists: HashSet<&Vec<[u8; 32]>> = valid_ordered_lists.iter().collect();
    if valid_closes_posted.len() > 1 || valid_close_datas.len() > 1 || unique_lists.len() > 1 {
        println!("[FAIL] EQUIVOCATION: conflicting validly signed close/order logs posted on chain for epoch {epoch}");
        return Err("EQUIVOCATION".into());
    }

    let (chain_dev, chain_close_hash, chain_list_hash) = valid_closes_posted.iter().next().unwrap();
    let (c_bytes, _s_bytes) = valid_close_datas.iter().next().unwrap();
    let c_body = EpochClose::decode_fixed(c_bytes).map_err(|e| format!("bad CloseData: {e}"))?;
    check_suite_or_exit(c_body.suite_id, &pinned_str, &witness, "on-chain CloseData");
    println!("[ok] on-chain CloseData Ed25519 signature valid (spam filtered)");
    let ordered_lists = valid_ordered_lists;

    let actual_chash = hex::encode(sha256_tagged(b"GO-CLOSE-HASH-v2", &[c_bytes]));
    if chain_dev != &pinned_str
        || chain_close_hash != &actual_chash
        || &hex::encode(c_body.ordered_list_hash) != chain_list_hash
    {
        println!("[FAIL] EQUIVOCATION: ClosePosted hashes contradict signed CloseData");
        ok = false;
    }

    if c_body.closing_counter_value < c_body.opening_counter_value
        || (c_body.counter_mode == CounterMode::Epoch
            && c_body.closing_counter_value != c_body.opening_counter_value + 1)
    {
        println!("[FAIL] ROLLBACK: invalid on-chain counter progression");
        ok = false;
    }
    if let Some(w_ctr) = witness.counters.get(&pinned_str).copied() {
        if w_ctr > c_body.closing_counter_value {
            println!(
                "[FAIL] ROLLBACK: persisted witness counter {w_ctr} ahead of chain {}",
                c_body.closing_counter_value
            );
            ok = false;
        }
    } else if witness_path.is_none() {
        println!("[UNCHECKED] persisted witness state (pass --witness)");
    }

    if let Some(p_path) = prev_close {
        let prev: Signed<EpochClose> =
            parse_signed_flex(&fs::read_to_string(p_path).map_err(|e| e.to_string())?)?;
        check_suite_or_exit(prev.body.suite_id, &pinned_str, &witness, "prev_close");
        let exp_prev = sha256_tagged(b"GO-CLOSE-HASH-v2", &[&prev.body.to_signing_bytes()]);
        if verify_statement(&prev, &vk).is_err()
            || c_body.previous_close_hash != exp_prev
            || epoch != prev.body.epoch + 1
        {
            println!("[FAIL] previous_close_hash chain mismatch");
            ok = false;
        } else {
            println!("[ok] previous_close_hash chains cleanly to prior EpochClose");
        }
    } else if epoch == 1 && c_body.previous_close_hash != [0u8; 32] {
        println!("[FAIL] epoch 1 previous_close_hash must be zero");
        ok = false;
    } else if epoch > 1 {
        println!("[UNCHECKED] previous close chaining (pass --prev-close)");
    }

    let ordered_ids = &ordered_lists[0];
    if ordered_ids.len() > MAX_INTENTS_PER_EPOCH
        || ordered_ids.len() as u64 != c_body.accepted_count
    {
        println!(
            "[FAIL] on-chain OrderedList count {} != accepted_count {}",
            ordered_ids.len(),
            c_body.accepted_count
        );
        ok = false;
    }
    if ordered_list_hash(ordered_ids) == c_body.ordered_list_hash {
        println!(
            "[ok] on-chain OrderedList ({} txs) matches signed ordered_list_hash",
            ordered_ids.len()
        );
    } else {
        println!("[FAIL] on-chain OrderedList hash contradicts CloseData");
        ok = false;
    }

    let mut exec_ids = Vec::with_capacity(executed.len());
    let mut exec_set = HashSet::new();
    let mut dup = false;
    for (pos, (_k, (idx, tid))) in executed.iter().enumerate() {
        if *idx != pos as u64 + 1 {
            println!(
                "[FAIL] on-chain Executed index gap: expected {}, got {idx}",
                pos + 1
            );
            ok = false;
        }
        if !exec_set.insert(*tid) {
            dup = true;
        }
        exec_ids.push(*tid);
    }
    if dup {
        println!("[FAIL] DUPLICATE_EXECUTION on chain");
        ok = false;
    }
    let ord_set: HashSet<[u8; 32]> = ordered_ids.iter().copied().collect();
    for (i, t) in ordered_ids.iter().enumerate() {
        if !exec_set.contains(t) {
            println!(
                "[FAIL] OMISSION ON CHAIN: pos {} ({}..) missing",
                i + 1,
                &hex::encode(t)[..12]
            );
            ok = false;
        }
    }
    for t in &exec_ids {
        if !ord_set.contains(t) {
            println!(
                "[FAIL] INJECTION ON CHAIN: {}.. not in OrderedList",
                &hex::encode(t)[..12]
            );
            ok = false;
        }
    }
    if &exec_ids == ordered_ids {
        println!(
            "[ok] on-chain Executed logs match signed OrderedList exactly ({} txs)",
            exec_ids.len()
        );
    } else if exec_set == ord_set && !dup {
        println!("[FAIL] REORDERING ON CHAIN: Executed order contradicts OrderedList");
        ok = false;
    }

    for rp in my_receipts {
        let r_stmt = load_receipt_input(rp)?;
        let label = format!(
            "my-receipt:{}",
            rp.file_name().unwrap_or_default().to_string_lossy()
        );
        if !check_external_receipt(
            &r_stmt,
            &label,
            &vk,
            &pinned_bytes,
            epoch,
            &c_body.build_id,
            ordered_ids,
            &BTreeMap::new(),
            None,
            Some(&exec_ids),
            &witness,
        ) {
            ok = false;
        }
    }

    if let Some(bdir) = bundle {
        verify_bundle_cmd(
            bdir,
            None,
            Some(&pinned_str),
            None,
            false,
            prev_close,
            None,
            witness_path,
            false,
            &[],
            None,
        )?;
    }

    if ok && update_witness {
        if let Some(wp) = witness_path {
            let cur_c = witness.counters.get(&pinned_str).copied().unwrap_or(0);
            witness
                .counters
                .insert(pinned_str.clone(), cur_c.max(c_body.closing_counter_value));
            let cur_s = witness.suites.get(&pinned_str).copied().unwrap_or(0);
            witness
                .suites
                .insert(pinned_str, cur_s.max(c_body.suite_id));
            save_witness(wp, &witness)?;
            println!("[ok] updated witness store ({})", wp.display());
        }
    }

    if !ok {
        return Err("on-chain verification failed".into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn verify_bundle_cmd(
    bundle: &Path,
    block: Option<&Path>,
    expect_device: Option<&str>,
    expect_build: Option<&str>,
    allow_unknown_build: bool,
    prev_close: Option<&Path>,
    witness_counter: Option<u64>,
    witness_path: Option<&Path>,
    update_witness: bool,
    my_receipts: &[PathBuf],
    witness_receipts: Option<&Path>,
) -> Result<(), String> {
    let mut ok = true;
    let mut witness = load_witness(witness_path)?;
    #[derive(Deserialize)]
    struct DevPkJson {
        device_id: String,
        signing_public_key: String,
        encryption_public_key: String,
        suite_id: u8,
        #[serde(default)]
        fingerprint: Option<String>,
    }
    #[derive(Deserialize)]
    struct AccRow {
        sequence: u64,
        #[serde(default)]
        final_position: Option<u64>,
        tx_id: String,
        cell_hash: String,
        intent_hex: String,
    }

    let dev: DevPkJson = serde_json::from_str(
        &fs::read_to_string(bundle.join("device_public_key.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    check_suite_or_exit(dev.suite_id, &dev.device_id, &witness, "device_public_key");
    let sign_pk: [u8; 32] = hex::decode(&dev.signing_public_key)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "bad signing_public_key length")?;
    let enc_pk: [u8; 32] = hex::decode(&dev.encryption_public_key)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "bad encryption_public_key length")?;
    let vk = VerifyingKey::from_bytes(&sign_pk).map_err(|e| e.to_string())?;
    let expected_dev_id = derive_device_id(&sign_pk, &enc_pk, dev.suite_id);
    if hex::encode(expected_dev_id) == dev.device_id {
        println!("[ok] device_id matches enrolled public keys");
    } else {
        println!("[FAIL] device_id mismatch");
        ok = false;
    }

    let exp_words = format_fingerprint(&expected_dev_id);
    if let Some(ref fp) = dev.fingerprint {
        if fp != &exp_words {
            println!("[FAIL] fingerprint mismatch: expected [{exp_words}], got [{fp}]");
            ok = false;
        }
    }

    if let Some(exp) = expect_device {
        if dev.device_id != exp {
            println!(
                "[FAIL] DEVICE_NOT_ENROLLED: expected {exp}, got {}",
                dev.device_id
            );
            ok = false;
        } else {
            println!("[ok] PINNED device_id matches [{exp_words}]");
        }
    } else {
        println!("[UNCHECKED] device_id not pinned (pass --expect-device)");
    }

    let open: Signed<EpochOpen> = parse_signed_flex(
        &fs::read_to_string(bundle.join("epoch_open.json")).map_err(|e| e.to_string())?,
    )?;
    check_suite_or_exit(open.body.suite_id, &dev.device_id, &witness, "epoch_open");

    if verify_statement(&open, &vk).is_ok() {
        println!("[ok] epoch_open fixed-binary signature valid");
    } else {
        println!("[FAIL] epoch_open signature INVALID");
        ok = false;
    }

    let close_path = bundle.join("close.json");
    if !close_path.exists() {
        if open.body.epoch > 1 && open.body.previous_close_hash != [0u8; 32] && prev_close.is_none()
        {
            println!(
                "[FAIL] PREV_CLOSE_MISSING (unattributable): epoch {} references close {}.. for epoch {}, which is missing/withheld",
                open.body.epoch,
                hex::encode(&open.body.previous_close_hash[..6]),
                open.body.epoch - 1
            );
            return Err("PREV_CLOSE_MISSING".into());
        }
        println!("[FAIL] INCOMPLETE / PREV_CLOSE_MISSING (unattributable): close.json missing for epoch {}", open.body.epoch);
        return Err("INCOMPLETE".into());
    }

    let close: Signed<EpochClose> =
        parse_signed_flex(&fs::read_to_string(&close_path).map_err(|e| e.to_string())?)?;
    check_suite_or_exit(close.body.suite_id, &dev.device_id, &witness, "epoch_close");

    let st_path = bundle.join("status.json");
    if st_path.exists() {
        check_suite_or_exit(SUITE_ID, &dev.device_id, &witness, "status");
        let st: Signed<Status> =
            parse_signed_flex(&fs::read_to_string(&st_path).map_err(|e| e.to_string())?)?;
        if verify_statement(&st, &vk).is_err() {
            println!("[FAIL] status.json signature INVALID");
            ok = false;
        } else if st.body.rollback_detected || st.body.state == EpochState::SafeReadOnly {
            println!("[FAIL] ROLLBACK: signed status reports rollback_detected / SafeReadOnly");
            ok = false;
        }
    }

    if verify_statement(&close, &vk).is_ok() {
        println!("[ok] epoch_close fixed-binary signature valid");
    } else {
        println!("[FAIL] epoch_close signature INVALID");
        ok = false;
    }

    if open.body.epoch != close.body.epoch
        || open.body.protocol_version != PROTOCOL_VERSION
        || close.body.protocol_version != PROTOCOL_VERSION
        || open.body.device_id != expected_dev_id
        || close.body.device_id != expected_dev_id
        || open.body.previous_close_hash != close.body.previous_close_hash
        || open.body.opening_counter_value != close.body.opening_counter_value
        || open.body.counter_mode != close.body.counter_mode
        || open.body.build_id != close.body.build_id
    {
        println!("[FAIL] epoch_open / epoch_close metadata mismatch");
        ok = false;
    }

    if open.body.validity_rule_hash == validity_rule_hash()
        && open.body.ordering_rule_hash == ordering_rule_hash()
        && close.body.validity_rule_hash == validity_rule_hash()
        && close.body.ordering_rule_hash == ordering_rule_hash()
        && close.body.suite_id == SUITE_ID
    {
        println!("[ok] rule hashes match v0.2 specification");
    } else {
        println!("[FAIL] rule hash or suite_id mismatch");
        ok = false;
    }

    if !allow_unknown_build {
        let target_build_hex = expect_build.unwrap_or(glass_proto::BUILD_ID_HEX);
        let exp_bid = hex_to_bytes32(target_build_hex)?;
        if open.body.build_id != exp_bid || close.body.build_id != exp_bid {
            println!(
                "[FAIL] BUILD_UNKNOWN: build_id {}.. != published {}.. (pass --allow-unknown-build only for foreign fixtures)",
                hex::encode(&close.body.build_id[..6]),
                &target_build_hex[..12]
            );
            ok = false;
        } else {
            println!(
                "[INFO] SELF-REPORTED build_id matches published digest ({}.., not hardware-attested)",
                &target_build_hex[..12]
            );
        }
    } else {
        println!("[UNCHECKED] build_id skipped (--allow-unknown-build)");
    }

    // T6.2 / L17 Platform posture verification
    let open_brh = open.body.boot_report_hash;
    let posture_path = bundle.join("posture.json");
    if open_brh == [0u8; 32] {
        if posture_path.exists() {
            println!(
                "[FAIL] POSTURE_MISMATCH: posture.json present while boot_report_hash is zero"
            );
            ok = false;
        } else {
            println!(
                "PLATFORM_POSTURE: UNMEASURED (legacy/S_RC build — self-reported; a reflashed device can omit or lie)"
            );
        }
    } else if !posture_path.exists() {
        println!(
            "[FAIL] POSTURE_UNVERIFIED: nonzero boot_report_hash without posture.json (self-reported; a reflashed device can omit or lie)"
        );
        ok = false;
    } else {
        let ptxt = fs::read_to_string(&posture_path).map_err(|e| e.to_string())?;
        let p: glass_proto::types::PostureV1 =
            serde_json::from_str(&ptxt).map_err(|e| format!("bad posture.json: {e}"))?;
        if p.boot_report_hash() != open_brh {
            println!("[FAIL] POSTURE_MISMATCH: posture.json digest != boot_report_hash");
            ok = false;
        } else {
            println!("PLATFORM_POSTURE: {}", p.disclosure());
        }
    }

    if let Some(p_path) = prev_close {
        let prev: Signed<EpochClose> =
            parse_signed_flex(&fs::read_to_string(p_path).map_err(|e| e.to_string())?)?;
        check_suite_or_exit(prev.body.suite_id, &dev.device_id, &witness, "prev_close");
        let exp_prev = sha256_tagged(b"GO-CLOSE-HASH-v2", &[&prev.body.to_signing_bytes()]);
        if verify_statement(&prev, &vk).is_err()
            || close.body.previous_close_hash != exp_prev
            || close.body.epoch != prev.body.epoch + 1
        {
            println!("[FAIL] previous_close_hash chain mismatch");
            ok = false;
        } else {
            println!("[ok] previous_close_hash chains cleanly to prior EpochClose");
        }
    } else if close.body.epoch == 1 && close.body.previous_close_hash != [0u8; 32] {
        println!("[FAIL] epoch 1 previous_close_hash must be zero");
        ok = false;
    } else if close.body.epoch > 1 {
        println!("[UNCHECKED] previous close chaining (pass --prev-close)");
    }

    if beacon_commitment(&close.body.beacon) == open.body.beacon_commitment {
        println!("[ok] close beacon matches open beacon_commitment");
    } else {
        println!("[FAIL] BEACON_MISMATCH: close beacon contradicts open beacon_commitment");
        ok = false;
    }

    let elapsed_ms = close
        .body
        .closed_at_ms
        .saturating_sub(open.body.opened_at_ms);
    if close.body.closed_at_ms < open.body.opened_at_ms || elapsed_ms < open.body.min_window_ms {
        println!(
            "[FAIL] epoch closed before min_window_ms ({elapsed_ms} < {})",
            open.body.min_window_ms
        );
        ok = false;
    } else if elapsed_ms > open.body.max_window_ms {
        println!(
            "[FAIL] epoch closed after max_window_ms ({elapsed_ms} > {})",
            open.body.max_window_ms
        );
        ok = false;
    }

    if close.body.closing_counter_value < close.body.opening_counter_value
        || (close.body.counter_mode == CounterMode::Epoch
            && close.body.closing_counter_value != close.body.opening_counter_value + 1)
    {
        println!("[FAIL] ROLLBACK: counter inconsistency in close statement");
        ok = false;
    }
    let mut w_ctr_eff = witness_counter;
    if let Some(fc) = witness.counters.get(&dev.device_id).copied() {
        w_ctr_eff = Some(w_ctr_eff.map_or(fc, |x| x.max(fc)));
    }
    if let Some(w_ctr) = w_ctr_eff {
        if w_ctr > close.body.closing_counter_value {
            println!(
                "[FAIL] ROLLBACK: witness counter {w_ctr} ahead of close {}",
                close.body.closing_counter_value
            );
            ok = false;
        }
    } else if witness_path.is_none() {
        println!("[UNCHECKED] persisted witness state (pass --witness)");
    }

    let accepted: Vec<AccRow> = serde_json::from_str(
        &fs::read_to_string(bundle.join("accepted.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if accepted.len() > MAX_INTENTS_PER_EPOCH || accepted.len() as u64 != close.body.accepted_count
    {
        println!("[FAIL] accepted count mismatch or exceeds quota");
        ok = false;
    }

    let mut by_seq: Vec<&AccRow> = accepted.iter().collect();
    by_seq.sort_by_key(|r| r.sequence);

    let mut root = [0u8; 32];
    let mut roots_by_seq: BTreeMap<u64, Hash32> = BTreeMap::new();
    let mut tx_by_seq: BTreeMap<u64, (Hash32, Hash32)> = BTreeMap::new();
    let mut seq_by_tx: BTreeMap<Hash32, u64> = BTreeMap::new();
    let mut seen_nonces = HashSet::new();
    let mut seen_tx_ids = HashSet::new();
    let mut seq_ok = true;

    for (idx, row) in by_seq.iter().enumerate() {
        let seq = idx as u64 + 1;
        if row.sequence != seq {
            println!("[FAIL] sequence gap at {seq}: got {}", row.sequence);
            seq_ok = false;
            ok = false;
        }
        let raw_intent = hex::decode(&row.intent_hex).map_err(|e| e.to_string())?;
        let intent = Intent::from_bytes(&raw_intent)
            .map_err(|e| format!("intent seq {seq} malformed: {e}"))?;
        if intent.epoch != close.body.epoch {
            println!(
                "[FAIL] intent seq {seq} epoch {} != {}",
                intent.epoch, close.body.epoch
            );
            ok = false;
        }
        if intent.verify_signature().is_err() {
            println!("[FAIL] intent seq {seq} invalid user signature");
            ok = false;
        }
        let tx_id = intent.tx_id();
        if hex::encode(tx_id) != row.tx_id {
            println!("[FAIL] tx_id mismatch at seq {seq}");
            ok = false;
        }
        if !seen_tx_ids.insert(tx_id) {
            println!("[FAIL] duplicate tx_id in accepted.json at seq {seq}");
            ok = false;
        }
        if !seen_nonces.insert((intent.sender_public_key, intent.sender_nonce)) {
            println!("[FAIL] duplicate sender nonce at seq {seq}");
            ok = false;
        }
        let ch: [u8; 32] = hex::decode(&row.cell_hash)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "bad cell_hash")?;
        let leaf = leaf_hash(close.body.epoch, seq, &tx_id, &ch);
        root = next_root(&root, &leaf);
        roots_by_seq.insert(seq, root);
        tx_by_seq.insert(seq, (tx_id, ch));
        seq_by_tx.insert(tx_id, seq);
    }

    if seq_ok && by_seq.len() as u64 == close.body.accepted_count {
        println!("[ok] accepted sequence is gapless: 1..{}", accepted.len());
    }
    if root == close.body.final_transcript_root {
        println!("[ok] transcript root matches signed close");
    } else {
        println!("[FAIL] final_transcript_root mismatch");
        ok = false;
    }

    let mut expected_sorted: Vec<(Hash32, [u8; 32])> = tx_by_seq
        .values()
        .map(|(tid, _)| (ordered_sort_key(&close.body.beacon, tid), *tid))
        .collect();
    expected_sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let ordered_tx_ids: Vec<[u8; 32]> = accepted
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let tid = hex_to_bytes32(&row.tx_id).unwrap_or([0; 32]);
            if row.final_position.unwrap_or(i as u64 + 1) != i as u64 + 1
                || tid != expected_sorted.get(i).map(|x| x.1).unwrap_or([0; 32])
            {
                println!("[FAIL] beacon-sorted final_position {} mismatch", i + 1);
                ok = false;
            }
            tid
        })
        .collect();

    if ordered_list_hash(&ordered_tx_ids) == close.body.ordered_list_hash {
        println!("[ok] beacon-sorted ordered list hash matches signed close");
    } else {
        println!("[FAIL] ordered_list_hash mismatch");
        ok = false;
    }

    let r_dir = bundle.join("receipts");
    if r_dir.exists() {
        let mut r_files: Vec<_> = fs::read_dir(&r_dir)
            .map_err(|e| e.to_string())?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
            .collect();
        r_files.sort();
        let mut receipts_ok = r_files.len() == by_seq.len();
        if !receipts_ok {
            println!(
                "[FAIL] receipt count {} != accepted count {}",
                r_files.len(),
                by_seq.len()
            );
            ok = false;
        }
        let mut seen_seqs = HashSet::new();
        for rp in &r_files {
            let r: Signed<Receipt> =
                parse_signed_flex(&fs::read_to_string(rp).map_err(|e| e.to_string())?)?;
            check_suite_or_exit(
                r.body.suite_id,
                &dev.device_id,
                &witness,
                &format!("receipt {}", rp.display()),
            );
            if verify_statement(&r, &vk).is_err() {
                println!("[FAIL] receipt signature invalid: {}", rp.display());
                receipts_ok = false;
                ok = false;
                continue;
            }
            let seq = r.body.sequence;
            let Some((exp_tx, exp_ch)) = tx_by_seq.get(&seq) else {
                println!(
                    "[FAIL] receipt {} sequence {} out of range",
                    rp.display(),
                    seq
                );
                receipts_ok = false;
                ok = false;
                continue;
            };
            if !seen_seqs.insert(seq)
                || r.body.protocol_version != PROTOCOL_VERSION
                || r.body.suite_id != SUITE_ID
                || r.body.device_id != expected_dev_id
                || r.body.epoch != close.body.epoch
                || r.body.accepted_count != seq
                || r.body.tx_id != *exp_tx
                || r.body.cell_hash != *exp_ch
                || Some(&r.body.transcript_root) != roots_by_seq.get(&seq)
                || r.body.counter_mode != close.body.counter_mode
                || r.body.counter_value < close.body.opening_counter_value
                || r.body.counter_value > close.body.closing_counter_value
                || r.body.validity_rule_hash != validity_rule_hash()
                || r.body.ordering_rule_hash != ordering_rule_hash()
                || r.body.build_id != close.body.build_id
            {
                println!(
                    "[FAIL] receipt {} fields contradict accepted journal",
                    rp.display()
                );
                receipts_ok = false;
                ok = false;
            }
        }
        if receipts_ok && !r_files.is_empty() {
            println!(
                "[ok] verified {} receipts (sigs + roots + rules + counts)",
                r_files.len()
            );
        }
    }

    let mut exec_ids_bytes: Option<Vec<[u8; 32]>> = None;
    if let Some(bpath) = block {
        #[derive(Deserialize)]
        struct Blk {
            executed_tx_ids: Vec<String>,
        }
        let blk: Blk = serde_json::from_str(&fs::read_to_string(bpath).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let acc_hex: Vec<String> = ordered_tx_ids.iter().map(hex::encode).collect();
        let acc_set: HashSet<&String> = acc_hex.iter().collect();
        let exec_set: HashSet<&String> = blk.executed_tx_ids.iter().collect();
        if exec_set.len() != blk.executed_tx_ids.len() {
            println!("[FAIL] DUPLICATE_EXECUTION: executed block contains duplicate tx_id");
            ok = false;
        }
        for (i, tid) in acc_hex.iter().enumerate() {
            if !exec_set.contains(tid) {
                println!(
                    "[FAIL] accepted position {} missing from execution (tx_id: {}...)",
                    i + 1,
                    &tid[..12.min(tid.len())]
                );
                ok = false;
            }
        }
        for tid in &blk.executed_tx_ids {
            if !acc_set.contains(tid) {
                println!(
                    "[FAIL] injected tx {}... not in accepted order",
                    &tid[..12.min(tid.len())]
                );
                ok = false;
            }
        }
        if blk.executed_tx_ids == acc_hex {
            println!("[ok] executed block matches beacon-sorted accepted order");
        } else if exec_set.len() == blk.executed_tx_ids.len() && acc_set == exec_set {
            println!("[FAIL] reordering: executed order contradicts accepted order");
            ok = false;
        }
        exec_ids_bytes = Some(
            blk.executed_tx_ids
                .iter()
                .map(|s| hex_to_bytes32(s))
                .collect::<Result<_, _>>()?,
        );
    }

    let mut ext_list: Vec<(String, PathBuf)> = my_receipts
        .iter()
        .map(|p| {
            (
                format!(
                    "my-receipt:{}",
                    p.file_name().unwrap_or_default().to_string_lossy()
                ),
                p.clone(),
            )
        })
        .collect();
    if let Some(wdir) = witness_receipts {
        if wdir.exists() {
            let mut entries: Vec<_> = fs::read_dir(wdir)
                .map_err(|e| e.to_string())?
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| {
                    matches!(
                        p.extension().and_then(|s| s.to_str()),
                        Some("json" | "txt" | "b64")
                    )
                })
                .collect();
            entries.sort();
            for p in entries {
                ext_list.push((
                    format!(
                        "witness:{}",
                        p.file_name().unwrap_or_default().to_string_lossy()
                    ),
                    p,
                ));
            }
        }
    }
    for (label, rp) in ext_list {
        let r_stmt = load_receipt_input(&rp)?;
        if !check_external_receipt(
            &r_stmt,
            &label,
            &vk,
            &expected_dev_id,
            close.body.epoch,
            &close.body.build_id,
            &ordered_tx_ids,
            &seq_by_tx,
            Some(&roots_by_seq),
            exec_ids_bytes.as_deref(),
            &witness,
        ) {
            ok = false;
        }
    }

    if ok && update_witness {
        if let Some(wp) = witness_path {
            let cur_c = witness.counters.get(&dev.device_id).copied().unwrap_or(0);
            witness.counters.insert(
                dev.device_id.clone(),
                cur_c.max(close.body.closing_counter_value),
            );
            let cur_s = witness.suites.get(&dev.device_id).copied().unwrap_or(0);
            witness
                .suites
                .insert(dev.device_id.clone(), cur_s.max(dev.suite_id));
            save_witness(wp, &witness)?;
            println!("[ok] updated witness store ({})", wp.display());
        }
    }

    if !ok {
        return Err("bundle verification failed".into());
    }
    Ok(())
}

fn abi_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = abi_u64_word(data.len() as u64).to_vec();
    out.extend_from_slice(data);
    let pad = (32 - (data.len() % 32)) % 32;
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

fn chi2_p_approx(chi2: f64, df: usize) -> f64 {
    // Wilson-Hilferty chi-square -> normal approximation (exact enough for uniformity diagnostics)
    if df == 0 || chi2 <= 0.0 {
        return 1.0;
    }
    let k = df as f64;
    let z = ((chi2 / k).cbrt() - (1.0 - 2.0 / (9.0 * k))) / (2.0 / (9.0 * k)).sqrt();
    // Complementary normal CDF via Abramowitz & Stegun 7.1.26
    let x = z.abs() / std::f64::consts::SQRT_2;
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let poly = (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t
        + 0.254829592)
        * t;
    let erfc_x = poly * (-x * x).exp();
    let phi = if z >= 0.0 {
        1.0 - 0.5 * erfc_x
    } else {
        0.5 * erfc_x
    };
    (1.0 - phi).clamp(0.0, 1.0)
}

fn demo_user_key(name: &str) -> SigningKey {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"GLASS-DEMO-USER-v1");
    h.update(name.as_bytes());
    let seed: [u8; 32] = h.finalize().into();
    SigningKey::from_bytes(&seed)
}

fn main() -> Result<(), String> {
    let cli = Cli::parse();
    match &cli.cmd {
        Cmd::Ping => {
            println!("{:?}", call_device(&cli, &OrdererRequest::Ping)?);
        }
        Cmd::Provision => {
            let OrdererResponse::OkDescriptor { descriptor } =
                call_device(&cli, &OrdererRequest::Provision)?
            else {
                return Err("unexpected response".into());
            };
            println!(
                "Provisioned device_id: {}",
                hex::encode(descriptor.device_id)
            );
            println!(
                "  fingerprint:        [{}]",
                format_fingerprint(&descriptor.device_id)
            );
        }
        Cmd::Enroll { expect } => {
            let OrdererResponse::OkDescriptor { descriptor } =
                call_device(&cli, &OrdererRequest::GetDescriptor)?
            else {
                return Err("unexpected response".into());
            };
            let derived = format_fingerprint(&descriptor.device_id);
            if let Some(exp_words) = expect {
                let norm_exp: Vec<&str> = exp_words.split_whitespace().collect();
                let norm_got: Vec<&str> = derived.split_whitespace().collect();
                if norm_exp != norm_got {
                    return Err(format!(
                        "DEVICE_NOT_ENROLLED: fingerprint mismatch (expected [{}], got [{}])",
                        norm_exp.join(" "),
                        derived
                    ));
                }
            }
            fs::create_dir_all(&cli.state_dir).map_err(|e| e.to_string())?;
            fs::write(
                cli.state_dir.join("descriptor.json"),
                serde_json::to_string_pretty(&descriptor).unwrap(),
            )
            .map_err(|e| e.to_string())?;
            println!("Enrolled device_id: {}", hex::encode(descriptor.device_id));
            println!("  fingerprint:      [{derived}]");
            println!(
                "  signing_pk:       {}",
                hex::encode(descriptor.signing_public_key)
            );
            println!(
                "  encryption_pk:    {}",
                hex::encode(descriptor.encryption_public_key)
            );
            if expect.is_none() {
                println!("  mode:             TOFU (development-tofu over host wire; confirm 8 words on OLED or second console before trusting)");
            } else {
                println!("  mode:             pinned-expect (confirm 8 words match physical OLED/console, not cached host output)");
            }
        }
        Cmd::Status => {
            let desc = load_descriptor(&cli)?;
            let vk =
                VerifyingKey::from_bytes(&desc.signing_public_key).map_err(|e| e.to_string())?;
            let mut nonce = [0u8; 32];
            OsRng.fill_bytes(&mut nonce);
            let OrdererResponse::OkStatus { status } = call_device(
                &cli,
                &OrdererRequest::ChallengeStatus {
                    nonce: nonce.to_vec(),
                },
            )?
            else {
                return Err("unexpected response".into());
            };
            verify_statement(&status, &vk).map_err(|e| format!("status sig invalid: {e}"))?;
            if status.body.challenge_nonce != nonce {
                return Err("challenge nonce mismatch".into());
            }
            if status.body.device_id != desc.device_id {
                return Err("DEVICE_NOT_ENROLLED: status device_id mismatch".into());
            }
            println!(
                "[ok] epoch={} state={:?} rollback={} accepted={} next_seq={} remaining_cap={} counter={} ({:?}) beacon_commit={}..",
                status.body.epoch,
                status.body.state,
                status.body.rollback_detected,
                status.body.accepted_count,
                status.body.next_sequence,
                status.body.remaining_intent_capacity,
                status.body.counter_value,
                status.body.counter_mode,
                hex::encode(&status.body.beacon_commitment[..6])
            );
        }
        Cmd::DevReset => {
            let OrdererResponse::OkReset = call_device(&cli, &OrdererRequest::DevArchiveReset)?
            else {
                return Err("unexpected response (or refused in non-dev mode)".into());
            };
            println!("[ok] dev archive/journal reset complete");
        }
        Cmd::Epoch { sub } => {
            let desc = load_descriptor(&cli)?;
            let vk =
                VerifyingKey::from_bytes(&desc.signing_public_key).map_err(|e| e.to_string())?;
            match sub {
                EpochCmd::Open => {
                    let OrdererResponse::OkEpochOpen { open } =
                        call_device(&cli, &OrdererRequest::OpenEpoch)?
                    else {
                        return Err("unexpected response".into());
                    };
                    verify_statement(&open, &vk).map_err(|e| format!("open sig invalid: {e}"))?;
                    if open.body.device_id != desc.device_id {
                        return Err("DEVICE_NOT_ENROLLED".into());
                    }
                    let _ = fs::create_dir_all(&cli.state_dir);
                    let _ = fs::write(
                        cli.state_dir
                            .join(format!("open_epoch_{}.json", open.body.epoch)),
                        serde_json::to_string_pretty(&to_hex_json(&open)).unwrap(),
                    );
                    if open.body.min_window_ms < 5_000 {
                        println!(
                            "[warn] short acceptance window ({}ms < 5000ms device-logical time) weakens censorship-delay resistance",
                            open.body.min_window_ms
                        );
                    }
                    println!(
                        "[ok] opened epoch {} (beacon_commit={}, window={}..{}ms device-logical, epoch_enc_pk={}..)",
                        open.body.epoch,
                        hex::encode(open.body.beacon_commitment),
                        open.body.min_window_ms,
                        open.body.max_window_ms,
                        hex::encode(&open.body.encryption_epoch_public_key[..6])
                    );
                }
                EpochCmd::Close => {
                    let OrdererResponse::OkEpochClose { close } =
                        call_device(&cli, &OrdererRequest::CloseEpoch)?
                    else {
                        return Err("unexpected response".into());
                    };
                    verify_statement(&close, &vk).map_err(|e| format!("close sig invalid: {e}"))?;
                    if close.body.device_id != desc.device_id {
                        return Err("DEVICE_NOT_ENROLLED".into());
                    }
                    let _ = fs::create_dir_all(&cli.state_dir);
                    let _ = fs::write(
                        cli.state_dir
                            .join(format!("close_epoch_{}.json", close.body.epoch)),
                        serde_json::to_string_pretty(&to_hex_json(&close)).unwrap(),
                    );
                    println!(
                        "[ok] closed epoch {} (accepted={}, order_hash={}, root={})",
                        close.body.epoch,
                        close.body.accepted_count,
                        hex::encode(close.body.ordered_list_hash),
                        hex::encode(close.body.final_transcript_root)
                    );
                }
            }
        }
        Cmd::Intent { sub } => match sub {
            IntentCmd::Send {
                user,
                message,
                nonce,
                qr_out,
            } => {
                let desc = load_descriptor(&cli)?;
                let vk = VerifyingKey::from_bytes(&desc.signing_public_key)
                    .map_err(|e| e.to_string())?;
                let mut ch = [0u8; 32];
                OsRng.fill_bytes(&mut ch);
                let OrdererResponse::OkStatus { status } = call_device(
                    &cli,
                    &OrdererRequest::ChallengeStatus { nonce: ch.to_vec() },
                )?
                else {
                    return Err("unexpected response".into());
                };
                verify_statement(&status, &vk).map_err(|e| format!("status sig invalid: {e}"))?;
                if status.body.challenge_nonce != ch {
                    return Err("status challenge_nonce mismatch (possible host replay)".into());
                }
                if status.body.device_id != desc.device_id {
                    return Err("DEVICE_NOT_ENROLLED".into());
                }
                let epoch = status.body.epoch;
                let open_path = cli.state_dir.join(format!("open_epoch_{epoch}.json"));
                let open_stmt: Signed<EpochOpen> =
                    parse_signed_flex(&fs::read_to_string(&open_path).map_err(|_| {
                        format!(
                            "missing cached EpochOpen ({}); run `epoch open` first",
                            open_path.display()
                        )
                    })?)?;
                validate_open_against_status(&open_stmt, &status, &vk, &desc.device_id)?;
                if open_stmt.body.min_window_ms < 5_000 {
                    eprintln!(
                        "[warn] epoch {epoch} min_window_ms={}ms (<5000ms device-logical)",
                        open_stmt.body.min_window_ms
                    );
                }
                if epoch > 1 {
                    let prev_path = cli
                        .state_dir
                        .join(format!("close_epoch_{}.json", epoch - 1));
                    let cached_prev: Option<Signed<EpochClose>> = fs::read_to_string(&prev_path)
                        .ok()
                        .and_then(|s| parse_signed_flex(&s).ok());
                    let prev_stmt = if let Some(c) = cached_prev {
                        Some(c)
                    } else if let Ok(OrdererResponse::OkExport { close, .. }) =
                        call_device(&cli, &OrdererRequest::ExportEpoch { epoch: epoch - 1 })
                    {
                        let _ = fs::write(
                            &prev_path,
                            serde_json::to_string_pretty(&to_hex_json(&close)).unwrap(),
                        );
                        Some(close)
                    } else {
                        None
                    };
                    verify_prior_close_link(&open_stmt.body, prev_stmt.as_ref(), &vk)?;
                }
                let cell: Vec<u8> = if let Ok(raw_path) = std::env::var("GLASS_RESUBMIT_CELL") {
                    let bytes = fs::read(&raw_path)
                        .map_err(|e| format!("read GLASS_RESUBMIT_CELL {raw_path}: {e}"))?;
                    println!(
                        "[info] resubmitting exact sealed cell ({} B) from {}",
                        bytes.len(),
                        raw_path
                    );
                    bytes
                } else {
                    let usk = demo_user_key(user);
                    let intent = Intent::sign_new(epoch, *nonce, message.as_bytes(), &usk)
                        .map_err(|e| e.to_string())?;
                    let mut cell_nonce = [0u8; 24];
                    OsRng.fill_bytes(&mut cell_nonce);
                    let ephem = EphemeralSecret::random_from_rng(OsRng);
                    seal_cell_with_ephemeral(
                        epoch,
                        &open_stmt.body.encryption_epoch_public_key,
                        ephem,
                        cell_nonce,
                        &intent.to_bytes(),
                    )
                    .map_err(|e| e.to_string())?
                    .to_vec()
                };
                let res = call_device(&cli, &OrdererRequest::SubmitCell { cell: cell.clone() })?;
                let OrdererResponse::OkReceipt { receipt } = res else {
                    return Err(format!("unexpected response: {res:?}"));
                };
                verify_statement(&receipt, &vk).map_err(|e| format!("receipt sig invalid: {e}"))?;
                let compact = encode_compact_receipt(&receipt).map_err(|e| e.to_string())?;
                let legacy_b64 = encode_base64url(&compact);
                let token = encode_receipt_token(
                    &receipt,
                    &desc.signing_public_key,
                    &desc.encryption_public_key,
                )
                .map_err(|e| e.to_string())?;
                let _ = fs::create_dir_all(&cli.state_dir);
                let _ = fs::write(
                    cli.state_dir.join(format!(
                        "receipt_e{}_s{}.txt",
                        receipt.body.epoch, receipt.body.sequence
                    )),
                    &token,
                );
                let _ = fs::write(
                    cli.state_dir.join(format!(
                        "cell_e{}_s{}.bin",
                        receipt.body.epoch, receipt.body.sequence
                    )),
                    &cell,
                );
                if let Some(qpath) = qr_out {
                    let code = qrcode::QrCode::new(token.as_bytes()).map_err(|e| e.to_string())?;
                    let svg = code
                        .render::<qrcode::render::svg::Color>()
                        .min_dimensions(320, 320)
                        .build();
                    fs::write(qpath, svg).map_err(|e| e.to_string())?;
                    println!(
                        "[ok] wrote QR SVG ({}x{} modules) to {}",
                        code.width(),
                        code.width(),
                        qpath.display()
                    );
                }
                println!(
                    "[ok] receipt epoch={} acceptance_seq={} tx_id={} root={}",
                    receipt.body.epoch,
                    receipt.body.sequence,
                    hex::encode(receipt.body.tx_id),
                    hex::encode(receipt.body.transcript_root)
                );
                println!(
                    "     receipt_token (387 B -> {} chars): {}",
                    token.len(),
                    token
                );
                println!(
                    "     compact_b64url (323 B -> {} chars): {}",
                    legacy_b64.len(),
                    legacy_b64
                );
            }
            IntentCmd::Get { tx_id } => {
                let desc = load_descriptor(&cli)?;
                let vk = VerifyingKey::from_bytes(&desc.signing_public_key)
                    .map_err(|e| e.to_string())?;
                let tid = hex_to_bytes32(tx_id)?;
                let OrdererResponse::OkReceipt { receipt } = call_device(
                    &cli,
                    &OrdererRequest::GetReceipt {
                        tx_id: tid.to_vec(),
                    },
                )?
                else {
                    return Err("unexpected response variant for GetReceipt".into());
                };
                verify_statement(&receipt, &vk).map_err(|e| format!("receipt sig invalid: {e}"))?;
                let compact = encode_compact_receipt(&receipt).map_err(|e| e.to_string())?;
                let b64 = encode_base64url(&compact);
                println!(
                    "[ok] fetched receipt epoch={} acceptance_seq={} tx_id={} b64url_len={}",
                    receipt.body.epoch,
                    receipt.body.sequence,
                    hex::encode(receipt.body.tx_id),
                    b64.len()
                );
                println!("     compact_b64url: {b64}");
            }
        },
        Cmd::Receipt { sub } => match sub {
            ReceiptCmd::Qr { input, out } => {
                let r: Signed<Receipt> =
                    parse_signed_flex(&fs::read_to_string(input).map_err(|e| e.to_string())?)?;
                let (payload_len, b64) = if let Ok(desc) = load_descriptor(&cli) {
                    if desc.device_id == r.body.device_id {
                        let tok = encode_receipt_token(
                            &r,
                            &desc.signing_public_key,
                            &desc.encryption_public_key,
                        )
                        .map_err(|e| e.to_string())?;
                        (RECEIPT_TOKEN_LEN, tok)
                    } else {
                        let c = encode_compact_receipt(&r).map_err(|e| e.to_string())?;
                        (c.len(), encode_base64url(&c))
                    }
                } else {
                    let c = encode_compact_receipt(&r).map_err(|e| e.to_string())?;
                    (c.len(), encode_base64url(&c))
                };
                let code = qrcode::QrCode::new(b64.as_bytes()).map_err(|e| e.to_string())?;
                println!(
                    "[ok] receipt QR payload={} bytes, token={} chars, matrix={}x{} modules",
                    payload_len,
                    b64.len(),
                    code.width(),
                    code.width()
                );
                println!("token: {b64}");
                if let Some(opath) = out {
                    let svg = code
                        .render::<qrcode::render::svg::Color>()
                        .min_dimensions(360, 360)
                        .build();
                    fs::write(opath, svg).map_err(|e| e.to_string())?;
                    println!("[ok] wrote SVG QR to {}", opath.display());
                } else {
                    let ascii = code
                        .render::<char>()
                        .quiet_zone(false)
                        .module_dimensions(2, 1)
                        .build();
                    println!("{ascii}");
                }
            }
        },
        Cmd::Demo { sub } => match sub {
            DemoCmd::Roulette { trials, intents } => {
                if *intents < 2 || *trials == 0 {
                    return Err("trials must be >= 1 and intents >= 2".into());
                }
                let t0 = std::time::Instant::now();
                let mut hist = vec![0usize; *intents];
                let victim_tids: Vec<[u8; 32]> = (1..*intents)
                    .map(|i| sha256_tagged(b"ROULETTE-VICTIM-v2", &[&(i as u64).to_be_bytes()]))
                    .collect();
                for trial in 0..*trials {
                    // Honest committed beacon unknown when attacker commits tx_id (pre-close)
                    let beacon =
                        sha256_tagged(b"ROULETTE-BEACON-v2", &[&(trial as u64).to_be_bytes()]);
                    // Attacker cycles tactics (first, last, duplicate, delay), all producing identical tx_id pre-close
                    let atk_tid =
                        sha256_tagged(b"ROULETTE-ATK-v2", &[&(trial as u64).to_be_bytes()]);
                    let atk_key = ordered_sort_key(&beacon, &atk_tid);
                    let mut pos = 1usize;
                    for v_tid in &victim_tids {
                        let vk_sort = ordered_sort_key(&beacon, v_tid);
                        if (vk_sort, *v_tid) < (atk_key, atk_tid) {
                            pos += 1;
                        }
                    }
                    hist[pos - 1] += 1;
                }
                let expected = *trials as f64 / *intents as f64;
                let chi2: f64 = hist
                    .iter()
                    .map(|&o| {
                        let d = o as f64 - expected;
                        (d * d) / expected
                    })
                    .sum();
                let pval = chi2_p_approx(chi2, *intents - 1);
                println!(
                    "=== M2 Front-run Roulette (pure committed-beacon shuffle, trials={trials}, intents={intents}, elapsed_ms={}) ===",
                    t0.elapsed().as_millis()
                );
                let max_cnt = hist.iter().copied().max().unwrap_or(1).max(1);
                for (idx, &cnt) in hist.iter().enumerate() {
                    let stars = ((cnt as f64 / max_cnt as f64) * 28.0).round() as usize;
                    let bar: String = std::iter::repeat_n('#', stars.max(1)).collect();
                    let pct = (cnt as f64 * 100.0) / (*trials as f64);
                    println!(
                        "  final_pos {:>2}: {:>6} ({:>5.2}%) | {bar}",
                        idx + 1,
                        cnt,
                        pct
                    );
                }
                println!("  chi2={chi2:.2} (df={}), p_approx={pval:.3} (expected per bucket={expected:.1})", *intents - 1);

                // Negative control: when beacon is leaked, grinding 64 nonces puts attacker #1 every epoch!
                let mut leaky_wins = 0usize;
                let leaked_trials = (*trials).min(16);
                for t in 0..leaked_trials {
                    let known_beacon =
                        sha256_tagged(b"LEAKED-BEACON", &[&(t as u64).to_be_bytes()]);
                    let mut best_k = [0xFFu8; 32];
                    for g in 1..=64u64 {
                        let tid = sha256_tagged(b"ATK", &[&g.to_be_bytes()]);
                        let k = ordered_sort_key(&known_beacon, &tid);
                        if k < best_k {
                            best_k = k;
                        }
                    }
                    let mut beat_all = true;
                    for i in 1..*intents {
                        let tid = sha256_tagged(
                            b"VICTIM",
                            &[&(t as u64).to_be_bytes(), &(i as u64).to_be_bytes()],
                        );
                        if ordered_sort_key(&known_beacon, &tid) < best_k {
                            beat_all = false;
                            break;
                        }
                    }
                    if beat_all {
                        leaky_wins += 1;
                    }
                }
                println!("Negative control (beacon leaked, 64-nonce grind): attacker landed final_pos 1 in {leaky_wins}/{leaked_trials} trials");
                println!("Failure boundary: chip guarantees post-arrival shuffle only; host can still drop/delay before delivery or cherry-pick which epoch opens.");
            }
        },
        Cmd::Export { epoch, out } => {
            let desc = load_descriptor(&cli)?;
            let OrdererResponse::OkExport {
                open,
                accepted,
                receipts,
                close,
            } = call_device(&cli, &OrdererRequest::ExportEpoch { epoch: *epoch })?
            else {
                return Err("unexpected response".into());
            };
            fs::create_dir_all(out.join("receipts")).map_err(|e| e.to_string())?;
            fs::write(
                out.join("device_public_key.json"),
                serde_json::to_string_pretty(&serde_json::json!({
                    "device_id": hex::encode(desc.device_id),
                    "fingerprint": format_fingerprint(&desc.device_id),
                    "signing_public_key": hex::encode(desc.signing_public_key),
                    "encryption_public_key": hex::encode(desc.encryption_public_key),
                    "suite_id": desc.suite_id,
                }))
                .unwrap(),
            )
            .map_err(|e| e.to_string())?;
            fs::write(
                out.join("epoch_open.json"),
                serde_json::to_string_pretty(&to_hex_json(&open)).unwrap(),
            )
            .map_err(|e| e.to_string())?;
            fs::write(
                out.join("close.json"),
                serde_json::to_string_pretty(&to_hex_json(&close)).unwrap(),
            )
            .map_err(|e| e.to_string())?;
            for r in &receipts {
                fs::write(
                    out.join("receipts")
                        .join(format!("{:04}.json", r.body.sequence)),
                    serde_json::to_string_pretty(&to_hex_json(r)).unwrap(),
                )
                .map_err(|e| e.to_string())?;
            }
            let acc_json: Vec<_> = accepted
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "sequence": e.sequence,
                        "final_position": e.final_position,
                        "tx_id": hex::encode(e.tx_id),
                        "cell_hash": hex::encode(e.cell_hash),
                        "intent_hex": hex::encode(&e.intent_bytes),
                    })
                })
                .collect();
            fs::write(
                out.join("accepted.json"),
                serde_json::to_string_pretty(&acc_json).unwrap(),
            )
            .map_err(|e| e.to_string())?;
            if open.body.boot_report_hash != [0u8; 32] {
                if let Ok(raw_post) = call_raw_payload(&cli, b"POST") {
                    if let Ok(p) = ciborium::from_reader::<glass_proto::types::PostureV1, _>(
                        raw_post.as_slice(),
                    ) {
                        fs::write(
                            out.join("posture.json"),
                            serde_json::to_string_pretty(&p).unwrap(),
                        )
                        .map_err(|e| e.to_string())?;
                    }
                }
            }
            println!(
                "[ok] exported epoch {} ({} intents, {} receipts) to {}",
                epoch,
                accepted.len(),
                receipts.len(),
                out.display()
            );
        }
        Cmd::Verify {
            bundle,
            block,
            expect_device,
            expect_build,
            allow_unknown_build,
            prev_close,
            witness_counter,
            witness,
            update_witness,
            my_receipt,
            witness_receipts,
            rpc,
            contract,
            epoch,
        } => {
            let enrolled_dev = expect_device
                .clone()
                .or_else(|| load_descriptor(&cli).ok().map(|d| hex::encode(d.device_id)));
            if let Some(rpc_url) = rpc {
                let c_addr = contract
                    .as_deref()
                    .ok_or("--contract <ADDR> required with --rpc")?;
                let ep = epoch.ok_or("--epoch <N> required with --rpc")?;
                verify_rpc_cmd(
                    rpc_url,
                    c_addr,
                    ep,
                    enrolled_dev.as_deref(),
                    bundle.as_deref(),
                    prev_close.as_deref(),
                    witness.as_deref(),
                    *update_witness,
                    my_receipt,
                )?;
            } else {
                let bdir = bundle
                    .as_deref()
                    .ok_or("--bundle <DIR> (or --rpc ...) required")?;
                verify_bundle_cmd(
                    bdir,
                    block.as_deref(),
                    expect_device.as_deref(),
                    expect_build.as_deref(),
                    *allow_unknown_build,
                    prev_close.as_deref(),
                    *witness_counter,
                    witness.as_deref(),
                    *update_witness,
                    my_receipt,
                    witness_receipts.as_deref(),
                )?;
            }
        }
        Cmd::Probe => {
            let txt = call_probe(&cli)?;
            print!("{txt}");
        }
        Cmd::ProbeIsolation => {
            let txt = call_hostlink_frame(&cli, TYPE_LIVE_TRAP)?;
            println!("{txt}");
        }
        Cmd::Diag => {
            // Answered by hostlink itself: bulkhead state + breadcrumbs that
            // ordererd already forwarded. Never waits on ordererd.
            let txt = call_hostlink_frame(&cli, TYPE_DIAG)?;
            print!("{txt}");
        }
        Cmd::Bench { hashes, signs, e2e } => {
            let env_tag = if cli.hid { "BOARD" } else { "HOST" };
            let OrdererResponse::OkBench {
                hashes: h,
                hash_ms,
                signs: s,
                sign_ms,
                sha256_impl,
                ed25519_impl,
            } = call_device(
                &cli,
                &OrdererRequest::BenchCrypto {
                    hashes: *hashes,
                    signs: *signs,
                },
            )?
            else {
                return Err("unexpected response for BenchCrypto".into());
            };
            println!("=== Crypto Benchmark [{env_tag} device timer] ===");
            println!("  SHA-256 ({h} hashes): {hash_ms} ms  [{sha256_impl}]");
            println!("  Ed25519 ({s} signs):  {sign_ms} ms  [{ed25519_impl}]");
            if *e2e > 0 {
                let desc = load_descriptor(&cli)?;
                let vk = VerifyingKey::from_bytes(&desc.signing_public_key)
                    .map_err(|e| e.to_string())?;
                let mut ch = [0u8; 32];
                OsRng.fill_bytes(&mut ch);
                let OrdererResponse::OkStatus { status } = call_device(
                    &cli,
                    &OrdererRequest::ChallengeStatus { nonce: ch.to_vec() },
                )?
                else {
                    return Err("unexpected status response".into());
                };
                verify_statement(&status, &vk).map_err(|e| e.to_string())?;
                let open = if status.body.state == EpochState::Open {
                    let op_path = cli
                        .state_dir
                        .join(format!("open_epoch_{}.json", status.body.epoch));
                    parse_signed_flex(
                        &fs::read_to_string(&op_path)
                            .map_err(|e| format!("missing {}: {e}", op_path.display()))?,
                    )?
                } else {
                    let OrdererResponse::OkEpochOpen { open } =
                        call_device(&cli, &OrdererRequest::OpenEpoch)?
                    else {
                        return Err("unexpected open response".into());
                    };
                    let _ = fs::write(
                        cli.state_dir
                            .join(format!("open_epoch_{}.json", open.body.epoch)),
                        serde_json::to_string_pretty(&to_hex_json(&open)).unwrap(),
                    );
                    open
                };
                let epoch = open.body.epoch;
                let base_nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    * 1000
                    + 10_000;
                let usk = demo_user_key("bench");
                let mut times_ms = Vec::with_capacity(*e2e);
                for i in 0..*e2e {
                    let msg = format!("bench-{i:03}");
                    let intent =
                        Intent::sign_new(epoch, base_nonce + i as u64, msg.as_bytes(), &usk)
                            .map_err(|e| e.to_string())?;
                    let mut cn = [0u8; 24];
                    OsRng.fill_bytes(&mut cn);
                    let cell = seal_cell_with_ephemeral(
                        epoch,
                        &open.body.encryption_epoch_public_key,
                        EphemeralSecret::random_from_rng(OsRng),
                        cn,
                        &intent.to_bytes(),
                    )
                    .unwrap();
                    let t0 = std::time::Instant::now();
                    let OrdererResponse::OkReceipt { receipt } = call_device(
                        &cli,
                        &OrdererRequest::SubmitCell {
                            cell: cell.to_vec(),
                        },
                    )?
                    else {
                        return Err("unexpected submit_cell response during bench".into());
                    };
                    verify_statement(&receipt, &vk).map_err(|e| e.to_string())?;
                    times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                times_ms.sort_by(|a, b| a.total_cmp(b));
                let p50 = times_ms[(times_ms.len() * 50) / 100];
                let p95 = times_ms[((times_ms.len() * 95) / 100).min(times_ms.len() - 1)];
                println!(
                    "=== E2E submit_cell latency [{env_tag}, n={}]: min={:.2}ms p50={:.2}ms p95={:.2}ms max={:.2}ms ===",
                    times_ms.len(),
                    times_ms[0],
                    p50,
                    p95,
                    times_ms[times_ms.len() - 1]
                );
            }
        }
        Cmd::Smoke {
            name,
            seed,
            steps,
            iterations,
            out,
        } => {
            let req = SmokeRequest {
                name: name.clone(),
                seed: *seed,
                steps: *steps,
                iterations: *iterations,
            };
            let resp = execute_smoke_with_transport(&req, |bytes| call_raw_payload(&cli, bytes))?;
            let json_out = serde_json::to_string_pretty(&resp).unwrap();
            if let Some(op) = out {
                fs::write(op, &json_out).map_err(|e| e.to_string())?;
            }
            println!("{json_out}");
            if !resp.ok {
                return Err(format!("smoke `{}` failed: {}", resp.name, resp.summary));
            }
        }
        Cmd::Problem {
            name,
            drop_before_device,
        } => {
            run_problem_harness(name, *drop_before_device)?;
        }
        Cmd::Host { sub } => match sub {
            HostCmd::Execute {
                accepted,
                mode,
                omit,
                inject,
                reorder,
                duplicate,
                out,
            } => {
                #[derive(Deserialize)]
                struct AccRow {
                    tx_id: String,
                }
                let raw = fs::read_to_string(accepted).map_err(|e| e.to_string())?;
                let rows: Vec<AccRow> = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                let mut tx_ids = Vec::with_capacity(rows.len());
                for r in rows {
                    tx_ids.push(hex_to_bytes32(&r.tx_id)?);
                }
                let exec_mode = if let Some(seq) = omit {
                    glass_sdk::ExecutionMode::OmitPosition(*seq)
                } else if let Some(inj) = inject {
                    glass_sdk::ExecutionMode::InjectTx(hex_to_bytes32(inj).unwrap_or([0xFF; 32]))
                } else if let Some(dup) = duplicate {
                    glass_sdk::ExecutionMode::DuplicatePosition(*dup)
                } else if let Some(pair) = reorder {
                    let parts: Vec<usize> = pair
                        .split(',')
                        .filter_map(|s| s.trim().parse().ok())
                        .collect();
                    if parts.len() != 2 {
                        return Err("reorder expects `a,b` (1-based positions)".into());
                    }
                    glass_sdk::ExecutionMode::ReorderSwap(parts[0], parts[1])
                } else if mode == "honest" {
                    glass_sdk::ExecutionMode::Honest
                } else {
                    return Err(format!("unknown mode {mode}"));
                };
                let block = glass_sdk::execute_batch(&tx_ids, exec_mode);
                fs::write(out, serde_json::to_string_pretty(&block).unwrap())
                    .map_err(|e| e.to_string())?;
                println!(
                    "[ok] wrote {} ({} executed txs)",
                    out.display(),
                    block.executed_tx_ids.len()
                );
            }
            HostCmd::PostClose {
                rpc,
                contract,
                close,
                accepted,
            } => {
                let stmt: Signed<EpochClose> =
                    parse_signed_flex(&fs::read_to_string(close).map_err(|e| e.to_string())?)?;
                let close_bytes = stmt.body.to_signing_bytes();
                let close_hash = sha256_tagged(b"GO-CLOSE-HASH-v2", &[&close_bytes]);
                let calldata = if let Some(acc_path) = accepted {
                    #[derive(Deserialize)]
                    struct AccRow {
                        tx_id: String,
                    }
                    let acc: Vec<AccRow> = serde_json::from_str(
                        &fs::read_to_string(acc_path).map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                    // Selector 0xa8ab2340: postCloseFull(bytes32,uint64,bytes32,bytes32,bytes,bytes,bytes32[])
                    let cb_padded = abi_bytes(&close_bytes);
                    let sig_padded = abi_bytes(&stmt.signature);
                    let head_len = 32 * 7;
                    let off_close = head_len;
                    let off_sig = off_close + cb_padded.len();
                    let off_txs = off_sig + sig_padded.len();

                    let mut c = vec![0xa8, 0xab, 0x23, 0x40];
                    c.extend_from_slice(&stmt.body.device_id);
                    c.extend_from_slice(&abi_u64_word(stmt.body.epoch));
                    c.extend_from_slice(&close_hash);
                    c.extend_from_slice(&stmt.body.ordered_list_hash);
                    c.extend_from_slice(&abi_u64_word(off_close as u64));
                    c.extend_from_slice(&abi_u64_word(off_sig as u64));
                    c.extend_from_slice(&abi_u64_word(off_txs as u64));
                    c.extend_from_slice(&cb_padded);
                    c.extend_from_slice(&sig_padded);
                    c.extend_from_slice(&abi_u64_word(acc.len() as u64));
                    for row in &acc {
                        c.extend_from_slice(&hex_to_bytes32(&row.tx_id)?);
                    }
                    c
                } else {
                    // Selector 0xba0e785b: postClose(bytes32 deviceId, uint64 epoch, bytes32 closeHash, bytes32 orderedListHash)
                    let mut c = vec![0xba, 0x0e, 0x78, 0x5b];
                    c.extend_from_slice(&stmt.body.device_id);
                    c.extend_from_slice(&abi_u64_word(stmt.body.epoch));
                    c.extend_from_slice(&close_hash);
                    c.extend_from_slice(&stmt.body.ordered_list_hash);
                    c
                };
                let accounts = json_rpc_call(rpc, "eth_accounts", serde_json::json!([]))?;
                let from = accounts[0].as_str().ok_or("no anvil unlocked account")?;
                let tx_hash = json_rpc_call(
                    rpc,
                    "eth_sendTransaction",
                    serde_json::json!([{
                        "from": from,
                        "to": contract,
                        "data": format!("0x{}", hex::encode(calldata))
                    }]),
                )?;
                println!(
                    "[ok] posted ClosePosted epoch {} tx={}",
                    stmt.body.epoch, tx_hash
                );
            }
            HostCmd::EnrollChain {
                rpc,
                contract,
                descriptor,
            } => {
                let (device_id, signing_pk, encryption_pk, suite_id) = if let Some(p) = descriptor {
                    let raw = fs::read_to_string(p).map_err(|e| e.to_string())?;
                    if let Ok(d) = serde_json::from_str::<DeviceDescriptor>(&raw) {
                        (
                            d.device_id,
                            d.signing_public_key,
                            d.encryption_public_key,
                            d.suite_id,
                        )
                    } else {
                        #[derive(Deserialize)]
                        struct HexDesc {
                            device_id: String,
                            signing_public_key: String,
                            encryption_public_key: String,
                            suite_id: u8,
                        }
                        let h: HexDesc = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
                        (
                            hex_to_bytes32(&h.device_id)?,
                            hex_to_bytes32(&h.signing_public_key)?,
                            hex_to_bytes32(&h.encryption_public_key)?,
                            h.suite_id,
                        )
                    }
                } else {
                    let d = load_descriptor(&cli)?;
                    (
                        d.device_id,
                        d.signing_public_key,
                        d.encryption_public_key,
                        d.suite_id,
                    )
                };
                // Selector 0xc1f8ff1b: enrollDevice(bytes32,bytes32,bytes32,uint8)
                let mut calldata = vec![0xc1, 0xf8, 0xff, 0x1b];
                calldata.extend_from_slice(&device_id);
                calldata.extend_from_slice(&signing_pk);
                calldata.extend_from_slice(&encryption_pk);
                calldata.extend_from_slice(&abi_u64_word(suite_id as u64));
                let accounts = json_rpc_call(rpc, "eth_accounts", serde_json::json!([]))?;
                let from = accounts[0].as_str().ok_or("no anvil unlocked account")?;
                let tx_hash = json_rpc_call(
                    rpc,
                    "eth_sendTransaction",
                    serde_json::json!([{
                        "from": from,
                        "to": contract,
                        "data": format!("0x{}", hex::encode(calldata))
                    }]),
                )?;
                println!(
                    "[ok] posted DeviceEnrolled {} tx={}",
                    hex::encode(device_id),
                    tx_hash
                );
            }
            HostCmd::ExecuteChain {
                rpc,
                contract,
                epoch,
                block,
            } => {
                #[derive(Deserialize)]
                struct Blk {
                    executed_tx_ids: Vec<String>,
                }
                let blk: Blk =
                    serde_json::from_str(&fs::read_to_string(block).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                // Selector 0xd4d3edfe: executeBatch(uint64 epoch, bytes32[] txIds)
                let mut calldata = vec![0xd4, 0xd3, 0xed, 0xfe];
                calldata.extend_from_slice(&abi_u64_word(*epoch));
                calldata.extend_from_slice(&abi_u64_word(64)); // offset to bytes32[]
                calldata.extend_from_slice(&abi_u64_word(blk.executed_tx_ids.len() as u64));
                for tid in &blk.executed_tx_ids {
                    calldata.extend_from_slice(&hex_to_bytes32(tid)?);
                }
                let accounts = json_rpc_call(rpc, "eth_accounts", serde_json::json!([]))?;
                let from = accounts[0].as_str().ok_or("no anvil unlocked account")?;
                let tx_hash = json_rpc_call(
                    rpc,
                    "eth_sendTransaction",
                    serde_json::json!([{
                        "from": from,
                        "to": contract,
                        "data": format!("0x{}", hex::encode(calldata))
                    }]),
                )?;
                println!(
                    "[ok] posted Executed batch ({} txs) tx={}",
                    blk.executed_tx_ids.len(),
                    tx_hash
                );
            }
        },
        Cmd::Serve {
            port,
            web_dir,
            repo_root,
            read_only,
            token,
        } => {
            let tok = token.clone().unwrap_or_else(bridge::generate_session_token);
            let mode_label = if cli.hid {
                "REAL BOARD"
            } else {
                "LOCAL EMULATOR"
            }
            .to_string();
            bridge::serve(bridge::BridgeConfig {
                bind_port: *port,
                web_root: web_dir.clone(),
                repo_root: repo_root.clone(),
                token: tok,
                read_only: *read_only,
                mode_label,
                cli: bridge::CliBridgeTarget {
                    hid: cli.hid,
                    addr: cli.addr.clone(),
                    state_dir: cli.state_dir.clone(),
                },
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use glass_proto::digest::device_id as derive_device_id;
    use glass_proto::types::sign_statement;

    #[test]
    fn rejects_stale_or_replayed_epoch_open_and_withheld_prior_close() {
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let vk = sk.verifying_key();
        let epk = [0x44; 32];
        let did = derive_device_id(&vk.to_bytes(), &epk, SUITE_ID);
        let stale_open = sign_statement(
            EpochOpen {
                protocol_version: PROTOCOL_VERSION,
                suite_id: SUITE_ID,
                device_id: did,
                epoch: 2,
                previous_close_hash: [0x12; 32],
                opening_counter_value: 1,
                counter_mode: CounterMode::Epoch,
                opened_at_ms: 1000,
                min_window_ms: 20_000,
                max_window_ms: 300_000,
                beacon_commitment: [0xAA; 32],
                validity_rule_hash: validity_rule_hash(),
                ordering_rule_hash: ordering_rule_hash(),
                build_id: [0x55; 32],
                boot_report_hash: [0x66; 32],
                encryption_epoch_public_key: [0x77; 32],
            },
            &sk,
        )
        .unwrap();
        let fresh_status = sign_statement(
            Status {
                challenge_nonce: [0x99; 32],
                device_id: did,
                epoch: 2,
                state: EpochState::Open,
                rollback_detected: false,
                provisioned: true,
                next_sequence: 1,
                accepted_count: 0,
                transcript_root: [0; 32],
                previous_close_hash: [0x12; 32],
                counter_value: 1,
                counter_mode: CounterMode::Epoch,
                beacon_commitment: [0xBB; 32],
                remaining_intent_capacity: 18,
                validity_rule_hash: validity_rule_hash(),
                ordering_rule_hash: ordering_rule_hash(),
                build_id: [0x55; 32],
                boot_report_hash: [0x66; 32],
            },
            &sk,
        )
        .unwrap();
        let err = validate_open_against_status(&stale_open, &fresh_status, &vk, &did).unwrap_err();
        assert!(
            err.contains("stale"),
            "expected stale open error, got {err}"
        );

        let w_err = verify_prior_close_link(&stale_open.body, None, &vk).unwrap_err();
        assert!(
            w_err.contains("PREV_CLOSE_MISSING"),
            "expected PREV_CLOSE_MISSING, got {w_err}"
        );
    }

    #[test]
    fn problem_harnesses_execute_cleanly() {
        run_problem_harness("silence", true).unwrap();
        run_problem_harness("first-contact", false).unwrap();
        run_problem_harness("time", false).unwrap();
        run_problem_harness("silicon", false).unwrap();
        run_problem_harness("self-report", false).unwrap();

        let busy_raw = OrdererResponse::Busy {
            message: "device busy: recovering journal".into(),
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&busy_raw, &mut bytes).unwrap();
        let dec: OrdererResponse = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert!(matches!(dec, OrdererResponse::Busy { .. }));
    }

    #[test]
    fn glassctl_smoke_fake_transport_roundtrip_and_failure() {
        let req = SmokeRequest {
            name: "bio-fence".into(),
            seed: 42,
            steps: 10,
            iterations: 8,
        };
        let resp = execute_smoke_with_transport(&req, |wire| {
            assert!(wire.starts_with(b"SMK1"));
            let inner: SmokeRequest = ciborium::from_reader(&wire[4..]).unwrap();
            assert_eq!(inner.name, "bio-fence");
            let r = SmokeResponse {
                name: inner.name,
                ok: true,
                summary: "window-excluded=preserved window-included=overwritten".into(),
                metrics: serde_json::json!({ "excluded_intact": true, "included_written": true }),
            };
            let mut out = Vec::new();
            ciborium::into_writer(&r, &mut out).unwrap();
            Ok(out)
        })
        .unwrap();
        assert!(resp.ok);
        assert_eq!(resp.name, "bio-fence");

        // Negative control: malformed CBOR response rejected cleanly
        let bad = execute_smoke_with_transport(&req, |_| Ok(b"NOT_CBOR".to_vec()));
        assert!(bad.is_err());
    }

    /// `hostlink`'s bulkhead answers with a hand-encoded CBOR error when
    /// ordererd does not reply in time. It must decode as OrdererResponse.
    #[test]
    fn bulkhead_error_frame_decodes() {
        fn uint(v: &mut Vec<u8>, n: u64) {
            if n < 24 {
                v.push(n as u8)
            } else if n < 256 {
                v.push(0x18);
                v.push(n as u8)
            } else {
                v.push(0x19);
                v.extend_from_slice(&(n as u16).to_be_bytes())
            }
        }
        fn text(v: &mut Vec<u8>, s: &str) {
            let n = s.len();
            if n < 24 {
                v.push(0x60 | n as u8)
            } else if n < 256 {
                v.push(0x78);
                v.push(n as u8)
            } else {
                v.push(0x79);
                v.extend_from_slice(&(n as u16).to_be_bytes())
            }
            v.extend_from_slice(s.as_bytes());
        }
        let mut v = vec![0xA3];
        text(&mut v, "kind");
        text(&mut v, "Err");
        text(&mut v, "code");
        uint(&mut v, 99);
        text(&mut v, "message");
        text(&mut v, "ordererd busy; check diag");
        let got: OrdererResponse =
            ciborium::from_reader(v.as_slice()).expect("bulkhead error frame must decode");
        match got {
            OrdererResponse::Err { code, message } => {
                assert_eq!(code, 99);
                assert!(message.contains("busy"));
            }
            other => panic!("expected Err, got {other:?}"),
        }
    }

    #[test]
    fn glassctl_enroll_expect_words_matches_and_refuses_evil_emulator() {
        let good_words = format_fingerprint(&[0x11; 32]);
        let evil_words = format_fingerprint(&[0x22; 32]);
        assert_ne!(good_words, evil_words);

        // TOFU (expect=None) would silently accept evil_words, whereas --expect-words refuses.
        let norm_exp: Vec<&str> = good_words.split_whitespace().collect();
        let norm_evil: Vec<&str> = evil_words.split_whitespace().collect();
        assert_ne!(norm_exp, norm_evil);
        let cli_match = Cli::try_parse_from(["glassctl", "enroll", "--expect-words", &good_words]);
        assert!(cli_match.is_ok(), "--expect-words CLI alias must parse");

        let cli_rpc = Cli::try_parse_from([
            "glassctl",
            "verify",
            "--rpc",
            "http://127.0.0.1:8545",
            "--contract",
            "0x0000000000000000000000000000000000000001",
            "--epoch",
            "1",
            "--device-id",
            &hex::encode([0x11; 32]),
        ]);
        assert!(
            cli_rpc.is_ok(),
            "verify --rpc --device-id CLI alias must parse"
        );
    }
}

#[allow(clippy::items_after_test_module)]
fn call_probe(cli: &Cli) -> Result<String, String> {
    call_hostlink_frame(cli, TYPE_PROBE)
}

#[allow(clippy::items_after_test_module)]
pub(crate) fn call_hostlink_frame(cli: &Cli, frame_type: u8) -> Result<String, String> {
    let mut frame = Vec::with_capacity(5);
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.push(frame_type);

    let payload = if cli.hid {
        let api = hidapi::HidApi::new().map_err(|e| format!("hidapi init: {e}"))?;
        let dev = api
            .open(DABAO_VID, DABAO_PID)
            .map_err(|e| format!("open Dabao HID ({DABAO_VID:04x}:{DABAO_PID:04x}): {e}"))?;
        let mut pkt = [0u8; 65];
        pkt[1..1 + frame.len()].copy_from_slice(&frame);
        dev.write(&pkt).map_err(|e| format!("hid write: {e}"))?;
        let mut rx = Vec::new();
        let mut expected_len: Option<usize> = None;
        loop {
            let mut buf = [0u8; 64];
            let n = dev
                // Mutating ops (journal sync + signing) can take seconds on
                // RV32/RRAM; abandoning one mid-flight wedges the device's reply
                // path. Wait generously for the first chunk.
                .read_timeout(&mut buf, 120_000)
                .map_err(|e| format!("hid read: {e}"))?;
            if n == 0 {
                return Err("hid probe read timeout".into());
            }
            rx.extend_from_slice(&buf[..n]);
            if expected_len.is_none() && rx.len() >= 4 {
                let len = u32::from_be_bytes([rx[0], rx[1], rx[2], rx[3]]) as usize;
                if len == 0 || len > 131_072 {
                    return Err(format!("invalid HID probe response len {len}"));
                }
                expected_len = Some(len);
            }
            if let Some(flen) = expected_len {
                if rx.len() >= 4 + flen {
                    if rx[4] != frame_type {
                        return Err(format!("unexpected probe frame type 0x{:02x}", rx[4]));
                    }
                    break rx[5..4 + flen].to_vec();
                }
            }
        }
    } else {
        let mut stream =
            TcpStream::connect(&cli.addr).map_err(|e| format!("connect {}: {e}", cli.addr))?;
        stream.write_all(&frame).map_err(|e| e.to_string())?;
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).map_err(|e| e.to_string())?;
        let flen = u32::from_be_bytes(hdr) as usize;
        let mut buf = vec![0u8; flen];
        stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
        if buf[0] != frame_type {
            return Err(format!("unexpected probe frame type 0x{:02x}", buf[0]));
        }
        buf[1..].to_vec()
    };
    Ok(String::from_utf8_lossy(&payload).to_string())
}

#[allow(clippy::items_after_test_module)]
fn run_problem_harness(name: &str, drop_before_device: bool) -> Result<(), String> {
    use glass_model::mock::{MemoryStorage, MemoryVault, MockClock, MockCounter, MockEntropy};
    use glass_model::{Orderer, OrdererConfig, OrdererError};

    match name {
        "silence" => {
            println!("=== Problem 1: SILENCE (a missing receipt looks like a dead cable) ===");
            let clk = MockClock::new(1_000);
            let mut ord = Orderer::new(
                MemoryStorage::default(),
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                MockCounter::new(CounterMode::Epoch, 0),
                clk,
                MockEntropy::from_seed([1; 32]),
                OrdererConfig::for_current_build(),
            )
            .map_err(|e| e.to_string())?;
            let open = ord.open_epoch().map_err(|e| e.to_string())?;
            let usk = demo_user_key("alice");
            let intent = Intent::sign_new(1, 1, b"silence-test", &usk).map_err(|e| e.to_string())?;
            let cell = seal_cell_with_ephemeral(
                1,
                &open.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(OsRng),
                [9u8; 24],
                &intent.to_bytes(),
            )
            .map_err(|e| e.to_string())?;
            let delivered = !drop_before_device;
            if delivered {
                let r = ord.submit_cell(&cell).map_err(|e| e.to_string())?;
                println!("  delivered=true -> device returned seq={} root={}..", r.body.sequence, hex::encode(&r.body.transcript_root[..6]));
            } else {
                println!("  --drop-before-device: host never forwarded cell.");
                println!("  VERDICT: SILENCE (accepted_count=0 on box, no receipt issued; indistinguishable from unplugged USB cable)");
            }
            println!("  WHAT MOVES THE EDGE: Adding a second ingress relay gives you a signed relay ACK — then moves SILENCE to user <-> relay.");
        }
        "arrival" => {
            println!("=== Problem 2: ARRIVAL (host shapes pre-delivery timing and epoch choice) ===");
            println!("  Post-arrival order inside an open epoch is uniform over SHA256('GO-ORD-v2'||beacon||tx_id).");
            println!("  Compare via `glassctl demo roulette --trials 10000 --intents 16` -> ~6.25% uniform once inside, vs pre-arrival drops/epoch selection controlled by host.");
            println!("  WHAT MOVES THE EDGE: Committing a minimum window moves censorship from reorder to epoch delay; it cannot force the host to open Epoch N+1 on time.");
        }
        "first-contact" => {
            println!("=== Problem 3: FIRST CONTACT (host-mediated TOFU fails invisibly) ===");
            let make = |seed: u8| {
                let clk = MockClock::new(1000);
                let mut ord = Orderer::new(
                    MemoryStorage::default(),
                    MemoryVault::from_seeds([seed; 32], [seed.wrapping_add(1); 32]),
                    MockCounter::new(CounterMode::Epoch, 0),
                    clk.clone(),
                    MockEntropy::from_seed([seed; 32]),
                    OrdererConfig {
                        min_epoch_window_ms: 500,
                        ..OrdererConfig::for_current_build()
                    },
                )?;
                let desc = ord.descriptor()?;
                let open = ord.open_epoch()?;
                let usk = demo_user_key("alice");
                let intent = Intent::sign_new(1, 1, b"first-contact-note", &usk).unwrap();
                let cell = seal_cell_with_ephemeral(
                    1,
                    &open.body.encryption_epoch_public_key,
                    EphemeralSecret::random_from_rng(OsRng),
                    [7u8; 24],
                    &intent.to_bytes(),
                ).unwrap();
                let receipt = ord.submit_cell(&cell)?;
                clk.advance(500);
                let close = ord.close_epoch()?;
                Ok::<_, OrdererError>((desc, open, receipt, close))
            };
            let (r_desc, r_open, r_rec, r_close) = make(0x11).map_err(|e| e.to_string())?;
            let (e_desc, e_open, e_rec, e_close) = make(0x99).map_err(|e| e.to_string())?;
            let r_fp = format_fingerprint(&r_desc.device_id);
            let e_fp = format_fingerprint(&e_desc.device_id);
            assert_ne!(r_desc.device_id, e_desc.device_id);

            // Failing case (TOFU): verify each box against the key descriptor reported over the host wire!
            for (tag, desc, open, rec, close) in [
                ("Real Emulator (TOFU)", &r_desc, &r_open, &r_rec, &r_close),
                ("Evil Emulator #2 (TOFU)", &e_desc, &e_open, &e_rec, &e_close),
            ] {
                let vk = VerifyingKey::from_bytes(&desc.signing_public_key).unwrap();
                let sig_ok = verify_statement(open, &vk).is_ok()
                    && verify_statement(rec, &vk).is_ok()
                    && verify_statement(close, &vk).is_ok();
                let fp = format_fingerprint(&desc.device_id);
                println!("  {tag}: fingerprint=[{fp}] -> open/receipt/close sigs={}", if sig_ok { "PASS" } else { "FAIL" });
                assert!(sig_ok);
            }
            println!("  VERDICT UNDER TOFU: BOTH PASS! Evidence alone cannot tell these apart.");

            // Rescued only by out-of-band OLED / second-console fingerprint comparison:
            println!("  Out-of-band OLED expected fingerprint: [{r_fp}]");
            println!("  Evil Emulator #2 presented:          [{e_fp}]");
            assert_ne!(r_desc.device_id, e_desc.device_id);
            println!("  With OLED / 2nd-console pin:         FAIL DEVICE_NOT_ENROLLED");
            println!("  WHAT MOVES THE EDGE: An out-of-band SH1106 OLED moves first contact off the host wire to your eyes + HAL IOX/I2C/BIO exclusion.");
        }
        "time" => {
            println!("=== Problem 4: TIME (window across reboots != wall clock) ===");
            let dir = std::env::temp_dir().join(format!("go_prob_time_{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let cpath = dir.with_extension("ctr");
            let _ = fs::remove_file(&cpath);
            let cfg = OrdererConfig {
                min_epoch_window_ms: 500,
                max_epoch_window_ms: 5_000,
                ..OrdererConfig::for_current_build()
            };
            let epk = {
                let c1 = MockClock::new(0);
                let mut o1 = Orderer::new(
                    glass_model::FileStorage::open(&dir).map_err(|e| e.to_string())?,
                    MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                    glass_model::FileCounter::open(&cpath, CounterMode::Epoch).map_err(|e| e.to_string())?,
                    c1.clone(),
                    MockEntropy::from_seed([5; 32]),
                    cfg,
                )
                .map_err(|e| e.to_string())?;
                let op = o1.open_epoch().map_err(|e| e.to_string())?;
                c1.advance(3_000);
                let u1 = demo_user_key("t1");
                let cl = seal_cell_with_ephemeral(
                    1,
                    &op.body.encryption_epoch_public_key,
                    EphemeralSecret::random_from_rng(OsRng),
                    [1u8; 24],
                    &Intent::sign_new(1, 1, b"w1", &u1).unwrap().to_bytes(),
                )
                .map_err(|e| e.to_string())?;
                o1.submit_cell(&cl).map_err(|e| e.to_string())?;
                op.body.encryption_epoch_public_key
            };
            // Reboot resets device clock to 0; advance 2,500ms -> accumulated = 5,500ms > max 5,000ms!
            let c2 = MockClock::new(0);
            let mut o2 = Orderer::new(
                glass_model::FileStorage::open(&dir).map_err(|e| e.to_string())?,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                glass_model::FileCounter::open(&cpath, CounterMode::Epoch).map_err(|e| e.to_string())?,
                c2.clone(),
                MockEntropy::from_seed([5; 32]),
                cfg,
            )
            .map_err(|e| e.to_string())?;
            c2.advance(2_500);
            let u2 = demo_user_key("t2");
            let c2_cell = seal_cell_with_ephemeral(
                1,
                &epk,
                EphemeralSecret::random_from_rng(OsRng),
                [2u8; 24],
                &Intent::sign_new(1, 1, b"w2", &u2).unwrap().to_bytes(),
            )
            .map_err(|e| e.to_string())?;
            let err = o2.submit_cell(&c2_cell).unwrap_err();
            println!("  Boot1 (+3000ms) -> Power Cut (clock reset 0) -> Boot2 (+2500ms) => {err}");
            assert!(matches!(err, OrdererError::EpochWindowExpired { .. }));
            println!("  WHAT MOVES THE EDGE: Persisting accumulated_open_ms prevents infinite reboot extension, yet an offline unplugged gap still leaves zero powered ticks.");
            let _ = fs::remove_dir_all(&dir);
            let _ = fs::remove_file(&cpath);
        }
        "silicon" => {
            println!("=== Problem 5: WHERE THE OPEN ENDS (closed pads, PLL, boot0, dev-mode) ===");
            println!("  - Open source: xous-core, glass-order, Baochip-1x open RTL modules.");
            println!("  - Still opaque: closed analog IP/PLL/pads, EEPROM/efuses outside RTL, physical die without IRIS, developer-mode flashing (dev.key).");
            println!("  WHAT MOVES THE EDGE: Signed boot + key separation moves trust out of the custodian; physical microscope inspection moves it from software claim to die geometry.");
        }
        "self-report" => {
            println!("=== Problem 6: SELF-REPORT (a device cannot testify to its own build, boot state, or silicon) ===");
            println!("  - Self-reported build_id:      {} (not hardware-attested; info only)", glass_proto::BUILD_ID_HEX);
            println!("  - Boot state measurement:      UNMEASURED in S_RC / PostureV1 hash in W (self-reported; a reflashed device can omit or lie)");
            println!("  - Bootloader custody status:   DEVELOPER MODE (custodian can reflash dev-key firmware & read slots)");
            println!("  WHAT MOVES THE EDGE: Publishing expected UF2 SHA-256 digests + reproducible builds + verifier SELF-REPORTED warning makes fake attestations visible, while silicon identity stays outside software.");
        }
        "who-checks-checker" => {
            println!("=== Problem 7: WHO CHECKS THE CHECKER (single verifier / single build-host trust) ===");
            println!("  - Triad verifiers:             Rust (glassctl) + Python (glass_verify.py) + pure-JS (glass_verify.mjs)");
            println!("  - Independent build workflow:  .github/workflows/build-images.yml");
            println!("  - Chain-only check:            glassctl verify --rpc --device-id reads chain logs directly without host bundles");
        }
        "chip-capabilities" => {
            println!("=== Problem 8: WHAT THE CHIP LETS AN APP DO (Dabao / Xous PID 9 boundary) ===");
            println!("  - Denied in S_RC:              keystore AppKey slots 132..135, I2C TX/clk, ConfigureIox/SetGpioBank PB11/12, ConfigureBio, all 23 BioOps, kernel/ordererd MMIO");
            println!("  - Remaining HAL/USB risks:     ConfigureUdmaClock/PeriphReset ungated (DoS only), IncOneWayCounter/RawTrng ungated, HealthStats panic (R-06)");
        }
        "all" => {
            for k in ["silence", "arrival", "first-contact", "time", "silicon", "self-report", "who-checks-checker", "chip-capabilities"] {
                run_problem_harness(k, true)?;
                println!();
            }
        }
        other => return Err(format!("unknown problem `{other}` (use silence|arrival|first-contact|time|silicon|self-report|who-checks-checker|chip-capabilities|all)")),
    }
    Ok(())
}
