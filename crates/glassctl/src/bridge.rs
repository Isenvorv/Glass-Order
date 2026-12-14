use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::VerifyingKey;
use glass_proto::cell::seal_cell_with_ephemeral;
use glass_proto::digest::{format_fingerprint, ordered_list_hash, sha256_tagged};
use glass_proto::intent::Intent;
use glass_proto::types::{encode_receipt_token, verify_statement, EpochOpen, EpochState, Signed};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use x25519_dalek::EphemeralSecret;

use crate::{
    call_device, demo_user_key, load_descriptor, to_hex_json, Cli, OrdererRequest, OrdererResponse,
};

#[derive(Clone)]
pub struct BridgeConfig {
    pub bind_port: u16,
    pub web_root: PathBuf,
    pub repo_root: PathBuf,
    pub token: String,
    pub read_only: bool,
    pub mode_label: String,
    pub cli: CliBridgeTarget,
}

#[derive(Clone)]
pub struct CliBridgeTarget {
    pub hid: bool,
    pub addr: String,
    pub state_dir: PathBuf,
}

impl CliBridgeTarget {
    fn to_cli(&self) -> Cli {
        Cli {
            hid: self.hid,
            addr: self.addr.clone(),
            state_dir: self.state_dir.clone(),
            cmd: crate::Cmd::Ping,
        }
    }
}

pub fn generate_session_token() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn send_http(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_json(stream: &mut TcpStream, status: &str, val: serde_json::Value) {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    send_http(stream, status, "application/json; charset=utf-8", &body);
}

pub fn validate_host_header(host: Option<&str>, port: u16) -> bool {
    let Some(h) = host else { return false };
    let expected1 = format!("127.0.0.1:{port}");
    let expected2 = format!("localhost:{port}");
    h.eq_ignore_ascii_case(&expected1)
        || h.eq_ignore_ascii_case(&expected2)
        || h.eq_ignore_ascii_case("127.0.0.1")
        || h.eq_ignore_ascii_case("localhost")
}

pub fn validate_origin_header(origin: Option<&str>, port: u16, required: bool) -> bool {
    let Some(org) = origin else {
        return !required;
    };
    let o1 = format!("http://127.0.0.1:{port}");
    let o2 = format!("http://localhost:{port}");
    org.eq_ignore_ascii_case(&o1) || org.eq_ignore_ascii_case(&o2)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_query_token(target: &str) -> (&str, Option<String>) {
    match target.split_once('?') {
        Some((path, q)) => {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "token" {
                        return (path, Some(v.to_string()));
                    }
                }
            }
            (path, None)
        }
        None => (target, None),
    }
}

fn extract_token_headers_only(
    headers: &HashMap<String, String>,
    allow_cookie: bool,
) -> Option<String> {
    if let Some(auth) = headers.get("authorization") {
        if let Some(rest) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            return Some(rest.trim().to_string());
        }
    }
    if let Some(t) = headers.get("x-glass-token") {
        return Some(t.trim().to_string());
    }
    if allow_cookie {
        if let Some(cookie) = headers.get("cookie") {
            for part in cookie.split(';') {
                let trimmed = part.trim();
                if let Some(v) = trimmed.strip_prefix("glass_token=") {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    let clean = rel.trim_start_matches('/');
    let mut p = root.to_path_buf();
    for comp in Path::new(clean).components() {
        match comp {
            Component::Normal(c) => p.push(c),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(p)
}

fn content_type_for(p: &Path) -> &'static str {
    match p.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "mjs" | "js" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

fn handle_api(
    cfg: &BridgeConfig,
    method: &str,
    path: &str,
    raw_query: &str,
    body: &[u8],
) -> (String, serde_json::Value) {
    let cli = cfg.cli.to_cli();
    let is_mutation = method.eq_ignore_ascii_case("POST")
        && matches!(
            path,
            "/api/epoch/open" | "/api/intent/send" | "/api/epoch/close"
        );
    if cfg.read_only && is_mutation {
        return (
            "403 Forbidden".into(),
            serde_json::json!({ "error": "read-only judge mode enabled; device mutations disabled" }),
        );
    }

    match (method, path) {
        ("GET", "/api/info") => {
            let desc = load_descriptor(&cli).ok();
            let fp = desc.as_ref().map(|d| format_fingerprint(&d.device_id));
            (
                "200 OK".into(),
                serde_json::json!({
                    "mode": cfg.mode_label,
                    "readOnly": cfg.read_only,
                    "enrolled": desc.is_some(),
                    "deviceId": desc.as_ref().map(|d| hex::encode(d.device_id)),
                    "fingerprint": fp,
                }),
            )
        }
        ("POST", "/api/status") | ("GET", "/api/status") => {
            let desc = match load_descriptor(&cli) {
                Ok(d) => d,
                Err(_) => match call_device(&cli, &OrdererRequest::GetDescriptor) {
                    Ok(OrdererResponse::OkDescriptor { descriptor }) => descriptor,
                    Ok(_) => {
                        return (
                            "502 Bad Gateway".into(),
                            serde_json::json!({ "error": "unexpected descriptor" }),
                        )
                    }
                    Err(e) => return ("502 Bad Gateway".into(), serde_json::json!({ "error": e })),
                },
            };
            let mut ch = [0u8; 32];
            OsRng.fill_bytes(&mut ch);
            match call_device(
                &cli,
                &OrdererRequest::ChallengeStatus { nonce: ch.to_vec() },
            ) {
                Ok(OrdererResponse::OkStatus { status }) => {
                    let vk = VerifyingKey::from_bytes(&desc.signing_public_key).unwrap();
                    if verify_statement(&status, &vk).is_err() || status.body.challenge_nonce != ch
                    {
                        return (
                            "502 Bad Gateway".into(),
                            serde_json::json!({ "error": "device status signature/nonce check failed" }),
                        );
                    }
                    (
                        "200 OK".into(),
                        serde_json::json!({
                            "status": to_hex_json(&status),
                            "fingerprint": format_fingerprint(&desc.device_id),
                            "device_public_key": {
                                "device_id": hex::encode(desc.device_id),
                                "fingerprint": format_fingerprint(&desc.device_id),
                                "signing_public_key": hex::encode(desc.signing_public_key),
                                "encryption_public_key": hex::encode(desc.encryption_public_key),
                                "suite_id": desc.suite_id,
                            }
                        }),
                    )
                }
                Ok(_) => (
                    "502 Bad Gateway".into(),
                    serde_json::json!({ "error": "unexpected status response" }),
                ),
                Err(e) => ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            }
        }
        ("POST", "/api/epoch/open") => {
            let desc = match load_descriptor(&cli) {
                Ok(d) => d,
                Err(_) => match call_device(&cli, &OrdererRequest::GetDescriptor) {
                    Ok(OrdererResponse::OkDescriptor { descriptor }) => {
                        let _ = fs::create_dir_all(&cfg.cli.state_dir);
                        let _ = fs::write(
                            cfg.cli.state_dir.join("descriptor.json"),
                            serde_json::to_string_pretty(&descriptor).unwrap(),
                        );
                        descriptor
                    }
                    Ok(_) => {
                        return (
                            "502 Bad Gateway".into(),
                            serde_json::json!({ "error": "unexpected descriptor" }),
                        )
                    }
                    Err(e) => return ("502 Bad Gateway".into(), serde_json::json!({ "error": e })),
                },
            };
            match call_device(&cli, &OrdererRequest::OpenEpoch) {
                Ok(OrdererResponse::OkEpochOpen { open }) => {
                    let vk = VerifyingKey::from_bytes(&desc.signing_public_key).unwrap();
                    if verify_statement(&open, &vk).is_err() {
                        return (
                            "502 Bad Gateway".into(),
                            serde_json::json!({ "error": "open sig invalid" }),
                        );
                    }
                    let _ = fs::create_dir_all(&cfg.cli.state_dir);
                    let _ = fs::write(
                        cfg.cli
                            .state_dir
                            .join(format!("open_epoch_{}.json", open.body.epoch)),
                        serde_json::to_string_pretty(&to_hex_json(&open)).unwrap(),
                    );
                    (
                        "200 OK".into(),
                        serde_json::json!({ "open": to_hex_json(&open) }),
                    )
                }
                Ok(_) => (
                    "502 Bad Gateway".into(),
                    serde_json::json!({ "error": "unexpected open response" }),
                ),
                Err(e) => ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            }
        }
        ("POST", "/api/intent/send") => {
            #[derive(Deserialize)]
            struct Req {
                user: String,
                message: String,
                #[serde(default = "one")]
                nonce: u64,
            }
            fn one() -> u64 {
                1
            }
            let Ok(req) = serde_json::from_slice::<Req>(body) else {
                return (
                    "400 Bad Request".into(),
                    serde_json::json!({ "error": "invalid JSON" }),
                );
            };
            let desc = match load_descriptor(&cli) {
                Ok(d) => d,
                Err(e) => return ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            };
            let vk = VerifyingKey::from_bytes(&desc.signing_public_key).unwrap();
            let mut ch = [0u8; 32];
            OsRng.fill_bytes(&mut ch);
            let status = match call_device(
                &cli,
                &OrdererRequest::ChallengeStatus { nonce: ch.to_vec() },
            ) {
                Ok(OrdererResponse::OkStatus { status }) => status,
                Ok(_) => {
                    return (
                        "502 Bad Gateway".into(),
                        serde_json::json!({ "error": "unexpected status" }),
                    )
                }
                Err(e) => return ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            };
            if verify_statement(&status, &vk).is_err()
                || status.body.challenge_nonce != ch
                || status.body.state != EpochState::Open
            {
                return (
                    "400 Bad Request".into(),
                    serde_json::json!({ "error": "device not in verifiable Open state" }),
                );
            }
            let epoch = status.body.epoch;
            let open_path = cfg.cli.state_dir.join(format!("open_epoch_{epoch}.json"));
            let open_stmt: Signed<EpochOpen> = match fs::read_to_string(&open_path)
                .ok()
                .and_then(|s| crate::parse_signed_flex(&s).ok())
            {
                Some(o) => o,
                None => {
                    return (
                        "400 Bad Request".into(),
                        serde_json::json!({ "error": "missing local EpochOpen for active epoch" }),
                    )
                }
            };
            if verify_statement(&open_stmt, &vk).is_err()
                || open_stmt.body.epoch != epoch
                || open_stmt.body.beacon_commitment != status.body.beacon_commitment
            {
                return (
                    "400 Bad Request".into(),
                    serde_json::json!({ "error": "stale or forged EpochOpen vs fresh device status" }),
                );
            }
            let usk = demo_user_key(&req.user);
            let intent = match Intent::sign_new(epoch, req.nonce, req.message.as_bytes(), &usk) {
                Ok(i) => i,
                Err(e) => {
                    return (
                        "400 Bad Request".into(),
                        serde_json::json!({ "error": e.to_string() }),
                    )
                }
            };
            let mut cn = [0u8; 24];
            OsRng.fill_bytes(&mut cn);
            let cell = seal_cell_with_ephemeral(
                epoch,
                &open_stmt.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(OsRng),
                cn,
                &intent.to_bytes(),
            )
            .unwrap();
            match call_device(
                &cli,
                &OrdererRequest::SubmitCell {
                    cell: cell.to_vec(),
                },
            ) {
                Ok(OrdererResponse::OkReceipt { receipt }) => {
                    if verify_statement(&receipt, &vk).is_err() {
                        return (
                            "502 Bad Gateway".into(),
                            serde_json::json!({ "error": "invalid receipt signature" }),
                        );
                    }
                    let token = encode_receipt_token(
                        &receipt,
                        &desc.signing_public_key,
                        &desc.encryption_public_key,
                    )
                    .unwrap();
                    (
                        "200 OK".into(),
                        serde_json::json!({ "receipt": to_hex_json(&receipt), "token": token }),
                    )
                }
                Ok(_) => (
                    "502 Bad Gateway".into(),
                    serde_json::json!({ "error": "unexpected submit response" }),
                ),
                Err(e) => ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            }
        }
        ("POST", "/api/epoch/close") => {
            let desc = match load_descriptor(&cli) {
                Ok(d) => d,
                Err(e) => return ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            };
            let vk = VerifyingKey::from_bytes(&desc.signing_public_key).unwrap();
            match call_device(&cli, &OrdererRequest::CloseEpoch) {
                Ok(OrdererResponse::OkEpochClose { close }) => {
                    if verify_statement(&close, &vk).is_err() {
                        return (
                            "502 Bad Gateway".into(),
                            serde_json::json!({ "error": "invalid close signature" }),
                        );
                    }
                    let _ = fs::write(
                        cfg.cli
                            .state_dir
                            .join(format!("close_epoch_{}.json", close.body.epoch)),
                        serde_json::to_string_pretty(&to_hex_json(&close)).unwrap(),
                    );
                    (
                        "200 OK".into(),
                        serde_json::json!({ "close": to_hex_json(&close) }),
                    )
                }
                Ok(_) => (
                    "502 Bad Gateway".into(),
                    serde_json::json!({ "error": "unexpected close response" }),
                ),
                Err(e) => ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            }
        }
        ("GET", "/api/epoch/export") => {
            let epoch: u64 = raw_query
                .split('&')
                .find_map(|p| p.strip_prefix("epoch="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let desc = match load_descriptor(&cli) {
                Ok(d) => d,
                Err(e) => return ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            };
            match call_device(&cli, &OrdererRequest::ExportEpoch { epoch }) {
                Ok(OrdererResponse::OkExport {
                    open,
                    accepted,
                    receipts,
                    close,
                }) => {
                    let acc: Vec<_> = accepted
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
                    let rcpts: Vec<_> = receipts
                        .iter()
                        .map(|r| (format!("{:04}.json", r.body.sequence), to_hex_json(r)))
                        .collect();
                    let _ch = sha256_tagged(b"GO-CLOSE-HASH-v2", &[&close.body.ordered_list_hash]);
                    let _ol =
                        ordered_list_hash(&accepted.iter().map(|e| e.tx_id).collect::<Vec<_>>());
                    (
                        "200 OK".into(),
                        serde_json::json!({
                            "device_public_key": {
                                "device_id": hex::encode(desc.device_id),
                                "fingerprint": format_fingerprint(&desc.device_id),
                                "signing_public_key": hex::encode(desc.signing_public_key),
                                "encryption_public_key": hex::encode(desc.encryption_public_key),
                                "suite_id": desc.suite_id,
                            },
                            "epoch_open": to_hex_json(&open),
                            "accepted": acc,
                            "receipts": rcpts,
                            "close": to_hex_json(&close),
                        }),
                    )
                }
                Ok(_) => (
                    "502 Bad Gateway".into(),
                    serde_json::json!({ "error": "unexpected export response" }),
                ),
                Err(e) => ("400 Bad Request".into(), serde_json::json!({ "error": e })),
            }
        }
        ("POST", "/api/probe/live-trap") => {
            match crate::call_hostlink_frame(&cli, crate::TYPE_LIVE_TRAP) {
                Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
                    Ok(val) => ("200 OK".into(), val),
                    Err(_) => ("200 OK".into(), serde_json::json!({ "raw": raw })),
                },
                Err(e) => ("502 Bad Gateway".into(), serde_json::json!({ "error": e })),
            }
        }
        ("POST", "/api/qr") => {
            #[derive(serde::Deserialize)]
            struct QrReq {
                data: String,
            }
            let req: QrReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => {
                    return (
                        "400 Bad Request".into(),
                        serde_json::json!({ "error": format!("bad json: {e}") }),
                    )
                }
            };
            match qrcode::QrCode::new(req.data.as_bytes()) {
                Ok(code) => {
                    let w = code.width();
                    let colors = code.to_colors();
                    let rows: Vec<String> = colors
                        .chunks(w)
                        .map(|row| {
                            row.iter()
                                .map(|c| match c {
                                    qrcode::Color::Dark => '1',
                                    qrcode::Color::Light => '0',
                                })
                                .collect()
                        })
                        .collect();
                    (
                        "200 OK".into(),
                        serde_json::json!({ "width": w, "rows": rows }),
                    )
                }
                Err(e) => (
                    "400 Bad Request".into(),
                    serde_json::json!({ "error": format!("qr encode failed: {e}") }),
                ),
            }
        }
        _ => (
            "404 Not Found".into(),
            serde_json::json!({ "error": "unknown api route" }),
        ),
    }
}

pub fn handle_connection(mut stream: TcpStream, cfg: &BridgeConfig) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        send_http(&mut stream, "400 Bad Request", "text/plain", b"bad request");
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];
    let mut headers = HashMap::new();
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
        line.clear();
    }

    if !validate_host_header(headers.get("host").map(|s| s.as_str()), cfg.bind_port) {
        send_json(
            &mut stream,
            "403 Forbidden",
            serde_json::json!({ "error": "invalid Host header (loopback only)" }),
        );
        return;
    }

    let (path, q_token) = parse_query_token(raw_target);
    let raw_query = raw_target.split_once('?').map(|(_, q)| q).unwrap_or("");
    let content_len: usize = match headers.get("content-length") {
        Some(raw_len) => match raw_len.parse::<usize>() {
            Ok(n) if n > 1_048_576 => {
                send_json(
                    &mut stream,
                    "413 Payload Too Large",
                    serde_json::json!({ "error": "request body exceeds 1 MiB limit" }),
                );
                return;
            }
            Ok(n) => n,
            Err(_) => {
                send_json(
                    &mut stream,
                    "400 Bad Request",
                    serde_json::json!({ "error": "invalid Content-Length" }),
                );
                return;
            }
        },
        None => 0,
    };
    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        send_http(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"truncated body",
        );
        return;
    }

    if path.starts_with("/api/") {
        if method.eq_ignore_ascii_case("POST") && content_len > 0 {
            let ct_ok = headers
                .get("content-type")
                .map(|ct| {
                    ct.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("application/json")
                })
                .unwrap_or(false);
            if !ct_ok {
                send_json(
                    &mut stream,
                    "415 Unsupported Media Type",
                    serde_json::json!({ "error": "Content-Type must be application/json" }),
                );
                return;
            }
        }
        if q_token.is_some() {
            send_json(
                &mut stream,
                "401 Unauthorized",
                serde_json::json!({ "error": "URL query token rejected; use Authorization Bearer or X-Glass-Token" }),
            );
            return;
        }
        let origin_required = method.eq_ignore_ascii_case("POST");
        if !validate_origin_header(
            headers.get("origin").map(|s| s.as_str()),
            cfg.bind_port,
            origin_required,
        ) {
            send_json(
                &mut stream,
                "403 Forbidden",
                serde_json::json!({ "error": "Origin rejected" }),
            );
            return;
        }
        // Flaw #12: Mutating POST routes accept Bearer / X-Glass-Token ONLY (never Cookie).
        let allow_cookie = !method.eq_ignore_ascii_case("POST");
        let supplied = extract_token_headers_only(&headers, allow_cookie);
        let auth_ok = supplied
            .as_deref()
            .map(|tok| ct_eq(tok.as_bytes(), cfg.token.as_bytes()))
            .unwrap_or(false);
        if !auth_ok {
            send_json(
                &mut stream,
                "401 Unauthorized",
                serde_json::json!({ "error": "missing or invalid bridge session token" }),
            );
            return;
        }
        let (status, val) = handle_api(cfg, method, path, raw_query, &body);
        send_json(&mut stream, &status, val);
        return;
    }

    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        send_json(
            &mut stream,
            "405 Method Not Allowed",
            serde_json::json!({ "error": "method not allowed on static route" }),
        );
        return;
    }

    // Static assets (web/, verifier/, evidence/)
    let file_path = if path == "/" || path == "/index.html" {
        cfg.web_root.join("index.html")
    } else if let Some(sub) = path.strip_prefix("/verifier/") {
        match safe_join(&cfg.repo_root.join("verifier"), sub) {
            Some(p) => p,
            None => return send_http(&mut stream, "403 Forbidden", "text/plain", b"forbidden"),
        }
    } else if let Some(sub) = path.strip_prefix("/evidence/") {
        match safe_join(&cfg.repo_root.join("evidence"), sub) {
            Some(p) => p,
            None => return send_http(&mut stream, "403 Forbidden", "text/plain", b"forbidden"),
        }
    } else {
        match safe_join(&cfg.web_root, path) {
            Some(p) => p,
            None => return send_http(&mut stream, "403 Forbidden", "text/plain", b"forbidden"),
        }
    };

    match fs::read(&file_path) {
        Ok(bytes) => send_http(&mut stream, "200 OK", content_type_for(&file_path), &bytes),
        Err(_) => send_http(&mut stream, "404 Not Found", "text/plain", b"not found"),
    }
}

pub fn serve(cfg: BridgeConfig) -> Result<(), String> {
    let bind_addr: SocketAddr = format!("127.0.0.1:{}", cfg.bind_port)
        .parse()
        .map_err(|e| format!("bad bind port: {e}"))?;
    if !bind_addr.ip().is_loopback() {
        return Err("bridge refuses to bind to non-loopback address".into());
    }
    let listener = TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let mut cfg = cfg;
    cfg.bind_port = port;
    let url = if cfg.read_only {
        format!("http://127.0.0.1:{port}/?judge=1#token={}", cfg.token)
    } else {
        format!("http://127.0.0.1:{port}/#token={}", cfg.token)
    };
    println!("=== Glass Order Local Bridge ({}) ===", cfg.mode_label);
    println!("  Bind:      127.0.0.1:{port} (loopback only, no wildcard CORS)");
    println!("  Read-only: {}", cfg.read_only);
    println!("  Open URL:  {url}");
    let shared = Arc::new(cfg);
    for stream in listener.incoming().flatten() {
        let c = Arc::clone(&shared);
        std::thread::spawn(move || handle_connection(stream, &c));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(port: u16, read_only: bool) -> BridgeConfig {
        BridgeConfig {
            bind_port: port,
            web_root: PathBuf::from("."),
            repo_root: PathBuf::from("."),
            token: "secret_test_token_1234".into(),
            read_only,
            mode_label: "LOCAL EMULATOR".into(),
            cli: CliBridgeTarget {
                hid: false,
                addr: "127.0.0.1:1".into(),
                state_dir: PathBuf::from("."),
            },
        }
    }

    fn raw_req(port: u16, req_str: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(req_str.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    }

    #[test]
    fn bridge_enforces_host_origin_token_no_wildcard_cors_and_readonly() {
        use glass_model::mock::{MemoryStorage, MemoryVault, MockClock, MockCounter, MockEntropy};
        use glass_model::{Orderer, OrdererConfig};
        use glass_proto::types::CounterMode;

        let tmp = std::env::temp_dir().join(format!("go_bridge_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(1000),
            MockEntropy::from_seed([7; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        let desc = ord.descriptor().unwrap();
        fs::write(
            tmp.join("descriptor.json"),
            serde_json::to_string(&desc).unwrap(),
        )
        .unwrap();

        // Mock ordererd TCP device listener for testing a full valid POST mutation
        let dev_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let dev_addr = dev_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = dev_listener.accept() {
                let mut hdr = [0u8; 4];
                if s.read_exact(&mut hdr).is_ok() {
                    let flen = u32::from_be_bytes(hdr) as usize;
                    let mut buf = vec![0u8; flen];
                    if s.read_exact(&mut buf).is_ok() {
                        let open = ord.open_epoch().unwrap();
                        let resp = OrdererResponse::OkEpochOpen { open };
                        let mut p = Vec::new();
                        ciborium::into_writer(&resp, &mut p).unwrap();
                        let out_len = (1 + p.len()) as u32;
                        let _ = s.write_all(&out_len.to_be_bytes());
                        let _ = s.write_all(&[0x02]);
                        let _ = s.write_all(&p);
                    }
                }
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg_ro = Arc::new(test_cfg(port, true));
        let mut cfg_rw_inner = test_cfg(port, false);
        cfg_rw_inner.cli.addr = dev_addr.to_string();
        cfg_rw_inner.cli.state_dir = tmp.clone();
        let cfg_rw = Arc::new(cfg_rw_inner);

        let c_ro = Arc::clone(&cfg_ro);
        std::thread::spawn(move || {
            for i in 0..13 {
                let (stream, _) = listener.accept().unwrap();
                let c = if !(6..9).contains(&i) {
                    Arc::clone(&c_ro)
                } else {
                    Arc::clone(&cfg_rw)
                };
                handle_connection(stream, &c);
            }
        });

        // 1. Bad Host header -> 403 Forbidden & NO Access-Control-Allow-Origin: *
        let r1 = raw_req(
            port,
            "GET /api/info HTTP/1.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n",
        );
        assert!(r1.starts_with("HTTP/1.1 403"), "{r1}");
        assert!(!r1.contains("Access-Control-Allow-Origin: *"));

        // 2. Bad Origin header (including `Origin: null`!) on /api/* -> 403 Forbidden
        let r2 = raw_req(
            port,
            &format!("POST /api/epoch/open HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.example\r\nX-Glass-Token: secret_test_token_1234\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        );
        assert!(r2.starts_with("HTTP/1.1 403"), "{r2}");
        let r_null = raw_req(
            port,
            &format!("POST /api/epoch/open HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nX-Glass-Token: secret_test_token_1234\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            r_null.starts_with("HTTP/1.1 403"),
            "Origin: null must be rejected: {r_null}"
        );

        // 3. Query string token rejected on /api/* (B13) -> 401
        let r_qs = raw_req(
            port,
            &format!("GET /api/info?token=secret_test_token_1234 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            r_qs.starts_with("HTTP/1.1 401"),
            "query token must be rejected: {r_qs}"
        );

        // 4. Read-only judge mode blocks POST /api/epoch/open even with valid X-Glass-Token & Origin -> 403 Forbidden
        let r4 = raw_req(
            port,
            &format!("POST /api/epoch/open HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nX-Glass-Token: secret_test_token_1234\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        );
        assert!(r4.starts_with("HTTP/1.1 403"), "{r4}");
        assert!(r4.contains("read-only judge mode"), "{r4}");

        // 5. Path traversal on static routes -> 403 Forbidden
        let r5 = raw_req(
            port,
            &format!("GET /../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        );
        assert!(r5.starts_with("HTTP/1.1 403"), "{r5}");

        // 6. Valid authenticated GET /api/info via Cookie + ct_eq -> 200 OK
        let r_ok_get = raw_req(
            port,
            &format!("GET /api/info HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: glass_token=secret_test_token_1234\r\nConnection: close\r\n\r\n"),
        );
        assert!(r_ok_get.starts_with("HTTP/1.1 200"), "{r_ok_get}");

        // 7. Flaw #12: POST mutation with Cookie ONLY on writable bridge -> 401 Unauthorized!
        let r_cookie_post = raw_req(
            port,
            &format!("POST /api/epoch/open HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nCookie: glass_token=secret_test_token_1234\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            r_cookie_post.starts_with("HTTP/1.1 401"),
            "POST with Cookie alone must be rejected: {r_cookie_post}"
        );

        // 8. Valid authenticated POST /api/epoch/open with Host + Origin + Bearer token -> 200 OK + opens epoch!
        let r_ok_post = raw_req(
            port,
            &format!("POST /api/epoch/open HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nAuthorization: Bearer secret_test_token_1234\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            r_ok_post.starts_with("HTTP/1.1 200"),
            "valid mutation failed: {r_ok_post}"
        );
        assert!(r_ok_post.contains("\"epoch\":1"), "{r_ok_post}");

        // 9. >1 MiB Content-Length -> 413 Payload Too Large
        let r_big = raw_req(
            port,
            &format!("POST /api/intent/send HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nAuthorization: Bearer secret_test_token_1234\r\nContent-Type: application/json\r\nContent-Length: 1048577\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            r_big.starts_with("HTTP/1.1 413"),
            ">1 MiB must return 413: {r_big}"
        );

        // 10. Non-numeric Content-Length -> 400 Bad Request
        let r_bad_len = raw_req(
            port,
            &format!("POST /api/intent/send HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: abc\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            r_bad_len.starts_with("HTTP/1.1 400"),
            "bad Content-Length must return 400: {r_bad_len}"
        );

        // 11. Non-JSON Content-Type on POST with body -> 415 Unsupported Media Type
        let r_ct = raw_req(
            port,
            &format!("POST /api/intent/send HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nAuthorization: Bearer secret_test_token_1234\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"),
        );
        assert!(
            r_ct.starts_with("HTTP/1.1 415"),
            "non-JSON Content-Type must return 415: {r_ct}"
        );

        // 12. Wrong method on static route -> 405 Method Not Allowed
        let r_meth = raw_req(
            port,
            &format!("DELETE /index.html HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            r_meth.starts_with("HTTP/1.1 405"),
            "wrong static method must return 405: {r_meth}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
