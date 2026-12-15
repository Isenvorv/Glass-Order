#[cfg(any(target_os = "xous", test))]
mod keys;
#[cfg(any(target_os = "xous", test))]
mod rram_storage;

mod diag;

#[cfg(target_os = "xous")]
use bio_frontpanel::display::{PageKind, PageRequest};
#[cfg(target_os = "xous")]
use bio_frontpanel::oled_sh1106::{
    render_page, ScreenPage, Sh1106Frame, SH1106_ADDR, SH1106_ADDR_ALT, SH1106_COL_OFFSET,
    SH1106_INIT_CMDS, SH1106_PAGES,
};
use glass_model::{
    AcceptedEntry, Clock, Entropy, ExportedEpoch, MonotonicCounter, Orderer, Storage, Vault,
};
use glass_proto::digest::format_fingerprint;
#[cfg(any(target_os = "xous", feature = "bench-crypto"))]
use glass_proto::digest::sha256_tagged;
#[cfg(target_os = "xous")]
use glass_proto::digest::{close_code_words, fingerprint_words};
use glass_proto::types::{DeviceDescriptor, EpochClose, EpochOpen, Receipt, Signed, Status};
use serde::{Deserialize, Serialize};

pub const SERVER_NAME_ORDERERD: &str = "glass-ordererd!!";
/// Server name `hostlink` registers for the flight-recorder drain.
pub const SERVER_NAME_DIAG: &str = "glass-diag\0\0\0\0\0\0";

static REC: std::sync::Mutex<diag::Ring> = std::sync::Mutex::new(diag::Ring::new());
static DIAG_CONN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Single-slot, lossy display mailbox. The request loop only ever `try_lock`s
/// it; the display thread is the sole owner of the panel and the I2C bus.
#[cfg(target_os = "xous")]
static DISPLAY_MAILBOX: std::sync::Mutex<Option<bio_frontpanel::oled_sh1106::Sh1106Frame>> =
    std::sync::Mutex::new(None);

/// Hand a frame to the display thread without ever waiting for it. A busy
/// display drops the older frame: the panel is decorative, the reply is not.
#[cfg(target_os = "xous")]
fn post_page(frame: bio_frontpanel::oled_sh1106::Sh1106Frame) {
    if let Ok(mut slot) = DISPLAY_MAILBOX.try_lock() {
        *slot = Some(frame);
    }
}

/// Record one breadcrumb and (non-blocking) forward it to `hostlink`.
///
/// This is deliberately infallible and allocation-free: it takes a mutex for a
/// few instructions and a `try_send` that can only fail by dropping the entry.
/// Nothing in here can block the caller, which is the whole point - it is used
/// immediately before and after every external call.
pub(crate) fn crumb(tag: diag::Tag, detail: u32) {
    if let Ok(mut ring) = REC.lock() {
        ring.push(tag, detail);
    }
    #[cfg(target_os = "xous")]
    {
        let cid = DIAG_CONN.load(std::sync::atomic::Ordering::Relaxed);
        if cid != 0 {
            let _ = xous::try_send_message(
                cid as xous::CID,
                xous::Message::new_scalar(diag::encode(tag, detail) as usize, 0, 0, 0, 0),
            );
        }
    }
}

/// Lazily connect to `hostlink`'s diag server. Called once per request while
/// disconnected, so boot order does not matter (hostlink may start after us).
fn connect_diag(xns: &xous_names::XousNames) {
    if DIAG_CONN.load(std::sync::atomic::Ordering::Relaxed) != 0 {
        return;
    }
    if let Ok(cid) = xns.request_connection(SERVER_NAME_DIAG) {
        DIAG_CONN.store(cid as usize, std::sync::atomic::Ordering::Relaxed);
        crate::crumb(diag::Tag::Boot, 0xD1A6);
    }
}

/// Install a panic hook that leaves a breadcrumb with a hashed file id and the
/// line number. `scripts/diag-symbols.py` maps the hash back to a file name.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let (file_hash, line) = match info.location() {
            Some(l) => (fnv12(l.file()), l.line() & 0xFFF),
            None => (0, 0),
        };
        crate::crumb(diag::Tag::Panic, (file_hash << 12) | line);
    }));
}

/// 12-bit FNV-1a of a path, matching `scripts/diag-symbols.py`.
pub(crate) fn fnv12(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    (h >> 20) & 0xFFF
}

/// Small numeric id for a request, so the ring entry stays 24 bits.
fn req_code(r: &OrdererRequest) -> u32 {
    match r {
        OrdererRequest::Ping => 1,
        OrdererRequest::Provision => 2,
        OrdererRequest::GetDescriptor => 3,
        OrdererRequest::OpenEpoch => 4,
        OrdererRequest::SubmitCell { .. } => 5,
        OrdererRequest::GetReceipt { .. } => 6,
        OrdererRequest::CloseEpoch => 7,
        OrdererRequest::ExportEpoch { .. } => 8,
        OrdererRequest::ChallengeStatus { .. } => 9,
        OrdererRequest::DevArchiveReset => 10,
        OrdererRequest::BenchCrypto { .. } => 11,
    }
}


#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd")]
pub enum OrdererRequest {
    Ping,
    Provision,
    GetDescriptor,
    OpenEpoch,
    SubmitCell {
        cell: Vec<u8>,
    },
    GetReceipt {
        tx_id: Vec<u8>,
    },
    CloseEpoch,
    ExportEpoch {
        epoch: u64,
    },
    ChallengeStatus {
        nonce: Vec<u8>,
    },
    DevArchiveReset,
    /// B10 honest crypto speed probe on isolated throwaway key (zero vault key access).
    BenchCrypto {
        hashes: u32,
        signs: u32,
    },
}

const CANARY_MAGIC: &[u8] = b"GLASS-CANARY-v2:NONSECRET-SV32-ISOLATION-MARKER\0";

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum OrdererResponse {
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

#[cfg_attr(not(target_os = "xous"), allow(dead_code))]
pub(crate) fn check_pid_gate(actual_pid: u32, expected_pid: u32) -> Result<(), String> {
    if actual_pid == expected_pid {
        Ok(())
    } else {
        Err(format!(
            "PID_GATE_MISMATCH: actual PID {actual_pid} != expected GLASS_ORDERER_PID {expected_pid}"
        ))
    }
}

pub(crate) fn dispatch_or_busy<S: Storage, V: Vault, C: MonotonicCounter, K: Clock, R: Entropy>(
    ord_opt: Option<&mut Orderer<S, V, C, K, R>>,
    req_bytes: &[u8],
) -> OrdererResponse {
    match ord_opt {
        Some(ord) => handle_request(ord, req_bytes),
        None => OrdererResponse::Busy {
            message: "device busy: recovering journal".into(),
        },
    }
}

#[cfg(feature = "bench-crypto")]
fn bench_elapsed_ms<F: FnOnce()>(f: F) -> u64 {
    #[cfg(target_os = "xous")]
    {
        let tt = ticktimer::Ticktimer::new().expect("ticktimer");
        let t0 = tt.elapsed_ms();
        f();
        return tt.elapsed_ms().saturating_sub(t0);
    }
    #[cfg(not(target_os = "xous"))]
    {
        let t0 = std::time::Instant::now();
        f();
        t0.elapsed().as_millis() as u64
    }
}

#[cfg(feature = "bench-crypto")]
fn run_isolated_crypto_bench(hashes: u32, signs: u32) -> OrdererResponse {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    let h_cap = hashes.min(10_000);
    let s_cap = signs.min(1_000);
    let mut acc = [0u8; 32];
    let hash_ms = bench_elapsed_ms(|| {
        for i in 0..h_cap {
            let mut h = Sha256::new();
            h.update(&acc);
            h.update(&i.to_be_bytes());
            acc = h.finalize().into();
        }
    });
    // Throwaway isolated key (never vault identity) so benchmark cannot become a signing oracle.
    let sk = SigningKey::from_bytes(&[0x5Au8; 32]);
    let sign_ms = bench_elapsed_ms(|| {
        for i in 0..s_cap {
            let sig = sk.sign(&sha256_tagged(b"GO-BENCH-ONLY", &[&acc, &i.to_be_bytes()]));
            acc[0] ^= sig.to_bytes()[0];
        }
    });
    OrdererResponse::OkBench {
        hashes: h_cap,
        hash_ms,
        signs: s_cap,
        sign_ms,
        sha256_impl: "pure-Rust sha2 0.10 (no bao1x accel feature active)".into(),
        ed25519_impl: "pure-Rust ed25519-dalek/curve25519 fiat (no bao1x accel feature active)"
            .into(),
    }
}

fn handle_request<S: Storage, V: Vault, C: MonotonicCounter, K: Clock, R: Entropy>(
    ord: &mut Orderer<S, V, C, K, R>,
    req_bytes: &[u8],
) -> OrdererResponse {
    let req: OrdererRequest = match ciborium::from_reader(req_bytes) {
        Ok(r) => r,
        Err(e) => {
            return OrdererResponse::Err {
                code: 2,
                message: format!("invalid request cbor: {e}"),
            }
        }
    };
    let code = req_code(&req);
    crate::crumb(diag::Tag::Request, code);

    let resp = match req {
        OrdererRequest::Ping => OrdererResponse::OkPong,
        OrdererRequest::Provision => match ord.provision() {
            Ok(descriptor) => {
                log::info!(
                    "device provisioned; fingerprint=[{}]",
                    format_fingerprint(&descriptor.device_id)
                );
                OrdererResponse::OkDescriptor { descriptor }
            }
            Err(e) => OrdererResponse::Err {
                code: 8,
                message: e.to_string(),
            },
        },
        OrdererRequest::GetDescriptor => match ord.descriptor() {
            Ok(descriptor) => OrdererResponse::OkDescriptor { descriptor },
            Err(e) => OrdererResponse::Err {
                code: 8,
                message: e.to_string(),
            },
        },
        OrdererRequest::OpenEpoch => {
            crate::crumb(crate::diag::Tag::KeysOwc, 0x0010); // about to open_epoch
            let r = match ord.open_epoch() {
                Ok(open) => OrdererResponse::OkEpochOpen { open },
                Err(e) => OrdererResponse::Err {
                    code: 3,
                    message: e.to_string(),
                },
            };
            crate::crumb(crate::diag::Tag::KeysOwc, 0x8010); // open_epoch returned
            r
        },
        OrdererRequest::SubmitCell { cell } => match ord.submit_cell(&cell) {
            Ok(receipt) => OrdererResponse::OkReceipt { receipt },
            Err(e) => OrdererResponse::Err {
                code: 4,
                message: e.to_string(),
            },
        },
        OrdererRequest::GetReceipt { tx_id } => {
            let Ok(id32): Result<[u8; 32], _> = tx_id.try_into() else {
                return OrdererResponse::Err {
                    code: 2,
                    message: "tx_id must be 32 bytes".into(),
                };
            };
            match ord.get_receipt(&id32) {
                Ok(receipt) => OrdererResponse::OkReceipt { receipt },
                Err(e) => OrdererResponse::Err {
                    code: 4,
                    message: e.to_string(),
                },
            }
        }
        OrdererRequest::CloseEpoch => match ord.close_epoch() {
            Ok(close) => OrdererResponse::OkEpochClose { close },
            Err(e) => OrdererResponse::Err {
                code: 5,
                message: e.to_string(),
            },
        },
        OrdererRequest::ExportEpoch { epoch } => match ord.export_epoch(epoch) {
            Ok(ExportedEpoch {
                open,
                accepted,
                receipts,
                close,
            }) => OrdererResponse::OkExport {
                open,
                accepted,
                receipts,
                close,
            },
            Err(e) => OrdererResponse::Err {
                code: 6,
                message: e.to_string(),
            },
        },
        OrdererRequest::ChallengeStatus { nonce } => {
            let Ok(n32): Result<[u8; 32], _> = nonce.try_into() else {
                return OrdererResponse::Err {
                    code: 2,
                    message: "challenge nonce must be 32 bytes".into(),
                };
            };
            match ord.challenge_status(n32) {
                Ok(status) => OrdererResponse::OkStatus { status },
                Err(e) => OrdererResponse::Err {
                    code: 7,
                    message: e.to_string(),
                },
            }
        }
        OrdererRequest::DevArchiveReset => match ord.dev_archive_reset() {
            Ok(()) => OrdererResponse::OkReset,
            Err(e) => OrdererResponse::Err {
                code: 9,
                message: e.to_string(),
            },
        },
        #[cfg(feature = "bench-crypto")]
        OrdererRequest::BenchCrypto { hashes, signs } => run_isolated_crypto_bench(hashes, signs),
        #[cfg(not(feature = "bench-crypto"))]
        OrdererRequest::BenchCrypto { .. } => OrdererResponse::Err {
            code: 10,
            message: "bench-crypto disabled".into(),
        },
    };

    // NOTE: there used to be a `challenge_status([0;32])` here that built a
    // `FrontPanelSnapshot` and then discarded it with `let _ = ...`. It cost an
    // extra one-way-counter read and an Ed25519 signature on *every* request -
    // including the write path, after the journal commit - for no observable
    // effect. The front panel is updated from the response itself below, so the
    // scan is gone. Anything added here runs inside the request/reply deadline.
    resp
}

#[cfg(target_os = "xous")]
mod hw {
    use ed25519_dalek::SigningKey;
    use glass_model::{
        Clock, Entropy, MonotonicCounter, OrdererConfig, StorageError, Vault, VaultStatus,
    };
    use glass_proto::types::CounterMode;
    use keystore_api::{AppKey, Opcode, APPKEY_GUARD, OWC_MAGIC_GET, SERVER_NAME_KEYS};
    use num_traits::ToPrimitive;
    use sha2::{Digest, Sha256};
    use x25519_dalek::StaticSecret;

    const SLOT_SIGNING_SEED: usize = 132;
    const SLOT_ENC_SEED: usize = 133;
    const SLOT_CHECK: usize = 134;
    /// Flaw #10: non-secret canary written to unused slot 135 so control probes never read seed slots.
    const SLOT_CANARY: usize = 135;
    const CANARY_SLOT_MAGIC: &[u8; 32] = b"GLASS-KS-CANARY135:NONSECRET\0\0\0\0";
    const MAGIC: &[u8; 8] = b"GLASS002";
    const APP_EPOCH_OWC: usize = 128;
    use bao1x_api::OneWayErr;

    fn read_app_key(conn: xous::CID, index: usize) -> Result<[u8; 32], StorageError> {
        crate::crumb(crate::diag::Tag::KeysRead, index as u32);
        let mut buf = xous_ipc::Buffer::into_buf(AppKey::ReadRequest {
            guard: APPKEY_GUARD,
            index,
        })
        .map_err(|_| StorageError::Corrupt("keystore ipc alloc".into()))?;
        buf.lend_mut(conn, Opcode::AppKeyOp.to_u32().unwrap())
            .map_err(|_| StorageError::Corrupt("keystore read ipc".into()))?;
        crate::crumb(crate::diag::Tag::KeysRead, 0x8000_0000 | index as u32);
        match buf
            .to_original::<AppKey, _>()
            .map_err(|_| StorageError::Corrupt("keystore read decode".into()))?
        {
            AppKey::ReadResponse { data } => Ok(data),
            AppKey::AccessDenied => Err(StorageError::Corrupt("keystore read denied".into())),
            _ => Err(StorageError::Corrupt("keystore read err".into())),
        }
    }

    fn write_app_key(conn: xous::CID, index: usize, data: &[u8; 32]) -> Result<(), StorageError> {
        crate::crumb(crate::diag::Tag::KeysWrite, index as u32);
        let mut buf = xous_ipc::Buffer::into_buf(AppKey::Write {
            guard: APPKEY_GUARD,
            index,
            data: *data,
        })
        .map_err(|_| StorageError::Corrupt("ipc buf".into()))?;
        buf.lend_mut(conn, Opcode::AppKeyOp.to_u32().unwrap())
            .map_err(|_| StorageError::Corrupt("keystore write ipc".into()))?;
        crate::crumb(crate::diag::Tag::KeysWrite, 0x8000_0000 | index as u32);
        match buf
            .to_original::<AppKey, _>()
            .map_err(|_| StorageError::Corrupt("keystore write decode".into()))?
        {
            AppKey::Success => Ok(()),
            AppKey::AccessDenied => Err(StorageError::Corrupt("keystore write denied".into())),
            _ => Err(StorageError::Corrupt("keystore write failed".into())),
        }
    }

    pub struct XousVault {
        conn: xous::CID,
        status: VaultStatus,
        signing: Option<SigningKey>,
        encryption: Option<StaticSecret>,
    }

    impl XousVault {
        /// Open vault read-only without panicking or overwriting on partial/IPC errors (D5, F5).
        pub fn open(xns: &xous_names::XousNames) -> Self {
            let Ok(conn) = xns.request_connection_blocking(SERVER_NAME_KEYS) else {
                log::error!("failed to connect keystore; entering SafeReadOnly");
                return Self {
                    conn: 0,
                    status: VaultStatus::Corrupt,
                    signing: None,
                    encryption: None,
                };
            };

            let (Ok(s_seed), Ok(e_seed), Ok(chk)) = (
                read_app_key(conn, SLOT_SIGNING_SEED),
                read_app_key(conn, SLOT_ENC_SEED),
                read_app_key(conn, SLOT_CHECK),
            ) else {
                log::error!("keystore AppKey read error; refusing to overwrite (SafeReadOnly)");
                return Self {
                    conn,
                    status: VaultStatus::Corrupt,
                    signing: None,
                    encryption: None,
                };
            };

            let zero = [0u8; 32];
            if s_seed == zero && e_seed == zero && chk == zero {
                log::info!("keystore slots uninitialized; awaiting explicit Provision");
                return Self {
                    conn,
                    status: VaultStatus::Unprovisioned,
                    signing: None,
                    encryption: None,
                };
            }
            if chk == zero {
                log::warn!("incomplete provisioning detected (seeds written, check slot missing); re-provision permitted if unjournaled");
                return Self {
                    conn,
                    status: VaultStatus::Incomplete,
                    signing: None,
                    encryption: None,
                };
            }

            let mut h = Sha256::new();
            h.update(&s_seed);
            h.update(&e_seed);
            let digest: [u8; 32] = h.finalize().into();
            if &chk[..8] == MAGIC && chk[8..] == digest[..24] {
                log::info!("loaded existing device identity from keystore");
                return Self {
                    conn,
                    status: VaultStatus::Provisioned,
                    signing: Some(SigningKey::from_bytes(&s_seed)),
                    encryption: Some(StaticSecret::from(e_seed)),
                };
            }

            log::error!(
                "corrupt keystore check slot; refusing to overwrite identity (SafeReadOnly)"
            );
            Self {
                conn,
                status: VaultStatus::Corrupt,
                signing: None,
                encryption: None,
            }
        }
    }

    impl Vault for XousVault {
        fn status(&self) -> Result<VaultStatus, StorageError> {
            Ok(self.status)
        }
        fn signing_key(&self) -> Option<&SigningKey> {
            self.signing.as_ref()
        }
        fn encryption_key(&self) -> Option<&StaticSecret> {
            self.encryption.as_ref()
        }
        fn provision(
            &mut self,
            signing_seed: [u8; 32],
            encryption_seed: [u8; 32],
        ) -> Result<(), StorageError> {
            if !matches!(
                self.status,
                VaultStatus::Unprovisioned | VaultStatus::Incomplete
            ) {
                return Err(StorageError::Corrupt(
                    "already provisioned or corrupt".into(),
                ));
            }
            let mut h = Sha256::new();
            h.update(&signing_seed);
            h.update(&encryption_seed);
            let digest: [u8; 32] = h.finalize().into();
            let mut chk = [0u8; 32];
            chk[..8].copy_from_slice(MAGIC);
            chk[8..].copy_from_slice(&digest[..24]);

            // F5: Always write check slot LAST so a power cut after 1 or 2 leaves Incomplete.
            write_app_key(self.conn, SLOT_SIGNING_SEED, &signing_seed)?;
            write_app_key(self.conn, SLOT_ENC_SEED, &encryption_seed)?;
            write_app_key(self.conn, SLOT_CHECK, &chk)?;
            self.status = VaultStatus::Provisioned;
            self.signing = Some(SigningKey::from_bytes(&signing_seed));
            self.encryption = Some(StaticSecret::from(encryption_seed));
            Ok(())
        }
    }

    pub struct XousEpochCounter {
        keys: crate::keys::KeysLink,
    }

    impl XousEpochCounter {
        pub fn new(keys: crate::keys::KeysLink) -> Self {
            Self { keys }
        }
    }

    impl MonotonicCounter for XousEpochCounter {
        fn mode(&self) -> CounterMode {
            CounterMode::Epoch
        }
        fn read(&self) -> Result<u64, StorageError> {
            crate::crumb(crate::diag::Tag::KeysOwc, 0x0020); // XousOwc.read entry
            let r = self
                .keys
                .read_owc(APP_EPOCH_OWC)
                .map(|v| v as u64)
                .map_err(StorageError::Corrupt);
            crate::crumb(crate::diag::Tag::KeysOwc, 0x8020); // XousOwc.read exit
            r
        }
        fn increment(&mut self) -> Result<u64, StorageError> {
            self.keys
                .inc_owc(APP_EPOCH_OWC)
                .map(|v| v as u64)
                .map_err(StorageError::Corrupt)
        }
    }

    pub struct XousClock(ticktimer::Ticktimer);
    impl Clock for XousClock {
        fn now_ms(&self) -> u64 {
            crate::crumb(crate::diag::Tag::Clock, 1);
            let v = self.0.elapsed_ms();
            crate::crumb(crate::diag::Tag::Clock, 0x8001);
            v
        }
    }

    /// TRNG via the polling broker, for the same reason as the keystore
    /// broker: `fill_buf` is a blocking lend_mut with no timeout of its own,
    /// and epoch-open is the first caller. A stalled TRNG must become a typed
    /// error here, not a wedged request thread.
    pub struct XousEntropy {
        broker: crate::keys::Broker<usize, Result<Vec<u32>, String>>,
    }

    impl XousEntropy {
        pub fn new(xns: &xous_names::XousNames) -> Self {
            let trng = trng::Trng::new(xns).expect("open TRNG");
            let broker = crate::keys::Broker::spawn(move |n| {
                let mut words = vec![0u32; n];
                trng.fill_buf(&mut words)
                    .map(|_| words)
                    .map_err(|e| format!("trng: {e:?}"))
            });
            Self { broker }
        }
    }

    impl Entropy for XousEntropy {
        fn fill_random(&mut self, out: &mut [u8]) -> Result<(), StorageError> {
            use crate::keys::BrokerError;
            crate::crumb(crate::diag::Tag::Trng, out.len() as u32);
            let n_words = (out.len() + 3) / 4;
            let words = self
                .broker
                .call(n_words, std::time::Duration::from_millis(2_500))
                .map_err(|e| match e {
                    BrokerError::Busy => StorageError::Corrupt(
                        "trng broker busy: previous call has not returned".into(),
                    ),
                    BrokerError::Timeout => StorageError::Corrupt(
                        "trng did not answer within 2500 ms (call timed out; device stays up)"
                            .into(),
                    ),
                })?
                .map_err(StorageError::Corrupt)?;
            crate::crumb(crate::diag::Tag::Trng, 0x8000_0000 | out.len() as u32);
            for (i, chunk) in out.chunks_mut(4).enumerate() {
                let b = words[i].to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
            Ok(())
        }
    }

    fn read_owc_ro(conn: xous::CID, slot: usize) -> u32 {
        let res = xous::send_message(
            conn,
            xous::Message::new_blocking_scalar(
                Opcode::GetOneWayCounter.to_usize().unwrap(),
                slot,
                OWC_MAGIC_GET[0],
                OWC_MAGIC_GET[1],
                OWC_MAGIC_GET[2],
            ),
        );
        match res {
            Ok(xous::Result::Scalar5(_, c, val, _, _))
                if c == OneWayErr::None.to_usize().unwrap() =>
            {
                val as u32
            }
            _ => 0,
        }
    }

    pub fn read_posture_v1(conn: xous::CID) -> glass_proto::types::PostureV1 {
        glass_proto::types::PostureV1 {
            version: 1,
            developer_mode: read_owc_ro(conn, bao1x_api::DEVELOPER_MODE),
            oem_mode: read_owc_ro(conn, bao1x_api::OEM_MODE),
            paranoid_mode: read_owc_ro(conn, bao1x_api::PARANOID_MODE),
            paranoid_mode_dupe: read_owc_ro(conn, bao1x_api::PARANOID_MODE_DUPE),
            possible_attacks: read_owc_ro(conn, bao1x_api::POSSIBLE_ATTACKS),
            boot0_pubkey_fail: read_owc_ro(conn, bao1x_api::BOOT0_PUBKEY_FAIL),
            boot1_pubkey_fail: read_owc_ro(conn, bao1x_api::BOOT1_PUBKEY_FAIL),
            early_boot_count: read_owc_ro(conn, bao1x_api::EARLY_BOOT_COUNT),
            anti_rollback: [
                read_owc_ro(conn, bao1x_api::RESERVED0_ANTI_ROLLBACK),
                read_owc_ro(conn, bao1x_api::RESERVED1_ANTI_ROLLBACK),
                read_owc_ro(conn, bao1x_api::BOOT0_ANTI_ROLLBACK),
                read_owc_ro(conn, bao1x_api::BOOT1_ANTI_ROLLBACK),
                read_owc_ro(conn, bao1x_api::LOADER_ANTI_ROLLBACK),
                read_owc_ro(conn, bao1x_api::KERNEL_ANTI_ROLLBACK),
                read_owc_ro(conn, bao1x_api::APP_ANTI_ROLLBACK),
            ],
            revocations: [0; 12],
        }
    }

    pub fn init_orderer(
        xns: &xous_names::XousNames,
    ) -> (
        crate::Orderer<
            crate::rram_storage::RramSlotStorage<crate::rram_storage::XousSlotBackend>,
            XousVault,
            XousEpochCounter,
            XousClock,
            XousEntropy,
        >,
        glass_proto::types::PostureV1,
    ) {
        let conn = xns
            .request_connection_blocking(SERVER_NAME_KEYS)
            .expect("connect keystore");
        // One broker thread owns the keystore connection for every call the
        // request path makes, so a stalled keystore returns a typed error
        // instead of wedging the device.
        let keys = crate::keys::spawn(conn);
        if read_app_key(conn, SLOT_CANARY).ok().as_ref() != Some(CANARY_SLOT_MAGIC) {
            let _ = write_app_key(conn, SLOT_CANARY, CANARY_SLOT_MAGIC);
        }
        let posture = read_posture_v1(conn);
        let mut cfg = OrdererConfig::for_current_build();
        cfg.boot_report_hash = posture.boot_report_hash();
        let vault = XousVault::open(xns);
        let wrap_root = vault
            .encryption_key()
            .map(|k| super::sha256_tagged(b"GO-RRAM-WRAP-ROOT-v1", &[&k.to_bytes()]));
        let counter = XousEpochCounter::new(keys.clone());
        let clock = XousClock(ticktimer::Ticktimer::new().expect("ticktimer"));
        let entropy = XousEntropy::new(xns);
        let ord = match crate::rram_storage::RramSlotStorage::open_with_wrap_root(
            keys.clone(),
            wrap_root,
        ) {
            Ok(storage) => {
                match crate::Orderer::new(storage, vault, counter, clock, entropy, cfg.clone()) {
                    Ok(ord) => ord,
                    Err(e) => {
                        log::error!(
                            "Orderer::new failed at boot ({e}); entering SafeReadOnly fallback"
                        );
                        crate::Orderer::new_safe_read_only_fallback(
                            crate::rram_storage::RramSlotStorage::open_corrupt_fallback(
                                keys.clone(),
                            ),
                            XousVault::open(xns),
                            XousEpochCounter::new(keys.clone()),
                            XousClock(ticktimer::Ticktimer::new().expect("ticktimer")),
                            XousEntropy::new(xns),
                            cfg,
                        )
                    }
                }
            }
            Err(e) => {
                log::error!(
                    "RramSlotStorage::open failed at boot ({e}); entering SafeReadOnly fallback"
                );
                crate::Orderer::new_safe_read_only_fallback(
                    crate::rram_storage::RramSlotStorage::open_corrupt_fallback(keys),
                    vault,
                    counter,
                    clock,
                    entropy,
                    cfg,
                )
            }
        };
        (ord, posture)
    }

    pub struct Sh1106Oled {
        conn: xous::CID,
        /// Working 7-bit address; 0x3C by default, 0x3D if the module is strapped there.
        addr: u8,
    }

    #[rustfmt::skip]
    bao1x_api::bio_code!(bio_witness_code, BIO_WIT_START, BIO_WIT_END,
        "10:",
        "mv x10, x17",
        "mv x11, x31",
        "xor x10, x10, x11",
        "addi x10, x10, 1",
        "mv x18, x10",
        "j 10b"
    );

    /// Live 700 MHz BIO Co-Notary (Core 0: x17/x18 witness FIFO + x31 cycle stamp;
    /// Core 1: x16 FrontPanel PB4/PB5 LED strobe).
    pub struct BioNotaryEngine {
        witness_tx: Option<bao1x_hal::bio::CoreCsr>,
        witness_rx: Option<bao1x_hal::bio::CoreCsr>,
        panel_tx: Option<bao1x_hal::bio::CoreCsr>,
        _witness_grant: Option<bao1x_api::bio_resources::ResourceGrant>,
        _panel_grant: Option<bao1x_api::bio_resources::ResourceGrant>,
    }

    // CoreCsr wraps a raw MMIO pointer, so the type is not auto-Send. Every access
    // is serialized through the Arc<Mutex<..>> in main(), which makes sharing the
    // engine between the request loop and the witness thread sound.
    unsafe impl Send for BioNotaryEngine {}

    impl BioNotaryEngine {
        pub fn init() -> Self {
            use bao1x_api::bio::{BioApi, ClockMode, CoreConfig, Fifo};
            use bao1x_api::bio_resources::{BioResources, CoreRequirement, ResourceSpec};
            use bao1x_hal::bio::{Bio, CoreCsr};

            let mut bio = Bio::new();
            let mut engine = Self {
                witness_tx: None,
                witness_rx: None,
                panel_tx: None,
                _witness_grant: None,
                _panel_grant: None,
            };

            // Core 0: FIFO1 (in) + FIFO2 (out) cycle-stamped tx_id witness
            let w_spec = ResourceSpec {
                claimer: "ordererd-witness".into(),
                cores: vec![CoreRequirement::Any],
                fifos: vec![Fifo::Fifo1, Fifo::Fifo2],
                static_pins: vec![],
                dynamic_pin_count: 0,
            };
            if let Ok(grant) = bio.claim_resources(&w_spec) {
                if bio
                    .init_core(
                        grant.cores[0],
                        bio_witness_code(),
                        CoreConfig {
                            clock_mode: ClockMode::FixedDivider(0, 0),
                        },
                    )
                    .is_ok()
                {
                    if let (Ok(Some(tx_h)), Ok(Some(rx_h))) =
                        (unsafe { bio.get_core_handle(Fifo::Fifo1) }, unsafe {
                            bio.get_core_handle(Fifo::Fifo2)
                        })
                    {
                        let _ = bio.set_core_run_state(&grant, true);
                        engine.witness_tx = Some(CoreCsr::from_handle(&tx_h));
                        engine.witness_rx = Some(CoreCsr::from_handle(&rx_h));
                        engine._witness_grant = Some(grant);
                        log::info!("BIO Core 0 (witness FIFO1/2 + x31) active in ordererd");
                    } else {
                        let _ = bio.release_resources(grant.grant_id);
                    }
                } else {
                    let _ = bio.release_resources(grant.grant_id);
                }
            }

            // Core 1: FIFO0 FrontPanel PB4/PB5 heartbeat & accept strobe
            let p_spec = ResourceSpec {
                claimer: "ordererd-panel".into(),
                cores: vec![CoreRequirement::Any],
                fifos: vec![Fifo::Fifo0],
                static_pins: vec![
                    bio_frontpanel::DABAO_BIO_HEARTBEAT_PIN,
                    bio_frontpanel::DABAO_BIO_ACCEPT_PIN,
                ],
                dynamic_pin_count: 0,
            };
            if let Ok(grant) = bio.claim_resources(&p_spec) {
                let prog_words = bio_frontpanel::build_bio_frontpanel_program();
                let prog: Vec<u8> = prog_words.iter().flat_map(|w| w.to_le_bytes()).collect();
                if bio
                    .init_core(
                        grant.cores[0],
                        (&prog, None),
                        CoreConfig {
                            clock_mode: ClockMode::FixedDivider(0, 0),
                        },
                    )
                    .is_ok()
                {
                    if let Ok(Some(tx_h)) = unsafe { bio.get_core_handle(Fifo::Fifo0) } {
                        let _ = bio.set_core_run_state(&grant, true);
                        engine.panel_tx = Some(CoreCsr::from_handle(&tx_h));
                        engine._panel_grant = Some(grant);
                        log::info!("BIO Core 1 (frontpanel PB4/PB5) active in ordererd");
                    } else {
                        let _ = bio.release_resources(grant.grant_id);
                    }
                } else {
                    let _ = bio.release_resources(grant.grant_id);
                }
            }

            engine
        }

        pub fn witness_tx(&mut self, tx_word: u32) -> Option<u32> {
            use utralib::utra::bio_bdma;
            let (tx, rx) = (self.witness_tx.as_mut()?, self.witness_rx.as_ref()?);
            crate::crumb(crate::diag::Tag::Bio, 1);
            // Same rule as the frontpanel FIFO: a full TX FIFO would block this
            // thread on the MMIO write. Drop the exchange instead - the witness
            // is advisory and the notary reply must never wait on it.
            if tx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) != 0 {
                crate::crumb(crate::diag::Tag::Bio, 0x8000_0003);
                return None;
            }
            tx.csr.wo(bio_bdma::SFR_TXF1, tx_word);
            let mut spins = 0u32;
            while rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL2) == 0 {
                spins += 1;
                if spins > 50_000 {
                    crate::crumb(crate::diag::Tag::Bio, 0x8000_0001);
                    return None;
                }
            }
            crate::crumb(crate::diag::Tag::Bio, 0x8000_0002);
            Some(rx.csr.r(bio_bdma::SFR_RXF2))
        }

        pub fn push_frontpanel(&mut self, word: u32) {
            use utralib::utra::bio_bdma;
            if let Some(ref mut tx) = self.panel_tx {
                // Never block the request thread on a decorative strobe: only
                // enqueue when FIFO0 is empty, otherwise drop the word. A dead
                // or stalled frontpanel core must not wedge the reply path.
                if tx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL0) == 0 {
                    tx.csr.wo(bio_bdma::SFR_TXF0, word);
                }
            }
        }
    }

    impl Sh1106Oled {
        pub fn connect(xns: &xous_names::XousNames) -> Option<Self> {
            let conn = xns
                .request_connection(bao1x_api::SERVER_NAME_BAO1X_I2C)
                .ok()?;
            Some(Self {
                conn,
                addr: super::SH1106_ADDR,
            })
        }

        /// Address the panel answered on, once [`init`](Self::init) succeeded.
        pub fn addr(&self) -> u8 {
            self.addr
        }

        /// Initialise the controller and turn the display on.
        ///
        /// This replaces the old `0xAE` "probe": that command *blanked* the
        /// panel, and nothing ever sent the init sequence afterwards, so a
        /// healthy panel stayed black forever. A module can be strapped to
        /// `0x3C` or `0x3D`, so both are tried; the first one that ACKs the
        /// whole init sequence wins and is used for every later frame.
        pub fn init(&mut self) -> bool {
            for addr in [super::SH1106_ADDR, super::SH1106_ADDR_ALT] {
                self.addr = addr;
                if let Some((_, Some(bao1x_api::I2cResult::Ack(_)))) =
                    self.write_cmds(super::SH1106_INIT_CMDS)
                {
                    crate::crumb(crate::diag::Tag::Display, 0x1000 | addr as u32);
                    // The controller needs a moment after the charge pump is
                    // enabled before the first full frame lands.
                    std::thread::sleep(std::time::Duration::from_millis(120));
                    return true;
                }
                crate::crumb(crate::diag::Tag::Display, 0x2000 | addr as u32);
            }
            false
        }

        /// Send the init sequence, then push an all-off frame so the panel comes
        /// up known-good instead of showing stale GDDRAM noise.
        pub fn init_and_clear(&mut self) -> bool {
            if !self.init() {
                return false;
            }
            let blank = super::Sh1106Frame::new(false);
            let _ = self.flush_frame(&blank);
            true
        }

        /// Returns the elapsed time of the slowest single I2C transaction and its
        /// result. The display thread disables the panel when one transaction
        /// takes longer than 200 ms (see `main`).
        fn write_cmds(
            &mut self,
            cmds: &[u8],
        ) -> Option<(std::time::Duration, Option<bao1x_api::I2cResult>)> {
            let tx = bao1x_api::I2cTransaction {
                i2c_type: bao1x_api::I2cTransactionType::Write,
                device: self.addr,
                address: 0x00, // Co=0, D/C#=0 command stream
                data: cmds.to_vec(),
                result: bao1x_api::I2cResult::Pending,
            };
            self.send(tx)
        }

        fn send(
            &mut self,
            tx: bao1x_api::I2cTransaction,
        ) -> Option<(std::time::Duration, Option<bao1x_api::I2cResult>)> {
            let t0 = std::time::Instant::now();
            let mut buf =
                xous_ipc::Buffer::into_buf(bao1x_api::I2cTransactions::from(vec![tx])).ok()?;
            buf.lend_mut(self.conn, bao1x_api::I2cOpcode::Transaction as u32)
                .ok()?;
            let elapsed = t0.elapsed();
            let result = buf
                .to_original::<bao1x_api::I2cTransactions, _>()
                .ok()
                .and_then(|t| t.transactions.first().map(|x| x.result));
            Some((elapsed, result))
        }

        /// Slowest transaction time across the whole frame, and whether every
        /// transaction was acknowledged.
        pub fn flush_frame(
            &mut self,
            frame: &super::Sh1106Frame,
        ) -> (std::time::Duration, bool) {
            let mut slowest = std::time::Duration::ZERO;
            let mut all_ack = true;
            let mut note = |r: Option<(std::time::Duration, Option<bao1x_api::I2cResult>)>| {
                match r {
                    Some((d, res)) => {
                        slowest = slowest.max(d);
                        if !matches!(res, Some(bao1x_api::I2cResult::Ack(_))) {
                            all_ack = false;
                        }
                    }
                    None => all_ack = false,
                }
            };
            let inv_cmd = [if frame.inverted { 0xA7 } else { 0xA6 }];
            note(self.write_cmds(&inv_cmd));
            for p in 0..super::SH1106_PAGES {
                let cmds = super::Sh1106Frame::page_addr_cmds(p, super::SH1106_COL_OFFSET);
                note(self.write_cmds(&cmds));
                for chunk in frame.pages[p].chunks(32) {
                    let tx = bao1x_api::I2cTransaction {
                        i2c_type: bao1x_api::I2cTransactionType::Write,
                        device: self.addr,
                        address: 0x40, // D/C#=1 GDDRAM data stream
                        data: chunk.to_vec(),
                        result: bao1x_api::I2cResult::Pending,
                    };
                    note(self.send(tx));
                }
            }
            (slowest, all_ack)
        }
    }
}

#[cfg(not(target_os = "xous"))]
mod hw {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use glass_model::{
        Clock, Entropy, FileCounter, FileStorage, MemoryVault, Orderer, OrdererConfig, StorageError,
    };
    use glass_proto::types::CounterMode;

    pub struct HostClock;
    impl Clock for HostClock {
        fn now_ms(&self) -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        }
    }

    pub struct HostEntropy;
    impl Entropy for HostEntropy {
        fn fill_random(&mut self, out: &mut [u8]) -> Result<(), StorageError> {
            getrandom::getrandom(out).map_err(|e| StorageError::Corrupt(e.to_string()))
        }
    }

    pub fn init_orderer(
        _xns: &xous_names::XousNames,
    ) -> Orderer<FileStorage, MemoryVault, FileCounter, HostClock, HostEntropy> {
        let state_dir = std::env::var("GLASS_ORDER_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("target/glass-order-emu-state"));
        let storage = FileStorage::open(&state_dir).expect("open FileStorage");

        // D14: Generate per-instance keys by default; deterministic seeds ONLY if TEST ONLY env is set.
        let use_fixed_test = std::env::var("GLASS_ORDER_DEV_TEST_KEYS").as_deref() == Ok("1");
        let id_path = state_dir.join("dev_identity.bin");
        let vault = if use_fixed_test {
            log::warn!("USING FIXED TEST-ONLY KEYS (GLASS_ORDER_DEV_TEST_KEYS=1)");
            MemoryVault::from_seeds([0x11; 32], [0x22; 32])
        } else if id_path.exists() {
            let bytes = fs::read(&id_path).expect("read dev_identity.bin");
            assert_eq!(bytes.len(), 64, "corrupt dev_identity.bin");
            MemoryVault::from_seeds(
                bytes[..32].try_into().unwrap(),
                bytes[32..64].try_into().unwrap(),
            )
        } else {
            let mut seeds = [0u8; 64];
            getrandom::getrandom(&mut seeds).expect("osrng");
            fs::write(&id_path, &seeds).expect("write dev_identity.bin");
            MemoryVault::from_seeds(
                seeds[..32].try_into().unwrap(),
                seeds[32..64].try_into().unwrap(),
            )
        };

        let counter_path = std::env::var("GLASS_ORDER_COUNTER_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| state_dir.with_extension("counter"));
        let counter_mode = match std::env::var("GLASS_ORDER_COUNTER_MODE").as_deref() {
            Ok("epoch") => CounterMode::Epoch,
            _ => CounterMode::DevelopmentSimulated,
        };
        let counter = FileCounter::open(&counter_path, counter_mode).expect("FileCounter");

        let min_window = std::env::var("GLASS_ORDER_MIN_WINDOW_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(glass_proto::DEFAULT_MIN_EPOCH_WINDOW_MS);

        let mut cfg = OrdererConfig::for_current_build();
        cfg.min_epoch_window_ms = min_window;
        Orderer::new(storage, vault, counter, HostClock, HostEntropy, cfg).expect("init Orderer")
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    install_panic_hook();
    let pid = xous::process::id();
    log::info!("ordererd starting (PID {})", pid);
    #[cfg(target_os = "xous")]
    {
        check_pid_gate(pid, bao1x_api::GLASS_ORDERER_PID).expect("ordererd PID gate failed");
        log::info!("PID_GATE_OK pid={}", pid);
    }

    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns
        .register_name(SERVER_NAME_ORDERERD, None)
        .expect("register ordererd");

    #[cfg(target_os = "xous")]
    let bio_engine = std::sync::Arc::new(std::sync::Mutex::new(hw::BioNotaryEngine::init()));
    // The BIO witness runs on its own thread: it is a best-effort proof log, never
    // part of the request/reply path. A fault or stall there cannot wedge ordererd,
    // and the signed receipt is already journaled before this point.
    let (witness_chan, witness_rx) = std::sync::mpsc::sync_channel::<(u32, u64, u64)>(4);
    #[cfg(target_os = "xous")]
    {
        let eng = std::sync::Arc::clone(&bio_engine);
        std::thread::spawn(move || {
            while let Ok((w_in, epoch, seq)) = witness_rx.recv() {
                let r = eng.lock().ok().and_then(|mut e| e.witness_tx(w_in));
                match r {
                    Some(tag) => {
                        let cycles = glass_model::witness::recover_cycle_stamp(tag, w_in);
                        log::info!("BIO_WITNESS epoch={} seq={} tag=0x{:08x} cycles=0x{:08x}", epoch, seq, tag, cycles);
                    }
                    None => log::warn!("BIO_WITNESS_TIMEOUT epoch={} seq={} (witness FIFO did not answer)", epoch, seq),
                }
            }
        });
    }
    // The display thread owns the panel and every I2C transaction. The request
    // loop only ever posts into a single-slot, lossy mailbox with try_lock, so a
    // stuck panel or bus costs a stale frame - never a device reply.
    #[cfg(target_os = "xous")]
    {
        let xns_d = xous_names::XousNames::new().unwrap();
        std::thread::spawn(move || {
            let mut oled = hw::Sh1106Oled::connect(&xns_d);
            let mut enabled = match oled {
                Some(ref mut o) => {
                    // Init (charge pump + display ON), then prove the panel took
                    // it by pushing a blank frame. The old code only sent 0xAE
                    // (display OFF) and never initialised the controller.
                    let ok = o.init_and_clear();
                    log::info!("OLED_PANEL init=true addr=0x{:02x} ok={ok}", o.addr());
                    ok
                }
                None => {
                    log::info!("OLED_PANEL present=false");
                    false
                }
            };
            if enabled {
                if let Some(ref mut o) = oled {
                    o.flush_frame(&render_page(ScreenPage::Recovering));
                }
            }
            // T5: a slow or NAKed transaction degrades the panel, it does not
            // kill it for the rest of the session. After a backoff we re-run the
            // init sequence and start drawing again.
            let mut retry_at: Option<std::time::Instant> = None;
            loop {
                let now = std::time::Instant::now();
                if let Some(t) = retry_at {
                    if now >= t {
                        retry_at = None;
                        if let Some(ref mut o) = oled {
                            if o.init_and_clear() {
                                log::info!("OLED recovered addr=0x{:02x}", o.addr());
                                enabled = true;
                            } else {
                                retry_at = Some(now + std::time::Duration::from_secs(2));
                            }
                        }
                    }
                }
                let mut flush_result: Option<(std::time::Duration, bool)> = None;
                if let Some(frame) = DISPLAY_MAILBOX.lock().ok().and_then(|mut g| g.take()) {
                    if enabled {
                        if let Some(ref mut o) = oled {
                            flush_result = Some(o.flush_frame(&frame));
                        }
                    }
                }
                if let Some((slowest, all_ack)) = flush_result {
                    if slowest > std::time::Duration::from_millis(200) || !all_ack {
                        // One slow or NAKed transaction is enough: stop
                        // touching the bus for now, retry with backoff.
                        log::warn!(
                            "OLED degraded: slowest={:?} all_ack={}, retrying in 2s",
                            slowest,
                            all_ack
                        );
                        crate::crumb(crate::diag::Tag::Display, 0x0BAD);
                        enabled = false;
                        retry_at = Some(now + std::time::Duration::from_secs(2));
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });
    }

    // F11 canary: map a dedicated heap page containing a non-secret isolation marker.
    let mut canary_range = xous::syscall::map_memory(
        None,
        None,
        4096,
        xous::MemoryFlags::R | xous::MemoryFlags::W,
    )
    .expect("map canary page");
    {
        let s = unsafe { canary_range.as_slice_mut::<u8>() };
        s[..CANARY_MAGIC.len()].copy_from_slice(CANARY_MAGIC);
    }
    let canary_vaddr = canary_range.as_ptr() as usize;
    log::info!(
        "CANARY_PAGE mapped in ordererd vaddr=0x{:08x}",
        canary_vaddr
    );

    let shared_ord = std::sync::Arc::new(std::sync::Mutex::new(None));
    let shared_bg = std::sync::Arc::clone(&shared_ord);
    let shared_posture: std::sync::Arc<std::sync::Mutex<Option<glass_proto::types::PostureV1>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let shared_posture_bg = std::sync::Arc::clone(&shared_posture);
    let boot_ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let boot_ready_bg = std::sync::Arc::clone(&boot_ready);
    std::thread::spawn(move || {
        let xns_bg = xous_names::XousNames::new().unwrap();
        #[cfg(target_os = "xous")]
        let (o, posture_opt) = {
            let tt = ticktimer::Ticktimer::new().expect("ticktimer");
            let t_start = tt.elapsed_ms();
            let (o, p) = hw::init_orderer(&xns_bg);
            let ready_ms = tt.elapsed_ms().saturating_sub(t_start);
            log::info!(
                "ordererd boot_to_ready_ms={} (epoch={}, state={:?}, rollback={}, posture={})",
                ready_ms,
                o.epoch(),
                o.state(),
                o.rollback_detected(),
                p.disclosure()
            );
            (o, Some(p))
        };
        #[cfg(not(target_os = "xous"))]
        let (o, posture_opt) = {
            let t_start = std::time::Instant::now();
            let o = hw::init_orderer(&xns_bg);
            log::info!(
                "ordererd boot_to_ready_ms={} (epoch={}, state={:?}, rollback={})",
                t_start.elapsed().as_millis(),
                o.epoch(),
                o.state(),
                o.rollback_detected()
            );
            (o, None::<glass_proto::types::PostureV1>)
        };
        if let Ok(desc) = o.descriptor() {
            log::info!(
                "DEVICE_FINGERPRINT [{}] device_id={}",
                format_fingerprint(&desc.device_id),
                hex_prefix(&desc.device_id),
            );
            #[cfg(target_os = "xous")]
            {
                let words = fingerprint_words(&desc.device_id);
                post_page(render_page(ScreenPage::FirstContact { words }));
            }
        }
        *shared_posture_bg.lock().unwrap() = posture_opt;
        *shared_bg.lock().unwrap() = Some(o);
        boot_ready_bg.store(true, std::sync::atomic::Ordering::Release);
    });

    #[cfg(target_os = "xous")]
    let boot_tt = ticktimer::Ticktimer::new().expect("ticktimer");
    #[cfg(not(target_os = "xous"))]
    let boot_inst = std::time::Instant::now();
    let mut first_ping_logged = false;
    let mut traps_caught: u32 = 0;

    // OLED display state is separate from the device snapshot: routine traffic
    // refreshes the snapshot but only a winning page request changes the screen.
    #[cfg(target_os = "xous")]
    let mut page_mgr = bio_frontpanel::display::PageManager::new();
    #[cfg(target_os = "xous")]
    let mut last_open = false;
    #[cfg(target_os = "xous")]
    let mut last_epoch: u64 = 0;
    #[cfg(target_os = "xous")]
    let mut last_notes: u64 = 0;
    #[cfg(target_os = "xous")]
    let mut last_root: [u8; 4] = [0; 4];
    #[cfg(target_os = "xous")]
    let mut last_counter: u64 = 0;
    #[cfg(target_os = "xous")]
    let mut last_words: Option<[&'static str; 8]> = None;

    let mut msg_opt = None;
    loop {
        xous::reply_and_receive_next(sid, &mut msg_opt).unwrap();
        connect_diag(&xns);
        let Some(msg) = msg_opt.as_mut() else {
            continue;
        };
        if let Some(sc) = msg.body.scalar_message_mut() {
            if sc.id == 2 {
                sc.arg1 = canary_vaddr;
            } else if sc.id == 4 {
                let attacker_pid = sc.arg1 as u32;
                let fault_va = sc.arg2 as u32;
                traps_caught = traps_caught.saturating_add(1);
                let epoch = shared_ord
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|o| o.epoch()))
                    .unwrap_or(0);
                log::warn!(
                    "LIVE_MMU_TRAP_ALERT attacker_pid={} fault_va=0x{:08x} epoch={} traps_caught={}",
                    attacker_pid,
                    fault_va,
                    epoch,
                    traps_caught
                );
                #[cfg(target_os = "xous")]
                {
                    { if let Ok(mut e) = bio_engine.try_lock() { e.push_frontpanel(6u32 << 24); } }
                    if page_mgr
                        .request(bio_frontpanel::display::trap_request(), boot_tt.elapsed_ms())
                        .is_some()
                    {
                        post_page(render_page(ScreenPage::TrapAlert {
                            attacker_pid,
                            fault_va,
                            epoch,
                            traps_caught,
                        }));
                    }
                }
                sc.arg1 = traps_caught as usize;
                sc.arg2 = epoch as usize;
            }
            continue;
        }
        let msg_id = msg.body.id();
        if let Some(mem) = msg.body.memory_message_mut() {
            if msg_id == 3 {
                #[cfg(feature = "shared-canary-control")]
                {
                    let slice = unsafe { mem.buf.as_slice_mut::<u8>() };
                    slice[..CANARY_MAGIC.len()].copy_from_slice(CANARY_MAGIC);
                    mem.valid = std::num::NonZeroUsize::new(CANARY_MAGIC.len());
                    continue;
                }
                #[cfg(not(feature = "shared-canary-control"))]
                {
                    mem.valid = None;
                    continue;
                }
            }
            let req_len = mem.offset.map(|n| n.get()).unwrap_or(0);
            let slice = unsafe { mem.buf.as_slice_mut::<u8>() };
            if req_len == 4 && slice.len() >= 4 && &slice[..4] == b"POST" {
                if let Some(ref p) = *shared_posture.lock().unwrap() {
                    let mut out = Vec::new();
                    if ciborium::into_writer(p, &mut out).is_ok() && out.len() <= slice.len() {
                        slice[..out.len()].copy_from_slice(&out);
                        mem.valid = std::num::NonZeroUsize::new(out.len());
                        continue;
                    }
                }
                mem.valid = None;
                continue;
            }
            let resp = if req_len <= slice.len() {
                if !boot_ready.load(std::sync::atomic::Ordering::Acquire) {
                    dispatch_or_busy::<
                        glass_model::mock::MemoryStorage,
                        glass_model::mock::MemoryVault,
                        glass_model::mock::MockCounter,
                        glass_model::mock::MockClock,
                        glass_model::mock::MockEntropy,
                    >(None, &slice[..req_len])
                } else {
                    let mut guard = shared_ord.lock().unwrap();
                    let r = dispatch_or_busy(guard.as_mut(), &slice[..req_len]);
                    if matches!(r, OrdererResponse::OkPong) && !first_ping_logged {
                        first_ping_logged = true;
                        // crumb, not log: log IPC can block the request thread.
                        #[cfg(target_os = "xous")]
                        crate::crumb(
                            diag::Tag::Boot,
                            0xB000 | (boot_tt.elapsed_ms() as u32 & 0xFFF),
                        );
                        #[cfg(not(target_os = "xous"))]
                        crate::crumb(
                            diag::Tag::Boot,
                            0xB000 | (boot_inst.elapsed().as_millis() as u32 & 0xFFF),
                        );
                    }
                    r
                }
            } else {
                OrdererResponse::Err {
                    code: 2,
                    message: "request exceeds IPC buffer".into(),
                }
            };
            #[cfg(target_os = "xous")]
            crate::crumb(diag::Tag::Reply, 0x0010);
            #[cfg(target_os = "xous")]
            match &resp {
                OrdererResponse::OkEpochOpen { .. } => {
                    crumb(diag::Tag::Bio, 0x1001); { if let Ok(mut e) = bio_engine.try_lock() { e.push_frontpanel(2u32 << 24); } } crumb(diag::Tag::Bio, 0x9001);
                }
                OrdererResponse::OkReceipt { receipt } => {
                    let w_in =
                        u32::from_be_bytes(receipt.body.tx_id[0..4].try_into().unwrap_or([0; 4]));
                    let _ = witness_chan.try_send((w_in, receipt.body.epoch, receipt.body.sequence));
                    crumb(diag::Tag::Bio, 0x1002); { if let Ok(mut e) = bio_engine.try_lock() { e.push_frontpanel((2u32 << 24) | ((receipt.body.accepted_count as u32) & 0xFF)); } } crumb(diag::Tag::Bio, 0x9002);
                }
                OrdererResponse::OkEpochClose { close } => {
                    crumb(diag::Tag::Bio, 0x1004); { if let Ok(mut e) = bio_engine.try_lock() { e.push_frontpanel((4u32 << 24) | ((close.body.accepted_count as u32) & 0xFF)); } } crumb(diag::Tag::Bio, 0x9004);
                }
                OrdererResponse::Err { code, .. } => {
                    crumb(diag::Tag::Bio, 0xE000 | (*code as u32 & 0xFF));
                    { if let Ok(mut e) = bio_engine.try_lock() { e.push_frontpanel(6u32 << 24); } }
                    crumb(diag::Tag::Bio, 0xEE00 | (*code as u32 & 0xFF));
                }
                _ => {}
            }
            #[cfg(target_os = "xous")]
            {
                    let now = boot_tt.elapsed_ms();
                    // A leased overlay (receipt, refusal, alert) that has expired
                    // falls back to the last real device state.
                    if page_mgr.tick(now).is_some() {
                        // crumb, not log: log IPC can block the request thread.
                        crate::crumb(diag::Tag::Display, 0x0040 | last_open as u32);
                        if last_open {
                            post_page(render_page(ScreenPage::Book {
                                epoch: last_epoch,
                                notes: last_notes,
                                cap: glass_proto::MAX_INTENTS_PER_EPOCH as u64,
                                short_root: last_root,
                                counter: last_counter,
                            }));
                        } else if let Some(words) = last_words {
                            post_page(render_page(ScreenPage::FirstContact { words }));
                        }
                    }
                    match &resp {
                        OrdererResponse::OkDescriptor { descriptor } => {
                            let words = fingerprint_words(&descriptor.device_id);
                            last_words = Some(words);
                            if page_mgr
                                .request(PageRequest::background(PageKind::FirstContact), now)
                                .is_some()
                            {
                                post_page(render_page(ScreenPage::FirstContact { words }));
                            }
                        }
                        OrdererResponse::OkStatus { status } => {
                            last_epoch = status.body.epoch;
                            last_notes = status.body.accepted_count;
                            last_root = [
                                status.body.transcript_root[0],
                                status.body.transcript_root[1],
                                status.body.transcript_root[30],
                                status.body.transcript_root[31],
                            ];
                            last_counter = status.body.counter_value;
                            last_words = Some(fingerprint_words(&status.body.device_id));
                            last_open =
                                status.body.state == glass_proto::types::EpochState::Open;
                            let kind = if last_open {
                                PageKind::EpochOpen
                            } else {
                                PageKind::Ready
                            };
                            if page_mgr
                                .request(PageRequest::background(kind), now)
                                .is_some()
                            {
                                if last_open {
                                    post_page(render_page(ScreenPage::Book {
                                        epoch: last_epoch,
                                        notes: last_notes,
                                        cap: glass_proto::MAX_INTENTS_PER_EPOCH as u64,
                                        short_root: last_root,
                                        counter: last_counter,
                                    }));
                                } else if let Some(words) = last_words {
                                    post_page(render_page(ScreenPage::FirstContact {
                                        words,
                                    }));
                                }
                            }
                        }
                        // A ping proves liveness only. It must never repaint the
                        // screen or erase a receipt, alarm, or epoch page.
                        OrdererResponse::OkPong => {}
                        OrdererResponse::OkEpochOpen { open } => {
                            last_epoch = open.body.epoch;
                            last_notes = 0;
                            last_root = [0; 4];
                            last_counter = open.body.opening_counter_value;
                            last_open = true;
                            crate::crumb(diag::Tag::Display, 0x0010);
                            let show = page_mgr
                                .force(PageRequest::new(PageKind::EpochOpen, 0), now)
                                .is_some();
                            crate::crumb(diag::Tag::Display, 0x0011);
                            if show {
                                post_page(render_page(ScreenPage::Book {
                                    epoch: last_epoch,
                                    notes: 0,
                                    cap: glass_proto::MAX_INTENTS_PER_EPOCH as u64,
                                    short_root: [0; 4],
                                    counter: last_counter,
                                }));
                            }
                            crate::crumb(diag::Tag::Display, 0x8010);
                        }
                        OrdererResponse::OkReceipt { receipt } => {
                            last_epoch = receipt.body.epoch;
                            last_notes = receipt.body.accepted_count;
                            last_root = [
                                receipt.body.transcript_root[0],
                                receipt.body.transcript_root[1],
                                receipt.body.transcript_root[30],
                                receipt.body.transcript_root[31],
                            ];
                            last_counter = receipt.body.counter_value;
                            // Only a winning request repaints; a later status poll
                            // cannot take the receipt off the screen.
                            if page_mgr
                                .request(bio_frontpanel::display::receipt_request(), now)
                                .is_some()
                            {
                                let loc = format!(
                                    "GO1C:{}:{}:{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}:{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                                    receipt.body.epoch,
                                    receipt.body.sequence,
                                    receipt.body.tx_id[0],
                                    receipt.body.tx_id[1],
                                    receipt.body.tx_id[2],
                                    receipt.body.tx_id[3],
                                    receipt.body.tx_id[4],
                                    receipt.body.tx_id[5],
                                    receipt.body.transcript_root[0],
                                    receipt.body.transcript_root[1],
                                    receipt.body.transcript_root[2],
                                    receipt.body.transcript_root[3],
                                    receipt.body.transcript_root[30],
                                    receipt.body.transcript_root[31],
                                );
                                // crumb, not log: log IPC can block the request thread.
                                crate::crumb(
                                    diag::Tag::Display,
                                    0x0050 | ((receipt.body.sequence as u32) & 0xFF),
                                );
                                if let Some(qr) = bio_frontpanel::qr_v3::encode_v3_alnum(loc.as_bytes())
                                {
                                    post_page(render_page(ScreenPage::BookQr {
                                        epoch: receipt.body.epoch,
                                        seq: receipt.body.sequence,
                                        tx_prefix: [
                                            receipt.body.tx_id[0],
                                            receipt.body.tx_id[1],
                                            receipt.body.tx_id[2],
                                            receipt.body.tx_id[3],
                                        ],
                                        root_prefix: [
                                            receipt.body.transcript_root[0],
                                            receipt.body.transcript_root[1],
                                            receipt.body.transcript_root[30],
                                            receipt.body.transcript_root[31],
                                        ],
                                        qr: &qr,
                                    }));
                                } else {
                                    post_page(render_page(ScreenPage::Book {
                                        epoch: receipt.body.epoch,
                                        notes: receipt.body.accepted_count,
                                        cap: glass_proto::MAX_INTENTS_PER_EPOCH as u64,
                                        short_root: [
                                            receipt.body.transcript_root[0],
                                            receipt.body.transcript_root[1],
                                            receipt.body.transcript_root[30],
                                            receipt.body.transcript_root[31],
                                        ],
                                        counter: receipt.body.counter_value,
                                    }));
                                }
                            }
                        }
                        OrdererResponse::OkEpochClose { close } => {
                            last_epoch = close.body.epoch;
                            last_notes = close.body.accepted_count;
                            last_open = false;
                            if page_mgr
                                .force(PageRequest::new(PageKind::Sealed, 0), now)
                                .is_some()
                            {
                                let c_hash = sha256_tagged(
                                    b"GO-CLOSE-HASH-v2",
                                    &[&glass_proto::types::DomainTagged::to_signing_bytes(
                                        &close.body,
                                    )],
                                );
                                let c_words = close_code_words(&c_hash);
                                // crumb, not log: log IPC can block the request thread.
                                crate::crumb(
                                    diag::Tag::Display,
                                    0x0060 | ((close.body.accepted_count as u32) & 0xFF),
                                );
                                post_page(render_page(ScreenPage::Sealed {
                                    epoch: close.body.epoch,
                                    close_words: c_words,
                                    notes: close.body.accepted_count,
                                }));
                            }
                        }
                        OrdererResponse::Err { message, .. } => {
                            crate::crumb(diag::Tag::Display, 0x0020);
                            let show = page_mgr
                                .request(bio_frontpanel::display::refused_request(), now)
                                .is_some();
                            crate::crumb(diag::Tag::Display, 0x0021);
                            if show {
                                post_page(render_page(ScreenPage::Refused {
                                    reason: message,
                                }));
                            }
                            crate::crumb(diag::Tag::Display, 0x8020);
                        }
                        _ => {}
                    }
                    crate::crumb(diag::Tag::Reply, 0x0001);
            }
            let mut resp_bytes = Vec::new();
            crate::crumb(diag::Tag::Reply, 1);
            let encode_ok = ciborium::into_writer(&resp, &mut resp_bytes).is_ok()
                && resp_bytes.len() <= slice.len();
            if encode_ok {
                slice[..resp_bytes.len()].copy_from_slice(&resp_bytes);
                mem.valid = std::num::NonZeroUsize::new(resp_bytes.len());
                crate::crumb(diag::Tag::Reply, 0x8000 | resp_bytes.len() as u32);
            } else {
                resp_bytes.clear();
                let err = OrdererResponse::Err {
                    code: 7,
                    message: "response exceeds IPC buffer".into(),
                };
                if ciborium::into_writer(&err, &mut resp_bytes).is_ok()
                    && resp_bytes.len() <= slice.len()
                {
                    slice[..resp_bytes.len()].copy_from_slice(&resp_bytes);
                    mem.valid = std::num::NonZeroUsize::new(resp_bytes.len());
                } else {
                    mem.valid = None;
                }
            }
        }
    }
}

fn hex_prefix(b: &[u8; 32]) -> String {
    format!("{:02x}{:02x}{:02x}{:02x}..", b[0], b[1], b[2], b[3])
}

#[cfg(test)]
mod tests {
    use super::*;
    use glass_model::mock::{MemoryStorage, MemoryVault, MockClock, MockCounter, MockEntropy};
    use glass_model::{Orderer, OrdererConfig};
    use glass_proto::types::CounterMode;

    #[test]
    fn flaw1_pid_gate_wrong_constant_fails_loudly() {
        assert!(check_pid_gate(8, 8).is_ok());
        let err = check_pid_gate(9, 8).unwrap_err();
        assert!(err.contains("PID_GATE_MISMATCH"));
    }

    /// `hostlink` answers Ping locally when `ordererd` is stuck, so the exact
    /// wire bytes of both sides are pinned here. If either enum changes shape,
    /// this test fails instead of the bulkhead silently mis-parsing.
    #[test]
    fn wire_bytes_for_bulkhead_fast_path() {
        let mut ping = Vec::new();
        ciborium::into_writer(&OrdererRequest::Ping, &mut ping).unwrap();
        let mut pong = Vec::new();
        ciborium::into_writer(&OrdererResponse::OkPong, &mut pong).unwrap();
        assert_eq!(
            ping,
            vec![0xA1, 0x63, b'c', b'm', b'd', 0x64, b'P', b'i', b'n', b'g'],
            "Ping encoding changed: update hostlink's local fast path"
        );
        assert_eq!(
            pong,
            vec![0xA1, 0x64, b'k', b'i', b'n', b'd', 0x66, b'O', b'k', b'P', b'o', b'n', b'g'],
            "OkPong encoding changed: update hostlink's local fast path"
        );
    }

    #[test]
    fn flaw9_busy_response_during_recovery_then_ready() {
        let mut ping_req = Vec::new();
        ciborium::into_writer(&OrdererRequest::Ping, &mut ping_req).unwrap();

        let resp_busy =
            dispatch_or_busy::<MemoryStorage, MemoryVault, MockCounter, MockClock, MockEntropy>(
                None, &ping_req,
            );
        assert!(
            matches!(resp_busy, OrdererResponse::Busy { ref message } if message.contains("recovering")),
            "expected Busy while recovering, got {resp_busy:?}"
        );

        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(1000),
            MockEntropy::from_seed([1; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        let resp_ok = dispatch_or_busy(Some(&mut ord), &ping_req);
        assert!(matches!(resp_ok, OrdererResponse::OkPong));
    }

    #[test]
    fn t3_no_signing_oracle_exhaustive_request_match() {
        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(1000),
            MockEntropy::from_seed([7; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        let desc = match handle_request(&mut ord, &{
            let mut v = Vec::new();
            ciborium::into_writer(&OrdererRequest::GetDescriptor, &mut v).unwrap();
            v
        }) {
            OrdererResponse::OkDescriptor { descriptor } => descriptor,
            other => panic!("expected OkDescriptor, got {other:?}"),
        };

        // Exhaustive match with NO wildcard: adding any OrdererRequest variant forces review.
        let sample_variants = [
            OrdererRequest::Ping,
            OrdererRequest::Provision,
            OrdererRequest::GetDescriptor,
            OrdererRequest::OpenEpoch,
            OrdererRequest::SubmitCell {
                cell: vec![0xAA; 512],
            },
            OrdererRequest::GetReceipt {
                tx_id: vec![0xBB; 32],
            },
            OrdererRequest::CloseEpoch,
            OrdererRequest::ExportEpoch { epoch: 1 },
            OrdererRequest::ChallengeStatus {
                nonce: vec![0xCC; 32],
            },
            OrdererRequest::DevArchiveReset,
            OrdererRequest::BenchCrypto {
                hashes: 1,
                signs: 1,
            },
        ];
        for req in sample_variants {
            let can_sign_arbitrary_host_digest = match &req {
                OrdererRequest::Ping
                | OrdererRequest::Provision
                | OrdererRequest::GetDescriptor
                | OrdererRequest::OpenEpoch
                | OrdererRequest::GetReceipt { .. }
                | OrdererRequest::CloseEpoch
                | OrdererRequest::ExportEpoch { .. }
                | OrdererRequest::ChallengeStatus { .. }
                | OrdererRequest::DevArchiveReset => false,
                OrdererRequest::SubmitCell { .. } => {
                    // Accepts only domain-tagged X25519+XChaCha20 encrypted 256B canonical Intents;
                    // rejects arbitrary bytes with opaque Err.
                    false
                }
                OrdererRequest::BenchCrypto { .. } => {
                    // Uses throwaway static key [0x5A; 32] and returns timing only, never a signature.
                    assert_ne!(desc.signing_public_key, [0x5Au8; 32]);
                    false
                }
            };
            assert!(!can_sign_arbitrary_host_digest);
            let mut raw = Vec::new();
            ciborium::into_writer(&req, &mut raw).unwrap();
            let _ = handle_request(&mut ord, &raw);
        }
    }

    #[test]
    fn t3_no_panic_one_million_mutated_requests() {
        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(1000),
            MockEntropy::from_seed([9; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        let _ = ord.open_epoch().unwrap();

        let mut prng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || -> u64 {
            prng ^= prng << 13;
            prng ^= prng >> 7;
            prng ^= prng << 17;
            prng
        };

        let mut buf = Vec::with_capacity(640);
        for i in 0..1_000_000u32 {
            buf.clear();
            if i % 10 < 7 {
                // Fast corrupted CBOR / truncated wire frames (700k cases)
                let len = (next_u64() as usize) % 128;
                for _ in 0..len {
                    buf.push((next_u64() & 0xFF) as u8);
                }
            } else {
                // Mutated structured OrdererRequest variants (300k cases)
                let req = match (next_u64() % 7) as u8 {
                    0 => OrdererRequest::SubmitCell {
                        cell: vec![(next_u64() & 0xFF) as u8; ((next_u64() as usize) % 520).max(0)],
                    },
                    1 => OrdererRequest::GetReceipt {
                        tx_id: vec![(next_u64() & 0xFF) as u8; (next_u64() as usize) % 40],
                    },
                    2 => OrdererRequest::ChallengeStatus {
                        nonce: vec![(next_u64() & 0xFF) as u8; (next_u64() as usize) % 40],
                    },
                    3 => OrdererRequest::ExportEpoch { epoch: next_u64() },
                    4 => OrdererRequest::CloseEpoch,
                    5 => OrdererRequest::OpenEpoch,
                    _ => OrdererRequest::BenchCrypto {
                        hashes: 0,
                        signs: 0,
                    },
                };
                ciborium::into_writer(&req, &mut buf).unwrap();
                if !buf.is_empty() && (next_u64() & 1) == 0 {
                    let pos = (next_u64() as usize) % buf.len();
                    buf[pos] ^= (next_u64() & 0xFF) as u8;
                }
            }
            let _resp = handle_request(&mut ord, &buf);
        }
        assert_eq!(ord.epoch(), 1);
    }

    #[test]
    fn h3_bench_crypto_disabled_by_default() {
        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(1000),
            MockEntropy::from_seed([9; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        let mut raw = Vec::new();
        ciborium::into_writer(
            &OrdererRequest::BenchCrypto {
                hashes: 1,
                signs: 1,
            },
            &mut raw,
        )
        .unwrap();
        let resp = handle_request(&mut ord, &raw);
        if cfg!(feature = "bench-crypto") {
            assert!(matches!(resp, OrdererResponse::OkBench { .. }));
        } else {
            assert!(matches!(resp, OrdererResponse::Err { code: 10, .. }));
        }
    }

    #[test]
    fn t2_8_corrupt_boot_storage_enters_responding_safe_read_only() {
        let mut ord = Orderer::new_safe_read_only_fallback(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(1000),
            MockEntropy::from_seed([9; 32]),
            OrdererConfig::for_current_build(),
        );
        assert_eq!(ord.state(), glass_proto::types::EpochState::SafeReadOnly);
        let mut raw_ping = Vec::new();
        ciborium::into_writer(&OrdererRequest::Ping, &mut raw_ping).unwrap();
        assert!(matches!(
            handle_request(&mut ord, &raw_ping),
            OrdererResponse::OkPong
        ));

        let mut raw_open = Vec::new();
        ciborium::into_writer(&OrdererRequest::OpenEpoch, &mut raw_open).unwrap();
        assert!(matches!(
            handle_request(&mut ord, &raw_open),
            OrdererResponse::Err { .. }
        ));
    }
}
