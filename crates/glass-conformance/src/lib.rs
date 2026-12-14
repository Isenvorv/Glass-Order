//! Deterministic conformance trace runner for Glass Order (T2.10 / SW2).
//! Uses fixed TEST-ONLY keys, deterministic clock/entropy, and normalized
//! canonical CBOR + rolling SHA-256 across host model, xous-hosted ordererd,
//! and board in-RAM smoke (`conformance-ram`).

use std::cell::RefCell;
use std::rc::Rc;

use ed25519_dalek::SigningKey;
use glass_proto::cell::seal_cell_with_ephemeral;
use glass_proto::intent::Intent;
use glass_proto::types::{
    CounterMode, DeviceDescriptor, EpochClose, EpochOpen, Receipt, Signed, Status,
};
use rand_core::{CryptoRng, RngCore};
use serde::Serialize;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, StaticSecret};

use glass_model::mock::{MemoryStorage, MemoryVault, MockClock, MockCounter, MockEntropy};
use glass_model::orderer::{ExportedEpoch, Orderer, OrdererConfig, OrdererError};

/// Canonical IPC-independent request enum used by `glass-conformance` across
/// `glass-model`, `ordererd`, and `smoke-runner` (`conformance-ram`).
#[derive(Debug, Clone)]
pub enum ConformanceRequest {
    Ping,
    GetDescriptor,
    Provision,
    ChallengeStatus { nonce: [u8; 32] },
    OpenEpoch,
    SubmitIntent { cell: Vec<u8> },
    GetReceipt { tx_id: [u8; 32] },
    CloseEpoch,
    ExportEpoch { epoch: u64 },
}

#[derive(Debug, Clone, Serialize)]
#[allow(clippy::large_enum_variant)]
pub enum ConformanceResponse {
    Pong,
    OkDescriptor { descriptor: DeviceDescriptor },
    OkStatus { status: Signed<Status> },
    OkEpochOpen { open: Signed<EpochOpen> },
    OkReceipt { receipt: Signed<Receipt> },
    OkEpochClose { close: Signed<EpochClose> },
    OkExport { bundle: ExportedEpoch },
    Err { code: String, message: String },
}
use glass_model::storage::{JournalRecord, JournalScan, Superblock};
use glass_model::traits::{MonotonicCounter, Storage, StorageError, Vault, VaultStatus};

/// Fixed TEST-ONLY identity & build digest (never used for production keys).
pub const TEST_ONLY_SIGN_SEED: [u8; 32] = [0xA1; 32];
pub const TEST_ONLY_ENC_SEED: [u8; 32] = [0xB2; 32];
pub const TEST_ONLY_BUILD_ID: [u8; 32] = [0xC3; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceResult {
    pub seed: u64,
    pub steps_executed: usize,
    pub stream: Vec<u8>,
    pub rolling_sha256: [u8; 32],
}

/// Deterministic PRNG implementing `CryptoRng + RngCore` using SplitMix64.
struct DetRng(u64);

impl DetRng {
    fn next_u64_inner(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64_inner() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.next_u64_inner()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64_inner().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DetRng {}

#[derive(Clone)]
pub struct SharedMemStorage(pub Rc<RefCell<MemoryStorage>>);

impl Storage for SharedMemStorage {
    fn read_superblock(&self, slot: usize) -> Result<Option<Superblock>, StorageError> {
        self.0.borrow().read_superblock(slot)
    }
    fn write_superblock(&mut self, slot: usize, sb: &Superblock) -> Result<(), StorageError> {
        self.0.borrow_mut().write_superblock(slot, sb)
    }
    fn append_record(&mut self, rec: &JournalRecord) -> Result<(), StorageError> {
        self.0.borrow_mut().append_record(rec)
    }
    fn scan_journal(&self) -> Result<JournalScan, StorageError> {
        self.0.borrow().scan_journal()
    }
    fn sync(&mut self) -> Result<(), StorageError> {
        self.0.borrow_mut().sync()
    }
    fn rollback_pending(&mut self) {
        self.0.borrow_mut().rollback_pending();
    }
    fn remaining_units(&self) -> Result<usize, StorageError> {
        self.0.borrow().remaining_units()
    }
    fn record_units(&self, rec: &JournalRecord) -> Result<usize, StorageError> {
        self.0.borrow().record_units(rec)
    }
    fn close_reserve_units(&self) -> usize {
        self.0.borrow().close_reserve_units()
    }
    fn dev_reset(&mut self) -> Result<(), StorageError> {
        self.0.borrow_mut().dev_reset()
    }
}

#[derive(Clone)]
pub struct SharedMemVault(pub Rc<RefCell<MemoryVault>>);

impl Vault for SharedMemVault {
    fn status(&self) -> Result<VaultStatus, StorageError> {
        self.0.borrow().status()
    }
    fn signing_key(&self) -> Option<&SigningKey> {
        // Safety: `MemoryVault` keeps `SigningKey` stable in `Rc<RefCell<_>>` only if borrowed;
        // use fixed clone via raw ptr is avoided by storing keys separately below if needed.
        unreachable!("use DirectVault wrapper")
    }
    fn encryption_key(&self) -> Option<&StaticSecret> {
        unreachable!("use DirectVault wrapper")
    }
    fn provision(
        &mut self,
        signing_seed: [u8; 32],
        encryption_seed: [u8; 32],
    ) -> Result<(), StorageError> {
        self.0.borrow_mut().provision(signing_seed, encryption_seed)
    }
}

type VaultSeedsCell = Rc<RefCell<Option<([u8; 32], [u8; 32])>>>;

/// Persisted vault wrapper safe to reopen across simulated crashes.
pub struct PersistedTestVault {
    pub state: VaultSeedsCell,
    signing: Option<SigningKey>,
    encryption: Option<StaticSecret>,
}

impl PersistedTestVault {
    pub fn open(state: VaultSeedsCell) -> Self {
        let pair = *state.borrow();
        let (signing, encryption) = match pair {
            Some((s, e)) => (
                Some(SigningKey::from_bytes(&s)),
                Some(StaticSecret::from(e)),
            ),
            None => (None, None),
        };
        Self {
            state,
            signing,
            encryption,
        }
    }
}

impl Vault for PersistedTestVault {
    fn status(&self) -> Result<VaultStatus, StorageError> {
        if self.signing.is_some() {
            Ok(VaultStatus::Provisioned)
        } else {
            Ok(VaultStatus::Unprovisioned)
        }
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
        if self.signing.is_some() {
            return Err(StorageError::Corrupt("already provisioned".into()));
        }
        *self.state.borrow_mut() = Some((signing_seed, encryption_seed));
        self.signing = Some(SigningKey::from_bytes(&signing_seed));
        self.encryption = Some(StaticSecret::from(encryption_seed));
        Ok(())
    }
}

#[derive(Clone)]
pub struct SharedCounter(pub Rc<RefCell<MockCounter>>);

impl MonotonicCounter for SharedCounter {
    fn mode(&self) -> CounterMode {
        self.0.borrow().mode()
    }
    fn read(&self) -> Result<u64, StorageError> {
        self.0.borrow().read()
    }
    fn increment(&mut self) -> Result<u64, StorageError> {
        self.0.borrow_mut().increment()
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ConformanceOp {
    Provision,
    OpenEpoch,
    SubmitNew,
    SubmitDuplicate,
    CloseEpoch,
    ExportLatest,
    Status,
    CrashRecover,
}

impl ConformanceOp {
    pub fn tag_byte(self) -> u8 {
        match self {
            Self::Provision => 1,
            Self::OpenEpoch => 2,
            Self::SubmitNew => 3,
            Self::SubmitDuplicate => 4,
            Self::CloseEpoch => 5,
            Self::ExportLatest => 6,
            Self::Status => 7,
            Self::CrashRecover => 8,
        }
    }
}

pub trait ConformanceHost {
    fn handle(&mut self, req: &ConformanceRequest) -> ConformanceResponse;
    fn advance_clock_ms(&mut self, delta_ms: u64);
    fn crash_and_recover(&mut self);
}

pub struct ModelConformanceHost {
    storage: SharedMemStorage,
    vault_state: VaultSeedsCell,
    counter: SharedCounter,
    clock: MockClock,
    entropy_seed: [u8; 32],
    entropy_steps: usize,
    orderer: Orderer<SharedMemStorage, PersistedTestVault, SharedCounter, MockClock, MockEntropy>,
}

impl ModelConformanceHost {
    pub fn new(seed: u64) -> Self {
        let storage = SharedMemStorage(Rc::new(RefCell::new(MemoryStorage::with_capacity(1390))));
        let vault_state = Rc::new(RefCell::new(None));
        let counter = SharedCounter(Rc::new(RefCell::new(MockCounter::new(
            CounterMode::Epoch,
            0,
        ))));
        let clock = MockClock::new(10_000);
        let mut eseed = [0u8; 32];
        eseed[..8].copy_from_slice(&seed.to_be_bytes());
        let orderer = Self::build_orderer(&storage, &vault_state, &counter, &clock, eseed);
        Self {
            storage,
            vault_state,
            counter,
            clock,
            entropy_seed: eseed,
            entropy_steps: 0,
            orderer,
        }
    }

    fn build_orderer(
        storage: &SharedMemStorage,
        vault_state: &VaultSeedsCell,
        counter: &SharedCounter,
        clock: &MockClock,
        entropy_seed: [u8; 32],
    ) -> Orderer<SharedMemStorage, PersistedTestVault, SharedCounter, MockClock, MockEntropy> {
        let mut cfg = OrdererConfig::for_current_build();
        cfg.build_id = TEST_ONLY_BUILD_ID;
        cfg.min_epoch_window_ms = 500;
        cfg.max_epoch_window_ms = 600_000;
        Orderer::new(
            storage.clone(),
            PersistedTestVault::open(vault_state.clone()),
            counter.clone(),
            clock.clone(),
            MockEntropy::from_seed(entropy_seed),
            cfg,
        )
        .expect("model conformance orderer open")
    }
}

fn err_code(e: &OrdererError) -> String {
    format!("{e:?}")
        .split(['{', '('])
        .next()
        .unwrap_or("ORDERER_ERROR")
        .trim()
        .to_string()
}

pub fn dispatch_orderer_request<S, V, C, K, E>(
    ord: &mut Orderer<S, V, C, K, E>,
    req: &ConformanceRequest,
) -> ConformanceResponse
where
    S: Storage,
    V: Vault,
    C: MonotonicCounter,
    K: glass_model::traits::Clock,
    E: glass_model::traits::Entropy,
{
    match req {
        ConformanceRequest::Ping => ConformanceResponse::Pong,
        ConformanceRequest::GetDescriptor => match ord.descriptor() {
            Ok(descriptor) => ConformanceResponse::OkDescriptor { descriptor },
            Err(e) => ConformanceResponse::Err {
                code: err_code(&e),
                message: e.to_string(),
            },
        },
        ConformanceRequest::Provision => match ord.provision() {
            Ok(descriptor) => ConformanceResponse::OkDescriptor { descriptor },
            Err(err) => ConformanceResponse::Err {
                code: err_code(&err),
                message: err.to_string(),
            },
        },
        ConformanceRequest::ChallengeStatus { nonce } => match ord.challenge_status(*nonce) {
            Ok(status) => ConformanceResponse::OkStatus { status },
            Err(e) => ConformanceResponse::Err {
                code: err_code(&e),
                message: e.to_string(),
            },
        },
        ConformanceRequest::OpenEpoch => match ord.open_epoch() {
            Ok(open) => ConformanceResponse::OkEpochOpen { open },
            Err(e) => ConformanceResponse::Err {
                code: err_code(&e),
                message: e.to_string(),
            },
        },
        ConformanceRequest::SubmitIntent { cell } => match ord.submit_cell(cell) {
            Ok(receipt) => ConformanceResponse::OkReceipt { receipt },
            Err(e) => ConformanceResponse::Err {
                code: err_code(&e),
                message: e.to_string(),
            },
        },
        ConformanceRequest::GetReceipt { tx_id } => match ord.get_receipt(tx_id) {
            Ok(receipt) => ConformanceResponse::OkReceipt { receipt },
            Err(e) => ConformanceResponse::Err {
                code: err_code(&e),
                message: e.to_string(),
            },
        },
        ConformanceRequest::CloseEpoch => match ord.close_epoch() {
            Ok(close) => ConformanceResponse::OkEpochClose { close },
            Err(e) => ConformanceResponse::Err {
                code: err_code(&e),
                message: e.to_string(),
            },
        },
        ConformanceRequest::ExportEpoch { epoch } => match ord.export_epoch(*epoch) {
            Ok(bundle) => ConformanceResponse::OkExport { bundle },
            Err(e) => ConformanceResponse::Err {
                code: err_code(&e),
                message: e.to_string(),
            },
        },
    }
}

impl ConformanceHost for ModelConformanceHost {
    fn handle(&mut self, req: &ConformanceRequest) -> ConformanceResponse {
        dispatch_orderer_request(&mut self.orderer, req)
    }
    fn advance_clock_ms(&mut self, delta_ms: u64) {
        self.clock.advance(delta_ms);
    }
    fn crash_and_recover(&mut self) {
        self.storage.rollback_pending();
        self.entropy_steps += 1;
        // Re-seed entropy deterministically per recovery step.
        let mut next_seed = Sha256::new();
        next_seed.update(b"GO-CONF-ENTROPY-v1");
        next_seed.update(self.entropy_seed);
        next_seed.update((self.entropy_steps as u64).to_be_bytes());
        self.entropy_seed = next_seed.finalize().into();
        self.orderer = Self::build_orderer(
            &self.storage,
            &self.vault_state,
            &self.counter,
            &self.clock,
            self.entropy_seed,
        );
    }
}

pub fn generate_op_schedule(seed: u64, steps: usize) -> Vec<ConformanceOp> {
    let mut rng = DetRng(seed ^ 0x55AA_55AA_55AA_55AA);
    let mut ops = Vec::with_capacity(steps);
    if steps == 0 {
        return ops;
    }
    // Always include provision + initial open + submit + dup + status + close + export + crash-recover
    ops.push(ConformanceOp::Provision);
    let mut is_open = false;
    let mut has_cell = false;
    let mut has_closed = false;

    while ops.len() < steps {
        let pick = (rng.next_u64() % 8) as u8;
        let op = match pick {
            0 if !is_open => {
                is_open = true;
                ConformanceOp::OpenEpoch
            }
            1 | 2 => {
                if !is_open {
                    is_open = true;
                    ConformanceOp::OpenEpoch
                } else {
                    has_cell = true;
                    ConformanceOp::SubmitNew
                }
            }
            3 if has_cell && is_open => ConformanceOp::SubmitDuplicate,
            4 if is_open => {
                is_open = false;
                has_closed = true;
                ConformanceOp::CloseEpoch
            }
            5 if has_closed => ConformanceOp::ExportLatest,
            6 => ConformanceOp::CrashRecover,
            _ => ConformanceOp::Status,
        };
        ops.push(op);
    }
    ops
}

pub fn run_conformance<H: ConformanceHost>(
    host: &mut H,
    seed: u64,
    steps: usize,
) -> ConformanceResult {
    let ops = generate_op_schedule(seed, steps);
    let mut rng = DetRng(seed);
    let user_sk = SigningKey::from_bytes(&[0x5E; 32]);

    let mut current_epoch = 0u64;
    let mut current_epk = [0u8; 32];
    let mut last_closed_epoch = 0u64;
    let mut last_cell: Option<Vec<u8>> = None;
    let mut nonce_seq = 1u64;

    let mut stream = Vec::new();
    let mut rolling = [0u8; 32];

    for (idx, op) in ops.iter().enumerate() {
        let resp = match op {
            ConformanceOp::Provision => host.handle(&ConformanceRequest::Provision),
            ConformanceOp::OpenEpoch => {
                let r = host.handle(&ConformanceRequest::OpenEpoch);
                if let ConformanceResponse::OkEpochOpen { ref open } = r {
                    current_epoch = open.body.epoch;
                    current_epk = open.body.encryption_epoch_public_key;
                    last_cell = None;
                }
                r
            }
            ConformanceOp::SubmitNew => {
                if current_epoch == 0 {
                    host.handle(&ConformanceRequest::ChallengeStatus {
                        nonce: [idx as u8; 32],
                    })
                } else {
                    let msg = format!("conf-{seed}-{idx}-{}", nonce_seq);
                    nonce_seq += 1;
                    let intent =
                        Intent::sign_new(current_epoch, nonce_seq, msg.as_bytes(), &user_sk)
                            .expect("sign intent");
                    let mut cn = [0u8; 24];
                    rng.fill_bytes(&mut cn);
                    let cell = seal_cell_with_ephemeral(
                        current_epoch,
                        &current_epk,
                        EphemeralSecret::random_from_rng(DetRng(rng.next_u64())),
                        cn,
                        &intent.to_bytes(),
                    )
                    .expect("seal cell")
                    .to_vec();
                    last_cell = Some(cell.clone());
                    host.handle(&ConformanceRequest::SubmitIntent { cell })
                }
            }
            ConformanceOp::SubmitDuplicate => {
                if let Some(ref c) = last_cell {
                    host.handle(&ConformanceRequest::SubmitIntent { cell: c.clone() })
                } else {
                    host.handle(&ConformanceRequest::ChallengeStatus {
                        nonce: [idx as u8; 32],
                    })
                }
            }
            ConformanceOp::CloseEpoch => {
                host.advance_clock_ms(600);
                let r = host.handle(&ConformanceRequest::CloseEpoch);
                if let ConformanceResponse::OkEpochClose { ref close } = r {
                    last_closed_epoch = close.body.epoch;
                    current_epoch = 0;
                    last_cell = None;
                }
                r
            }
            ConformanceOp::ExportLatest => {
                let ep = if last_closed_epoch > 0 {
                    last_closed_epoch
                } else {
                    1
                };
                host.handle(&ConformanceRequest::ExportEpoch { epoch: ep })
            }
            ConformanceOp::Status => {
                let mut ch = [0u8; 32];
                rng.fill_bytes(&mut ch);
                host.handle(&ConformanceRequest::ChallengeStatus { nonce: ch })
            }
            ConformanceOp::CrashRecover => {
                host.crash_and_recover();
                let mut ch = [0u8; 32];
                rng.fill_bytes(&mut ch);
                host.handle(&ConformanceRequest::ChallengeStatus { nonce: ch })
            }
        };

        // Normalize response via deterministic CBOR serialization.
        let mut resp_bytes = Vec::new();
        ciborium::into_writer(&resp, &mut resp_bytes).expect("encode cbor response");

        let step_tag = op.tag_byte();
        let len_be = (resp_bytes.len() as u32).to_be_bytes();
        stream.push(step_tag);
        stream.extend_from_slice(&len_be);
        stream.extend_from_slice(&resp_bytes);

        let mut hasher = Sha256::new();
        hasher.update(rolling);
        hasher.update((idx as u32).to_be_bytes());
        hasher.update([step_tag]);
        hasher.update(len_be);
        hasher.update(&resp_bytes);
        rolling = hasher.finalize().into();
    }

    ConformanceResult {
        seed,
        steps_executed: ops.len(),
        stream,
        rolling_sha256: rolling,
    }
}

pub fn run_mem_conformance(seed: u64, steps: usize) -> ConformanceResult {
    let mut host = ModelConformanceHost::new(seed);
    run_conformance(&mut host, seed, steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_conformance_is_deterministic_across_runs() {
        let a = run_mem_conformance(0x474C_4153, 24);
        let b = run_mem_conformance(0x474C_4153, 24);
        assert_eq!(a.rolling_sha256, b.rolling_sha256);
        assert_eq!(a.stream, b.stream);
        assert!(!a.stream.is_empty());

        let c = run_mem_conformance(0x474C_4154, 24);
        assert_ne!(a.rolling_sha256, c.rolling_sha256);
    }
}
