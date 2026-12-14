use std::collections::{BTreeMap, BTreeSet};

use glass_proto::cell::{
    cell_epoch_header, derive_epoch_public_key, derive_epoch_secret, open_cell,
};
use glass_proto::digest::{
    beacon_commitment, cell_hash, device_id, leaf_hash, next_root, ordered_list_hash,
    ordered_sort_key, ordering_rule_hash, sha256_tagged, validity_rule_hash, Hash32,
};
use glass_proto::error::ProtoError;
use glass_proto::intent::Intent;
use glass_proto::types::{
    sign_statement, verify_statement, CounterMode, DeviceDescriptor, DomainTagged, EpochClose,
    EpochOpen, EpochState, Receipt, Signed, Status,
};
use glass_proto::{
    BUILD_ID, DEFAULT_MAX_EPOCH_WINDOW_MS, DEFAULT_MIN_EPOCH_WINDOW_MS, MAX_INTENTS_PER_EPOCH,
    MAX_STORED_EPOCHS, PROTOCOL_VERSION, SUITE_ID, UNMEASURED_BOOT_REPORT_HASH,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::PublicKey as X25519PublicKey;

use crate::storage::{JournalRecord, Superblock};
use crate::traits::{Clock, Entropy, MonotonicCounter, Storage, StorageError, Vault, VaultStatus};
use crate::witness::{Witness, WitnessError};

#[derive(Debug, Error)]
pub enum OrdererError {
    #[error("invalid state {0:?} for operation")]
    InvalidState(EpochState),
    #[error("storage quota full")]
    StorageFull,
    #[error("epoch capacity full (max {MAX_INTENTS_PER_EPOCH} intents)")]
    EpochFull,
    #[error("minimum epoch window not elapsed ({elapsed_ms} ms < {required_ms} ms)")]
    EpochWindowNotElapsed { elapsed_ms: u64, required_ms: u64 },
    #[error("maximum epoch window elapsed ({elapsed_ms} ms > {max_ms} ms); close epoch")]
    EpochWindowExpired { elapsed_ms: u64, max_ms: u64 },
    /// Uniform opaque rejection on `submit_cell` so host learns no plaintext/replay oracle facts.
    #[error("cell rejected")]
    CellRejected,
    #[error("receipt not found")]
    ReceiptNotFound,
    #[error("operation permitted only in DevelopmentSimulated mode")]
    NotAllowedInProduction,
    #[error("unknown epoch {0}")]
    UnknownEpoch(u64),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("witness error: {0}")]
    Witness(#[from] WitnessError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedEntry {
    pub sequence: u64,
    pub final_position: u64,
    pub tx_id: Hash32,
    pub cell_hash: Hash32,
    pub intent_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedEpoch {
    pub open: Signed<EpochOpen>,
    pub accepted: Vec<AcceptedEntry>,
    pub receipts: Vec<Signed<Receipt>>,
    pub close: Signed<EpochClose>,
}

#[derive(Debug, Clone, Copy)]
pub struct OrdererConfig {
    pub build_id: Hash32,
    pub boot_report_hash: Hash32,
    pub min_epoch_window_ms: u64,
    pub max_epoch_window_ms: u64,
}

impl OrdererConfig {
    /// Default configuration binding the reproducible compile-time `BUILD_ID` and
    /// explicit all-zero `UNMEASURED_BOOT_REPORT_HASH` (`B3`).
    pub fn for_current_build() -> Self {
        Self {
            build_id: BUILD_ID,
            boot_report_hash: UNMEASURED_BOOT_REPORT_HASH,
            min_epoch_window_ms: DEFAULT_MIN_EPOCH_WINDOW_MS,
            max_epoch_window_ms: DEFAULT_MAX_EPOCH_WINDOW_MS,
        }
    }

    pub fn new(build_id: Hash32, boot_report_hash: Hash32) -> Self {
        Self {
            build_id,
            boot_report_hash,
            min_epoch_window_ms: DEFAULT_MIN_EPOCH_WINDOW_MS,
            max_epoch_window_ms: DEFAULT_MAX_EPOCH_WINDOW_MS,
        }
    }
}

pub struct Orderer<S: Storage, V: Vault, C: MonotonicCounter, K: Clock, R: Entropy> {
    storage: S,
    vault: V,
    counter: C,
    clock: K,
    entropy: R,
    config: OrdererConfig,
    epoch: u64,
    state: EpochState,
    rollback_detected: bool,
    sb_generation: u64,
    previous_close_hash: Hash32,
    opening_counter_value: u64,
    opened_at_ms: u64,
    /// Logical uptime baseline for the current boot (F4): restarted on recovery.
    window_baseline_ms: u64,
    accumulated_open_ms: u64,
    epoch_beacon: Hash32,
    transcript_root: Hash32,
    accepted: Vec<AcceptedEntry>,
    receipts_by_tx_id: BTreeMap<Hash32, Signed<Receipt>>,
    all_receipts: BTreeMap<Hash32, Signed<Receipt>>,
    used_nonces: BTreeSet<([u8; 32], u64)>,
    witness: Option<Box<dyn Witness + Send>>,
}

impl<S: Storage, V: Vault, C: MonotonicCounter, K: Clock, R: Entropy> Orderer<S, V, C, K, R> {
    pub fn new(
        storage: S,
        vault: V,
        counter: C,
        clock: K,
        entropy: R,
        config: OrdererConfig,
    ) -> Result<Self, OrdererError> {
        let vault_status = vault.status()?;
        let pre_scan = storage.scan_journal()?;
        let has_prov_record = pre_scan
            .records
            .iter()
            .any(|r| matches!(r, JournalRecord::DeviceProvisioned { .. }));

        let (initial_state, vault_rollback) = match vault_status {
            VaultStatus::Provisioned => (EpochState::Idle, false),
            VaultStatus::Unprovisioned | VaultStatus::Incomplete => {
                if has_prov_record {
                    (EpochState::SafeReadOnly, true)
                } else {
                    (EpochState::Uninitialized, false)
                }
            }
            VaultStatus::Corrupt => (EpochState::SafeReadOnly, true),
        };
        let now = clock.now_ms();
        let mut ord = Self {
            storage,
            vault,
            counter,
            clock,
            entropy,
            config,
            epoch: 0,
            state: initial_state,
            rollback_detected: vault_rollback,
            sb_generation: 0,
            previous_close_hash: [0u8; 32],
            opening_counter_value: 0,
            opened_at_ms: 0,
            window_baseline_ms: now,
            accumulated_open_ms: 0,
            epoch_beacon: [0u8; 32],
            transcript_root: [0u8; 32],
            accepted: Vec::new(),
            receipts_by_tx_id: BTreeMap::new(),
            all_receipts: BTreeMap::new(),
            used_nonces: BTreeSet::new(),
            witness: None,
        };
        if initial_state != EpochState::Uninitialized {
            ord.recover()?;
        }
        Ok(ord)
    }

    /// Construct a fail-closed `SafeReadOnly` Orderer when boot-time storage open/recovery fails,
    /// so `ordererd` stays responsive (`Ping` / `ChallengeStatus`) instead of panicking PID 8.
    pub fn new_safe_read_only_fallback(
        storage: S,
        vault: V,
        counter: C,
        clock: K,
        entropy: R,
        config: OrdererConfig,
    ) -> Self {
        let now = clock.now_ms();
        Self {
            storage,
            vault,
            counter,
            clock,
            entropy,
            config,
            epoch: 0,
            state: EpochState::SafeReadOnly,
            rollback_detected: true,
            sb_generation: 0,
            previous_close_hash: [0u8; 32],
            opening_counter_value: 0,
            opened_at_ms: 0,
            window_baseline_ms: now,
            accumulated_open_ms: 0,
            epoch_beacon: [0u8; 32],
            transcript_root: [0u8; 32],
            accepted: Vec::new(),
            receipts_by_tx_id: BTreeMap::new(),
            all_receipts: BTreeMap::new(),
            used_nonces: BTreeSet::new(),
            witness: None,
        }
    }

    pub fn with_witness(mut self, witness: Box<dyn Witness + Send>) -> Self {
        self.witness = Some(witness);
        self
    }

    pub fn set_witness(&mut self, witness: Option<Box<dyn Witness + Send>>) {
        self.witness = witness;
    }

    fn elapsed_open_ms(&self) -> u64 {
        self.accumulated_open_ms
            .saturating_add(self.clock.now_ms().saturating_sub(self.window_baseline_ms))
    }

    pub fn state(&self) -> EpochState {
        self.state
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn rollback_detected(&self) -> bool {
        self.rollback_detected
    }

    pub fn descriptor(&self) -> Result<DeviceDescriptor, OrdererError> {
        let (sk, ek) = (
            self.vault
                .signing_key()
                .ok_or(OrdererError::InvalidState(self.state))?,
            self.vault
                .encryption_key()
                .ok_or(OrdererError::InvalidState(self.state))?,
        );
        let sk_pub = sk.verifying_key().to_bytes();
        let ek_pub = X25519PublicKey::from(ek).to_bytes();
        Ok(DeviceDescriptor {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            device_id: device_id(&sk_pub, &ek_pub, SUITE_ID),
            signing_public_key: sk_pub,
            encryption_public_key: ek_pub,
            validity_rule_hash: validity_rule_hash(),
            ordering_rule_hash: ordering_rule_hash(),
            build_id: self.config.build_id,
        })
    }

    /// Explicitly provision a blank vault from device entropy and journal the event.
    pub fn provision(&mut self) -> Result<DeviceDescriptor, OrdererError> {
        if self.state != EpochState::Uninitialized {
            return Err(OrdererError::InvalidState(self.state));
        }
        let mut s_seed = [0u8; 32];
        let mut e_seed = [0u8; 32];
        self.entropy.fill_random(&mut s_seed)?;
        self.entropy.fill_random(&mut e_seed)?;
        self.vault.provision(s_seed, e_seed)?;
        let prev_state = self.state;
        self.state = EpochState::Idle;
        let desc = self.descriptor()?;
        let counter_val = self.counter.read()?;
        let prev_sb_gen = self.sb_generation;
        if let Err(e) = (|| -> Result<(), OrdererError> {
            self.storage
                .append_record(&JournalRecord::DeviceProvisioned {
                    device_id: desc.device_id,
                    counter_value: counter_val,
                })?;
            self.persist_superblock(EpochState::Idle, counter_val)?;
            self.storage.sync()?;
            Ok(())
        })() {
            self.sb_generation = prev_sb_gen;
            self.state = prev_state;
            self.storage.rollback_pending();
            return Err(e);
        }
        Ok(desc)
    }

    pub fn recover(&mut self) -> Result<(), OrdererError> {
        let sb0 = self.storage.read_superblock(0)?;
        let sb1 = self.storage.read_superblock(1)?;
        let latest_opt = match (sb0, sb1) {
            (None, None) => None,
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (Some(a), Some(b)) => Some(if a.generation >= b.generation { a } else { b }),
        };

        let scan = self.storage.scan_journal()?;
        // Populate read-only receipt cache across all epochs before checking anchors.
        self.all_receipts.clear();
        for rec in &scan.records {
            if let JournalRecord::IntentAccepted { tx_id, receipt, .. } = rec {
                self.all_receipts.insert(*tx_id, receipt.clone());
            }
        }

        if let Some(ref latest) = latest_opt {
            self.sb_generation = latest.generation;
            self.epoch = latest.epoch;
            self.previous_close_hash = latest.previous_close_hash;
            if latest.rollback_detected {
                self.rollback_detected = true;
            }
            // F2: Verify hash AT journal_head_count, not scan.last_hash!
            // Extra valid records beyond journal_head_count (crash before superblock write) are kept.
            if scan.valid_count < latest.journal_head_count
                || scan.hash_at(latest.journal_head_count) != Some(latest.last_record_hash)
            {
                self.rollback_detected = true;
                self.state = EpochState::SafeReadOnly;
                return Ok(());
            }
        } else if scan.records.is_empty() {
            if self.rollback_detected {
                self.state = EpochState::SafeReadOnly;
            }
            return Ok(());
        }

        // Derive epoch and state from journal tail (superblock is an anchor only, F2).
        let mut tail_epoch = latest_opt.as_ref().map(|s| s.epoch).unwrap_or(0);
        let mut tail_state = latest_opt.as_ref().map(|s| s.state).unwrap_or(self.state);
        let mut tail_prev_close = [0u8; 32];
        for rec in &scan.records {
            match rec {
                JournalRecord::DeviceProvisioned { .. } => {
                    tail_epoch = 0;
                    tail_state = EpochState::Idle;
                }
                JournalRecord::EpochOpened { epoch, .. } => {
                    tail_epoch = *epoch;
                    tail_state = EpochState::Open;
                }
                JournalRecord::IntentAccepted { epoch, .. } => {
                    tail_epoch = *epoch;
                    tail_state = EpochState::Open;
                }
                JournalRecord::SealingStarted { epoch } => {
                    tail_epoch = *epoch;
                    tail_state = EpochState::Sealing;
                }
                JournalRecord::EpochClosed {
                    epoch, close_hash, ..
                } => {
                    tail_epoch = *epoch;
                    tail_state = EpochState::Closed;
                    tail_prev_close = *close_hash;
                }
            }
        }

        let closed_epochs = scan
            .records
            .iter()
            .filter(|r| matches!(r, JournalRecord::EpochClosed { .. }))
            .count() as u64;
        let first_open_base = scan.records.iter().find_map(|r| match r {
            JournalRecord::EpochOpened { open, .. } => Some(open.body.opening_counter_value),
            _ => None,
        });
        let dev_base = scan.records.iter().find_map(|r| match r {
            JournalRecord::DeviceProvisioned { counter_value, .. } => Some(*counter_value),
            _ => None,
        });

        let hw_counter = self.counter.read()?;
        if let Some(ref latest) = latest_opt {
            if hw_counter < latest.counter_anchor {
                self.rollback_detected = true;
                self.state = EpochState::SafeReadOnly;
                return Ok(());
            }
            if latest.counter_mode == CounterMode::Strict && hw_counter > latest.counter_anchor + 1
            {
                self.rollback_detected = true;
                self.state = EpochState::SafeReadOnly;
                return Ok(());
            }
        }
        // F3: Relative counter check anchored at first EpochOpened.opening_counter_value.
        if self.counter.mode() == CounterMode::Epoch {
            let counter_ok = if let Some(base) = first_open_base {
                if tail_state == EpochState::Sealing {
                    hw_counter == base + closed_epochs || hw_counter == base + closed_epochs + 1
                } else {
                    hw_counter == base + closed_epochs
                }
            } else if let Some(base) = dev_base {
                hw_counter >= base
            } else {
                true
            };
            if !counter_ok {
                self.rollback_detected = true;
                self.state = EpochState::SafeReadOnly;
                return Ok(());
            }
        }

        if self.rollback_detected {
            self.state = EpochState::SafeReadOnly;
            return Ok(());
        }

        // Flaw #3: Authenticate every stored statement (Open, Receipt, Close), user signature,
        // tx_id, transcript root, and close_hash chaining — even if the raw journal hash chain
        // was recomputed by an attacker holding slot write access.
        if !self.verify_authenticated_journal(&scan.records) {
            self.rollback_detected = true;
            self.state = EpochState::SafeReadOnly;
            return Ok(());
        }

        self.epoch = tail_epoch;
        self.previous_close_hash = tail_prev_close;
        // B8 + F4: Restore persisted accumulated open duration from Superblock and anchor
        // the new boot's clock baseline so reboot loops cannot reset or extend max_window_ms.
        self.window_baseline_ms = self.clock.now_ms();
        self.accumulated_open_ms = latest_opt
            .as_ref()
            .map(|s| s.accumulated_open_ms)
            .unwrap_or(0);

        self.replay_epoch(tail_epoch, tail_state, &scan.records)?;
        if self.state == EpochState::Open {
            if let Some(w) = self.witness.as_mut() {
                w.resync(self.epoch, &self.accepted)?;
            }
        }
        if self.state == EpochState::Sealing {
            let _ = self.finish_close()?;
        }
        Ok(())
    }

    fn verify_authenticated_journal(&self, records: &[JournalRecord]) -> bool {
        let Some(sk) = self.vault.signing_key() else {
            return records.is_empty();
        };
        let Ok(desc) = self.descriptor() else {
            return false;
        };
        let vk = sk.verifying_key();
        let mut expected_ep = 0u64;
        let mut ep_open = false;
        let mut ep_closed = false;
        let mut running_prev_close = [0u8; 32];
        let mut cur_root = [0u8; 32];
        let mut next_seq = 1u64;
        let mut epoch_beacon = [0u8; 32];
        let mut epoch_open_commit = [0u8; 32];
        let mut epoch_tx_ids: Vec<Hash32> = Vec::new();

        for rec in records {
            match rec {
                JournalRecord::DeviceProvisioned { device_id, .. } => {
                    if *device_id != desc.device_id {
                        return false;
                    }
                }
                JournalRecord::EpochOpened {
                    epoch,
                    beacon,
                    open,
                } => {
                    if (expected_ep > 0 && !ep_closed) || *epoch != expected_ep + 1 {
                        return false;
                    }
                    if open.body.epoch != *epoch
                        || open.body.device_id != desc.device_id
                        || open.body.previous_close_hash != running_prev_close
                        || beacon_commitment(beacon) != open.body.beacon_commitment
                        || verify_statement(open, &vk).is_err()
                    {
                        return false;
                    }
                    expected_ep = *epoch;
                    ep_open = true;
                    ep_closed = false;
                    cur_root = [0u8; 32];
                    next_seq = 1;
                    epoch_beacon = *beacon;
                    epoch_open_commit = open.body.beacon_commitment;
                    epoch_tx_ids.clear();
                }
                JournalRecord::IntentAccepted {
                    epoch,
                    sequence,
                    tx_id,
                    cell_hash,
                    intent_bytes,
                    transcript_root,
                    counter_value,
                    receipt,
                } => {
                    if !ep_open || ep_closed || *epoch != expected_ep || *sequence != next_seq {
                        return false;
                    }
                    let Ok(intent) = Intent::from_bytes(intent_bytes) else {
                        return false;
                    };
                    if intent.epoch != *epoch
                        || intent.verify_signature().is_err()
                        || intent.tx_id() != *tx_id
                    {
                        return false;
                    }
                    let leaf = leaf_hash(*epoch, *sequence, tx_id, cell_hash);
                    cur_root = next_root(&cur_root, &leaf);
                    if *transcript_root != cur_root {
                        return false;
                    }
                    let rb = &receipt.body;
                    if rb.protocol_version != PROTOCOL_VERSION
                        || rb.suite_id != SUITE_ID
                        || rb.device_id != desc.device_id
                        || rb.epoch != *epoch
                        || rb.sequence != *sequence
                        || rb.tx_id != *tx_id
                        || rb.cell_hash != *cell_hash
                        || rb.accepted_count != *sequence
                        || rb.transcript_root != cur_root
                        || rb.counter_value != *counter_value
                        || rb.validity_rule_hash != desc.validity_rule_hash
                        || rb.ordering_rule_hash != desc.ordering_rule_hash
                        || verify_statement(receipt, &vk).is_err()
                    {
                        return false;
                    }
                    epoch_tx_ids.push(*tx_id);
                    next_seq += 1;
                }
                JournalRecord::SealingStarted { epoch } => {
                    if !ep_open || ep_closed || *epoch != expected_ep {
                        return false;
                    }
                }
                JournalRecord::EpochClosed {
                    epoch,
                    close_hash,
                    close,
                } => {
                    if !ep_open || ep_closed || *epoch != expected_ep {
                        return false;
                    }
                    let cb = &close.body;
                    let mut sorted_ids = epoch_tx_ids.clone();
                    sorted_ids.sort_by(|a, b| {
                        ordered_sort_key(&epoch_beacon, a)
                            .cmp(&ordered_sort_key(&epoch_beacon, b))
                            .then_with(|| a.cmp(b))
                    });
                    let expected_list_hash = ordered_list_hash(&sorted_ids);
                    if cb.device_id != desc.device_id
                        || cb.epoch != *epoch
                        || cb.previous_close_hash != running_prev_close
                        || cb.beacon != epoch_beacon
                        || beacon_commitment(&cb.beacon) != epoch_open_commit
                        || cb.final_transcript_root != cur_root
                        || cb.ordered_list_hash != expected_list_hash
                        || cb.accepted_count != next_seq - 1
                        || verify_statement(close, &vk).is_err()
                    {
                        return false;
                    }
                    let exp_hash = sha256_tagged(b"GO-CLOSE-HASH-v2", &[&cb.to_signing_bytes()]);
                    if exp_hash != *close_hash {
                        return false;
                    }
                    running_prev_close = *close_hash;
                    ep_closed = true;
                }
            }
        }
        true
    }

    fn replay_epoch(
        &mut self,
        epoch: u64,
        target_state: EpochState,
        all_records: &[JournalRecord],
    ) -> Result<(), OrdererError> {
        self.accepted.clear();
        self.receipts_by_tx_id.clear();
        self.used_nonces.clear();
        self.transcript_root = [0u8; 32];
        self.state = target_state;

        for rec in all_records {
            if rec.epoch() != Some(epoch) {
                continue;
            }
            match rec {
                JournalRecord::DeviceProvisioned { .. } => {}
                JournalRecord::EpochOpened { beacon, open, .. } => {
                    self.epoch_beacon = *beacon;
                    self.opening_counter_value = open.body.opening_counter_value;
                    self.opened_at_ms = open.body.opened_at_ms;
                    self.previous_close_hash = open.body.previous_close_hash;
                }
                JournalRecord::IntentAccepted {
                    sequence,
                    tx_id,
                    cell_hash,
                    intent_bytes,
                    receipt,
                    ..
                } => {
                    let expected_seq = self.accepted.len() as u64 + 1;
                    if *sequence != expected_seq {
                        self.rollback_detected = true;
                        self.state = EpochState::SafeReadOnly;
                        return Ok(());
                    }
                    let intent = Intent::from_bytes(intent_bytes)?;
                    let leaf = leaf_hash(epoch, *sequence, tx_id, cell_hash);
                    self.transcript_root = next_root(&self.transcript_root, &leaf);
                    self.used_nonces
                        .insert((intent.sender_public_key, intent.sender_nonce));
                    self.receipts_by_tx_id.insert(*tx_id, receipt.clone());
                    self.accepted.push(AcceptedEntry {
                        sequence: *sequence,
                        final_position: *sequence,
                        tx_id: *tx_id,
                        cell_hash: *cell_hash,
                        intent_bytes: intent_bytes.clone(),
                    });
                }
                JournalRecord::SealingStarted { .. } => {
                    self.state = EpochState::Sealing;
                }
                JournalRecord::EpochClosed { close_hash, .. } => {
                    self.previous_close_hash = *close_hash;
                    self.state = EpochState::Closed;
                }
            }
        }
        Ok(())
    }

    fn persist_superblock(
        &mut self,
        state: EpochState,
        counter_anchor: u64,
    ) -> Result<(), StorageError> {
        self.sb_generation += 1;
        let slot = (self.sb_generation as usize) % 2;
        let acc_ms = if state == EpochState::Open {
            self.elapsed_open_ms()
        } else {
            0
        };
        let sb = Superblock {
            format_version: PROTOCOL_VERSION,
            generation: self.sb_generation,
            epoch: self.epoch,
            state,
            rollback_detected: self.rollback_detected,
            counter_anchor,
            counter_mode: self.counter.mode(),
            journal_head_count: 0, // filled atomically by Storage::write_superblock
            last_record_hash: [0u8; 32],
            previous_close_hash: self.previous_close_hash,
            accumulated_open_ms: acc_ms,
        };
        self.storage.write_superblock(slot, &sb)
    }

    pub fn open_epoch(&mut self) -> Result<Signed<EpochOpen>, OrdererError> {
        if !matches!(self.state, EpochState::Idle | EpochState::Closed) {
            return Err(OrdererError::InvalidState(self.state));
        }
        if self.epoch as usize >= MAX_STORED_EPOCHS {
            self.state = EpochState::Full;
            return Err(OrdererError::StorageFull);
        }

        let new_epoch = self.epoch + 1;
        let counter_val = self.counter.read()?;
        let desc = self.descriptor()?;
        let opened_at_ms = self.clock.now_ms();

        let mut beacon = [0u8; 32];
        self.entropy.fill_random(&mut beacon)?;
        let commit = beacon_commitment(&beacon);

        let static_ek = self
            .vault
            .encryption_key()
            .ok_or(OrdererError::InvalidState(self.state))?;
        let epoch_ek_pub = derive_epoch_public_key(static_ek, new_epoch);

        let body = EpochOpen {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            device_id: desc.device_id,
            epoch: new_epoch,
            previous_close_hash: self.previous_close_hash,
            opening_counter_value: counter_val,
            counter_mode: self.counter.mode(),
            opened_at_ms,
            min_window_ms: self.config.min_epoch_window_ms,
            max_window_ms: self.config.max_epoch_window_ms,
            beacon_commitment: commit,
            validity_rule_hash: desc.validity_rule_hash,
            ordering_rule_hash: desc.ordering_rule_hash,
            build_id: self.config.build_id,
            boot_report_hash: self.config.boot_report_hash,
            encryption_epoch_public_key: epoch_ek_pub,
        };
        let sk = self
            .vault
            .signing_key()
            .ok_or(OrdererError::InvalidState(self.state))?;
        let signed = sign_statement(body, sk)?;

        let rec = JournalRecord::EpochOpened {
            epoch: new_epoch,
            beacon,
            open: signed.clone(),
        };
        let needed = self.storage.record_units(&rec)? + self.storage.close_reserve_units();
        if self.storage.remaining_units()? < needed {
            self.state = EpochState::Full;
            return Err(OrdererError::StorageFull);
        }
        if let Some(w) = self.witness.as_mut() {
            w.on_open(new_epoch)?;
        }

        let prev_epoch = self.epoch;
        let prev_sb_gen = self.sb_generation;
        let prev_base = self.window_baseline_ms;
        let prev_acc = self.accumulated_open_ms;
        self.epoch = new_epoch;
        self.window_baseline_ms = opened_at_ms;
        self.accumulated_open_ms = 0;
        let sync_res = (|| -> Result<(), OrdererError> {
            self.storage.append_record(&rec)?;
            self.persist_superblock(EpochState::Open, counter_val)?;
            self.storage.sync()?;
            Ok(())
        })();
        if let Err(e) = sync_res {
            self.epoch = prev_epoch;
            self.sb_generation = prev_sb_gen;
            self.window_baseline_ms = prev_base;
            self.accumulated_open_ms = prev_acc;
            self.storage.rollback_pending();
            return Err(e);
        }
        self.opening_counter_value = counter_val;
        self.opened_at_ms = opened_at_ms;
        self.epoch_beacon = beacon;
        self.transcript_root = [0u8; 32];
        self.accepted.clear();
        self.receipts_by_tx_id.clear();
        self.used_nonces.clear();
        self.state = EpochState::Open;
        Ok(signed)
    }

    /// Read-only receipt lookup by `tx_id` across all recovered/accepted epochs (F10).
    pub fn get_receipt(&self, tx_id: &Hash32) -> Result<Signed<Receipt>, OrdererError> {
        self.all_receipts
            .get(tx_id)
            .cloned()
            .ok_or(OrdererError::ReceiptNotFound)
    }

    pub fn submit_cell(&mut self, cell: &[u8]) -> Result<Signed<Receipt>, OrdererError> {
        if matches!(
            self.state,
            EpochState::Uninitialized | EpochState::SafeReadOnly | EpochState::Idle
        ) {
            return Err(OrdererError::InvalidState(self.state));
        }

        let static_ek = self
            .vault
            .encryption_key()
            .ok_or(OrdererError::InvalidState(self.state))?;

        // F10: decrypt(epoch-derived key) -> verify -> tx_id -> dedup BEFORE capacity/state/window checks,
        // while keeping uniform opaque CellRejected on malformed/forged cells (D13, Flaw #12).
        let hdr_epoch_pre = cell_epoch_header(cell).map_err(|_| OrdererError::CellRejected)?;
        let epoch_sk = derive_epoch_secret(static_ek, hdr_epoch_pre);
        let (hdr_epoch, pt) = open_cell(&epoch_sk, cell).map_err(|_| OrdererError::CellRejected)?;
        let intent = Intent::from_bytes(&pt).map_err(|_| OrdererError::CellRejected)?;
        if hdr_epoch != intent.epoch {
            return Err(OrdererError::CellRejected);
        }
        intent
            .verify_signature()
            .map_err(|_| OrdererError::CellRejected)?;

        let tx_id = intent.tx_id();
        if let Some(existing) = self.all_receipts.get(&tx_id) {
            return Ok(existing.clone());
        }

        if self.state != EpochState::Open {
            return Err(OrdererError::InvalidState(self.state));
        }
        if intent.epoch != self.epoch {
            return Err(OrdererError::CellRejected);
        }
        let elapsed = self.elapsed_open_ms();
        if elapsed > self.config.max_epoch_window_ms {
            return Err(OrdererError::EpochWindowExpired {
                elapsed_ms: elapsed,
                max_ms: self.config.max_epoch_window_ms,
            });
        }
        if self.accepted.len() >= MAX_INTENTS_PER_EPOCH {
            return Err(OrdererError::EpochFull);
        }
        if self
            .used_nonces
            .contains(&(intent.sender_public_key, intent.sender_nonce))
        {
            return Err(OrdererError::CellRejected);
        }

        let seq = self.accepted.len() as u64 + 1;
        let c_hash = cell_hash(cell);
        let leaf = leaf_hash(self.epoch, seq, &tx_id, &c_hash);
        let new_root = next_root(&self.transcript_root, &leaf);

        // Pre-check remaining journal space including CLOSE reserve BEFORE mutating counter!
        let desc = self.descriptor()?;
        let intent_bytes = intent.to_bytes().to_vec();
        let est_counter = if self.counter.mode() == CounterMode::Strict {
            self.counter.read()? + 1
        } else {
            self.counter.read()?
        };
        let dummy_receipt = sign_statement(
            Receipt {
                protocol_version: PROTOCOL_VERSION,
                suite_id: SUITE_ID,
                device_id: desc.device_id,
                epoch: self.epoch,
                sequence: seq,
                tx_id,
                cell_hash: c_hash,
                accepted_count: seq,
                transcript_root: new_root,
                counter_value: est_counter,
                counter_mode: self.counter.mode(),
                validity_rule_hash: desc.validity_rule_hash,
                ordering_rule_hash: desc.ordering_rule_hash,
                build_id: self.config.build_id,
            },
            self.vault
                .signing_key()
                .ok_or(OrdererError::InvalidState(self.state))?,
        )?;
        let candidate_rec = JournalRecord::IntentAccepted {
            epoch: self.epoch,
            sequence: seq,
            tx_id,
            cell_hash: c_hash,
            intent_bytes: intent_bytes.clone(),
            transcript_root: new_root,
            counter_value: est_counter,
            receipt: dummy_receipt.clone(),
        };
        let rec_units = self.storage.record_units(&candidate_rec)?;
        if self.storage.remaining_units()? < rec_units + self.storage.close_reserve_units() {
            return Err(OrdererError::StorageFull);
        }
        if let Some(w) = self.witness.as_mut() {
            w.on_accept(
                self.epoch,
                seq,
                seq,
                &tx_id,
                &dummy_receipt.body.encode_fixed(),
            )?;
        }

        let counter_val = if self.counter.mode() == CounterMode::Strict {
            self.counter.increment()?
        } else {
            self.counter.read()?
        };
        let signed_receipt = if counter_val == est_counter {
            dummy_receipt
        } else {
            sign_statement(
                Receipt {
                    protocol_version: PROTOCOL_VERSION,
                    suite_id: SUITE_ID,
                    device_id: desc.device_id,
                    epoch: self.epoch,
                    sequence: seq,
                    tx_id,
                    cell_hash: c_hash,
                    accepted_count: seq,
                    transcript_root: new_root,
                    counter_value: counter_val,
                    counter_mode: self.counter.mode(),
                    validity_rule_hash: desc.validity_rule_hash,
                    ordering_rule_hash: desc.ordering_rule_hash,
                    build_id: self.config.build_id,
                },
                self.vault
                    .signing_key()
                    .ok_or(OrdererError::InvalidState(self.state))?,
            )?
        };

        let rec = JournalRecord::IntentAccepted {
            epoch: self.epoch,
            sequence: seq,
            tx_id,
            cell_hash: c_hash,
            intent_bytes: intent_bytes.clone(),
            transcript_root: new_root,
            counter_value: counter_val,
            receipt: signed_receipt.clone(),
        };
        let prev_sb_gen = self.sb_generation;
        if let Err(e) = (|| -> Result<(), OrdererError> {
            self.storage.append_record(&rec)?;
            self.persist_superblock(EpochState::Open, counter_val)?;
            self.storage.sync()?;
            Ok(())
        })() {
            self.sb_generation = prev_sb_gen;
            self.storage.rollback_pending();
            return Err(e);
        }

        self.transcript_root = new_root;
        self.used_nonces
            .insert((intent.sender_public_key, intent.sender_nonce));
        self.receipts_by_tx_id.insert(tx_id, signed_receipt.clone());
        self.all_receipts.insert(tx_id, signed_receipt.clone());
        self.accepted.push(AcceptedEntry {
            sequence: seq,
            final_position: seq,
            tx_id,
            cell_hash: c_hash,
            intent_bytes,
        });

        Ok(signed_receipt)
    }

    pub fn close_epoch(&mut self) -> Result<Signed<EpochClose>, OrdererError> {
        if self.state != EpochState::Open && self.state != EpochState::Sealing {
            return Err(OrdererError::InvalidState(self.state));
        }
        if self.state == EpochState::Open {
            let elapsed_ms = self.elapsed_open_ms();
            if elapsed_ms < self.config.min_epoch_window_ms {
                return Err(OrdererError::EpochWindowNotElapsed {
                    elapsed_ms,
                    required_ms: self.config.min_epoch_window_ms,
                });
            }
        }
        let prev_sb_gen = self.sb_generation;
        let prev_state = self.state;
        let cur_counter = self.counter.read()?;
        if let Err(e) = (|| -> Result<(), OrdererError> {
            self.storage
                .append_record(&JournalRecord::SealingStarted { epoch: self.epoch })?;
            self.persist_superblock(EpochState::Sealing, cur_counter)?;
            self.storage.sync()?;
            Ok(())
        })() {
            self.sb_generation = prev_sb_gen;
            self.state = prev_state;
            self.storage.rollback_pending();
            return Err(e);
        }
        self.state = EpochState::Sealing;
        self.finish_close()
    }

    fn compute_beacon_order(beacon: &Hash32, entries: &[AcceptedEntry]) -> Vec<AcceptedEntry> {
        let mut sorted = entries.to_vec();
        sorted.sort_by(|a, b| {
            let ka = ordered_sort_key(beacon, &a.tx_id);
            let kb = ordered_sort_key(beacon, &b.tx_id);
            ka.cmp(&kb).then_with(|| a.tx_id.cmp(&b.tx_id))
        });
        for (idx, item) in sorted.iter_mut().enumerate() {
            item.final_position = idx as u64 + 1;
        }
        sorted
    }

    fn finish_close(&mut self) -> Result<Signed<EpochClose>, OrdererError> {
        // Recompute transcript root in acceptance sequence 1..=N.
        let mut recomputed_root = [0u8; 32];
        for (idx, entry) in self.accepted.iter().enumerate() {
            debug_assert_eq!(entry.sequence, idx as u64 + 1);
            let leaf = leaf_hash(self.epoch, entry.sequence, &entry.tx_id, &entry.cell_hash);
            recomputed_root = next_root(&recomputed_root, &leaf);
        }

        // Compute deterministic committed-beacon final order (D2).
        let final_ordered = Self::compute_beacon_order(&self.epoch_beacon, &self.accepted);
        let ordered_tx_ids: Vec<Hash32> = final_ordered.iter().map(|e| e.tx_id).collect();
        let list_hash = ordered_list_hash(&ordered_tx_ids);

        if let Some(w) = self.witness.as_mut() {
            w.verify_close(self.epoch, &self.accepted)?;
        }

        let closing_counter = if self.counter.mode() == CounterMode::Epoch {
            let cur = self.counter.read()?;
            if cur <= self.opening_counter_value {
                self.counter.increment()?
            } else {
                cur
            }
        } else {
            self.counter.read()?
        };

        let desc = self.descriptor()?;
        let closed_at_ms = self.opened_at_ms.saturating_add(self.elapsed_open_ms());
        let close_body = EpochClose {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            device_id: desc.device_id,
            epoch: self.epoch,
            previous_close_hash: self.previous_close_hash,
            opening_counter_value: self.opening_counter_value,
            closing_counter_value: closing_counter,
            counter_mode: self.counter.mode(),
            closed_at_ms,
            beacon: self.epoch_beacon,
            accepted_count: self.accepted.len() as u64,
            final_transcript_root: recomputed_root,
            ordered_list_hash: list_hash,
            validity_rule_hash: desc.validity_rule_hash,
            ordering_rule_hash: desc.ordering_rule_hash,
            build_id: self.config.build_id,
        };
        let sk = self
            .vault
            .signing_key()
            .ok_or(OrdererError::InvalidState(self.state))?;
        let signed_close = sign_statement(close_body, sk)?;
        let close_bytes = signed_close.body.to_signing_bytes();
        let close_hash = sha256_tagged(b"GO-CLOSE-HASH-v2", &[&close_bytes]);

        // I7: Persist close record and sync BEFORE releasing signature.
        let prev_sb_gen = self.sb_generation;
        if let Err(e) = (|| -> Result<(), OrdererError> {
            self.storage.append_record(&JournalRecord::EpochClosed {
                epoch: self.epoch,
                close_hash,
                close: signed_close.clone(),
            })?;
            self.persist_superblock(EpochState::Closed, closing_counter)?;
            self.storage.sync()?;
            Ok(())
        })() {
            self.sb_generation = prev_sb_gen;
            self.storage.rollback_pending();
            return Err(e);
        }

        self.previous_close_hash = close_hash;
        self.state = EpochState::Closed;
        Ok(signed_close)
    }

    pub fn export_epoch(&self, epoch: u64) -> Result<ExportedEpoch, OrdererError> {
        let scan = self.storage.scan_journal()?;
        let records: Vec<JournalRecord> = scan
            .records
            .into_iter()
            .filter(|r| r.epoch() == Some(epoch))
            .collect();
        if records.is_empty() {
            return Err(OrdererError::UnknownEpoch(epoch));
        }
        let mut open = None;
        let mut close = None;
        let mut beacon = None;
        let mut accepted = Vec::new();
        let mut receipts = Vec::new();
        for rec in records {
            match rec {
                JournalRecord::DeviceProvisioned { .. } | JournalRecord::SealingStarted { .. } => {}
                JournalRecord::EpochOpened {
                    beacon: b, open: o, ..
                } => {
                    beacon = Some(b);
                    open = Some(o);
                }
                JournalRecord::IntentAccepted {
                    sequence,
                    tx_id,
                    cell_hash,
                    intent_bytes,
                    receipt,
                    ..
                } => {
                    accepted.push(AcceptedEntry {
                        sequence,
                        final_position: sequence,
                        tx_id,
                        cell_hash,
                        intent_bytes,
                    });
                    receipts.push(receipt);
                }
                JournalRecord::EpochClosed { close: c, .. } => close = Some(c),
            }
        }
        let close = close.ok_or(OrdererError::InvalidState(self.state))?;
        let beacon = beacon.ok_or(OrdererError::UnknownEpoch(epoch))?;
        let ordered = Self::compute_beacon_order(&beacon, &accepted);
        Ok(ExportedEpoch {
            open: open.ok_or(OrdererError::UnknownEpoch(epoch))?,
            accepted: ordered,
            receipts,
            close,
        })
    }

    pub fn remaining_intent_capacity(&self) -> u64 {
        let Ok(rem) = self.storage.remaining_units() else {
            return 0;
        };
        let reserve = self.storage.close_reserve_units();
        // Unit scale differs between slot storage (reserve = 15 or 18) and FileStorage bytes (reserve = 600).
        let (open_cost, intent_cost) = if reserve > 100 {
            (460usize, 520usize)
        } else if reserve == 18 {
            (15usize, 16usize)
        } else {
            (11usize, 16usize)
        };
        let mut usable = rem.saturating_sub(reserve);
        if !matches!(self.state, EpochState::Open | EpochState::Sealing) {
            usable = usable.saturating_sub(open_cost);
        }
        let storage_cap = usable / intent_cost;
        let epoch_cap = if self.state == EpochState::Open {
            MAX_INTENTS_PER_EPOCH.saturating_sub(self.accepted.len())
        } else {
            MAX_INTENTS_PER_EPOCH
        };
        storage_cap.min(epoch_cap) as u64
    }

    pub fn challenge_status(
        &self,
        challenge_nonce: [u8; 32],
    ) -> Result<Signed<Status>, OrdererError> {
        let desc = self.descriptor()?;
        let sk = self
            .vault
            .signing_key()
            .ok_or(OrdererError::InvalidState(self.state))?;
        let commit = if matches!(self.state, EpochState::Open | EpochState::Sealing) {
            beacon_commitment(&self.epoch_beacon)
        } else {
            [0u8; 32]
        };
        let body = Status {
            challenge_nonce,
            device_id: desc.device_id,
            epoch: self.epoch,
            state: self.state,
            rollback_detected: self.rollback_detected,
            provisioned: self.state != EpochState::Uninitialized,
            next_sequence: self.accepted.len() as u64 + 1,
            accepted_count: self.accepted.len() as u64,
            transcript_root: self.transcript_root,
            previous_close_hash: self.previous_close_hash,
            counter_value: self.counter.read()?,
            counter_mode: self.counter.mode(),
            beacon_commitment: commit,
            remaining_intent_capacity: self.remaining_intent_capacity(),
            validity_rule_hash: desc.validity_rule_hash,
            ordering_rule_hash: desc.ordering_rule_hash,
            build_id: self.config.build_id,
            boot_report_hash: self.config.boot_report_hash,
        };
        Ok(sign_statement(body, sk)?)
    }

    /// Dev-only reset of active journal/superblocks (rejected outside DevelopmentSimulated).
    pub fn dev_archive_reset(&mut self) -> Result<(), OrdererError> {
        if self.counter.mode() != CounterMode::DevelopmentSimulated {
            return Err(OrdererError::NotAllowedInProduction);
        }
        self.storage.dev_reset()?;
        self.epoch = 0;
        self.sb_generation = 0;
        self.previous_close_hash = [0u8; 32];
        self.opening_counter_value = 0;
        self.opened_at_ms = 0;
        self.epoch_beacon = [0u8; 32];
        self.transcript_root = [0u8; 32];
        self.rollback_detected = false;
        self.accepted.clear();
        self.receipts_by_tx_id.clear();
        self.all_receipts.clear();
        self.used_nonces.clear();
        self.window_baseline_ms = self.clock.now_ms();
        self.accumulated_open_ms = 0;
        self.state = match self.vault.status()? {
            VaultStatus::Provisioned => EpochState::Idle,
            VaultStatus::Unprovisioned | VaultStatus::Incomplete => EpochState::Uninitialized,
            VaultStatus::Corrupt => EpochState::SafeReadOnly,
        };
        Ok(())
    }

    #[cfg(any(test, feature = "leaky-beacon-test"))]
    pub fn debug_leak_beacon_for_negative_control(&self) -> Hash32 {
        self.epoch_beacon
    }

    #[cfg(any(test, feature = "leaky-beacon-test"))]
    pub fn into_storage_for_test(self) -> S {
        self.storage
    }
}

#[cfg(any(test, feature = "leaky-beacon-test"))]
impl<V: Vault, C: MonotonicCounter, K: Clock, R: Entropy>
    Orderer<crate::mock::MemoryStorage, V, C, K, R>
{
    pub fn storage_tear_mut_for_test(&mut self, tear: bool) {
        self.storage.tear_after_records = tear;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MemoryStorage, MemoryVault, MockClock, MockCounter, MockEntropy};
    use ed25519_dalek::SigningKey;
    use glass_proto::cell::seal_cell_with_ephemeral;
    use x25519_dalek::EphemeralSecret;

    struct DetRng(u64);
    impl rand_core::RngCore for DetRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for c in dest.chunks_mut(8) {
                let b = self.next_u64().to_le_bytes();
                c.copy_from_slice(&b[..c.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand_core::CryptoRng for DetRng {}

    #[test]
    fn vault_read_error_does_not_overwrite_identity_and_requires_explicit_provision() {
        let mut vault = MemoryVault::unprovisioned();
        vault.set_fail_status(true);
        let res = Orderer::new(
            MemoryStorage::default(),
            vault,
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(100),
            MockEntropy::from_seed([1; 32]),
            OrdererConfig::for_current_build(),
        );
        assert!(matches!(res, Err(OrdererError::Storage(_))));

        // Unprovisioned vault starts in Uninitialized and blocks open_epoch until provision()
        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::unprovisioned(),
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(100),
            MockEntropy::from_seed([2; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        assert_eq!(ord.state(), EpochState::Uninitialized);
        assert!(matches!(
            ord.open_epoch(),
            Err(OrdererError::InvalidState(EpochState::Uninitialized))
        ));
        let desc = ord.provision().unwrap();
        assert_eq!(ord.state(), EpochState::Idle);
        let st = ord.challenge_status([9; 32]).unwrap();
        assert!(st.body.provisioned);
        assert_eq!(st.body.device_id, desc.device_id);
    }

    #[test]
    fn early_close_refused_and_journal_reserves_close_slots() {
        // Capacity = EpochOpened(11) + 2 * IntentAccepted(16) + CloseReserve(15) = 58 slots
        let clock = MockClock::new(1000);
        let mut ord = Orderer::new(
            MemoryStorage::with_capacity(58),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::DevelopmentSimulated, 0),
            clock.clone(),
            MockEntropy::from_seed([3; 32]),
            OrdererConfig {
                build_id: [0xAA; 32],
                boot_report_hash: [0xBB; 32],
                min_epoch_window_ms: 500,
                max_epoch_window_ms: 100_000,
            },
        )
        .unwrap();
        let _desc = ord.descriptor().unwrap();
        let open = ord.open_epoch().unwrap();

        let usk = SigningKey::from_bytes(&[7; 32]);
        let mut cell1 = [0u8; 512];
        for i in 1..=2u64 {
            let intent = Intent::sign_new(1, i, format!("m{i}").as_bytes(), &usk).unwrap();
            let cell = seal_cell_with_ephemeral(
                1,
                &open.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(DetRng(i)),
                [i as u8; 24],
                &intent.to_bytes(),
            )
            .unwrap();
            if i == 1 {
                cell1 = cell;
            }
            ord.submit_cell(&cell).unwrap();
        }
        // F10: retry of cell1 succeeds when storage is at capacity AND after close!
        let r1_dup = ord.submit_cell(&cell1).unwrap();
        assert_eq!(r1_dup.body.sequence, 1);
        assert_eq!(ord.get_receipt(&r1_dup.body.tx_id).unwrap(), r1_dup);

        // 3rd intent exceeds capacity after close reserve
        let intent3 = Intent::sign_new(1, 3, b"m3", &usk).unwrap();
        let cell3 = seal_cell_with_ephemeral(
            1,
            &open.body.encryption_epoch_public_key,
            EphemeralSecret::random_from_rng(DetRng(3)),
            [3u8; 24],
            &intent3.to_bytes(),
        )
        .unwrap();
        assert!(matches!(
            ord.submit_cell(&cell3),
            Err(OrdererError::StorageFull)
        ));

        // Early close refused before 500ms
        assert!(matches!(
            ord.close_epoch(),
            Err(OrdererError::EpochWindowNotElapsed { .. })
        ));
        clock.advance(500);
        // Reserved slots allow close to succeed even when intent journal hit full
        let close = ord.close_epoch().unwrap();
        assert_eq!(close.body.accepted_count, 2);

        // F10: retry of cell1 AND get_receipt still succeed after Closed!
        assert_eq!(ord.submit_cell(&cell1).unwrap(), r1_dup);
        assert_eq!(ord.get_receipt(&r1_dup.body.tx_id).unwrap(), r1_dup);

        // Dev archive reset restores Idle state
        ord.dev_archive_reset().unwrap();
        assert_eq!(ord.state(), EpochState::Idle);
        assert_eq!(ord.epoch(), 0);
    }

    #[test]
    fn f3_epoch_mode_relative_counter_starting_at_5_behaves_like_0() {
        let storage = MemoryStorage::default();
        let mut vault = MemoryVault::from_seeds([0x11; 32], [0x22; 32]);
        let counter = MockCounter::new(CounterMode::Epoch, 5);
        let clock = MockClock::new(1000);
        let mut ord = Orderer::new(
            storage,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            counter.clone(),
            clock.clone(),
            MockEntropy::from_seed([4; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        let _ = &mut vault;
        ord.open_epoch().unwrap();
        clock.advance(1000);
        let close = ord.close_epoch().unwrap();
        assert_eq!(close.body.opening_counter_value, 5);
        assert_eq!(close.body.closing_counter_value, 6);

        // Extract synced storage state & reboot against hw_counter=6 starting from base=5
        let exp = ord.export_epoch(1).unwrap();
        assert_eq!(exp.close.body.closing_counter_value, 6);

        // Test with FileStorage across a clean reopen starting at OWC=5
        let dir = std::env::temp_dir().join(format!("go_f3_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cpath = dir.with_extension("ctr");
        let _ = std::fs::remove_file(&cpath);
        std::fs::write(&cpath, 5u64.to_be_bytes()).unwrap();
        {
            let fs = crate::FileStorage::open(&dir).unwrap();
            let fc = crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap();
            let mut o = Orderer::new(
                fs,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                fc,
                clock.clone(),
                MockEntropy::from_seed([5; 32]),
                OrdererConfig::for_current_build(),
            )
            .unwrap();
            o.open_epoch().unwrap();
            clock.advance(1000);
            let c1 = o.close_epoch().unwrap();
            assert_eq!(c1.body.opening_counter_value, 5);
            assert_eq!(c1.body.closing_counter_value, 6);
        }
        let fs2 = crate::FileStorage::open(&dir).unwrap();
        let fc2 = crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap();
        let mut o2 = Orderer::new(
            fs2,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            fc2,
            clock.clone(),
            MockEntropy::from_seed([5; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        assert!(!o2.rollback_detected());
        assert_eq!(o2.state(), EpochState::Closed);
        o2.open_epoch().unwrap();
        assert_eq!(o2.epoch(), 2);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&cpath);
    }

    #[test]
    fn f4_clock_reset_to_zero_on_reboot_keeps_window_safe_and_monotonic() {
        let dir = std::env::temp_dir().join(format!("go_f4_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cpath = dir.with_extension("ctr");
        let _ = std::fs::remove_file(&cpath);
        let cfg = OrdererConfig {
            build_id: [0xAA; 32],
            boot_report_hash: [0xBB; 32],
            min_epoch_window_ms: 1000,
            max_epoch_window_ms: 60_000,
        };
        {
            let fs = crate::FileStorage::open(&dir).unwrap();
            let fc = crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap();
            let mut ord = Orderer::new(
                fs,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                fc,
                MockClock::new(50_000), // uptime 50s at open
                MockEntropy::from_seed([6; 32]),
                cfg,
            )
            .unwrap();
            let open = ord.open_epoch().unwrap();
            assert_eq!(open.body.opened_at_ms, 50_000);
        }
        // Reboot with uptime reset to 0!
        let fs2 = crate::FileStorage::open(&dir).unwrap();
        let fc2 = crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap();
        let clock_reboot = MockClock::new(0);
        let mut ord2 = Orderer::new(
            fs2,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            fc2,
            clock_reboot.clone(),
            MockEntropy::from_seed([6; 32]),
            cfg,
        )
        .unwrap();
        assert_eq!(ord2.state(), EpochState::Open);
        // Immediately refused because uptime window restarted
        assert!(matches!(
            ord2.close_epoch(),
            Err(OrdererError::EpochWindowNotElapsed { .. })
        ));
        clock_reboot.advance(1000);
        let close = ord2.close_epoch().unwrap();
        // Signed closed_at_ms = opened_at_ms (50000) + logical elapsed (1000) = 51000 >= opened_at_ms + min_window_ms
        assert_eq!(close.body.closed_at_ms, 51_000);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&cpath);
    }

    #[test]
    fn f5_partial_provisioning_cut_after_slot1_or_2_allows_reprovision() {
        for cut in [1u8, 2u8] {
            let storage = MemoryStorage::default();
            let mut vault = MemoryVault::unprovisioned();
            vault.set_fail_provision_after_slots(Some(cut));
            let mut ord = Orderer::new(
                storage,
                vault,
                MockCounter::new(CounterMode::Epoch, 0),
                MockClock::new(100),
                MockEntropy::from_seed([7; 32]),
                OrdererConfig::for_current_build(),
            )
            .unwrap();
            // Simulate partial write cutting power before check slot
            assert!(ord.provision().is_err());
            assert_eq!(ord.vault.status().unwrap(), VaultStatus::Incomplete);

            // Power comes back: Incomplete + no DeviceProvisioned in journal -> Uninitialized -> retry works!
            ord.vault.set_fail_provision_after_slots(None);
            let mut ord2 = Orderer::new(
                MemoryStorage::default(),
                ord.vault,
                MockCounter::new(CounterMode::Epoch, 0),
                MockClock::new(200),
                MockEntropy::from_seed([7; 32]),
                OrdererConfig::for_current_build(),
            )
            .unwrap();
            assert_eq!(ord2.state(), EpochState::Uninitialized);
            let desc = ord2.provision().unwrap();
            assert_eq!(ord2.state(), EpochState::Idle);
            assert_ne!(desc.device_id, [0u8; 32]);
        }
    }

    #[test]
    fn f8_and_max_window_no_beacon_leak_during_open_epoch() {
        let clock = MockClock::new(1000);
        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            clock.clone(),
            MockEntropy::from_seed([8; 32]),
            OrdererConfig {
                build_id: [0xAA; 32],
                boot_report_hash: [0xBB; 32],
                min_epoch_window_ms: 500,
                max_epoch_window_ms: 2000,
            },
        )
        .unwrap();
        let desc = ord.descriptor().unwrap();
        let open = ord.open_epoch().unwrap();
        let secret_beacon = ord.debug_leak_beacon_for_negative_control();

        let usk = SigningKey::from_bytes(&[9; 32]);
        let intent = Intent::sign_new(1, 1, b"secret-check", &usk).unwrap();
        let cell = seal_cell_with_ephemeral(
            1,
            &open.body.encryption_epoch_public_key,
            EphemeralSecret::random_from_rng(DetRng(9)),
            [9u8; 24],
            &intent.to_bytes(),
        )
        .unwrap();
        let receipt = ord.submit_cell(&cell).unwrap();
        let status = ord.challenge_status([0x55; 32]).unwrap();
        assert_eq!(status.body.beacon_commitment, open.body.beacon_commitment);

        // Scan serialized outputs of descriptor, open, receipt, status for raw beacon bytes
        let mut blobs = vec![
            open.body.to_signing_bytes(),
            receipt.body.to_signing_bytes(),
            status.body.to_signing_bytes(),
        ];
        let mut b = Vec::new();
        ciborium::into_writer(&desc, &mut b).unwrap();
        blobs.push(b);
        let mut b = Vec::new();
        ciborium::into_writer(&open, &mut b).unwrap();
        blobs.push(b);
        let mut b = Vec::new();
        ciborium::into_writer(&receipt, &mut b).unwrap();
        blobs.push(b);
        let mut b = Vec::new();
        ciborium::into_writer(&status, &mut b).unwrap();
        blobs.push(b);
        for blob in blobs {
            assert!(
                !blob.windows(32).any(|w| w == secret_beacon),
                "beacon bytes leaked in open-epoch response!"
            );
        }

        // Shallow #6: advance beyond max_epoch_window_ms -> new intent rejected, retry + close still work
        clock.advance(2500);
        let intent2 = Intent::sign_new(1, 2, b"late-msg", &usk).unwrap();
        let cell2 = seal_cell_with_ephemeral(
            1,
            &open.body.encryption_epoch_public_key,
            EphemeralSecret::random_from_rng(DetRng(10)),
            [10u8; 24],
            &intent2.to_bytes(),
        )
        .unwrap();
        assert!(matches!(
            ord.submit_cell(&cell2),
            Err(OrdererError::EpochWindowExpired { .. })
        ));
        // Retry still succeeds even after max window!
        assert_eq!(ord.submit_cell(&cell).unwrap(), receipt);
        let close = ord.close_epoch().unwrap();
        assert_eq!(close.body.beacon, secret_beacon);
    }

    #[test]
    fn failed_sync_rolls_back_pending_storage_and_ram_state() {
        let st = MemoryStorage::with_capacity(60);
        let mut ord = Orderer::new(
            st,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            MockClock::new(1000),
            MockEntropy::from_seed([11; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        let open1 = ord.open_epoch().unwrap();
        assert_eq!(ord.epoch(), 1);
        assert_eq!(ord.state(), EpochState::Open);
        let _desc = ord.descriptor().unwrap();
        let usk = SigningKey::from_bytes(&[12; 32]);
        for n in 1u64..=4 {
            let intent = Intent::sign_new(1, n, b"fill", &usk).unwrap();
            let cell = seal_cell_with_ephemeral(
                1,
                &open1.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(DetRng(n)),
                [n as u8; 24],
                &intent.to_bytes(),
            )
            .unwrap();
            let res = ord.submit_cell(&cell);
            if matches!(res, Err(OrdererError::StorageFull)) {
                break;
            }
        }
        // State and sb_generation remain valid and epoch can still close cleanly.
        ord.clock.advance(2000);
        let close = ord.close_epoch().unwrap();
        assert_eq!(close.body.epoch, 1);

        // Next open_epoch hits StorageFull and leaves ord in Closed (epoch 1), NOT Open (epoch 2).
        let open2 = ord.open_epoch();
        assert!(matches!(open2, Err(OrdererError::StorageFull)));
        assert_eq!(ord.epoch(), 1);
        assert!(matches!(ord.state(), EpochState::Closed | EpochState::Full));
    }

    #[test]
    fn b6_tampered_open_receipt_and_close_with_recomputed_chain_enter_safe_read_only() {
        // B6: Simply flipping a byte breaks the raw hash chain. To test verify_authenticated_journal(),
        // tamper payload fields in Open, Receipt, and Close and RECOMPUTE the entire GO-JREC-v2 hash chain
        // + superblock head for each, expecting SafeReadOnly every time.
        let make_base = || {
            let clock = MockClock::new(1000);
            let mut ord = Orderer::new(
                MemoryStorage::default(),
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                MockCounter::new(CounterMode::Epoch, 0),
                clock.clone(),
                MockEntropy::from_seed([13; 32]),
                OrdererConfig {
                    min_epoch_window_ms: 500,
                    ..OrdererConfig::for_current_build()
                },
            )
            .unwrap();
            let open = ord.open_epoch().unwrap();
            let usk = SigningKey::from_bytes(&[21; 32]);
            let i1 = Intent::sign_new(1, 1, b"m1", &usk).unwrap();
            let c1 = seal_cell_with_ephemeral(
                1,
                &open.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(DetRng(1)),
                [1u8; 24],
                &i1.to_bytes(),
            )
            .unwrap();
            ord.submit_cell(&c1).unwrap();
            clock.advance(500);
            ord.close_epoch().unwrap();
            ord.into_storage_for_test()
        };

        let recompute_chain_and_recover = |mut st: MemoryStorage| {
            let mut h = [0u8; 32];
            st.synced_hashes.clear();
            for rec in &st.synced_records {
                h = st.recompute_hash_at(rec, &h);
                st.synced_hashes.push(h);
            }
            for sb in st.synced_superblocks.iter_mut().flatten() {
                sb.last_record_hash = h;
                sb.journal_head_count = st.synced_records.len() as u64;
            }
            st.records = st.synced_records.clone();
            st.pending_hash = h;
            st.superblocks = st.synced_superblocks.clone();
            Orderer::new(
                st,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                MockCounter::new(CounterMode::Epoch, 1),
                MockClock::new(2000),
                MockEntropy::from_seed([13; 32]),
                OrdererConfig::for_current_build(),
            )
            .unwrap()
        };

        // Case 1 (Open): tamper opened_at_ms in EpochOpened body + recompute hash chain -> SafeReadOnly
        let mut st_open = make_base();
        if let JournalRecord::EpochOpened { open, .. } = &mut st_open.synced_records[0] {
            open.body.opened_at_ms ^= 1;
        }
        let ord_open = recompute_chain_and_recover(st_open);
        assert_eq!(ord_open.state(), EpochState::SafeReadOnly);
        assert!(ord_open.rollback_detected());

        // Case 2 (Receipt): tamper counter_value inside Receipt body + recompute hash chain -> SafeReadOnly
        let mut st_rec = make_base();
        if let JournalRecord::IntentAccepted { receipt, .. } = &mut st_rec.synced_records[1] {
            receipt.body.counter_value ^= 1;
        }
        let ord_rec = recompute_chain_and_recover(st_rec);
        assert_eq!(ord_rec.state(), EpochState::SafeReadOnly);
        assert!(ord_rec.rollback_detected());

        // Case 3 (Close): tamper accepted_count in EpochClosed body + recompute hash chain -> SafeReadOnly
        let mut st_close = make_base();
        if let JournalRecord::EpochClosed { close, .. } = &mut st_close.synced_records[3] {
            close.body.accepted_count ^= 1;
        }
        let ord_close = recompute_chain_and_recover(st_close);
        assert_eq!(ord_close.state(), EpochState::SafeReadOnly);
        assert!(ord_close.rollback_detected());
    }

    #[test]
    fn b8_reboot_loop_cannot_extend_max_window() {
        let dir = std::env::temp_dir().join(format!("go_b8_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cpath = dir.with_extension("ctr");
        let _ = std::fs::remove_file(&cpath);

        let cfg = OrdererConfig {
            min_epoch_window_ms: 500,
            max_epoch_window_ms: 10_000,
            ..OrdererConfig::for_current_build()
        };
        let epk = {
            let clk = MockClock::new(100);
            let mut ord = Orderer::new(
                crate::FileStorage::open(&dir).unwrap(),
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap(),
                clk.clone(),
                MockEntropy::from_seed([19; 32]),
                cfg,
            )
            .unwrap();
            let open = ord.open_epoch().unwrap();
            clk.advance(6_000);
            let u1 = SigningKey::from_bytes(&[41; 32]);
            let c1 = seal_cell_with_ephemeral(
                1,
                &open.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(DetRng(1)),
                [1u8; 24],
                &Intent::sign_new(1, 1, b"boot1", &u1).unwrap().to_bytes(),
            )
            .unwrap();
            ord.submit_cell(&c1).unwrap(); // Superblock checkpoints accumulated_open_ms = 6_000
            open.body.encryption_epoch_public_key
        };

        // Reboot #1: uptime clock resets to 0, run 3_500ms -> total = 9_500ms (still < 10_000ms)
        {
            let clk2 = MockClock::new(0);
            let mut ord2 = Orderer::new(
                crate::FileStorage::open(&dir).unwrap(),
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap(),
                clk2.clone(),
                MockEntropy::from_seed([19; 32]),
                cfg,
            )
            .unwrap();
            clk2.advance(3_500);
            let u2 = SigningKey::from_bytes(&[42; 32]);
            let c2 = seal_cell_with_ephemeral(
                1,
                &epk,
                EphemeralSecret::random_from_rng(DetRng(2)),
                [2u8; 24],
                &Intent::sign_new(1, 1, b"boot2", &u2).unwrap().to_bytes(),
            )
            .unwrap();
            ord2.submit_cell(&c2).unwrap(); // checkpoints 9_500ms
        }

        // Reboot #2: uptime clock resets to 0 again, advance 600ms -> total = 10_100ms > max (10_000ms)!
        let clk3 = MockClock::new(0);
        let mut ord3 = Orderer::new(
            crate::FileStorage::open(&dir).unwrap(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap(),
            clk3.clone(),
            MockEntropy::from_seed([19; 32]),
            cfg,
        )
        .unwrap();
        clk3.advance(600);
        let u3 = SigningKey::from_bytes(&[43; 32]);
        let c3 = seal_cell_with_ephemeral(
            1,
            &epk,
            EphemeralSecret::random_from_rng(DetRng(3)),
            [3u8; 24],
            &Intent::sign_new(1, 1, b"boot3-late", &u3)
                .unwrap()
                .to_bytes(),
        )
        .unwrap();
        let err = ord3.submit_cell(&c3).unwrap_err();
        assert!(
            matches!(
                err,
                OrdererError::EpochWindowExpired {
                    elapsed_ms: 10_100,
                    max_ms: 10_000
                }
            ),
            "reboot loop must not extend max_window_ms: got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&cpath);
    }

    #[test]
    fn flaw10_and_12_get_receipt_across_epochs_after_reboot_and_epoch_key_rotation() {
        let clock = MockClock::new(1000);
        let dir = std::env::temp_dir().join(format!("go_flaw10_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cpath = dir.with_extension("ctr");
        let _ = std::fs::remove_file(&cpath);

        let (r1_s2, tx1_s2, open1_ek, open2_ek) = {
            let fs = crate::FileStorage::open(&dir).unwrap();
            let fc = crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap();
            let mut ord = Orderer::new(
                fs,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                fc,
                clock.clone(),
                MockEntropy::from_seed([14; 32]),
                OrdererConfig {
                    min_epoch_window_ms: 500,
                    ..OrdererConfig::for_current_build()
                },
            )
            .unwrap();
            let open1 = ord.open_epoch().unwrap();
            let usk1 = SigningKey::from_bytes(&[31; 32]);
            let usk2 = SigningKey::from_bytes(&[32; 32]);
            let c1 = seal_cell_with_ephemeral(
                1,
                &open1.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(DetRng(1)),
                [1u8; 24],
                &Intent::sign_new(1, 1, b"ep1-first", &usk1)
                    .unwrap()
                    .to_bytes(),
            )
            .unwrap();
            let i2 = Intent::sign_new(1, 1, b"ep1-second", &usk2).unwrap();
            let tx2 = i2.tx_id();
            let c2 = seal_cell_with_ephemeral(
                1,
                &open1.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(DetRng(2)),
                [2u8; 24],
                &i2.to_bytes(),
            )
            .unwrap();
            ord.submit_cell(&c1).unwrap();
            let rec2 = ord.submit_cell(&c2).unwrap();
            clock.advance(500);
            ord.close_epoch().unwrap();

            let open2 = ord.open_epoch().unwrap();
            assert_ne!(
                open1.body.encryption_epoch_public_key, open2.body.encryption_epoch_public_key,
                "HKDF per-epoch encryption key must rotate across epochs"
            );
            (
                rec2,
                tx2,
                open1.body.encryption_epoch_public_key,
                open2.body.encryption_epoch_public_key,
            )
        };
        assert_ne!(open1_ek, open2_ek);

        // Reboot while Epoch 2 is open and fetch Epoch 1 seq-2 receipt via get_receipt!
        let fs2 = crate::FileStorage::open(&dir).unwrap();
        let fc2 = crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap();
        let ord2 = Orderer::new(
            fs2,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            fc2,
            clock,
            MockEntropy::from_seed([14; 32]),
            OrdererConfig {
                min_epoch_window_ms: 500,
                ..OrdererConfig::for_current_build()
            },
        )
        .unwrap();
        assert_eq!(ord2.epoch(), 2);
        assert_eq!(ord2.state(), EpochState::Open);
        assert_eq!(ord2.get_receipt(&tx1_s2).unwrap(), r1_s2);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&cpath);
    }

    #[test]
    fn b12_measure_64_record_recover_ms() {
        let dir = std::env::temp_dir().join(format!("go_b12_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cpath = dir.with_extension("ctr");
        let _ = std::fs::remove_file(&cpath);
        let clk = MockClock::new(1000);
        let mut cfg = OrdererConfig::for_current_build();
        cfg.min_epoch_window_ms = 500;

        {
            let mut ord = Orderer::new(
                crate::FileStorage::open(&dir).unwrap(),
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap(),
                clk.clone(),
                MockEntropy::from_seed([12; 32]),
                cfg,
            )
            .unwrap();
            let open = ord.open_epoch().unwrap();
            let usk = SigningKey::from_bytes(&[71; 32]);
            for i in 1..=64u64 {
                let cell = seal_cell_with_ephemeral(
                    1,
                    &open.body.encryption_epoch_public_key,
                    EphemeralSecret::random_from_rng(DetRng(i)),
                    [i as u8; 24],
                    &Intent::sign_new(1, i, format!("b12-{i}").as_bytes(), &usk)
                        .unwrap()
                        .to_bytes(),
                )
                .unwrap();
                ord.submit_cell(&cell).unwrap();
            }
            clk.advance(500);
            ord.close_epoch().unwrap();
        }

        let t0 = std::time::Instant::now();
        let rec = Orderer::new(
            crate::FileStorage::open(&dir).unwrap(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap(),
            clk,
            MockEntropy::from_seed([12; 32]),
            cfg,
        )
        .unwrap();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(rec.state(), EpochState::Closed);
        println!(
            "B12 host FileStorage recover(64 signed intents + open + close): {:.2} ms",
            elapsed_ms
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&cpath);
    }

    #[test]
    fn flaw5_swap_beacon_in_open_and_recompute_chain_enters_safe_read_only() {
        let mut st = build_closed_epoch1_storage();
        if let JournalRecord::EpochOpened { beacon, .. } = &mut st.synced_records[0] {
            beacon[0] ^= 1;
        }
        let ord = recompute_hash_chain_and_recover(st, 1);
        assert_eq!(ord.state(), EpochState::SafeReadOnly);
        assert!(ord.rollback_detected());
    }

    #[test]
    fn flaw5_tamper_intent_bytes_and_recompute_chain_enters_safe_read_only() {
        let mut st = build_closed_epoch1_storage();
        if let JournalRecord::IntentAccepted { intent_bytes, .. } = &mut st.synced_records[1] {
            intent_bytes[130] ^= 0x55;
        }
        let ord = recompute_hash_chain_and_recover(st, 1);
        assert_eq!(ord.state(), EpochState::SafeReadOnly);
        assert!(ord.rollback_detected());
    }

    #[test]
    fn flaw5_tamper_close_hash_and_recompute_chain_enters_safe_read_only() {
        let mut st = build_closed_epoch1_storage();
        if let JournalRecord::EpochClosed { close_hash, .. } = &mut st.synced_records[3] {
            close_hash[0] ^= 1;
        }
        let ord = recompute_hash_chain_and_recover(st, 1);
        assert_eq!(ord.state(), EpochState::SafeReadOnly);
        assert!(ord.rollback_detected());
    }

    #[test]
    fn flaw6_old_cbor_superblock_without_accumulated_open_ms_upgrades_to_closed() {
        #[derive(Serialize)]
        struct LegacySuperblock {
            format_version: u8,
            generation: u64,
            epoch: u64,
            state: EpochState,
            rollback_detected: bool,
            counter_anchor: u64,
            counter_mode: CounterMode,
            journal_head_count: u64,
            last_record_hash: Hash32,
            previous_close_hash: Hash32,
        }
        #[derive(Serialize)]
        struct LegacyFrame {
            sb: LegacySuperblock,
            checksum: [u8; 32],
        }

        let dir = std::env::temp_dir().join(format!("go_flaw6_upgrade_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cpath = dir.with_extension("ctr");
        let _ = std::fs::remove_file(&cpath);

        let clk = MockClock::new(1000);
        let cfg = OrdererConfig {
            min_epoch_window_ms: 500,
            ..OrdererConfig::for_current_build()
        };
        let (last_sb_info, prev_close_h) = {
            let mut ord = Orderer::new(
                crate::FileStorage::open(&dir).unwrap(),
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap(),
                clk.clone(),
                MockEntropy::from_seed([13; 32]),
                cfg,
            )
            .unwrap();
            let open = ord.open_epoch().unwrap();
            let usk = SigningKey::from_bytes(&[21; 32]);
            let cell = seal_cell_with_ephemeral(
                1,
                &open.body.encryption_epoch_public_key,
                EphemeralSecret::random_from_rng(DetRng(1)),
                [1u8; 24],
                &Intent::sign_new(1, 1, b"legacy-ep1", &usk)
                    .unwrap()
                    .to_bytes(),
            )
            .unwrap();
            ord.submit_cell(&cell).unwrap();
            clk.advance(500);
            ord.close_epoch().unwrap();
            let st = ord.into_storage_for_test();
            let sb = st
                .read_superblock(0)
                .unwrap()
                .or_else(|| st.read_superblock(1).unwrap())
                .unwrap();
            let scan = st.scan_journal().unwrap();
            let head_hash = scan.hash_at(sb.journal_head_count).unwrap();
            (
                (
                    sb.generation,
                    sb.counter_anchor,
                    sb.journal_head_count,
                    head_hash,
                ),
                sb.previous_close_hash,
            )
        };

        // Overwrite BOTH FileStorage superblocks with a real pre-B8 10-field LegacySuperblock (no accumulated_open_ms).
        let legacy_sb = LegacySuperblock {
            format_version: PROTOCOL_VERSION,
            generation: last_sb_info.0,
            epoch: 1,
            state: EpochState::Closed,
            rollback_detected: false,
            counter_anchor: last_sb_info.1,
            counter_mode: CounterMode::Epoch,
            journal_head_count: last_sb_info.2,
            last_record_hash: last_sb_info.3,
            previous_close_hash: prev_close_h,
        };
        let mut legacy_body = Vec::new();
        ciborium::into_writer(&legacy_sb, &mut legacy_body).unwrap();
        let chk = sha256_tagged(b"GO-SB-v2", &[&legacy_body]);
        let mut frame_bytes = Vec::new();
        ciborium::into_writer(
            &LegacyFrame {
                sb: legacy_sb,
                checksum: chk,
            },
            &mut frame_bytes,
        )
        .unwrap();
        std::fs::write(dir.join("superblock_0.bin"), &frame_bytes).unwrap();
        std::fs::write(dir.join("superblock_1.bin"), &frame_bytes).unwrap();

        let ord_upgraded = Orderer::new(
            crate::FileStorage::open(&dir).unwrap(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            crate::FileCounter::open(&cpath, CounterMode::Epoch).unwrap(),
            MockClock::new(2000),
            MockEntropy::from_seed([13; 32]),
            cfg,
        )
        .unwrap();
        assert_eq!(ord_upgraded.epoch(), 1);
        assert_eq!(ord_upgraded.state(), EpochState::Closed);
        assert!(!ord_upgraded.rollback_detected());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&cpath);
    }

    fn build_closed_epoch1_storage() -> MemoryStorage {
        let clock = MockClock::new(1000);
        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            clock.clone(),
            MockEntropy::from_seed([13; 32]),
            OrdererConfig {
                min_epoch_window_ms: 500,
                ..OrdererConfig::for_current_build()
            },
        )
        .unwrap();
        let open = ord.open_epoch().unwrap();
        let usk = SigningKey::from_bytes(&[21; 32]);
        let i1 = Intent::sign_new(1, 1, b"m1", &usk).unwrap();
        let c1 = seal_cell_with_ephemeral(
            1,
            &open.body.encryption_epoch_public_key,
            EphemeralSecret::random_from_rng(DetRng(1)),
            [1u8; 24],
            &i1.to_bytes(),
        )
        .unwrap();
        ord.submit_cell(&c1).unwrap();
        clock.advance(500);
        ord.close_epoch().unwrap();
        ord.into_storage_for_test()
    }

    fn recompute_hash_chain_and_recover(
        mut st: MemoryStorage,
        hw_ctr: u64,
    ) -> Orderer<MemoryStorage, MemoryVault, MockCounter, MockClock, MockEntropy> {
        let mut h = [0u8; 32];
        st.synced_hashes.clear();
        for rec in &st.synced_records {
            h = st.recompute_hash_at(rec, &h);
            st.synced_hashes.push(h);
        }
        for sb in st.synced_superblocks.iter_mut().flatten() {
            sb.last_record_hash = h;
            sb.journal_head_count = st.synced_records.len() as u64;
        }
        st.records = st.synced_records.clone();
        st.pending_hash = h;
        st.superblocks = st.synced_superblocks.clone();
        Orderer::new(
            st,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, hw_ctr),
            MockClock::new(2000),
            MockEntropy::from_seed([13; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap()
    }

    #[test]
    fn cleanup_sort_comparator_and_beacon_commit_regression() {
        let beacon = [0x42; 32];
        let mut a = AcceptedEntry {
            sequence: 1,
            final_position: 0,
            tx_id: [0x99; 32],
            cell_hash: [1; 32],
            intent_bytes: vec![0; 256],
        };
        let mut b = a.clone();
        b.tx_id = [0x11; 32];
        a.sequence = 2;
        let sorted = Orderer::<MemoryStorage, MemoryVault, MockCounter, MockClock, MockEntropy>::compute_beacon_order(
            &beacon,
            &[a.clone(), b.clone()],
        );
        // Ensure replay check matches compute_beacon_order deterministically
        let ka = ordered_sort_key(&beacon, &a.tx_id);
        let kb = ordered_sort_key(&beacon, &b.tx_id);
        let exp_first = if (ka, a.tx_id) <= (kb, b.tx_id) {
            a.tx_id
        } else {
            b.tx_id
        };
        assert_eq!(sorted[0].tx_id, exp_first);
        assert_eq!(sorted[0].final_position, 1);
        assert_eq!(sorted[1].final_position, 2);

        // And clean closed journal passes verify_authenticated_journal against epoch_open_commit
        let st = build_closed_epoch1_storage();
        let ord = recompute_hash_chain_and_recover(st, 1);
        assert!(!ord.rollback_detected());
        assert_eq!(ord.state(), EpochState::Closed);
    }

    #[test]
    fn c3_differential_fault_injection_witness_on_vs_off() {
        use crate::witness::BioWitnessSim;
        use ed25519_dalek::SigningKey;
        use glass_proto::cell::seal_cell_with_ephemeral;
        use x25519_dalek::EphemeralSecret;

        let make_cell = |epoch: u64, epk: &[u8; 32], nonce: u64, seed: u8| {
            let sk = SigningKey::from_bytes(&[seed; 32]);
            let intent = Intent::sign_new(epoch, nonce, b"c3-fault", &sk).unwrap();
            seal_cell_with_ephemeral(
                epoch,
                epk,
                EphemeralSecret::random_from_rng(DetRng(seed as u64)),
                [seed; 24],
                &intent.to_bytes(),
            )
            .unwrap()
        };

        // 1. Witness OFF: corrupting in-RAM accepted list between accept and close releases a bad close!
        let clock_off = MockClock::new(1000);
        let mut ord_off = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            clock_off.clone(),
            MockEntropy::from_seed([7; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        let open_off = ord_off.open_epoch().unwrap();
        let c1 = make_cell(1, &open_off.body.encryption_epoch_public_key, 1, 1);
        ord_off.submit_cell(&c1).unwrap();
        ord_off.accepted[0].tx_id[0] ^= 0xFF; // simulated RAM fault
        clock_off.advance(1000);
        let bad_close = ord_off.close_epoch().unwrap();
        assert_eq!(bad_close.body.accepted_count, 1);

        // 2. Witness ON (BioWitnessSim): identical RAM fault is caught and close refuses to sign!
        let clock_on = MockClock::new(1000);
        let mut ord_on = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            clock_on.clone(),
            MockEntropy::from_seed([7; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap()
        .with_witness(Box::new(BioWitnessSim::new()));
        let open_on = ord_on.open_epoch().unwrap();
        let c1_on = make_cell(1, &open_on.body.encryption_epoch_public_key, 1, 1);
        ord_on.submit_cell(&c1_on).unwrap();
        ord_on.accepted[0].tx_id[0] ^= 0xFF; // simulated RAM fault
        clock_on.advance(1000);
        assert!(matches!(
            ord_on.close_epoch(),
            Err(OrdererError::Witness(WitnessError::TallyMismatch { .. }))
        ));
    }

    #[test]
    fn c3_no_fault_byte_identical_output_on_vs_off() {
        use crate::witness::BioWitnessSim;
        use ed25519_dalek::SigningKey;
        use glass_proto::cell::seal_cell_with_ephemeral;
        use x25519_dalek::EphemeralSecret;

        let run_epoch = |with_witness: bool| {
            let clock = MockClock::new(1000);
            let mut ord = Orderer::new(
                MemoryStorage::default(),
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                MockCounter::new(CounterMode::Epoch, 0),
                clock.clone(),
                MockEntropy::from_seed([9; 32]),
                OrdererConfig::for_current_build(),
            )
            .unwrap();
            if with_witness {
                ord = ord.with_witness(Box::new(BioWitnessSim::new()));
            }
            let open = ord.open_epoch().unwrap();
            let mut receipts = Vec::new();
            for i in 1..=3u64 {
                let sk = SigningKey::from_bytes(&[i as u8; 32]);
                let intent = Intent::sign_new(1, i, format!("tx-{i}").as_bytes(), &sk).unwrap();
                let cell = seal_cell_with_ephemeral(
                    1,
                    &open.body.encryption_epoch_public_key,
                    EphemeralSecret::random_from_rng(DetRng(i)),
                    [i as u8; 24],
                    &intent.to_bytes(),
                )
                .unwrap();
                receipts.push(ord.submit_cell(&cell).unwrap());
            }
            clock.advance(1000);
            let close = ord.close_epoch().unwrap();
            (open, receipts, close)
        };

        let out_off = run_epoch(false);
        let out_on = run_epoch(true);
        assert_eq!(out_off, out_on);
    }

    #[test]
    fn c3_timeout_returns_clean_error_no_receipt_no_counter_burn() {
        use crate::witness::BioWitnessSim;
        use ed25519_dalek::SigningKey;
        use glass_proto::cell::seal_cell_with_ephemeral;
        use x25519_dalek::EphemeralSecret;

        let clock = MockClock::new(1000);
        let counter = MockCounter::new(CounterMode::Strict, 0);
        let mut ord = Orderer::new(
            MemoryStorage::default(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            counter.clone(),
            clock.clone(),
            MockEntropy::from_seed([5; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap()
        .with_witness(Box::new(BioWitnessSim::new()));

        let open = ord.open_epoch().unwrap();
        let ctr_after_open = counter.read().unwrap();

        let mut sim_timeout = BioWitnessSim::new();
        sim_timeout.on_open(1).unwrap();
        sim_timeout.simulate_timeout = true;
        ord.set_witness(Some(Box::new(sim_timeout)));

        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let intent = Intent::sign_new(1, 1, b"timeout", &sk).unwrap();
        let cell = seal_cell_with_ephemeral(
            1,
            &open.body.encryption_epoch_public_key,
            EphemeralSecret::random_from_rng(DetRng(33)),
            [0x33; 24],
            &intent.to_bytes(),
        )
        .unwrap();

        let err = ord.submit_cell(&cell).unwrap_err();
        assert!(matches!(err, OrdererError::Witness(WitnessError::Timeout)));
        assert_eq!(counter.read().unwrap(), ctr_after_open);
        assert_eq!(ord.accepted.len(), 0);
    }
}
