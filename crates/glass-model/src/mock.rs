use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey;
use glass_proto::digest::{sha256_tagged, Hash32};
use glass_proto::types::CounterMode;
use x25519_dalek::StaticSecret;

use crate::storage::{record_hash, JournalRecord, JournalScan, Superblock};
use crate::traits::{Clock, Entropy, MonotonicCounter, Storage, StorageError, Vault, VaultStatus};

#[derive(Debug)]
pub struct MemoryStorage {
    pub superblocks: [Option<Superblock>; 2],
    pub records: Vec<JournalRecord>,
    pub synced_records: Vec<JournalRecord>,
    pub synced_hashes: Vec<Hash32>,
    pub synced_superblocks: [Option<Superblock>; 2],
    pub pending_hash: Hash32,
    pub max_units: usize,
    pub used_units: usize,
    pub synced_used_units: usize,
    /// Crash fault injection (F2): sync writes journal records first, then superblocks.
    /// When `true`, `sync()` persists records ONLY and drops superblock writes to simulate power loss between them.
    pub tear_after_records: bool,
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::with_capacity(usize::MAX)
    }
}

impl MemoryStorage {
    pub fn with_capacity(max_units: usize) -> Self {
        Self {
            superblocks: [None, None],
            records: Vec::new(),
            synced_records: Vec::new(),
            synced_hashes: Vec::new(),
            synced_superblocks: [None, None],
            pending_hash: [0u8; 32],
            max_units,
            used_units: 0,
            synced_used_units: 0,
            tear_after_records: false,
        }
    }

    pub fn recompute_hash_at(&self, rec: &JournalRecord, prev: &Hash32) -> Hash32 {
        let mut payload = Vec::new();
        ciborium::into_writer(rec, &mut payload).expect("cbor");
        record_hash(prev, &payload)
    }

    fn slot_cost(rec: &JournalRecord) -> usize {
        match rec {
            JournalRecord::DeviceProvisioned { .. } => 3,
            JournalRecord::EpochOpened { .. } => 11,
            JournalRecord::IntentAccepted { .. } => 16,
            JournalRecord::SealingStarted { .. } => 3,
            JournalRecord::EpochClosed { .. } => 12,
        }
    }
}

impl Storage for MemoryStorage {
    fn read_superblock(&self, slot: usize) -> Result<Option<Superblock>, StorageError> {
        Ok(self.synced_superblocks.get(slot).cloned().flatten())
    }

    fn write_superblock(&mut self, slot: usize, sb: &Superblock) -> Result<(), StorageError> {
        if slot >= 2 {
            return Err(StorageError::Corrupt("invalid superblock slot".into()));
        }
        let mut updated = sb.clone();
        updated.journal_head_count = self.records.len() as u64;
        updated.last_record_hash = self.pending_hash;
        self.superblocks[slot] = Some(updated);
        Ok(())
    }

    fn append_record(&mut self, rec: &JournalRecord) -> Result<(), StorageError> {
        let cost = Self::slot_cost(rec);
        if self.used_units.saturating_add(cost) > self.max_units {
            return Err(StorageError::Full);
        }
        let mut payload = Vec::new();
        ciborium::into_writer(rec, &mut payload)
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        self.pending_hash = record_hash(&self.pending_hash, &payload);
        self.used_units += cost;
        self.records.push(rec.clone());
        Ok(())
    }

    fn scan_journal(&self) -> Result<JournalScan, StorageError> {
        Ok(JournalScan {
            records: self.synced_records.clone(),
            record_hashes: self.synced_hashes.clone(),
            valid_count: self.synced_records.len() as u64,
            last_hash: self.synced_hashes.last().copied().unwrap_or([0u8; 32]),
        })
    }

    fn sync(&mut self) -> Result<(), StorageError> {
        if self.used_units > self.max_units {
            return Err(StorageError::Full);
        }
        let mut new_hashes = Vec::with_capacity(self.records.len());
        let mut h = [0u8; 32];
        for rec in &self.records {
            h = self.recompute_hash_at(rec, &h);
            new_hashes.push(h);
        }
        self.synced_records = self.records.clone();
        self.synced_hashes = new_hashes;
        self.synced_used_units = self.used_units;
        if self.tear_after_records {
            return Err(StorageError::Corrupt(
                "simulated tear after journal records (before superblock)".into(),
            ));
        }
        self.synced_superblocks = self.superblocks.clone();
        Ok(())
    }

    fn rollback_pending(&mut self) {
        self.records = self.synced_records.clone();
        self.superblocks = self.synced_superblocks.clone();
        self.used_units = self.synced_used_units;
        self.pending_hash = self.synced_hashes.last().copied().unwrap_or([0u8; 32]);
    }

    fn remaining_units(&self) -> Result<usize, StorageError> {
        Ok(self.max_units.saturating_sub(self.used_units))
    }

    fn record_units(&self, rec: &JournalRecord) -> Result<usize, StorageError> {
        Ok(Self::slot_cost(rec))
    }

    fn close_reserve_units(&self) -> usize {
        15 // SealingStarted (3) + EpochClosed (12)
    }

    fn dev_reset(&mut self) -> Result<(), StorageError> {
        self.superblocks = [None, None];
        self.synced_superblocks = [None, None];
        self.records.clear();
        self.synced_records.clear();
        self.synced_hashes.clear();
        self.pending_hash = [0u8; 32];
        self.used_units = 0;
        self.synced_used_units = 0;
        self.tear_after_records = false;
        Ok(())
    }
}

pub struct MemoryVault {
    signing: Option<SigningKey>,
    encryption: Option<StaticSecret>,
    partial_slots_written: u8,
    fail_on_status: bool,
    fail_provision_after_slots: Option<u8>,
}

impl MemoryVault {
    pub fn from_seeds(signing_seed: [u8; 32], encryption_seed: [u8; 32]) -> Self {
        Self {
            signing: Some(SigningKey::from_bytes(&signing_seed)),
            encryption: Some(StaticSecret::from(encryption_seed)),
            partial_slots_written: 3,
            fail_on_status: false,
            fail_provision_after_slots: None,
        }
    }

    pub fn unprovisioned() -> Self {
        Self {
            signing: None,
            encryption: None,
            partial_slots_written: 0,
            fail_on_status: false,
            fail_provision_after_slots: None,
        }
    }

    pub fn set_fail_status(&mut self, fail: bool) {
        self.fail_on_status = fail;
    }

    /// Simulates a power cut after writing 1 or 2 slots (before check slot 3) on `provision()` (F5).
    pub fn set_fail_provision_after_slots(&mut self, slots: Option<u8>) {
        self.fail_provision_after_slots = slots;
    }
}

impl Vault for MemoryVault {
    fn status(&self) -> Result<VaultStatus, StorageError> {
        if self.fail_on_status {
            return Err(StorageError::Corrupt(
                "simulated keystore IPC read error".into(),
            ));
        }
        match (&self.signing, &self.encryption) {
            (Some(_), Some(_)) if self.partial_slots_written >= 3 => Ok(VaultStatus::Provisioned),
            _ if self.partial_slots_written > 0 && self.partial_slots_written < 3 => {
                Ok(VaultStatus::Incomplete)
            }
            _ => Ok(VaultStatus::Unprovisioned),
        }
    }

    fn signing_key(&self) -> Option<&SigningKey> {
        if self.partial_slots_written >= 3 {
            self.signing.as_ref()
        } else {
            None
        }
    }

    fn encryption_key(&self) -> Option<&StaticSecret> {
        if self.partial_slots_written >= 3 {
            self.encryption.as_ref()
        } else {
            None
        }
    }

    fn provision(
        &mut self,
        signing_seed: [u8; 32],
        encryption_seed: [u8; 32],
    ) -> Result<(), StorageError> {
        if self.signing.is_some() && self.partial_slots_written >= 3 {
            return Err(StorageError::Corrupt("vault already provisioned".into()));
        }
        self.partial_slots_written = 1;
        if self.fail_provision_after_slots == Some(1) {
            return Err(StorageError::Corrupt(
                "power cut after slot 1 (signing_seed)".into(),
            ));
        }
        self.partial_slots_written = 2;
        if self.fail_provision_after_slots == Some(2) {
            return Err(StorageError::Corrupt(
                "power cut after slot 2 (enc_seed)".into(),
            ));
        }
        self.signing = Some(SigningKey::from_bytes(&signing_seed));
        self.encryption = Some(StaticSecret::from(encryption_seed));
        self.partial_slots_written = 3;
        Ok(())
    }
}

#[derive(Clone)]
pub struct MockCounter {
    mode: CounterMode,
    value: Arc<Mutex<u64>>,
}

impl MockCounter {
    pub fn new(mode: CounterMode, initial: u64) -> Self {
        Self {
            mode,
            value: Arc::new(Mutex::new(initial)),
        }
    }
}

impl MonotonicCounter for MockCounter {
    fn mode(&self) -> CounterMode {
        self.mode
    }

    fn read(&self) -> Result<u64, StorageError> {
        Ok(*self.value.lock().unwrap())
    }

    fn increment(&mut self) -> Result<u64, StorageError> {
        let mut guard = self.value.lock().unwrap();
        *guard += 1;
        Ok(*guard)
    }
}

#[derive(Clone)]
pub struct MockClock {
    now_ms: Arc<Mutex<u64>>,
}

impl MockClock {
    pub fn new(start_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(Mutex::new(start_ms)),
        }
    }

    pub fn advance(&self, delta_ms: u64) {
        *self.now_ms.lock().unwrap() += delta_ms;
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        *self.now_ms.lock().unwrap()
    }
}

pub struct MockEntropy {
    state: [u8; 32],
}

impl MockEntropy {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { state: seed }
    }
}

impl Entropy for MockEntropy {
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), StorageError> {
        let mut written = 0usize;
        while written < out.len() {
            self.state = sha256_tagged(b"GO-TEST-ENTROPY", &[&self.state]);
            let take = (out.len() - written).min(32);
            out[written..written + take].copy_from_slice(&self.state[..take]);
            written += take;
        }
        Ok(())
    }
}
