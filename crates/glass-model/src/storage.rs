use glass_proto::digest::{sha256_tagged, Hash32};
use glass_proto::types::{CounterMode, EpochClose, EpochOpen, EpochState, Receipt, Signed};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Superblock {
    pub format_version: u8,
    pub generation: u64,
    pub epoch: u64,
    pub state: EpochState,
    pub rollback_detected: bool,
    pub counter_anchor: u64,
    pub counter_mode: CounterMode,
    pub journal_head_count: u64,
    pub last_record_hash: Hash32,
    pub previous_close_hash: Hash32,
    #[serde(default)]
    pub accumulated_open_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalRecord {
    DeviceProvisioned {
        device_id: Hash32,
        counter_value: u64,
    },
    EpochOpened {
        epoch: u64,
        beacon: Hash32,
        open: Signed<EpochOpen>,
    },
    IntentAccepted {
        epoch: u64,
        sequence: u64,
        tx_id: Hash32,
        cell_hash: Hash32,
        intent_bytes: Vec<u8>,
        transcript_root: Hash32,
        counter_value: u64,
        receipt: Signed<Receipt>,
    },
    SealingStarted {
        epoch: u64,
    },
    EpochClosed {
        epoch: u64,
        close_hash: Hash32,
        close: Signed<EpochClose>,
    },
}

impl JournalRecord {
    pub fn epoch(&self) -> Option<u64> {
        match self {
            JournalRecord::DeviceProvisioned { .. } => None,
            JournalRecord::EpochOpened { epoch, .. }
            | JournalRecord::IntentAccepted { epoch, .. }
            | JournalRecord::SealingStarted { epoch }
            | JournalRecord::EpochClosed { epoch, .. } => Some(*epoch),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct JournalScan {
    pub records: Vec<JournalRecord>,
    pub record_hashes: Vec<Hash32>,
    pub valid_count: u64,
    pub last_hash: Hash32,
}

impl JournalScan {
    /// Returns the cumulative hash at 1-based record count `count`, or `[0; 32]` for `count == 0`.
    pub fn hash_at(&self, count: u64) -> Option<Hash32> {
        if count == 0 {
            Some([0u8; 32])
        } else {
            self.record_hashes.get((count - 1) as usize).copied()
        }
    }
}

/// Hash-chain step linking every committed journal record to its predecessor.
pub fn record_hash(prev_hash: &Hash32, payload: &[u8]) -> Hash32 {
    sha256_tagged(b"GO-JREC-v2", &[prev_hash, payload])
}
