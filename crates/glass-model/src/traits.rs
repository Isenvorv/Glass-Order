use ed25519_dalek::SigningKey;
use glass_proto::types::CounterMode;
use thiserror::Error;
use x25519_dalek::StaticSecret;

use crate::storage::{JournalRecord, JournalScan, Superblock};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("storage full")]
    Full,
    #[error("io/corruption error: {0}")]
    Corrupt(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStatus {
    Provisioned,
    Unprovisioned,
    /// Seeds were partially written without the trailing check slot (F5).
    /// Safe to re-provision if no `DeviceProvisioned` record exists in the journal.
    Incomplete,
    /// Identity check slot or IPC failed; enter `SafeReadOnly` instead of panicking (F5).
    Corrupt,
}

pub trait Storage {
    fn read_superblock(&self, slot: usize) -> Result<Option<Superblock>, StorageError>;
    fn write_superblock(&mut self, slot: usize, sb: &Superblock) -> Result<(), StorageError>;
    fn append_record(&mut self, rec: &JournalRecord) -> Result<(), StorageError>;
    fn scan_journal(&self) -> Result<JournalScan, StorageError>;
    fn sync(&mut self) -> Result<(), StorageError>;
    /// Discard uncommitted pending records/superblocks if a write/sync fails mid-transition.
    fn rollback_pending(&mut self);

    /// Remaining storage units (32-byte RRAM slots on hardware, bytes/units on host).
    fn remaining_units(&self) -> Result<usize, StorageError>;
    /// Units required to persist one record.
    fn record_units(&self, rec: &JournalRecord) -> Result<usize, StorageError>;
    /// Minimum units reserved so an open epoch can always seal & close cleanly.
    fn close_reserve_units(&self) -> usize;
    /// Dev-only reset of active journal and superblocks.
    fn dev_reset(&mut self) -> Result<(), StorageError>;
}

pub trait Vault {
    fn status(&self) -> Result<VaultStatus, StorageError>;
    fn signing_key(&self) -> Option<&SigningKey>;
    fn encryption_key(&self) -> Option<&StaticSecret>;
    fn provision(
        &mut self,
        signing_seed: [u8; 32],
        encryption_seed: [u8; 32],
    ) -> Result<(), StorageError>;
}

pub trait MonotonicCounter {
    fn mode(&self) -> CounterMode;
    fn read(&self) -> Result<u64, StorageError>;
    fn increment(&mut self) -> Result<u64, StorageError>;
}

pub trait Clock {
    fn now_ms(&self) -> u64;
}

pub trait Entropy {
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), StorageError>;
}
