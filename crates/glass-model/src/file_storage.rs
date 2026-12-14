use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use glass_proto::digest::{sha256_tagged, Hash32};
use glass_proto::types::CounterMode;
use serde::{Deserialize, Serialize};

use crate::storage::{record_hash, JournalRecord, JournalScan, Superblock};
use crate::traits::{MonotonicCounter, Storage, StorageError};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SuperblockFrame {
    sb: Superblock,
    checksum: [u8; 32],
}

impl SuperblockFrame {
    fn seal(sb: &Superblock) -> Result<Vec<u8>, StorageError> {
        let mut body = Vec::new();
        ciborium::into_writer(sb, &mut body).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        let checksum = sha256_tagged(b"GO-SB-v2", &[&body]);
        let frame = SuperblockFrame {
            sb: sb.clone(),
            checksum,
        };
        let mut out = Vec::new();
        ciborium::into_writer(&frame, &mut out)
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        Ok(out)
    }

    fn open(bytes: &[u8]) -> Option<Superblock> {
        #[derive(Serialize)]
        struct LegacySuperblock {
            format_version: u8,
            generation: u64,
            epoch: u64,
            state: glass_proto::types::EpochState,
            rollback_detected: bool,
            counter_anchor: u64,
            counter_mode: CounterMode,
            journal_head_count: u64,
            last_record_hash: Hash32,
            previous_close_hash: Hash32,
        }
        let frame: SuperblockFrame = ciborium::from_reader(bytes).ok()?;
        let mut body = Vec::new();
        ciborium::into_writer(&frame.sb, &mut body).ok()?;
        if frame.checksum == sha256_tagged(b"GO-SB-v2", &[&body]) {
            return Some(frame.sb);
        }
        if frame.sb.accumulated_open_ms == 0 {
            let legacy = LegacySuperblock {
                format_version: frame.sb.format_version,
                generation: frame.sb.generation,
                epoch: frame.sb.epoch,
                state: frame.sb.state,
                rollback_detected: frame.sb.rollback_detected,
                counter_anchor: frame.sb.counter_anchor,
                counter_mode: frame.sb.counter_mode,
                journal_head_count: frame.sb.journal_head_count,
                last_record_hash: frame.sb.last_record_hash,
                previous_close_hash: frame.sb.previous_close_hash,
            };
            let mut legacy_body = Vec::new();
            ciborium::into_writer(&legacy, &mut legacy_body).ok()?;
            if frame.checksum == sha256_tagged(b"GO-SB-v2", &[&legacy_body]) {
                return Some(frame.sb);
            }
        }
        None
    }
}

/// Persistent dual-superblock + hash-chained append-only journal on the host filesystem.
pub struct FileStorage {
    dir: PathBuf,
    pending_sbs: [Option<Superblock>; 2],
    pending_records: Vec<Vec<u8>>,
    pending_count: u64,
    pending_hash: Hash32,
    pending_bytes: usize,
    synced_count: u64,
    synced_hash: Hash32,
    synced_bytes: usize,
    max_bytes: usize,
}

impl FileStorage {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_capacity(dir, usize::MAX)
    }

    pub fn open_with_capacity(
        dir: impl AsRef<Path>,
        max_bytes: usize,
    ) -> Result<Self, StorageError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        let jpath = dir.join("journal.bin");
        if !jpath.exists() {
            File::create(&jpath).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        }
        let mut st = Self {
            dir,
            pending_sbs: [None, None],
            pending_records: Vec::new(),
            pending_count: 0,
            pending_hash: [0u8; 32],
            pending_bytes: 0,
            synced_count: 0,
            synced_hash: [0u8; 32],
            synced_bytes: 0,
            max_bytes,
        };
        let scan = st.scan_journal()?;
        let bytes_len = fs::metadata(&jpath).map(|m| m.len() as usize).unwrap_or(0);
        st.pending_count = scan.valid_count;
        st.pending_hash = scan.last_hash;
        st.pending_bytes = bytes_len;
        st.synced_count = scan.valid_count;
        st.synced_hash = scan.last_hash;
        st.synced_bytes = bytes_len;
        Ok(st)
    }

    fn sb_path(&self, slot: usize) -> PathBuf {
        self.dir.join(format!("superblock_{slot}.bin"))
    }

    fn journal_path(&self) -> PathBuf {
        self.dir.join("journal.bin")
    }

    fn encode_record(
        prev_hash: &Hash32,
        rec: &JournalRecord,
    ) -> Result<(Vec<u8>, Hash32), StorageError> {
        let mut payload = Vec::new();
        ciborium::into_writer(rec, &mut payload)
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        let rec_hash = record_hash(prev_hash, &payload);
        let len = payload.len() as u32;
        let mut frame = Vec::with_capacity(4 + 32 + payload.len() + 32);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(prev_hash);
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&rec_hash);
        Ok((frame, rec_hash))
    }

    /// Helper for crash-harness testing: truncate `journal.bin` by `n` tail bytes
    /// to simulate a torn write during power loss.
    pub fn corrupt_tail_bytes(&self, n: usize) -> Result<(), StorageError> {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.journal_path())
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        let len = f
            .seek(SeekFrom::End(0))
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        let new_len = len.saturating_sub(n as u64);
        f.set_len(new_len)
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        f.sync_all()
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        Ok(())
    }

    /// Helper for rollback/corruption testing: flip 1 bit at byte offset inside `journal.bin`.
    pub fn flip_journal_byte(&self, offset: u64) -> Result<(), StorageError> {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.journal_path())
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        let mut byte = [0u8; 1];
        f.read_exact(&mut byte)
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        byte[0] ^= 0x01;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        f.write_all(&byte)
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        f.sync_all()
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        Ok(())
    }
}

impl Storage for FileStorage {
    fn read_superblock(&self, slot: usize) -> Result<Option<Superblock>, StorageError> {
        if slot >= 2 {
            return Err(StorageError::Corrupt("invalid superblock slot".into()));
        }
        let path = self.sb_path(slot);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(path).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        Ok(SuperblockFrame::open(&bytes))
    }

    fn write_superblock(&mut self, slot: usize, sb: &Superblock) -> Result<(), StorageError> {
        if slot >= 2 {
            return Err(StorageError::Corrupt("invalid superblock slot".into()));
        }
        let mut updated = sb.clone();
        updated.journal_head_count = self.pending_count;
        updated.last_record_hash = self.pending_hash;
        self.pending_sbs[slot] = Some(updated);
        Ok(())
    }

    fn append_record(&mut self, rec: &JournalRecord) -> Result<(), StorageError> {
        let (frame, next_hash) = Self::encode_record(&self.pending_hash, rec)?;
        if self.pending_bytes.saturating_add(frame.len()) > self.max_bytes {
            return Err(StorageError::Full);
        }
        self.pending_bytes += frame.len();
        self.pending_records.push(frame);
        self.pending_hash = next_hash;
        self.pending_count += 1;
        Ok(())
    }

    fn scan_journal(&self) -> Result<JournalScan, StorageError> {
        let mut f =
            File::open(self.journal_path()).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        let mut data = Vec::new();
        f.read_to_end(&mut data)
            .map_err(|e| StorageError::Corrupt(e.to_string()))?;

        let mut records = Vec::new();
        let mut record_hashes = Vec::new();
        let mut pos = 0usize;
        let mut cur_hash = [0u8; 32];
        while pos + 4 <= data.len() {
            let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + 32 + len + 32 > data.len() {
                break;
            }
            let prev_hash: Hash32 = data[pos..pos + 32].try_into().unwrap();
            let payload = &data[pos + 32..pos + 32 + len];
            let rec_hash: Hash32 = data[pos + 32 + len..pos + 32 + len + 32]
                .try_into()
                .unwrap();
            pos += 32 + len + 32;

            if prev_hash != cur_hash || rec_hash != record_hash(&cur_hash, payload) {
                break;
            }
            match ciborium::from_reader::<JournalRecord, _>(payload) {
                Ok(rec) => {
                    records.push(rec);
                    record_hashes.push(rec_hash);
                    cur_hash = rec_hash;
                }
                Err(_) => break,
            }
        }
        Ok(JournalScan {
            valid_count: records.len() as u64,
            records,
            record_hashes,
            last_hash: cur_hash,
        })
    }

    fn sync(&mut self) -> Result<(), StorageError> {
        if !self.pending_records.is_empty() {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.journal_path())
                .map_err(|e| StorageError::Corrupt(e.to_string()))?;
            for frame in &self.pending_records {
                f.write_all(frame)
                    .map_err(|e| StorageError::Corrupt(e.to_string()))?;
            }
            f.sync_all()
                .map_err(|e| StorageError::Corrupt(e.to_string()))?;
            self.pending_records.clear();
            self.synced_count = self.pending_count;
            self.synced_hash = self.pending_hash;
            self.synced_bytes = self.pending_bytes;
        }
        for slot in 0..2 {
            if let Some(sb) = self.pending_sbs[slot].take() {
                let bytes = SuperblockFrame::seal(&sb)?;
                let tmp = self.dir.join(format!("superblock_{slot}.tmp"));
                let dst = self.sb_path(slot);
                {
                    let mut f =
                        File::create(&tmp).map_err(|e| StorageError::Corrupt(e.to_string()))?;
                    f.write_all(&bytes)
                        .map_err(|e| StorageError::Corrupt(e.to_string()))?;
                    f.sync_all()
                        .map_err(|e| StorageError::Corrupt(e.to_string()))?;
                }
                fs::rename(&tmp, &dst).map_err(|e| StorageError::Corrupt(e.to_string()))?;
            }
        }
        Ok(())
    }

    fn rollback_pending(&mut self) {
        self.pending_sbs = [None, None];
        self.pending_records.clear();
        self.pending_count = self.synced_count;
        self.pending_hash = self.synced_hash;
        self.pending_bytes = self.synced_bytes;
    }

    fn remaining_units(&self) -> Result<usize, StorageError> {
        Ok(self.max_bytes.saturating_sub(self.pending_bytes))
    }

    fn record_units(&self, rec: &JournalRecord) -> Result<usize, StorageError> {
        let (frame, _) = Self::encode_record(&self.pending_hash, rec)?;
        Ok(frame.len())
    }

    fn close_reserve_units(&self) -> usize {
        600 // conservative reserve for SealingStarted + EpochClosed CBOR frames on FileStorage
    }

    fn dev_reset(&mut self) -> Result<(), StorageError> {
        self.pending_sbs = [None, None];
        self.pending_records.clear();
        self.pending_count = 0;
        self.pending_hash = [0u8; 32];
        self.pending_bytes = 0;
        self.synced_count = 0;
        self.synced_hash = [0u8; 32];
        self.synced_bytes = 0;
        for slot in 0..2 {
            let _ = fs::remove_file(self.sb_path(slot));
        }
        File::create(self.journal_path()).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        Ok(())
    }
}

/// Separate persistent counter file (simulating independent monotonic OWC across state restores).
pub struct FileCounter {
    path: PathBuf,
    mode: CounterMode,
}

impl FileCounter {
    pub fn open(path: impl AsRef<Path>, mode: CounterMode) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        }
        if !path.exists() {
            fs::write(&path, 0u64.to_be_bytes())
                .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        }
        Ok(Self { path, mode })
    }
}

impl MonotonicCounter for FileCounter {
    fn mode(&self) -> CounterMode {
        self.mode
    }

    fn read(&self) -> Result<u64, StorageError> {
        let bytes = fs::read(&self.path).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| StorageError::Corrupt("corrupt counter file".into()))?;
        Ok(u64::from_be_bytes(arr))
    }

    fn increment(&mut self) -> Result<u64, StorageError> {
        let next = self.read()? + 1;
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = File::create(&tmp).map_err(|e| StorageError::Corrupt(e.to_string()))?;
            f.write_all(&next.to_be_bytes())
                .map_err(|e| StorageError::Corrupt(e.to_string()))?;
            f.sync_all()
                .map_err(|e| StorageError::Corrupt(e.to_string()))?;
        }
        fs::rename(&tmp, &self.path).map_err(|e| StorageError::Corrupt(e.to_string()))?;
        Ok(next)
    }
}
