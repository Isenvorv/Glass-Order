use glass_model::record_hash;
use glass_model::{JournalRecord, JournalScan, Storage, StorageError, Superblock};
use glass_proto::digest::{ordering_rule_hash, sha256_tagged, validity_rule_hash, Hash32};
use glass_proto::types::{CounterMode, EpochClose, EpochOpen, EpochState, Receipt, Signed};
use glass_proto::{PLAINTEXT_INTENT_SIZE, PROTOCOL_VERSION, SUITE_ID};
#[cfg(target_os = "xous")]
use keystore_api::{AppKey, Opcode, APPKEY_GUARD};
#[cfg(target_os = "xous")]
use num_traits::ToPrimitive;

const SB0_BASE_SLOT: usize = 136; // 5 slots (160 B)
const SB1_BASE_SLOT: usize = 141; // 5 slots (160 B)
const SB_SLOTS: usize = 5;
const SB_FRAME_LEN: usize = 144; // fits inside 5 * 32 = 160 B
const SB_FRAME_LEN_LEGACY: usize = 136; // pre-B8 Dabao superblock (without accumulated_open_ms)
const JOURNAL_START_SLOT: usize = 146;
const JOURNAL_END_SLOT: usize = 1536; // APPLICATION range is 0..1536 (384..1920)
const SLOT_BYTES: usize = 32;
const REC_MAGIC: &[u8; 4] = b"GORC";
const REC_FRAME_OVERHEAD: usize = 4 + 2 + 32 + 32; // magic(4) + len(2) + prev_hash(32) + rec_hash(32) = 70 B

const KIND_PROVISIONED: u8 = 1;
const KIND_EPOCH_OPENED: u8 = 2;
const KIND_INTENT_ACCEPTED: u8 = 3;
const KIND_SEALING_STARTED: u8 = 4;
const KIND_EPOCH_CLOSED: u8 = 5;
const KIND_INTENT_ACCEPTED_ENC: u8 = 6;

fn zeroize_32(buf: &mut [u8; 32]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

fn chacha20_quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_xor_in_place(key: &[u8; 32], nonce12: &[u8; 12], data: &mut [u8]) {
    const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
    let mut counter: u32 = 1;
    for chunk in data.chunks_mut(64) {
        let mut st = [0u32; 16];
        st[0..4].copy_from_slice(&CONSTANTS);
        for i in 0..8 {
            st[4 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        st[12] = counter;
        for i in 0..3 {
            st[13 + i] = u32::from_le_bytes(nonce12[i * 4..(i + 1) * 4].try_into().unwrap());
        }
        let mut w = st;
        for _ in 0..10 {
            chacha20_quarter_round(&mut w, 0, 4, 8, 12);
            chacha20_quarter_round(&mut w, 1, 5, 9, 13);
            chacha20_quarter_round(&mut w, 2, 6, 10, 14);
            chacha20_quarter_round(&mut w, 3, 7, 11, 15);
            chacha20_quarter_round(&mut w, 0, 5, 10, 15);
            chacha20_quarter_round(&mut w, 1, 6, 11, 12);
            chacha20_quarter_round(&mut w, 2, 7, 8, 13);
            chacha20_quarter_round(&mut w, 3, 4, 9, 14);
        }
        let mut block = [0u8; 64];
        for i in 0..16 {
            let v = w[i].wrapping_add(st[i]);
            block[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
        }
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
        counter = counter.wrapping_add(1);
    }
}

fn wrap_nonce12(epoch: u64, sequence: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&epoch.to_be_bytes()[4..8]);
    n[4..8].copy_from_slice(&sequence.to_be_bytes()[4..8]);
    n
}

fn epoch_wrap_key(wrap_root: &[u8; 32], epoch: u64) -> [u8; 32] {
    sha256_tagged(b"GO-RRAM-WRAP-v1", &[wrap_root, &epoch.to_be_bytes()])
}

/// Measured reserve for SealingStarted (3 slots) + EpochClosed (15 slots) = 18 slots (576 B).
pub const CLOSE_RESERVE_SLOTS: usize = 18;

/// Encode Superblock into a fixed 144-byte binary frame (fits in 5 x 32-byte slots = 160 bytes).
fn encode_superblock(sb: &Superblock) -> [u8; SB_SLOTS * SLOT_BYTES] {
    let mut out = [0u8; SB_SLOTS * SLOT_BYTES];
    out[0..4].copy_from_slice(b"GOSB");
    out[4] = sb.format_version;
    out[5] = sb.state.as_u8();
    out[6] = sb.counter_mode.as_u8();
    out[7] = u8::from(sb.rollback_detected);
    out[8..16].copy_from_slice(&sb.generation.to_be_bytes());
    out[16..24].copy_from_slice(&sb.epoch.to_be_bytes());
    out[24..32].copy_from_slice(&sb.counter_anchor.to_be_bytes());
    out[32..40].copy_from_slice(&sb.journal_head_count.to_be_bytes());
    out[40..72].copy_from_slice(&sb.previous_close_hash);
    out[72..104].copy_from_slice(&sb.last_record_hash);
    out[104..112].copy_from_slice(&sb.accumulated_open_ms.to_be_bytes());
    let chk = sha256_tagged(b"GO-SB-v2", &[&out[4..112]]);
    out[112..SB_FRAME_LEN].copy_from_slice(&chk);
    out
}

fn decode_superblock(raw: &[u8; SB_SLOTS * SLOT_BYTES]) -> Option<Superblock> {
    if &raw[0..4] != b"GOSB" {
        return None;
    }
    let expected_v2 = sha256_tagged(b"GO-SB-v2", &[&raw[4..112]]);
    let acc_ms = if raw[112..SB_FRAME_LEN] == expected_v2 {
        u64::from_be_bytes(raw[104..112].try_into().ok()?)
    } else {
        // Flaw #6: Upgrade-compatible decode for legacy 136-byte pre-B8 superblocks on Dabao.
        let expected_legacy = sha256_tagged(b"GO-SB-v2", &[&raw[4..104]]);
        if raw[104..SB_FRAME_LEN_LEGACY] != expected_legacy {
            return None;
        }
        0
    };
    Some(Superblock {
        format_version: raw[4],
        state: EpochState::from_u8(raw[5])?,
        counter_mode: CounterMode::from_u8(raw[6])?,
        rollback_detected: raw[7] != 0,
        generation: u64::from_be_bytes(raw[8..16].try_into().ok()?),
        epoch: u64::from_be_bytes(raw[16..24].try_into().ok()?),
        counter_anchor: u64::from_be_bytes(raw[24..32].try_into().ok()?),
        journal_head_count: u64::from_be_bytes(raw[32..40].try_into().ok()?),
        previous_close_hash: raw[40..72].try_into().ok()?,
        last_record_hash: raw[72..104].try_into().ok()?,
        accumulated_open_ms: acc_ms,
    })
}

#[derive(Clone, Copy)]
struct EpochContext {
    protocol_version: u8,
    suite_id: u8,
    device_id: Hash32,
    counter_mode: Option<CounterMode>,
    validity_rule_hash: Hash32,
    ordering_rule_hash: Hash32,
    build_id: Hash32,
}

impl Default for EpochContext {
    fn default() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            device_id: [0u8; 32],
            counter_mode: None,
            validity_rule_hash: validity_rule_hash(),
            ordering_rule_hash: ordering_rule_hash(),
            build_id: [0u8; 32],
        }
    }
}

fn encode_compact_record(rec: &JournalRecord) -> Option<Vec<u8>> {
    encode_compact_record_with_wrap(rec, None)
}

fn encode_compact_record_with_wrap(
    rec: &JournalRecord,
    wrap_root: Option<&[u8; 32]>,
) -> Option<Vec<u8>> {
    match rec {
        JournalRecord::DeviceProvisioned {
            device_id,
            counter_value,
        } => {
            // 1 + 32 + 8 = 41 B (+70 = 111 B -> 4 slots)
            let mut p = Vec::with_capacity(41);
            p.push(KIND_PROVISIONED);
            p.extend_from_slice(device_id);
            p.extend_from_slice(&counter_value.to_be_bytes());
            Some(p)
        }
        JournalRecord::EpochOpened {
            epoch,
            beacon,
            open,
        } => {
            if open.signature.len() != 64 {
                return None;
            }
            // 1 + 8 + 32 + 299 + 64 = 404 B (+70 = 474 B -> 15 slots)
            let mut p = Vec::with_capacity(404);
            p.push(KIND_EPOCH_OPENED);
            p.extend_from_slice(&epoch.to_be_bytes());
            p.extend_from_slice(beacon);
            p.extend_from_slice(&open.body.encode_fixed());
            p.extend_from_slice(&open.signature);
            Some(p)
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
            if intent_bytes.len() != PLAINTEXT_INTENT_SIZE || receipt.signature.len() != 64 {
                return None;
            }
            // 1 + 8 + 8 + 32 + 32 + 256 + 32 + 8 + 64 = 441 B (+70 = 511 B -> 16 slots)
            let mut p = Vec::with_capacity(441);
            p.push(if wrap_root.is_some() {
                KIND_INTENT_ACCEPTED_ENC
            } else {
                KIND_INTENT_ACCEPTED
            });
            p.extend_from_slice(&epoch.to_be_bytes());
            p.extend_from_slice(&sequence.to_be_bytes());
            p.extend_from_slice(tx_id);
            p.extend_from_slice(cell_hash);
            p.extend_from_slice(intent_bytes);
            if let Some(root) = wrap_root {
                let mut key = epoch_wrap_key(root, *epoch);
                let nonce = wrap_nonce12(*epoch, *sequence);
                chacha20_xor_in_place(&key, &nonce, &mut p[81..337]);
                zeroize_32(&mut key);
            }
            p.extend_from_slice(transcript_root);
            p.extend_from_slice(&counter_value.to_be_bytes());
            p.extend_from_slice(&receipt.signature);
            Some(p)
        }
        JournalRecord::SealingStarted { epoch } => {
            // 1 + 8 = 9 B (+70 = 79 B -> 3 slots)
            let mut p = Vec::with_capacity(9);
            p.push(KIND_SEALING_STARTED);
            p.extend_from_slice(&epoch.to_be_bytes());
            Some(p)
        }
        JournalRecord::EpochClosed {
            epoch,
            close_hash,
            close,
        } => {
            if close.signature.len() != 64 {
                return None;
            }
            // 1 + 8 + 32 + 299 + 64 = 404 B (+70 = 474 B -> 15 slots)
            let mut p = Vec::with_capacity(404);
            p.push(KIND_EPOCH_CLOSED);
            p.extend_from_slice(&epoch.to_be_bytes());
            p.extend_from_slice(close_hash);
            p.extend_from_slice(&close.body.encode_fixed());
            p.extend_from_slice(&close.signature);
            Some(p)
        }
    }
}

#[cfg_attr(target_os = "xous", allow(dead_code))]
fn decode_compact_record(p: &[u8], ctx: &EpochContext) -> Option<JournalRecord> {
    decode_compact_record_with_wrap(p, ctx, None)
}

fn decode_compact_record_with_wrap(
    p: &[u8],
    ctx: &EpochContext,
    wrap_root: Option<&[u8; 32]>,
) -> Option<JournalRecord> {
    let kind = *p.first()?;
    match kind {
        KIND_PROVISIONED if p.len() == 41 => Some(JournalRecord::DeviceProvisioned {
            device_id: p[1..33].try_into().ok()?,
            counter_value: u64::from_be_bytes(p[33..41].try_into().ok()?),
        }),
        KIND_EPOCH_OPENED if p.len() == 404 => {
            let epoch = u64::from_be_bytes(p[1..9].try_into().ok()?);
            let beacon: Hash32 = p[9..41].try_into().ok()?;
            let body = EpochOpen::decode_fixed(&p[41..340]).ok()?;
            let signature = p[340..404].to_vec();
            Some(JournalRecord::EpochOpened {
                epoch,
                beacon,
                open: Signed { body, signature },
            })
        }
        KIND_INTENT_ACCEPTED | KIND_INTENT_ACCEPTED_ENC if p.len() == 441 => {
            let epoch = u64::from_be_bytes(p[1..9].try_into().ok()?);
            let sequence = u64::from_be_bytes(p[9..17].try_into().ok()?);
            let tx_id: Hash32 = p[17..49].try_into().ok()?;
            let cell_hash: Hash32 = p[49..81].try_into().ok()?;
            let mut intent_bytes = p[81..337].to_vec();
            if kind == KIND_INTENT_ACCEPTED_ENC {
                let root = wrap_root?;
                let mut key = epoch_wrap_key(root, epoch);
                let nonce = wrap_nonce12(epoch, sequence);
                chacha20_xor_in_place(&key, &nonce, &mut intent_bytes);
                zeroize_32(&mut key);
            }
            let transcript_root: Hash32 = p[337..369].try_into().ok()?;
            let counter_value = u64::from_be_bytes(p[369..377].try_into().ok()?);
            let signature = p[377..441].to_vec();
            Some(JournalRecord::IntentAccepted {
                epoch,
                sequence,
                tx_id,
                cell_hash,
                intent_bytes,
                transcript_root,
                counter_value,
                receipt: Signed {
                    body: Receipt {
                        protocol_version: ctx.protocol_version,
                        suite_id: ctx.suite_id,
                        device_id: ctx.device_id,
                        epoch,
                        sequence,
                        tx_id,
                        cell_hash,
                        accepted_count: sequence,
                        transcript_root,
                        counter_value,
                        counter_mode: ctx.counter_mode.unwrap_or(CounterMode::Epoch),
                        validity_rule_hash: ctx.validity_rule_hash,
                        ordering_rule_hash: ctx.ordering_rule_hash,
                        build_id: ctx.build_id,
                    },
                    signature,
                },
            })
        }
        KIND_SEALING_STARTED if p.len() == 9 => Some(JournalRecord::SealingStarted {
            epoch: u64::from_be_bytes(p[1..9].try_into().ok()?),
        }),
        KIND_EPOCH_CLOSED if p.len() == 404 => {
            let epoch = u64::from_be_bytes(p[1..9].try_into().ok()?);
            let close_hash: Hash32 = p[9..41].try_into().ok()?;
            let body = EpochClose::decode_fixed(&p[41..340]).ok()?;
            let signature = p[340..404].to_vec();
            Some(JournalRecord::EpochClosed {
                epoch,
                close_hash,
                close: Signed { body, signature },
            })
        }
        _ => None,
    }
}

fn frame_slots(payload_len: usize) -> usize {
    let total = REC_FRAME_OVERHEAD + payload_len;
    (total + SLOT_BYTES - 1) / SLOT_BYTES
}

pub trait SlotBackend {
    fn read_slot(&self, index: usize) -> Result<[u8; SLOT_BYTES], StorageError>;
    fn write_slot(&mut self, index: usize, data: &[u8; SLOT_BYTES]) -> Result<(), StorageError>;
}

#[cfg(target_os = "xous")]
pub struct XousSlotBackend {
    conn: xous::CID,
}

#[cfg(target_os = "xous")]
impl SlotBackend for XousSlotBackend {
    fn read_slot(&self, index: usize) -> Result<[u8; SLOT_BYTES], StorageError> {
        crate::crumb(crate::diag::Tag::KeysRead, index as u32);
        let mut buf = xous_ipc::Buffer::into_buf(AppKey::ReadRequest {
            guard: APPKEY_GUARD,
            index,
        })
        .map_err(|_| StorageError::Corrupt("ipc alloc".into()))?;
        buf.lend_mut(self.conn, Opcode::AppKeyOp.to_u32().unwrap())
            .map_err(|_| StorageError::Corrupt("keystore read ipc".into()))?;
        match buf
            .to_original::<AppKey, _>()
            .map_err(|_| StorageError::Corrupt("keystore read decode".into()))?
        {
            AppKey::ReadResponse { data } => Ok(data),
            AppKey::AccessDenied => Err(StorageError::Corrupt("keystore read denied".into())),
            _ => Err(StorageError::Corrupt("keystore read err".into())),
        }
    }

    fn write_slot(&mut self, index: usize, data: &[u8; SLOT_BYTES]) -> Result<(), StorageError> {
        crate::crumb(crate::diag::Tag::KeysWrite, index as u32);
        let mut buf = xous_ipc::Buffer::into_buf(AppKey::Write {
            guard: APPKEY_GUARD,
            index,
            data: *data,
        })
        .map_err(|_| StorageError::Corrupt("ipc alloc".into()))?;
        buf.lend_mut(self.conn, Opcode::AppKeyOp.to_u32().unwrap())
            .map_err(|_| StorageError::Corrupt("keystore write ipc".into()))?;
        match buf
            .to_original::<AppKey, _>()
            .map_err(|_| StorageError::Corrupt("keystore write decode".into()))?
        {
            AppKey::Success => Ok(()),
            AppKey::AccessDenied => Err(StorageError::Corrupt("keystore write denied".into())),
            _ => Err(StorageError::Corrupt("keystore write err".into())),
        }
    }
}

pub struct RramSlotStorage<B: SlotBackend> {
    backend: B,
    wrap_root: Option<[u8; 32]>,
    next_slot: usize,
    pending_sbs: [Option<Superblock>; 2],
    pending_records: Vec<Vec<u8>>,
    pending_count: u64,
    pending_hash: Hash32,
    synced_slot: usize,
    synced_count: u64,
    synced_hash: Hash32,
}

#[cfg(target_os = "xous")]
impl RramSlotStorage<XousSlotBackend> {
    pub fn open_with_wrap_root(
        conn: xous::CID,
        wrap_root: Option<[u8; 32]>,
    ) -> Result<Self, StorageError> {
        Self::open_with_backend_wrapped(XousSlotBackend { conn }, wrap_root)
    }

    pub fn open_corrupt_fallback(conn: xous::CID) -> Self {
        Self::empty_with_backend(XousSlotBackend { conn })
    }
}

impl<B: SlotBackend> RramSlotStorage<B> {
    pub fn empty_with_backend(backend: B) -> Self {
        Self {
            backend,
            wrap_root: None,
            next_slot: JOURNAL_START_SLOT,
            pending_sbs: [None, None],
            pending_records: Vec::new(),
            pending_count: 0,
            pending_hash: [0u8; 32],
            synced_slot: JOURNAL_START_SLOT,
            synced_count: 0,
            synced_hash: [0u8; 32],
        }
    }

    #[cfg_attr(target_os = "xous", allow(dead_code))]
    pub fn open_with_backend(backend: B) -> Result<Self, StorageError> {
        Self::open_with_backend_wrapped(backend, None)
    }

    pub fn open_with_backend_wrapped(
        backend: B,
        wrap_root: Option<[u8; 32]>,
    ) -> Result<Self, StorageError> {
        let mut st = Self::empty_with_backend(backend);
        st.wrap_root = wrap_root;
        let (scan, end_slot) = st.scan_all_records()?;
        st.next_slot = end_slot;
        st.pending_count = scan.valid_count;
        st.pending_hash = scan.last_hash;
        st.synced_slot = end_slot;
        st.synced_count = scan.valid_count;
        st.synced_hash = scan.last_hash;
        Ok(st)
    }

    fn read_slot(&self, index: usize) -> Result<[u8; SLOT_BYTES], StorageError> {
        self.backend.read_slot(index)
    }

    fn write_slot(&mut self, index: usize, data: &[u8; SLOT_BYTES]) -> Result<(), StorageError> {
        self.backend.write_slot(index, data)
    }

    fn scan_all_records(&self) -> Result<(JournalScan, usize), StorageError> {
        let mut out = Vec::new();
        let mut record_hashes = Vec::new();
        let mut slot = JOURNAL_START_SLOT;
        let mut cur_hash = [0u8; 32];
        let mut ctx = EpochContext::default();
        while slot + 2 <= JOURNAL_END_SLOT {
            let s0 = self.read_slot(slot)?;
            if &s0[..4] != REC_MAGIC {
                break;
            }
            let payload_len = u16::from_be_bytes([s0[4], s0[5]]) as usize;
            let num_slots = frame_slots(payload_len);
            if payload_len == 0 || slot + num_slots > JOURNAL_END_SLOT {
                break;
            }
            let mut raw = Vec::with_capacity(num_slots * SLOT_BYTES);
            raw.extend_from_slice(&s0);
            for s in 1..num_slots {
                raw.extend_from_slice(&self.read_slot(slot + s)?);
            }
            let prev_hash: Hash32 = raw[6..38].try_into().unwrap();
            let payload = &raw[38..38 + payload_len];
            let rec_hash: Hash32 = raw[38 + payload_len..38 + payload_len + 32]
                .try_into()
                .unwrap();
            if prev_hash != cur_hash || rec_hash != record_hash(&cur_hash, payload) {
                break;
            }
            let Some(rec) = decode_compact_record_with_wrap(payload, &ctx, self.wrap_root.as_ref())
            else {
                break;
            };
            if let JournalRecord::EpochOpened { ref open, .. } = rec {
                ctx = EpochContext {
                    protocol_version: open.body.protocol_version,
                    suite_id: open.body.suite_id,
                    device_id: open.body.device_id,
                    counter_mode: Some(open.body.counter_mode),
                    validity_rule_hash: open.body.validity_rule_hash,
                    ordering_rule_hash: open.body.ordering_rule_hash,
                    build_id: open.body.build_id,
                };
            }
            cur_hash = rec_hash;
            record_hashes.push(rec_hash);
            out.push(rec);
            slot += num_slots;
        }
        Ok((
            JournalScan {
                valid_count: out.len() as u64,
                records: out,
                record_hashes,
                last_hash: cur_hash,
            },
            slot,
        ))
    }
}

impl<B: SlotBackend> Storage for RramSlotStorage<B> {
    fn read_superblock(&self, slot: usize) -> Result<Option<Superblock>, StorageError> {
        if slot >= 2 {
            return Err(StorageError::Corrupt("invalid superblock slot".into()));
        }
        let base = if slot == 0 {
            SB0_BASE_SLOT
        } else {
            SB1_BASE_SLOT
        };
        let mut raw = [0u8; SB_SLOTS * SLOT_BYTES];
        for i in 0..SB_SLOTS {
            raw[i * SLOT_BYTES..(i + 1) * SLOT_BYTES].copy_from_slice(&self.read_slot(base + i)?);
        }
        Ok(decode_superblock(&raw))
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
        let payload = encode_compact_record_with_wrap(rec, self.wrap_root.as_ref())
            .ok_or_else(|| StorageError::Corrupt("unencodable rram record".into()))?;
        let new_slots = frame_slots(payload.len());
        let pending_slots: usize = self
            .pending_records
            .iter()
            .map(|f| (f.len() + SLOT_BYTES - 1) / SLOT_BYTES)
            .sum();
        if self.next_slot + pending_slots + new_slots > JOURNAL_END_SLOT {
            return Err(StorageError::Full);
        }
        let next_hash = record_hash(&self.pending_hash, &payload);
        let mut frame = Vec::with_capacity(REC_FRAME_OVERHEAD + payload.len());
        frame.extend_from_slice(REC_MAGIC);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&self.pending_hash);
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&next_hash);
        self.pending_records.push(frame);
        self.pending_hash = next_hash;
        self.pending_count += 1;
        Ok(())
    }

    fn scan_journal(&self) -> Result<JournalScan, StorageError> {
        let (scan, _) = self.scan_all_records()?;
        Ok(scan)
    }

    fn sync(&mut self) -> Result<(), StorageError> {
        let total_slots: usize = self
            .pending_records
            .iter()
            .map(|f| (f.len() + SLOT_BYTES - 1) / SLOT_BYTES)
            .sum();
        if self.next_slot + total_slots > JOURNAL_END_SLOT {
            return Err(StorageError::Full);
        }
        let mut write_slot_cursor = self.next_slot;
        for frame in &self.pending_records {
            let num_slots = (frame.len() + SLOT_BYTES - 1) / SLOT_BYTES;
            for s in 0..num_slots {
                let mut pkt = [0u8; SLOT_BYTES];
                let start = s * SLOT_BYTES;
                let end = (start + SLOT_BYTES).min(frame.len());
                pkt[..end - start].copy_from_slice(&frame[start..end]);
                self.backend.write_slot(write_slot_cursor + s, &pkt)?;
            }
            write_slot_cursor += num_slots;
        }
        // Write superblocks BEFORE advancing in-memory synced_* state so a superblock
        // write failure never leaves in-memory state ahead of on-flash superblocks.
        for slot in 0..2 {
            if let Some(sb) = &self.pending_sbs[slot] {
                let buf = encode_superblock(sb);
                let base = if slot == 0 {
                    SB0_BASE_SLOT
                } else {
                    SB1_BASE_SLOT
                };
                for i in 0..SB_SLOTS {
                    let mut pkt = [0u8; SLOT_BYTES];
                    pkt.copy_from_slice(&buf[i * SLOT_BYTES..(i + 1) * SLOT_BYTES]);
                    self.backend.write_slot(base + i, &pkt)?;
                }
            }
        }
        self.pending_sbs = [None, None];
        self.pending_records.clear();
        self.next_slot = write_slot_cursor;
        self.synced_slot = write_slot_cursor;
        self.synced_count = self.pending_count;
        self.synced_hash = self.pending_hash;
        Ok(())
    }

    fn rollback_pending(&mut self) {
        self.pending_sbs = [None, None];
        self.pending_records.clear();
        self.next_slot = self.synced_slot;
        self.pending_count = self.synced_count;
        self.pending_hash = self.synced_hash;
    }

    fn remaining_units(&self) -> Result<usize, StorageError> {
        let pending_slots: usize = self
            .pending_records
            .iter()
            .map(|f| (f.len() + SLOT_BYTES - 1) / SLOT_BYTES)
            .sum();
        Ok(JOURNAL_END_SLOT.saturating_sub(self.next_slot + pending_slots))
    }

    fn record_units(&self, rec: &JournalRecord) -> Result<usize, StorageError> {
        let payload = encode_compact_record(rec)
            .ok_or_else(|| StorageError::Corrupt("unencodable rram record".into()))?;
        Ok(frame_slots(payload.len()))
    }

    fn close_reserve_units(&self) -> usize {
        CLOSE_RESERVE_SLOTS
    }

    fn dev_reset(&mut self) -> Result<(), StorageError> {
        self.pending_sbs = [None, None];
        self.pending_records.clear();
        self.pending_count = 0;
        self.pending_hash = [0u8; 32];
        self.next_slot = JOURNAL_START_SLOT;
        self.synced_slot = JOURNAL_START_SLOT;
        self.synced_count = 0;
        self.synced_hash = [0u8; 32];
        let zero = [0u8; SLOT_BYTES];
        for s in SB0_BASE_SLOT..=JOURNAL_START_SLOT + 1 {
            let _ = self.write_slot(s, &zero);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use glass_proto::digest::beacon_commitment;

    #[test]
    fn superblock_binary_codec_fits_and_roundtrips() {
        assert!(SB_FRAME_LEN <= SB_SLOTS * SLOT_BYTES);
        let sb = Superblock {
            format_version: PROTOCOL_VERSION,
            state: EpochState::Open,
            counter_mode: CounterMode::Epoch,
            rollback_detected: false,
            generation: 7,
            epoch: 3,
            counter_anchor: 2,
            journal_head_count: 14,
            previous_close_hash: [0xAB; 32],
            last_record_hash: [0xCD; 32],
            accumulated_open_ms: 12_345,
        };
        let mut raw = encode_superblock(&sb);
        let decoded = decode_superblock(&raw).expect("valid superblock");
        assert_eq!(decoded, sb);

        raw[10] ^= 1;
        assert!(decode_superblock(&raw).is_none());
    }

    #[test]
    fn measured_rram_record_slot_budgets_match_close_reserve() {
        let dev_id = [0x42; 32];
        let build_id = [0x99; 32];
        let ctx = EpochContext {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            device_id: dev_id,
            counter_mode: Some(CounterMode::Epoch),
            validity_rule_hash: validity_rule_hash(),
            ordering_rule_hash: ordering_rule_hash(),
            build_id,
        };

        let open_rec = JournalRecord::EpochOpened {
            epoch: 1,
            beacon: [0x77; 32],
            open: Signed {
                body: EpochOpen {
                    protocol_version: PROTOCOL_VERSION,
                    suite_id: SUITE_ID,
                    device_id: dev_id,
                    epoch: 1,
                    previous_close_hash: [0; 32],
                    opening_counter_value: 0,
                    counter_mode: CounterMode::Epoch,
                    opened_at_ms: 1000,
                    min_window_ms: 1000,
                    max_window_ms: glass_proto::DEFAULT_MAX_EPOCH_WINDOW_MS,
                    beacon_commitment: beacon_commitment(&[0x77; 32]),
                    validity_rule_hash: validity_rule_hash(),
                    ordering_rule_hash: ordering_rule_hash(),
                    build_id,
                    boot_report_hash: [0xBB; 32],
                    encryption_epoch_public_key: [0x22; 32],
                },
                signature: vec![0x55; 64],
            },
        };
        let open_p = encode_compact_record(&open_rec).unwrap();
        assert_eq!(frame_slots(open_p.len()), 15);
        assert_eq!(decode_compact_record(&open_p, &ctx).unwrap(), open_rec);

        let seal_rec = JournalRecord::SealingStarted { epoch: 1 };
        let seal_p = encode_compact_record(&seal_rec).unwrap();
        let seal_slots = frame_slots(seal_p.len());
        assert_eq!(seal_slots, 3);
        assert_eq!(decode_compact_record(&seal_p, &ctx).unwrap(), seal_rec);

        let close_rec = JournalRecord::EpochClosed {
            epoch: 1,
            close_hash: [0x66; 32],
            close: Signed {
                body: EpochClose {
                    protocol_version: PROTOCOL_VERSION,
                    suite_id: SUITE_ID,
                    device_id: dev_id,
                    epoch: 1,
                    previous_close_hash: [0; 32],
                    opening_counter_value: 0,
                    closing_counter_value: 1,
                    counter_mode: CounterMode::Epoch,
                    closed_at_ms: 2500,
                    beacon: [0x77; 32],
                    accepted_count: 1,
                    final_transcript_root: [0x33; 32],
                    ordered_list_hash: [0x44; 32],
                    validity_rule_hash: validity_rule_hash(),
                    ordering_rule_hash: ordering_rule_hash(),
                    build_id,
                },
                signature: vec![0x88; 64],
            },
        };
        let close_p = encode_compact_record(&close_rec).unwrap();
        let close_slots = frame_slots(close_p.len());
        assert_eq!(close_slots, 15);
        assert_eq!(decode_compact_record(&close_p, &ctx).unwrap(), close_rec);
        assert_eq!(seal_slots + close_slots, CLOSE_RESERVE_SLOTS);

        let intent_rec = JournalRecord::IntentAccepted {
            epoch: 1,
            sequence: 1,
            tx_id: [0x11; 32],
            cell_hash: [0x22; 32],
            intent_bytes: vec![0x55; PLAINTEXT_INTENT_SIZE],
            transcript_root: [0x33; 32],
            counter_value: 0,
            receipt: Signed {
                body: Receipt {
                    protocol_version: PROTOCOL_VERSION,
                    suite_id: SUITE_ID,
                    device_id: dev_id,
                    epoch: 1,
                    sequence: 1,
                    tx_id: [0x11; 32],
                    cell_hash: [0x22; 32],
                    accepted_count: 1,
                    transcript_root: [0x33; 32],
                    counter_value: 0,
                    counter_mode: CounterMode::Epoch,
                    validity_rule_hash: validity_rule_hash(),
                    ordering_rule_hash: ordering_rule_hash(),
                    build_id,
                },
                signature: vec![0x77; 64],
            },
        };
        let intent_p = encode_compact_record(&intent_rec).unwrap();
        assert_eq!(frame_slots(intent_p.len()), 16);
        assert_eq!(decode_compact_record(&intent_p, &ctx).unwrap(), intent_rec);
    }

    #[test]
    fn flaw6_old_136byte_superblock_upgrades_to_closed() {
        // Legacy pre-B8 Dabao 136-byte Superblock layout (no accumulated_open_ms at 104..112; SHA at 104..136).
        let prev_hash = [0xAB; 32];
        let last_hash = [0xCD; 32];
        let mut legacy = [0u8; SB_SLOTS * SLOT_BYTES];
        legacy[0..4].copy_from_slice(b"GOSB");
        legacy[4] = PROTOCOL_VERSION;
        legacy[5] = EpochState::Closed.as_u8();
        legacy[6] = CounterMode::Epoch.as_u8();
        legacy[7] = 0; // rollback_detected = false
        legacy[8..16].copy_from_slice(&5u64.to_be_bytes()); // generation
        legacy[16..24].copy_from_slice(&1u64.to_be_bytes()); // epoch = 1
        legacy[24..32].copy_from_slice(&1u64.to_be_bytes()); // counter_anchor = 1
        legacy[32..40].copy_from_slice(&4u64.to_be_bytes()); // journal_head_count = 4
        legacy[40..72].copy_from_slice(&prev_hash);
        legacy[72..104].copy_from_slice(&last_hash);
        let chk = sha256_tagged(b"GO-SB-v2", &[&legacy[4..104]]);
        legacy[104..SB_FRAME_LEN_LEGACY].copy_from_slice(&chk);

        let sb =
            decode_superblock(&legacy).expect("legacy 136-byte superblock must decode cleanly");
        assert_eq!(sb.epoch, 1);
        assert_eq!(sb.state, EpochState::Closed);
        assert_eq!(sb.generation, 5);
        assert_eq!(sb.counter_anchor, 1);
        assert_eq!(sb.journal_head_count, 4);
        assert_eq!(sb.accumulated_open_ms, 0);
        assert!(!sb.rollback_detected);

        // Corrupting legacy checksum still returns None.
        legacy[10] ^= 1;
        assert!(decode_superblock(&legacy).is_none());
    }

    #[derive(Clone)]
    struct MemSlotBackend {
        slots: std::collections::BTreeMap<usize, [u8; SLOT_BYTES]>,
        fail_write_slot: Option<usize>,
        write_log: Vec<usize>,
    }

    impl MemSlotBackend {
        fn new() -> Self {
            Self {
                slots: std::collections::BTreeMap::new(),
                fail_write_slot: None,
                write_log: Vec::new(),
            }
        }
    }

    impl SlotBackend for MemSlotBackend {
        fn read_slot(&self, index: usize) -> Result<[u8; SLOT_BYTES], StorageError> {
            Ok(*self.slots.get(&index).unwrap_or(&[0xFFu8; SLOT_BYTES]))
        }
        fn write_slot(
            &mut self,
            index: usize,
            data: &[u8; SLOT_BYTES],
        ) -> Result<(), StorageError> {
            self.write_log.push(index);
            if self.fail_write_slot == Some(index) {
                return Err(StorageError::Corrupt("injected write failure".into()));
            }
            self.slots.insert(index, *data);
            Ok(())
        }
    }

    #[test]
    fn rram_storage_golden_bytes_layout() {
        let mut st = RramSlotStorage::open_with_backend(MemSlotBackend::new()).unwrap();
        let dev_id = [0x11; 32];
        st.append_record(&JournalRecord::DeviceProvisioned {
            device_id: dev_id,
            counter_value: 0,
        })
        .unwrap();
        let sb = Superblock {
            format_version: PROTOCOL_VERSION,
            state: EpochState::Idle,
            counter_mode: CounterMode::Epoch,
            rollback_detected: false,
            generation: 1,
            epoch: 0,
            counter_anchor: 0,
            journal_head_count: 1,
            previous_close_hash: [0u8; 32],
            last_record_hash: [0u8; 32],
            accumulated_open_ms: 0,
        };
        st.write_superblock(0, &sb).unwrap();
        st.sync().unwrap();

        // Golden layout checks: SB0 at 136..141 with GOSB magic; record at 146..150 with GORC magic
        assert_eq!(&st.read_slot(SB0_BASE_SLOT).unwrap()[0..4], b"GOSB");
        assert_eq!(&st.read_slot(JOURNAL_START_SLOT).unwrap()[0..4], b"GORC");
        assert_eq!(st.synced_slot, JOURNAL_START_SLOT + 4);
        assert_eq!(st.read_superblock(0).unwrap().unwrap().generation, 1);
    }

    #[test]
    fn rram_storage_sync_superblock_failure_preserves_in_memory_vs_flash_state() {
        let mut backend = MemSlotBackend::new();
        backend.fail_write_slot = Some(SB0_BASE_SLOT + 2);
        let mut st = RramSlotStorage::open_with_backend(backend).unwrap();

        st.append_record(&JournalRecord::DeviceProvisioned {
            device_id: [0x22; 32],
            counter_value: 0,
        })
        .unwrap();
        let sb = Superblock {
            format_version: PROTOCOL_VERSION,
            state: EpochState::Idle,
            counter_mode: CounterMode::Epoch,
            rollback_detected: false,
            generation: 1,
            epoch: 0,
            counter_anchor: 0,
            journal_head_count: 1,
            previous_close_hash: [0u8; 32],
            last_record_hash: [0u8; 32],
            accumulated_open_ms: 0,
        };
        st.write_superblock(0, &sb).unwrap();
        assert!(st.sync().is_err());

        // In-memory synced_slot/synced_count MUST NOT advance when SB write fails
        assert_eq!(st.synced_slot, JOURNAL_START_SLOT);
        assert_eq!(st.synced_count, 0);
        // Flash superblock must still be absent (partial write fails checksum)
        assert!(st.read_superblock(0).unwrap().is_none());

        // Clear fault and retry sync: must converge cleanly
        st.backend.fail_write_slot = None;
        st.sync().unwrap();
        assert_eq!(st.synced_slot, JOURNAL_START_SLOT + 4);
        assert_eq!(st.synced_count, 1);
        assert_eq!(st.read_superblock(0).unwrap().unwrap().generation, 1);
    }

    #[test]
    fn rram_storage_tear_between_sb0_and_sb1_recovers_latest_valid() {
        let mut st = RramSlotStorage::open_with_backend(MemSlotBackend::new()).unwrap();
        let make_sb = |generation: u64, epoch: u64, state: EpochState| Superblock {
            format_version: PROTOCOL_VERSION,
            state,
            counter_mode: CounterMode::Epoch,
            rollback_detected: false,
            generation,
            epoch,
            counter_anchor: epoch,
            journal_head_count: 1,
            previous_close_hash: [0u8; 32],
            last_record_hash: [0u8; 32],
            accumulated_open_ms: 0,
        };
        st.write_superblock(0, &make_sb(1, 0, EpochState::Idle))
            .unwrap();
        st.sync().unwrap();
        st.write_superblock(1, &make_sb(2, 1, EpochState::Open))
            .unwrap();
        st.sync().unwrap();

        // Simulate power loss mid-write while updating slot 0 to generation 3.
        st.backend.fail_write_slot = Some(SB0_BASE_SLOT + 1);
        st.write_superblock(0, &make_sb(3, 1, EpochState::Closed))
            .unwrap();
        assert!(st.sync().is_err());

        // Reopen from flash backend: slot 0 is torn (None), slot 1 remains intact at generation 2 (Open, not SafeReadOnly).
        let backend = std::mem::replace(&mut st.backend, MemSlotBackend::new());
        let recovered = RramSlotStorage::open_with_backend(backend).unwrap();
        assert!(recovered.read_superblock(0).unwrap().is_none());
        let sb1 = recovered.read_superblock(1).unwrap().unwrap();
        assert_eq!(sb1.generation, 2);
        assert_eq!(sb1.state, EpochState::Open);
        assert!(!sb1.rollback_detected);
    }

    #[test]
    fn rram_storage_sync_writes_journal_records_before_superblocks() {
        let mut st = RramSlotStorage::open_with_backend(MemSlotBackend::new()).unwrap();
        st.append_record(&JournalRecord::DeviceProvisioned {
            device_id: [0x33; 32],
            counter_value: 0,
        })
        .unwrap();
        st.write_superblock(
            0,
            &Superblock {
                format_version: PROTOCOL_VERSION,
                state: EpochState::Idle,
                counter_mode: CounterMode::Epoch,
                rollback_detected: false,
                generation: 1,
                epoch: 0,
                counter_anchor: 0,
                journal_head_count: 1,
                previous_close_hash: [0u8; 32],
                last_record_hash: [0u8; 32],
                accumulated_open_ms: 0,
            },
        )
        .unwrap();
        st.sync().unwrap();

        let last_journal_pos = st
            .backend
            .write_log
            .iter()
            .rposition(|&slot| slot >= JOURNAL_START_SLOT)
            .expect("journal write logged");
        let first_sb_pos = st
            .backend
            .write_log
            .iter()
            .position(|&slot| slot < JOURNAL_START_SLOT)
            .expect("superblock write logged");
        assert!(
            last_journal_pos < first_sb_pos,
            "journal records must be written before superblock slots (log={:?})",
            st.backend.write_log
        );
    }

    #[test]
    fn rram_storage_wrapped_intents_encrypt_at_rest_and_read_legacy_plaintext() {
        let secret_msg = b"TOP-SECRET-INTENT-PAYLOAD-42";
        let mut intent_bytes = vec![0u8; PLAINTEXT_INTENT_SIZE];
        intent_bytes[..secret_msg.len()].copy_from_slice(secret_msg);

        let wrap_root = [0x5Au8; 32];
        let legacy_rec = JournalRecord::IntentAccepted {
            epoch: 1,
            sequence: 1,
            tx_id: [0x11; 32],
            cell_hash: [0x22; 32],
            intent_bytes: vec![0xAA; PLAINTEXT_INTENT_SIZE],
            transcript_root: [0x33; 32],
            counter_value: 1,
            receipt: Signed {
                body: Receipt {
                    protocol_version: PROTOCOL_VERSION,
                    suite_id: SUITE_ID,
                    device_id: [0u8; 32],
                    epoch: 1,
                    sequence: 1,
                    tx_id: [0x11; 32],
                    cell_hash: [0x22; 32],
                    accepted_count: 1,
                    transcript_root: [0x33; 32],
                    counter_value: 1,
                    counter_mode: CounterMode::Epoch,
                    validity_rule_hash: validity_rule_hash(),
                    ordering_rule_hash: ordering_rule_hash(),
                    build_id: [0u8; 32],
                },
                signature: vec![0x44; 64],
            },
        };
        let wrapped_rec = JournalRecord::IntentAccepted {
            epoch: 2,
            sequence: 1,
            tx_id: [0x55; 32],
            cell_hash: [0x66; 32],
            intent_bytes: intent_bytes.clone(),
            transcript_root: [0x77; 32],
            counter_value: 2,
            receipt: Signed {
                body: Receipt {
                    protocol_version: PROTOCOL_VERSION,
                    suite_id: SUITE_ID,
                    device_id: [0u8; 32],
                    epoch: 2,
                    sequence: 1,
                    tx_id: [0x55; 32],
                    cell_hash: [0x66; 32],
                    accepted_count: 1,
                    transcript_root: [0x77; 32],
                    counter_value: 2,
                    counter_mode: CounterMode::Epoch,
                    validity_rule_hash: validity_rule_hash(),
                    ordering_rule_hash: ordering_rule_hash(),
                    build_id: [0u8; 32],
                },
                signature: vec![0x88; 64],
            },
        };

        // 1. Write legacy plaintext record first (simulates Epochs 1-2 on GH52HY).
        let mut st_legacy = RramSlotStorage::empty_with_backend(MemSlotBackend::new());
        st_legacy.append_record(&legacy_rec).unwrap();
        st_legacy.sync().unwrap();
        let backend = st_legacy.backend;

        // 2. Re-open with wrap_root enabled and append new wrapped record (0 extra slots).
        let mut st_wrapped =
            RramSlotStorage::open_with_backend_wrapped(backend, Some(wrap_root)).unwrap();
        let slot_before = st_wrapped.next_slot;
        st_wrapped.append_record(&wrapped_rec).unwrap();
        st_wrapped.sync().unwrap();
        assert_eq!(
            st_wrapped.next_slot - slot_before,
            16,
            "wrapped intent must use exact same 16 slots as legacy"
        );

        // 3. Assert secret_msg never appears in raw RRAM slots.
        let mut flat_slots = Vec::new();
        for idx in slot_before..slot_before + 16 {
            if let Some(s) = st_wrapped.backend.slots.get(&idx) {
                flat_slots.extend_from_slice(s);
            }
        }
        assert!(
            !flat_slots
                .windows(secret_msg.len())
                .any(|w| w == secret_msg),
            "raw RRAM slots must not contain plaintext intent bytes"
        );

        // 4. Re-open with correct wrap_root -> recovers both legacy & wrapped records.
        let st_reopen =
            RramSlotStorage::open_with_backend_wrapped(st_wrapped.backend.clone(), Some(wrap_root))
                .unwrap();
        let scan = st_reopen.scan_journal().unwrap();
        assert_eq!(scan.records.len(), 2);
        assert_eq!(scan.records[0], legacy_rec);
        assert_eq!(scan.records[1], wrapped_rec);

        // 5. Re-open with wrong wrap_root -> decrypted intent differs from original plaintext.
        let st_wrong =
            RramSlotStorage::open_with_backend_wrapped(st_wrapped.backend, Some([0x99u8; 32]))
                .unwrap();
        let scan_wrong = st_wrong.scan_journal().unwrap();
        if let JournalRecord::IntentAccepted {
            intent_bytes: wrong_ib,
            ..
        } = &scan_wrong.records[1]
        {
            assert_ne!(*wrong_ib, intent_bytes);
        } else {
            panic!("expected IntentAccepted");
        }
    }
}
