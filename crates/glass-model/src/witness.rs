use thiserror::Error;

use crate::orderer::AcceptedEntry;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WitnessError {
    #[error("bio witness denied accept (epoch={epoch}, seq={seq})")]
    AcceptDenied { epoch: u64, seq: u64 },
    #[error(
        "bio witness tally mismatch at close (expected count={expected_count}, got={got_count})"
    )]
    TallyMismatch { expected_count: u64, got_count: u64 },
    #[error("bio witness FIFO timeout")]
    Timeout,
}

pub trait Witness {
    fn on_open(&mut self, epoch: u64) -> Result<(), WitnessError>;
    fn on_accept(
        &mut self,
        epoch: u64,
        sequence: u64,
        accepted_count: u64,
        tx_id: &[u8; 32],
        receipt_body: &[u8],
    ) -> Result<(), WitnessError>;
    fn verify_close(&mut self, epoch: u64, accepted: &[AcceptedEntry]) -> Result<(), WitnessError>;
    fn resync(&mut self, epoch: u64, accepted: &[AcceptedEntry]) -> Result<(), WitnessError>;
}

/// Standard IEEE 802.3 CRC32 (table-free bitwise for compact RV32 BIO parity).
pub fn crc32_ieee(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Encodes a reply of the witness BIO core: `(tx_word XOR cycle_stamp) + 1`.
///
/// `firmware/ordererd`'s `bio_witness_code` mixes the BIO cycle counter (`x31`)
/// into the incoming FIFO word and adds one, so a stale or replayed word can
/// never look like a fresh reply. Both directions live here, next to the
/// `WITNESS-TALLY` oracle, so the host-side decode cannot drift from the
/// device program.
pub const fn encode_witness_reply(tx_word: u32, cycle_stamp: u32) -> u32 {
    (tx_word ^ cycle_stamp).wrapping_add(1)
}

/// Inverse of [`encode_witness_reply`]: recovers the BIO `x31` cycle stamp.
///
/// The stamp stays exactly as wide as the frozen FIFO protocol, so device-side
/// transaction latency can be reported without any wire-format change.
pub const fn recover_cycle_stamp(reply: u32, tx_word: u32) -> u32 {
    reply.wrapping_sub(1) ^ tx_word
}

/// Pure-Rust reference oracle for `WITNESS-TALLY` (`docs/BIO_WITNESS.md`).
#[derive(Debug, Clone, Default)]
pub struct WitnessTallyRef {
    pub epoch: u64,
    pub next_sequence: u64,
    pub accepted_count: u64,
    pub rolling_crc: u32,
}

impl WitnessTallyRef {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open(&mut self, epoch: u64) {
        self.epoch = epoch;
        self.next_sequence = 1;
        self.accepted_count = 0;
        self.rolling_crc = 0;
    }

    pub fn accept(
        &mut self,
        epoch: u64,
        seq: u64,
        count: u64,
        tx_id: &[u8; 32],
        body: &[u8],
        body_crc: u32,
    ) -> Result<(), WitnessError> {
        if epoch != self.epoch
            || seq != self.next_sequence
            || count != seq
            || crc32_ieee(0, body) != body_crc
        {
            return Err(WitnessError::AcceptDenied { epoch, seq });
        }
        self.next_sequence += 1;
        self.accepted_count += 1;
        self.rolling_crc = crc32_ieee(self.rolling_crc, tx_id);
        Ok(())
    }

    pub fn tally(&self) -> (u64, u32) {
        (self.accepted_count, self.rolling_crc)
    }

    pub fn resync_from(&mut self, epoch: u64, accepted: &[AcceptedEntry]) {
        self.open(epoch);
        for entry in accepted {
            if entry.sequence == self.next_sequence {
                self.next_sequence += 1;
                self.accepted_count += 1;
                self.rolling_crc = crc32_ieee(self.rolling_crc, &entry.tx_id);
            }
        }
    }
}

/// Behavioral BIO FIFO simulator for `WITNESS-TALLY` (`SFR_TXF0` / `SFR_RXF1` word protocol).
/// Simulates a separate BIO core with its own state registers (`r_epoch`, `r_next_seq`,
/// `r_count`, `r_rolling_crc`) communicating exclusively via 32-bit FIFO words.
#[derive(Debug, Clone, Default)]
pub struct BioWitnessSim {
    r_epoch: u64,
    r_next_seq: u64,
    r_count: u64,
    r_rolling_crc: u32,
    pub simulate_timeout: bool,
}

const BIO_CMD_OPEN: u32 = 0x5754_0001;
const BIO_CMD_ACCEPT: u32 = 0x5754_0002;
const BIO_CMD_QUERY: u32 = 0x5754_0003;
const BIO_CMD_RESYNC: u32 = 0x5754_0004;
const BIO_REPLY_OK: u32 = 0x4F4B_0001;
const BIO_REPLY_DENY: u32 = 0x444E_5900;

impl BioWitnessSim {
    pub fn new() -> Self {
        Self::default()
    }

    /// Execute one BIO FIFO transaction (TXF0 words in -> RXF1 words out).
    fn bio_fifo_roundtrip(&mut self, txf0: &[u32]) -> Result<Vec<u32>, WitnessError> {
        if self.simulate_timeout {
            return Err(WitnessError::Timeout);
        }
        if txf0.is_empty() {
            return Ok(vec![BIO_REPLY_DENY]);
        }
        match txf0[0] {
            BIO_CMD_OPEN if txf0.len() == 3 => {
                self.r_epoch = ((txf0[1] as u64) << 32) | (txf0[2] as u64);
                self.r_next_seq = 1;
                self.r_count = 0;
                self.r_rolling_crc = 0;
                Ok(vec![BIO_REPLY_OK])
            }
            BIO_CMD_ACCEPT if txf0.len() >= 16 => {
                let epoch = ((txf0[1] as u64) << 32) | (txf0[2] as u64);
                let seq = ((txf0[3] as u64) << 32) | (txf0[4] as u64);
                let count = ((txf0[5] as u64) << 32) | (txf0[6] as u64);
                let mut tx_id = [0u8; 32];
                for i in 0..8 {
                    tx_id[i * 4..(i + 1) * 4].copy_from_slice(&txf0[7 + i].to_le_bytes());
                }
                let expected_body_crc = txf0[15];
                let body_len = txf0[16] as usize;
                let mut body_bytes = Vec::with_capacity(body_len);
                for w in &txf0[17..] {
                    body_bytes.extend_from_slice(&w.to_le_bytes());
                }
                body_bytes.truncate(body_len);

                if epoch != self.r_epoch
                    || seq != self.r_next_seq
                    || count != seq
                    || crc32_ieee(0, &body_bytes) != expected_body_crc
                {
                    return Ok(vec![BIO_REPLY_DENY]);
                }
                self.r_next_seq += 1;
                self.r_count += 1;
                self.r_rolling_crc = crc32_ieee(self.r_rolling_crc, &tx_id);
                Ok(vec![BIO_REPLY_OK])
            }
            BIO_CMD_QUERY if txf0.len() == 3 => {
                let epoch = ((txf0[1] as u64) << 32) | (txf0[2] as u64);
                if epoch != self.r_epoch {
                    return Ok(vec![BIO_REPLY_DENY, 0, 0, 0]);
                }
                Ok(vec![
                    BIO_REPLY_OK,
                    (self.r_count >> 32) as u32,
                    self.r_count as u32,
                    self.r_rolling_crc,
                ])
            }
            BIO_CMD_RESYNC if txf0.len() >= 4 => {
                let epoch = ((txf0[1] as u64) << 32) | (txf0[2] as u64);
                let n = txf0[3] as usize;
                if txf0.len() != 4 + n * 8 {
                    return Ok(vec![BIO_REPLY_DENY]);
                }
                self.r_epoch = epoch;
                self.r_next_seq = 1;
                self.r_count = 0;
                self.r_rolling_crc = 0;
                for idx in 0..n {
                    let mut tx_id = [0u8; 32];
                    for w in 0..8 {
                        tx_id[w * 4..(w + 1) * 4]
                            .copy_from_slice(&txf0[4 + idx * 8 + w].to_le_bytes());
                    }
                    self.r_next_seq += 1;
                    self.r_count += 1;
                    self.r_rolling_crc = crc32_ieee(self.r_rolling_crc, &tx_id);
                }
                Ok(vec![BIO_REPLY_OK])
            }
            _ => Ok(vec![BIO_REPLY_DENY]),
        }
    }
}

impl Witness for BioWitnessSim {
    fn on_open(&mut self, epoch: u64) -> Result<(), WitnessError> {
        let words = [BIO_CMD_OPEN, (epoch >> 32) as u32, epoch as u32];
        let rx = self.bio_fifo_roundtrip(&words)?;
        if rx.first().copied() == Some(BIO_REPLY_OK) {
            Ok(())
        } else {
            Err(WitnessError::AcceptDenied { epoch, seq: 0 })
        }
    }

    fn on_accept(
        &mut self,
        epoch: u64,
        sequence: u64,
        accepted_count: u64,
        tx_id: &[u8; 32],
        receipt_body: &[u8],
    ) -> Result<(), WitnessError> {
        let body_crc = crc32_ieee(0, receipt_body);
        let mut words = Vec::with_capacity(17 + receipt_body.len().div_ceil(4));
        words.push(BIO_CMD_ACCEPT);
        words.push((epoch >> 32) as u32);
        words.push(epoch as u32);
        words.push((sequence >> 32) as u32);
        words.push(sequence as u32);
        words.push((accepted_count >> 32) as u32);
        words.push(accepted_count as u32);
        for chunk in tx_id.as_chunks::<4>().0 {
            words.push(u32::from_le_bytes(*chunk));
        }
        words.push(body_crc);
        words.push(receipt_body.len() as u32);
        for chunk in receipt_body.chunks(4) {
            let mut b = [0u8; 4];
            b[..chunk.len()].copy_from_slice(chunk);
            words.push(u32::from_le_bytes(b));
        }

        let rx = self.bio_fifo_roundtrip(&words)?;
        if rx.first().copied() == Some(BIO_REPLY_OK) {
            Ok(())
        } else {
            Err(WitnessError::AcceptDenied {
                epoch,
                seq: sequence,
            })
        }
    }

    fn verify_close(&mut self, epoch: u64, accepted: &[AcceptedEntry]) -> Result<(), WitnessError> {
        let words = [BIO_CMD_QUERY, (epoch >> 32) as u32, epoch as u32];
        let rx = self.bio_fifo_roundtrip(&words)?;
        if rx.len() != 4 || rx[0] != BIO_REPLY_OK {
            return Err(WitnessError::TallyMismatch {
                expected_count: accepted.len() as u64,
                got_count: 0,
            });
        }
        let bio_count = ((rx[1] as u64) << 32) | (rx[2] as u64);
        let bio_crc = rx[3];

        let mut cpu_crc = 0u32;
        for (idx, entry) in accepted.iter().enumerate() {
            if entry.sequence != idx as u64 + 1 {
                return Err(WitnessError::TallyMismatch {
                    expected_count: accepted.len() as u64,
                    got_count: bio_count,
                });
            }
            cpu_crc = crc32_ieee(cpu_crc, &entry.tx_id);
        }
        if bio_count != accepted.len() as u64 || bio_crc != cpu_crc {
            return Err(WitnessError::TallyMismatch {
                expected_count: accepted.len() as u64,
                got_count: bio_count,
            });
        }
        Ok(())
    }

    fn resync(&mut self, epoch: u64, accepted: &[AcceptedEntry]) -> Result<(), WitnessError> {
        let mut words = Vec::with_capacity(4 + accepted.len() * 8);
        words.push(BIO_CMD_RESYNC);
        words.push((epoch >> 32) as u32);
        words.push(epoch as u32);
        words.push(accepted.len() as u32);
        for entry in accepted {
            for chunk in entry.tx_id.as_chunks::<4>().0 {
                words.push(u32::from_le_bytes(*chunk));
            }
        }
        let rx = self.bio_fifo_roundtrip(&words)?;
        if rx.first().copied() == Some(BIO_REPLY_OK) {
            Ok(())
        } else {
            Err(WitnessError::AcceptDenied { epoch, seq: 0 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn splitmix64(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[test]
    fn c3_two_oracles_1m_random_receipts_agree() {
        let mut sim = BioWitnessSim::new();
        let mut ref_oracle = WitnessTallyRef::new();

        sim.on_open(1).unwrap();
        ref_oracle.open(1);

        let mut rng = 0xC3C3_0001_2026_0001u64;
        let cases = if cfg!(debug_assertions) {
            10_000
        } else {
            1_000_000
        };

        for seq in 1..=(cases as u64) {
            let mut tx_id = [0u8; 32];
            for chunk in tx_id.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&splitmix64(&mut rng).to_le_bytes());
            }
            let body = splitmix64(&mut rng).to_le_bytes();
            let body_crc = crc32_ieee(0, &body);

            sim.on_accept(1, seq, seq, &tx_id, &body).unwrap();
            ref_oracle
                .accept(1, seq, seq, &tx_id, &body, body_crc)
                .unwrap();

            if seq % 10_000 == 0 || seq == cases as u64 {
                let q = sim.bio_fifo_roundtrip(&[BIO_CMD_QUERY, 0, 1]).unwrap();
                assert_eq!(q[0], BIO_REPLY_OK);
                let sim_count = ((q[1] as u64) << 32) | (q[2] as u64);
                let sim_crc = q[3];
                assert_eq!((sim_count, sim_crc), ref_oracle.tally());
            }
        }
    }

    #[test]
    fn witness_reply_cycle_stamp_round_trips() {
        // Mirrors `bio_witness_code` in firmware/ordererd: `mv x10,x17; mv x11,x31;
        // xor x10,x10,x11; addi x10,x10,1; mv x18,x10`.
        for tx in [0u32, 1, 0x0000_00FF, 0x8000_0000, 0x8C10_A7D8, 0xFFFF_FFFF] {
            for cycles in [0u32, 1, 0x0000_FFFF, 0x7FFF_FFFF, 0xFFFF_FFFF] {
                assert_eq!(
                    recover_cycle_stamp(encode_witness_reply(tx, cycles), tx),
                    cycles,
                    "tx={tx:#010x} cycles={cycles:#010x}"
                );
            }
        }
        // A reply that does not correspond to the expected word must not decode to
        // a "plausible" stamp by accident: the recovery is exact, not approximate.
        assert_ne!(
            recover_cycle_stamp(encode_witness_reply(0x1122_3344, 0x5566_7788), 0x1122_3345),
            0x5566_7788
        );
    }
}
