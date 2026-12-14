use alloc::vec::Vec;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::digest::{sha256_tagged, Hash32};
use crate::error::ProtoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CounterMode {
    Strict = 1,
    Epoch = 2,
    DevelopmentSimulated = 3,
}

impl CounterMode {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Strict),
            2 => Some(Self::Epoch),
            3 => Some(Self::DevelopmentSimulated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EpochState {
    Uninitialized = 0,
    Idle = 1,
    Open = 2,
    Sealing = 3,
    Closed = 4,
    Full = 5,
    SafeReadOnly = 6,
}

impl EpochState {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Uninitialized),
            1 => Some(Self::Idle),
            2 => Some(Self::Open),
            3 => Some(Self::Sealing),
            4 => Some(Self::Closed),
            5 => Some(Self::Full),
            6 => Some(Self::SafeReadOnly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDescriptor {
    pub protocol_version: u8,
    pub suite_id: u8,
    pub device_id: Hash32,
    pub signing_public_key: [u8; 32],
    pub encryption_public_key: [u8; 32],
    pub validity_rule_hash: Hash32,
    pub ordering_rule_hash: Hash32,
    pub build_id: Hash32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochOpen {
    pub protocol_version: u8,
    pub suite_id: u8,
    pub device_id: Hash32,
    pub epoch: u64,
    pub previous_close_hash: Hash32,
    pub opening_counter_value: u64,
    pub counter_mode: CounterMode,
    pub opened_at_ms: u64,
    pub min_window_ms: u64,
    pub max_window_ms: u64,
    pub beacon_commitment: Hash32,
    pub validity_rule_hash: Hash32,
    pub ordering_rule_hash: Hash32,
    pub build_id: Hash32,
    pub boot_report_hash: Hash32,
    pub encryption_epoch_public_key: [u8; 32],
}

impl EpochOpen {
    pub const ENCODED_LEN: usize = 299;

    pub fn encode_fixed(&self) -> [u8; Self::ENCODED_LEN] {
        let mut b = [0u8; Self::ENCODED_LEN];
        b[0] = self.protocol_version;
        b[1] = self.suite_id;
        b[2..34].copy_from_slice(&self.device_id);
        b[34..42].copy_from_slice(&self.epoch.to_be_bytes());
        b[42..74].copy_from_slice(&self.previous_close_hash);
        b[74..82].copy_from_slice(&self.opening_counter_value.to_be_bytes());
        b[82] = self.counter_mode.as_u8();
        b[83..91].copy_from_slice(&self.opened_at_ms.to_be_bytes());
        b[91..99].copy_from_slice(&self.min_window_ms.to_be_bytes());
        b[99..107].copy_from_slice(&self.max_window_ms.to_be_bytes());
        b[107..139].copy_from_slice(&self.beacon_commitment);
        b[139..171].copy_from_slice(&self.validity_rule_hash);
        b[171..203].copy_from_slice(&self.ordering_rule_hash);
        b[203..235].copy_from_slice(&self.build_id);
        b[235..267].copy_from_slice(&self.boot_report_hash);
        b[267..299].copy_from_slice(&self.encryption_epoch_public_key);
        b
    }

    pub fn decode_fixed(b: &[u8]) -> Result<Self, ProtoError> {
        if b.len() != Self::ENCODED_LEN {
            return Err(ProtoError::Serialization);
        }
        Ok(Self {
            protocol_version: b[0],
            suite_id: b[1],
            device_id: b[2..34].try_into().unwrap(),
            epoch: u64::from_be_bytes(b[34..42].try_into().unwrap()),
            previous_close_hash: b[42..74].try_into().unwrap(),
            opening_counter_value: u64::from_be_bytes(b[74..82].try_into().unwrap()),
            counter_mode: CounterMode::from_u8(b[82]).ok_or(ProtoError::Serialization)?,
            opened_at_ms: u64::from_be_bytes(b[83..91].try_into().unwrap()),
            min_window_ms: u64::from_be_bytes(b[91..99].try_into().unwrap()),
            max_window_ms: u64::from_be_bytes(b[99..107].try_into().unwrap()),
            beacon_commitment: b[107..139].try_into().unwrap(),
            validity_rule_hash: b[139..171].try_into().unwrap(),
            ordering_rule_hash: b[171..203].try_into().unwrap(),
            build_id: b[203..235].try_into().unwrap(),
            boot_report_hash: b[235..267].try_into().unwrap(),
            encryption_epoch_public_key: b[267..299].try_into().unwrap(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub protocol_version: u8,
    pub suite_id: u8,
    pub device_id: Hash32,
    pub epoch: u64,
    pub sequence: u64,
    pub tx_id: Hash32,
    pub cell_hash: Hash32,
    pub accepted_count: u64,
    pub transcript_root: Hash32,
    pub counter_value: u64,
    pub counter_mode: CounterMode,
    pub validity_rule_hash: Hash32,
    pub ordering_rule_hash: Hash32,
    pub build_id: Hash32,
}

impl Receipt {
    pub const ENCODED_LEN: usize = 259;

    pub fn encode_fixed(&self) -> [u8; Self::ENCODED_LEN] {
        let mut b = [0u8; Self::ENCODED_LEN];
        b[0] = self.protocol_version;
        b[1] = self.suite_id;
        b[2..34].copy_from_slice(&self.device_id);
        b[34..42].copy_from_slice(&self.epoch.to_be_bytes());
        b[42..50].copy_from_slice(&self.sequence.to_be_bytes());
        b[50..82].copy_from_slice(&self.tx_id);
        b[82..114].copy_from_slice(&self.cell_hash);
        b[114..122].copy_from_slice(&self.accepted_count.to_be_bytes());
        b[122..154].copy_from_slice(&self.transcript_root);
        b[154..162].copy_from_slice(&self.counter_value.to_be_bytes());
        b[162] = self.counter_mode.as_u8();
        b[163..195].copy_from_slice(&self.validity_rule_hash);
        b[195..227].copy_from_slice(&self.ordering_rule_hash);
        b[227..259].copy_from_slice(&self.build_id);
        b
    }

    pub fn decode_fixed(b: &[u8]) -> Result<Self, ProtoError> {
        if b.len() != Self::ENCODED_LEN {
            return Err(ProtoError::Serialization);
        }
        Ok(Self {
            protocol_version: b[0],
            suite_id: b[1],
            device_id: b[2..34].try_into().unwrap(),
            epoch: u64::from_be_bytes(b[34..42].try_into().unwrap()),
            sequence: u64::from_be_bytes(b[42..50].try_into().unwrap()),
            tx_id: b[50..82].try_into().unwrap(),
            cell_hash: b[82..114].try_into().unwrap(),
            accepted_count: u64::from_be_bytes(b[114..122].try_into().unwrap()),
            transcript_root: b[122..154].try_into().unwrap(),
            counter_value: u64::from_be_bytes(b[154..162].try_into().unwrap()),
            counter_mode: CounterMode::from_u8(b[162]).ok_or(ProtoError::Serialization)?,
            validity_rule_hash: b[163..195].try_into().unwrap(),
            ordering_rule_hash: b[195..227].try_into().unwrap(),
            build_id: b[227..259].try_into().unwrap(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochClose {
    pub protocol_version: u8,
    pub suite_id: u8,
    pub device_id: Hash32,
    pub epoch: u64,
    pub previous_close_hash: Hash32,
    pub opening_counter_value: u64,
    pub closing_counter_value: u64,
    pub counter_mode: CounterMode,
    pub closed_at_ms: u64,
    pub beacon: Hash32,
    pub accepted_count: u64,
    pub final_transcript_root: Hash32,
    pub ordered_list_hash: Hash32,
    pub validity_rule_hash: Hash32,
    pub ordering_rule_hash: Hash32,
    pub build_id: Hash32,
}

impl EpochClose {
    pub const ENCODED_LEN: usize = 299;

    pub fn encode_fixed(&self) -> [u8; Self::ENCODED_LEN] {
        let mut b = [0u8; Self::ENCODED_LEN];
        b[0] = self.protocol_version;
        b[1] = self.suite_id;
        b[2..34].copy_from_slice(&self.device_id);
        b[34..42].copy_from_slice(&self.epoch.to_be_bytes());
        b[42..74].copy_from_slice(&self.previous_close_hash);
        b[74..82].copy_from_slice(&self.opening_counter_value.to_be_bytes());
        b[82..90].copy_from_slice(&self.closing_counter_value.to_be_bytes());
        b[90] = self.counter_mode.as_u8();
        b[91..99].copy_from_slice(&self.closed_at_ms.to_be_bytes());
        b[99..131].copy_from_slice(&self.beacon);
        b[131..139].copy_from_slice(&self.accepted_count.to_be_bytes());
        b[139..171].copy_from_slice(&self.final_transcript_root);
        b[171..203].copy_from_slice(&self.ordered_list_hash);
        b[203..235].copy_from_slice(&self.validity_rule_hash);
        b[235..267].copy_from_slice(&self.ordering_rule_hash);
        b[267..299].copy_from_slice(&self.build_id);
        b
    }

    pub fn decode_fixed(b: &[u8]) -> Result<Self, ProtoError> {
        if b.len() != Self::ENCODED_LEN {
            return Err(ProtoError::Serialization);
        }
        Ok(Self {
            protocol_version: b[0],
            suite_id: b[1],
            device_id: b[2..34].try_into().unwrap(),
            epoch: u64::from_be_bytes(b[34..42].try_into().unwrap()),
            previous_close_hash: b[42..74].try_into().unwrap(),
            opening_counter_value: u64::from_be_bytes(b[74..82].try_into().unwrap()),
            closing_counter_value: u64::from_be_bytes(b[82..90].try_into().unwrap()),
            counter_mode: CounterMode::from_u8(b[90]).ok_or(ProtoError::Serialization)?,
            closed_at_ms: u64::from_be_bytes(b[91..99].try_into().unwrap()),
            beacon: b[99..131].try_into().unwrap(),
            accepted_count: u64::from_be_bytes(b[131..139].try_into().unwrap()),
            final_transcript_root: b[139..171].try_into().unwrap(),
            ordered_list_hash: b[171..203].try_into().unwrap(),
            validity_rule_hash: b[203..235].try_into().unwrap(),
            ordering_rule_hash: b[235..267].try_into().unwrap(),
            build_id: b[267..299].try_into().unwrap(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub challenge_nonce: [u8; 32],
    pub device_id: Hash32,
    pub epoch: u64,
    pub state: EpochState,
    pub rollback_detected: bool,
    pub provisioned: bool,
    pub next_sequence: u64,
    pub accepted_count: u64,
    pub transcript_root: Hash32,
    pub previous_close_hash: Hash32,
    pub counter_value: u64,
    pub counter_mode: CounterMode,
    pub beacon_commitment: Hash32,
    pub remaining_intent_capacity: u64,
    pub validity_rule_hash: Hash32,
    pub ordering_rule_hash: Hash32,
    pub build_id: Hash32,
    pub boot_report_hash: Hash32,
}

impl Status {
    pub const ENCODED_LEN: usize = 334;

    pub fn encode_fixed(&self) -> [u8; Self::ENCODED_LEN] {
        let mut b = [0u8; Self::ENCODED_LEN];
        b[0] = crate::PROTOCOL_VERSION;
        b[1] = crate::SUITE_ID;
        b[2..34].copy_from_slice(&self.challenge_nonce);
        b[34..66].copy_from_slice(&self.device_id);
        b[66..74].copy_from_slice(&self.epoch.to_be_bytes());
        b[74] = self.state.as_u8();
        b[75] = u8::from(self.rollback_detected);
        b[76] = u8::from(self.provisioned);
        b[77..85].copy_from_slice(&self.next_sequence.to_be_bytes());
        b[85..93].copy_from_slice(&self.accepted_count.to_be_bytes());
        b[93..125].copy_from_slice(&self.transcript_root);
        b[125..157].copy_from_slice(&self.previous_close_hash);
        b[157..165].copy_from_slice(&self.counter_value.to_be_bytes());
        b[165] = self.counter_mode.as_u8();
        b[166..198].copy_from_slice(&self.beacon_commitment);
        b[198..206].copy_from_slice(&self.remaining_intent_capacity.to_be_bytes());
        b[206..238].copy_from_slice(&self.validity_rule_hash);
        b[238..270].copy_from_slice(&self.ordering_rule_hash);
        b[270..302].copy_from_slice(&self.build_id);
        b[302..334].copy_from_slice(&self.boot_report_hash);
        b
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed<T> {
    pub body: T,
    pub signature: Vec<u8>,
}

/// Deterministic fixed-offset binary serialization & domain separation tag (no serde/CBOR ambiguity).
pub trait DomainTagged {
    const DOMAIN_TAG: &'static [u8];

    fn to_signing_bytes(&self) -> Vec<u8>;

    fn signing_digest(&self) -> Result<Hash32, ProtoError> {
        let bytes = self.to_signing_bytes();
        Ok(sha256_tagged(Self::DOMAIN_TAG, &[&bytes]))
    }
}

impl DomainTagged for EpochOpen {
    const DOMAIN_TAG: &'static [u8] = b"GO-OPEN-v2";
    fn to_signing_bytes(&self) -> Vec<u8> {
        self.encode_fixed().to_vec()
    }
}
impl DomainTagged for Receipt {
    const DOMAIN_TAG: &'static [u8] = b"GO-RECEIPT-v2";
    fn to_signing_bytes(&self) -> Vec<u8> {
        self.encode_fixed().to_vec()
    }
}
impl DomainTagged for EpochClose {
    const DOMAIN_TAG: &'static [u8] = b"GO-CLOSE-v2";
    fn to_signing_bytes(&self) -> Vec<u8> {
        self.encode_fixed().to_vec()
    }
}
impl DomainTagged for Status {
    const DOMAIN_TAG: &'static [u8] = b"GO-STATUS-v2";
    fn to_signing_bytes(&self) -> Vec<u8> {
        self.encode_fixed().to_vec()
    }
}

pub fn sign_statement<T: DomainTagged>(
    body: T,
    signing_key: &SigningKey,
) -> Result<Signed<T>, ProtoError> {
    let digest = body.signing_digest()?;
    let sig: Signature = signing_key.sign(&digest);
    Ok(Signed {
        body,
        signature: sig.to_bytes().to_vec(),
    })
}

pub fn verify_statement<T: DomainTagged>(
    signed: &Signed<T>,
    verifying_key: &VerifyingKey,
) -> Result<(), ProtoError> {
    let sig_bytes: [u8; 64] = signed
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| ProtoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let digest = signed.body.signing_digest()?;
    verifying_key
        .verify_strict(&digest, &sig)
        .map_err(|_| ProtoError::InvalidSignature)
}

pub const COMPACT_RECEIPT_LEN: usize = Receipt::ENCODED_LEN + 64; // 259 + 64 = 323 B
pub const RECEIPT_TOKEN_LEN: usize = Receipt::ENCODED_LEN + 64 + 32 + 32; // 387 B (~516 base64url chars)

pub fn encode_compact_receipt(
    signed: &Signed<Receipt>,
) -> Result<[u8; COMPACT_RECEIPT_LEN], ProtoError> {
    if signed.signature.len() != 64 {
        return Err(ProtoError::InvalidSignature);
    }
    let mut out = [0u8; COMPACT_RECEIPT_LEN];
    out[..Receipt::ENCODED_LEN].copy_from_slice(&signed.body.encode_fixed());
    out[Receipt::ENCODED_LEN..].copy_from_slice(&signed.signature);
    Ok(out)
}

pub fn decode_compact_receipt(bytes: &[u8]) -> Result<Signed<Receipt>, ProtoError> {
    if bytes.len() != COMPACT_RECEIPT_LEN {
        return Err(ProtoError::Serialization);
    }
    let body = Receipt::decode_fixed(&bytes[..Receipt::ENCODED_LEN])?;
    let signature = bytes[Receipt::ENCODED_LEN..].to_vec();
    Ok(Signed { body, signature })
}

/// Self-contained 387-byte receipt token (`GO1.<516 base64url chars>`):
/// `receipt (259) || sig (64) || signing_pk (32) || encryption_pk (32)`.
pub fn encode_receipt_token(
    signed: &Signed<Receipt>,
    signing_pk: &[u8; 32],
    encryption_pk: &[u8; 32],
) -> Result<alloc::string::String, ProtoError> {
    if signed.signature.len() != 64 {
        return Err(ProtoError::InvalidSignature);
    }
    let mut out = [0u8; RECEIPT_TOKEN_LEN];
    out[..Receipt::ENCODED_LEN].copy_from_slice(&signed.body.encode_fixed());
    out[Receipt::ENCODED_LEN..Receipt::ENCODED_LEN + 64].copy_from_slice(&signed.signature);
    out[Receipt::ENCODED_LEN + 64..Receipt::ENCODED_LEN + 96].copy_from_slice(signing_pk);
    out[Receipt::ENCODED_LEN + 96..].copy_from_slice(encryption_pk);
    Ok(alloc::format!("GO1.{}", encode_base64url(&out)))
}

pub type DecodedReceiptToken = (Signed<Receipt>, [u8; 32], [u8; 32]);

pub fn decode_receipt_token(s: &str) -> Result<DecodedReceiptToken, ProtoError> {
    let trimmed = s.trim();
    let payload = trimmed.strip_prefix("GO1.").unwrap_or(trimmed);
    let bytes = decode_base64url(payload)?;
    if bytes.len() != RECEIPT_TOKEN_LEN {
        return Err(ProtoError::Serialization);
    }
    let body = Receipt::decode_fixed(&bytes[..Receipt::ENCODED_LEN])?;
    let signature = bytes[Receipt::ENCODED_LEN..Receipt::ENCODED_LEN + 64].to_vec();
    let sign_pk: [u8; 32] = bytes[Receipt::ENCODED_LEN + 64..Receipt::ENCODED_LEN + 96]
        .try_into()
        .unwrap();
    let enc_pk: [u8; 32] = bytes[Receipt::ENCODED_LEN + 96..].try_into().unwrap();
    Ok((Signed { body, signature }, sign_pk, enc_pk))
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn encode_base64url(data: &[u8]) -> alloc::string::String {
    let mut out = alloc::string::String::with_capacity((data.len() * 4).div_ceil(3));
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL_ALPHABET[(triple >> 18) & 0x3F] as char);
        out.push(B64URL_ALPHABET[(triple >> 12) & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(B64URL_ALPHABET[(triple >> 6) & 0x3F] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL_ALPHABET[triple & 0x3F] as char);
        }
    }
    out
}

pub fn decode_base64url(s: &str) -> Result<Vec<u8>, ProtoError> {
    fn val(c: u8) -> Result<u32, ProtoError> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(ProtoError::Serialization),
        }
    }
    let trimmed = s.trim().trim_end_matches('=').as_bytes();
    if trimmed.len() % 4 == 1 {
        return Err(ProtoError::Serialization);
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    for chunk in trimmed.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk.len() > 2 {
            let c = val(chunk[2])?;
            out.push((((b & 0xF) << 4) | (c >> 2)) as u8);
            if chunk.len() > 3 {
                let d = val(chunk[3])?;
                out.push((((c & 0x3) << 6) | d) as u8);
            }
        }
    }
    Ok(out)
}

/// Self-reported Bao1x boot posture snapshot (T6.2 / S4).
///
/// Always paired with L17 wording: "self-reported; a reflashed device can omit or lie".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureV1 {
    pub version: u8,
    pub developer_mode: u32,
    pub oem_mode: u32,
    pub paranoid_mode: u32,
    pub paranoid_mode_dupe: u32,
    pub possible_attacks: u32,
    pub boot0_pubkey_fail: u32,
    pub boot1_pubkey_fail: u32,
    pub early_boot_count: u32,
    pub anti_rollback: [u32; 7],
    pub revocations: [u32; 12],
}

impl PostureV1 {
    pub const ENCODED_LEN: usize = 109;

    pub fn encode_fixed(&self) -> [u8; Self::ENCODED_LEN] {
        let mut b = [0u8; Self::ENCODED_LEN];
        b[0] = self.version;
        let mut off = 1;
        for w in [
            self.developer_mode,
            self.oem_mode,
            self.paranoid_mode,
            self.paranoid_mode_dupe,
            self.possible_attacks,
            self.boot0_pubkey_fail,
            self.boot1_pubkey_fail,
            self.early_boot_count,
        ] {
            b[off..off + 4].copy_from_slice(&w.to_be_bytes());
            off += 4;
        }
        for w in self.anti_rollback {
            b[off..off + 4].copy_from_slice(&w.to_be_bytes());
            off += 4;
        }
        for w in self.revocations {
            b[off..off + 4].copy_from_slice(&w.to_be_bytes());
            off += 4;
        }
        b
    }

    pub fn boot_report_hash(&self) -> crate::digest::Hash32 {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"GO-POSTURE-v1");
        h.update(self.encode_fixed());
        h.finalize().into()
    }

    pub fn disclosure(&self) -> &'static str {
        if self.developer_mode != 0 {
            "DEVELOPER MODE: anyone with USB can replace this firmware (self-reported; a reflashed device can omit or lie)"
        } else {
            "LOCKED BOOT MODE (self-reported; a reflashed device can omit or lie)"
        }
    }
}

#[cfg(test)]
mod posture_tests {
    use super::*;

    #[test]
    fn posture_v1_fixed_hash_and_bit_flip_sensitivity() {
        let base = PostureV1 {
            version: 1,
            developer_mode: 1,
            oem_mode: 0,
            paranoid_mode: 0,
            paranoid_mode_dupe: 0,
            possible_attacks: 0,
            boot0_pubkey_fail: 0,
            boot1_pubkey_fail: 0,
            early_boot_count: 14,
            anti_rollback: [1, 1, 1, 1, 1, 0, 0],
            revocations: [0; 12],
        };
        let h_base = base.boot_report_hash();
        assert_ne!(h_base, [0u8; 32]);
        assert!(base
            .disclosure()
            .contains("DEVELOPER MODE: anyone with USB can replace this firmware"));
        assert!(base
            .disclosure()
            .contains("self-reported; a reflashed device can omit or lie"));

        let mut flipped_dev = base.clone();
        flipped_dev.developer_mode = 0;
        assert_ne!(flipped_dev.boot_report_hash(), h_base);
        assert!(!flipped_dev.disclosure().contains("DEVELOPER MODE"));

        let mut flipped_rev = base.clone();
        flipped_rev.revocations[11] ^= 1;
        assert_ne!(flipped_rev.boot_report_hash(), h_base);
    }
}
