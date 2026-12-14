#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

pub mod bip39_en;
pub mod cell;
pub mod digest;
pub mod error;
pub mod intent;
pub mod types;

include!(concat!(env!("OUT_DIR"), "/build_id.rs"));

/// Explicit all-zero sentinel indicating boot stage firmware measurements are not exposed to user space (B3).
pub const UNMEASURED_BOOT_REPORT_HASH: [u8; 32] = [0u8; 32];

pub const PROTOCOL_VERSION: u8 = 2;
pub const SUITE_ID: u8 = 1; // X25519 + HKDF-SHA256 + XChaCha20-Poly1305 + Ed25519 + SHA-256 (suite-agile)
pub const MAX_INTENTS_PER_EPOCH: usize = 64;
/// Measured capacity on Baochip-1x AppKey RRAM slots `146..1536` (`1,390` slots * 32 B = 44,480 B).
/// Each epoch is capped at `MAX_INTENTS_PER_EPOCH = 64`: Epoch 1 with `64` intents uses
/// 4 (prov) + 15 (open) + 64*16 (1,024) + 3 (seal) + 15 (close) = `1,061` slots, leaving `329` slots
/// -> Epoch 2 (`329 - 15 - 18 = 296` / 16) fits **18** more intents (`82` intents across 2 epochs).
pub const MAX_STORED_EPOCHS: usize = 8;
pub const DEFAULT_MIN_EPOCH_WINDOW_MS: u64 = 1_000;
/// Device-side cap preventing a hostile host from holding an epoch open indefinitely.
pub const DEFAULT_MAX_EPOCH_WINDOW_MS: u64 = 3_600_000;
pub const CELL_SIZE: usize = 512;
pub const PLAINTEXT_INTENT_SIZE: usize = 256;
pub const MAX_MESSAGE_SIZE: usize = 64;

/// Deterministic v0.2 validity rule description (`suite=1;` bound) hashed into `validity_rule_hash`.
pub const VALIDITY_RULE_V1: &str = "GO-VALIDITY-v2:suite=1;canonical=fixed256;epoch=open;action=POST_MESSAGE(1);sig=ed25519_strict;nonce=unique_in_epoch;payload<=64;zero_pad=true;dedup=tx_id_body;cap=64";
/// Deterministic v0.2 committed-beacon ordering rule description (`suite=1;` bound) hashed into `ordering_rule_hash`.
pub const ORDERING_RULE_V1: &str = "GO-ORDERING-v2:suite=1;sort_by(sha256('GO-ORD-v2'||beacon||tx_id),tx_id);committed_in_open;revealed_in_close;min_window";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell::{
        derive_epoch_public_key, derive_epoch_secret, open_cell, seal_cell_with_ephemeral,
    };
    use crate::digest::{beacon_commitment, device_id, fingerprint_words, ordered_sort_key};
    use crate::error::ProtoError;
    use crate::intent::Intent;
    use crate::types::{
        decode_base64url, decode_compact_receipt, decode_receipt_token, encode_base64url,
        encode_compact_receipt, encode_receipt_token, sign_statement, verify_statement,
        CounterMode, DomainTagged, EpochClose, EpochOpen, EpochState, Receipt, Status,
    };
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

    #[test]
    fn tx_id_depends_only_on_192_byte_body_not_signature() {
        let sk = SigningKey::from_bytes(&[0x12; 32]);
        let mut intent = Intent::sign_new(1, 7, b"hello", &sk).unwrap();
        let orig_tx_id = intent.tx_id();
        intent.user_signature[0] ^= 0xFF;
        assert_eq!(
            intent.tx_id(),
            orig_tx_id,
            "tx_id must be invariant to signature bytes"
        );
        assert_eq!(intent.verify_signature(), Err(ProtoError::InvalidSignature));
    }

    #[test]
    fn ed25519_verify_strict_rejects_small_order_identity_and_noncanonical_scalar() {
        // Small-order R = identity point (32 bytes of 0, first byte 0x01 in compressed Edwards Y) + zero pk
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let mut intent = Intent::sign_new(1, 1, b"m", &sk).unwrap();
        // Set R to torsion point of order 8 and force failure via verify_strict
        intent.user_signature[..32].copy_from_slice(&[0u8; 32]);
        intent.user_signature[0] = 0x01;
        assert_eq!(intent.verify_signature(), Err(ProtoError::InvalidSignature));

        // Non-canonical S >= L (set high bit of S at byte 63) must fail strict check
        let mut intent2 = Intent::sign_new(1, 2, b"m", &sk).unwrap();
        intent2.user_signature[63] |= 0x80;
        assert_eq!(
            intent2.verify_signature(),
            Err(ProtoError::InvalidSignature)
        );

        // Zero public key (torsion / identity edge case) rejected cleanly
        intent2.sender_public_key = [0u8; 32];
        intent2.sender_public_key[0] = 0x01;
        assert_eq!(
            intent2.verify_signature(),
            Err(ProtoError::InvalidSignature)
        );
    }

    #[test]
    fn cell_seal_and_open_rejects_corruption_and_wrong_padding() {
        let dev_sk = StaticSecret::from([0x44; 32]);
        let dev_pk = PublicKey::from(&dev_sk).to_bytes();
        let usk = SigningKey::from_bytes(&[0x55; 32]);
        let intent = Intent::sign_new(2, 1, b"abc", &usk).unwrap();

        let static_ek = StaticSecret::from([0x22; 32]);
        let ep1_pk = derive_epoch_public_key(&static_ek, 1);
        let ep2_pk = derive_epoch_public_key(&static_ek, 2);
        assert_ne!(ep1_pk, ep2_pk, "per-epoch X25519 keys must rotate cleanly");
        assert_ne!(ep2_pk, dev_pk);
        let ep2_sk = derive_epoch_secret(&static_ek, 2);
        let eph = EphemeralSecret::random_from_rng(rand_core_zero());
        let mut cell =
            seal_cell_with_ephemeral(2, &ep2_pk, eph, [9u8; 24], &intent.to_bytes()).unwrap();
        let (ep, pt) = open_cell(&ep2_sk, &cell).unwrap();
        assert_eq!(ep, 2);
        assert_eq!(pt, intent.to_bytes());
        assert_eq!(open_cell(&dev_sk, &cell), Err(ProtoError::AeadFailed));

        cell[400] = 1; // non-zero trailing pad
        assert_eq!(open_cell(&ep2_sk, &cell), Err(ProtoError::NonZeroPadding));
        cell[400] = 0;
        cell[120] ^= 1; // corrupt ciphertext
        assert_eq!(open_cell(&ep2_sk, &cell), Err(ProtoError::AeadFailed));
    }

    #[test]
    fn fixed_binary_signing_offsets_and_vectors_are_exact() {
        let open = EpochOpen {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            device_id: [0x11; 32],
            epoch: 1,
            previous_close_hash: [0x00; 32],
            opening_counter_value: 5,
            counter_mode: CounterMode::Epoch,
            opened_at_ms: 1000,
            min_window_ms: 1000,
            max_window_ms: DEFAULT_MAX_EPOCH_WINDOW_MS,
            beacon_commitment: beacon_commitment(&[0x77; 32]),
            validity_rule_hash: [0x22; 32],
            ordering_rule_hash: [0x33; 32],
            build_id: [0xAA; 32],
            boot_report_hash: [0xBB; 32],
            encryption_epoch_public_key: [0xCC; 32],
        };
        let bytes = open.to_signing_bytes();
        assert_eq!(bytes.len(), EpochOpen::ENCODED_LEN);
        assert_eq!(bytes[0], PROTOCOL_VERSION);
        assert_eq!(bytes[1], SUITE_ID);
        assert_eq!(&bytes[2..34], &[0x11; 32]);
        assert_eq!(&bytes[34..42], &1u64.to_be_bytes());
        assert_eq!(&bytes[74..82], &5u64.to_be_bytes());
        assert_eq!(bytes[82], 2u8); // CounterMode::Epoch
        assert_eq!(&bytes[83..91], &1000u64.to_be_bytes());
        assert_eq!(&bytes[91..99], &1000u64.to_be_bytes());
        assert_eq!(&bytes[99..107], &DEFAULT_MAX_EPOCH_WINDOW_MS.to_be_bytes());
        assert_eq!(&bytes[107..139], &beacon_commitment(&[0x77; 32]));
        assert_eq!(&bytes[267..299], &[0xCC; 32]);

        let rcpt = Receipt {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            device_id: [0x11; 32],
            epoch: 1,
            sequence: 3,
            tx_id: [0x44; 32],
            cell_hash: [0x55; 32],
            accepted_count: 3,
            transcript_root: [0x66; 32],
            counter_value: 5,
            counter_mode: CounterMode::Epoch,
            validity_rule_hash: [0x22; 32],
            ordering_rule_hash: [0x33; 32],
            build_id: [0xAA; 32],
        };
        assert_eq!(rcpt.to_signing_bytes().len(), Receipt::ENCODED_LEN);

        let close = EpochClose {
            protocol_version: PROTOCOL_VERSION,
            suite_id: SUITE_ID,
            device_id: [0x11; 32],
            epoch: 1,
            previous_close_hash: [0x00; 32],
            opening_counter_value: 5,
            closing_counter_value: 6,
            counter_mode: CounterMode::Epoch,
            closed_at_ms: 2500,
            beacon: [0x77; 32],
            accepted_count: 3,
            final_transcript_root: [0x88; 32],
            ordered_list_hash: [0x99; 32],
            validity_rule_hash: [0x22; 32],
            ordering_rule_hash: [0x33; 32],
            build_id: [0xAA; 32],
        };
        assert_eq!(close.to_signing_bytes().len(), EpochClose::ENCODED_LEN);

        let st = Status {
            challenge_nonce: [0xEE; 32],
            device_id: [0x11; 32],
            epoch: 1,
            state: EpochState::Open,
            rollback_detected: false,
            provisioned: true,
            next_sequence: 4,
            accepted_count: 3,
            transcript_root: [0x66; 32],
            previous_close_hash: [0x00; 32],
            counter_value: 5,
            counter_mode: CounterMode::Epoch,
            beacon_commitment: [0x44; 32],
            remaining_intent_capacity: 61,
            validity_rule_hash: [0x22; 32],
            ordering_rule_hash: [0x33; 32],
            build_id: [0xAA; 32],
            boot_report_hash: [0xBB; 32],
        };
        assert_eq!(st.to_signing_bytes().len(), Status::ENCODED_LEN);

        let sk = SigningKey::from_bytes(&[0x21; 32]);
        let vk = VerifyingKey::from(&sk);
        let signed = sign_statement(st, &sk).unwrap();
        assert!(verify_statement(&signed, &vk).is_ok());

        let signed_rcpt = sign_statement(rcpt, &sk).unwrap();
        let compact = encode_compact_receipt(&signed_rcpt).unwrap();
        let b64 = encode_base64url(&compact);
        assert_eq!(b64.len(), 431);
        let decoded = decode_compact_receipt(&decode_base64url(&b64).unwrap()).unwrap();
        assert_eq!(decoded, signed_rcpt);

        let spk = vk.to_bytes();
        let epk = [0x99; 32];
        let tok = encode_receipt_token(&signed_rcpt, &spk, &epk).unwrap();
        assert!(tok.starts_with("GO1."));
        assert_eq!(tok.len(), 4 + 516);
        let (dec_r, dec_s, dec_e) = decode_receipt_token(&tok).unwrap();
        assert_eq!((dec_r, dec_s, dec_e), (signed_rcpt, spk, epk));

        let words = fingerprint_words(&device_id(&[0x11; 32], &[0x22; 32], SUITE_ID));
        assert_eq!(words.len(), 8);
        assert!(words.iter().all(|w| crate::bip39_en::BIP39_EN.contains(w)));
        assert_ne!(ordered_sort_key(&[0x77; 32], &[0x11; 32]), [0u8; 32]);
    }

    struct ZeroRng;
    impl rand_core::RngCore for ZeroRng {
        fn next_u32(&mut self) -> u32 {
            0x01020304
        }
        fn next_u64(&mut self) -> u64 {
            0x0102030405060708
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = (i as u8).wrapping_add(1);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand_core::CryptoRng for ZeroRng {}
    fn rand_core_zero() -> ZeroRng {
        ZeroRng
    }

    #[test]
    fn x25519_small_order_ephemeral_pubkey_rejected() {
        let dev_sk = StaticSecret::from([0x22; 32]);
        let dev_pk = PublicKey::from(&dev_sk).to_bytes();
        let usk = SigningKey::from_bytes(&[0x33; 32]);
        let intent = Intent::sign_new(1, 1, b"small-order-test", &usk).unwrap();
        let mut cell = seal_cell_with_ephemeral(
            1,
            &dev_pk,
            EphemeralSecret::random_from_rng(rand_core_zero()),
            [0x44; 24],
            &intent.to_bytes(),
        )
        .unwrap();
        for low_order in [[0u8; 32], {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        }] {
            cell[10..42].copy_from_slice(&low_order);
            assert_eq!(open_cell(&dev_sk, &cell), Err(ProtoError::AeadFailed));
        }
    }
}
