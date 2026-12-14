use sha2::{Digest, Sha256};

pub type Hash32 = [u8; 32];

pub fn sha256_tagged(tag: &[u8], parts: &[&[u8]]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(tag);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn device_id(signing_pk: &[u8; 32], encryption_pk: &[u8; 32], suite_id: u8) -> Hash32 {
    sha256_tagged(b"GO-DEVICE-v1", &[signing_pk, encryption_pk, &[suite_id]])
}

pub fn tx_digest(canonical_signed_body: &[u8]) -> Hash32 {
    sha256_tagged(b"GO-TX-v1", &[canonical_signed_body])
}

pub fn tx_id(tx_digest: &Hash32) -> Hash32 {
    sha256_tagged(b"GO-TXID-v1", &[tx_digest])
}

pub fn cell_hash(cell_bytes: &[u8]) -> Hash32 {
    sha256_tagged(b"GO-CELL-v1", &[cell_bytes])
}

pub fn leaf_hash(epoch: u64, sequence: u64, tx_id: &Hash32, cell_hash: &Hash32) -> Hash32 {
    sha256_tagged(
        b"GO-LEAF-v1",
        &[
            &epoch.to_be_bytes(),
            &sequence.to_be_bytes(),
            tx_id,
            cell_hash,
        ],
    )
}

pub fn next_root(prev_root: &Hash32, leaf: &Hash32) -> Hash32 {
    sha256_tagged(b"GO-ROOT-v1", &[prev_root, leaf])
}

pub fn beacon_commitment(beacon: &Hash32) -> Hash32 {
    sha256_tagged(b"GO-BEACON-v2", &[beacon])
}

pub fn ordered_sort_key(beacon: &Hash32, tx_id: &Hash32) -> Hash32 {
    sha256_tagged(b"GO-ORD-v2", &[beacon, tx_id])
}

pub fn ordered_list_hash(tx_ids: &[Hash32]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(b"GO-ORDER-v2");
    for id in tx_ids {
        h.update(id);
    }
    h.finalize().into()
}

pub fn validity_rule_hash() -> Hash32 {
    sha256_tagged(b"GO-RULE-v1", &[crate::VALIDITY_RULE_V1.as_bytes()])
}

pub fn ordering_rule_hash() -> Hash32 {
    sha256_tagged(b"GO-RULE-v1", &[crate::ORDERING_RULE_V1.as_bytes()])
}

/// Deterministic 8-word human-readable BIP39-en fingerprint (8 x 11 = 88 bits from `device_id[0..11]`).
pub fn fingerprint_words(dev_id: &Hash32) -> [&'static str; 8] {
    let mut out = [""; 8];
    for (w_idx, slot) in out.iter_mut().enumerate() {
        let mut idx: usize = 0;
        for b in 0..11 {
            let bit_pos = w_idx * 11 + b;
            let bit = (dev_id[bit_pos >> 3] >> (7 - (bit_pos & 7))) & 1;
            idx = (idx << 1) | usize::from(bit);
        }
        *slot = crate::bip39_en::BIP39_EN[idx];
    }
    out
}

pub fn format_fingerprint(dev_id: &Hash32) -> alloc::string::String {
    fingerprint_words(dev_id).join(" ")
}

/// Deterministic 4-word BIP39-en close confirmation code (`SHA256("GO-CLOSE-CODE-v2" || close_hash)`).
pub fn close_code_words(close_hash: &Hash32) -> [&'static str; 4] {
    let code = sha256_tagged(b"GO-CLOSE-CODE-v2", &[close_hash]);
    let words8 = fingerprint_words(&code);
    [words8[0], words8[1], words8[2], words8[3]]
}
