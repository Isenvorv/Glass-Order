pub use glass_model::*;
pub use glass_proto::*;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionMode {
    Honest,
    OmitPosition(u64),
    InjectTx([u8; 32]),
    DuplicatePosition(u64),
    ReorderSwap(usize, usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutedBlock {
    pub executed_tx_ids: Vec<String>,
}

/// Simulate an untrusted host sequencer executing an exported ordered batch,
/// either honestly or in adversarial conformance mode.
pub fn execute_batch(accepted_tx_ids: &[[u8; 32]], mode: ExecutionMode) -> ExecutedBlock {
    let mut ids: Vec<[u8; 32]> = accepted_tx_ids.to_vec();
    match mode {
        ExecutionMode::Honest => {}
        ExecutionMode::OmitPosition(pos_1based) => {
            let idx = pos_1based.saturating_sub(1) as usize;
            if idx < ids.len() {
                ids.remove(idx);
            }
        }
        ExecutionMode::InjectTx(fake_tx_id) => {
            ids.push(fake_tx_id);
        }
        ExecutionMode::DuplicatePosition(pos_1based) => {
            let idx = pos_1based.saturating_sub(1) as usize;
            if let Some(dup) = ids.get(idx).copied() {
                ids.insert(idx + 1, dup);
            }
        }
        ExecutionMode::ReorderSwap(a_1based, b_1based) => {
            let i = a_1based.saturating_sub(1);
            let j = b_1based.saturating_sub(1);
            if i < ids.len() && j < ids.len() {
                ids.swap(i, j);
            }
        }
    }
    ExecutedBlock {
        executed_tx_ids: ids.into_iter().map(hex::encode).collect(),
    }
}
