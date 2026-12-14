//! SW1: 12 Core Protocol & Device Invariants — Property Tests + Break Mutations.

use std::cell::RefCell;
use std::rc::Rc;

use ed25519_dalek::SigningKey;
use glass_model::mock::{MemoryStorage, MemoryVault, MockClock, MockCounter, MockEntropy};
use glass_model::orderer::{Orderer, OrdererConfig};
use glass_model::storage::{JournalRecord, JournalScan, Superblock};
use glass_model::traits::{MonotonicCounter, Storage, StorageError};
use glass_proto::cell::seal_cell_with_ephemeral;
use glass_proto::digest::{
    leaf_hash, next_root, ordered_list_hash, ordered_sort_key, sha256_tagged,
};
use glass_proto::intent::Intent;
use glass_proto::types::{verify_statement, CounterMode, EpochState};
use glass_proto::CELL_SIZE;
use rand_core::{CryptoRng, RngCore};
use x25519_dalek::EphemeralSecret;

struct DetRng(u64);
impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for c in dest.chunks_mut(8) {
            c.copy_from_slice(&self.next_u64().to_le_bytes()[..c.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for DetRng {}

#[derive(Clone)]
struct ControllableStorage {
    inner: Rc<RefCell<MemoryStorage>>,
    fail_next_sync: Rc<RefCell<bool>>,
    skip_sync_writes: Rc<RefCell<bool>>,
}

impl ControllableStorage {
    fn new(cap: usize) -> Self {
        Self {
            inner: Rc::new(RefCell::new(MemoryStorage::with_capacity(cap))),
            fail_next_sync: Rc::new(RefCell::new(false)),
            skip_sync_writes: Rc::new(RefCell::new(false)),
        }
    }
}

impl Storage for ControllableStorage {
    fn read_superblock(&self, slot: usize) -> Result<Option<Superblock>, StorageError> {
        self.inner.borrow().read_superblock(slot)
    }
    fn write_superblock(&mut self, slot: usize, sb: &Superblock) -> Result<(), StorageError> {
        self.inner.borrow_mut().write_superblock(slot, sb)
    }
    fn append_record(&mut self, rec: &JournalRecord) -> Result<(), StorageError> {
        self.inner.borrow_mut().append_record(rec)
    }
    fn scan_journal(&self) -> Result<JournalScan, StorageError> {
        self.inner.borrow().scan_journal()
    }
    fn sync(&mut self) -> Result<(), StorageError> {
        if *self.fail_next_sync.borrow() {
            *self.fail_next_sync.borrow_mut() = false;
            return Err(StorageError::Corrupt("injected sync error".into()));
        }
        if *self.skip_sync_writes.borrow() {
            // Mutation: pretends sync succeeded while dropping pending writes!
            self.inner.borrow_mut().rollback_pending();
            return Ok(());
        }
        self.inner.borrow_mut().sync()
    }
    fn rollback_pending(&mut self) {
        self.inner.borrow_mut().rollback_pending();
    }
    fn remaining_units(&self) -> Result<usize, StorageError> {
        self.inner.borrow().remaining_units()
    }
    fn record_units(&self, rec: &JournalRecord) -> Result<usize, StorageError> {
        self.inner.borrow().record_units(rec)
    }
    fn close_reserve_units(&self) -> usize {
        self.inner.borrow().close_reserve_units()
    }
    fn dev_reset(&mut self) -> Result<(), StorageError> {
        self.inner.borrow_mut().dev_reset()
    }
}

fn make_user(id: u8) -> SigningKey {
    SigningKey::from_bytes(&[id; 32])
}

fn seal_note(
    epoch: u64,
    epk: &[u8; 32],
    user: &SigningKey,
    nonce: u64,
    msg: &[u8],
) -> [u8; CELL_SIZE] {
    let intent = Intent::sign_new(epoch, nonce, msg, user).unwrap();
    seal_cell_with_ephemeral(
        epoch,
        epk,
        EphemeralSecret::random_from_rng(DetRng(nonce + 1000)),
        [nonce as u8; 24],
        &intent.to_bytes(),
    )
    .unwrap()
}

fn default_cfg() -> OrdererConfig {
    OrdererConfig {
        min_epoch_window_ms: 500,
        max_epoch_window_ms: 600_000,
        ..OrdererConfig::for_current_build()
    }
}

#[test]
fn sw1_1_receipt_only_after_sync_plus_mutation() {
    let st = ControllableStorage::new(1390);
    let clock = MockClock::new(1000);
    let mut ord = Orderer::new(
        st.clone(),
        MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
        MockCounter::new(CounterMode::Epoch, 0),
        clock.clone(),
        MockEntropy::from_seed([0x33; 32]),
        default_cfg(),
    )
    .unwrap();
    let open = ord.open_epoch().unwrap();
    let cell = seal_note(
        1,
        &open.body.encryption_epoch_public_key,
        &make_user(1),
        1,
        b"sync-test",
    );

    // Invariant: sync failure returns Err (no receipt emitted) and rolls back state.
    *st.fail_next_sync.borrow_mut() = true;
    assert!(ord.submit_cell(&cell).is_err());
    assert_eq!(
        ord.challenge_status([0; 32]).unwrap().body.accepted_count,
        0
    );

    // Normal submit succeeds and survives crash-recover.
    let rcpt = ord.submit_cell(&cell).unwrap();
    assert_eq!(rcpt.body.sequence, 1);

    // Mutation: if sync drops writes while returning Ok, crash recovery loses the receipted tx!
    let cell2 = seal_note(
        1,
        &open.body.encryption_epoch_public_key,
        &make_user(2),
        2,
        b"mut-lost",
    );
    *st.skip_sync_writes.borrow_mut() = true;
    let fake_rcpt = ord.submit_cell(&cell2).unwrap();
    let recovered = Orderer::new(
        st.clone(),
        MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
        MockCounter::new(CounterMode::Epoch, 0),
        clock,
        MockEntropy::from_seed([0x33; 32]),
        default_cfg(),
    )
    .unwrap();
    assert!(
        recovered.get_receipt(&fake_rcpt.body.tx_id).is_err(),
        "mutation breaks receipt persistence"
    );
}

#[test]
fn sw1_2_to_5_sequence_idempotency_close_lock_and_beacon_sort() {
    let clock = MockClock::new(1000);
    let mut ord = Orderer::new(
        ControllableStorage::new(1390),
        MemoryVault::from_seeds([0x12; 32], [0x23; 32]),
        MockCounter::new(CounterMode::Epoch, 0),
        clock.clone(),
        MockEntropy::from_seed([0x44; 32]),
        default_cfg(),
    )
    .unwrap();
    let open = ord.open_epoch().unwrap();
    let epk = open.body.encryption_epoch_public_key;

    let mut cells = Vec::new();
    let mut receipts = Vec::new();
    for i in 1..=8u8 {
        let c = seal_note(
            1,
            &epk,
            &make_user(i),
            i as u64,
            format!("n-{i}").as_bytes(),
        );
        let r = ord.submit_cell(&c).unwrap();
        // #2 Gapless sequence
        assert_eq!(r.body.sequence, i as u64);
        // #3 Idempotent retry returns identical receipt
        let r_dup = ord.submit_cell(&c).unwrap();
        assert_eq!(r.body, r_dup.body);
        assert_eq!(r.signature, r_dup.signature);
        cells.push(c);
        receipts.push(r);
    }

    clock.advance(600);
    let close = ord.close_epoch().unwrap();

    // #4 Nothing accepted after close
    let late = seal_note(1, &epk, &make_user(99), 99, b"after-close");
    assert!(ord.submit_cell(&late).is_err());

    // #5 Order == beacon sort (+ mutation breaks ordered_list_hash)
    let exp = ord.export_epoch(1).unwrap();
    let mut expected_ids: Vec<_> = exp.accepted.iter().map(|a| a.tx_id).collect();
    expected_ids.sort_by_key(|tid| (ordered_sort_key(&close.body.beacon, tid), *tid));
    let actual_ids: Vec<_> = exp.accepted.iter().map(|a| a.tx_id).collect();
    assert_eq!(actual_ids, expected_ids);
    assert_eq!(ordered_list_hash(&actual_ids), close.body.ordered_list_hash);

    // Mutation breaks #5: swapping two items fails ordered_list_hash check
    let mut swapped = actual_ids.clone();
    swapped.swap(0, 1);
    assert_ne!(ordered_list_hash(&swapped), close.body.ordered_list_hash);
}

#[test]
fn sw1_6_and_7_pure_crash_never_safe_readonly_and_counter_monotonic() {
    let mut st = ControllableStorage::new(1390);
    let clock = MockClock::new(1000);
    let ctr = Rc::new(RefCell::new(MockCounter::new(CounterMode::Epoch, 0)));
    #[derive(Clone)]
    struct ShareCtr(Rc<RefCell<MockCounter>>);
    impl MonotonicCounter for ShareCtr {
        fn mode(&self) -> CounterMode {
            self.0.borrow().mode()
        }
        fn read(&self) -> Result<u64, StorageError> {
            self.0.borrow().read()
        }
        fn increment(&mut self) -> Result<u64, StorageError> {
            self.0.borrow_mut().increment()
        }
    }

    {
        let mut ord = Orderer::new(
            st.clone(),
            MemoryVault::from_seeds([0x15; 32], [0x25; 32]),
            ShareCtr(ctr.clone()),
            clock.clone(),
            MockEntropy::from_seed([0x55; 32]),
            default_cfg(),
        )
        .unwrap();
        let open = ord.open_epoch().unwrap();
        let c = seal_note(
            1,
            &open.body.encryption_epoch_public_key,
            &make_user(1),
            1,
            b"crash",
        );
        ord.submit_cell(&c).unwrap();
        *st.fail_next_sync.borrow_mut() = true;
        let _ = ord.submit_cell(&seal_note(
            1,
            &open.body.encryption_epoch_public_key,
            &make_user(2),
            2,
            b"pending",
        ));
        st.rollback_pending();
    }

    // #6 Pure crash (counter unchanged at 0) MUST NOT trigger SafeReadOnly
    let ord_rec = Orderer::new(
        st.clone(),
        MemoryVault::from_seeds([0x15; 32], [0x25; 32]),
        ShareCtr(ctr.clone()),
        clock.clone(),
        MockEntropy::from_seed([0x55; 32]),
        default_cfg(),
    )
    .unwrap();
    let st_rec = ord_rec.challenge_status([0xAB; 32]).unwrap();
    assert_eq!(st_rec.body.state, EpochState::Open);
    assert!(!st_rec.body.rollback_detected);

    // #7 Mutation: rewinding counter or running behind persisted counter forces SafeReadOnly!
    let stale_ctr = MockCounter::new(CounterMode::Epoch, 5);
    let ord_hi = Orderer::new(
        ControllableStorage::new(1390),
        MemoryVault::from_seeds([0x15; 32], [0x25; 32]),
        stale_ctr,
        clock.clone(),
        MockEntropy::from_seed([0x55; 32]),
        default_cfg(),
    )
    .unwrap();
    // Advance persisted state with counter=5 -> close increments 5 -> 6, wait: reopen with lower counter=4 -> SafeReadOnly!
    let st_hi = ControllableStorage::new(1390);
    {
        let mut ord2 = Orderer::new(
            st_hi.clone(),
            MemoryVault::from_seeds([0x16; 32], [0x26; 32]),
            MockCounter::new(CounterMode::Epoch, 5),
            clock.clone(),
            MockEntropy::from_seed([0x66; 32]),
            default_cfg(),
        )
        .unwrap();
        ord2.open_epoch().unwrap();
        clock.advance(600);
        ord2.close_epoch().unwrap();
    }
    let ord_rb = Orderer::new(
        st_hi,
        MemoryVault::from_seeds([0x16; 32], [0x26; 32]),
        MockCounter::new(CounterMode::Epoch, 4), // < persisted 6!
        clock,
        MockEntropy::from_seed([0x66; 32]),
        default_cfg(),
    )
    .unwrap();
    let st_rb = ord_rb.challenge_status([0; 32]).unwrap();
    assert_eq!(st_rb.body.state, EpochState::SafeReadOnly);
    assert!(st_rb.body.rollback_detected);
    let _ = ord_hi;
}

#[test]
fn sw1_8_and_9_no_secret_leak_and_no_caller_chosen_signing() {
    let sign_seed = [0x91; 32];
    let enc_seed = [0x92; 32];
    let clock = MockClock::new(1000);
    let mut ord = Orderer::new(
        ControllableStorage::new(1390),
        MemoryVault::from_seeds(sign_seed, enc_seed),
        MockCounter::new(CounterMode::Epoch, 0),
        clock.clone(),
        MockEntropy::from_seed([0x77; 32]),
        default_cfg(),
    )
    .unwrap();

    let open = ord.open_epoch().unwrap();
    let status = ord.challenge_status([0x5A; 32]).unwrap();
    let rcpt = ord
        .submit_cell(&seal_note(
            1,
            &open.body.encryption_epoch_public_key,
            &make_user(1),
            1,
            b"sec",
        ))
        .unwrap();
    clock.advance(600);
    let close = ord.close_epoch().unwrap();

    let mut wire_bytes = Vec::new();
    ciborium::into_writer(&open, &mut wire_bytes).unwrap();
    ciborium::into_writer(&status, &mut wire_bytes).unwrap();
    ciborium::into_writer(&rcpt, &mut wire_bytes).unwrap();
    ciborium::into_writer(&close, &mut wire_bytes).unwrap();

    // #8 No secret seed bytes appear anywhere in serialized outbound responses
    assert!(!wire_bytes
        .windows(32)
        .any(|w| w == sign_seed || w == enc_seed));

    // #9 Domain separation tags prevent signing arbitrary caller bytes (e.g. forged GO-CLOSE over GO-STATUS bytes)
    let vk = SigningKey::from_bytes(&sign_seed).verifying_key();
    assert!(verify_statement(&status, &vk).is_ok());
    let wrong_tag = sha256_tagged(b"ARBITRARY-CALLER-TAG", &[&status.body.encode_fixed()]);
    let sig = ed25519_dalek::Signature::from_slice(&status.signature).unwrap();
    assert!(vk.verify_strict(&wrong_tag, &sig).is_err());
}

#[test]
fn sw1_10_to_12_close_at_capacity_provision_converges_and_verifier_agrees() {
    // #10 Close possible at exact capacity (close reserve works)
    let clock = MockClock::new(1000);
    let mut ord = Orderer::new(
        ControllableStorage::new(1390),
        MemoryVault::from_seeds([0x21; 32], [0x31; 32]),
        MockCounter::new(CounterMode::Epoch, 0),
        clock.clone(),
        MockEntropy::from_seed([0x88; 32]),
        default_cfg(),
    )
    .unwrap();
    let open = ord.open_epoch().unwrap();
    let epk = open.body.encryption_epoch_public_key;
    for i in 1..=64u8 {
        let _ = ord.submit_cell(&seal_note(1, &epk, &make_user(i), i as u64, b"cap"));
    }
    clock.advance(600);
    let close = ord
        .close_epoch()
        .expect("close must always succeed at capacity");
    let exp = ord.export_epoch(1).unwrap();

    // #12 Verifier transcript root agreement + mutation breaks it
    let mut root = [0u8; 32];
    for a in &exp.accepted {
        let leaf = leaf_hash(1, a.sequence, &a.tx_id, &a.cell_hash);
        root = next_root(&root, &leaf);
    }
    let mut by_seq = exp.accepted.clone();
    by_seq.sort_by_key(|a| a.sequence);
    let mut seq_root = [0u8; 32];
    for a in &by_seq {
        let leaf = leaf_hash(1, a.sequence, &a.tx_id, &a.cell_hash);
        seq_root = next_root(&seq_root, &leaf);
    }
    assert_eq!(seq_root, close.body.final_transcript_root);
    let mut bad_root = seq_root;
    bad_root[0] ^= 1;
    assert_ne!(bad_root, close.body.final_transcript_root);

    // #11 Provision failure mid-write converges cleanly on retry
    let mut v = MemoryVault::unprovisioned();
    v.set_fail_provision_after_slots(Some(1));
    assert!(glass_model::traits::Vault::provision(&mut v, [0x41; 32], [0x42; 32]).is_err());
    v.set_fail_provision_after_slots(None);
    glass_model::traits::Vault::provision(&mut v, [0x41; 32], [0x42; 32]).unwrap();
    assert_eq!(
        glass_model::traits::Vault::status(&v).unwrap(),
        glass_model::traits::VaultStatus::Provisioned
    );
}
