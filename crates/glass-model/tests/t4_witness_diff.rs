//! T4.7 Witness Differential & Parity Tests (BioWitnessSim ON vs OFF + Fault Injection).

use std::cell::RefCell;
use std::rc::Rc;

use ed25519_dalek::SigningKey;
use glass_model::mock::{MemoryStorage, MemoryVault, MockClock, MockCounter, MockEntropy};
use glass_model::orderer::{AcceptedEntry, Orderer, OrdererConfig};
use glass_model::traits::{MonotonicCounter, StorageError};
use glass_model::witness::{crc32_ieee, BioWitnessSim, Witness, WitnessError, WitnessTallyRef};
use glass_proto::cell::seal_cell_with_ephemeral;
use glass_proto::intent::Intent;
use glass_proto::types::CounterMode;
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
struct SharedCtr(Rc<RefCell<MockCounter>>);
impl MonotonicCounter for SharedCtr {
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

struct FaultableWitness {
    inner: BioWitnessSim,
    drop_next_accept: bool,
    simulate_timeout: bool,
}

impl Witness for FaultableWitness {
    fn on_open(&mut self, epoch: u64) -> Result<(), WitnessError> {
        self.inner.on_open(epoch)
    }
    fn on_accept(
        &mut self,
        epoch: u64,
        sequence: u64,
        accepted_count: u64,
        tx_id: &[u8; 32],
        receipt_body: &[u8],
    ) -> Result<(), WitnessError> {
        if self.drop_next_accept {
            // Simulates primary CPU fault / divergence skipping or corrupting a witness event
            self.drop_next_accept = false;
            return Ok(());
        }
        self.inner
            .on_accept(epoch, sequence, accepted_count, tx_id, receipt_body)
    }
    fn verify_close(&mut self, epoch: u64, accepted: &[AcceptedEntry]) -> Result<(), WitnessError> {
        if self.simulate_timeout {
            return Err(WitnessError::Timeout);
        }
        self.inner.verify_close(epoch, accepted)
    }
    fn resync(&mut self, epoch: u64, accepted: &[AcceptedEntry]) -> Result<(), WitnessError> {
        self.inner.resync(epoch, accepted)
    }
}

fn seal_test_cell(epoch: u64, epk: &[u8; 32], idx: u8) -> [u8; CELL_SIZE] {
    let uk = SigningKey::from_bytes(&[idx; 32]);
    let intent = Intent::sign_new(epoch, idx as u64, format!("w-{idx}").as_bytes(), &uk).unwrap();
    seal_cell_with_ephemeral(
        epoch,
        epk,
        EphemeralSecret::random_from_rng(DetRng(idx as u64 + 77)),
        [idx; 24],
        &intent.to_bytes(),
    )
    .unwrap()
}

fn make_cfg() -> OrdererConfig {
    OrdererConfig {
        min_epoch_window_ms: 500,
        max_epoch_window_ms: 600_000,
        ..OrdererConfig::for_current_build()
    }
}

#[test]
fn t4_7_fault_free_on_off_byte_identical_and_fault_differential() {
    let run = |with_witness: bool| {
        let clock = MockClock::new(1000);
        let ord = Orderer::new(
            MemoryStorage::with_capacity(1390),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Epoch, 0),
            clock.clone(),
            MockEntropy::from_seed([0x33; 32]),
            make_cfg(),
        )
        .unwrap();
        let mut ord = if with_witness {
            ord.with_witness(Box::new(BioWitnessSim::new()))
        } else {
            ord
        };
        let open = ord.open_epoch().unwrap();
        let epk = open.body.encryption_epoch_public_key;
        let mut r_bytes = Vec::new();
        for i in 1..=4u8 {
            let r = ord.submit_cell(&seal_test_cell(1, &epk, i)).unwrap();
            ciborium::into_writer(&r, &mut r_bytes).unwrap();
        }
        clock.advance(600);
        let close = ord.close_epoch().unwrap();
        let mut c_bytes = Vec::new();
        ciborium::into_writer(&close, &mut c_bytes).unwrap();
        (r_bytes, c_bytes)
    };

    let (r_off, c_off) = run(false);
    let (r_on, c_on) = run(true);
    assert_eq!(
        r_off, r_on,
        "fault-free receipts must be byte-identical ON vs OFF"
    );
    assert_eq!(
        c_off, c_on,
        "fault-free close must be byte-identical ON vs OFF"
    );

    // Fault differential: primary drops an accept notification to witness.
    // OFF releases close; ON refuses close AND burns ZERO monotonic counters on timeout/mismatch.
    let ctr_on = Rc::new(RefCell::new(MockCounter::new(CounterMode::Epoch, 0)));
    let clock = MockClock::new(1000);
    let mut ord_fault_on = Orderer::new(
        MemoryStorage::with_capacity(1390),
        MemoryVault::from_seeds([0x44; 32], [0x55; 32]),
        SharedCtr(ctr_on.clone()),
        clock.clone(),
        MockEntropy::from_seed([0x66; 32]),
        make_cfg(),
    )
    .unwrap()
    .with_witness(Box::new(FaultableWitness {
        inner: BioWitnessSim::new(),
        drop_next_accept: true,
        simulate_timeout: false,
    }));
    let open = ord_fault_on.open_epoch().unwrap();
    ord_fault_on
        .submit_cell(&seal_test_cell(
            1,
            &open.body.encryption_epoch_public_key,
            1,
        ))
        .unwrap();
    clock.advance(600);
    assert!(
        ord_fault_on.close_epoch().is_err(),
        "witness ON must block close after dropped accept"
    );
    assert_eq!(
        ctr_on.borrow().read().unwrap(),
        0,
        "failed close MUST NOT burn OWC counter"
    );

    // Timeout path also blocks close without burning counter
    let ctr_to = Rc::new(RefCell::new(MockCounter::new(CounterMode::Epoch, 0)));
    let clock2 = MockClock::new(1000);
    let mut ord_timeout = Orderer::new(
        MemoryStorage::with_capacity(1390),
        MemoryVault::from_seeds([0x44; 32], [0x55; 32]),
        SharedCtr(ctr_to.clone()),
        clock2.clone(),
        MockEntropy::from_seed([0x66; 32]),
        make_cfg(),
    )
    .unwrap()
    .with_witness(Box::new(FaultableWitness {
        inner: BioWitnessSim::new(),
        drop_next_accept: false,
        simulate_timeout: true,
    }));
    let open2 = ord_timeout.open_epoch().unwrap();
    ord_timeout
        .submit_cell(&seal_test_cell(
            1,
            &open2.body.encryption_epoch_public_key,
            2,
        ))
        .unwrap();
    clock2.advance(600);
    assert!(ord_timeout.close_epoch().is_err());
    assert_eq!(
        ctr_to.borrow().read().unwrap(),
        0,
        "witness timeout MUST NOT burn counter"
    );
}

#[test]
fn t4_6_witness_sim_matches_rust_oracle_1000_seeded_vectors() {
    let mut rng = DetRng(0xB10_5137);
    let mut oracle = WitnessTallyRef::new();
    let mut bio = BioWitnessSim::new();
    oracle.open(1);
    bio.on_open(1).unwrap();
    let mut accepted = Vec::new();
    for seq in 1..=1000u64 {
        let mut tx = [0u8; 32];
        let mut body = [0u8; 64];
        rng.fill_bytes(&mut tx);
        rng.fill_bytes(&mut body);
        let crc = crc32_ieee(0, &body);
        oracle.accept(1, seq, seq, &tx, &body, crc).unwrap();
        bio.on_accept(1, seq, seq, &tx, &body).unwrap();
        accepted.push(AcceptedEntry {
            sequence: seq,
            tx_id: tx,
            cell_hash: [0u8; 32],
            intent_bytes: Vec::new(),
            final_position: 0,
        });
        assert_eq!(oracle.tally().0, seq);
    }
    bio.verify_close(1, &accepted).unwrap();
}
