#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ed25519_dalek::{SigningKey, VerifyingKey};
    use glass_model::{
        FileCounter, FileStorage, JournalRecord, JournalScan, MemoryStorage, MemoryVault,
        MockClock, MockCounter, MockEntropy, MonotonicCounter, Orderer, OrdererConfig,
        OrdererError, Storage, StorageError, Superblock,
    };
    use glass_proto::cell::seal_cell_with_ephemeral;
    use glass_proto::digest::{
        beacon_commitment, ordered_list_hash, ordered_sort_key, sha256_tagged,
    };
    use glass_proto::intent::Intent;
    use glass_proto::types::{verify_statement, CounterMode, DomainTagged, EpochState};
    use glass_proto::{CELL_SIZE, MAX_INTENTS_PER_EPOCH, MAX_STORED_EPOCHS};
    use x25519_dalek::EphemeralSecret;

    struct DetRng(u64);
    impl rand_core::RngCore for DetRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let b = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rand_core::CryptoRng for DetRng {}

    fn make_orderer_seed(
        mode: CounterMode,
        entropy_seed: [u8; 32],
    ) -> (
        Orderer<MemoryStorage, MemoryVault, MockCounter, MockClock, MockEntropy>,
        MockClock,
    ) {
        let storage = MemoryStorage::default();
        let vault = MemoryVault::from_seeds([0x11; 32], [0x22; 32]);
        let counter = MockCounter::new(mode, 0);
        let clock = MockClock::new(1_000);
        let entropy = MockEntropy::from_seed(entropy_seed);
        let mut cfg = OrdererConfig::for_current_build();
        cfg.min_epoch_window_ms = 500;
        let ord = Orderer::new(storage, vault, counter, clock.clone(), entropy, cfg).unwrap();
        (ord, clock)
    }

    fn make_orderer(
        mode: CounterMode,
    ) -> (
        Orderer<MemoryStorage, MemoryVault, MockCounter, MockClock, MockEntropy>,
        MockClock,
    ) {
        make_orderer_seed(mode, [0x77; 32])
    }

    fn user_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn seal_for_test(
        epoch: u64,
        recipient_pk: &[u8; 32],
        user_sk: &SigningKey,
        nonce: u64,
        msg: &[u8],
        cell_nonce: [u8; 24],
    ) -> [u8; CELL_SIZE] {
        let intent = Intent::sign_new(epoch, nonce, msg, user_sk).unwrap();
        let pt = intent.to_bytes();
        let ephem = EphemeralSecret::random_from_rng(DetRng(nonce ^ (cell_nonce[0] as u64)));
        seal_cell_with_ephemeral(epoch, recipient_pk, ephem, cell_nonce, &pt).unwrap()
    }

    #[test]
    fn full_epoch_lifecycle_and_chaining() {
        let (mut ord, clock) = make_orderer(CounterMode::Epoch);
        let desc = ord.descriptor().unwrap();
        let vk = VerifyingKey::from_bytes(&desc.signing_public_key).unwrap();

        let open1 = ord.open_epoch().unwrap();
        verify_statement(&open1, &vk).unwrap();
        assert_eq!(open1.body.epoch, 1);
        assert_eq!(ord.state(), EpochState::Open);

        let alice = user_key(1);
        let bob = user_key(2);
        let carol = user_key(3);

        let ep1_pk = &open1.body.encryption_epoch_public_key;
        let c1 = seal_for_test(1, ep1_pk, &alice, 1, b"first", [1; 24]);
        let c2 = seal_for_test(1, ep1_pk, &bob, 1, b"second", [2; 24]);
        let c3 = seal_for_test(1, ep1_pk, &carol, 1, b"third", [3; 24]);

        let r1 = ord.submit_cell(&c1).unwrap();
        let r2 = ord.submit_cell(&c2).unwrap();
        let r3 = ord.submit_cell(&c3).unwrap();
        verify_statement(&r1, &vk).unwrap();
        verify_statement(&r2, &vk).unwrap();
        verify_statement(&r3, &vk).unwrap();
        assert_eq!(r1.body.sequence, 1);
        assert_eq!(r2.body.sequence, 2);
        assert_eq!(r3.body.sequence, 3);

        // I3: Duplicate tx_id retry returns exact same receipt without advancing sequence
        let r2_retry = ord.submit_cell(&c2).unwrap();
        assert_eq!(r2_retry, r2);

        // D2: Early close refused before min_window_ms
        assert!(matches!(
            ord.close_epoch(),
            Err(OrdererError::EpochWindowNotElapsed { .. })
        ));
        clock.advance(500);

        let close1 = ord.close_epoch().unwrap();
        verify_statement(&close1, &vk).unwrap();
        assert_eq!(close1.body.accepted_count, 3);
        assert_eq!(close1.body.final_transcript_root, r3.body.transcript_root);
        assert_eq!(
            beacon_commitment(&close1.body.beacon),
            open1.body.beacon_commitment
        );
        assert_eq!(close1.body.closing_counter_value, 1);

        let exp1 = ord.export_epoch(1).unwrap();
        assert_eq!(exp1.accepted.len(), 3);
        let tx_ids: Vec<[u8; 32]> = exp1.accepted.iter().map(|e| e.tx_id).collect();
        assert_eq!(close1.body.ordered_list_hash, ordered_list_hash(&tx_ids));
        for (idx, e) in exp1.accepted.iter().enumerate() {
            assert_eq!(e.final_position, idx as u64 + 1);
            if idx + 1 < exp1.accepted.len() {
                let k_cur = ordered_sort_key(&close1.body.beacon, &e.tx_id);
                let k_nxt = ordered_sort_key(&close1.body.beacon, &exp1.accepted[idx + 1].tx_id);
                assert!((k_cur, e.tx_id) <= (k_nxt, exp1.accepted[idx + 1].tx_id));
            }
        }

        // Open epoch 2 and verify fixed-binary close chaining
        let open2 = ord.open_epoch().unwrap();
        let expected_prev_hash =
            sha256_tagged(b"GO-CLOSE-HASH-v2", &[&close1.body.to_signing_bytes()]);
        assert_eq!(open2.body.previous_close_hash, expected_prev_hash);
    }

    #[test]
    fn beacon_ordering_is_invariant_across_all_delivery_permutations() {
        let mut perms: Vec<[usize; 4]> = Vec::new();
        for a in 0..4 {
            for b in 0..4 {
                if b == a {
                    continue;
                }
                for c in 0..4 {
                    if c == a || c == b {
                        continue;
                    }
                    let d = 6 - a - b - c;
                    perms.push([a, b, c, d]);
                }
            }
        }
        assert_eq!(perms.len(), 24);

        let mut reference_order: Option<Vec<[u8; 32]>> = None;
        let mut reference_hash: Option<[u8; 32]> = None;

        for perm in perms {
            let (mut ord, clock) = make_orderer(CounterMode::Epoch);
            let open1 = ord.open_epoch().unwrap();
            let ep1_pk = &open1.body.encryption_epoch_public_key;

            let base_cells = [
                seal_for_test(1, ep1_pk, &user_key(11), 1, b"tx-a", [11; 24]),
                seal_for_test(1, ep1_pk, &user_key(12), 1, b"tx-b", [12; 24]),
                seal_for_test(1, ep1_pk, &user_key(13), 1, b"tx-c", [13; 24]),
                seal_for_test(1, ep1_pk, &user_key(14), 1, b"tx-d", [14; 24]),
            ];
            for idx in perm {
                ord.submit_cell(&base_cells[idx]).unwrap();
            }
            clock.advance(500);
            let close = ord.close_epoch().unwrap();
            let exp = ord.export_epoch(1).unwrap();
            let order: Vec<[u8; 32]> = exp.accepted.iter().map(|e| e.tx_id).collect();
            match (&reference_order, &reference_hash) {
                (None, None) => {
                    reference_order = Some(order);
                    reference_hash = Some(close.body.ordered_list_hash);
                }
                (Some(ref_ord), Some(ref_h)) => {
                    assert_eq!(&order, ref_ord, "permutation {perm:?} changed final order");
                    assert_eq!(&close.body.ordered_list_hash, ref_h);
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn adversarial_inputs_rejected_with_uniform_opaque_error() {
        let (mut ord, clock) = make_orderer(CounterMode::DevelopmentSimulated);
        let open1 = ord.open_epoch().unwrap();
        let ep1_pk = &open1.body.encryption_epoch_public_key;

        // 1. Truncated cell
        assert!(matches!(
            ord.submit_cell(&[0u8; 100]),
            Err(OrdererError::CellRejected)
        ));

        // 2. Tampered ciphertext
        let alice = user_key(10);
        let mut bad_cell = seal_for_test(1, ep1_pk, &alice, 1, b"hi", [9; 24]);
        bad_cell[100] ^= 0xFF;
        assert!(matches!(
            ord.submit_cell(&bad_cell),
            Err(OrdererError::CellRejected)
        ));

        // 3. Wrong epoch
        let wrong_epoch = seal_for_test(2, ep1_pk, &alice, 1, b"hi", [8; 24]);
        assert!(matches!(
            ord.submit_cell(&wrong_epoch),
            Err(OrdererError::CellRejected)
        ));

        // 4. Duplicate sender nonce (different message, same nonce)
        let good = seal_for_test(1, ep1_pk, &alice, 1, b"msg1", [7; 24]);
        ord.submit_cell(&good).unwrap();
        let dup_nonce = seal_for_test(1, ep1_pk, &alice, 1, b"msg2", [6; 24]);
        assert!(matches!(
            ord.submit_cell(&dup_nonce),
            Err(OrdererError::CellRejected)
        ));

        // 5. Bad user signature -> indistinguishable CellRejected (no error oracle!)
        let mut bad_intent = Intent::sign_new(1, 2, b"forged", &alice).unwrap();
        bad_intent.user_signature[0] ^= 0x01;
        let forged_cell = seal_cell_with_ephemeral(
            1,
            ep1_pk,
            EphemeralSecret::random_from_rng(DetRng(42)),
            [5; 24],
            &bad_intent.to_bytes(),
        )
        .unwrap();
        assert!(matches!(
            ord.submit_cell(&forged_cell),
            Err(OrdererError::CellRejected)
        ));

        // Verify wire error strings match identically across all cell failures
        assert_eq!(
            OrdererError::CellRejected.to_string(),
            ord.submit_cell(&dup_nonce).unwrap_err().to_string()
        );

        // 6. Submit after close (I6)
        clock.advance(500);
        ord.close_epoch().unwrap();
        let after_close = seal_for_test(1, ep1_pk, &alice, 3, b"late", [4; 24]);
        assert!(matches!(
            ord.submit_cell(&after_close),
            Err(OrdererError::InvalidState(EpochState::Closed))
        ));
    }

    #[test]
    fn capacity_and_storage_quotas_enforced() {
        let (mut ord, clock) = make_orderer(CounterMode::Epoch);
        let open1 = ord.open_epoch().unwrap();
        let ep1_pk = &open1.body.encryption_epoch_public_key;
        let alice = user_key(20);

        for i in 1..=(MAX_INTENTS_PER_EPOCH as u64) {
            let cell = seal_for_test(
                1,
                ep1_pk,
                &alice,
                i,
                format!("m{i}").as_bytes(),
                [i as u8; 24],
            );
            ord.submit_cell(&cell).unwrap();
        }
        let overflow = seal_for_test(1, ep1_pk, &alice, 999, b"over", [99; 24]);
        assert!(matches!(
            ord.submit_cell(&overflow),
            Err(OrdererError::EpochFull)
        ));
        clock.advance(500);
        ord.close_epoch().unwrap();

        for _ in 2..=MAX_STORED_EPOCHS {
            ord.open_epoch().unwrap();
            clock.advance(500);
            ord.close_epoch().unwrap();
        }
        assert!(matches!(ord.open_epoch(), Err(OrdererError::StorageFull)));
        assert_eq!(ord.state(), EpochState::Full);
    }

    #[test]
    fn epoch_mode_rollback_and_old_record_corruption_trigger_safe_read_only() {
        let base_dir = temp_dir("rollback_epoch");
        let snap_dir = temp_dir("rollback_epoch_snap");
        let ctr_file = base_dir.with_extension("counter");
        let _ = std::fs::remove_file(&ctr_file);

        let clock = MockClock::new(1000);
        {
            let fs = FileStorage::open(&base_dir).unwrap();
            let ctr = FileCounter::open(&ctr_file, CounterMode::Epoch).unwrap();
            let mut ord = Orderer::new(
                fs,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                ctr,
                clock.clone(),
                MockEntropy::from_seed([5; 32]),
                OrdererConfig::for_current_build(),
            )
            .unwrap();
            // Epoch 1 -> close -> counter becomes 1
            ord.open_epoch().unwrap();
            clock.advance(1000);
            ord.close_epoch().unwrap();

            // Copy Epoch-1 state directory as old snapshot BEFORE Epoch 2 advances counter to 2
            for entry in std::fs::read_dir(&base_dir).unwrap() {
                let p = entry.unwrap().path();
                std::fs::copy(&p, snap_dir.join(p.file_name().unwrap())).unwrap();
            }

            // Epoch 2 -> close -> persistent counter file now equals 2
            ord.open_epoch().unwrap();
            clock.advance(1000);
            ord.close_epoch().unwrap();
        }

        // Reboot against restored old Epoch-1 state dir + ahead persistent counter (2 != 1 closed) -> SafeReadOnly + ROLLBACK!
        let fs_old = FileStorage::open(&snap_dir).unwrap();
        let ctr_ahead = FileCounter::open(&ctr_file, CounterMode::Epoch).unwrap();
        assert_eq!(ctr_ahead.read().unwrap(), 2);
        let rolled = Orderer::new(
            fs_old,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            ctr_ahead,
            clock.clone(),
            MockEntropy::from_seed([5; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        assert_eq!(rolled.state(), EpochState::SafeReadOnly);
        assert!(rolled.rollback_detected());
        let st = rolled.challenge_status([0x33; 32]).unwrap();
        assert!(st.body.rollback_detected);

        // Corrupt an earlier committed record in base_dir -> chain mismatch before head -> SafeReadOnly!
        let fs_corrupt = FileStorage::open(&base_dir).unwrap();
        fs_corrupt.flip_journal_byte(45).unwrap();
        let rec_corrupt = Orderer::new(
            fs_corrupt,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            FileCounter::open(&ctr_file, CounterMode::Epoch).unwrap(),
            clock,
            MockEntropy::from_seed([5; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        assert_eq!(rec_corrupt.state(), EpochState::SafeReadOnly);
        assert!(rec_corrupt.rollback_detected());

        let _ = std::fs::remove_dir_all(&base_dir);
        let _ = std::fs::remove_dir_all(&snap_dir);
        let _ = std::fs::remove_file(&ctr_file);
    }

    #[test]
    fn strict_mode_counter_lag_enters_safe_read_only() {
        let old_storage = MemoryStorage {
            synced_superblocks: [
                Some(Superblock {
                    format_version: 2,
                    generation: 1,
                    epoch: 1,
                    state: EpochState::Open,
                    rollback_detected: false,
                    counter_anchor: 0,
                    counter_mode: CounterMode::Strict,
                    journal_head_count: 0,
                    last_record_hash: [0u8; 32],
                    previous_close_hash: [0u8; 32],
                    accumulated_open_ms: 0,
                }),
                None,
            ],
            ..Default::default()
        };
        let recovered = Orderer::new(
            old_storage,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            MockCounter::new(CounterMode::Strict, 5),
            MockClock::new(1000),
            MockEntropy::from_seed([9; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        assert_eq!(recovered.state(), EpochState::SafeReadOnly);
        assert!(recovered.rollback_detected());
    }

    struct FailingSyncStorage {
        inner: FileStorage,
        fail_sync_on_call: usize,
        sync_calls: usize,
    }

    impl Storage for FailingSyncStorage {
        fn read_superblock(&self, slot: usize) -> Result<Option<Superblock>, StorageError> {
            self.inner.read_superblock(slot)
        }
        fn write_superblock(&mut self, slot: usize, sb: &Superblock) -> Result<(), StorageError> {
            self.inner.write_superblock(slot, sb)
        }
        fn append_record(&mut self, rec: &JournalRecord) -> Result<(), StorageError> {
            self.inner.append_record(rec)
        }
        fn scan_journal(&self) -> Result<JournalScan, StorageError> {
            self.inner.scan_journal()
        }
        fn sync(&mut self) -> Result<(), StorageError> {
            self.sync_calls += 1;
            if self.sync_calls == self.fail_sync_on_call {
                return Err(StorageError::Corrupt("simulated power loss on sync".into()));
            }
            self.inner.sync()
        }
        fn remaining_units(&self) -> Result<usize, StorageError> {
            self.inner.remaining_units()
        }
        fn record_units(&self, rec: &JournalRecord) -> Result<usize, StorageError> {
            self.inner.record_units(rec)
        }
        fn close_reserve_units(&self) -> usize {
            self.inner.close_reserve_units()
        }
        fn dev_reset(&mut self) -> Result<(), StorageError> {
            self.inner.dev_reset()
        }
        fn rollback_pending(&mut self) {
            self.inner.rollback_pending()
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("glass_order_test_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn crash_harness_invariants_across_power_loss_and_torn_writes() {
        for fail_on in [2usize, 3, 4] {
            let dir = temp_dir(&format!("crash_{fail_on}"));
            let clock = MockClock::new(1000);
            {
                let fs = FileStorage::open(&dir).unwrap();
                let crash_fs = FailingSyncStorage {
                    inner: fs,
                    fail_sync_on_call: fail_on,
                    sync_calls: 0,
                };
                let mut ord = Orderer::new(
                    crash_fs,
                    MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                    MockCounter::new(CounterMode::Epoch, 0),
                    clock.clone(),
                    MockEntropy::from_seed([0x77; 32]),
                    OrdererConfig {
                        min_epoch_window_ms: 500,
                        ..OrdererConfig::for_current_build()
                    },
                )
                .unwrap();
                let open1 = ord.open_epoch().unwrap();
                let ep1_pk = &open1.body.encryption_epoch_public_key;

                let alice = user_key(1);
                let bob = user_key(2);
                let c1 = seal_for_test(1, ep1_pk, &alice, 1, b"m1", [1; 24]);
                let c2 = seal_for_test(1, ep1_pk, &bob, 1, b"m2", [2; 24]);

                let r1 = ord.submit_cell(&c1); // sync #2
                if fail_on == 2 {
                    assert!(r1.is_err());
                } else {
                    r1.unwrap();
                    let r2 = ord.submit_cell(&c2); // sync #3
                    if fail_on == 3 {
                        assert!(r2.is_err());
                    } else {
                        r2.unwrap();
                        clock.advance(500);
                        assert!(ord.close_epoch().is_err()); // sync #4 fails
                    }
                }
            }

            let fs_rec = FileStorage::open(&dir).unwrap();
            let mut rec_ord = Orderer::new(
                fs_rec,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                MockCounter::new(CounterMode::Epoch, 0),
                clock.clone(),
                MockEntropy::from_seed([0x77; 32]),
                OrdererConfig {
                    min_epoch_window_ms: 500,
                    ..OrdererConfig::for_current_build()
                },
            )
            .unwrap();
            assert_eq!(rec_ord.state(), EpochState::Open);
            clock.advance(500);
            let close = rec_ord.close_epoch().unwrap();
            let exp = rec_ord.export_epoch(1).unwrap();
            assert_eq!(close.body.accepted_count, exp.accepted.len() as u64);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Torn tail bytes cleanly ignored when tail is after last committed superblock
        let dir2 = temp_dir("sealing_crash_owc");
        let hw_counter = MockCounter::new(CounterMode::Epoch, 0);
        let clock2 = MockClock::new(1000);
        {
            let fs = FileStorage::open(&dir2).unwrap();
            let crash_fs = FailingSyncStorage {
                inner: fs,
                fail_sync_on_call: 4, // open, intent, SealingStarted, then fail on EpochClosed
                sync_calls: 0,
            };
            let mut ord = Orderer::new(
                crash_fs,
                MemoryVault::from_seeds([0x55; 32], [0x66; 32]),
                hw_counter.clone(),
                clock2.clone(),
                MockEntropy::from_seed([0x88; 32]),
                OrdererConfig {
                    min_epoch_window_ms: 500,
                    ..OrdererConfig::for_current_build()
                },
            )
            .unwrap();
            let open1 = ord.open_epoch().unwrap();
            let alice = user_key(10);
            let cell = seal_for_test(
                1,
                &open1.body.encryption_epoch_public_key,
                &alice,
                1,
                b"seal",
                [8; 24],
            );
            ord.submit_cell(&cell).unwrap(); // #2
            clock2.advance(500);
            assert!(ord.close_epoch().is_err()); // #3 SealingStarted syncs, OWC inc 0->1, #4 EpochClosed fails
            assert_eq!(hw_counter.read().unwrap(), 1);
        }

        let fs_rec = FileStorage::open(&dir2).unwrap();
        let rec_ord = Orderer::new(
            fs_rec,
            MemoryVault::from_seeds([0x55; 32], [0x66; 32]),
            hw_counter.clone(),
            clock2,
            MockEntropy::from_seed([0x88; 32]),
            OrdererConfig {
                min_epoch_window_ms: 500,
                ..OrdererConfig::for_current_build()
            },
        )
        .unwrap();
        assert_eq!(rec_ord.state(), EpochState::Closed);
        assert_eq!(
            hw_counter.read().unwrap(),
            1,
            "must not double-increment OWC"
        );
        let exported = rec_ord.export_epoch(1).unwrap();
        assert_eq!(exported.close.body.closing_counter_value, 1);
        assert_eq!(exported.receipts.len(), 1);
        let _ = std::fs::remove_dir_all(&dir2);

        // F2: TearAfterRecords (crash AFTER journal frames write, BEFORE superblock write!)
        let mut tear_st = MemoryStorage::default();
        let tear_clock = MockClock::new(1_000);
        let tear_ctr = MockCounter::new(CounterMode::Epoch, 0);
        let (c1, r1_tx_id) = {
            let mut ord = Orderer::new(
                tear_st,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                tear_ctr.clone(),
                tear_clock.clone(),
                MockEntropy::from_seed([0x99; 32]),
                OrdererConfig {
                    min_epoch_window_ms: 500,
                    ..OrdererConfig::for_current_build()
                },
            )
            .unwrap();
            let open1 = ord.open_epoch().unwrap();
            let c1 = seal_for_test(
                1,
                &open1.body.encryption_epoch_public_key,
                &user_key(11),
                1,
                b"tear1",
                [11; 24],
            );
            let r1 = ord.submit_cell(&c1).unwrap(); // anchored in superblock

            // Enable TearAfterRecords before committing tx2: journal records flush cleanly, superblock fails!
            let c2 = seal_for_test(
                1,
                &open1.body.encryption_epoch_public_key,
                &user_key(12),
                1,
                b"tear2",
                [12; 24],
            );
            let tx_id2 = Intent::sign_new(1, 1, b"tear2", &user_key(12))
                .unwrap()
                .tx_id();
            ord.storage_tear_mut_for_test(true);
            assert!(ord.submit_cell(&c2).is_err());
            tear_st = ord.into_storage_for_test();
            assert_eq!(r1.body.sequence, 1);
            (c2, tx_id2)
        };
        // Simulate power-back-on with synced records intact & stale superblock!
        tear_st.tear_after_records = false;
        tear_st.records = tear_st.synced_records.clone();
        tear_st.pending_hash = tear_st.synced_hashes.last().copied().unwrap_or([0; 32]);
        tear_st.superblocks = tear_st.synced_superblocks.clone();
        let mut recovered_tear = Orderer::new(
            tear_st,
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            tear_ctr,
            tear_clock.clone(),
            MockEntropy::from_seed([0x99; 32]),
            OrdererConfig {
                min_epoch_window_ms: 500,
                ..OrdererConfig::for_current_build()
            },
        )
        .unwrap();
        assert!(
            !recovered_tear.rollback_detected(),
            "F2: extra valid record ahead of SB must NOT trigger rollback!"
        );
        assert_eq!(recovered_tear.state(), EpochState::Open);
        // Retry of torn c1 returns original seq 2 receipt cleanly!
        let retried = recovered_tear.submit_cell(&c1).unwrap();
        assert_eq!(retried.body.sequence, 2);
        assert_eq!(retried.body.tx_id, r1_tx_id);
        tear_clock.advance(500);
        let closed_after_tear = recovered_tear.close_epoch().unwrap();
        assert_eq!(closed_after_tear.body.accepted_count, 2);
    }

    #[test]
    fn m2_front_run_roulette_100k_pure_ordering_and_leaky_control() {
        // Flaw #9: 100,000 trials on the pure GO-ORD-v2 ordering function (fast, high-power statistics).
        const TRIALS: usize = 100_000;
        const N_INTENTS: usize = 16;
        let mut hist = [0usize; N_INTENTS];
        let mut honest_ids = [[0u8; 32]; N_INTENTS - 1];
        for (i, slot) in honest_ids.iter_mut().enumerate() {
            *slot = sha256_tagged(b"ROULETTE-HONEST", &[&(i as u64).to_be_bytes()]);
        }
        for trial in 0..TRIALS {
            let mut beacon = [0u8; 32];
            beacon[..8].copy_from_slice(&(trial as u64).to_le_bytes());
            let atk_tx_id = sha256_tagged(b"ROULETTE-ATK", &[&(trial as u64).to_be_bytes()]);
            let atk_key = ordered_sort_key(&beacon, &atk_tx_id);
            let mut rank = 0usize;
            for hid in &honest_ids {
                let hk = ordered_sort_key(&beacon, hid);
                if (hk, *hid) < (atk_key, atk_tx_id) {
                    rank += 1;
                }
            }
            hist[rank] += 1;
        }
        let expected = TRIALS as f64 / N_INTENTS as f64;
        let chi2: f64 = hist
            .iter()
            .map(|&obs| {
                let d = obs as f64 - expected;
                (d * d) / expected
            })
            .sum();
        println!(
            "M2 Pure Roulette (trials={TRIALS}, intents={N_INTENTS}, chi2={chi2:.2}): {hist:?}"
        );
        assert!(
            chi2 < 35.0,
            "100k roulette chi2={chi2:.2} out of uniform range"
        );

        // Negative control: leaked beacon + 64-nonce grind wins #1 nearly every trial
        let mut leaky_wins = 0usize;
        for trial in 0..100u64 {
            let mut beacon = [0u8; 32];
            beacon[..8].copy_from_slice(&(trial + 0xABCD).to_le_bytes());
            let mut best_k = [0xFFu8; 32];
            let mut best_id = [0u8; 32];
            for g in 0..64u64 {
                let tid =
                    sha256_tagged(b"ROULETTE-GRIND", &[&trial.to_be_bytes(), &g.to_be_bytes()]);
                let k = ordered_sort_key(&beacon, &tid);
                if k < best_k {
                    best_k = k;
                    best_id = tid;
                }
            }
            let won = honest_ids.iter().all(|hid| {
                (ordered_sort_key(&beacon, &best_id), best_id)
                    < (ordered_sort_key(&beacon, hid), *hid)
            });
            if won {
                leaky_wins += 1;
            }
        }
        assert!(
            leaky_wins >= 75,
            "leaky beacon should win #1 consistently (got {leaky_wins}/100)"
        );
    }

    #[test]
    #[ignore = "heavy full-stack Orderer M2 simulation; run via scripts/reproduce.sh --release"]
    fn m2_front_run_roulette_uniform_vs_leaky_beacon_control() {
        // 50 simulated epochs x 16 intents (15 honest + 1 attacker trying 4 timing/order tactics)
        const TRIALS: usize = 50;
        const N_INTENTS: usize = 16;
        let mut hist = [0usize; N_INTENTS];
        for trial in 0..TRIALS {
            let (mut ord, clock) = make_orderer_seed(CounterMode::Epoch, [trial as u8; 32]);
            let open1 = ord.open_epoch().unwrap();
            let ep1_pk = &open1.body.encryption_epoch_public_key;

            let attacker = user_key(200);
            let attack_tactic = trial % 4; // 0=deliver_first, 1=deliver_last, 2=duplicate, 3=delay
            let attack_msg = format!("atk-{trial}");
            let attack_cell = seal_for_test(
                1,
                ep1_pk,
                &attacker,
                trial as u64 + 1,
                attack_msg.as_bytes(),
                [200 + (trial as u8 & 0x1F); 24],
            );
            let attack_tx_id =
                Intent::sign_new(1, trial as u64 + 1, attack_msg.as_bytes(), &attacker)
                    .unwrap()
                    .tx_id();

            if attack_tactic == 0 || attack_tactic == 2 {
                ord.submit_cell(&attack_cell).unwrap();
            }
            for i in 1..=(N_INTENTS - 1) {
                if attack_tactic == 3 && i == 8 {
                    ord.submit_cell(&attack_cell).unwrap();
                }
                let uk = user_key(i as u8);
                let c = seal_for_test(
                    1,
                    ep1_pk,
                    &uk,
                    trial as u64 + 1,
                    format!("honest-{trial}-{i}").as_bytes(),
                    [i as u8; 24],
                );
                ord.submit_cell(&c).unwrap();
            }
            if attack_tactic == 1 || attack_tactic == 2 {
                ord.submit_cell(&attack_cell).unwrap(); // dup returns original receipt cleanly
            }
            clock.advance(500);
            ord.close_epoch().unwrap();
            let exp = ord.export_epoch(1).unwrap();
            let pos = exp
                .accepted
                .iter()
                .find(|e| e.tx_id == attack_tx_id)
                .expect("attacker included")
                .final_position as usize;
            hist[pos - 1] += 1;
        }
        let expected = TRIALS as f64 / N_INTENTS as f64;
        let chi2: f64 = hist
            .iter()
            .map(|&obs| {
                let d = obs as f64 - expected;
                (d * d) / expected
            })
            .sum();
        println!("M2 Full-Stack Roulette (trials={TRIALS}, intents={N_INTENTS}, chi2={chi2:.2}): {hist:?}");
        assert!(
            chi2 < 35.0,
            "beacon sort departed sharply from uniform: chi2={chi2}"
        );

        // Negative control: leaky beacon lets attacker grind 64 nonces and win pos 1 every time!
        let mut wins_when_leaky = 0usize;
        for trial in 0..16u64 {
            let (mut ord, clock) = make_orderer_seed(CounterMode::Epoch, [0x40 + trial as u8; 32]);
            let open1 = ord.open_epoch().unwrap();
            let ep1_pk = &open1.body.encryption_epoch_public_key;
            let leaked = ord.debug_leak_beacon_for_negative_control();
            let attacker = user_key(201);
            let mut best_key = [0xFFu8; 32];
            let mut best_cell = [0u8; CELL_SIZE];
            let mut best_tid = [0u8; 32];
            for g in 1..=64u64 {
                let intent =
                    Intent::sign_new(1, g, format!("grind-{g}").as_bytes(), &attacker).unwrap();
                let tid = intent.tx_id();
                let k = ordered_sort_key(&leaked, &tid);
                if k < best_key {
                    best_key = k;
                    best_tid = tid;
                    best_cell = seal_cell_with_ephemeral(
                        1,
                        ep1_pk,
                        EphemeralSecret::random_from_rng(DetRng(g)),
                        [g as u8; 24],
                        &intent.to_bytes(),
                    )
                    .unwrap();
                }
            }
            for i in 1..=8u8 {
                let c = seal_for_test(1, ep1_pk, &user_key(i), trial + 1, b"victim", [i; 24]);
                ord.submit_cell(&c).unwrap();
            }
            ord.submit_cell(&best_cell).unwrap();
            clock.advance(500);
            ord.close_epoch().unwrap();
            let exp = ord.export_epoch(1).unwrap();
            if exp.accepted[0].tx_id == best_tid {
                wins_when_leaky += 1;
            }
        }
        assert!(
            wins_when_leaky >= 12,
            "leaky-beacon attacker should overwhelmingly land #1 (got {wins_when_leaky}/16)"
        );
    }

    #[test]
    fn m4_two_independent_defenses_counter_off_vs_on() {
        // Defense 1 (counter off / DevelopmentSimulated): snapshot rewind produces conflicting close -> Alice's receipt exposes EQUIVOCATION.
        // Defense 2 (counter on / Epoch): restored snapshot enters SAFE_READ_ONLY (ROLLBACK) and refuses to sign a conflicting close.
        let dir = temp_dir("m4_defenses");
        let snap = temp_dir("m4_snap");
        let ctr_file = dir.with_extension("ctr");
        let _ = std::fs::remove_file(&ctr_file);
        let clock = MockClock::new(1000);
        let alice_receipt;
        let close_orig;
        {
            let fs = FileStorage::open(&dir).unwrap();
            let ctr = FileCounter::open(&ctr_file, CounterMode::Epoch).unwrap();
            let mut ord = Orderer::new(
                fs,
                MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
                ctr,
                clock.clone(),
                MockEntropy::from_seed([0x61; 32]),
                OrdererConfig {
                    min_epoch_window_ms: 500,
                    ..OrdererConfig::for_current_build()
                },
            )
            .unwrap();
            let open1 = ord.open_epoch().unwrap();
            // Snapshot right after open BEFORE Alice's tx
            for entry in std::fs::read_dir(&dir).unwrap() {
                let p = entry.unwrap().path();
                std::fs::copy(&p, snap.join(p.file_name().unwrap())).unwrap();
            }
            let alice_cell = seal_for_test(
                1,
                &open1.body.encryption_epoch_public_key,
                &user_key(1),
                1,
                b"alice-keep",
                [1; 24],
            );
            alice_receipt = ord.submit_cell(&alice_cell).unwrap();
            clock.advance(500);
            close_orig = ord.close_epoch().unwrap();
        }
        // Defense 2: With counter ON -> refuses to fork history on restored snapshot!
        let rolled = Orderer::new(
            FileStorage::open(&snap).unwrap(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            FileCounter::open(&ctr_file, CounterMode::Epoch).unwrap(),
            clock.clone(),
            MockEntropy::from_seed([0x61; 32]),
            OrdererConfig::for_current_build(),
        )
        .unwrap();
        assert_eq!(rolled.state(), EpochState::SafeReadOnly);
        assert!(rolled.rollback_detected());

        // Defense 1: With counter OFF (DevelopmentSimulated) -> restored snapshot signs alternative close without Alice's tx,
        // and Alice's receipt exposes the omission/fork (close_alt != close_orig)!
        let ctr_sim = MockCounter::new(CounterMode::DevelopmentSimulated, 0);
        let mut ord_sim = Orderer::new(
            FileStorage::open(&snap).unwrap(),
            MemoryVault::from_seeds([0x11; 32], [0x22; 32]),
            ctr_sim,
            clock.clone(),
            MockEntropy::from_seed([0x62; 32]),
            OrdererConfig {
                min_epoch_window_ms: 500,
                ..OrdererConfig::for_current_build()
            },
        )
        .unwrap();
        assert_eq!(ord_sim.state(), EpochState::Open);
        clock.advance(500);
        let close_alt = ord_sim.close_epoch().unwrap();
        assert_eq!(close_orig.body.accepted_count, 1);
        assert_eq!(close_alt.body.accepted_count, 0);
        assert_eq!(alice_receipt.body.epoch, 1);
        assert_ne!(
            close_orig.body.ordered_list_hash,
            close_alt.body.ordered_list_hash
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&snap);
        let _ = std::fs::remove_file(&ctr_file);
    }

    #[test]
    fn t2_2_torn_provision_converges() {
        let dir = temp_dir("t2_2_prov");
        for fail_at in [1usize, 2, 3] {
            let sub = dir.join(format!("fail_{fail_at}"));
            let st_fail = FailingSyncStorage {
                inner: FileStorage::open(&sub).unwrap(),
                fail_sync_on_call: fail_at,
                sync_calls: 0,
            };
            let mut ord_fail = Orderer::new(
                st_fail,
                MemoryVault::from_seeds([0x41; 32], [0x42; 32]),
                MockCounter::new(CounterMode::Epoch, 0),
                MockClock::new(1000),
                MockEntropy::from_seed([0x43; 32]),
                OrdererConfig::for_current_build(),
            )
            .unwrap();
            let _ = ord_fail.provision();

            // Reboot without fault and re-provision: must converge cleanly to Idle (no half-identity)
            let st_ok = FileStorage::open(&sub).unwrap();
            let mut ord_ok = Orderer::new(
                st_ok,
                MemoryVault::from_seeds([0x41; 32], [0x42; 32]),
                MockCounter::new(CounterMode::Epoch, 0),
                MockClock::new(1000),
                MockEntropy::from_seed([0x43; 32]),
                OrdererConfig::for_current_build(),
            )
            .unwrap();
            if ord_ok.state() == EpochState::Uninitialized {
                ord_ok.provision().unwrap();
            }
            assert_eq!(ord_ok.state(), EpochState::Idle);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn t2_4_crafted_cells_rejected() {
        let (mut ord, _clock) = make_orderer(CounterMode::Epoch);
        let open = ord.open_epoch().unwrap();
        let ep_pk = &open.body.encryption_epoch_public_key;

        // all-00, all-FF, wrong epoch, u64::MAX epoch
        assert!(ord.submit_cell(&[0x00u8; glass_proto::CELL_SIZE]).is_err());
        assert!(ord.submit_cell(&[0xFFu8; glass_proto::CELL_SIZE]).is_err());
        assert!(ord
            .submit_cell(&seal_for_test(
                99,
                ep_pk,
                &user_key(1),
                1,
                b"bad-epoch",
                [1; 24]
            ))
            .is_err());
        assert!(ord
            .submit_cell(&seal_for_test(
                u64::MAX,
                ep_pk,
                &user_key(1),
                1,
                b"max-epoch",
                [2; 24]
            ))
            .is_err());

        // Intent nonce reuse: two cells with same (sender, intent.nonce=1) -> second rejected
        let c1 = seal_for_test(1, ep_pk, &user_key(1), 1, b"first", [7; 24]);
        let c2 = seal_for_test(1, ep_pk, &user_key(1), 1, b"second", [8; 24]);
        assert!(ord.submit_cell(&c1).is_ok());
        assert!(ord.submit_cell(&c2).is_err());
    }

    #[test]
    fn t2_6_no_secret_leak_in_open_epoch_responses() {
        let (mut ord, _clock) = make_orderer(CounterMode::Epoch);
        let open = ord.open_epoch().unwrap();
        let secret_marker = b"SUPER_SECRET_PLAINTEXT_MARKER_99";
        let cell = seal_for_test(
            1,
            &open.body.encryption_epoch_public_key,
            &user_key(1),
            1,
            secret_marker,
            [9; 24],
        );
        let receipt = ord.submit_cell(&cell).unwrap();
        let status = ord.challenge_status([0x55; 32]).unwrap();
        let desc = ord.descriptor().unwrap();

        let dump = format!("{:?} {:?} {:?} {:?}", open, receipt, status, desc);
        assert!(!dump.contains("SUPER_SECRET_PLAINTEXT_MARKER_99"));
        assert!(!dump
            .as_bytes()
            .windows(secret_marker.len())
            .any(|w| w == secret_marker));
    }

    #[test]
    fn export_all_v2_evidence_fixtures() {
        let regen = std::env::var("GLASS_REGEN").as_deref() == Ok("1");
        let committed_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("evidence");
        let ev_root = if regen {
            committed_root.clone()
        } else {
            let tmp = std::env::temp_dir().join(format!("glass_fixtures_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp).unwrap();
            tmp
        };

        let (mut ord, clock) = make_orderer(CounterMode::Epoch);
        let desc = ord.descriptor().unwrap();
        let open1 = ord.open_epoch().unwrap();
        let ep1_pk = &open1.body.encryption_epoch_public_key;

        let r1 = ord
            .submit_cell(&seal_for_test(
                1,
                ep1_pk,
                &user_key(1),
                1,
                b"first",
                [1; 24],
            ))
            .unwrap();
        let r2 = ord
            .submit_cell(&seal_for_test(
                1,
                ep1_pk,
                &user_key(2),
                1,
                b"second",
                [2; 24],
            ))
            .unwrap();
        let r3 = ord
            .submit_cell(&seal_for_test(
                1,
                ep1_pk,
                &user_key(3),
                1,
                b"third",
                [3; 24],
            ))
            .unwrap();

        clock.advance(500);
        let close1 = ord.close_epoch().unwrap();
        let exp1 = ord.export_epoch(1).unwrap();

        let hex32 = |h: &[u8; 32]| hex::encode(h);
        let stmt_json = |body: serde_json::Value, sig: &[u8]| {
            serde_json::json!({
                "body": body,
                "signature": hex::encode(sig),
            })
        };

        let tx_ids: Vec<String> = exp1.accepted.iter().map(|e| hex32(&e.tx_id)).collect();
        let blocks: [(&str, Vec<String>); 4] = [
            ("valid", tx_ids.clone()),
            ("omission", vec![tx_ids[0].clone(), tx_ids[2].clone()]),
            (
                "injection",
                vec![
                    tx_ids[0].clone(),
                    tx_ids[1].clone(),
                    tx_ids[2].clone(),
                    "ff".repeat(32),
                ],
            ),
            (
                "reordering",
                vec![tx_ids[0].clone(), tx_ids[2].clone(), tx_ids[1].clone()],
            ),
        ];

        for (kind, blk_ids) in blocks {
            let out_dir = ev_root.join(kind);
            std::fs::create_dir_all(out_dir.join("receipts")).unwrap();

            std::fs::write(
                out_dir.join("device_public_key.json"),
                serde_json::to_string_pretty(&serde_json::json!({
                    "device_id": hex32(&desc.device_id),
                    "signing_public_key": hex32(&desc.signing_public_key),
                    "encryption_public_key": hex32(&desc.encryption_public_key),
                    "suite_id": desc.suite_id,
                }))
                .unwrap(),
            )
            .unwrap();

            std::fs::write(
                out_dir.join("epoch_open.json"),
                serde_json::to_string_pretty(&stmt_json(
                    serde_json::json!({
                        "protocol_version": open1.body.protocol_version,
                        "suite_id": open1.body.suite_id,
                        "device_id": hex32(&open1.body.device_id),
                        "epoch": open1.body.epoch,
                        "previous_close_hash": hex32(&open1.body.previous_close_hash),
                        "opening_counter_value": open1.body.opening_counter_value,
                        "counter_mode": open1.body.counter_mode,
                        "opened_at_ms": open1.body.opened_at_ms,
                        "min_window_ms": open1.body.min_window_ms,
                        "max_window_ms": open1.body.max_window_ms,
                        "beacon_commitment": hex32(&open1.body.beacon_commitment),
                        "validity_rule_hash": hex32(&open1.body.validity_rule_hash),
                        "ordering_rule_hash": hex32(&open1.body.ordering_rule_hash),
                        "build_id": hex32(&open1.body.build_id),
                        "boot_report_hash": hex32(&open1.body.boot_report_hash),
                        "encryption_epoch_public_key": hex32(&open1.body.encryption_epoch_public_key),
                    }),
                    &open1.signature,
                ))
                .unwrap(),
            )
            .unwrap();

            for r in [&r1, &r2, &r3] {
                std::fs::write(
                    out_dir
                        .join("receipts")
                        .join(format!("{:04}.json", r.body.sequence)),
                    serde_json::to_string_pretty(&stmt_json(
                        serde_json::json!({
                            "protocol_version": r.body.protocol_version,
                            "suite_id": r.body.suite_id,
                            "device_id": hex32(&r.body.device_id),
                            "epoch": r.body.epoch,
                            "sequence": r.body.sequence,
                            "tx_id": hex32(&r.body.tx_id),
                            "cell_hash": hex32(&r.body.cell_hash),
                            "accepted_count": r.body.accepted_count,
                            "transcript_root": hex32(&r.body.transcript_root),
                            "counter_value": r.body.counter_value,
                            "counter_mode": r.body.counter_mode,
                            "validity_rule_hash": hex32(&r.body.validity_rule_hash),
                            "ordering_rule_hash": hex32(&r.body.ordering_rule_hash),
                            "build_id": hex32(&r.body.build_id),
                        }),
                        &r.signature,
                    ))
                    .unwrap(),
                )
                .unwrap();
            }

            let accepted_json: Vec<_> = exp1
                .accepted
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "sequence": e.sequence,
                        "final_position": e.final_position,
                        "tx_id": hex32(&e.tx_id),
                        "cell_hash": hex32(&e.cell_hash),
                        "intent_hex": hex::encode(&e.intent_bytes),
                    })
                })
                .collect();
            std::fs::write(
                out_dir.join("accepted.json"),
                serde_json::to_string_pretty(&accepted_json).unwrap(),
            )
            .unwrap();

            std::fs::write(
                out_dir.join("close.json"),
                serde_json::to_string_pretty(&stmt_json(
                    serde_json::json!({
                        "protocol_version": close1.body.protocol_version,
                        "suite_id": close1.body.suite_id,
                        "device_id": hex32(&close1.body.device_id),
                        "epoch": close1.body.epoch,
                        "previous_close_hash": hex32(&close1.body.previous_close_hash),
                        "opening_counter_value": close1.body.opening_counter_value,
                        "closing_counter_value": close1.body.closing_counter_value,
                        "counter_mode": close1.body.counter_mode,
                        "closed_at_ms": close1.body.closed_at_ms,
                        "beacon": hex32(&close1.body.beacon),
                        "accepted_count": close1.body.accepted_count,
                        "final_transcript_root": hex32(&close1.body.final_transcript_root),
                        "ordered_list_hash": hex32(&close1.body.ordered_list_hash),
                        "validity_rule_hash": hex32(&close1.body.validity_rule_hash),
                        "ordering_rule_hash": hex32(&close1.body.ordering_rule_hash),
                        "build_id": hex32(&close1.body.build_id),
                    }),
                    &close1.signature,
                ))
                .unwrap(),
            )
            .unwrap();

            std::fs::write(
                out_dir.join("executed_block.json"),
                serde_json::to_string_pretty(&serde_json::json!({
                    "executed_tx_ids": blk_ids,
                }))
                .unwrap(),
            )
            .unwrap();

            let mut sorted_receipts = vec![&r1, &r2, &r3];
            sorted_receipts.sort_by_key(|r| r.body.sequence);
            if kind == "valid" {
                // Also populate evidence/recovery (clean pass after simulated recovery) and evidence/rollback (SafeReadOnly signed status)
                let rec_dir = ev_root.join("recovery");
                std::fs::create_dir_all(rec_dir.join("receipts")).unwrap();
                for name in [
                    "device_public_key.json",
                    "epoch_open.json",
                    "accepted.json",
                    "close.json",
                    "executed_block.json",
                ] {
                    std::fs::copy(out_dir.join(name), rec_dir.join(name)).unwrap();
                }
                for r in &sorted_receipts {
                    std::fs::copy(
                        out_dir
                            .join("receipts")
                            .join(format!("{:04}.json", r.body.sequence)),
                        rec_dir
                            .join("receipts")
                            .join(format!("{:04}.json", r.body.sequence)),
                    )
                    .unwrap();
                }

                let rb_dir = ev_root.join("rollback");
                std::fs::create_dir_all(rb_dir.join("receipts")).unwrap();
                for name in [
                    "device_public_key.json",
                    "epoch_open.json",
                    "accepted.json",
                    "close.json",
                    "executed_block.json",
                ] {
                    std::fs::copy(out_dir.join(name), rb_dir.join(name)).unwrap();
                }
                for r in &sorted_receipts {
                    std::fs::copy(
                        out_dir
                            .join("receipts")
                            .join(format!("{:04}.json", r.body.sequence)),
                        rb_dir
                            .join("receipts")
                            .join(format!("{:04}.json", r.body.sequence)),
                    )
                    .unwrap();
                }
                // Also generate evidence/prev_close_missing: Epoch 2 open references Epoch 1's close hash while close 1 is unavailable!
                let open2 = ord.open_epoch().unwrap();
                let wc_dir = ev_root.join("prev_close_missing");
                let _ = std::fs::remove_dir_all(ev_root.join("withheld_close"));
                std::fs::create_dir_all(wc_dir.join("receipts")).unwrap();
                std::fs::copy(
                    out_dir.join("device_public_key.json"),
                    wc_dir.join("device_public_key.json"),
                )
                .unwrap();
                std::fs::copy(
                    out_dir.join("receipts").join("0001.json"),
                    wc_dir.join("receipts").join("0001.json"),
                )
                .unwrap();
                std::fs::write(
                    wc_dir.join("epoch_open.json"),
                    serde_json::to_string_pretty(&stmt_json(
                        serde_json::json!({
                            "protocol_version": open2.body.protocol_version,
                            "suite_id": open2.body.suite_id,
                            "device_id": hex32(&open2.body.device_id),
                            "epoch": open2.body.epoch,
                            "previous_close_hash": hex32(&open2.body.previous_close_hash),
                            "opening_counter_value": open2.body.opening_counter_value,
                            "counter_mode": open2.body.counter_mode,
                            "opened_at_ms": open2.body.opened_at_ms,
                            "min_window_ms": open2.body.min_window_ms,
                            "max_window_ms": open2.body.max_window_ms,
                            "beacon_commitment": hex32(&open2.body.beacon_commitment),
                            "validity_rule_hash": hex32(&open2.body.validity_rule_hash),
                            "ordering_rule_hash": hex32(&open2.body.ordering_rule_hash),
                            "build_id": hex32(&open2.body.build_id),
                            "boot_report_hash": hex32(&open2.body.boot_report_hash),
                            "encryption_epoch_public_key": hex32(&open2.body.encryption_epoch_public_key),
                        }),
                        &open2.signature,
                    ))
                    .unwrap(),
                )
                .unwrap();

                // Sign a genuine SafeReadOnly status (simulating booted rollback detection)
                let rb_status = glass_proto::types::sign_statement(
                    glass_proto::types::Status {
                        challenge_nonce: [0x99; 32],
                        device_id: desc.device_id,
                        epoch: 1,
                        state: EpochState::SafeReadOnly,
                        rollback_detected: true,
                        provisioned: true,
                        next_sequence: 4,
                        accepted_count: 3,
                        transcript_root: close1.body.final_transcript_root,
                        previous_close_hash: [0u8; 32],
                        counter_value: 2,
                        counter_mode: CounterMode::Epoch,
                        beacon_commitment: [0u8; 32],
                        remaining_intent_capacity: 64,
                        validity_rule_hash: desc.validity_rule_hash,
                        ordering_rule_hash: desc.ordering_rule_hash,
                        build_id: close1.body.build_id,
                        boot_report_hash: glass_proto::UNMEASURED_BOOT_REPORT_HASH,
                    },
                    &SigningKey::from_bytes(&[0x11; 32]),
                )
                .unwrap();
                std::fs::write(
                    rb_dir.join("status.json"),
                    serde_json::to_string_pretty(&stmt_json(
                        serde_json::json!({
                            "challenge_nonce": hex32(&rb_status.body.challenge_nonce),
                            "device_id": hex32(&rb_status.body.device_id),
                            "epoch": rb_status.body.epoch,
                            "state": rb_status.body.state,
                            "rollback_detected": rb_status.body.rollback_detected,
                            "provisioned": rb_status.body.provisioned,
                            "next_sequence": rb_status.body.next_sequence,
                            "accepted_count": rb_status.body.accepted_count,
                            "transcript_root": hex32(&rb_status.body.transcript_root),
                            "previous_close_hash": hex32(&rb_status.body.previous_close_hash),
                            "counter_value": rb_status.body.counter_value,
                            "counter_mode": rb_status.body.counter_mode,
                            "beacon_commitment": hex32(&rb_status.body.beacon_commitment),
                            "remaining_intent_capacity": rb_status.body.remaining_intent_capacity,
                            "validity_rule_hash": hex32(&rb_status.body.validity_rule_hash),
                            "ordering_rule_hash": hex32(&rb_status.body.ordering_rule_hash),
                            "build_id": hex32(&rb_status.body.build_id),
                            "boot_report_hash": hex32(&rb_status.body.boot_report_hash),
                        }),
                        &rb_status.signature,
                    ))
                    .unwrap(),
                )
                .unwrap();
            }
        }

        if !regen {
            fn compare_dir(gen_dir: &std::path::Path, ref_dir: &std::path::Path) {
                for entry in std::fs::read_dir(gen_dir).unwrap() {
                    let entry = entry.unwrap();
                    let name = entry.file_name();
                    let gen_p = entry.path();
                    let ref_p = ref_dir.join(&name);
                    if gen_p.is_dir() {
                        assert!(ref_p.is_dir(), "missing fixture dir {}", ref_p.display());
                        compare_dir(&gen_p, &ref_p);
                    } else {
                        let gen_txt = std::fs::read_to_string(&gen_p)
                            .unwrap()
                            .replace("\r\n", "\n");
                        let ref_txt = std::fs::read_to_string(&ref_p)
                            .unwrap_or_else(|e| panic!("missing fixture {}: {e}", ref_p.display()))
                            .replace("\r\n", "\n");
                        let fname = name.to_string_lossy();
                        if fname == "device_public_key.json"
                            || fname == "accepted.json"
                            || fname == "executed_block.json"
                        {
                            assert_eq!(gen_txt, ref_txt, "fixture mismatch at {}", ref_p.display());
                        } else {
                            let mut gv: serde_json::Value = serde_json::from_str(&gen_txt).unwrap();
                            let mut rv: serde_json::Value = serde_json::from_str(&ref_txt).unwrap();
                            if let Some(obj) = gv.as_object_mut() {
                                if let Some(b) = obj.get_mut("body").and_then(|v| v.as_object_mut())
                                {
                                    b.remove("build_id");
                                    if b.get("epoch").and_then(|v| v.as_u64()) == Some(2) {
                                        assert_eq!(
                                            b.get("previous_close_hash")
                                                .and_then(|s| s.as_str())
                                                .map(str::len),
                                            Some(64)
                                        );
                                        b.remove("previous_close_hash");
                                    }
                                }
                                assert_eq!(
                                    obj.get("signature").and_then(|s| s.as_str()).map(str::len),
                                    Some(128)
                                );
                                obj.remove("signature");
                            }
                            if let Some(obj) = rv.as_object_mut() {
                                if let Some(b) = obj.get_mut("body").and_then(|v| v.as_object_mut())
                                {
                                    b.remove("build_id");
                                    if b.get("epoch").and_then(|v| v.as_u64()) == Some(2) {
                                        b.remove("previous_close_hash");
                                    }
                                }
                                obj.remove("signature");
                            }
                            assert_eq!(
                                gv,
                                rv,
                                "fixture structural mismatch at {}",
                                ref_p.display()
                            );
                        }
                    }
                }
            }
            compare_dir(&ev_root, &committed_root);
            let _ = std::fs::remove_dir_all(&ev_root);
        }
    }
}
