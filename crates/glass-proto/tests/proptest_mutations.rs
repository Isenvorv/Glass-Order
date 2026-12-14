use glass_proto::cell::{cell_epoch_header, open_cell};
use glass_proto::intent::Intent;
use glass_proto::types::{decode_receipt_token, EpochClose, EpochOpen, Receipt};
use proptest::prelude::*;
use x25519_dalek::StaticSecret;

fn run_decoder_fuzz_case(buf: &[u8]) {
    let _ = Intent::from_bytes(buf);
    let _ = EpochOpen::decode_fixed(buf);
    let _ = Receipt::decode_fixed(buf);
    let _ = EpochClose::decode_fixed(buf);
    let _ = cell_epoch_header(buf);
    if let Ok(s) = core::str::from_utf8(buf) {
        let _ = decode_receipt_token(s);
    }
    let dummy_sk = StaticSecret::from([0x42u8; 32]);
    let _ = open_cell(&dummy_sk, buf);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]
    #[test]
    fn fuzz_fixed_decoders_never_panic_fast(buf in prop::collection::vec(any::<u8>(), 0..560)) {
        run_decoder_fuzz_case(&buf);
    }
}

// B14: 1,000,000-case property / mutation fuzz test (run with `cargo test --release -p glass-proto --test proptest_mutations -- --ignored --nocapture`).
proptest! {
    #![proptest_config(ProptestConfig::with_cases(1_000_000))]
    #[test]
    #[ignore]
    fn fuzz_1m_fixed_decoders_never_panic(buf in prop::collection::vec(any::<u8>(), 0..560)) {
        run_decoder_fuzz_case(&buf);
    }
}
