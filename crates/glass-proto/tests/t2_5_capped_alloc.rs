use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use glass_proto::cell::{cell_epoch_header, open_cell};
use glass_proto::intent::Intent;
use glass_proto::types::{decode_receipt_token, EpochClose, EpochOpen, Receipt};
use x25519_dalek::StaticSecret;

const CAP_BYTES: usize = 512 * 1024;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
static CAP_FAILURES: AtomicUsize = AtomicUsize::new(0);
static CAP_ACTIVE: AtomicBool = AtomicBool::new(false);

struct CappedAlloc;

unsafe impl GlobalAlloc for CappedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if CAP_ACTIVE.load(Ordering::Relaxed) {
            let cur = LIVE_BYTES.load(Ordering::Relaxed);
            if cur.saturating_add(layout.size()) > CAP_BYTES {
                CAP_FAILURES.fetch_add(1, Ordering::Relaxed);
                return core::ptr::null_mut();
            }
        }
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let new_live = LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            if CAP_ACTIVE.load(Ordering::Relaxed) {
                PEAK_BYTES.fetch_max(new_live, Ordering::Relaxed);
            }
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if CAP_ACTIVE.load(Ordering::Relaxed) && new_size > layout.size() {
            let delta = new_size - layout.size();
            let cur = LIVE_BYTES.load(Ordering::Relaxed);
            if cur.saturating_add(delta) > CAP_BYTES {
                CAP_FAILURES.fetch_add(1, Ordering::Relaxed);
                return core::ptr::null_mut();
            }
        }
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            if new_size >= layout.size() {
                let new_live = LIVE_BYTES.fetch_add(new_size - layout.size(), Ordering::Relaxed)
                    + (new_size - layout.size());
                if CAP_ACTIVE.load(Ordering::Relaxed) {
                    PEAK_BYTES.fetch_max(new_live, Ordering::Relaxed);
                }
            } else {
                LIVE_BYTES.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        out
    }
}

#[global_allocator]
static ALLOC: CappedAlloc = CappedAlloc;

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[test]
fn t2_5_1m_mutation_under_512kib_cap() {
    let dummy_sk = StaticSecret::from([0x42u8; 32]);
    let mut rng = 0x5432_10FE_DCBA_9876u64;
    let mut buf = [0u8; 560];

    LIVE_BYTES.store(0, Ordering::SeqCst);
    PEAK_BYTES.store(0, Ordering::SeqCst);
    CAP_FAILURES.store(0, Ordering::SeqCst);
    CAP_ACTIVE.store(true, Ordering::SeqCst);

    let cases = if cfg!(debug_assertions) {
        10_000
    } else {
        1_000_000
    };

    for i in 0..cases {
        let len = (splitmix64(&mut rng) as usize) % (buf.len() + 1);
        if i % 1000 == 0 {
            buf[..len].fill(0x00);
        } else if i % 1000 == 1 {
            buf[..len].fill(0xFF);
        } else {
            let mut off = 0;
            while off < len {
                let w = splitmix64(&mut rng).to_le_bytes();
                let take = (len - off).min(8);
                buf[off..off + take].copy_from_slice(&w[..take]);
                off += take;
            }
        }

        let slice = &buf[..len];
        let _ = Intent::from_bytes(slice);
        let _ = EpochOpen::decode_fixed(slice);
        let _ = Receipt::decode_fixed(slice);
        let _ = EpochClose::decode_fixed(slice);
        let _ = cell_epoch_header(slice);
        if let Ok(s) = core::str::from_utf8(slice) {
            let _ = decode_receipt_token(s);
        }
        let _ = open_cell(&dummy_sk, slice);
    }

    CAP_ACTIVE.store(false, Ordering::SeqCst);
    let peak = PEAK_BYTES.load(Ordering::SeqCst);
    let fails = CAP_FAILURES.load(Ordering::SeqCst);
    assert_eq!(fails, 0, "decoder exceeded 512 KiB allocation cap");
    assert!(peak <= CAP_BYTES, "peak bytes {peak} > {CAP_BYTES}");
}
