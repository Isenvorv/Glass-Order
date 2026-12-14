//! Standalone Glass Order keystore wipe utility (`Flaw #6`).
//!
//! Clears slots `132..=1535` (identity, canary, superblocks, journal) using `AppKey::Write` ONLY.
//! Never imports or calls `IncOneWayCounter` — hardware counters remain completely untouched.
//! Kept out of the main `dabao` image; flash standalone as PID 8 only if recovery recovery fails.

fn main() -> ! {
    #[cfg(target_os = "xous")]
    {
        use keystore_api::{AppKey, Opcode, APPKEY_GUARD, SERVER_NAME_KEYS};
        use num_traits::ToPrimitive;

        log_server::init_wait().unwrap();
        log::set_max_level(log::LevelFilter::Info);
        let pid = xous::process::id();
        assert_eq!(
            pid,
            bao1x_api::GLASS_ORDERER_PID,
            "board-wipe must run solo at GLASS_ORDERER_PID"
        );

        let xns = xous_names::XousNames::new().unwrap();
        let conn = xns
            .request_connection_blocking(SERVER_NAME_KEYS)
            .expect("connect keystore");

        let zero = [0u8; 32];
        let mut wiped = 0usize;
        let mut errors = 0usize;
        for slot in 132usize..=1535usize {
            let Ok(mut buf) = xous_ipc::Buffer::into_buf(AppKey::Write {
                guard: APPKEY_GUARD,
                index: slot,
                data: zero,
            }) else {
                errors += 1;
                continue;
            };
            if buf
                .lend_mut(conn, Opcode::AppKeyOp.to_u32().unwrap())
                .is_err()
            {
                errors += 1;
                continue;
            }
            match buf.to_original::<AppKey, _>() {
                Ok(AppKey::Success) => wiped += 1,
                _ => errors += 1,
            }
        }
        log::info!(
            "BOARD_WIPE_DONE slots=132..=1535 wiped={} errors={} owc=UNTOUCHED",
            wiped,
            errors
        );
    }

    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}
