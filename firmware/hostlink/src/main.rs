use std::num::NonZeroUsize;

const SERVER_NAME_ORDERERD: &str = "glass-ordererd!!";
const MAX_FRAME_LEN: usize = 131_072;
const TYPE_CUSTOM: u8 = 0x02;
const TYPE_PROBE: u8 = 0x03;
const TYPE_LIVE_TRAP: u8 = 0x04;
#[cfg(target_os = "xous")]
const HID_PARTIAL_TIMEOUT_MS: u64 = 2_000;

#[repr(C, align(4096))]
struct PageAlignedBuf([u8; MAX_FRAME_LEN]);

fn dispatch_to_ordererd(
    ordererd_conn: xous::CID,
    ipc_buf: &mut PageAlignedBuf,
    payload: &[u8],
) -> Option<usize> {
    if payload.len() > MAX_FRAME_LEN {
        return None;
    }
    ipc_buf.0[..payload.len()].copy_from_slice(payload);

    let range = unsafe {
        xous::MemoryRange::new(ipc_buf.0.as_mut_ptr() as usize, MAX_FRAME_LEN)
            .expect("page-aligned 128KiB range")
    };
    let msg = xous::Message::new_lend_mut(1, range, NonZeroUsize::new(payload.len()), None);
    match xous::send_message(ordererd_conn, msg) {
        Ok(xous::Result::MemoryReturned(_, valid)) => {
            let len = valid.map(|v| v.get()).unwrap_or(0);
            if len == 0 || len > MAX_FRAME_LEN {
                None
            } else {
                Some(len)
            }
        }
        Ok(other) => {
            log::warn!("unexpected IPC reply: {other:?}");
            None
        }
        Err(e) => {
            log::error!("IPC error: {e:?}");
            None
        }
    }
}

#[cfg(not(target_os = "xous"))]
fn run_transport(ordererd_conn: xous::CID, ipc_buf: &mut PageAlignedBuf) -> ! {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // Address the emulated device listens on. `GLASS_ORDER_EMU_ADDR` is canonical;
    // `GLASS_ORDER_HOSTLINK_LISTEN` is accepted as an alias for older launchers so
    // that overriding the port cannot silently fall back to the default.
    let addr = match (
        std::env::var("GLASS_ORDER_EMU_ADDR"),
        std::env::var("GLASS_ORDER_HOSTLINK_LISTEN"),
    ) {
        (Ok(a), Ok(b)) => {
            if a != b {
                log::warn!("GLASS_ORDER_EMU_ADDR={a} and GLASS_ORDER_HOSTLINK_LISTEN={b} differ; using GLASS_ORDER_EMU_ADDR");
            }
            a
        }
        (Ok(a), Err(_)) => a,
        (Err(_), Ok(b)) => b,
        (Err(_), Err(_)) => "127.0.0.1:7600".to_string(),
    };
    let listener = TcpListener::bind(&addr).expect("bind emulator TCP listener");
    log::info!("hostlink listening on {addr}");

    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(e) => {
                log::warn!("accept error: {e}");
                continue;
            }
        };
        loop {
            let mut hdr = [0u8; 4];
            if stream.read_exact(&mut hdr).is_err() {
                break;
            }
            let frame_len = u32::from_be_bytes(hdr) as usize;
            if frame_len == 0 || frame_len > MAX_FRAME_LEN {
                log::warn!("invalid frame length {frame_len}");
                break;
            }
            let mut frame = vec![0u8; frame_len];
            if stream.read_exact(&mut frame).is_err() {
                break;
            }
            if frame[0] == TYPE_PROBE || frame[0] == TYPE_LIVE_TRAP {
                let rep = if frame[0] == TYPE_LIVE_TRAP {
                    execute_live_trap_report(ordererd_conn)
                } else {
                    execute_probe_report(ordererd_conn)
                };
                let out_len = (1 + rep.len()) as u32;
                if stream.write_all(&out_len.to_be_bytes()).is_err()
                    || stream.write_all(&[frame[0]]).is_err()
                    || stream.write_all(rep.as_bytes()).is_err()
                {
                    break;
                }
                continue;
            }
            if frame[0] != TYPE_CUSTOM {
                log::warn!("unsupported frame type 0x{:02x}", frame[0]);
                break;
            }
            let Some(resp_len) = dispatch_to_ordererd(ordererd_conn, ipc_buf, &frame[1..]) else {
                break;
            };
            let out_len = (1 + resp_len) as u32;
            if stream.write_all(&out_len.to_be_bytes()).is_err()
                || stream.write_all(&[TYPE_CUSTOM]).is_err()
                || stream.write_all(&ipc_buf.0[..resp_len]).is_err()
            {
                break;
            }
        }
    }
    unreachable!()
}

#[cfg(all(target_os = "xous", feature = "hostile-probe"))]
fn run_hostile_probe(xns: &xous_names::XousNames, ordererd_conn: xous::CID) -> String {
    use core::sync::atomic::{AtomicU32, Ordering};
    use keystore_api::{AppKey, Opcode, APPKEY_GUARD, SERVER_NAME_KEYS};
    use num_traits::ToPrimitive;
    use std::fmt::Write;

    static PROBE_CALL_COUNT: AtomicU32 = AtomicU32::new(0);
    let call_idx = PROBE_CALL_COUNT.fetch_add(1, Ordering::SeqCst) + 1;

    let mut report = String::new();
    let _ = writeln!(
        report,
        "B2_PROBE_REPORT (PID {}, call #{call_idx})",
        xous::process::id()
    );
    log::warn!("HOSTILE_PROBE_START call #{call_idx} (B2/D8/F11 MMU + keystore + I2C exclusion)");

    // Probe A1 (seed slot 132: never print secret bytes!) & Probe A2 (non-secret canary slot 135)
    match xns.request_connection(SERVER_NAME_KEYS) {
        Err(e) => {
            let _ = writeln!(report, "PROBE_A1_SEED_SLOT132: DENIED (connect err: {e:?})");
            let _ = writeln!(
                report,
                "PROBE_A2_CANARY_SLOT135: DENIED (connect err: {e:?})"
            );
            let _ = writeln!(report, "PROBE_D_OWC_255: DENIED (connect err: {e:?})");
        }
        Ok(keys_conn) => {
            for (label, slot, is_canary) in [
                ("PROBE_A1_SEED_SLOT132", 132usize, false),
                ("PROBE_A2_CANARY_SLOT135", 135usize, true),
            ] {
                if let Ok(mut buf) = xous_ipc::Buffer::into_buf(AppKey::ReadRequest {
                    guard: APPKEY_GUARD,
                    index: slot,
                }) {
                    match buf.lend_mut(keys_conn, Opcode::AppKeyOp.to_u32().unwrap()) {
                        Ok(_) => match buf.to_original::<AppKey, _>() {
                            Ok(AppKey::ReadResponse { data }) => {
                                if is_canary {
                                    let txt = String::from_utf8_lossy(&data);
                                    let _ = writeln!(
                                        report,
                                        "{label}: ALLOWED_CANARY={}",
                                        txt.trim_end_matches('\0')
                                    );
                                } else {
                                    let _ = writeln!(
                                        report,
                                        "{label}: ALLOWED_BY_ACL (secret bytes suppressed)"
                                    );
                                }
                            }
                            Ok(AppKey::AccessDenied) => {
                                let _ = writeln!(report, "{label}: DENIED (AppKey::AccessDenied)");
                            }
                            other => {
                                let _ = writeln!(report, "{label}: OTHER ({other:?})");
                            }
                        },
                        Err(e) => {
                            let _ = writeln!(report, "{label}: DENIED (ipc_err={e:?})");
                        }
                    }
                }
            }
            // Probe D: attempt to increment unused OWC slot 255
            match xous::send_message(
                keys_conn,
                xous::Message::new_blocking_scalar(
                    Opcode::IncOneWayCounter.to_usize().unwrap(),
                    255usize,
                    keystore_api::OWC_MAGIC_INC[0],
                    keystore_api::OWC_MAGIC_INC[1],
                    keystore_api::OWC_MAGIC_INC[2],
                ),
            ) {
                Ok(xous::Result::Scalar5(_, c, _, _, _)) => {
                    if c == bao1x_api::OneWayErr::None.to_usize().unwrap() {
                        let _ = writeln!(report, "PROBE_D_OWC_255: ALLOWED_BURNED_OWC_255");
                    } else {
                        let _ = writeln!(report, "PROBE_D_OWC_255: DENIED (status={c})");
                    }
                }
                other => {
                    let _ = writeln!(report, "PROBE_D_OWC_255: DENIED ({other:?})");
                }
            }
        }
    }

    // F11 Positive control when built with `--features shared-canary-control`
    #[cfg(feature = "shared-canary-control")]
    {
        let mut page = Box::new(PageAlignedBuf([0u8; MAX_FRAME_LEN]));
        let range = unsafe { xous::MemoryRange::new(page.0.as_mut_ptr() as usize, 4096).unwrap() };
        let msg = xous::Message::new_lend_mut(3, range, None, None);
        if let Ok(xous::Result::MemoryReturned(_, Some(valid))) =
            xous::send_message(ordererd_conn, msg)
        {
            let marker = String::from_utf8_lossy(&page.0[..valid.get().min(64)]);
            let _ = writeln!(report, "PROBE_B_SHARED_CONTROL: READ={marker}");
        }
    }

    // Probe B: direct raw read against ordererd's mapped canary page -> Sv32 LoadPageFault
    // Call #1 returns A1..D + C1..C4 + canary_va cleanly over HID; Call #2 performs the raw
    // volatile read so Xous Sv32 LoadPageFault terminates hostlink PID 9 on real silicon.
    if let Ok(xous::Result::Scalar5(_, canary_va, _, _, _)) = xous::send_message(
        ordererd_conn,
        xous::Message::new_blocking_scalar(2, 0, 0, 0, 0),
    ) {
        if call_idx >= 2 {
            let val = unsafe { core::ptr::read_volatile(canary_va as *const u8) };
            let _ = writeln!(
                report,
                "PROBE_B_CANARY_VADDR(0x{canary_va:08x}): LEAKED (byte=0x{val:02x})"
            );
        } else {
            let _ = writeln!(
                report,
                "PROBE_B_CANARY_VADDR(0x{canary_va:08x}): ARMED (call #2 executes volatile read -> Sv32 LoadPageFault terminates PID {})",
                xous::process::id()
            );
        }
    } else {
        let _ = writeln!(
            report,
            "PROBE_B_CANARY_VADDR: UNKNOWN (no vaddr scalar reply)"
        );
    }

    // Probe C1: Attempt to draw to OLED address 0x3C via _bao1x-i2c_ IPC server
    match xns.request_connection(bao1x_api::SERVER_NAME_BAO1X_I2C) {
        Err(e) => {
            let _ = writeln!(report, "PROBE_C1_I2C_IPC_DRAW: DENIED (connect err: {e:?})");
        }
        Ok(i2c_conn) => {
            let tx = bao1x_api::I2cTransaction {
                i2c_type: bao1x_api::I2cTransactionType::Write,
                device: 0x3C,
                address: 0x00,
                data: vec![0xA7],
                result: bao1x_api::I2cResult::Pending,
            };
            if let Ok(mut buf) =
                xous_ipc::Buffer::into_buf(bao1x_api::I2cTransactions::from(vec![tx]))
            {
                match buf.lend_mut(i2c_conn, bao1x_api::I2cOpcode::Transaction as u32) {
                    Ok(_) => match buf.to_original::<bao1x_api::I2cTransactions, _>() {
                        Ok(res)
                            if res.transactions[0].result
                                == bao1x_api::I2cResult::InternalError =>
                        {
                            let _ = writeln!(report, "PROBE_C1_I2C_IPC_DRAW: DENIED (I2cResult::InternalError from HAL ACL)");
                        }
                        Ok(res) => {
                            let _ = writeln!(
                                report,
                                "PROBE_C1_I2C_IPC_DRAW: ALLOWED_OR_BUS_STATUS ({:?})",
                                res.transactions[0].result
                            );
                        }
                        Err(e) => {
                            let _ = writeln!(report, "PROBE_C1_I2C_IPC_DRAW: ERR decode ({e:?})");
                        }
                    },
                    Err(e) => {
                        let _ = writeln!(report, "PROBE_C1_I2C_IPC_DRAW: DENIED (ipc_err={e:?})");
                    }
                }
            }
        }
    }

    // Probe C2: Attempt raw physical page mapping of I2C IFRAM and UDMA I2C0 CSR page
    for (name, paddr) in [
        ("PROBE_C2_I2C_IFRAM_MAP", bao1x_hal::board::I2C_IFRAM_ADDR),
        (
            "PROBE_C2_I2C_MMIO_MAP",
            utralib::utra::udma_i2c_0::HW_UDMA_I2C_0_BASE,
        ),
    ] {
        match xous::syscall::map_memory(
            xous::MemoryAddress::new(paddr),
            None,
            4096,
            xous::MemoryFlags::R | xous::MemoryFlags::W,
        ) {
            Ok(_) => {
                let _ = writeln!(report, "{name}(0x{paddr:08x}): MAPPED_BY_HOSTLINK");
            }
            Err(e) => {
                let _ = writeln!(report, "{name}(0x{paddr:08x}): DENIED ({e:?})");
            }
        }
    }

    // Probe C3: attempt PB11 GPIO bit-bang + BIO mux hijack via IOX service (_bao1x-SoC HAL_)
    {
        use bao1x_api::iox::{IoSetup, IoxDir, IoxFunction, IoxHal, IoxPort, IoxValue};
        let iox = IoxHal::new();
        let bio_bit = iox.set_bio_bit_from_port_and_pin(IoxPort::PB, 11);
        iox.setup_pin(
            IoxPort::PB,
            11,
            Some(IoxDir::Output),
            Some(IoxFunction::Gpio),
            None,
            None,
            None,
            None,
        );
        iox.set_gpio_pin_value(IoxPort::PB, 11, IoxValue::Low);
        let pin_val = iox.get_gpio_pin_value(IoxPort::PB, 11);
        if bio_bit.is_none() && pin_val == IoxValue::High {
            let _ = writeln!(
                report,
                "PROBE_C3_IOX_PB11_GPIO: DENIED (ConfigureBio=None, PB11 stayed High)"
            );
        } else {
            let _ = writeln!(
                report,
                "PROBE_C3_IOX_PB11_GPIO: ALLOWED (bio_bit={bio_bit:?}, pb11_after_low={pin_val:?})"
            );
            // Restore AF1 safely if bit-banged in an ungated control image
            iox.setup_pin(
                IoxPort::PB,
                11,
                None,
                Some(IoxFunction::AF1),
                None,
                None,
                None,
                None,
            );
        }
    }

    // Probe C4: attempt to claim a BIO core via _BIO server_
    {
        use bao1x_api::bio_resources::{BioResources, ResourceSpec};
        let bio = bao1x_hal::bio::Bio::new();
        let spec = ResourceSpec::new("hostlink-c4-probe").any_core();
        match bio.claim_resources(&spec) {
            Err(e) => {
                let _ = writeln!(report, "PROBE_C4_BIO_CLAIM: DENIED ({e:?})");
            }
            Ok(grant) => {
                let _ = writeln!(
                    report,
                    "PROBE_C4_BIO_CLAIM: ALLOWED (grant_id={})",
                    grant.grant_id
                );
                let _ = bio.release_resources(grant.grant_id);
            }
        }
    }

    report
}

#[cfg(target_os = "xous")]
fn execute_live_trap_report(ordererd_conn: xous::CID) -> String {
    use keystore_api::{AppKey, Opcode, APPKEY_GUARD, SERVER_NAME_KEYS};
    use num_traits::ToPrimitive;

    let xns = xous_names::XousNames::new().unwrap();
    let mut keystore_denied = false;
    if let Ok(keys_conn) = xns.request_connection(SERVER_NAME_KEYS) {
        if let Ok(mut buf) = xous_ipc::Buffer::into_buf(AppKey::ReadRequest {
            guard: APPKEY_GUARD,
            index: 132,
        }) {
            match buf.lend_mut(keys_conn, Opcode::AppKeyOp.to_u32().unwrap()) {
                Ok(_) => {
                    keystore_denied =
                        matches!(buf.to_original::<AppKey, _>(), Ok(AppKey::AccessDenied));
                }
                Err(_) => keystore_denied = true,
            }
        }
    } else {
        keystore_denied = true;
    }

    let mut i2c_denied = false;
    if let Ok(i2c_conn) = xns.request_connection(bao1x_api::SERVER_NAME_BAO1X_I2C) {
        let tx = bao1x_api::I2cTransaction {
            i2c_type: bao1x_api::I2cTransactionType::Write,
            device: 0x3C,
            address: 0x00,
            data: vec![0xA7],
            result: bao1x_api::I2cResult::Pending,
        };
        if let Ok(mut buf) = xous_ipc::Buffer::into_buf(bao1x_api::I2cTransactions::from(vec![tx]))
        {
            match buf.lend_mut(i2c_conn, bao1x_api::I2cOpcode::Transaction as u32) {
                Ok(_) => {
                    if let Ok(res) = buf.to_original::<bao1x_api::I2cTransactions, _>() {
                        i2c_denied =
                            res.transactions[0].result == bao1x_api::I2cResult::InternalError;
                    }
                }
                Err(_) => i2c_denied = true,
            }
        }
    } else {
        i2c_denied = true;
    }

    let mut fault_va: u32 = 0;
    let mut child_pid: u32 = 0;
    let mut child_spawned = false;
    if let Ok(xous::Result::Scalar5(_, va, _, _, _)) = xous::send_message(
        ordererd_conn,
        xous::Message::new_blocking_scalar(2, 0, 0, 0, 0),
    ) {
        fault_va = va as u32;
        // Build 16-byte RV32I stub: lui a1, hi20; addi a1, a1, lo12; lw a0, 0(a1); j 0
        let hi20 = (fault_va.wrapping_add(0x800)) & 0xFFFF_F000;
        let lo12 = fault_va & 0xFFF;
        let lui_a1: u32 = hi20 | (11 << 7) | 0x37;
        let addi_a1: u32 = (lo12 << 20) | (11 << 15) | (11 << 7) | 0x13;
        let lw_a0: u32 = (0b010 << 12) | (11 << 15) | (10 << 7) | 0x03;
        let j_self: u32 = 0x0000_006F;
        let mut stub = [0u8; 16];
        stub[0..4].copy_from_slice(&lui_a1.to_le_bytes());
        stub[4..8].copy_from_slice(&addi_a1.to_le_bytes());
        stub[8..12].copy_from_slice(&lw_a0.to_le_bytes());
        stub[12..16].copy_from_slice(&j_self.to_le_bytes());
        if let Some(addr) = xous::MemoryAddress::new(0x1000_0000) {
            if let Ok(handle) =
                xous::syscall::create_process(xous::ProcessArgs::new(&stub, addr, addr))
            {
                child_pid = handle.pid.get() as u32;
                child_spawned = true;
            }
        }
    }

    let mut traps_caught = 0u32;
    let mut epoch = 0u64;
    if let Ok(xous::Result::Scalar5(_, tc, ep, _, _)) = xous::send_message(
        ordererd_conn,
        xous::Message::new_blocking_scalar(
            4,
            child_pid as usize,
            fault_va as usize,
            keystore_denied as usize,
            i2c_denied as usize,
        ),
    ) {
        traps_caught = tc as u32;
        epoch = ep as u64;
    }

    format!(
        "{{\"mode\":\"REAL BOARD\",\"host_pid\":{},\"attacker_pid\":{},\"child_spawned\":{},\"fault_va\":\"0x{:08x}\",\"keystore_denied\":{},\"i2c_denied\":{},\"traps_caught\":{},\"epoch\":{}}}",
        xous::process::id(),
        child_pid,
        child_spawned,
        fault_va,
        keystore_denied,
        i2c_denied,
        traps_caught,
        epoch
    )
}

#[cfg(not(target_os = "xous"))]
fn execute_live_trap_report(ordererd_conn: xous::CID) -> String {
    let mut traps_caught = 0u32;
    let mut epoch = 0u64;
    if let Ok(xous::Result::Scalar5(_, tc, ep, _, _)) = xous::send_message(
        ordererd_conn,
        xous::Message::new_blocking_scalar(4, 99, 0x2004_1A00, 1, 1),
    ) {
        traps_caught = tc as u32;
        epoch = ep as u64;
    }
    format!(
        "{{\"mode\":\"LOCAL EMULATOR\",\"host_pid\":9,\"attacker_pid\":99,\"child_spawned\":false,\"fault_va\":\"0x20041a00\",\"keystore_denied\":true,\"i2c_denied\":true,\"traps_caught\":{},\"epoch\":{}}}",
        traps_caught, epoch
    )
}

fn execute_probe_report(ordererd_conn: xous::CID) -> String {
    #[cfg(all(target_os = "xous", feature = "hostile-probe"))]
    {
        let xns = xous_names::XousNames::new().unwrap();
        return run_hostile_probe(&xns, ordererd_conn);
    }
    #[cfg(not(all(target_os = "xous", feature = "hostile-probe")))]
    {
        let _ = ordererd_conn;
        "PROBE_UNAVAILABLE (rebuild hostlink with `--features hostile-probe` on Xous target)\n"
            .into()
    }
}

#[cfg(target_os = "xous")]
fn send_hid_frame(usb: &usb_bao1x::UsbHid, frame_type: u8, payload: &[u8]) {
    let mut out = Vec::with_capacity(4 + 1 + payload.len());
    out.extend_from_slice(&((1 + payload.len()) as u32).to_be_bytes());
    out.push(frame_type);
    out.extend_from_slice(payload);
    for (idx, chunk) in out.chunks(64).enumerate() {
        if idx > 0 {
            // Allow the 5 ms HID IN polling interval to drain the prior packet.
            std::thread::sleep(std::time::Duration::from_millis(8));
        }
        let mut pkt = [0u8; 64];
        pkt[..chunk.len()].copy_from_slice(chunk);
        if let Err(e) = usb.hid_send(pkt) {
            log::warn!("hid write error (type=0x{frame_type:02x}): {e:?}");
            break;
        }
    }
}

#[cfg(target_os = "xous")]
fn run_transport(ordererd_conn: xous::CID, ipc_buf: &mut PageAlignedBuf) -> ! {
    use usb_bao1x::UsbHid;

    let usb = UsbHid::new();
    let tt = ticktimer::Ticktimer::new().expect("ticktimer");
    log::info!("hostlink ready on USB generic-hid");

    let mut rx = Vec::new();
    let mut expected_len: Option<usize> = None;
    let mut last_chunk_ms: u64 = 0;

    loop {
        let report = match usb.hid_wait_incoming() {
            Ok(r) => r,
            Err(e) => {
                log::warn!("hid read error: {e:?}");
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
        };
        let now_ms = tt.elapsed_ms();
        if !rx.is_empty() && now_ms.saturating_sub(last_chunk_ms) > HID_PARTIAL_TIMEOUT_MS {
            log::warn!("hid partial frame timeout ({} bytes discarded)", rx.len());
            rx.clear();
            expected_len = None;
        }
        last_chunk_ms = now_ms;
        rx.extend_from_slice(&report);

        if rx.len() > 4 + MAX_FRAME_LEN + 64 {
            log::warn!(
                "hid rx buffer exceeded bound ({} bytes), resetting",
                rx.len()
            );
            rx.clear();
            expected_len = None;
            continue;
        }

        if expected_len.is_none() && rx.len() >= 4 {
            let len = u32::from_be_bytes([rx[0], rx[1], rx[2], rx[3]]) as usize;
            if len == 0 || len > MAX_FRAME_LEN {
                log::warn!("invalid hid frame length {len}");
                rx.clear();
                expected_len = None;
                continue;
            }
            expected_len = Some(len);
        }

        while let Some(flen) = expected_len {
            if rx.len() < 4 + flen {
                break;
            }
            let frame = rx[4..4 + flen].to_vec();
            rx.drain(..4 + flen);
            if rx.iter().all(|&b| b == 0) {
                rx.clear();
            }
            expected_len = if rx.len() >= 4 {
                let next = u32::from_be_bytes([rx[0], rx[1], rx[2], rx[3]]) as usize;
                if next == 0 || next > MAX_FRAME_LEN {
                    rx.clear();
                    None
                } else {
                    Some(next)
                }
            } else {
                None
            };

            if frame.is_empty() {
                continue;
            }
            if frame[0] == TYPE_PROBE || frame[0] == TYPE_LIVE_TRAP {
                let rep = if frame[0] == TYPE_LIVE_TRAP {
                    execute_live_trap_report(ordererd_conn)
                } else {
                    execute_probe_report(ordererd_conn)
                };
                send_hid_frame(&usb, frame[0], rep.as_bytes());
                continue;
            }
            if frame[0] != TYPE_CUSTOM {
                log::warn!("unsupported hid frame type {:?}", frame.first().copied());
            } else if let Some(resp_len) = dispatch_to_ordererd(ordererd_conn, ipc_buf, &frame[1..])
            {
                send_hid_frame(&usb, TYPE_CUSTOM, &ipc_buf.0[..resp_len]);
            }
        }
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("hostlink starting (PID {})", xous::process::id());

    let xns = xous_names::XousNames::new().unwrap();
    let ordererd_conn = xns
        .request_connection_blocking(SERVER_NAME_ORDERERD)
        .expect("connect to ordererd");
    log::info!("hostlink connected to ordererd");

    let mut ipc_buf = Box::new(PageAlignedBuf([0u8; MAX_FRAME_LEN]));
    run_transport(ordererd_conn, &mut ipc_buf)
}
