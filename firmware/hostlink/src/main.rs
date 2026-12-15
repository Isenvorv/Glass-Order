use std::num::NonZeroUsize;

mod bulkhead;

const SERVER_NAME_ORDERERD: &str = "glass-ordererd!!";
/// Must match `ordererd`'s constant byte-for-byte (Xous names are 16 bytes).
#[cfg(target_os = "xous")]
const SERVER_NAME_DIAG: &str = "glass-diag\0\0\0\0\0\0";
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
const TYPE_DIAG: u8 = 0x05;
/// Exact CBOR of `OrdererRequest::Ping` (pinned by a test in `ordererd`).
#[cfg(target_os = "xous")]
const PING_REQ: [u8; 10] = [0xA1, 0x63, b'c', b'm', b'd', 0x64, b'P', b'i', b'n', b'g'];
/// Exact CBOR of `OrdererResponse::OkPong` (pinned by a test in `ordererd`).
#[cfg(target_os = "xous")]
const PONG_RESP: [u8; 13] = [
    0xA1, 0x64, b'k', b'i', b'n', b'd', 0x66, b'O', b'k', b'P', b'o', b'n', b'g',
];

/// Hand-encoded `{"kind":{"Err":{"code":N,"message":"..."}}}` - the same shape
/// `ciborium` produces for `OrdererResponse::Err`, so `glassctl` decodes it
/// normally. Used when the bulkhead answers instead of `ordererd`.
fn cbor_err(code: u64, msg: &str) -> Vec<u8> {
    fn uint(v: &mut Vec<u8>, n: u64) {
        if n < 24 {
            v.push(n as u8);
        } else if n < 256 {
            v.push(0x18);
            v.push(n as u8);
        } else {
            v.push(0x19);
            v.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }
    fn text(v: &mut Vec<u8>, s: &str) {
        let n = s.len();
        if n < 24 {
            v.push(0x60 | n as u8);
        } else if n < 256 {
            v.push(0x78);
            v.push(n as u8);
        } else {
            v.push(0x79);
            v.extend_from_slice(&(n as u16).to_be_bytes());
        }
        v.extend_from_slice(s.as_bytes());
    }
    let mut v = vec![0xA3];
    text(&mut v, "kind");
    text(&mut v, "Err");
    text(&mut v, "code");
    uint(&mut v, code);
    text(&mut v, "message");
    text(&mut v, msg);
    v
}

#[cfg(target_os = "xous")]
struct Job {
    kind: u8,
    payload: Vec<u8>,
}

#[cfg(target_os = "xous")]
struct JobReply {
    kind: u8,
    payload: Vec<u8>,
}

/// The worker owns the ordererd connection and the big IPC buffer, so a stuck
/// `lend_mut` only ever blocks this thread. It publishes its liveness in
/// `state` so the HID thread can decide whether to dispatch.
#[cfg(target_os = "xous")]
fn spawn_worker(
    ordererd_conn: xous::CID,
    mut ipc_buf: Box<PageAlignedBuf>,
    state: std::sync::Arc<std::sync::atomic::AtomicU8>,
) -> (
    std::sync::mpsc::SyncSender<Job>,
    std::sync::mpsc::Receiver<JobReply>,
) {
    use std::sync::atomic::Ordering;
    let (job_tx, job_rx) = std::sync::mpsc::sync_channel::<Job>(1);
    let (rep_tx, rep_rx) = std::sync::mpsc::channel::<JobReply>();
    std::thread::spawn(move || {
        while let Ok(job) = job_rx.recv() {
            state.store(bulkhead::State::Busy.as_u8(), Ordering::SeqCst);
            let payload = match job.kind {
                TYPE_LIVE_TRAP => execute_live_trap_report(ordererd_conn).into_bytes(),
                TYPE_PROBE => execute_probe_report(ordererd_conn).into_bytes(),
                _ => dispatch_to_ordererd(ordererd_conn, &mut ipc_buf, &job.payload)
                    .map(|n| ipc_buf.0[..n].to_vec())
                    .unwrap_or_default(),
            };
            state.store(bulkhead::State::Idle.as_u8(), Ordering::SeqCst);
            if rep_tx
                .send(JobReply {
                    kind: job.kind,
                    payload,
                })
                .is_err()
            {
                break;
            }
        }
        state.store(bulkhead::State::Dead.as_u8(), Ordering::SeqCst);
    });
    (job_tx, rep_rx)
}

/// Drain breadcrumbs forwarded by `ordererd` into `ring`, forever.
///
/// This must be its own thread: while the HID thread waits for the next report,
/// `ordererd` keeps recording, and the 16-deep Xous message queue would
/// silently drop everything past it - exactly the entries right before a hang.
#[cfg(target_os = "xous")]
fn spawn_diag_drain(
    sid: xous::SID,
    ring: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<u32>>>,
) {
    std::thread::spawn(move || loop {
        match xous::receive_message(sid) {
            Ok(msg) => {
                if let Some(sc) = msg.body.scalar_message() {
                    if let Ok(mut r) = ring.lock() {
                        r.push_back(sc.id as u32);
                        while r.len() > 64 {
                            r.pop_front();
                        }
                    }
                }
            }
            Err(_) => break,
        }
    });
}

#[cfg(target_os = "xous")]
fn format_ring(ring: &std::collections::VecDeque<u32>) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = write!(s, "n={}", ring.len());
    for e in ring {
        let _ = write!(s, ",{:x}:{:06x}", e >> 24, e & 0x00FF_FFFF);
    }
    s
}

/// Self-recovery: when the worker stays stuck, warm-reboot the CPU so the
/// device comes back on its own instead of needing a physical replug. The
/// journal is crash-consistent by design (superblock A/B + CRC), so a reboot
/// at any point is safe - that is the product's own power-cut guarantee.
/// The reboot facility lives in the HAL's suspend/resume server.
#[cfg(target_os = "xous")]
fn request_reboot() {
    // Opcodes from xous-core/api/xous-api-susres (Opcode enum order):
    // RebootRequest = 7, RebootCpuConfirm = 9. Non-blocking sends: the reboot
    // happens in the server, and we must not wait for a reply that never comes.
    const SERVER: &str = "_Suspend/resume manager_";
    const REBOOT_REQUEST: usize = 7;
    const REBOOT_CPU_CONFIRM: usize = 9;
    let Ok(xns) = xous_names::XousNames::new() else {
        return;
    };
    let Ok(conn) = xns.request_connection(SERVER) else {
        log::warn!("reboot: susres unavailable");
        return;
    };
    let _ = xous::try_send_message(conn, xous::Message::new_scalar(REBOOT_REQUEST, 0, 0, 0, 0));
    let _ = xous::try_send_message(conn, xous::Message::new_scalar(REBOOT_CPU_CONFIRM, 0, 0, 0, 0));
    log::warn!("reboot requested after a stuck request");
}

#[cfg(target_os = "xous")]
fn run_transport(ordererd_conn: xous::CID, ipc_buf: Box<PageAlignedBuf>, diag_sid: xous::SID) -> ! {
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use usb_bao1x::UsbHid;

    let usb = UsbHid::new();
    let tt = ticktimer::Ticktimer::new().expect("ticktimer");
    log::info!("hostlink ready on USB generic-hid");

    let state = Arc::new(AtomicU8::new(bulkhead::State::Idle.as_u8()));
    let (job_tx, job_rx) = spawn_worker(ordererd_conn, ipc_buf, Arc::clone(&state));
    let ring = Arc::new(std::sync::Mutex::new(
        std::collections::VecDeque::<u32>::new(),
    ));
    spawn_diag_drain(diag_sid, Arc::clone(&ring));
    let mut last = String::from("none");
    let mut stuck_rounds: u32 = 0;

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
            if frame[0] == TYPE_DIAG {
                let text = format!(
                    "state={} deadline_ms={} last={} ring={}\n",
                    bulkhead::State::from_u8(state.load(Ordering::SeqCst)).as_str(),
                    bulkhead::DEADLINE_MS,
                    last,
                    ring.lock().map(|r| format_ring(&r)).unwrap_or_default()
                );
                send_hid_frame(&usb, TYPE_DIAG, text.as_bytes());
                continue;
            }
            if frame[0] == TYPE_CUSTOM && frame[1..] == PING_REQ {
                // Liveness of the transport, answered without touching ordererd.
                last = String::from("ping(local)");
                send_hid_frame(&usb, TYPE_CUSTOM, &PONG_RESP);
                continue;
            }
            let st = bulkhead::State::from_u8(state.load(Ordering::SeqCst));
            if !st.can_dispatch() {
                last = format!("refused:{}", st.as_str());
                send_hid_frame(&usb, TYPE_CUSTOM, &cbor_err(99, "ordererd busy; check diag"));
                continue;
            }
            let kind = frame[0];
            last = format!("type={kind:02x} len={}", frame.len() - 1);
            if job_tx
                .send(Job {
                    kind,
                    payload: frame[1..].to_vec(),
                })
                .is_err()
            {
                state.store(bulkhead::State::Dead.as_u8(), Ordering::SeqCst);
                send_hid_frame(&usb, TYPE_CUSTOM, &cbor_err(97, "ordererd worker gone"));
                continue;
            }
            match job_rx.recv_timeout(Duration::from_millis(bulkhead::DEADLINE_MS)) {
                Ok(reply) => send_hid_frame(&usb, reply.kind, &reply.payload),
                Err(_) => {
                    // Distinguish "still working" from "finished just after the
                    // deadline": a late reply means ordererd is alive again, so
                    // the state must go back to IDLE, not stay STUCK forever.
                    match job_rx.try_recv() {
                        Ok(reply) => {
                            state.store(bulkhead::State::Idle.as_u8(), Ordering::SeqCst);
                            stuck_rounds = 0;
                            send_hid_frame(&usb, reply.kind, &reply.payload);
                        }
                        Err(_) => {
                            state.store(bulkhead::State::Stuck.as_u8(), Ordering::SeqCst);
                            stuck_rounds += 1;
                            if stuck_rounds >= 5 {
                                // ~15 s stuck: recover the device instead of
                                // leaving it dead until someone replugs it.
                                request_reboot();
                                stuck_rounds = 0;
                            }
                            last = format!("{last} STUCK");
                            send_hid_frame(
                                &usb,
                                TYPE_CUSTOM,
                                &cbor_err(98, "ordererd did not answer in time; check diag"),
                            );
                        }
                    }
                }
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

    #[cfg(target_os = "xous")]
    let diag_sid = xns
        .register_name(SERVER_NAME_DIAG, None)
        .expect("register glass-diag");

    let ipc_buf = Box::new(PageAlignedBuf([0u8; MAX_FRAME_LEN]));
    #[cfg(target_os = "xous")]
    {
        run_transport(ordererd_conn, ipc_buf, diag_sid)
    }
    #[cfg(not(target_os = "xous"))]
    {
        let mut ipc_buf = ipc_buf;
        run_transport(ordererd_conn, &mut ipc_buf)
    }
}
