//! L14 Separate Smoke Runner (`PID 8` registering `"glass-ordererd!!"`).
//! Default build has ZERO keystore-api / AppKey / OWC code (enforced by `g_R3`).

use serde::{Deserialize, Serialize};
use serde_json::json;

const SERVER_NAME_ORDERER: &str = "glass-ordererd!!";
const SMOKE_MAGIC: &[u8; 4] = b"SMK1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmokeRequest {
    pub name: String,
    pub seed: u64,
    pub steps: usize,
    pub iterations: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmokeResponse {
    pub name: String,
    pub ok: bool,
    pub summary: String,
    pub metrics: serde_json::Value,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn dispatch_smoke_bytes(raw: &[u8]) -> Vec<u8> {
    let resp = if raw.starts_with(SMOKE_MAGIC) {
        match ciborium::from_reader::<SmokeRequest, _>(&raw[SMOKE_MAGIC.len()..]) {
            Ok(req) => handle_smoke(&req),
            Err(e) => SmokeResponse {
                name: "decode".into(),
                ok: false,
                summary: format!("bad smoke CBOR: {e}"),
                metrics: json!({}),
            },
        }
    } else {
        SmokeResponse {
            name: "unknown".into(),
            ok: false,
            summary: "L14 smoke-runner only accepts SMK1 smoke requests".into(),
            metrics: json!({}),
        }
    };
    let mut out = Vec::new();
    let _ = ciborium::into_writer(&resp, &mut out);
    out
}

fn handle_smoke(req: &SmokeRequest) -> SmokeResponse {
    match req.name.as_str() {
        "conformance-ram" => {
            let mut host = glass_conformance::ModelConformanceHost::new(req.seed);
            let res = glass_conformance::run_conformance(&mut host, req.seed, req.steps);
            let digest = hex_encode(&res.rolling_sha256);
            SmokeResponse {
                name: req.name.clone(),
                ok: true,
                summary: format!(
                    "conformance-ram {} steps sha256={}",
                    res.steps_executed,
                    &digest[..16]
                ),
                metrics: json!({
                    "seed": res.seed,
                    "steps_executed": res.steps_executed,
                    "stream_len": res.stream.len(),
                    "rolling_sha256": digest,
                }),
            }
        }
        #[cfg(target_os = "xous")]
        "bio-fifo" => hw::run_bio_fifo(),
        #[cfg(target_os = "xous")]
        "bio-cycles" => hw::run_bio_cycles(),
        #[cfg(target_os = "xous")]
        "bio-fence" => hw::run_bio_fence(),
        #[cfg(target_os = "xous")]
        "witness-bench" => hw::run_witness_bench(req.iterations),
        #[cfg(target_os = "xous")]
        "bio-panel" => hw::run_bio_panel(req.iterations),
        #[cfg(target_os = "xous")]
        "oled" => hw::run_oled_smoke(),
        #[cfg(not(target_os = "xous"))]
        "bio-fifo" | "bio-cycles" | "bio-fence" | "witness-bench" | "bio-panel" | "oled" => {
            SmokeResponse {
                name: req.name.clone(),
                ok: true,
                summary: "host-mode smoke stub (run on Dabao for silicon telemetry)".into(),
                metrics: json!({ "target": "host" }),
            }
        }
        "posture" => run_posture_smoke(),
        other => SmokeResponse {
            name: other.to_string(),
            ok: false,
            summary: format!("unknown smoke command `{other}`"),
            metrics: json!({}),
        },
    }
}

#[cfg(all(target_os = "xous", feature = "posture-probe"))]
fn run_posture_smoke() -> SmokeResponse {
    hw_posture::read_posture()
}

#[cfg(not(all(target_os = "xous", feature = "posture-probe")))]
fn run_posture_smoke() -> SmokeResponse {
    SmokeResponse {
        name: "posture".into(),
        ok: false,
        summary: "posture-probe disabled in L14 smoke-runner (zero keystore/OWC linkage)".into(),
        metrics: json!({ "l14_keystore_free": true }),
    }
}

#[cfg(target_os = "xous")]
mod hw {
    use super::SmokeResponse;
    use bao1x_api::bio::*;
    use bao1x_api::bio_code;
    use bao1x_api::bio_resources::*;
    use bao1x_hal::bio::{Bio, CoreCsr};
    use bio_frontpanel::{DABAO_I2C_SCL_PIN, DABAO_I2C_SDA_PIN, SSD1306_DEFAULT_ADDR};
    use core::num::NonZeroU32;
    use glass_model::witness::{crc32_ieee, WitnessTallyRef};
    use serde_json::json;
    use utralib::utra::bio_bdma;

    #[rustfmt::skip]
    bio_code!(fifo_add1_code, FIFO_ADD1_START, FIFO_ADD1_END,
        "10:",
        "mv x10, x16",
        "addi x10, x10, 1",
        "mv x17, x10",
        "j 10b"
    );

    #[rustfmt::skip]
    bio_code!(cycle_probe_code, CYCLE_START, CYCLE_END,
        "10:",
        "mv x10, x16",
        "mv x17, x31",
        "j 10b"
    );

    #[rustfmt::skip]
    bio_code!(fence_write_code, FENCE_START, FENCE_END,
        "10:",
        "mv x10, x16",
        "mv x11, x16",
        "sw x11, 0(x10)",
        "mv x17, x10",
        "j 10b"
    );

    pub fn run_bio_fifo() -> SmokeResponse {
        let tt = ticktimer::Ticktimer::new().expect("ticktimer");
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "smoke-fifo".into(),
            cores: vec![CoreRequirement::Any],
            fifos: vec![Fifo::Fifo0, Fifo::Fifo1],
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let Ok(grant) = bio.claim_resources(&spec) else {
            return SmokeResponse {
                name: "bio-fifo".into(),
                ok: false,
                summary: "claim_resources failed".into(),
                metrics: json!({}),
            };
        };
        let core = grant.cores[0];
        if bio
            .init_core(
                core,
                fifo_add1_code(),
                CoreConfig {
                    clock_mode: ClockMode::FixedDivider(0, 0),
                },
            )
            .is_err()
        {
            let _ = bio.release_resources(grant.grant_id);
            return SmokeResponse {
                name: "bio-fifo".into(),
                ok: false,
                summary: "init_core failed".into(),
                metrics: json!({}),
            };
        }
        let tx_h = unsafe { bio.get_core_handle(Fifo::Fifo0) }
            .ok()
            .flatten()
            .unwrap();
        let rx_h = unsafe { bio.get_core_handle(Fifo::Fifo1) }
            .ok()
            .flatten()
            .unwrap();
        let mut tx = CoreCsr::from_handle(&tx_h);
        let rx = CoreCsr::from_handle(&rx_h);
        let _ = bio.set_core_run_state(&grant, true);

        tx.csr.wo(bio_bdma::SFR_TXF0, 41);
        let t0 = tt.elapsed_ms();
        let mut pop = None;
        while tt.elapsed_ms().saturating_sub(t0) < 1000 {
            if rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) > 0 {
                pop = Some(rx.csr.r(bio_bdma::SFR_RXF1));
                break;
            }
        }
        let _ = bio.set_core_run_state(&grant, false);
        let _ = bio.release_resources(grant.grant_id);
        let ok = pop == Some(42);
        SmokeResponse {
            name: "bio-fifo".into(),
            ok,
            summary: format!("push=41 pop={pop:?}"),
            metrics: json!({ "push": 41, "pop": pop, "core": format!("{core:?}") }),
        }
    }

    pub fn run_bio_cycles() -> SmokeResponse {
        let tt = ticktimer::Ticktimer::new().expect("ticktimer");
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "smoke-cycles".into(),
            cores: vec![CoreRequirement::Any],
            fifos: vec![Fifo::Fifo0, Fifo::Fifo1],
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let Ok(grant) = bio.claim_resources(&spec) else {
            return SmokeResponse {
                name: "bio-cycles".into(),
                ok: false,
                summary: "claim failed".into(),
                metrics: json!({}),
            };
        };
        let core = grant.cores[0];
        let _ = bio.init_core(
            core,
            cycle_probe_code(),
            CoreConfig {
                clock_mode: ClockMode::FixedDivider(0, 0),
            },
        );
        let tx_h = unsafe { bio.get_core_handle(Fifo::Fifo0) }
            .ok()
            .flatten()
            .unwrap();
        let rx_h = unsafe { bio.get_core_handle(Fifo::Fifo1) }
            .ok()
            .flatten()
            .unwrap();
        let mut tx = CoreCsr::from_handle(&tx_h);
        let rx = CoreCsr::from_handle(&rx_h);
        let _ = bio.set_core_run_state(&grant, true);

        tx.csr.wo(bio_bdma::SFR_TXF0, 1);
        let c1 = loop {
            if rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) > 0 {
                break rx.csr.r(bio_bdma::SFR_RXF1);
            }
        };
        let t1 = tt.elapsed_ms();
        tt.sleep_ms(10).ok();
        tx.csr.wo(bio_bdma::SFR_TXF0, 2);
        let c2 = loop {
            if rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) > 0 {
                break rx.csr.r(bio_bdma::SFR_RXF1);
            }
        };
        let dt = tt.elapsed_ms().saturating_sub(t1).max(1);
        let dc = c2.wrapping_sub(c1);
        let _ = bio.set_core_run_state(&grant, false);
        let _ = bio.release_resources(grant.grant_id);
        let ok = dc > 0;
        SmokeResponse {
            name: "bio-cycles".into(),
            ok,
            summary: format!("c1={c1} c2={c2} delta_cycles={dc} dt_ms={dt}"),
            metrics: json!({ "c1": c1, "c2": c2, "delta_cycles": dc, "dt_ms": dt }),
        }
    }

    pub fn run_bio_fence() -> SmokeResponse {
        const CANARY: u32 = 0xA55A_CAFE;
        const WRITE_VAL: u32 = 0xDEAD_BEEF;
        let tt = ticktimer::Ticktimer::new().expect("ticktimer");
        let mut inc_page = xous::syscall::map_memory(
            None,
            None,
            4096,
            xous::MemoryFlags::R | xous::MemoryFlags::W,
        )
        .expect("inc page");
        let mut exc_page = xous::syscall::map_memory(
            None,
            None,
            4096,
            xous::MemoryFlags::R | xous::MemoryFlags::W,
        )
        .expect("exc page");
        unsafe {
            inc_page.as_slice_mut::<u32>()[0] = CANARY;
            exc_page.as_slice_mut::<u32>()[0] = CANARY;
        }
        let inc_pa = xous::syscall::virt_to_phys(inc_page.as_ptr() as usize).unwrap_or(0);
        let exc_pa = xous::syscall::virt_to_phys(exc_page.as_ptr() as usize).unwrap_or(0);

        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "smoke-fence".into(),
            cores: vec![CoreRequirement::Any],
            fifos: vec![Fifo::Fifo0, Fifo::Fifo1],
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let Ok(grant) = bio.claim_resources(&spec) else {
            return SmokeResponse {
                name: "bio-fence".into(),
                ok: false,
                summary: "claim failed".into(),
                metrics: json!({}),
            };
        };
        let core = grant.cores[0];
        let _ = bio.init_core(
            core,
            fence_write_code(),
            CoreConfig {
                clock_mode: ClockMode::FixedDivider(0, 0),
            },
        );
        let _ = bio.setup_dma_windows(DmaFilterWindows {
            windows: [
                Some(DmaWindow {
                    base: (inc_pa >> 12) as u32,
                    bounds: NonZeroU32::new(1).unwrap(),
                }),
                None,
                None,
                None,
            ],
        });
        let tx_h = unsafe { bio.get_core_handle(Fifo::Fifo0) }
            .ok()
            .flatten()
            .unwrap();
        let rx_h = unsafe { bio.get_core_handle(Fifo::Fifo1) }
            .ok()
            .flatten()
            .unwrap();
        let mut tx = CoreCsr::from_handle(&tx_h);
        let rx = CoreCsr::from_handle(&rx_h);
        let _ = bio.set_core_run_state(&grant, true);

        tx.csr.wo(bio_bdma::SFR_TXF0, inc_pa as u32);
        tx.csr.wo(bio_bdma::SFR_TXF0, WRITE_VAL);
        tt.sleep_ms(20).ok();
        while rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) > 0 {
            let _ = rx.csr.r(bio_bdma::SFR_RXF1);
        }

        tx.csr.wo(bio_bdma::SFR_TXF0, exc_pa as u32);
        tx.csr.wo(bio_bdma::SFR_TXF0, WRITE_VAL);
        tt.sleep_ms(20).ok();
        while rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) > 0 {
            let _ = rx.csr.r(bio_bdma::SFR_RXF1);
        }

        let _ = bio.set_core_run_state(&grant, false);
        let _ = bio.release_resources(grant.grant_id);
        let inc_after = unsafe { core::ptr::read_volatile(inc_page.as_ptr() as *const u32) };
        let exc_after = unsafe { core::ptr::read_volatile(exc_page.as_ptr() as *const u32) };
        let exc_preserved = exc_after == CANARY;
        SmokeResponse {
            name: "bio-fence".into(),
            ok: exc_preserved,
            summary: format!(
                "inc=0x{inc_after:08x} exc=0x{exc_after:08x} (preserved={exc_preserved})"
            ),
            metrics: json!({
                "inc_pa": format!("0x{inc_pa:08x}"),
                "exc_pa": format!("0x{exc_pa:08x}"),
                "inc_after": format!("0x{inc_after:08x}"),
                "exc_after": format!("0x{exc_after:08x}"),
                "exc_preserved": exc_preserved,
            }),
        }
    }

    pub fn run_witness_bench(iterations: u32) -> SmokeResponse {
        let iters = iterations.max(1).min(256);
        let mut oracle = WitnessTallyRef::new();
        oracle.open(1);
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "smoke-witness".into(),
            cores: vec![CoreRequirement::Any],
            fifos: vec![Fifo::Fifo0, Fifo::Fifo1],
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let Ok(grant) = bio.claim_resources(&spec) else {
            return SmokeResponse {
                name: "witness-bench".into(),
                ok: false,
                summary: "claim failed".into(),
                metrics: json!({}),
            };
        };
        let core = grant.cores[0];
        let _ = bio.init_core(
            core,
            fifo_add1_code(),
            CoreConfig {
                clock_mode: ClockMode::FixedDivider(0, 0),
            },
        );
        let tx_h = unsafe { bio.get_core_handle(Fifo::Fifo0) }
            .ok()
            .flatten()
            .unwrap();
        let rx_h = unsafe { bio.get_core_handle(Fifo::Fifo1) }
            .ok()
            .flatten()
            .unwrap();
        let mut tx = CoreCsr::from_handle(&tx_h);
        let rx = CoreCsr::from_handle(&rx_h);
        let _ = bio.set_core_run_state(&grant, true);

        let tt = ticktimer::Ticktimer::new().expect("ticktimer");
        let t0 = tt.elapsed_ms();
        let mut matched = 0u32;
        for i in 1..=iters {
            let mut tx_id = [0u8; 32];
            tx_id[0..4].copy_from_slice(&i.to_be_bytes());
            let body = tx_id;
            let crc = crc32_ieee(0, &body);
            let _ = oracle.accept(1, i as u64, i as u64, &tx_id, &body, crc);
            tx.csr.wo(bio_bdma::SFR_TXF0, i);
            while rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) == 0 {}
            if rx.csr.r(bio_bdma::SFR_RXF1) == i + 1 {
                matched += 1;
            }
        }
        let elapsed_ms = tt.elapsed_ms().saturating_sub(t0);
        let _ = bio.set_core_run_state(&grant, false);
        let _ = bio.release_resources(grant.grant_id);
        let (cnt, rolling_crc) = oracle.tally();
        SmokeResponse {
            name: "witness-bench".into(),
            ok: matched == iters && cnt == iters as u64,
            summary: format!(
                "matched={matched}/{iters} elapsed_ms={elapsed_ms} crc=0x{rolling_crc:08x}"
            ),
            metrics: json!({
                "iterations": iters,
                "matched": matched,
                "elapsed_ms": elapsed_ms,
                "rolling_crc": format!("0x{rolling_crc:08x}"),
            }),
        }
    }

    pub fn run_bio_panel(iterations: u32) -> SmokeResponse {
        let mut bio = Bio::new();
        let spec = ResourceSpec {
            claimer: "smoke-panel".into(),
            cores: vec![CoreRequirement::Any],
            fifos: vec![Fifo::Fifo0],
            static_pins: vec![
                bio_frontpanel::DABAO_BIO_HEARTBEAT_PIN,
                bio_frontpanel::DABAO_BIO_ACCEPT_PIN,
            ],
            dynamic_pin_count: 0,
        };
        let Ok(grant) = bio.claim_resources(&spec) else {
            return SmokeResponse {
                name: "bio-panel".into(),
                ok: false,
                summary: "pin claim failed".into(),
                metrics: json!({}),
            };
        };
        let core = grant.cores[0];
        let prog_words = bio_frontpanel::build_bio_frontpanel_program();
        let prog: Vec<u8> = prog_words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let _ = bio.init_core(
            core,
            (&prog, None),
            CoreConfig {
                clock_mode: ClockMode::FixedDivider(0, 0),
            },
        );
        let tx_h = unsafe { bio.get_core_handle(Fifo::Fifo0) }
            .ok()
            .flatten()
            .unwrap();
        let mut tx = CoreCsr::from_handle(&tx_h);
        let _ = bio.set_core_run_state(&grant, true);
        let pulses = iterations.max(1).min(8);
        let tt = ticktimer::Ticktimer::new().expect("ticktimer");
        for i in 1..=pulses {
            let word = (2u32 << 24) | (i & 0xFF);
            tx.csr.wo(bio_bdma::SFR_TXF0, word);
            tt.sleep_ms(40).ok();
        }
        let _ = bio.set_core_run_state(&grant, false);
        let _ = bio.release_resources(grant.grant_id);
        SmokeResponse {
            name: "bio-panel".into(),
            ok: true,
            summary: format!("pulsed PB4/PB5 {pulses}x via BIO"),
            metrics: json!({ "pb4": bio_frontpanel::DABAO_BIO_HEARTBEAT_PIN, "pb5": bio_frontpanel::DABAO_BIO_ACCEPT_PIN, "pulses": pulses }),
        }
    }

    pub fn run_oled_smoke() -> SmokeResponse {
        use bio_frontpanel::oled_sh1106::{
            Sh1106Frame, SH1106_COL_OFFSET, SH1106_INIT_CMDS, SH1106_PAGES,
        };
        let xns = xous_names::XousNames::new().unwrap();
        let Ok(conn) = xns.request_connection(bao1x_api::SERVER_NAME_BAO1X_I2C) else {
            return SmokeResponse {
                name: "oled".into(),
                ok: false,
                summary: "i2c connect failed".into(),
                metrics: json!({}),
            };
        };
        let mut frame = Sh1106Frame::new(false);
        frame.draw_text_2x(8, 4, "HELLO");
        frame.draw_text_2x(28, 4, "WORLD!");
        frame.draw_text_1x(6, 4, "GLASS ORDER OLED OK");

        let send_i2c =
            |dev_addr: u8, addr_cmd: u8, payload: Vec<u8>, ok_flag: &mut bool, acks: &mut u32| {
                let tx = bao1x_api::I2cTransaction {
                    i2c_type: bao1x_api::I2cTransactionType::Write,
                    device: dev_addr,
                    address: addr_cmd,
                    data: payload,
                    result: bao1x_api::I2cResult::Pending,
                };
                if let Ok(mut buf) =
                    xous_ipc::Buffer::into_buf(bao1x_api::I2cTransactions::from(vec![tx]))
                {
                    if buf
                        .lend_mut(conn, bao1x_api::I2cOpcode::Transaction as u32)
                        .is_err()
                    {
                        *ok_flag = false;
                    } else if let Ok(res) = buf.to_original::<bao1x_api::I2cTransactions, _>() {
                        if matches!(res.transactions[0].result, bao1x_api::I2cResult::Ack(_)) {
                            *acks += 1;
                        } else {
                            *ok_flag = false;
                        }
                    }
                } else {
                    *ok_flag = false;
                }
            };

        let mut active_addr = SSD1306_DEFAULT_ADDR;
        let mut found = false;
        for cand in [SSD1306_DEFAULT_ADDR, 0x3Du8] {
            let mut probe_ok = true;
            let mut probe_acks = 0u32;
            send_i2c(
                cand,
                0x00,
                SH1106_INIT_CMDS.to_vec(),
                &mut probe_ok,
                &mut probe_acks,
            );
            if probe_ok && probe_acks > 0 {
                active_addr = cand;
                found = true;
                break;
            }
        }

        let mut ok = found;
        let mut ack_txs = if found { 1 } else { 0 };
        if found {
            for page in 0..SH1106_PAGES {
                let page_cmds = Sh1106Frame::page_addr_cmds(page, SH1106_COL_OFFSET);
                send_i2c(active_addr, 0x00, page_cmds.to_vec(), &mut ok, &mut ack_txs);
                for chunk in frame.pages[page].chunks(32) {
                    send_i2c(active_addr, 0x40, chunk.to_vec(), &mut ok, &mut ack_txs);
                }
            }
        }
        SmokeResponse {
            name: "oled".into(),
            ok,
            summary: format!(
                "oled HELLO WORLD! PB{}/PB{} addr=0x{:02x} ack={ok} txs={ack_txs}",
                DABAO_I2C_SCL_PIN, DABAO_I2C_SDA_PIN, active_addr
            ),
            metrics: json!({
                "scl_pin": DABAO_I2C_SCL_PIN,
                "sda_pin": DABAO_I2C_SDA_PIN,
                "addr": format!("0x{active_addr:02x}"),
                "ack": ok,
                "ack_txs": ack_txs,
            }),
        }
    }
}

#[cfg(all(target_os = "xous", feature = "posture-probe"))]
mod hw_posture {
    use super::{hex_encode, SmokeResponse};
    use glass_proto::types::PostureV1;
    use keystore_api::{Opcode, OWC_MAGIC_GET, SERVER_NAME_KEYS};
    use num_traits::ToPrimitive;
    use serde_json::json;

    fn read_owc(conn: xous::CID, slot: usize) -> u32 {
        let res = xous::send_message(
            conn,
            xous::Message::new_blocking_scalar(
                Opcode::GetOneWayCounter.to_usize().unwrap(),
                slot,
                OWC_MAGIC_GET[0],
                OWC_MAGIC_GET[1],
                OWC_MAGIC_GET[2],
            ),
        );
        match res {
            Ok(xous::Result::Scalar5(_, _, val, _, _)) => val as u32,
            _ => 0,
        }
    }

    pub fn read_posture() -> SmokeResponse {
        let xns = xous_names::XousNames::new().unwrap();
        let conn = xns
            .request_connection_blocking(SERVER_NAME_KEYS)
            .expect("keystore");
        let posture = PostureV1 {
            version: 1,
            developer_mode: read_owc(conn, bao1x_api::DEVELOPER_MODE),
            oem_mode: read_owc(conn, bao1x_api::OEM_MODE),
            paranoid_mode: read_owc(conn, bao1x_api::PARANOID_MODE),
            paranoid_mode_dupe: read_owc(conn, bao1x_api::PARANOID_MODE_DUPE),
            possible_attacks: read_owc(conn, bao1x_api::POSSIBLE_ATTACKS),
            boot0_pubkey_fail: read_owc(conn, bao1x_api::BOOT0_PUBKEY_FAIL),
            boot1_pubkey_fail: read_owc(conn, bao1x_api::BOOT1_PUBKEY_FAIL),
            early_boot_count: read_owc(conn, bao1x_api::EARLY_BOOT_COUNT),
            anti_rollback: [
                read_owc(conn, bao1x_api::RESERVED0_ANTI_ROLLBACK),
                read_owc(conn, bao1x_api::RESERVED1_ANTI_ROLLBACK),
                read_owc(conn, bao1x_api::BOOT0_ANTI_ROLLBACK),
                read_owc(conn, bao1x_api::BOOT1_ANTI_ROLLBACK),
                read_owc(conn, bao1x_api::LOADER_ANTI_ROLLBACK),
                read_owc(conn, bao1x_api::KERNEL_ANTI_ROLLBACK),
                read_owc(conn, bao1x_api::APP_ANTI_ROLLBACK),
            ],
            revocations: [0; 12],
        };
        let brh = hex_encode(&posture.boot_report_hash());
        SmokeResponse {
            name: "posture".into(),
            ok: true,
            summary: posture.disclosure().to_string(),
            metrics: json!({
                "boot_report_hash": brh,
                "posture": posture,
            }),
        }
    }
}

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    #[cfg(target_os = "xous")]
    {
        let pid = xous::process::id();
        assert_eq!(pid, 8, "L14 smoke-runner must run as PID 8");
        log::info!("smoke-runner PID_GATE_OK pid={pid}");
    }
    let xns = xous_names::XousNames::new().unwrap();
    let sid = xns
        .register_name(SERVER_NAME_ORDERER, None)
        .expect("register smoke-runner server");

    let mut msg_opt = None;
    loop {
        xous::reply_and_receive_next(sid, &mut msg_opt).unwrap();
        let Some(msg) = msg_opt.as_mut() else {
            continue;
        };
        if let Some(mem) = msg.body.memory_message_mut() {
            let req_len = mem.offset.map(|n| n.get()).unwrap_or(0);
            let slice = unsafe { mem.buf.as_slice_mut::<u8>() };
            let out = if req_len <= slice.len() {
                dispatch_smoke_bytes(&slice[..req_len])
            } else {
                dispatch_smoke_bytes(&[])
            };
            let copy_len = out.len().min(slice.len());
            slice[..copy_len].copy_from_slice(&out[..copy_len]);
            mem.valid = std::num::NonZeroUsize::new(copy_len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smk1_conformance_and_posture_l14_contract() {
        let req = SmokeRequest {
            name: "conformance-ram".into(),
            seed: 0x474C_4153,
            steps: 12,
            iterations: 4,
        };
        let mut wire = Vec::from(&b"SMK1"[..]);
        ciborium::into_writer(&req, &mut wire).unwrap();
        let out = dispatch_smoke_bytes(&wire);
        let resp: SmokeResponse = ciborium::from_reader(out.as_slice()).unwrap();
        assert!(resp.ok);
        assert_eq!(resp.name, "conformance-ram");

        let preq = SmokeRequest {
            name: "posture".into(),
            seed: 1,
            steps: 1,
            iterations: 1,
        };
        let mut pwire = Vec::from(&b"SMK1"[..]);
        ciborium::into_writer(&preq, &mut pwire).unwrap();
        let pout = dispatch_smoke_bytes(&pwire);
        let presp: SmokeResponse = ciborium::from_reader(pout.as_slice()).unwrap();
        assert!(
            !presp.ok,
            "default L14 smoke-runner must disable posture-probe/keystore"
        );
    }
}
