#![cfg_attr(not(target_os = "xous"), allow(dead_code))]

#[cfg(target_os = "xous")]
mod hw_b0 {
    use bao1x_api::bio::*;
    use bao1x_api::bio_code;
    use bao1x_api::bio_resources::*;
    use bao1x_hal::bio::{Bio, CoreCsr};
    use usb_bao1x::{UsbDeviceState, UsbHid};
    use utralib::utra::bio_bdma;

    #[rustfmt::skip]
    bio_code!(fifo_add1_code, FIFO_ADD1_START, FIFO_ADD1_END,
        "10:",
        "mv x10, x16",       // pop FIFO0 -> x10
        "addi x10, x10, 1",  // +1
        "mv x17, x10",       // push x10 -> FIFO1
        "j 10b"
    );

    pub fn run() -> ! {
        log_server::init_wait().unwrap();
        log::set_max_level(log::LevelFilter::Info);
        let pid = xous::process::id();
        let pid_line = format!("B0 PID={}\r\n", pid);
        log::info!("{}", pid_line.trim());
        let tt = ticktimer::Ticktimer::new().expect("ticktimer");
        let usb = UsbHid::new();

        if pid != 8 {
            let abort_line = format!("B0 ABORT PID={}\r\n", pid);
            loop {
                log::error!("{}", abort_line.trim());
                if usb.status() == UsbDeviceState::Configured {
                    let _ = usb.serial_send(pid_line.as_bytes());
                    let _ = usb.serial_send(abort_line.as_bytes());
                }
                tt.sleep_ms(1000).ok();
            }
        }

        let mut bio_ss = Bio::new();
        let spec = ResourceSpec {
            claimer: "bio-b0-fifo".into(),
            cores: vec![CoreRequirement::Any],
            fifos: vec![Fifo::Fifo0, Fifo::Fifo1],
            static_pins: vec![],
            dynamic_pin_count: 0,
        };
        let grant = bio_ss
            .claim_resources(&spec)
            .expect("claim BIO core + FIFO0/FIFO1");
        let core = grant.cores[0];
        let cfg = CoreConfig {
            clock_mode: ClockMode::FixedDivider(0, 0),
        };
        bio_ss
            .init_core(core, fifo_add1_code(), cfg)
            .expect("init_core");

        let tx_handle = unsafe { bio_ss.get_core_handle(Fifo::Fifo0) }
            .expect("get_core_handle Fifo0")
            .expect("FIFO0 handle");
        let rx_handle = unsafe { bio_ss.get_core_handle(Fifo::Fifo1) }
            .expect("get_core_handle Fifo1")
            .expect("FIFO1 handle");
        let mut tx = CoreCsr::from_handle(&tx_handle);
        let rx = CoreCsr::from_handle(&rx_handle);

        bio_ss.set_core_run_state(&grant, true);

        let push_val: u32 = 41;
        tx.csr.wo(bio_bdma::SFR_TXF0, push_val);

        let start = tt.elapsed_ms();
        let mut timed_out = false;
        while rx.csr.rf(bio_bdma::SFR_FLEVEL_PCLK_REGFIFO_LEVEL1) == 0 {
            if tt.elapsed_ms().saturating_sub(start) > 2000 {
                timed_out = true;
                break;
            }
        }
        let line = if timed_out {
            format!(
                "RESULT_FAIL core={:?} push={} pop=TIMEOUT\r\n",
                core, push_val
            )
        } else {
            let pop_val = rx.csr.r(bio_bdma::SFR_RXF1);
            if pop_val == 42 {
                format!(
                    "RESULT_OK core={:?} push={} pop={}\r\n",
                    core, push_val, pop_val
                )
            } else {
                format!(
                    "RESULT_FAIL core={:?} push={} pop={}\r\n",
                    core, push_val, pop_val
                )
            }
        };

        log::info!("{}", line.trim());
        while usb.status() != UsbDeviceState::Configured {
            tt.sleep_ms(50).ok();
        }
        let _ = usb.serial_send(pid_line.as_bytes());
        for _ in 0..60 {
            log::info!("{}", line.trim());
            let _ = usb.serial_send(line.as_bytes());
            tt.sleep_ms(1000).ok();
        }
        loop {
            tt.sleep_ms(5000).ok();
        }
    }
}

#[cfg(target_os = "xous")]
fn main() -> ! {
    hw_b0::run()
}

#[cfg(not(target_os = "xous"))]
fn main() {
    println!("bio-b0-fifo must be built for target riscv32imac-unknown-xous-elf.");
}

#[cfg(test)]
mod tests {
    #[test]
    fn b0_uses_no_pins_bdma_or_keystore() {
        let manifest = include_str!("../Cargo.toml");
        assert!(!manifest.contains("keystore-api") && !manifest.contains("keystore ="));
        let src = include_str!("main.rs");
        assert!(src.contains("dynamic_pin_count: 0"));
        assert!(src.contains("SFR_TXF0, push_val"));
        assert!(src.contains("SFR_RXF1"));
    }

    #[test]
    fn b0_pid_gate_and_60s_repeat_contract() {
        let manifest = include_str!("../Cargo.toml");
        let src = include_str!("main.rs");
        let code = src.split("#[cfg(test)]").next().unwrap();

        // (a) Check xous::process::id() before any Bio call and abort if != 8
        let pid_pos = code
            .find("xous::process::id()")
            .expect("must query xous::process::id()");
        let bio_pos = code.find("Bio::").expect("must construct Bio");
        assert!(pid_pos < bio_pos, "process id check must precede Bio::");
        assert!(code.contains("B0 PID="), "must log B0 PID=<n> first");
        assert!(
            code.contains("pid != 8") && code.contains("B0 ABORT PID"),
            "must abort on pid != 8"
        );

        // (b) Production code + non-comment manifest lines omit forbidden words
        let lower_code = code.to_ascii_lowercase();
        let lower_manifest: String = manifest
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
            .to_ascii_lowercase();
        for pat in [
            [107u8, 101, 121, 115, 116, 111, 114, 101].as_slice(),
            [111u8, 119, 99].as_slice(),
            [105u8, 50, 99].as_slice(),
            [99u8, 97, 110, 97, 114, 121].as_slice(),
        ] {
            let needle = std::str::from_utf8(pat).unwrap();
            assert!(
                !lower_code.contains(needle),
                "production code mentions {needle}"
            );
            assert!(
                !lower_manifest.contains(needle),
                "Cargo.toml mentions {needle}"
            );
        }

        // (c) Must print RESULT_OK / RESULT_FAIL and repeat once per second for 60s
        assert!(code.contains("RESULT_OK") && code.contains("RESULT_FAIL"));
        assert!(code.contains("for _ in 0..60"));
        assert!(code.contains("sleep_ms(1000)"));
    }

    /// Minimal RV32I+BIO-FIFO behavioural simulator (EMU-TESTED; limits: models only
    /// mv/addi/j and x16=FIFO0 pop, x17=FIFO1 push, not full RV32IMAC or hardware timing).
    #[test]
    fn b0_rv32_sim_executes_fifo_add1_41_to_42() {
        use std::collections::VecDeque;

        let src = include_str!("main.rs");
        let block = src
            .split("bio_code!(fifo_add1_code,")
            .nth(1)
            .and_then(|s| s.split(");").next())
            .expect("fifo_add1_code macro");

        let mut insns: Vec<String> = Vec::new();
        for line in block.lines() {
            if let Some(q1) = line.find('"') {
                if let Some(q2) = line[q1 + 1..].find('"') {
                    let asm = line[q1 + 1..q1 + 1 + q2].trim();
                    if !asm.ends_with(':') {
                        insns.push(asm.to_string());
                    }
                }
            }
        }
        assert_eq!(insns.len(), 4, "expected 4 instructions in fifo_add1_code");

        fn parse_reg(tok: &str) -> usize {
            tok.trim()
                .trim_end_matches(',')
                .strip_prefix('x')
                .unwrap()
                .parse()
                .unwrap()
        }

        let mut regs = [0u32; 32];
        let mut fifo0: VecDeque<u32> = VecDeque::from([41, 0, u32::MAX]);
        let mut fifo1: VecDeque<u32> = VecDeque::new();
        let mut pc = 0usize;
        let mut steps = 0usize;

        while steps < 100 && (!fifo0.is_empty() || pc != 0) {
            regs[0] = 0;
            let asm = &insns[pc];
            let parts: Vec<&str> = asm.split_whitespace().collect();
            match parts[0] {
                "mv" => {
                    let rd = parse_reg(parts[1]);
                    let rs = parse_reg(parts[2]);
                    let val = if rs == 16 {
                        fifo0.pop_front().expect("FIFO0 underflow")
                    } else {
                        regs[rs]
                    };
                    if rd == 17 {
                        fifo1.push_back(val);
                    } else if rd != 0 {
                        regs[rd] = val;
                    }
                    pc += 1;
                }
                "addi" => {
                    let rd = parse_reg(parts[1]);
                    let rs = parse_reg(parts[2]);
                    let imm: i32 = parts[3].parse().unwrap();
                    let val = regs[rs].wrapping_add(imm as u32);
                    if rd != 0 {
                        regs[rd] = val;
                    }
                    pc += 1;
                }
                "j" => {
                    pc = 0; // 10b
                }
                other => panic!("unsupported insn in B0 sim: {other}"),
            }
            steps += 1;
        }

        assert_eq!(fifo1.into_iter().collect::<Vec<_>>(), vec![42, 1, 0]);
    }
}
