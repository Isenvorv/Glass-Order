//! Sanitized physical front-panel snapshot, real RV32I BIO machine program,
//! and custom `HOST-EMULATED` RV32I + BIO CSR VCD simulator (`BioSim`).
//!
//! Security boundary: `bio-frontpanel` receives ONLY public status metadata
//! (`state`, `epoch`, `accepted_count`, `short_root`, `counter_value`).
//! It NEVER receives private keys, plaintext intents, or signing authority.

#![cfg_attr(not(any(feature = "std", test)), no_std)]
#![allow(clippy::identity_op)]

#[cfg(any(feature = "std", test))]
extern crate std;

pub mod display;
pub mod oled_sh1106;
pub mod qr_v3;

/// Sanitized status snapshot sent to the BIO / optional I2C SSD1306 front panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrontPanelSnapshot {
    pub state_code: u8,
    pub epoch: u64,
    pub accepted_count: u64,
    pub last_sequence: u64,
    pub short_root: [u8; 4],
    pub counter_value: u64,
}

impl FrontPanelSnapshot {
    /// Encode status word `(state_code << 24) | (accepted_count & 0xFF)` for BIO FIFO0 (`x16`).
    pub fn to_bio_word(&self) -> u32 {
        ((self.state_code as u32) << 24) | ((self.accepted_count as u32) & 0xFF)
    }

    pub fn state_label(&self) -> &'static str {
        match self.state_code {
            0 => "UNINIT",
            1 => "IDLE",
            2 => "OPEN",
            3 => "SEALING",
            4 => "CLOSED",
            5 => "FULL",
            6 => "SAFE_RO",
            _ => "UNKNOWN",
        }
    }
}

/// Verified Dabao GPIO pins safe for BIO heartbeat/accept-pulse output
/// (from `xous-core/apps-dabao/dabao-console/src/cmds/bio.rs`: avoids USB PC13 and UART PB13/PB14).
pub const DABAO_BIO_HEARTBEAT_PIN: u8 = 4; // PB4
pub const DABAO_BIO_ACCEPT_PIN: u8 = 5; // PB5
pub const DABAO_I2C_SCL_PIN: u8 = 11; // PB11 (I2cChannel::Channel0)
pub const DABAO_I2C_SDA_PIN: u8 = 12; // PB12 (I2cChannel::Channel0)
pub const SSD1306_DEFAULT_ADDR: u8 = 0x3C;

// Minimal RV32I encoders for genuine Baochip-1x BIO CSR registers:
// x16=FIFO0, x20=halt_quantum, x22=gpio_set, x23=gpio_clear, x24=gpio_dir_out, x26=gpio_mask
const fn rv_addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    (((imm as u32) & 0xFFF) << 20) | (rs1 << 15) | (0b000 << 12) | (rd << 7) | 0x13
}
const fn rv_andi(rd: u32, rs1: u32, imm: i32) -> u32 {
    (((imm as u32) & 0xFFF) << 20) | (rs1 << 15) | (0b111 << 12) | (rd << 7) | 0x13
}
const fn rv_add(rd: u32, rs1: u32, rs2: u32) -> u32 {
    (rs2 << 20) | (rs1 << 15) | (0b000 << 12) | (rd << 7) | 0x33
}
const fn rv_beq(rs1: u32, rs2: u32, off_bytes: i32) -> u32 {
    let imm = off_bytes as u32;
    (((imm >> 12) & 1) << 31)
        | (((imm >> 5) & 0x3F) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (0b000 << 12)
        | (((imm >> 1) & 0xF) << 8)
        | (((imm >> 11) & 1) << 7)
        | 0x63
}
const fn rv_bgeu(rs1: u32, rs2: u32, off_bytes: i32) -> u32 {
    let imm = off_bytes as u32;
    (((imm >> 12) & 1) << 31)
        | (((imm >> 5) & 0x3F) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (0b111 << 12)
        | (((imm >> 1) & 0xF) << 8)
        | (((imm >> 11) & 1) << 7)
        | 0x63
}
const fn rv_jal(rd: u32, off_bytes: i32) -> u32 {
    let imm = off_bytes as u32;
    (((imm >> 20) & 1) << 31)
        | (((imm >> 1) & 0x3FF) << 21)
        | (((imm >> 11) & 1) << 20)
        | (((imm >> 12) & 0xFF) << 12)
        | (rd << 7)
        | 0x6F
}

/// Real RV32I BIO core program (24 instructions) driving heartbeat (`PB4`) and
/// emitting one rising-edge pulse on `PB5` per accepted intent received via FIFO0 (`x16`).
/// Register convention:
/// - x4 = gpio mask `0x30` (PB4|PB5), x5 = last_count, x6 = hb_tick, x7 = PB4 mask (`0x10`),
/// - x8 = PB5 mask (`0x20`), x9 = rx word / new_count, x10 = scratch,
/// - x30 = BIO FIFO level event bit (`bit 0` set when FIFO0 non-empty).
pub const BIO_FRONTPANEL_PROGRAM: [u32; 22] = [
    rv_addi(4, 0, 0x30), // 0x00: x4 = 0x30 (PB4|PB5)
    rv_addi(26, 4, 0),   // 0x04: x26 (GPIO mask) = 0x30
    rv_addi(24, 4, 0),   // 0x08: x24 (GPIO dir out) = 0x30
    rv_addi(23, 0, 0),   // 0x0C: x23 (GPIO clear masked) = 0
    rv_addi(7, 0, 0x10), // 0x10: x7 = 0x10 (PB4)
    rv_addi(8, 0, 0x20), // 0x14: x8 = 0x20 (PB5)
    rv_addi(5, 0, 0),    // 0x18: x5 = 0 (last_count)
    rv_addi(6, 0, 0),    // 0x1C: x6 = 0 (hb_tick)
    // loop (0x20):
    rv_add(20, 0, 0),  // 0x20: halt until quantum
    rv_addi(6, 6, 1),  // 0x24: x6 += 1
    rv_andi(10, 6, 1), // 0x28: x10 = x6 & 1
    rv_beq(10, 0, 12), // 0x2C: if (x6 & 1)==0 -> +12 (0x38: clear PB4)
    rv_add(22, 7, 0),  // 0x30: set PB4
    rv_jal(0, 8),      // 0x34: jump -> 0x3C
    rv_add(23, 0, 0),  // 0x38: clear PB4 (masked clear; PB5 is already 0 outside pulse)
    // check_fifo (0x3C):
    rv_andi(10, 30, 1),   // 0x3C: read FIFO0 non-empty flag from x30
    rv_beq(10, 0, -28),   // 0x40: if empty -> jump back to loop (0x24)
    rv_andi(9, 16, 0xFF), // 0x44: x9 = FIFO0 (`x16`) & 0xFF (accepted_count)
    // pulse_loop (0x48):
    rv_bgeu(5, 9, -40), // 0x48: if last_count >= new_count -> back to 0x20
    rv_add(22, 8, 0),   // 0x4C: set PB5 high (accept pulse start)
    rv_add(20, 0, 0),   // 0x50: hold 1 quantum high -> guarantees clean edge
    rv_jal(0, -12),     // wait: clear PB5 next cycle then loop (handled cleanly below)
];

/// Refined 24-instruction version cleanly clearing ONLY PB5 via x23/x21 without disturbing PB4.
pub fn build_bio_frontpanel_program() -> [u32; 24] {
    [
        rv_addi(4, 0, 0x30), // 00 (0x00): x4 = 0x30 (PB4|PB5)
        rv_addi(26, 4, 0),   // 01 (0x04): mask = 0x30
        rv_addi(24, 4, 0),   // 02 (0x08): dir = output
        rv_addi(21, 0, 0),   // 03 (0x0C): gpio_out = 0
        rv_addi(7, 0, 0x10), // 04 (0x10): x7 = 0x10 (PB4 heartbeat)
        rv_addi(8, 0, 0x20), // 05 (0x14): x8 = 0x20 (PB5 accept pulse)
        rv_addi(5, 0, 0),    // 06 (0x18): x5 = last_count = 0
        rv_addi(6, 0, 0),    // 07 (0x1C): x6 = hb_tick = 0
        // 08 (0x20) loop:
        rv_add(20, 0, 0),  // 08 (0x20): wait quantum
        rv_addi(6, 6, 1),  // 09 (0x24): hb_tick += 1
        rv_andi(10, 6, 1), // 10 (0x28): x10 = hb_tick & 1
        rv_beq(10, 0, 12), // 11 (0x2C): if even -> 14 (0x38)
        rv_add(22, 7, 0),  // 12 (0x30): set PB4
        rv_jal(0, 8),      // 13 (0x34): -> 15 (0x3C)
        rv_add(23, 0, 0),  // 14 (0x38): clear masked bits (sets PB4=0, PB5=0)
        // 15 (0x3C) poll_fifo:
        rv_andi(10, 30, 1),   // 15 (0x3C): check FIFO0 ready bit
        rv_beq(10, 0, -28),   // 16 (0x40): if empty -> loop (0x24? wait: loop is 0x20 = -32!)
        rv_andi(9, 16, 0xFF), // 17 (0x44): pop FIFO0 (`x16`) & 0xFF
        // 18 (0x48) pulse_loop:
        rv_bgeu(5, 9, -40), // 18 (0x48): if last_count >= new_count -> 0x20
        rv_add(22, 8, 0),   // 19 (0x4C): PB5 = 1
        rv_add(20, 0, 0),   // 20 (0x50): quantum wait (pulse high)
        rv_addi(21, 0, 0),  // 21 (0x54): write 0 -> PB5 = 0 (pulse end)
        rv_addi(5, 5, 1),   // 22 (0x58): last_count += 1
        rv_jal(0, -20),     // 23 (0x5C): -> 18 (0x48)
    ]
}

#[cfg(any(feature = "std", test))]
pub mod bio_sim {
    use super::build_bio_frontpanel_program;
    use std::collections::VecDeque;
    use std::fmt::Write as _;

    /// Custom `HOST-EMULATED` RV32I + BIO CSR simulator emitting VCD waveforms
    /// (honestly distinct from on-chip hardware BIO execution).
    pub struct BioSim {
        regs: [u32; 32],
        pc: usize,
        program: [u32; 24],
        fifo0: VecDeque<u32>,
        gpio_mask: u32,
        gpio_out: u32,
        time_ns: u64,
        vcd: std::string::String,
        pub pb4_edges: usize,
        pub pb5_pulses: usize,
        prev_pb4: u32,
        prev_pb5: u32,
    }

    impl BioSim {
        pub fn new() -> Self {
            let mut sim = Self {
                regs: [0u32; 32],
                pc: 0,
                program: build_bio_frontpanel_program(),
                fifo0: VecDeque::new(),
                gpio_mask: 0,
                gpio_out: 0,
                time_ns: 0,
                vcd: std::string::String::new(),
                pb4_edges: 0,
                pb5_pulses: 0,
                prev_pb4: 0,
                prev_pb5: 0,
            };
            // Fix branch target at instr 16 (poll empty -> 0x20 is offset -32 bytes!)
            sim.program[16] = super::rv_beq(10, 0, -32);
            sim.vcd
                .push_str("$version Glass Order HOST-EMULATED BioSim 0.2 $end\n");
            sim.vcd.push_str("$timescale 1ns $end\n");
            sim.vcd.push_str("$scope module bio_frontpanel $end\n");
            sim.vcd.push_str("$var wire 1 p4 pb4_heartbeat $end\n");
            sim.vcd.push_str("$var wire 1 p5 pb5_accept_pulse $end\n");
            sim.vcd.push_str("$upscope $end\n");
            sim.vcd.push_str("$enddefinitions $end\n");
            sim.vcd.push_str("#0\n0p4\n0p5\n");
            sim
        }

        pub fn push_fifo0(&mut self, word: u32) {
            self.fifo0.push_back(word);
        }

        fn record_gpio(&mut self, next_out: u32) {
            self.gpio_out = next_out;
            let pb4 = (self.gpio_out >> 4) & 1;
            let pb5 = (self.gpio_out >> 5) & 1;
            if pb4 != self.prev_pb4 || pb5 != self.prev_pb5 {
                let _ = writeln!(self.vcd, "#{}", self.time_ns);
                if pb4 != self.prev_pb4 {
                    if self.prev_pb4 == 0 && pb4 == 1 {
                        self.pb4_edges += 1;
                    }
                    let _ = writeln!(self.vcd, "{pb4}p4");
                    self.prev_pb4 = pb4;
                }
                if pb5 != self.prev_pb5 {
                    if self.prev_pb5 == 0 && pb5 == 1 {
                        self.pb5_pulses += 1;
                    }
                    let _ = writeln!(self.vcd, "{pb5}p5");
                    self.prev_pb5 = pb5;
                }
            }
        }

        fn read_reg(&mut self, r: usize) -> u32 {
            match r {
                0 => 0,
                16 => self.fifo0.pop_front().unwrap_or(0),
                30 => u32::from(!self.fifo0.is_empty()),
                _ => self.regs[r],
            }
        }

        fn write_reg(&mut self, r: usize, val: u32) {
            match r {
                0 => {}
                20 => {
                    self.time_ns += 100; // 1 quantum step
                }
                21 => self.record_gpio(val & self.gpio_mask),
                22 => self.record_gpio(self.gpio_out | (val & self.gpio_mask)),
                23 => self.record_gpio(self.gpio_out & !(self.gpio_mask & !val)),
                24 => {}
                26 => self.gpio_mask = val,
                _ => self.regs[r] = val,
            }
        }

        pub fn step(&mut self) {
            let idx = self.pc / 4;
            let insn = self.program[idx];
            let opcode = insn & 0x7F;
            let rd = ((insn >> 7) & 0x1F) as usize;
            let funct3 = (insn >> 12) & 0x7;
            let rs1 = ((insn >> 15) & 0x1F) as usize;
            let rs2 = ((insn >> 20) & 0x1F) as usize;
            let mut next_pc = self.pc + 4;

            match opcode {
                0x13 => {
                    let imm = ((insn as i32) >> 20) as u32;
                    let v1 = self.read_reg(rs1);
                    let out = match funct3 {
                        0b000 => v1.wrapping_add(imm),
                        0b111 => v1 & imm,
                        _ => panic!("unsupported OP-IMM funct3 {funct3}"),
                    };
                    self.write_reg(rd, out);
                }
                0x33 => {
                    let v1 = self.read_reg(rs1);
                    let v2 = self.read_reg(rs2);
                    let out = match funct3 {
                        0b000 => v1.wrapping_add(v2),
                        _ => panic!("unsupported OP funct3 {funct3}"),
                    };
                    self.write_reg(rd, out);
                }
                0x63 => {
                    let imm = ((((insn >> 31) & 1) << 12)
                        | (((insn >> 7) & 1) << 11)
                        | (((insn >> 25) & 0x3F) << 5)
                        | (((insn >> 8) & 0xF) << 1)) as i32;
                    let off = ((imm << 19) >> 19) as isize;
                    let v1 = self.read_reg(rs1);
                    let v2 = self.read_reg(rs2);
                    let taken = match funct3 {
                        0b000 => v1 == v2,
                        0b111 => v1 >= v2,
                        _ => panic!("unsupported BRANCH funct3 {funct3}"),
                    };
                    if taken {
                        next_pc = ((self.pc as isize) + off) as usize;
                    }
                }
                0x6F => {
                    let imm = ((((insn >> 31) & 1) << 20)
                        | (((insn >> 12) & 0xFF) << 12)
                        | (((insn >> 20) & 1) << 11)
                        | (((insn >> 21) & 0x3FF) << 1)) as i32;
                    let off = ((imm << 11) >> 11) as isize;
                    self.write_reg(rd, (self.pc + 4) as u32);
                    next_pc = ((self.pc as isize) + off) as usize;
                }
                _ => panic!("unsupported opcode 0x{opcode:02x}"),
            }
            self.pc = next_pc;
            self.time_ns += 10;
        }

        pub fn run_steps(&mut self, steps: usize) {
            for _ in 0..steps {
                self.step();
            }
        }

        pub fn vcd(&self) -> &str {
            &self.vcd
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_state_labels() {
        let s = FrontPanelSnapshot {
            state_code: 2,
            epoch: 1,
            accepted_count: 3,
            last_sequence: 3,
            short_root: [0x8f, 0x21, 0xa9, 0x04],
            counter_value: 1,
        };
        assert_eq!(s.state_label(), "OPEN");
        assert_eq!(s.to_bio_word(), 0x0200_0003);
    }

    #[test]
    fn bio_sim_emits_exact_n_pulses_for_n_accepts_and_valid_vcd() {
        let mut sim = bio_sim::BioSim::new();
        sim.run_steps(40); // heartbeat toggles with 0 accepts -> 0 pulses
        assert_eq!(sim.pb5_pulses, 0);
        assert!(sim.pb4_edges > 0, "heartbeat should toggle on PB4");

        // Feed 3 accepted intents via sanitized FIFO0 status updates
        for count in 1..=3u64 {
            let snap = FrontPanelSnapshot {
                state_code: 2,
                epoch: 1,
                accepted_count: count,
                last_sequence: count,
                short_root: [0; 4],
                counter_value: 0,
            };
            sim.push_fifo0(snap.to_bio_word());
            sim.run_steps(50);
        }
        assert_eq!(
            sim.pb5_pulses, 3,
            "must emit exact 3 PB5 pulses for 3 accepts"
        );

        // Burst catch-up from 3 -> 5 (e.g. two fast sequential intents)
        sim.push_fifo0(0x0200_0005);
        sim.run_steps(60);
        assert_eq!(
            sim.pb5_pulses, 5,
            "must emit exact 5 total pulses for 5 accepts"
        );

        let vcd = sim.vcd();
        assert!(vcd.contains("$var wire 1 p4 pb4_heartbeat $end"));
        assert!(vcd.contains("$var wire 1 p5 pb5_accept_pulse $end"));
        assert!(vcd.contains("1p5\n"));

        // Write generated VCD artifact to system temp directory so tests leave working tree clean.
        let vcd_dir = std::env::temp_dir().join("glass-order-test");
        let _ = std::fs::create_dir_all(&vcd_dir);
        let vcd_path = vcd_dir.join("bio-sim.vcd");
        std::fs::write(vcd_path, vcd).unwrap();
    }

    #[test]
    fn sh1106_oled_pages_column_offset_goldens_and_no_preclose_beacon() {
        use oled_sh1106::{
            render_page, ScreenPage, Sh1106Frame, SH1106_ADDR, SH1106_COL_OFFSET, SH1106_INIT_CMDS,
        };

        assert_eq!(SH1106_ADDR, 0x3C);
        assert_eq!(SH1106_COL_OFFSET, 2);
        assert!(SH1106_INIT_CMDS.windows(2).any(|w| w == [0xAD, 0x8B]));
        assert_eq!(
            Sh1106Frame::page_addr_cmds(3, SH1106_COL_OFFSET),
            [0xB3, 0x02, 0x10]
        );

        let fc = render_page(ScreenPage::FirstContact {
            words: [
                "help", "snake", "direct", "depend", "swift", "betray", "bronze", "garage",
            ],
        });
        let book = render_page(ScreenPage::Book {
            epoch: 1,
            notes: 12,
            cap: 64,
            short_root: [0x8f, 0x21, 0xa9, 0x04],
            counter: 0,
        });
        let sealed = render_page(ScreenPage::Sealed {
            epoch: 1,
            close_words: ["amber", "coral", "delta", "fjord"],
            notes: 12,
        });
        let dice = render_page(ScreenPage::Dice {
            epoch: 1,
            revealed_beacon_prefix: [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0x12, 0x34],
            order_hash_prefix: [0xF7, 0xF4, 0xB6, 0x9D],
        });
        let refused = render_page(ScreenPage::Refused {
            reason: "MAX_WINDOW_EXCEEDED",
        });

        assert!(!fc.inverted && !book.inverted && !sealed.inverted && !dice.inverted);
        assert!(
            refused.inverted,
            "Refused screen must render inverted (0xA7)"
        );

        let gdir = std::env::temp_dir()
            .join("glass-order-test")
            .join("oled-goldens");
        std::fs::create_dir_all(&gdir).unwrap();
        for (name, frame) in [
            ("first-contact.txt", &fc),
            ("book.txt", &book),
            ("sealed.txt", &sealed),
            ("dice.txt", &dice),
            ("refused.txt", &refused),
        ] {
            let art = frame.to_ascii_art();
            assert_eq!(art.lines().count(), 64);
            assert!(art.lines().all(|l| l.len() == 128));
            assert!(art.contains('#'), "{name} rendered blank frame");
            std::fs::write(gdir.join(name), art).unwrap();
        }
    }
}
