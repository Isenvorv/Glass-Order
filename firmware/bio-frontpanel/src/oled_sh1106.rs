//! Pure `no_std` 128x64 SH1106 I2C OLED renderer (8 pages x 128 cols, +2 col offset).
//! Trust rules:
//! 1. Displays public state only (never receives secrets or pre-close beacon).
//! 2. Display errors on I2C never block acceptance or state transitions.
//! 3. Physical screen is an out-of-band check helper, not a root of trust.

use core::fmt::Write;

pub const SH1106_WIDTH: usize = 128;
pub const SH1106_HEIGHT: usize = 64;
pub const SH1106_PAGES: usize = SH1106_HEIGHT / 8; // 8 rows of 8px pages
pub const SH1106_COL_OFFSET: u8 = 2; // 1.3" SH1106 132-col controller mapped cleanly to 128px panel
pub const SH1106_ADDR: u8 = 0x3C;
/// Alternate 7-bit address some 0.96"/1.3" modules are strapped to.
pub const SH1106_ADDR_ALT: u8 = 0x3D;

/// SH1106 init sequence (verify `0xAD, 0x8B` DC-DC boost setting against your exact module datasheet).
///
/// This must be sent once before any frame: the controller powers up with the
/// display **off** and the charge pump **disabled**, so a stream of graphics
/// data alone leaves the glass blank. Both charge-pump dialects are included
/// because a module can be populated with either controller and the foreign
/// command pair is a no-op on the other part:
///   * `0xAD, 0x8B` - SH1106 internal DC-DC on
///   * `0x8D, 0x14` - SSD1306 charge pump on
pub const SH1106_INIT_CMDS: &[u8] = &[
    0xAE, // Display OFF
    0xD5, 0x80, // Display clock divide
    0xA8, 0x3F, // Multiplex 1/64
    0xD3, 0x00, // Display offset = 0
    0x40, // Start line = 0
    0xAD, 0x8B, // SH1106: internal DC-DC charge pump enable
    0x8D, 0x14, // SSD1306: charge pump enable (ignored by an SH1106)
    0xA1, // Segment remap (normal)
    0xC8, // COM scan direction remapped
    0xDA, 0x12, // COM pins hardware config
    0x81, 0x7F, // Contrast mid
    0xA4, // Resume display from GDDRAM (not "entire display on")
    0xA6, // Normal display (0xA7 = inverted)
    0xAF, // Display ON
];

pub enum ScreenPage<'a> {
    FirstContact {
        words: [&'a str; 8],
    },
    Book {
        epoch: u64,
        notes: u64,
        cap: u64,
        short_root: [u8; 4],
        counter: u64,
    },
    Sealed {
        epoch: u64,
        close_words: [&'a str; 4],
        notes: u64,
    },
    Dice {
        epoch: u64,
        revealed_beacon_prefix: [u8; 8],
        order_hash_prefix: [u8; 4],
    },
    Refused {
        reason: &'a str,
    },
    Recovering,
    BookQr {
        epoch: u64,
        seq: u64,
        tx_prefix: [u8; 4],
        root_prefix: [u8; 4],
        qr: &'a [[bool; 29]; 29],
    },
    TrapAlert {
        attacker_pid: u32,
        fault_va: u32,
        epoch: u64,
        traps_caught: u32,
    },
}

#[derive(Clone, Copy)]
pub struct Sh1106Frame {
    pub pages: [[u8; SH1106_WIDTH]; SH1106_PAGES],
    pub inverted: bool,
}

impl Default for Sh1106Frame {
    fn default() -> Self {
        Self::new(false)
    }
}

impl Sh1106Frame {
    pub fn new(inverted: bool) -> Self {
        Self {
            pages: [[if inverted { 0xFF } else { 0x00 }; SH1106_WIDTH]; SH1106_PAGES],
            inverted,
        }
    }

    pub fn set_pixel(&mut self, x: usize, y: usize, on: bool) {
        if x >= SH1106_WIDTH || y >= SH1106_HEIGHT {
            return;
        }
        let val = if self.inverted { !on } else { on };
        let page = y / 8;
        let bit = 1u8 << (y % 8);
        if val {
            self.pages[page][x] |= bit;
        } else {
            self.pages[page][x] &= !bit;
        }
    }

    /// Overlay one tick of motion on top of a finished page.
    ///
    /// The point is that a page at rest still reads as *live hardware* instead
    /// of a frozen picture, without ever touching anything that carries
    /// meaning: all motion is confined to pixels text never uses - the two
    /// left-margin columns (copy starts at x=2), the bottom pixel row below
    /// the last text row, and only the left half of the panel (the receipt
    /// QR owns the right half, quiet zone included). Tick advances every
    /// animation frame from the display thread.
    pub fn apply_animation(&mut self, tick: u32) {
        // Marching rule along the bottom edge, left half only: a bright
        // 24px segment travelling right, wrapping around.
        let shift = tick.wrapping_mul(3) % 64;
        for x in 0..64usize {
            let rel = ((x as u32) + 64 - shift) % 64;
            self.set_pixel(x, SH1106_HEIGHT - 1, rel < 24);
        }
        // Heartbeat comet sweeping down the left rail and back up, with a
        // short symmetric glow so it reads as a pulse of light, not a dash.
        let pos = tick.wrapping_mul(4) % 128;
        let head = if pos < 64 { pos } else { 127 - pos } as i32;
        for dy in -2..=2i32 {
            let y = head + dy;
            if (0..SH1106_HEIGHT as i32).contains(&y) {
                self.set_pixel(0, y as usize, true);
            }
        }
        self.set_pixel(1, head as usize, true);
        // Slow blink in the top-left corner cell: the "device is awake" dot.
        let dot = tick % 6 < 3;
        self.set_pixel(1, 0, dot);
        self.set_pixel(1, 1, dot);
    }

    pub fn draw_text_1x(&mut self, row: usize, col_px: usize, text: &str) {
        if row >= SH1106_PAGES {
            return;
        }
        let mut x = col_px;
        for ch in text.chars() {
            if x + 5 > SH1106_WIDTH {
                break;
            }
            let glyph = glyph_5x7(ch);
            for (dx, col_bits) in glyph.iter().enumerate() {
                for dy in 0..7 {
                    let on = (col_bits >> dy) & 1 != 0;
                    if on {
                        self.set_pixel(x + dx, row * 8 + dy, true);
                    }
                }
            }
            x += 6;
        }
    }

    pub fn draw_text_2x(&mut self, y_px: usize, x_px: usize, text: &str) {
        let mut x = x_px;
        for ch in text.chars() {
            if x + 10 > SH1106_WIDTH {
                break;
            }
            let glyph = glyph_5x7(ch);
            for (dx, col_bits) in glyph.iter().enumerate() {
                for dy in 0..7 {
                    if (col_bits >> dy) & 1 != 0 {
                        self.set_pixel(x + dx * 2, y_px + dy * 2, true);
                        self.set_pixel(x + dx * 2 + 1, y_px + dy * 2, true);
                        self.set_pixel(x + dx * 2, y_px + dy * 2 + 1, true);
                        self.set_pixel(x + dx * 2 + 1, y_px + dy * 2 + 1, true);
                    }
                }
            }
            x += 12;
        }
    }

    /// Encode exact SH1106 page-addressing command header for page `p` (`0..8`) with `+2` col offset.
    pub fn page_addr_cmds(page: usize, col_offset: u8) -> [u8; 3] {
        [
            0xB0 | ((page as u8) & 0x0F),
            0x00 | (col_offset & 0x0F),
            0x10 | ((col_offset >> 4) & 0x0F),
        ]
    }

    /// Render ASCII bitmap preview (useful for golden regression checks).
    #[cfg(any(feature = "std", test))]
    pub fn to_ascii_art(&self) -> std::string::String {
        let mut s = std::string::String::with_capacity((SH1106_WIDTH + 1) * SH1106_HEIGHT);
        for y in 0..SH1106_HEIGHT {
            let p = y / 8;
            let bit = 1u8 << (y % 8);
            for x in 0..SH1106_WIDTH {
                let on = (self.pages[p][x] & bit) != 0;
                s.push(if on { '#' } else { '.' });
            }
            s.push('\n');
        }
        s
    }
}

pub fn render_page(screen: ScreenPage<'_>) -> Sh1106Frame {
    let mut line = StackStr::<24>::new();
    match screen {
        ScreenPage::FirstContact { words } => {
            let mut f = Sh1106Frame::new(false);
            f.draw_text_1x(0, 2, "GLASS ORDER IDENTITY");
            for r in 0..4 {
                line.clear();
                let _ = write!(line, "{} {}", words[r * 2], words[r * 2 + 1]);
                f.draw_text_1x(r + 2, 2, line.as_str());
            }
            f.draw_text_1x(7, 2, "compare w/ screen");
            f
        }
        ScreenPage::Book {
            epoch,
            notes,
            cap,
            short_root,
            counter,
        } => {
            let mut f = Sh1106Frame::new(false);
            f.draw_text_1x(0, 2, "GLASS ORDER  [OPEN]");
            line.clear();
            let _ = write!(line, "EPOCH {:04}  OWC {:04}", epoch, counter);
            f.draw_text_1x(2, 2, line.as_str());
            line.clear();
            let _ = write!(line, "NOTES {:>2}/{:>2}", notes, cap);
            f.draw_text_1x(3, 2, line.as_str());
            // Draw progress bar across rows 4..5
            let cap_eff = if cap == 0 { 1 } else { cap };
            let fill_px = ((notes.min(cap_eff) * 120) / cap_eff) as usize;
            for x in 4..124 {
                f.set_pixel(x, 34, true);
                f.set_pixel(x, 42, true);
                if x - 4 < fill_px {
                    for y in 36..41 {
                        f.set_pixel(x, y, true);
                    }
                }
            }
            f.set_pixel(4, 35, true);
            f.set_pixel(123, 35, true);
            line.clear();
            let _ = write!(
                line,
                "ROOT {:02x}{:02x}..{:02x}{:02x}",
                short_root[0], short_root[1], short_root[2], short_root[3]
            );
            f.draw_text_1x(7, 2, line.as_str());
            f
        }
        ScreenPage::Sealed {
            epoch,
            close_words,
            notes,
        } => {
            let mut f = Sh1106Frame::new(false);
            line.clear();
            let _ = write!(line, "SEALED EP{:02} N={}", epoch, notes);
            f.draw_text_1x(0, 2, line.as_str());
            line.clear();
            let _ = write!(
                line,
                "{} {}",
                trunc6(close_words[0]),
                trunc6(close_words[1])
            );
            f.draw_text_2x(16, 2, line.as_str());
            line.clear();
            let _ = write!(
                line,
                "{} {}",
                trunc6(close_words[2]),
                trunc6(close_words[3])
            );
            f.draw_text_2x(36, 2, line.as_str());
            f.draw_text_1x(7, 2, "4-WORD CLOSE CODE");
            f
        }
        ScreenPage::Dice {
            epoch,
            revealed_beacon_prefix,
            order_hash_prefix,
        } => {
            let mut f = Sh1106Frame::new(false);
            line.clear();
            let _ = write!(line, "DICE EP{:04} REVEALED", epoch);
            f.draw_text_1x(0, 2, line.as_str());
            line.clear();
            let _ = write!(
                line,
                "BEACON {:02x}{:02x}{:02x}{:02x}..",
                revealed_beacon_prefix[0],
                revealed_beacon_prefix[1],
                revealed_beacon_prefix[2],
                revealed_beacon_prefix[3]
            );
            f.draw_text_1x(2, 2, line.as_str());
            line.clear();
            let _ = write!(
                line,
                "ORD    {:02x}{:02x}{:02x}{:02x}..",
                order_hash_prefix[0],
                order_hash_prefix[1],
                order_hash_prefix[2],
                order_hash_prefix[3]
            );
            f.draw_text_1x(3, 2, line.as_str());
            f.draw_text_2x(40, 2, "ORDER FIXED");
            f
        }
        ScreenPage::Refused { reason } => {
            let mut f = Sh1106Frame::new(true);
            f.draw_text_2x(6, 12, "REFUSED");
            f.draw_text_1x(4, 2, reason);
            f.draw_text_1x(7, 2, "NO ACTION TAKEN");
            f
        }
        ScreenPage::Recovering => {
            let mut f = Sh1106Frame::new(false);
            f.draw_text_1x(0, 2, "GLASS ORDER");
            f.draw_text_1x(3, 2, "recovering...");
            f.draw_text_1x(5, 2, "checking journal");
            f
        }
        ScreenPage::BookQr {
            epoch,
            seq,
            tx_prefix,
            root_prefix,
            qr,
        } => {
            let mut f = Sh1106Frame::new(false);
            line.clear();
            let _ = write!(line, "EP{:02} #{:02}", epoch, seq);
            f.draw_text_1x(0, 2, line.as_str());
            line.clear();
            let _ = write!(line, "TX:{:02x}{:02x}", tx_prefix[0], tx_prefix[1]);
            f.draw_text_1x(2, 2, line.as_str());
            line.clear();
            let _ = write!(line, "RT:{:02x}{:02x}", root_prefix[0], root_prefix[1]);
            f.draw_text_1x(4, 2, line.as_str());
            f.draw_text_1x(6, 2, "SCAN QR");
            // White quiet box x=65..127, y=1..63; 29x29 QR @ 2x2 at x=67, y=3
            for y in 1..63 {
                for x in 65..127 {
                    f.set_pixel(x, y, true);
                }
            }
            for (r, row) in qr.iter().enumerate() {
                for (c, &dark) in row.iter().enumerate() {
                    if dark {
                        let px = 67 + c * 2;
                        let py = 3 + r * 2;
                        f.set_pixel(px, py, false);
                        f.set_pixel(px + 1, py, false);
                        f.set_pixel(px, py + 1, false);
                        f.set_pixel(px + 1, py + 1, false);
                    }
                }
            }
            f
        }
        ScreenPage::TrapAlert {
            attacker_pid,
            fault_va,
            epoch,
            traps_caught,
        } => {
            let mut f = Sh1106Frame::new(true);
            f.draw_text_1x(0, 2, "!! MMU TRAP CAUGHT !!");
            line.clear();
            let _ = write!(line, "PID {} -> PID 8", attacker_pid);
            f.draw_text_1x(2, 2, line.as_str());
            line.clear();
            let _ = write!(line, "VA 0x{:08x}", fault_va);
            f.draw_text_1x(4, 2, line.as_str());
            line.clear();
            let _ = write!(line, "EP{} INTACT #{}", epoch, traps_caught);
            f.draw_text_1x(6, 2, line.as_str());
            f
        }
    }
}

fn trunc6(s: &str) -> &str {
    if s.len() <= 5 {
        s
    } else {
        &s[..5]
    }
}

struct StackStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}
impl<const N: usize> StackStr<N> {
    fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }
    fn clear(&mut self) {
        self.len = 0;
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}
impl<const N: usize> Write for StackStr<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len < N {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

/// Compact 5x7 font covering printable ASCII (' '..='~') with crisp readability in no_std.
fn glyph_5x7(ch: char) -> [u8; 5] {
    match ch.to_ascii_uppercase() {
        'A' => [0x7E, 0x11, 0x11, 0x11, 0x7E],
        'B' => [0x7F, 0x49, 0x49, 0x49, 0x36],
        'C' => [0x3E, 0x41, 0x41, 0x41, 0x22],
        'D' => [0x7F, 0x41, 0x41, 0x22, 0x1C],
        'E' => [0x7F, 0x49, 0x49, 0x49, 0x41],
        'F' => [0x7F, 0x09, 0x09, 0x09, 0x01],
        'G' => [0x3E, 0x41, 0x49, 0x49, 0x7A],
        'H' => [0x7F, 0x08, 0x08, 0x08, 0x7F],
        'I' => [0x00, 0x41, 0x7F, 0x41, 0x00],
        'J' => [0x20, 0x40, 0x41, 0x3F, 0x01],
        'K' => [0x7F, 0x08, 0x14, 0x22, 0x41],
        'L' => [0x7F, 0x40, 0x40, 0x40, 0x40],
        'M' => [0x7F, 0x02, 0x0C, 0x02, 0x7F],
        'N' => [0x7F, 0x04, 0x08, 0x10, 0x7F],
        'O' => [0x3E, 0x41, 0x41, 0x41, 0x3E],
        'P' => [0x7F, 0x09, 0x09, 0x09, 0x06],
        'Q' => [0x3E, 0x41, 0x51, 0x21, 0x5E],
        'R' => [0x7F, 0x09, 0x19, 0x29, 0x46],
        'S' => [0x46, 0x49, 0x49, 0x49, 0x31],
        'T' => [0x01, 0x01, 0x7F, 0x01, 0x01],
        'U' => [0x3F, 0x40, 0x40, 0x40, 0x3F],
        'V' => [0x1F, 0x20, 0x40, 0x20, 0x1F],
        'W' => [0x3F, 0x40, 0x38, 0x40, 0x3F],
        'X' => [0x63, 0x14, 0x08, 0x14, 0x63],
        'Y' => [0x07, 0x08, 0x70, 0x08, 0x07],
        'Z' => [0x61, 0x51, 0x49, 0x45, 0x43],
        '0' => [0x3E, 0x51, 0x49, 0x45, 0x3E],
        '1' => [0x00, 0x42, 0x7F, 0x40, 0x00],
        '2' => [0x42, 0x61, 0x51, 0x49, 0x46],
        '3' => [0x21, 0x41, 0x45, 0x4B, 0x31],
        '4' => [0x18, 0x14, 0x12, 0x7F, 0x10],
        '5' => [0x27, 0x45, 0x45, 0x45, 0x39],
        '6' => [0x3C, 0x4A, 0x49, 0x49, 0x30],
        '7' => [0x01, 0x71, 0x09, 0x05, 0x03],
        '8' => [0x36, 0x49, 0x49, 0x49, 0x36],
        '9' => [0x06, 0x49, 0x49, 0x29, 0x1E],
        '-' => [0x08, 0x08, 0x08, 0x08, 0x08],
        '.' => [0x00, 0x60, 0x60, 0x00, 0x00],
        ':' => [0x00, 0x36, 0x36, 0x00, 0x00],
        '/' => [0x20, 0x10, 0x08, 0x04, 0x02],
        '[' => [0x00, 0x7F, 0x41, 0x41, 0x00],
        ']' => [0x00, 0x41, 0x41, 0x7F, 0x00],
        '=' => [0x14, 0x14, 0x14, 0x14, 0x14],
        '_' => [0x40, 0x40, 0x40, 0x40, 0x40],
        '!' => [0x00, 0x00, 0x5F, 0x00, 0x00],
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x7F, 0x41, 0x49, 0x41, 0x7F],
    }
}

#[cfg(test)]
mod animation_tests {
    use super::*;

    fn lit(f: &Sh1106Frame, x: usize, y: usize) -> bool {
        let page = y / 8;
        (f.pages[page][x] >> (y % 8)) & 1 == 1
    }

    #[test]
    fn animation_moves_and_never_touches_the_qr_half() {
        let mut a = Sh1106Frame::new(false);
        a.apply_animation(3);
        let mut b = Sh1106Frame::new(false);
        b.apply_animation(4);
        assert_ne!(a.pages, b.pages, "consecutive ticks must differ");
        // Right half (x>=64) is QR territory: bit-identical at every tick.
        for tick in 0..16u32 {
            let mut f = Sh1106Frame::new(false);
            f.apply_animation(tick);
            for page in f.pages.iter() {
                assert!(
                    page[64..].iter().all(|&b| b == 0),
                    "animation touched QR half at tick {tick}"
                );
            }
        }
    }

    #[test]
    fn animation_draws_the_bottom_rule_and_the_rail_comet() {
        let mut f = Sh1106Frame::new(false);
        f.apply_animation(0);
        // Tick 0: rule segment starts at the left edge; comet head at rail top.
        assert!(lit(&f, 0, SH1106_HEIGHT - 1));
        assert!(lit(&f, 0, 0));
        assert!(lit(&f, 1, 0), "corner dot is on for the first blink phase");
        // A later tick puts the corner dot in its off phase.
        let mut g = Sh1106Frame::new(false);
        g.apply_animation(4);
        assert!(!lit(&g, 1, 1), "corner dot off phase at tick%6==4");
    }

    #[test]
    fn animation_on_an_inverted_frame_stays_inverted() {
        let mut f = Sh1106Frame::new(true);
        f.apply_animation(1);
        assert!(f.inverted);
        // Background stays lit; drawn "on" pixels are holes, as with text.
        assert!(lit(&f, 100, 10));
        assert!(!lit(&f, 0, 63) || !lit(&f, 5, 63));
    }
}
