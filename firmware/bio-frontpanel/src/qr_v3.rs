//! Minimal `no_std` QR Code Version 3-L (`29x29` modules) Alphanumeric encoder.
//! Capacity: up to 77 Alphanumeric chars (`0-9 A-Z $ % * + - . / : space`).
//! Used to render `GO1C:<epoch>:<seq>:<tx12>:<root12>` at 2x2 px (`58x58`) on the 128x64 OLED.
//!
//! Conformance (ISO/IEC 18004, Version 3-L, alphanumeric mode):
//! - Format information is BCH(15,5) encoded over the EC level + mask and written to
//!   both the main and the side copy at the standard module coordinates, MSB first.
//! - All eight mask patterns are supported (`encode_v3_alnum_with_mask`), and
//!   `encode_v3_alnum` selects the mask with the lowest ISO penalty score (rules 1-4),
//!   ties broken by lowest mask index.
//! - The data/EC codewords, bit placement, masked modules, function patterns and the
//!   resulting bitmap are cross-checked against the `qrcode` crate in the tests below.

pub const QR_V3_SIZE: usize = 29;
const V3_DATA_CW: usize = 55;
const V3_EC_CW: usize = 15;
const V3_TOTAL_CW: usize = V3_DATA_CW + V3_EC_CW;

fn alnum_val(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'A'..=b'Z' => Some((b - b'A' + 10) as u16),
        b' ' => Some(36),
        b'$' => Some(37),
        b'%' => Some(38),
        b'*' => Some(39),
        b'+' => Some(40),
        b'-' => Some(41),
        b'.' => Some(42),
        b'/' => Some(43),
        b':' => Some(44),
        _ => None,
    }
}

struct BitBuf {
    bytes: [u8; V3_DATA_CW],
    bit_len: usize,
}

impl BitBuf {
    fn new() -> Self {
        Self {
            bytes: [0u8; V3_DATA_CW],
            bit_len: 0,
        }
    }

    fn push_bits(&mut self, val: u16, count: usize) -> bool {
        if self.bit_len + count > V3_DATA_CW * 8 {
            return false;
        }
        for i in (0..count).rev() {
            let bit = ((val >> i) & 1) as u8;
            let idx = self.bit_len >> 3;
            let shift = 7 - (self.bit_len & 7);
            self.bytes[idx] |= bit << shift;
            self.bit_len += 1;
        }
        true
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D; // x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
        }
        b >>= 1;
    }
    res
}

/// Generator polynomial for 15 Reed-Solomon EC codewords over GF(256):
/// prod_{i=0..14} (x - alpha^i), stored as coefficients [c_14 .. c_0] (x^15 term implicit = 1).
fn rs_gen_poly_15() -> [u8; V3_EC_CW] {
    let mut poly = [0u8; V3_EC_CW + 1];
    poly[0] = 1;
    let mut deg = 0usize;
    let mut alpha_i = 1u8;
    for _ in 0..V3_EC_CW {
        for j in (0..=deg).rev() {
            poly[j + 1] ^= gf_mul(poly[j], alpha_i);
        }
        deg += 1;
        alpha_i = gf_mul(alpha_i, 2);
    }
    let mut out = [0u8; V3_EC_CW];
    out.copy_from_slice(&poly[1..=V3_EC_CW]);
    out
}

fn rs_ec_15(data: &[u8; V3_DATA_CW]) -> [u8; V3_EC_CW] {
    let gen = rs_gen_poly_15();
    let mut rem = [0u8; V3_EC_CW];
    for &d in data.iter() {
        let factor = d ^ rem[0];
        for i in 0..V3_EC_CW - 1 {
            rem[i] = rem[i + 1];
        }
        rem[V3_EC_CW - 1] = 0;
        for i in 0..V3_EC_CW {
            rem[i] ^= gf_mul(gen[i], factor);
        }
    }
    rem
}

/// 15-bit format information for error-correction level `L` (`0b01`) and `mask` (`0..=7`).
///
/// ISO/IEC 18004: BCH(15,5) over `(ec_bits << 3) | mask` with generator `0x537`,
/// then XOR with the format mask `0x5412`. For `(L, 0)` this is `0x77C4`.
pub const fn format_info_l(mask: u8) -> u16 {
    let data: u16 = (0b01u16 << 3) | (mask as u16 & 0b111);
    let g: u16 = 0b101_0011_0111; // 0x537
    let mut d: u16 = data << 10;
    let mut i = 14i32;
    while i >= 10 {
        if (d & (1 << i)) != 0 {
            d ^= g << (i - 10);
        }
        i -= 1;
    }
    ((data << 10) | (d & 0b11_1111_1111)) ^ 0b101_0100_0001_0010
}

/// Build the function patterns (finders, separators, timing, alignment, dark module)
/// and the reserved map for Version 3.
fn function_patterns() -> ([[bool; QR_V3_SIZE]; QR_V3_SIZE], [[bool; QR_V3_SIZE]; QR_V3_SIZE]) {
    let mut m = [[false; QR_V3_SIZE]; QR_V3_SIZE];
    let mut reserved = [[false; QR_V3_SIZE]; QR_V3_SIZE];

    for &(r0, c0) in &[
        (0usize, 0usize),
        (0, QR_V3_SIZE - 7),
        (QR_V3_SIZE - 7, 0),
    ] {
        for r in 0..7 {
            for c in 0..7 {
                let dark = r == 0
                    || r == 6
                    || c == 0
                    || c == 6
                    || (2..=4).contains(&r) && (2..=4).contains(&c);
                m[r0 + r][c0 + c] = dark;
                reserved[r0 + r][c0 + c] = true;
            }
        }
    }

    // Separators (8 wide on the two inner edges of each finder).
    for k in 0..8 {
        reserved[7][k] = true;
        reserved[k][7] = true;
        reserved[7][QR_V3_SIZE - 1 - k] = true;
        reserved[k][QR_V3_SIZE - 8] = true;
        reserved[QR_V3_SIZE - 8][k] = true;
        reserved[QR_V3_SIZE - 1 - k][7] = true;
    }

    // Timing patterns on row/column 6.
    for k in 8..QR_V3_SIZE - 8 {
        let dark = (k % 2) == 0;
        m[6][k] = dark;
        m[k][6] = dark;
        reserved[6][k] = true;
        reserved[k][6] = true;
    }

    // Alignment pattern centred at (22, 22) for Version 3.
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let r = (22isize + dr) as usize;
            let c = (22isize + dc) as usize;
            m[r][c] = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
            reserved[r][c] = true;
        }
    }

    // Dark module and the two format-information areas.
    m[QR_V3_SIZE - 8][8] = true;
    reserved[QR_V3_SIZE - 8][8] = true;
    for k in 0..9 {
        reserved[8][k] = true;
        reserved[k][8] = true;
    }
    for k in 0..8 {
        reserved[8][QR_V3_SIZE - 1 - k] = true;
        reserved[QR_V3_SIZE - 1 - k][8] = true;
    }

    (m, reserved)
}

/// Mask condition for pattern `mask` (`0..=7`), with `x` = column and `y` = row.
fn mask_applies(mask: u8, x: usize, y: usize) -> bool {
    match mask & 0b111 {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => ((y / 2) + (x / 3)) % 2 == 0,
        5 => (x * y) % 2 + (x * y) % 3 == 0,
        6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
        _ => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
    }
}

/// Main-copy format coordinates `(row, col)`, index 0 = bit 14 (MSB).
const FORMAT_COORDS_MAIN: [(usize, usize); 15] = [
    (8, 0),
    (8, 1),
    (8, 2),
    (8, 3),
    (8, 4),
    (8, 5),
    (8, 7),
    (8, 8),
    (7, 8),
    (5, 8),
    (4, 8),
    (3, 8),
    (2, 8),
    (1, 8),
    (0, 8),
];

/// Side-copy format coordinates `(row, col)`, index 0 = bit 14 (MSB).
const FORMAT_COORDS_SIDE: [(usize, usize); 15] = [
    (28, 8),
    (27, 8),
    (26, 8),
    (25, 8),
    (24, 8),
    (23, 8),
    (22, 8),
    (8, 21),
    (8, 22),
    (8, 23),
    (8, 24),
    (8, 25),
    (8, 26),
    (8, 27),
    (8, 28),
];

fn render_with_mask(cw: &[u8; V3_TOTAL_CW], mask: u8) -> [[bool; QR_V3_SIZE]; QR_V3_SIZE] {
    let (mut m, reserved) = function_patterns();

    // Zig-zag bit placement from the bottom-right, skipping column 6.
    let total_bits = V3_TOTAL_CW * 8;
    let mut bit_idx = 0usize;
    let mut col = (QR_V3_SIZE - 1) as isize;
    let mut up = true;
    while col > 0 {
        if col == 6 {
            col -= 1;
        }
        for step in 0..QR_V3_SIZE {
            let r = if up { QR_V3_SIZE - 1 - step } else { step };
            for dc in 0..=1 {
                let c = (col - dc) as usize;
                if !reserved[r][c] {
                    let data_bit = if bit_idx < total_bits {
                        ((cw[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                    } else {
                        false
                    };
                    bit_idx += 1;
                    m[r][c] = data_bit ^ mask_applies(mask, c, r);
                }
            }
        }
        col -= 2;
        up = !up;
    }

    let fmt = format_info_l(mask);
    for i in 0..15 {
        let bit = ((fmt >> (14 - i)) & 1) != 0;
        let (r1, c1) = FORMAT_COORDS_MAIN[i];
        let (r2, c2) = FORMAT_COORDS_SIDE[i];
        m[r1][c1] = bit;
        m[r2][c2] = bit;
    }

    m
}

/// ISO/IEC 18004 penalty score (rules 1-4) used to pick the mask.
fn penalty_score(m: &[[bool; QR_V3_SIZE]; QR_V3_SIZE]) -> u32 {
    let n = QR_V3_SIZE;
    let mut score = 0u32;

    // Rule 1: runs of 5+ identical modules in a row or column.
    for horizontal in [true, false] {
        for i in 0..n {
            let mut run = 1u32;
            for j in 1..n {
                let prev = if horizontal { m[i][j - 1] } else { m[j - 1][i] };
                let cur = if horizontal { m[i][j] } else { m[j][i] };
                if cur == prev {
                    run += 1;
                } else {
                    if run >= 5 {
                        score += 3 + (run - 5);
                    }
                    run = 1;
                }
            }
            if run >= 5 {
                score += 3 + (run - 5);
            }
        }
    }

    // Rule 2: 2x2 blocks of identical modules.
    for r in 0..n - 1 {
        for c in 0..n - 1 {
            let v = m[r][c];
            if v == m[r][c + 1] && v == m[r + 1][c] && v == m[r + 1][c + 1] {
                score += 3;
            }
        }
    }

    // Rule 3: 1:1:3:1:1 finder-like pattern with 4 light modules on either side.
    const PATTERN: [bool; 7] = [true, false, true, true, true, false, true];
    for horizontal in [true, false] {
        for i in 0..n {
            for j in 0..=n - 7 {
                let at = |k: usize| -> bool {
                    if horizontal {
                        m[i][k]
                    } else {
                        m[k][i]
                    }
                };
                if (0..7).any(|k| at(j + k) != PATTERN[k]) {
                    continue;
                }
                let light_side = |from: isize, to: isize| -> bool {
                    (from..to).all(|k| k < 0 || k >= n as isize || !at(k as usize))
                };
                if light_side(j as isize - 4, j as isize) || light_side(j as isize + 7, j as isize + 11) {
                    score += 40;
                }
            }
        }
    }

    // Rule 4: deviation of the dark-module ratio from 50% (10 points per 5%).
    let dark = m.iter().flatten().filter(|d| **d).count() as u32;
    let total = (n * n) as u32;
    let pct = dark * 100 / total;
    let dev = if pct >= 50 { pct - 50 } else { 50 - pct };
    score += (dev / 5) * 10;

    score
}

/// Data + EC codewords for the given alphanumeric input (`None` if it does not fit).
fn codewords(input: &[u8]) -> Option<[u8; V3_TOTAL_CW]> {
    if input.len() > 77 {
        return None;
    }
    let mut bb = BitBuf::new();
    // Mode 0010 (Alphanumeric), 9-bit character count for Version 1..9
    if !bb.push_bits(0b0010, 4) || !bb.push_bits(input.len() as u16, 9) {
        return None;
    }
    let mut i = 0;
    while i + 1 < input.len() {
        let v = alnum_val(input[i])? * 45 + alnum_val(input[i + 1])?;
        if !bb.push_bits(v, 11) {
            return None;
        }
        i += 2;
    }
    if i < input.len() {
        let v = alnum_val(input[i])?;
        if !bb.push_bits(v, 6) {
            return None;
        }
    }
    let rem_bits = (V3_DATA_CW * 8).saturating_sub(bb.bit_len);
    let term = rem_bits.min(4);
    bb.push_bits(0, term);
    while bb.bit_len % 8 != 0 {
        bb.push_bits(0, 1);
    }
    let mut pad_idx = 0usize;
    while bb.bit_len < V3_DATA_CW * 8 {
        bb.push_bits(if pad_idx % 2 == 0 { 0xEC } else { 0x11 }, 8);
        pad_idx += 1;
    }

    let ec = rs_ec_15(&bb.bytes);
    let mut cw = [0u8; V3_TOTAL_CW];
    cw[..V3_DATA_CW].copy_from_slice(&bb.bytes);
    cw[V3_DATA_CW..].copy_from_slice(&ec);
    Some(cw)
}

/// Encode with an explicit mask pattern (`0..=7`).
pub fn encode_v3_alnum_with_mask(
    input: &[u8],
    mask: u8,
) -> Option<[[bool; QR_V3_SIZE]; QR_V3_SIZE]> {
    let cw = codewords(input)?;
    Some(render_with_mask(&cw, mask))
}

/// Encode an Alphanumeric ASCII slice (`<= 77` chars) into a `29x29` QR Version 3-L bitmap,
/// choosing the mask pattern with the lowest ISO penalty score.
pub fn encode_v3_alnum(input: &[u8]) -> Option<[[bool; QR_V3_SIZE]; QR_V3_SIZE]> {
    let cw = codewords(input)?;
    let mut best: Option<(u32, [[bool; QR_V3_SIZE]; QR_V3_SIZE])> = None;
    for mask in 0..8u8 {
        let m = render_with_mask(&cw, mask);
        let p = penalty_score(&m);
        if best.as_ref().map(|(bp, _)| p < *bp).unwrap_or(true) {
            best = Some((p, m));
        }
    }
    best.map(|(_, m)| m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcode::bits::Bits;
    use qrcode::canvas::{Canvas, MaskPattern};
    use qrcode::types::{EcLevel, Version};

    /// Real `GO1C:` locators plus generic alphanumeric payloads.
    const CORPUS: [&[u8]; 5] = [
        b"GO1C:3:1:AABBCCDDEEFF:112233445566",
        b"GO1C:12:23:DEADBEEF1234:998877665544",
        b"HELLO WORLD",
        b"GLASS ORDER V3 L PARITY TEST",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./: 0123",
    ];

    fn ref_pattern(mask: u8) -> MaskPattern {
        match mask {
            0 => MaskPattern::Checkerboard,
            1 => MaskPattern::HorizontalLines,
            2 => MaskPattern::VerticalLines,
            3 => MaskPattern::DiagonalLines,
            4 => MaskPattern::LargeCheckerboard,
            5 => MaskPattern::Fields,
            6 => MaskPattern::Diamonds,
            _ => MaskPattern::Meadow,
        }
    }

    #[allow(deprecated)]
    fn ref_matrix(cw: &[u8; V3_TOTAL_CW], mask: u8) -> Vec<bool> {
        let mut c = Canvas::new(Version::Normal(3), EcLevel::L);
        c.draw_all_functional_patterns();
        c.draw_data(&cw[..V3_DATA_CW], &cw[V3_DATA_CW..]);
        c.apply_mask(ref_pattern(mask));
        c.to_bools()
    }

    fn ref_best_mask(cw: &[u8; V3_TOTAL_CW]) -> u8 {
        let mut c = Canvas::new(Version::Normal(3), EcLevel::L);
        c.draw_all_functional_patterns();
        c.draw_data(&cw[..V3_DATA_CW], &cw[V3_DATA_CW..]);
        #[allow(deprecated)]
        let best = c.apply_best_mask().to_bools();
        (0..8u8)
            .find(|m| ref_matrix(cw, *m) == best)
            .expect("reference best mask must correspond to one of the 8 patterns")
    }

    fn assert_matrix_eq(ours: &[[bool; QR_V3_SIZE]; QR_V3_SIZE], theirs: &[bool], ctx: &str) {
        for y in 0..QR_V3_SIZE {
            for x in 0..QR_V3_SIZE {
                assert_eq!(
                    ours[y][x], theirs[y * QR_V3_SIZE + x],
                    "{ctx}: module mismatch at row {y} col {x}"
                );
            }
        }
    }

    #[test]
    fn format_info_matches_iso_table_for_all_masks() {
        // ISO/IEC 18004 Table C.1, EC level L (01), masks 000..111.
        let expected: [u16; 8] = [
            0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976,
        ];
        for (mask, want) in expected.iter().enumerate() {
            assert_eq!(format_info_l(mask as u8), *want, "format info for mask {mask}");
        }
    }

    #[test]
    fn data_codewords_match_reference_bit_packing() {
        for input in CORPUS.iter() {
            let ours = codewords(input).expect("fits in v3-L");
            let mut bits = Bits::new(Version::Normal(3));
            // `push_alphanumeric_data` writes the mode indicator and 9-bit count itself.
            bits.push_alphanumeric_data(input).unwrap();
            bits.push_terminator(EcLevel::L).unwrap();
            let theirs = bits.into_bytes();
            assert_eq!(theirs.len(), V3_DATA_CW, "reference data length");
            assert_eq!(
                &ours[..V3_DATA_CW],
                &theirs[..],
                "data codewords differ for {:?}",
                core::str::from_utf8(input).unwrap()
            );
        }
    }

    #[test]
    fn bitmap_matches_reference_for_every_mask() {
        for input in CORPUS.iter() {
            let cw = codewords(input).expect("fits in v3-L");
            for mask in 0..8u8 {
                let ours = encode_v3_alnum_with_mask(input, mask).unwrap();
                let theirs = ref_matrix(&cw, mask);
                assert_matrix_eq(
                    &ours,
                    &theirs,
                    &format!(
                        "input {:?} mask {mask}",
                        core::str::from_utf8(input).unwrap()
                    ),
                );
            }
        }
    }

    #[test]
    fn penalty_selection_matches_reference_best_mask() {
        for input in CORPUS.iter() {
            let cw = codewords(input).expect("fits in v3-L");
            let ours = encode_v3_alnum(input).unwrap();
            let chosen = (0..8u8)
                .find(|m| encode_v3_alnum_with_mask(input, *m).unwrap() == ours)
                .expect("selected bitmap equals some masked render");
            assert_eq!(
                chosen,
                ref_best_mask(&cw),
                "best mask differs from reference for {:?}",
                core::str::from_utf8(input).unwrap()
            );
        }
    }

    #[test]
    fn v3_alnum_encodes_locator_with_valid_finders_and_bounds() {
        let grid = encode_v3_alnum(b"GO1C:3:1:AABBCCDDEEFF:112233445566").expect("fits in v3-L");
        // Top-left finder corners are dark, separator is light
        assert!(grid[0][0]);
        assert!(grid[6][6]);
        assert!(!grid[7][7]);
        // Alignment center at (22, 22) is dark
        assert!(grid[22][22]);
        assert!(!grid[21][21]);
        // Timing patterns alternate and are never overwritten by format info
        for k in 8..QR_V3_SIZE - 8 {
            assert_eq!(grid[6][k], k % 2 == 0, "timing row at col {k}");
            assert_eq!(grid[k][6], k % 2 == 0, "timing column at row {k}");
        }
        // Reject > 77 chars
        assert!(encode_v3_alnum(&[b'A'; 78]).is_none());
    }
}
