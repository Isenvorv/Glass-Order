//! Minimal `no_std` QR Code Version 3-L (`29x29` modules) Alphanumeric encoder.
//! Capacity: up to 77 Alphanumeric chars (`0-9 A-Z $ % * + - . / : space`).
//! Used to render `GO1C:<epoch>:<seq>:<tx12>:<root12>` at 2x2 px (`58x58`) on the 128x64 OLED.

pub const QR_V3_SIZE: usize = 29;
const V3_DATA_CW: usize = 55;
const V3_EC_CW: usize = 15;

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

const fn bch_format_l_mask0() -> u16 {
    // EC=L (01), Mask=0 (000) -> 5-bit data = 0b01000
    let mut d: u16 = 0b01000 << 10;
    let g: u16 = 0b101_0011_0111;
    let mut i = 14i32;
    while i >= 10 {
        if (d & (1 << i)) != 0 {
            d ^= g << (i - 10);
        }
        i -= 1;
    }
    ((0b01000 << 10) | d) ^ 0b101_0100_0001_0010
}

fn place_finder(
    m: &mut [[bool; QR_V3_SIZE]; QR_V3_SIZE],
    reserved: &mut [[bool; QR_V3_SIZE]; QR_V3_SIZE],
    r0: usize,
    c0: usize,
) {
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

/// Encode an Alphanumeric ASCII slice (`<= 77` chars) into a `29x29` QR Version 3-L bitmap.
pub fn encode_v3_alnum(input: &[u8]) -> Option<[[bool; QR_V3_SIZE]; QR_V3_SIZE]> {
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
    let mut cw = [0u8; V3_DATA_CW + V3_EC_CW];
    cw[..V3_DATA_CW].copy_from_slice(&bb.bytes);
    cw[V3_DATA_CW..].copy_from_slice(&ec);

    let mut m = [[false; QR_V3_SIZE]; QR_V3_SIZE];
    let mut reserved = [[false; QR_V3_SIZE]; QR_V3_SIZE];

    place_finder(&mut m, &mut reserved, 0, 0);
    place_finder(&mut m, &mut reserved, 0, QR_V3_SIZE - 7);
    place_finder(&mut m, &mut reserved, QR_V3_SIZE - 7, 0);

    // Separators
    for k in 0..8 {
        reserved[7][k] = true;
        reserved[k][7] = true;
        reserved[7][QR_V3_SIZE - 1 - k] = true;
        reserved[k][QR_V3_SIZE - 8] = true;
        reserved[QR_V3_SIZE - 8][k] = true;
        reserved[QR_V3_SIZE - 1 - k][7] = true;
    }

    // Timing patterns
    for k in 8..QR_V3_SIZE - 8 {
        let dark = (k % 2) == 0;
        m[6][k] = dark;
        m[k][6] = dark;
        reserved[6][k] = true;
        reserved[k][6] = true;
    }

    // Alignment pattern at (22, 22) for Version 3
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let r = (22isize + dr) as usize;
            let c = (22isize + dc) as usize;
            m[r][c] = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
            reserved[r][c] = true;
        }
    }

    // Dark module + reserve format info areas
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

    // Zig-zag bit placement with Mask 0 ((r + c) % 2 == 0)
    let total_bits = (V3_DATA_CW + V3_EC_CW) * 8;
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
                    m[r][c] = data_bit ^ (((r + c) % 2) == 0);
                }
            }
        }
        col -= 2;
        up = !up;
    }

    // Write 15-bit format info (ECC=L, Mask=0)
    let fmt = bch_format_l_mask0();
    for i in 0..15 {
        let bit = ((fmt >> i) & 1) != 0;
        let (r1, c1) = if i < 6 {
            (8, i)
        } else if i < 8 {
            (8, i + 1)
        } else {
            (14 - i, 8)
        };
        m[r1][c1] = bit;

        let (r2, c2) = if i < 7 {
            (QR_V3_SIZE - 1 - i, 8)
        } else {
            (8, QR_V3_SIZE - 15 + i)
        };
        m[r2][c2] = bit;
    }

    Some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // Reject > 77 chars
        assert!(encode_v3_alnum(&[b'A'; 78]).is_none());
    }
}
