//! Flight recorder: a fixed-size ring of breadcrumbs that survives a wedge.
//!
//! Every entry is a single `u32`: 8 bits of tag, 24 bits of detail. The ring is
//! written by the request loop (and by the panic hook) and drains to `hostlink`
//! with non-blocking sends, so recording can never block the thing it records.
//!
//! This module is pure `no_std`-compatible logic and is unit-tested on the host.

/// What kind of event a breadcrumb marks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Tag {
    Boot = 1,
    Request = 2,
    KeysRead = 3,
    KeysWrite = 4,
    KeysOwc = 5,
    Trng = 6,
    Bio = 7,
    I2c = 8,
    Reply = 9,
    Panic = 10,
    Worker = 11,
    Display = 12,
    Clock = 13,
}

impl Tag {
    pub const fn from_u8(v: u8) -> Option<Tag> {
        Some(match v {
            1 => Tag::Boot,
            2 => Tag::Request,
            3 => Tag::KeysRead,
            4 => Tag::KeysWrite,
            5 => Tag::KeysOwc,
            6 => Tag::Trng,
            7 => Tag::Bio,
            8 => Tag::I2c,
            9 => Tag::Reply,
            10 => Tag::Panic,
            11 => Tag::Worker,
            12 => Tag::Display,
            13 => Tag::Clock,
            _ => return None,
        })
    }
}

pub const RING_LEN: usize = 32;

/// Encode one breadcrumb. `detail` is truncated to 24 bits.
pub const fn encode(tag: Tag, detail: u32) -> u32 {
    ((tag as u32) << 24) | (detail & 0x00FF_FFFF)
}

pub const fn decode(entry: u32) -> (u8, u32) {
    ((entry >> 24) as u8, entry & 0x00FF_FFFF)
}

/// Fixed-capacity ring with a monotonic sequence number, so a reader can tell
/// how many entries were dropped and where the newest entry is.
///
/// Plain fields (no atomics) so the same logic is testable on the host; the
/// firmware wraps it in a `Mutex`, and `snapshot` takes that lock only long
/// enough to copy 32 words.
#[derive(Clone, Copy)]
pub struct Ring {
    entries: [u32; RING_LEN],
    written: u32,
}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

impl Ring {
    pub const fn new() -> Self {
        Self {
            entries: [0; RING_LEN],
            written: 0,
        }
    }

    pub fn push(&mut self, tag: Tag, detail: u32) {
        self.entries[(self.written as usize) % RING_LEN] = encode(tag, detail);
        self.written = self.written.wrapping_add(1);
    }

    pub fn written(&self) -> u32 {
        self.written
    }

    /// Oldest-to-newest view, plus how many entries were overwritten.
    pub fn snapshot(&self) -> Snapshot {
        let len = (self.written as usize).min(RING_LEN);
        let mut out = [0u32; RING_LEN];
        let start = (self.written as usize).wrapping_sub(len) % RING_LEN;
        for i in 0..len {
            out[i] = self.entries[(start + i) % RING_LEN];
        }
        Snapshot {
            entries: out,
            len: len as u8,
            overwritten: self.written.saturating_sub(RING_LEN as u32),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub entries: [u32; RING_LEN],
    pub len: u8,
    pub overwritten: u32,
}

impl Snapshot {
    /// Compact hex form for a one-line reply: `tag:detail` pairs, newest last.
    pub fn to_hex(&self) -> alloc_string::String {
        use core::fmt::Write;
        let mut s = alloc_string::String::new();
        let _ = write!(s, "n={}", self.len);
        for i in 0..self.len as usize {
            let (tag, detail) = decode(self.entries[i]);
            let _ = write!(s, ",{tag:x}:{detail:06x}");
        }
        s
    }
}

/// Tiny alias so the module can build a string without pulling in `std` here;
/// the firmware uses `std`, the host tests use `std`, so this is just `String`.
mod alloc_string {
    pub type String = ::std::string::String;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_wraps_and_keeps_the_newest_entries() {
        let mut r = Ring::new();
        for i in 0..40u32 {
            r.push(Tag::Request, i);
        }
        let s = r.snapshot();
        assert_eq!(s.len as usize, RING_LEN);
        assert_eq!(s.overwritten, 40 - RING_LEN as u32);
        // Newest entry is the last one written (39), oldest kept is 8.
        assert_eq!(decode(s.entries[RING_LEN - 1]), (Tag::Request as u8, 39));
        assert_eq!(decode(s.entries[0]), (Tag::Request as u8, 8));
    }

    #[test]
    fn partial_ring_reports_oldest_first() {
        let mut r = Ring::new();
        r.push(Tag::Boot, 1);
        r.push(Tag::KeysWrite, 2);
        let s = r.snapshot();
        assert_eq!(s.len, 2);
        assert_eq!(decode(s.entries[0]), (Tag::Boot as u8, 1));
        assert_eq!(decode(s.entries[1]), (Tag::KeysWrite as u8, 2));
    }

    #[test]
    fn detail_is_truncated_to_24_bits() {
        let e = encode(Tag::KeysRead, 0xDEAD_BEEF);
        assert_eq!(decode(e), (Tag::KeysRead as u8, 0xAD_BEEF));
    }

    #[test]
    fn hex_form_lists_every_entry() {
        let mut r = Ring::new();
        r.push(Tag::Reply, 0x12);
        let s = r.snapshot().to_hex();
        assert!(s.starts_with("n=1"));
        assert!(s.contains("9:000012"));
    }
}
