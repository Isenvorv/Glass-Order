//! Renders every `ScreenPage` to ASCII art, with no hardware attached.
//!
//!     cargo run -p bio-frontpanel --features std --example oled_preview
//!
//! Why this exists: the 1.3" SH1106 panel is an *optional* external part, and the
//! panel pages were only ever inspected as host goldens. This turns "the screen
//! would show ..." into something a reader can see and a test can pin, without
//! claiming anything about the glass (that stays NOT-RUN on silicon).

#[cfg(not(feature = "std"))]
fn main() {
    eprintln!("This example needs the `std` feature for ASCII rendering:");
    eprintln!("  cargo run -p bio-frontpanel --features std --example oled_preview");
    std::process::exit(2);
}

#[cfg(feature = "std")]
fn main() {
    use bio_frontpanel::oled_sh1106::{
        render_page, ScreenPage, Sh1106Frame, SH1106_HEIGHT, SH1106_PAGES, SH1106_WIDTH,
    };
    use bio_frontpanel::qr_v3::{encode_v3_alnum, QR_V3_SIZE};

    let locator: &[u8] = b"GO1C:1:1:8C10A7D87ED6:A0B59A6245AE";
    let matrix =
        encode_v3_alnum(locator).expect("locator must encode as QR version 3-L alphanumeric");

    let pages: Vec<(&str, Sh1106Frame)> = vec![
        (
            "FirstContact - the 8 words to compare against the second console",
            render_page(ScreenPage::FirstContact {
                words: [
                    "income", "salt", "pottery", "inquiry", "tragic", "erode", "exit", "manage",
                ],
            }),
        ),
        (
            "Book - an open epoch, accepting notes",
            render_page(ScreenPage::Book {
                epoch: 1,
                notes: 3,
                cap: 64,
                short_root: [0x8f, 0x21, 0xa9, 0x04],
                counter: 2,
            }),
        ),
        (
            "BookQr - the newest receipt as a scannable GO1C locator",
            render_page(ScreenPage::BookQr {
                epoch: 1,
                seq: 1,
                tx_prefix: [0x8C, 0x10, 0xA7, 0xD8],
                root_prefix: [0xA0, 0xB5, 0x9A, 0x62],
                qr: &matrix,
            }),
        ),
        (
            "Sealed - the epoch is closed; write these 4 words down",
            render_page(ScreenPage::Sealed {
                epoch: 1,
                close_words: ["anchor", "velvet", "cobalt", "harvest"],
                notes: 3,
            }),
        ),
        (
            "Dice - beacon revealed, order fixed",
            render_page(ScreenPage::Dice {
                epoch: 1,
                revealed_beacon_prefix: [0xa2, 0xff, 0x7f, 0x87, 0x68, 0x64, 0x7e, 0xae],
                order_hash_prefix: [0xc3, 0xea, 0x21, 0x5d],
            }),
        ),
        (
            "Refused - the device said no; the epoch is untouched",
            render_page(ScreenPage::Refused {
                reason: "EARLY_CLOSE",
            }),
        ),
        (
            "Recovering - rebuilding state from durable records",
            render_page(ScreenPage::Recovering),
        ),
        (
            "TrapAlert - a hardware page fault was caught and the epoch survived",
            render_page(ScreenPage::TrapAlert {
                attacker_pid: 99,
                fault_va: 0x2004_1A00,
                epoch: 1,
                traps_caught: 1,
            }),
        ),
    ];

    println!(
        "SH1106 host preview: {SH1106_WIDTH}x{SH1106_HEIGHT} px, {SH1106_PAGES} pages of 8 px"
    );
    println!(
        "QR: {QR_V3_SIZE}x{QR_V3_SIZE} version 3-L, payload {:?}\n",
        core::str::from_utf8(locator).unwrap()
    );

    let mut lit_total = 0usize;
    for (i, (title, frame)) in pages.iter().enumerate() {
        let art = frame.to_ascii_art();
        let lit = art.chars().filter(|c| *c == '#').count();
        lit_total += lit;
        assert!(
            lit > 0,
            "page {} ({title}) rendered a blank frame - the panel would show nothing",
            i + 1
        );
        println!(
            "--- page {}/{}{} ---",
            i + 1,
            pages.len(),
            if frame.inverted { " [INVERTED]" } else { "" }
        );
        println!("{title}");
        print!("{art}");
        println!("({lit} lit pixels)\n");
    }

    println!(
        "OK: rendered {} screen pages, {lit_total} lit pixels total",
        pages.len()
    );
}
