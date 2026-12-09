//! Real-artifact check of the Mach-O fixup decoder. Ignored by default:
//! it needs a real image. Run with
//!
//! ```text
//! ZWORD_FIXUPS_IMAGE=<path to a thin Mach-O> \
//! ZWORD_FIXUPS_DUMP=<output path> \
//! cargo test --release --test macho_fixups_real -- --ignored
//! ```
//!
//! The dump has one line per fixup (`location kind target-or-import auth`)
//! and one line per import, in a plain text form an independent decoder
//! (or `llvm-objdump --macho --chained-fixups`) can be compared against.

use std::{fmt::Write as _, fs};

use zword::macho_fixups::{self, FixupTarget};

#[test]
#[ignore = "needs ZWORD_FIXUPS_IMAGE"]
fn dump_real_image_fixups() {
    let Ok(path) = std::env::var("ZWORD_FIXUPS_IMAGE") else {
        eprintln!("ZWORD_FIXUPS_IMAGE is not set");
        return;
    };
    let bytes = fs::read(&path).expect("read image");
    let started = std::time::Instant::now();
    let table = macho_fixups::decode_bytes(&bytes);
    let elapsed = started.elapsed();
    let summary = table.summary();
    eprintln!(
        "{}",
        serde_json::to_string_pretty(&summary).expect("summary json")
    );
    eprintln!(
        "decoded in {:.1} ms; warnings: {:?}",
        elapsed.as_secs_f64() * 1000.0,
        table.warnings
    );
    let mut out = String::new();
    let mut outside = 0;
    let lowest = table.image_base;
    for fixup in &table.fixups {
        let auth = fixup.auth.map_or("-".to_owned(), |auth| {
            format!(
                "{:?}:{:04x}:{}",
                auth.key, auth.diversity, auth.address_diversity as u8
            )
        });
        match fixup.target {
            FixupTarget::Rebase { target, high8 } => {
                if target < lowest {
                    outside += 1;
                }
                writeln!(
                    out,
                    "{:x} rebase {:x} {:x} {} {}",
                    fixup.location, target, high8, fixup.format, auth
                )
            }
            FixupTarget::Bind { import, addend } => writeln!(
                out,
                "{:x} bind {} {} {} {}",
                fixup.location, import, addend, fixup.format, auth
            ),
            FixupTarget::OtherImage { level, offset } => writeln!(
                out,
                "{:x} other {} {:x} {} {}",
                fixup.location, level, offset, fixup.format, auth
            ),
            FixupTarget::NonPointer { value } => writeln!(
                out,
                "{:x} value {:x} {} {}",
                fixup.location, value, fixup.format, auth
            ),
        }
        .unwrap();
    }
    for (index, import) in table.imports.iter().enumerate() {
        writeln!(
            out,
            "import {} {} {} {} {}",
            index,
            import.library_ordinal,
            import.weak as u8,
            import.addend,
            import.name.as_deref().unwrap_or("?")
        )
        .unwrap();
    }
    eprintln!("rebase targets below the image base: {outside}");
    if let Ok(dump) = std::env::var("ZWORD_FIXUPS_DUMP") {
        fs::write(dump, out).expect("write dump");
    }
}
