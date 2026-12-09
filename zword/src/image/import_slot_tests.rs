//! Mach-O import slots against hostile load commands (finding 2-H3).

use std::path::Path;
use std::sync::Arc;

use super::*;

const SLOTS: usize = 64;

/// A 64-bit two-level Mach-O with one `LC_LOAD_DYLIB` named `dylib`, one
/// undefined symbol `_imp` bound to library ordinal 1, and a `__got` of
/// [`SLOTS`] non-lazy pointers whose indirect rows all name that symbol.
fn macho_with_dylib(dylib: &str) -> Vec<u8> {
    let put32 = |buffer: &mut Vec<u8>, offset: usize, value: u32| {
        buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    let put64 = |buffer: &mut Vec<u8>, offset: usize, value: u64| {
        buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    };
    let name_bytes = (dylib.len() + 1).next_multiple_of(8);
    let dylib_size = 24 + name_bytes;
    let commands = 152 + 24 + 80 + dylib_size;
    let data = (32 + commands).next_multiple_of(0x1000);
    let indirect = data + SLOTS * 8;
    let symbols = indirect + SLOTS * 4;
    let strings = symbols + 16;
    let mut bytes = vec![0_u8; strings + 8];
    put32(&mut bytes, 0, 0xfeed_facf);
    put32(&mut bytes, 4, 0x0100_000c); // CPU_TYPE_ARM64
    put32(&mut bytes, 12, 2); // MH_EXECUTE
    put32(&mut bytes, 16, 4);
    put32(&mut bytes, 20, commands as u32);
    put32(&mut bytes, 24, 0x80); // MH_TWOLEVEL
    // LC_SEGMENT_64 __DATA with one S_NON_LAZY_SYMBOL_POINTERS section.
    let segment = 32;
    put32(&mut bytes, segment, 0x19);
    put32(&mut bytes, segment + 4, 152);
    bytes[segment + 8..segment + 14].copy_from_slice(b"__DATA");
    put64(&mut bytes, segment + 24, 0x4000);
    put64(&mut bytes, segment + 32, 0x1000);
    put64(&mut bytes, segment + 40, data as u64);
    put64(&mut bytes, segment + 48, (SLOTS * 8) as u64);
    put32(&mut bytes, segment + 56, 3);
    put32(&mut bytes, segment + 60, 3);
    put32(&mut bytes, segment + 64, 1);
    let section = segment + 72;
    bytes[section..section + 5].copy_from_slice(b"__got");
    bytes[section + 16..section + 22].copy_from_slice(b"__DATA");
    put64(&mut bytes, section + 32, 0x4000);
    put64(&mut bytes, section + 40, (SLOTS * 8) as u64);
    put32(&mut bytes, section + 48, data as u32);
    put32(&mut bytes, section + 52, 3);
    put32(&mut bytes, section + 64, 0x6);
    // LC_SYMTAB.
    let symtab = segment + 152;
    put32(&mut bytes, symtab, 0x2);
    put32(&mut bytes, symtab + 4, 24);
    put32(&mut bytes, symtab + 8, symbols as u32);
    put32(&mut bytes, symtab + 12, 1);
    put32(&mut bytes, symtab + 16, strings as u32);
    put32(&mut bytes, symtab + 20, 8);
    // LC_DYSYMTAB.
    let dysymtab = symtab + 24;
    put32(&mut bytes, dysymtab, 0xb);
    put32(&mut bytes, dysymtab + 4, 80);
    put32(&mut bytes, dysymtab + 56, indirect as u32);
    put32(&mut bytes, dysymtab + 60, SLOTS as u32);
    // LC_LOAD_DYLIB.
    let load = dysymtab + 80;
    put32(&mut bytes, load, 0xc);
    put32(&mut bytes, load + 4, dylib_size as u32);
    put32(&mut bytes, load + 8, 24);
    bytes[load + 24..load + 24 + dylib.len()].copy_from_slice(dylib.as_bytes());
    // One undefined external symbol bound to library ordinal 1.
    put32(&mut bytes, symbols, 1);
    bytes[symbols + 4] = 0x01;
    bytes[symbols + 6..symbols + 8].copy_from_slice(&0x0100_u16.to_le_bytes());
    bytes[strings + 1..strings + 5].copy_from_slice(b"_imp");
    bytes
}

fn open(bytes: Vec<u8>) -> Image {
    Image::open_snapshot_bytes(Path::new("import-slots.macho"), Arc::from(bytes)).unwrap()
}

#[test]
fn a_long_dylib_name_is_not_copied_into_every_import_slot() {
    // 64 KiB of name and 64 slots: before the fix the image kept one owned
    // copy per slot (4 MiB from a 70 KiB file; 8 GiB at the review's sizes).
    let bytes = macho_with_dylib(&"L".repeat(64 * 1024));
    let file_size = bytes.len();
    let image = open(bytes);
    let slots = image.import_slots();
    assert_eq!(slots.len(), SLOTS);
    assert!(
        slots
            .values()
            .all(|slot| { slot.name.as_ref().is_some_and(|(name, _)| name == "_imp") })
    );
    let retained: usize = slots
        .values()
        .filter_map(|slot| slot.library.as_ref())
        .map(|(name, _)| name.len())
        .sum();
    assert!(
        retained <= file_size,
        "{retained} library name bytes kept for a {file_size}-byte file"
    );
}

#[test]
fn slots_of_one_dylib_share_one_copy_of_its_name() {
    const LIBSYSTEM: &str = "/usr/lib/libSystem.B.dylib";
    let image = open(macho_with_dylib(LIBSYSTEM));
    let slots = image.import_slots();
    assert_eq!(slots.len(), SLOTS);
    let first = slots.values().next().unwrap().library.clone().unwrap();
    assert_eq!(&*first.0, LIBSYSTEM);
    assert!(slots.values().all(|slot| {
        slot.library
            .as_ref()
            .is_some_and(|(name, offset)| Arc::ptr_eq(name, &first.0) && *offset == first.1)
    }));
    // The longest name kept is a path of PATH_MAX bytes; one byte more is
    // no library name, and the slots keep their symbols.
    let longest = format!("/{}", "a".repeat(1023));
    let image = open(macho_with_dylib(&longest));
    assert!(image.import_slots().values().all(|slot| {
        slot.library
            .as_ref()
            .is_some_and(|(name, _)| **name == *longest)
    }));
    let image = open(macho_with_dylib(&format!("{longest}a")));
    assert_eq!(image.import_slots().len(), SLOTS);
    assert!(image.import_slots().values().all(|slot| {
        slot.library.is_none() && slot.name.as_ref().is_some_and(|(name, _)| name == "_imp")
    }));
}
