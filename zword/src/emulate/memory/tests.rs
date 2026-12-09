//! The bounds of emulator memory: kept pages, the ends of the address
//! space, the deadline.

use super::*;

fn region(start: u64, end: u64, kind: RegionKind) -> Region {
    Region {
        start,
        end,
        writable: true,
        kind,
        freed: false,
    }
}

fn image_region(start: u64, end: u64) -> Region {
    region(
        start,
        end,
        RegionKind::Image {
            name: "bss".to_owned(),
            executable: false,
        },
    )
}

/// `pages` kept pages at most, and no image behind image regions (they read
/// as zero-fill does).
fn memory(pages: u64) -> Memory<'static> {
    Memory::new(Loader::new(None), u64::MAX, pages * PAGE_HOST_BYTES)
}

#[test]
fn a_region_of_any_size_keeps_no_page_until_one_is_touched() {
    let mut memory = memory(8);
    memory.map(image_region(0x1_0000, 1 << 46)).unwrap();
    memory
        .map(region(1 << 46, 1 << 47, RegionKind::Stack))
        .unwrap();
    assert_eq!(memory.resident_pages(), 0);
    let mut byte = [0xff];
    memory.read((1 << 46) - 1, &mut byte, Access::Read).unwrap();
    assert_eq!(byte, [0]);
    assert_eq!(memory.resident_pages(), 1);
    // Zero-filled regions that are not image read without a page.
    memory.read((1 << 47) - 1, &mut byte, Access::Read).unwrap();
    assert_eq!(memory.resident_pages(), 1);
}

#[test]
fn pages_only_read_are_dropped_and_changed_pages_are_the_bound() {
    let mut memory = memory(8);
    memory.map(image_region(0, 1 << 40)).unwrap();
    let mut byte = [0];
    // Reading far more pages than the bound keeps never fails.
    for number in 0..1000 {
        memory.read(number * PAGE, &mut byte, Access::Read).unwrap();
        assert!(memory.resident_pages() <= 8);
    }
    // Eight changed pages fit (the read pages are dropped for them).
    for number in 0..8u64 {
        memory
            .write(number * PAGE + 7, &[number as u8 + 1])
            .unwrap();
    }
    assert_eq!(memory.resident_pages(), 8);
    // The ninth does not, however small the write.
    assert_eq!(
        memory.write(8 * PAGE, &[1]),
        Err(MemoryError::ResidentLimit)
    );
    assert_eq!(memory.written_bytes, 8);
    assert_eq!(memory.resident_pages(), 8);
    assert_eq!(memory.resident_peak, 8);
    // Changed pages keep their bytes and can be written again; pages never
    // kept still read (as zero-fill here).
    memory.write(3 * PAGE, &[0xaa; 64]).unwrap();
    memory.read(3 * PAGE + 7, &mut byte, Access::Read).unwrap();
    assert_eq!(byte, [0xaa]);
    memory.read(5 * PAGE + 7, &mut byte, Access::Read).unwrap();
    assert_eq!(byte, [6]);
    memory.read(900 * PAGE, &mut byte, Access::Read).unwrap();
    assert_eq!(byte, [0]);
    assert_eq!(memory.resident_pages(), 8);
}

#[test]
fn a_write_across_the_bound_counts_the_bytes_it_wrote() {
    let mut memory = memory(2);
    memory.map(region(0, 1 << 30, RegionKind::Stack)).unwrap();
    let bytes = vec![7_u8; 3 * PAGE as usize];
    assert_eq!(memory.write(0, &bytes), Err(MemoryError::ResidentLimit));
    assert_eq!(memory.written_bytes, 2 * PAGE);
    assert_eq!(memory.resident_pages(), 2);
}

#[test]
fn initial_contents_are_kept_whatever_the_bound() {
    let mut memory = memory(1);
    memory.map(region(0, 1 << 30, RegionKind::Stack)).unwrap();
    memory.init(0, &vec![9_u8; 4 * PAGE as usize]);
    assert_eq!(memory.resident_pages(), 4);
    assert_eq!(memory.written_bytes, 0);
    let mut byte = [0];
    memory.read(3 * PAGE, &mut byte, Access::Read).unwrap();
    assert_eq!(byte, [9]);
    // Kept pages can be written; a new one cannot.
    memory.write(0, &[1]).unwrap();
    assert_eq!(
        memory.write(4 * PAGE, &[1]),
        Err(MemoryError::ResidentLimit)
    );
}

#[test]
fn accesses_at_the_ends_of_the_address_space_fault() {
    let mut memory = memory(8);
    // The highest region there can be: its end is the last address.
    memory
        .map(region(u64::MAX - PAGE, u64::MAX, RegionKind::Stack))
        .unwrap();
    memory
        .map(region(PAGE, 2 * PAGE, RegionKind::Stack))
        .unwrap();
    fn fault(result: Result<(), MemoryError>) -> (u64, &'static str) {
        match result {
            Err(MemoryError::Fault { address, why, .. }) => (address, why),
            other => panic!("expected a fault, got {other:?}"),
        }
    }
    let mut bytes = [0_u8; 16];
    // The last mapped bytes read and write.
    memory
        .read(u64::MAX - 16, &mut bytes, Access::Read)
        .unwrap();
    memory.write(u64::MAX - 16, &bytes).unwrap();
    // One past them is the last address, which no region holds.
    assert_eq!(
        fault(memory.read(u64::MAX - 15, &mut bytes, Access::Read)),
        (u64::MAX - 15, "the access wraps the address space")
    );
    assert_eq!(
        fault(memory.read(u64::MAX, &mut bytes[..1], Access::Read)),
        (u64::MAX, "the access wraps the address space")
    );
    memory
        .read(u64::MAX - 8, &mut bytes[..8], Access::Read)
        .unwrap();
    assert_eq!(
        fault(memory.write(u64::MAX - 3, &bytes[..8])),
        (u64::MAX - 3, "the access wraps the address space")
    );
    assert!(memory.read_value(u64::MAX - 3, 64).is_err());
    assert!(memory.write_value(u64::MAX, 128, 1).is_err());
    // Address zero, and a range that starts below a region.
    assert_eq!(
        fault(memory.read(0, &mut bytes, Access::Read)),
        (0, "no region is mapped there")
    );
    assert_eq!(
        fault(memory.write(PAGE - 1, &bytes[..2])),
        (PAGE - 1, "no region is mapped there")
    );
    // A range that runs off a region writes none of it.
    assert_eq!(
        fault(memory.write(2 * PAGE - 1, &[1, 2])),
        (2 * PAGE, "no region is mapped there")
    );
    assert_eq!(memory.written_bytes, 16);
    assert!(!memory.was_written(2 * PAGE - 1, 1));
    // Peeking and the written test never wrap into a panic.
    assert_eq!(memory.peek(u64::MAX - 4, 64).len(), 4);
    assert!(memory.peek(u64::MAX, 64).is_empty());
    assert!(memory.was_written(u64::MAX - 16, 32));
    assert!(!memory.was_written(u64::MAX, 2));
}

/// P2-L8f: the unchecked paths (initial contents, the report's reads, the
/// write after `check`) added to the address without a check; past the
/// last address that panicked in a debug build and wrapped to page 0 in a
/// release one.
#[test]
fn unchecked_paths_stop_at_the_last_address() {
    let mut memory = memory(8);
    memory.init(u64::MAX - 1, &[1, 2, 3, 4]);
    let mut wrapping = [0_u8; 4];
    assert!(memory.raw_read(u64::MAX - 1, &mut wrapping).is_err());
    assert_eq!(memory.final_bytes(u64::MAX - 1, 4)[..2], [1, 2]);
    assert!(memory.raw_write(u64::MAX - 1, &[5, 6, 7]).is_err());
    // Nothing wrapped round to page 0.
    assert!(!memory.was_written(0, PAGE));
    assert_eq!(memory.final_bytes(0, 2), [0, 0]);
}

#[test]
fn a_passed_deadline_stops_evaluator_accesses_only_while_armed() {
    let mut memory = memory(8);
    memory.map(region(0, PAGE, RegionKind::Stack)).unwrap();
    memory.set_deadline(Some(Instant::now()));
    assert!(memory.deadline_passed());
    let mut stopped = None;
    for access in 1..=2 * DEADLINE_STRIDE {
        if let Err(error) = memory.read_value(0, 64) {
            stopped = Some((access, error));
            break;
        }
    }
    let (access, error) = stopped.expect("the deadline stops the reads");
    assert_eq!(error, MemoryError::Deadline);
    assert!(access <= DEADLINE_STRIDE);
    // Reads for the report do not look at the clock.
    let mut byte = [0];
    for _ in 0..2 * DEADLINE_STRIDE {
        memory.read(0, &mut byte, Access::Read).unwrap();
        memory.read_u64(0).unwrap();
    }
    memory.set_deadline(None);
    for _ in 0..2 * DEADLINE_STRIDE {
        memory.read_value(0, 64).unwrap();
        memory.write_value(0, 64, 1).unwrap();
    }
    // A deadline far away never fires.
    memory.set_deadline(Instant::now().checked_add(std::time::Duration::from_secs(3600)));
    for _ in 0..2 * DEADLINE_STRIDE {
        memory.write_value(0, 64, 1).unwrap();
    }
}
