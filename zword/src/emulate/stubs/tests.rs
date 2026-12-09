//! The built-ins' bounds: what their work costs the instruction budget,
//! where they fault, and that guest pointers and lengths at the ends of the
//! address space are faults.

use std::time::Instant;

use super::*;

const BUFFER: u64 = 0x10_0000;
const OTHER: u64 = 0x80_0000;
const BIG: u64 = 0x1_0000_0000;
const STEPS: u64 = 50_000_000;

/// Writable regions: `BUFFER` and `OTHER` of `size` bytes each, and 256 MiB
/// at `BIG`. Nothing else is mapped.
fn memory(size: u64) -> Memory<'static> {
    let mut memory = Memory::new(
        super::super::memory::Loader::new(None),
        u64::MAX,
        u64::MAX / 2,
    );
    for (start, size) in [(BUFFER, size), (OTHER, size), (BIG, 256 << 20)] {
        memory
            .map(Region {
                start,
                end: start + size,
                writable: true,
                kind: RegionKind::Stack,
                freed: false,
            })
            .unwrap();
    }
    memory
}

fn call(
    builtin: Builtin,
    arguments: &[u64],
    memory: &mut Memory<'_>,
    budget: u64,
) -> Result<u64, BuiltinError> {
    let mut heap = Heap::new(1 << 20);
    run(builtin, arguments, memory, &mut heap, budget)
}

fn fault_at(result: Result<u64, BuiltinError>) -> u64 {
    match result {
        Err(BuiltinError::Memory(MemoryError::Fault { address, .. })) => address,
        other => panic!("expected a fault, got {other:?}"),
    }
}

#[test]
fn work_is_charged_by_the_bytes_touched() {
    let mut memory = memory(4096);
    memory.init(BUFFER, &[b'a'; 100]);
    memory.init(OTHER, &[b'a'; 100]);
    // strlen reads 101 bytes: two steps of 64.
    assert_eq!(
        call(Builtin::Strlen, &[BUFFER], &mut memory, STEPS).unwrap(),
        100
    );
    assert_eq!(memory.charged_steps, 2);
    // strcmp reads 101 bytes of each string.
    assert_eq!(
        call(Builtin::Strcmp, &[BUFFER, OTHER], &mut memory, STEPS).unwrap(),
        0
    );
    assert_eq!(memory.charged_steps, 2 + 4);
    // memset writes 4096 bytes; memcpy reads and writes them.
    call(Builtin::Memset, &[BUFFER, 1, 4096], &mut memory, STEPS).unwrap();
    assert_eq!(memory.charged_steps, 6 + 64);
    call(Builtin::Memcpy, &[OTHER, BUFFER, 4096], &mut memory, STEPS).unwrap();
    assert_eq!(memory.charged_steps, 70 + 128);
    // Nothing touched, nothing charged.
    call(Builtin::Memcmp, &[BUFFER, OTHER, 0], &mut memory, STEPS).unwrap();
    call(Builtin::Memcpy, &[OTHER, BUFFER, 0], &mut memory, STEPS).unwrap();
    assert_eq!(memory.charged_steps, 198);
}

#[test]
fn work_over_the_budget_left_stops_before_it_writes() {
    let mut memory = memory(4096);
    // 16 MiB to fill with 10 steps (640 bytes) left.
    let result = call(Builtin::Memset, &[BIG, 1, 16 << 20], &mut memory, 10);
    assert!(matches!(result, Err(BuiltinError::Budget)), "{result:?}");
    assert_eq!(memory.written_bytes, 0);
    let result = call(
        Builtin::Memcpy,
        &[BIG, BIG + (32 << 20), 16 << 20],
        &mut memory,
        10,
    );
    assert!(matches!(result, Err(BuiltinError::Budget)), "{result:?}");
    assert_eq!(memory.written_bytes, 0);
    assert_eq!(memory.resident_pages(), 0);
    assert_eq!(memory.charged_steps, 0);
    // Exactly enough is enough.
    call(Builtin::Memset, &[BIG, 1, 640], &mut memory, 10).unwrap();
    assert_eq!(memory.charged_steps, 10);
    let result = call(Builtin::Memset, &[BIG, 1, 641], &mut memory, 10);
    assert!(matches!(result, Err(BuiltinError::Budget)), "{result:?}");
}

/// The finding: `memcmp(zeroes, zeroes, 64 MiB)` was 128 MiB of checked
/// byte reads for one counted instruction.
#[test]
fn a_scan_stops_when_the_budget_is_spent_and_charges_all_of_it() {
    let mut memory = memory(4096);
    let started = Instant::now();
    for builtin in [Builtin::Memcmp, Builtin::Strncmp] {
        memory.charged_steps = 0;
        let result = call(
            builtin,
            &[BIG, BIG + (64 << 20), 64 << 20],
            &mut memory,
            1000,
        );
        if builtin == Builtin::Memcmp {
            assert!(matches!(result, Err(BuiltinError::Budget)), "{result:?}");
        } else {
            // Zero bytes end both strings at once.
            assert_eq!(result.unwrap(), 0);
        }
    }
    memory.charged_steps = 0;
    let result = call(
        Builtin::Memcmp,
        &[BIG, BIG + (64 << 20), 64 << 20],
        &mut memory,
        1000,
    );
    assert!(matches!(result, Err(BuiltinError::Budget)), "{result:?}");
    assert_eq!(memory.charged_steps, 1000);
    // An unterminated string: strlen and strcpy stop the same way.
    call(Builtin::Memset, &[BIG, 0x41, 1 << 20], &mut memory, STEPS).unwrap();
    memory.charged_steps = 0;
    let result = call(Builtin::Strlen, &[BIG], &mut memory, 1000);
    assert!(matches!(result, Err(BuiltinError::Budget)), "{result:?}");
    assert_eq!(memory.charged_steps, 1000);
    let result = call(Builtin::Strcpy, &[BUFFER, BIG], &mut memory, 1000);
    assert!(matches!(result, Err(BuiltinError::Budget)), "{result:?}");
    assert!(!memory.was_written(BUFFER, 4096));
    assert!(
        started.elapsed().as_secs() < 20,
        "bounded scans took {:?}",
        started.elapsed()
    );
}

#[test]
fn memcmp_compares_every_byte_it_is_asked_to() {
    let mut memory = memory(4096);
    // The only difference is past 64 MiB, where the scan used to stop and
    // answer "equal".
    let length = (64 << 20) + 4096;
    memory.write(BIG + length - 1, &[9]).unwrap();
    let result = call(
        Builtin::Memcmp,
        &[BIG, BIG + (128 << 20), length],
        &mut memory,
        STEPS,
    );
    assert_eq!(result.unwrap(), 9);
    let result = call(
        Builtin::Memcmp,
        &[BIG + (128 << 20), BIG, length],
        &mut memory,
        STEPS,
    );
    assert_eq!(result.unwrap(), (-9_i32) as u32 as u64);
}

#[test]
fn scans_fault_where_a_byte_at_a_time_scan_would() {
    let mut memory = memory(8);
    memory.init(BUFFER, b"aaaaaaaa");
    memory.init(OTHER, b"aaaaaaaa");
    // No terminator before the region ends.
    assert_eq!(
        fault_at(call(Builtin::Strlen, &[BUFFER], &mut memory, STEPS)),
        BUFFER + 8
    );
    assert_eq!(
        fault_at(call(Builtin::Strlen, &[BUFFER + 7], &mut memory, STEPS)),
        BUFFER + 8
    );
    // Equal to the end of both: the left byte is read first.
    assert_eq!(
        fault_at(call(Builtin::Strcmp, &[BUFFER, OTHER], &mut memory, STEPS)),
        BUFFER + 8
    );
    assert_eq!(
        fault_at(call(
            Builtin::Memcmp,
            &[OTHER, BUFFER, 9],
            &mut memory,
            STEPS
        )),
        OTHER + 8
    );
    // The right one ends first.
    assert_eq!(
        fault_at(call(
            Builtin::Memcmp,
            &[BUFFER, OTHER + 4, 9],
            &mut memory,
            STEPS
        )),
        OTHER + 8
    );
    // A difference, a terminator or the count before the end: no fault.
    assert_eq!(
        call(Builtin::Memcmp, &[BUFFER, OTHER, 8], &mut memory, STEPS).unwrap(),
        0
    );
    memory.init(OTHER + 3, b"b");
    assert_eq!(
        call(Builtin::Memcmp, &[BUFFER, OTHER, 64], &mut memory, STEPS).unwrap(),
        (-1_i32) as u32 as u64
    );
    memory.init(OTHER + 3, b"a");
    memory.init(BUFFER + 7, &[0]);
    memory.init(OTHER + 7, &[0]);
    assert_eq!(
        call(Builtin::Strlen, &[BUFFER], &mut memory, STEPS).unwrap(),
        7
    );
    assert_eq!(
        call(Builtin::Strcmp, &[BUFFER, OTHER], &mut memory, STEPS).unwrap(),
        0
    );
    assert_eq!(
        call(
            Builtin::Strcmp,
            &[BUFFER + 6, OTHER + 7],
            &mut memory,
            STEPS
        )
        .unwrap(),
        u64::from(b'a')
    );
    // Unmapped from the first byte.
    assert_eq!(fault_at(call(Builtin::Strlen, &[0], &mut memory, STEPS)), 0);
    assert_eq!(
        fault_at(call(Builtin::Strcmp, &[BUFFER, 0], &mut memory, STEPS)),
        0
    );
}

#[test]
fn pointers_and_lengths_at_the_ends_of_the_address_space_fault() {
    let mut memory = memory(4096);
    let top = u64::MAX;
    for (builtin, arguments) in [
        (Builtin::Strlen, vec![top]),
        (Builtin::Strlen, vec![top - 3]),
        (Builtin::Strcmp, vec![top, BUFFER]),
        (Builtin::Strcmp, vec![BUFFER, top]),
        (Builtin::Strncmp, vec![top - 1, top - 1, top]),
        (Builtin::Memcmp, vec![top - 1, BUFFER, 16]),
        (Builtin::Memcmp, vec![BUFFER, top, top]),
        (Builtin::Memcmp, vec![0, 0, top]),
        (Builtin::Memcpy, vec![BUFFER, top - 3, 8]),
        (Builtin::Memcpy, vec![top - 3, BUFFER, 8]),
        (Builtin::Memcpy, vec![BUFFER, OTHER, top]),
        (Builtin::Memmove, vec![BUFFER, BUFFER + 1, top]),
        (Builtin::Memmove, vec![top, top - 1, 2]),
        (Builtin::Memset, vec![top, 0, 1]),
        (Builtin::Memset, vec![BUFFER, 0, top]),
        (Builtin::Memset, vec![0, 0, 1]),
        (Builtin::Strcpy, vec![BUFFER, top]),
        (Builtin::Strcpy, vec![top, BUFFER]),
    ] {
        let result = call(builtin, &arguments, &mut memory, STEPS);
        assert!(
            matches!(result, Err(BuiltinError::Memory(MemoryError::Fault { .. }))),
            "{builtin:?} {arguments:x?}: {result:?}"
        );
    }
    // Lengths over the written bound are that bound's stop.
    let mut bounded = Memory::new(super::super::memory::Loader::new(None), 4096, u64::MAX / 2);
    let result = call(Builtin::Memset, &[BUFFER, 0, top], &mut bounded, STEPS);
    assert!(
        matches!(result, Err(BuiltinError::Memory(MemoryError::WriteLimit))),
        "{result:?}"
    );
    // Allocation sizes that cannot be: NULL, never a host allocation.
    let mut heap = Heap::new(1 << 20);
    for (builtin, arguments) in [
        (Builtin::Malloc, vec![top]),
        (Builtin::Malloc, vec![(1 << 20) + 1]),
        (Builtin::Calloc, vec![top, top]),
        (Builtin::Calloc, vec![1 << 32, 1 << 32]),
        (Builtin::Calloc, vec![2, 1 << 20]),
    ] {
        let result = run(builtin, &arguments, &mut memory, &mut heap, STEPS);
        assert_eq!(result.unwrap(), 0, "{builtin:?} {arguments:x?}");
    }
    assert_eq!(memory.resident_pages(), 0);
    let block = run(Builtin::Malloc, &[1 << 20], &mut memory, &mut heap, STEPS).unwrap();
    assert_eq!(block, HEAP_BASE);
    assert_eq!(memory.resident_pages(), 0);
    for pointer in [top, 1, block + 1] {
        let result = run(Builtin::Free, &[pointer], &mut memory, &mut heap, STEPS);
        assert!(
            matches!(result, Err(BuiltinError::BadFree(_))),
            "{result:?}"
        );
    }
}

#[test]
fn overlapping_moves_copy_as_memmove_does_in_both_directions() {
    // Longer than one chunk, so the chunk order matters.
    let length = 3 * CHUNK + 123;
    let pattern: Vec<u8> = (0..length + 4096)
        .map(|index| (index * 7 + 3) as u8)
        .collect();
    for (destination, source) in [(1000_usize, 0_usize), (0, 1000), (0, 1), (1, 0), (5, 5)] {
        for builtin in [Builtin::Memmove, Builtin::Memcpy] {
            let mut memory = memory(1 << 20);
            memory.init(BUFFER, &pattern);
            let returned = call(
                builtin,
                &[
                    BUFFER + destination as u64,
                    BUFFER + source as u64,
                    length as u64,
                ],
                &mut memory,
                STEPS,
            )
            .unwrap();
            assert_eq!(returned, BUFFER + destination as u64);
            let mut expected = pattern.clone();
            expected.copy_within(source..source + length, destination);
            let mut actual = vec![0; pattern.len()];
            memory.read(BUFFER, &mut actual, Access::Read).unwrap();
            assert!(
                actual == expected,
                "{builtin:?} to +{destination} from +{source}"
            );
        }
    }
}

#[test]
fn a_passed_deadline_stops_a_built_in() {
    let mut memory = memory(4096);
    memory.set_deadline(Some(Instant::now()));
    for (builtin, arguments) in [
        (Builtin::Memset, vec![BIG, 1, 1 << 20]),
        (Builtin::Memcpy, vec![BIG, BIG + (64 << 20), 1 << 20]),
        (Builtin::Memcmp, vec![BIG, BIG + (64 << 20), 1 << 20]),
        (Builtin::Strlen, vec![BUFFER]),
    ] {
        let result = call(builtin, &arguments, &mut memory, STEPS);
        assert!(
            matches!(result, Err(BuiltinError::Memory(MemoryError::Deadline))),
            "{builtin:?}: {result:?}"
        );
    }
    memory.set_deadline(None);
    call(Builtin::Strlen, &[BUFFER], &mut memory, STEPS).unwrap();
}
