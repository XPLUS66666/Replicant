//! Tests of loads folded past stores of other bytes. Each fixture runs
//! through the native pipeline; the tree is run against the IR's trace and
//! the printed text by the mechanised check, which evaluates a moved load
//! where the text reads it and fails if a store in between wrote its bytes.

use crate::decompile::emit::tests::{check_citations, check_traces, run, side, text};
use crate::decompile::pipeline::Output;
use crate::decompile::ssa_build::tests::{
    absolute, add, based, block, constant, function, load, read, store, write,
};
use crate::decompile::structure_check::{self, TextCheck};
use crate::ir::{Effect, FunctionIr};

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

fn checked(name: &str, ir: &FunctionIr) -> (Output, String) {
    let output = run(ir, Some(side("pe", "x86_64")));
    check_citations(name, &output);
    assert!(
        check_traces(name, ir, &output) > 0,
        "{name}: no trace compared"
    );
    match structure_check::check(ir, &output, 1..9) {
        TextCheck::Passed { compared } => assert!(compared > 0, "{name}: nothing compared"),
        other => panic!("{name}: {other:?}\n{}", text(&output)),
    }
    let printed = text(&output);
    (output, printed)
}

fn body(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.starts_with("//"))
        .skip(1)
        .map(str::trim)
        .collect()
}

/// `rax = *(rcx + 8); <store>; return rax;`
fn load_store_return(stored: Effect) -> FunctionIr {
    function(vec![block(
        0,
        &[],
        vec![write("rax", load(based("rcx", 8))), stored, ret()],
    )])
}

#[test]
fn a_load_is_folded_past_a_store_to_other_bytes_of_the_same_base() {
    // The load reads bytes 8..16 of rcx, the store writes 16..24: the
    // return reads what the load read.
    let ir = load_store_return(store(based("rcx", 0x10), constant(5)));
    let (_, printed) = checked("past a disjoint store", &ir);
    assert_eq!(
        body(&printed),
        [
            "*(uint64_t*)(rcx + 0x10) = 5;",
            "return *(uint64_t*)(rcx + 8);",
            "}"
        ],
        "{printed}"
    );

    // Bytes 0..8 end where the load starts: still disjoint.
    let ir = load_store_return(store(based("rcx", 0), constant(5)));
    let (_, printed) = checked("adjacent below", &ir);
    assert!(
        printed.contains("return *(uint64_t*)(rcx + 8);"),
        "{printed}"
    );
}

#[test]
fn a_store_that_may_write_the_loaded_bytes_keeps_the_load_before_it() {
    // Overlap: a store of 8 bytes at rcx + 4 writes bytes 8..12 of the load.
    let ir = load_store_return(store(based("rcx", 4), constant(5)));
    let (_, printed) = checked("overlapping store", &ir);
    assert!(
        printed.contains("uint64_t v1 = *(uint64_t*)(rcx + 8);"),
        "{printed}"
    );
    // Another pointer: rdx may equal rcx + 8.
    let ir = load_store_return(store(based("rdx", 0), constant(5)));
    let (_, printed) = checked("other base", &ir);
    assert!(
        printed.contains("uint64_t v1 = *(uint64_t*)(rcx + 8);"),
        "{printed}"
    );
    // A constant address against a pointer: unknown.
    let ir = load_store_return(store(absolute(0x2000), constant(5)));
    let (_, printed) = checked("absolute store", &ir);
    assert!(
        printed.contains("uint64_t v1 = *(uint64_t*)(rcx + 8);"),
        "{printed}"
    );
}

#[test]
fn constant_addresses_are_compared_by_their_bytes() {
    // Load 8 bytes at 0x2000, store at 0x2008 (disjoint) and at 0x2004
    // (overlapping bytes 0x2004..0x2008).
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rax", load(absolute(0x2000))),
            store(absolute(0x2008), constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("absolute disjoint", &ir);
    assert!(printed.contains("return *(uint64_t*)0x2000;"), "{printed}");
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rax", load(absolute(0x2000))),
            store(absolute(0x2004), constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("absolute overlapping", &ir);
    assert!(
        printed.contains("uint64_t v1 = *(uint64_t*)0x2000;"),
        "{printed}"
    );
}

#[test]
fn a_store_through_a_reassigned_register_is_another_base() {
    // `rax = *(rcx + 8); rcx = rcx + 0x10; *(rcx - 8) = 1; return rax;`
    // The store writes rcx_entry + 8: exactly the loaded bytes. The two
    // addresses are chains of constants on the same entry value.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rax", load(based("rcx", 8))),
            write("rcx", add(read("rcx"), constant(0x10))),
            store(based("rcx", -8), constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("same bytes through a moved base", &ir);
    assert!(
        printed.contains("uint64_t v1 = *(uint64_t*)(rcx + 8);"),
        "{printed}"
    );
}

#[test]
fn a_store_into_the_own_frame_misses_loads_through_pointers() {
    // `rsp -= 0x38; rax = *(rcx + 8); *(rsp + 0x20) = 1; rsp += 0x38;
    // return rax;` The store writes entry offsets -0x18..-0x10, below the
    // entry stack pointer, and no frame address is used as a value: rcx
    // cannot point there.
    let frame = |escape: bool| {
        let mut effects = vec![
            write("rsp", add(read("rsp"), constant((-0x38i64) as u64))),
            write("rax", load(based("rcx", 8))),
            store(based("rsp", 0x20), constant(1)),
        ];
        if escape {
            // The address of the slot is stored to a global: anything may
            // write through it later, and nothing proves rcx is not it.
            effects.insert(1, store(absolute(0x2000), add(read("rsp"), constant(0x20))));
        }
        effects.push(write("rsp", add(read("rsp"), constant(0x38))));
        effects.push(ret());
        function(vec![block(0, &[], effects)])
    };
    let (_, printed) = checked("private frame store", &frame(false));
    assert!(
        printed.contains("return *(uint64_t*)(rcx + 8);"),
        "{printed}"
    );
    let (_, printed) = checked("escaped frame store", &frame(true));
    assert!(
        printed.contains("uint64_t v1 = *(uint64_t*)(rcx + 8);"),
        "{printed}"
    );
}

/// `rax = *(rcx + 8); *(rsp + offset) = 1; return rax;` with no frame
/// allocated: `offset` is relative to the entry stack pointer.
fn above_entry(offset: i64) -> FunctionIr {
    function(vec![block(
        0,
        &[],
        vec![
            write("rax", load(based("rcx", 8))),
            store(based("rsp", offset), constant(1)),
            ret(),
        ],
    )])
}

#[test]
fn the_microsoft_x64_home_space_is_the_function_own() {
    // Entry offsets 8..0x28 are the 32 bytes of home space the caller
    // reserves for the callee: offsets 8 and 0x20 (bytes 0x20..0x28) are
    // in it.
    for offset in [8, 0x20] {
        let (_, printed) = checked("home space store", &above_entry(offset));
        assert!(
            printed.contains("return *(uint64_t*)(rcx + 8);"),
            "{offset:#x}: {printed}"
        );
    }
}

fn binary(
    op: crate::ir::BinaryOp,
    left: crate::ir::Value,
    right: crate::ir::Value,
) -> crate::ir::Value {
    crate::ir::Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits: 64,
    }
}

#[test]
fn a_store_through_a_realigned_stack_pointer_may_write_a_frame_slot() {
    // `rbp = rsp; rsp &= -16; rsp -= 0x20; rax = *(rbp - 0x10);
    // *(rsp + 0x18) = 1; rsp = rbp; return rax;` At entry rsp is 8 modulo
    // 16 (the call pushed the return address onto a 16-byte aligned
    // stack), so `rsp & -16` is entry - 8 and the store writes entry -
    // 0x10: the very bytes loaded. The store's address is the realigned
    // stack pointer plus a constant, not the entry value plus one, and must
    // not count as unrelated to the frame.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rbp", read("rsp")),
            write(
                "rsp",
                binary(
                    crate::ir::BinaryOp::And,
                    read("rsp"),
                    constant((-16i64) as u64),
                ),
            ),
            write("rsp", add(read("rsp"), constant((-0x20i64) as u64))),
            write("rax", load(based("rbp", -0x10))),
            store(based("rsp", 0x18), constant(1)),
            write("rsp", read("rbp")),
            ret(),
        ],
    )]);
    let (_, printed) = checked("realigned frame store", &ir);
    assert!(
        !printed.contains("return *(uint64_t*)"),
        "the load must be read before the store: {printed}"
    );
    // A variable amount taken off the stack pointer (`alloca`) likewise.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rax", load(based("rsp", -0x20))),
            write(
                "rsp",
                binary(crate::ir::BinaryOp::Subtract, read("rsp"), read("rdx")),
            ),
            store(based("rsp", 0), constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("alloca frame store", &ir);
    assert!(
        !printed.contains("return *(uint64_t*)"),
        "the load must be read before the store: {printed}"
    );
}

#[test]
fn the_home_space_is_not_private_once_the_entry_stack_pointer_escapes() {
    // `*(0x2000) = rsp; rdx = *(0x2000); rax = *(rdx + 8); *(rsp + 8) = 1;
    // return rax;` rdx is the entry stack pointer, read back from memory:
    // the load reads the home slot the store writes.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            store(absolute(0x2000), read("rsp")),
            write("rdx", load(absolute(0x2000))),
            write("rax", load(based("rdx", 8))),
            store(based("rsp", 8), constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("escaped entry stack pointer", &ir);
    assert!(
        !printed.contains("return *(uint64_t*)"),
        "the load must be read before the store: {printed}"
    );
}

#[test]
fn a_store_above_the_home_space_is_not_private() {
    // Entry offset 0x28 is the caller's fifth argument slot, offset 0 the
    // return address: neither is given to the callee as scratch.
    for offset in [0, 0x28, 0x30] {
        let (_, printed) = checked("caller side store", &above_entry(offset));
        assert!(
            printed.contains("uint64_t v1 = *(uint64_t*)(rcx + 8);"),
            "{offset:#x}: {printed}"
        );
    }
}
