//! Tests of the stack canary pass on hand-written x86-64 System V code.

use crate::decompile::emit::tests::{check_citations, check_traces, run, side, text};
use crate::decompile::ssa_build::tests::{
    absolute, based, block, branch, compare, constant, function, load, read, store, write,
};
use crate::decompile::structure_check::{self, TextCheck};
use crate::ir::{Effect, EffectiveAddress, EffectiveAddressParts, FunctionIr};

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

/// `fs:[0x28]`, the System V x86-64 stack guard.
fn guard() -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: Some("fs".to_owned()),
        absolute: None,
        displacement: 0x28,
        ..absolute(0).into_parts()
    })
}

/// A protected function: the prologue copies the guard to `rsp - 0x10`,
/// the body stores `rdi` to `0x2000`, the epilogue compares the copy with
/// the guard and goes to a block that stores 1 to `0x3000` when they
/// differ (where `__stack_chk_fail` would be called).
fn protected(check: Effect) -> FunctionIr {
    function(vec![
        block(
            0,
            &[0x20, 6],
            vec![
                write("rax", load(guard())),
                store(based("rsp", -0x10), read("rax")),
                store(absolute(0x2000), read("rdi")),
                write("rdx", load(based("rsp", -0x10))),
                check,
                branch(0x20, Some("ne")),
            ],
        ),
        block(6, &[], vec![write("rax", constant(5)), ret()]),
        block(
            0x20,
            &[],
            vec![
                store(absolute(0x3000), constant(1)),
                write("rax", constant(0)),
                ret(),
            ],
        ),
    ])
}

#[test]
fn an_intact_canary_check_is_folded_and_its_copy_is_not_printed() {
    let ir = protected(compare(read("rdx"), load(guard())));
    let output = run(&ir, Some(side("elf", "x86_64")));
    check_citations("canary", &output);
    // The IR's own run keeps the canary intact: the tree matches it.
    assert!(check_traces("canary", &ir, &output) > 0);
    match structure_check::check(&ir, &output, 1..9) {
        TextCheck::Passed { compared } => assert!(compared > 0),
        other => panic!("{other:?}\n{}", text(&output)),
    }
    let printed = text(&output);
    assert_eq!(
        printed,
        "// assumes: the stack canary at fs:0x28 is intact: its copy in the frame and its checks are not shown\n\
         uint64_t sub_0(uint64_t rdi) {\n\
         \x20   *(uint64_t*)0x2000 = rdi;\n\
         \x20   return 5;\n\
         }"
    );
    // The block reached when the canary differs is gone from the HIR; the
    // IR keeps it, and the check, whole.
    let function = output.ssa.hir().unwrap();
    assert_eq!(output.ir.blocks.len(), 3);
    assert!(
        function.blocks.iter().all(|block| block.start != 0x20),
        "{:?}",
        function
            .blocks
            .iter()
            .map(|block| block.start)
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_canary_slot_read_elsewhere_keeps_every_check() {
    // The copy is also stored to 0x2008: the reload has another reader,
    // so nothing is folded and the text shows the check.
    let mut ir = protected(compare(read("rdx"), load(guard())));
    ir.blocks[1] = block(
        6,
        &[],
        vec![
            store(absolute(0x2008), read("rdx")),
            write("rax", constant(5)),
            ret(),
        ],
    );
    let output = run(&ir, Some(side("elf", "x86_64")));
    assert!(check_traces("canary read", &ir, &output) > 0);
    let printed = text(&output);
    assert!(printed.contains("fs_base + 0x28"), "{printed}");
    assert!(!printed.contains("stack canary"), "{printed}");
}

#[test]
fn a_comparison_with_another_slot_is_not_a_canary_check() {
    // The reload comes from `rsp - 0x18`, which the guard was not copied
    // to.
    let ir = function(vec![
        block(
            0,
            &[0x20, 6],
            vec![
                write("rax", load(guard())),
                store(based("rsp", -0x10), read("rax")),
                store(based("rsp", -0x18), read("rdi")),
                write("rdx", load(based("rsp", -0x18))),
                compare(read("rdx"), load(guard())),
                branch(0x20, Some("ne")),
            ],
        ),
        block(6, &[], vec![write("rax", constant(5)), ret()]),
        block(0x20, &[], vec![write("rax", constant(0)), ret()]),
    ]);
    let output = run(&ir, Some(side("elf", "x86_64")));
    assert!(check_traces("other slot", &ir, &output) > 0);
    let printed = text(&output);
    assert!(printed.contains("fs_base + 0x28"), "{printed}");
}

#[test]
fn more_guard_copies_than_a_protected_frame_makes_fold_nothing() {
    // Five copies of the guard into five slots (a protected frame makes
    // one): the pass leaves the function alone and the check is printed.
    let mut prologue: Vec<Effect> = Vec::new();
    for index in 0..5i64 {
        prologue.push(write("rax", load(guard())));
        prologue.push(store(based("rsp", -0x10 - 8 * index), read("rax")));
    }
    prologue.extend([
        write("rdx", load(based("rsp", -0x10))),
        compare(read("rdx"), load(guard())),
        branch(0x20, Some("ne")),
    ]);
    let ir = function(vec![
        block(0, &[0x20, 0x10], prologue),
        block(0x10, &[], vec![write("rax", constant(5)), ret()]),
        block(0x20, &[], vec![write("rax", constant(0)), ret()]),
    ]);
    let output = run(&ir, Some(side("elf", "x86_64")));
    assert!(check_traces("five copies", &ir, &output) > 0);
    let printed = text(&output);
    assert!(printed.contains("fs_base + 0x28"), "{printed}");
    assert!(!printed.contains("stack canary"), "{printed}");
}
