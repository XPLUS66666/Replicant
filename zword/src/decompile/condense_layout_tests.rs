//! Tests of the shorter layouts: guard clauses, a `void` function's last
//! `return;`, calls folded into arguments and pure values printed at their
//! one reader in another block. Each fixture runs through the native
//! pipeline; the tree is run against the IR's trace and the printed text by
//! the mechanised check. The expected text is written out by hand.

use crate::decompile::emit::tests::{check_citations, check_traces, run, side, text};
use crate::decompile::ssa_build::tests::{
    absolute, block, branch, call, compare, constant, function, read, store, write,
};
use crate::decompile::structure_check::{self, TextCheck};
use crate::ir::{BinaryOp, CallConvention, Effect, FunctionIr, Value};

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

/// A Microsoft x64 call to `address`.
fn call_to(address: u64) -> Effect {
    match call(CallConvention::MicrosoftX64, None) {
        Effect::AbiCall {
            convention,
            link_address,
            go_evidence,
            ..
        } => Effect::AbiCall {
            target: crate::ir::ControlTarget::Direct { address },
            convention,
            link_address,
            go_evidence,
        },
        other => other,
    }
}

fn checked(name: &str, ir: &FunctionIr) -> String {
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
    text(&output)
}

fn body(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.starts_with("//"))
        .skip(1)
        .map(str::trim)
        .collect()
}

#[test]
fn the_short_way_out_is_printed_first() {
    // `if (rcx != 0) { *0x2000 = 1; *0x2008 = 2; return 5; } return 7;`
    let ir = function(vec![
        block(
            0,
            &[0x10, 2],
            vec![compare(read("rcx"), constant(0)), branch(0x10, Some("e"))],
        ),
        block(
            2,
            &[],
            vec![
                store(absolute(0x2000), constant(1)),
                store(absolute(0x2008), constant(2)),
                write("rax", constant(5)),
                ret(),
            ],
        ),
        block(0x10, &[], vec![write("rax", constant(7)), ret()]),
    ]);
    let printed = checked("guard clause", &ir);
    assert_eq!(
        body(&printed),
        [
            "if (rcx == 0) return 7;",
            "*(uint64_t*)0x2000 = 1;",
            "*(uint64_t*)0x2008 = 2;",
            "return 5;",
            "}"
        ],
        "{printed}"
    );
}

#[test]
fn a_void_function_ends_at_its_brace() {
    // `*0x2000 = rcx; return;` with rax never written: nothing is returned.
    let ir = function(vec![block(
        0,
        &[],
        vec![store(absolute(0x2000), read("rcx")), ret()],
    )]);
    let printed = checked("trailing return", &ir);
    assert!(printed.contains("void sub_"), "{printed}");
    assert_eq!(
        body(&printed),
        ["*(uint64_t*)0x2000 = rcx;", "}"],
        "{printed}"
    );
}

#[test]
fn a_call_result_read_once_as_an_argument_prints_inside_the_call() {
    // `rcx = 3; rax = f(rcx); rcx = rax; rax = g(rcx); return rax;`
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rcx", constant(3)),
            call_to(0x9000),
            write("rcx", read("rax")),
            call_to(0x9100),
            ret(),
        ],
    )]);
    let printed = checked("call in arguments", &ir);
    assert_eq!(
        body(&printed),
        ["return sub_9100(sub_9000(3));", "}"],
        "{printed}"
    );
    // The same callee twice stays two statements: `f(f(3))` would read as
    // one call to an agent and nests a callee in itself.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rcx", constant(3)),
            call_to(0x9000),
            write("rcx", read("rax")),
            call_to(0x9000),
            ret(),
        ],
    )]);
    let printed = checked("same callee", &ir);
    assert_eq!(
        body(&printed),
        ["uint64_t v1 = sub_9000(3);", "return sub_9000(v1);", "}"],
        "{printed}"
    );
}

#[test]
fn a_pure_value_read_once_in_another_block_is_printed_there() {
    // `rax = rcx * rdx; if (r8 != 0) *0x2000 = rax; return 0;`. The product
    // of two entry values never changes: it is printed in the store.
    let product = Value::Binary {
        op: BinaryOp::Multiply,
        left: Box::new(read("rcx")),
        right: Box::new(read("rdx")),
        bits: 64,
    };
    let ir = function(vec![
        block(
            0,
            &[0x10, 3],
            vec![
                write("r9", product),
                compare(read("r8"), constant(0)),
                branch(0x10, Some("e")),
            ],
        ),
        block(3, &[0x10], vec![store(absolute(0x2000), read("r9"))]),
        block(0x10, &[], vec![write("rax", constant(0)), ret()]),
    ]);
    let printed = checked("one reader elsewhere", &ir);
    assert!(
        printed.contains("*(uint64_t*)0x2000 = rcx * rdx;"),
        "{printed}"
    );
    assert!(!printed.contains("v1"), "{printed}");
}

#[test]
fn calls_fold_into_call_arguments_one_level_deep() {
    // `rax = f(3); rax = g(rax); *0x2000 = h(rax); return 0;`: each result
    // is read once, by the next call, the last by the store. `f` folds into
    // `g`; `g`, holding `f`, does not fold into `h`'s arguments, and `h`
    // folds into the store.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rcx", constant(3)),
            call_to(0x9000),
            write("rcx", read("rax")),
            call_to(0x9100),
            write("rcx", read("rax")),
            call_to(0x9200),
            store(absolute(0x2000), read("rax")),
            write("rax", constant(0)),
            ret(),
        ],
    )]);
    let printed = checked("chained calls", &ir);
    assert_eq!(
        body(&printed),
        [
            "uint64_t v1 = sub_9100(sub_9000(3));",
            "*(uint64_t*)0x2000 = sub_9200(v1);",
            "return 0;",
            "}"
        ],
        "{printed}"
    );
}

#[test]
fn a_load_of_a_constant_address_is_read_again_inside_another_address() {
    // `rax = *0x2000; rcx = *(rax + 8); return rax + rcx;`: nothing writes
    // memory, so `*(uint64_t*)0x2000` reads the same at both readers, one
    // of which is the address of the second load.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write(
                "rax",
                crate::decompile::ssa_build::tests::load(absolute(0x2000)),
            ),
            write(
                "rcx",
                crate::decompile::ssa_build::tests::load(
                    crate::decompile::ssa_build::tests::based("rax", 8),
                ),
            ),
            write(
                "rax",
                crate::decompile::ssa_build::tests::add(read("rax"), read("rcx")),
            ),
            ret(),
        ],
    )]);
    let printed = checked("global in address", &ir);
    assert_eq!(
        body(&printed),
        [
            "return *(uint64_t*)0x2000 + *(uint64_t*)(*(uint64_t*)0x2000 + 8);",
            "}"
        ],
        "{printed}"
    );
}

#[test]
fn the_link_register_save_is_hidden_like_a_callee_saved_register() {
    // AArch64: `sp -= 0x10; [sp + 8] = x30; [0x2000] = x0; sp += 0x10;
    // ret`. Only the return reads the saved return address back.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write(
                "sp",
                crate::decompile::ssa_build::tests::add(read("sp"), constant((-0x10i64) as u64)),
            ),
            store(
                crate::decompile::ssa_build::tests::based("sp", 8),
                read("x30"),
            ),
            store(absolute(0x2000), read("x0")),
            write(
                "sp",
                crate::decompile::ssa_build::tests::add(read("sp"), constant(0x10)),
            ),
            ret(),
        ],
    )]);
    let output = run(&ir, Some(side("elf", "aarch64")));
    check_citations("link register", &output);
    assert!(check_traces("link register", &ir, &output) > 0);
    let printed = text(&output);
    assert!(printed.contains("saves of x30 not shown"), "{printed}");
    assert!(!printed.contains("= x30;"), "{printed}");
    assert!(printed.contains("*(uint64_t*)0x2000 = x0;"), "{printed}");
}
