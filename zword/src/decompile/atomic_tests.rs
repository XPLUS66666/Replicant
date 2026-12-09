//! Tests of exclusive-pair retry loops and compare-and-swap.
//!
//! Programs are the sequences compilers emit for an atomic add without LSE
//! (`ldaxr x8, [x0]; add x8, x8, x1; stlxr w9, x8, [x0]; cbnz w9, loop`)
//! and for a CAS. Expected texts follow the Arm ARM: a store-exclusive
//! status of 0 means the store happened, CBNZ branches on a non-zero
//! register. The CAS lowering is also compared with the IR evaluator on
//! several seeds, which models CAS on its own.

use super::*;
use crate::decompile::emit::tests::{check_citations, check_traces, run, side, text};
use crate::decompile::ssa_build::tests::{
    add, based, function, instruction, load, read, read_bits, slice, store, write,
};
use crate::ir::{Aarch64Condition, Effect, FunctionIr, IrBlock, LiftStatus};

fn ret() -> Effect {
    Effect::RegisterReturn {
        target: read("x30"),
    }
}

fn store_exclusive() -> Effect {
    Effect::Aarch64StoreExclusive {
        status: slice("x9", 0, 32),
        value: read("x8"),
        address: based("x0", 0),
        bits: 64,
    }
}

/// loop: x8 = [x0]; x8 += x1; stxr w9, x8, [x0]; `test`; then `tail`.
fn retry_loop(test: Effect, tail: Vec<Effect>) -> FunctionIr {
    let mut ir = function(vec![
        IrBlock {
            start: 0x1000,
            successors: vec![0x1000, 0x1004],
            instructions: vec![
                instruction(
                    0x1000,
                    LiftStatus::Exact,
                    vec![write("x8", load(based("x0", 0)))],
                ),
                instruction(
                    0x1001,
                    LiftStatus::Exact,
                    vec![write("x8", add(read("x8"), read("x1")))],
                ),
                instruction(0x1002, LiftStatus::Exact, vec![store_exclusive()]),
                instruction(0x1003, LiftStatus::Exact, vec![test]),
            ],
        },
        IrBlock {
            start: 0x1004,
            successors: Vec::new(),
            instructions: tail
                .into_iter()
                .enumerate()
                .map(|(index, effect)| {
                    instruction(0x1004 + index as u64, LiftStatus::Exact, vec![effect])
                })
                .collect(),
        },
    ]);
    ir.entry = 0x1000;
    ir
}

fn cbnz_w9() -> Effect {
    Effect::Aarch64Branch {
        target: 0x1000,
        condition: Aarch64Condition::Zero {
            value: read_bits("x9", 32),
            negate: true,
        },
    }
}

fn assumed(output: &crate::decompile::pipeline::Output) -> bool {
    let function = output.ssa.hir().unwrap();
    if let Err(error) = function.validate() {
        panic!("invalid HIR: {error}\n{}", text(output));
    }
    function
        .assumptions
        .iter()
        .any(|known| known.kind == AssumptionKind::ExclusiveStoreSucceeds)
}

#[test]
fn a_retried_store_exclusive_is_the_store_of_its_successful_iteration() {
    let ir = retry_loop(cbnz_w9(), vec![write("x0", read("x8")), ret()]);
    let output = run(&ir, Some(side("elf", "aarch64")));
    let shown = text(&output);
    assert!(!shown.contains("store_exclusive"), "{shown}");
    assert!(!shown.contains("while"), "{shown}");
    // One load, the sum, one store of it, and the sum returned.
    assert!(shown.contains("*(uint64_t*)x0 + x1"), "{shown}");
    assert!(shown.contains("*(uint64_t*)x0 = v1;"), "{shown}");
    assert!(shown.contains("return v1;"), "{shown}");
    assert!(
        shown.contains("retried exclusive stores succeed"),
        "{shown}"
    );
    assert!(assumed(&output));
    check_citations("ll/sc add", &output);
}

#[test]
fn a_store_exclusive_whose_status_is_used_otherwise_stays() {
    // The status is the function's result: whether the store happened is
    // what the caller sees, and it is not determined.
    let ir = function(vec![IrBlock {
        start: 0,
        successors: Vec::new(),
        instructions: vec![
            instruction(0, LiftStatus::Exact, vec![write("x8", read("x1"))]),
            instruction(1, LiftStatus::Exact, vec![store_exclusive()]),
            instruction(2, LiftStatus::Exact, vec![write("x0", read("x9"))]),
            instruction(3, LiftStatus::Exact, vec![ret()]),
        ],
    }]);
    let output = run(&ir, Some(side("elf", "aarch64")));
    let shown = text(&output);
    assert!(
        shown.contains("__aarch64_store_exclusive_bits64"),
        "{shown}"
    );
    assert!(!assumed(&output));
}

#[test]
fn compare_and_swap_is_a_load_a_compare_and_a_store() {
    // CASAL x2, x3, [x0]; mov x0, x2; ret.
    let ir = function(vec![IrBlock {
        start: 0,
        successors: Vec::new(),
        instructions: vec![
            instruction(
                0,
                LiftStatus::Exact,
                vec![Effect::Aarch64CompareAndSwap {
                    compare: slice("x2", 0, 64),
                    value: read("x3"),
                    address: based("x0", 0),
                    bits: 64,
                }],
            ),
            instruction(1, LiftStatus::Exact, vec![write("x0", read("x2"))]),
            instruction(2, LiftStatus::Exact, vec![ret()]),
        ],
    }]);
    let output = run(&ir, Some(side("elf", "aarch64")));
    let shown = text(&output);
    assert!(!shown.contains("compare_and_swap"), "{shown}");
    assert!(shown.contains("== x2"), "{shown}");
    assert!(shown.contains("? x3 : "), "{shown}");
    assert!(check_traces("cas", &ir, &output) > 0, "{shown}");

    // The 32-bit form compares the low word and zero-extends the old one.
    let ir = function(vec![IrBlock {
        start: 0,
        successors: Vec::new(),
        instructions: vec![
            instruction(
                0,
                LiftStatus::Exact,
                vec![Effect::Aarch64CompareAndSwap {
                    compare: slice("x2", 0, 32),
                    value: read_bits("x3", 32),
                    address: based("x0", 0),
                    bits: 32,
                }],
            ),
            instruction(1, LiftStatus::Exact, vec![write("x0", read("x2"))]),
            instruction(2, LiftStatus::Exact, vec![ret()]),
        ],
    }]);
    let output = run(&ir, Some(side("elf", "aarch64")));
    let shown = text(&output);
    assert!(shown.contains("*(uint32_t*)x0"), "{shown}");
    assert!(check_traces("cas32", &ir, &output) > 0, "{shown}");
}

#[test]
fn many_retry_pairs_cost_linear_work() {
    // loop: x8 = [x0]; then `count` blocks, each `stxr w9, x8, [x0];
    // cbnz w9, loop`, one after the other. The loop head dominates every
    // store's block at a growing depth, and every store looks up its
    // variables; neither may cost the depth or the variable count per store.
    let count: u64 = 1_000;
    let mut blocks = vec![IrBlock {
        start: 0x1000,
        successors: vec![0x1001],
        instructions: vec![instruction(
            0x1000,
            LiftStatus::Exact,
            vec![write("x8", load(based("x0", 0)))],
        )],
    }];
    for index in 0..count {
        let start = 0x1001 + 2 * index;
        blocks.push(IrBlock {
            start,
            successors: vec![0x1000, start + 2],
            instructions: vec![
                instruction(start, LiftStatus::Exact, vec![store_exclusive()]),
                instruction(start + 1, LiftStatus::Exact, vec![cbnz_w9()]),
            ],
        });
    }
    let end = 0x1001 + 2 * count;
    blocks.push(IrBlock {
        start: end,
        successors: Vec::new(),
        instructions: vec![instruction(end, LiftStatus::Exact, vec![ret()])],
    });
    let mut ir = function(blocks);
    ir.entry = 0x1000;
    WORK.with(|work| work.set(0));
    let output = run(&ir, Some(side("elf", "aarch64")));
    let work = WORK.with(|work| work.get());
    eprintln!("atomic work: {work}");
    assert!(assumed(&output), "{}", text(&output));
    assert!(
        work <= 40 * count,
        "{work} variable and dominator steps for {count} retry pairs"
    );
}

#[test]
fn each_retry_loop_of_a_function_is_judged_on_its_own() {
    // Two LL/SC loops one after the other. The first is retried and nothing
    // else reads its status. The second also stores its status to [x4] on
    // every iteration, failed ones included, so how often it failed is
    // visible in memory and its store-exclusive must stay an effect. (The
    // status after the loop needs no such care: the loop only exits on 0.)
    let second_store = Effect::Aarch64StoreExclusive {
        status: slice("x10", 0, 32),
        value: read("x8"),
        address: based("x2", 0),
        bits: 64,
    };
    let mut ir = function(vec![
        IrBlock {
            start: 0x1000,
            successors: vec![0x1000, 0x1004],
            instructions: vec![
                instruction(
                    0x1000,
                    LiftStatus::Exact,
                    vec![write("x8", load(based("x0", 0)))],
                ),
                instruction(
                    0x1001,
                    LiftStatus::Exact,
                    vec![write("x8", add(read("x8"), read("x1")))],
                ),
                instruction(0x1002, LiftStatus::Exact, vec![store_exclusive()]),
                instruction(0x1003, LiftStatus::Exact, vec![cbnz_w9()]),
            ],
        },
        IrBlock {
            start: 0x1004,
            successors: vec![0x1004, 0x1009],
            instructions: vec![
                instruction(
                    0x1004,
                    LiftStatus::Exact,
                    vec![write("x8", load(based("x2", 0)))],
                ),
                instruction(
                    0x1005,
                    LiftStatus::Exact,
                    vec![write("x8", add(read("x8"), read("x3")))],
                ),
                instruction(0x1006, LiftStatus::Exact, vec![second_store]),
                instruction(
                    0x1007,
                    LiftStatus::Exact,
                    vec![store(based("x4", 0), read_bits("x10", 32))],
                ),
                instruction(
                    0x1008,
                    LiftStatus::Exact,
                    vec![Effect::Aarch64Branch {
                        target: 0x1004,
                        condition: Aarch64Condition::Zero {
                            value: read_bits("x10", 32),
                            negate: true,
                        },
                    }],
                ),
            ],
        },
        IrBlock {
            start: 0x1009,
            successors: Vec::new(),
            instructions: vec![instruction(0x1009, LiftStatus::Exact, vec![ret()])],
        },
    ]);
    ir.entry = 0x1000;
    let output = run(&ir, Some(side("elf", "aarch64")));
    let shown = text(&output);
    assert!(assumed(&output), "{shown}");
    // The first loop is one store of the sum to [x0].
    assert!(shown.contains("*(uint64_t*)x0 = "), "{shown}");
    // The second keeps its store-exclusive, once.
    assert_eq!(
        shown.matches("__aarch64_store_exclusive_bits64").count(),
        1,
        "{shown}"
    );
}
