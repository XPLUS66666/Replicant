//! Tests of the return-address signing pass.
//!
//! The programs are the prologues and epilogues clang and Apple clang emit
//! with `-mbranch-protection=pac-ret` and for arm64e (Arm ARM: PACIBSP is
//! PACIB X30, SP; AUTIBSP is AUTIB X30, SP; RETAB authenticates X30 with
//! key B and SP, then returns to it). Expected texts follow from the
//! architecture: under the pass's one assumption the authenticated value
//! is the return address the function was entered with, so nothing of the
//! signing is left; every other use keeps the effect.

use super::*;
use crate::decompile::emit::tests::{check_citations, run, side, text};
use crate::decompile::ssa_build::tests::{
    add, based, call, constant, function, instruction, load, read, slice, store, write,
};
use crate::ir::{
    Aarch64Condition, Aarch64TrapKind, CallConvention, Effect, IrBlock, LiftStatus, Value,
};

fn sp() -> Value {
    read("sp")
}

fn sign(key: Aarch64PacKey, modifier: Option<Value>) -> Effect {
    Effect::Aarch64PointerAuth {
        op: Aarch64PacOp::Sign,
        key,
        pointer: read("x30"),
        modifier: modifier.map(Box::new),
        modifier2: None,
        destination: Some(slice("x30", 0, 64)),
    }
}

fn authenticate(key: Aarch64PacKey, modifier: Option<Value>) -> Effect {
    Effect::Aarch64PointerAuth {
        op: Aarch64PacOp::Authenticate,
        key,
        pointer: read("x30"),
        modifier: modifier.map(Box::new),
        modifier2: None,
        destination: Some(slice("x30", 0, 64)),
    }
}

fn adjust_sp(by: i64) -> Effect {
    write("sp", add(read("sp"), constant(by as u64)))
}

fn ret() -> Effect {
    Effect::RegisterReturn {
        target: read("x30"),
    }
}

/// RETAB: the check, then the return to the unchanged X30.
fn retab() -> Vec<Effect> {
    vec![
        Effect::Aarch64PointerAuth {
            op: Aarch64PacOp::Authenticate,
            key: Aarch64PacKey::Ib,
            pointer: read("x30"),
            modifier: Some(Box::new(sp())),
            modifier2: None,
            destination: None,
        },
        ret(),
    ]
}

/// One instruction per entry at consecutive addresses, in one block.
fn program(instructions: Vec<Vec<Effect>>) -> FunctionIr {
    let instructions = instructions
        .into_iter()
        .enumerate()
        .map(|(index, effects)| {
            let status = if effects
                .iter()
                .any(|effect| matches!(effect, Effect::AbiCall { .. }))
            {
                LiftStatus::Partial
            } else {
                LiftStatus::Exact
            };
            instruction(0x1000 + index as u64, status, effects)
        })
        .collect();
    function(vec![IrBlock {
        start: 0x1000,
        successors: Vec::new(),
        instructions,
    }])
    .with_entry(0x1000)
}

trait WithEntry {
    fn with_entry(self, entry: u64) -> Self;
}

impl WithEntry for FunctionIr {
    fn with_entry(mut self, entry: u64) -> Self {
        self.entry = entry;
        self
    }
}

/// PACIBSP; STP X29, X30, [SP, #-16]!; ...; LDP X29, X30, [SP], #16;
/// AUTIBSP; RET, with `body` between the save and the restore.
fn framed(body: Vec<Vec<Effect>>, epilogue: Vec<Vec<Effect>>) -> FunctionIr {
    let mut instructions = vec![
        vec![sign(Aarch64PacKey::Ib, Some(sp()))],
        vec![adjust_sp(-16)],
        vec![store(based("sp", 8), read("x30"))],
        vec![store(based("sp", 0), read("x29"))],
    ];
    instructions.extend(body);
    instructions.push(vec![write("x29", load(based("sp", 0)))]);
    instructions.push(vec![write("x30", load(based("sp", 8)))]);
    instructions.push(vec![adjust_sp(16)]);
    instructions.extend(epilogue);
    program(instructions)
}

fn assumed(output: &crate::decompile::pipeline::Output) -> bool {
    let function = output.ssa.hir().unwrap();
    if let Err(error) = function.validate() {
        panic!(
            "invalid HIR: {error}
{}",
            text(output)
        );
    }
    function
        .assumptions
        .iter()
        .any(|known| known.kind == AssumptionKind::AuthenticatedReturn)
}

#[test]
fn a_signed_return_address_restored_before_ret_leaves_no_trace() {
    let ir = framed(
        vec![vec![write("x0", constant(7))]],
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(!shown.contains("pointer_auth"), "{shown}");
    assert!(shown.contains("return 7;"), "{shown}");
    // The saved copy is the entry link register.
    assert!(shown.contains("*(uint64_t*)(sp - 8) = x30;"), "{shown}");
    assert!(
        shown.contains("return-address authentication succeeds"),
        "{shown}"
    );
    assert!(assumed(&output));
    check_citations("pac-ret", &output);
}

#[test]
fn retab_and_paciasp_with_autiasp_are_the_same_pairing() {
    // RETAB authenticates on the way out.
    let ir = framed(vec![vec![write("x0", constant(3))]], vec![retab()]);
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(!shown.contains("pointer_auth"), "{shown}");
    assert!(shown.contains("return 3;"), "{shown}");
    assert!(assumed(&output));

    // Key A with SP: PACIASP and AUTIASP.
    let mut ir = framed(
        vec![vec![write("x0", constant(4))]],
        vec![
            vec![authenticate(Aarch64PacKey::Ia, Some(sp()))],
            vec![ret()],
        ],
    );
    ir.blocks[0].instructions[0].effects = vec![sign(Aarch64PacKey::Ia, Some(sp()))];
    let output = run(&ir, Some(side("elf", "aarch64")));
    let shown = text(&output);
    assert!(!shown.contains("pointer_auth"), "{shown}");
    assert!(shown.contains("return 4;"), "{shown}");
}

#[test]
fn a_leaf_that_signs_and_authenticates_in_place_is_paired() {
    // PACIBSP ... AUTIBSP; RET with no save at all.
    let ir = program(vec![
        vec![sign(Aarch64PacKey::Ib, Some(sp()))],
        vec![write("x0", add(read("x0"), constant(1)))],
        vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
        vec![ret()],
    ]);
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(!shown.contains("pointer_auth"), "{shown}");
    assert!(shown.contains("return x0 + 1;"), "{shown}");
    assert!(assumed(&output));
}

#[test]
fn a_mismatched_key_or_modifier_keeps_the_effects() {
    // Signed with key B, authenticated with key A: the check fails on
    // hardware, so nothing may be assumed.
    let ir = framed(
        vec![vec![write("x0", constant(7))]],
        vec![
            vec![authenticate(Aarch64PacKey::Ia, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(shown.contains("__aarch64_pointer_auth_ib_sign"), "{shown}");
    assert!(!assumed(&output));

    // Signed with SP, authenticated with the zero modifier (AUTIBZ).
    let ir = framed(
        vec![vec![write("x0", constant(7))]],
        vec![vec![authenticate(Aarch64PacKey::Ib, None)], vec![ret()]],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(shown.contains("__aarch64_pointer_auth_ib_sign"), "{shown}");
    assert!(!assumed(&output));

    // Authenticated under a different stack pointer: SP was not restored.
    let ir = framed(
        vec![vec![write("x0", constant(7))]],
        vec![
            vec![adjust_sp(-32)],
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![adjust_sp(32)],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(shown.contains("__aarch64_pointer_auth_ib_sign"), "{shown}");
    assert!(!assumed(&output));
}

fn framed_with_pac_lr(signing_modifier: Value, epilogue: Vec<Vec<Effect>>) -> FunctionIr {
    let mut ir = framed(vec![vec![write("x0", constant(7))]], epilogue);
    ir.schema_version = crate::ir::AARCH64_PAC_LR_IR_SCHEMA_VERSION;
    let Effect::Aarch64PointerAuth { modifier2, .. } = &mut ir.blocks[0].instructions[0].effects[0]
    else {
        panic!("expected a signed frame");
    };
    *modifier2 = Some(Box::new(signing_modifier));
    ir
}

fn pac_lr_epilogue(
    key: Aarch64PacKey,
    modifier2: Option<Value>,
    combined: bool,
) -> Vec<Vec<Effect>> {
    let auth = Effect::Aarch64PointerAuth {
        op: Aarch64PacOp::Authenticate,
        key,
        pointer: read("x30"),
        modifier: Some(Box::new(sp())),
        modifier2: modifier2.map(Box::new),
        destination: (!combined).then(|| slice("x30", 0, 64)),
    };
    if combined {
        vec![vec![auth, ret()]]
    } else {
        vec![vec![auth], vec![ret()]]
    }
}

#[test]
fn a_pac_lr_return_with_both_modifiers_proved_compacts() {
    for (pc, combined) in [(0x1000, false), (0x1000, true), (0, true)] {
        let ir = framed_with_pac_lr(
            constant(pc),
            pac_lr_epilogue(Aarch64PacKey::Ib, Some(constant(pc)), combined),
        );
        let output = run(&ir, Some(side("macho", "arm64")));
        let shown = text(&output);
        assert!(!shown.contains("pointer_auth"), "{shown}");
        assert!(shown.contains("return 7;"), "{shown}");
        assert!(assumed(&output));
        check_citations("pac-lr", &output);
    }
}

#[test]
fn a_pac_lr_return_with_an_unproved_signature_keeps_authentication() {
    use Aarch64PacKey::{Ia, Ib};
    let signing_pc = || constant(0x1000);

    for combined in [false, true] {
        for (label, signed_modifier, key, auth_modifier, adjust) in [
            (
                "another PC",
                signing_pc(),
                Ib,
                Some(constant(0x1004)),
                false,
            ),
            ("no modifier", constant(0), Ib, None, false),
            ("unknown modifiers", read("x8"), Ib, Some(read("x8")), false),
            ("another key", signing_pc(), Ia, Some(signing_pc()), false),
            (
                "unrestored stack",
                signing_pc(),
                Ib,
                Some(signing_pc()),
                true,
            ),
        ] {
            let mut epilogue = pac_lr_epilogue(key, auth_modifier.clone(), combined);
            if adjust {
                epilogue.insert(0, vec![adjust_sp(-16)]);
            }
            let ir = framed_with_pac_lr(signed_modifier, epilogue);
            let output = run(&ir, Some(side("macho", "arm64")));
            let shown = text(&output);
            assert!(
                shown.contains("__aarch64_pointer_auth_ib_sign"),
                "{label}: {shown}"
            );
            assert!(!assumed(&output), "{label}: {shown}");

            let function = output.ssa.hir().unwrap();
            let authentication = function.blocks.iter().find_map(|block| {
                let Terminator::Return {
                    target: Some(target),
                    ..
                } = block.term
                else {
                    return None;
                };
                let Op::Result { of, index: 0 } = function.value(target).op else {
                    return None;
                };
                let Op::Intrinsic { name, .. } = function.value(of).op else {
                    return None;
                };
                function.intrinsics.get(name as usize)
            });
            assert!(
                matches!(
                    authentication,
                    Some(IntrinsicDef::Effect { effect, .. }) if matches!(
                        effect.as_ref(),
                        Effect::Aarch64PointerAuth {
                            op: Aarch64PacOp::Authenticate,
                            key: actual_key,
                            modifier2: actual_modifier,
                            ..
                        } if *actual_key == key && actual_modifier.as_deref() == auth_modifier.as_ref()
                    )
                ),
                "{label} (combined={combined}): {shown}"
            );
            if auth_modifier.is_some() {
                assert!(shown.contains("__return_to("), "{label}: {shown}");
                assert!(shown.contains("_authenticate("), "{label}: {shown}");
                check_citations("unproved-pac-lr", &output);
            }
        }
    }
}

#[test]
fn a_signed_value_that_escapes_stays_visible() {
    // The signed link register is handed to a callee in x0: the callee
    // sees the signed value, which the text must show.
    let ir = framed(
        vec![
            vec![write("x0", load(based("sp", 8)))],
            vec![call(CallConvention::Aapcs64, Some(0x1006))],
        ],
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(shown.contains("__aarch64_pointer_auth_ib_sign"), "{shown}");

    // The saved slot is overwritten before the reload: the value
    // authenticated is not the signed one.
    let ir = framed(
        vec![vec![store(based("sp", 8), read("x1"))]],
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(shown.contains("__aarch64_pointer_auth_ib_sign"), "{shown}");
    assert!(!assumed(&output));

    // The slot's address is passed to a callee, which could change it.
    let ir = framed(
        vec![
            vec![write("x0", add(read("sp"), constant(8)))],
            vec![call(CallConvention::Aapcs64, Some(0x1006))],
        ],
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(shown.contains("__aarch64_pointer_auth_ib_sign"), "{shown}");
    assert!(!assumed(&output));
}

#[test]
fn a_data_pointer_signing_is_not_a_return_address() {
    // PACDB X30, SP signs with a data key: not the return-address pairing.
    let ir = program(vec![
        vec![Effect::Aarch64PointerAuth {
            op: Aarch64PacOp::Sign,
            key: Aarch64PacKey::Db,
            pointer: read("x30"),
            modifier: Some(Box::new(sp())),
            modifier2: None,
            destination: Some(slice("x30", 0, 64)),
        }],
        vec![store(based("x0", 0), read("x30"))],
        vec![ret()],
    ]);
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(shown.contains("__aarch64_pointer_auth_db_sign"), "{shown}");
}

#[test]
fn the_tail_call_check_of_an_authenticated_address_cannot_trap() {
    // AUTIBSP; EOR X16, X30, X30, LSL #1; TBZ X16, #62, ok; BRK #0xc471
    // ok: RET. A successful authentication restores the extension bits,
    // so bits 61 and 62 of X30 are equal and bit 62 of X16 is clear.
    let mut ir = framed(
        vec![vec![write("x0", constant(5))]],
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![write(
                "x16",
                Value::Binary {
                    op: crate::ir::BinaryOp::Xor,
                    left: Box::new(read("x30")),
                    right: Box::new(Value::Binary {
                        op: crate::ir::BinaryOp::ShiftLeft,
                        left: Box::new(read("x30")),
                        right: Box::new(constant(1)),
                        bits: 64,
                    }),
                    bits: 64,
                },
            )],
            vec![Effect::Aarch64Branch {
                target: 0x2000,
                condition: Aarch64Condition::Bit {
                    value: read("x16"),
                    bit: 62,
                    set: false,
                },
            }],
        ],
    );
    let end = ir.blocks[0].instructions.last().unwrap().address + 1;
    ir.blocks[0].successors = vec![0x2000, end];
    ir.blocks.push(IrBlock {
        start: end,
        successors: Vec::new(),
        instructions: vec![instruction(
            end,
            LiftStatus::Exact,
            vec![Effect::Aarch64Trap {
                trap: Aarch64TrapKind::Breakpoint,
                immediate: 0xc471,
            }],
        )],
    });
    ir.blocks.push(IrBlock {
        start: 0x2000,
        successors: Vec::new(),
        instructions: vec![instruction(0x2000, LiftStatus::Exact, vec![ret()])],
    });
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(!shown.contains("pointer_auth"), "{shown}");
    assert!(!shown.contains("__trap"), "{shown}");
    assert!(!shown.contains(">> 62"), "{shown}");
    assert!(shown.contains("return 5;"), "{shown}");
    assert!(assumed(&output));
    check_citations("pac-ret tail check", &output);
}

#[test]
fn a_re_signing_after_authentication_is_the_same_signed_value() {
    // AUTIBSP then PACIBSP again around a call (the pattern clang leaves
    // where two epilogue and prologue sequences meet), saved to the same
    // slot: the second signing signs the entry address again.
    let ir = framed(
        vec![
            vec![write("x30", load(based("sp", 8)))],
            vec![adjust_sp(16)],
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![sign(Aarch64PacKey::Ib, Some(sp()))],
            vec![adjust_sp(-16)],
            vec![store(based("sp", 8), read("x30"))],
            vec![call(CallConvention::Aapcs64, Some(0x100b))],
        ],
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(!shown.contains("pointer_auth"), "{shown}");
    assert!(assumed(&output));
    check_citations("re-signing", &output);
}

#[test]
fn an_authenticated_call_goes_to_the_authenticated_pointer() {
    // LDR X8, [X0]; BLRAAZ X8: the call checks X8 with key A and the zero
    // modifier and transfers to the authenticated value, not to the signed
    // one held in X8.
    let ir = program(vec![
        vec![write("x8", load(based("x0", 0)))],
        vec![
            Effect::Aarch64PointerAuth {
                op: Aarch64PacOp::Authenticate,
                key: Aarch64PacKey::Ia,
                pointer: read("x8"),
                modifier: None,
                modifier2: None,
                destination: None,
            },
            Effect::AbiCall {
                target: crate::ir::ControlTarget::Indirect { value: read("x8") },
                convention: CallConvention::Aapcs64,
                link_address: Some(0x1002),
                go_evidence: None,
            },
        ],
        vec![ret()],
    ]);
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(
        shown.contains("= __aarch64_pointer_auth_ia_authenticate(x8=*(uint64_t*)x0).x8;"),
        "{shown}"
    );
    assert!(shown.contains("(*v1)("), "{shown}");
    assert!(!assumed(&output));
}

#[test]
fn the_saved_entry_address_is_marked_as_assumed() {
    // The store of the signed link register becomes a store of the entry
    // value only under the assumption; its basis must say so (it is not
    // what the bytes store).
    let ir = framed(
        vec![vec![write("x0", constant(7))]],
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let function = output.ssa.hir().unwrap();
    let x30 = register_var(function, "x30").unwrap();
    let placed: HashSet<ValueId> = function
        .blocks
        .iter()
        .flat_map(|block| block.body.iter().copied())
        .collect();
    let saves: Vec<&super::super::hir::Value> = function
        .values
        .iter()
        .enumerate()
        .filter(|(id, _)| placed.contains(&(*id as ValueId)))
        .map(|(_, value)| value)
        .filter(|value| {
            matches!(value.op, Op::Store { v, .. }
                if matches!(function.value(v).op, Op::LiveIn(var) if var == x30))
        })
        .collect();
    assert_eq!(saves.len(), 1, "{}", text(&output));
    assert_eq!(saves[0].basis, Basis::Assumed);
}

#[test]
fn a_function_past_the_authentication_bound_keeps_its_signing() {
    // More authentications than MAX_PACS: the pass stays linear by leaving
    // such a function alone, so the signing is visible and nothing is
    // assumed. Each reload is authenticated and re-signed in place.
    let mut body = Vec::new();
    for _ in 0..MAX_PACS / 2 + 1 {
        body.push(vec![write("x30", load(based("sp", 8)))]);
        body.push(vec![adjust_sp(16)]);
        body.push(vec![authenticate(Aarch64PacKey::Ib, Some(sp()))]);
        body.push(vec![sign(Aarch64PacKey::Ib, Some(sp()))]);
        body.push(vec![adjust_sp(-16)]);
        body.push(vec![store(based("sp", 8), read("x30"))]);
    }
    let ir = framed(
        body,
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(shown.contains("__aarch64_pointer_auth_ib_sign"));
    assert!(!assumed(&output));

    // The same shape under the bound is paired.
    let mut body = Vec::new();
    for _ in 0..4 {
        body.push(vec![write("x30", load(based("sp", 8)))]);
        body.push(vec![adjust_sp(16)]);
        body.push(vec![authenticate(Aarch64PacKey::Ib, Some(sp()))]);
        body.push(vec![sign(Aarch64PacKey::Ib, Some(sp()))]);
        body.push(vec![adjust_sp(-16)]);
        body.push(vec![store(based("sp", 8), read("x30"))]);
    }
    let ir = framed(
        body,
        vec![
            vec![authenticate(Aarch64PacKey::Ib, Some(sp()))],
            vec![ret()],
        ],
    );
    let output = run(&ir, Some(side("macho", "arm64")));
    let shown = text(&output);
    assert!(!shown.contains("pointer_auth"), "{shown}");
    assert!(assumed(&output));
}

#[test]
fn an_unproved_pac_lr_void_return_does_not_disappear_into_the_closing_brace() {
    for combined in [false, true] {
        let mut code = vec![vec![sign(Aarch64PacKey::Ib, Some(sp()))]];
        code.extend(pac_lr_epilogue(
            Aarch64PacKey::Ib,
            Some(constant(0x2000)),
            combined,
        ));
        let mut ir = program(code);
        ir.schema_version = crate::ir::AARCH64_PAC_LR_IR_SCHEMA_VERSION;
        let Effect::Aarch64PointerAuth { modifier2, .. } =
            &mut ir.blocks[0].instructions[0].effects[0]
        else {
            panic!("expected a signed return address");
        };
        *modifier2 = Some(Box::new(constant(0x1000)));
        let output = run(&ir, Some(side("elf", "aarch64")));
        let shown = text(&output);
        assert!(shown.starts_with("void "), "{shown}");
        assert!(shown.contains("__return_to("), "{shown}");
        assert!(shown.contains("_authenticate("), "{shown}");
        assert!(!assumed(&output), "{shown}");
        check_citations("void-pac-lr", &output);
    }
}
