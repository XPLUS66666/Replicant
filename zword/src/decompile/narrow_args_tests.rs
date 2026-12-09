use crate::decompile::emit::tests::{check_traces, run, side, text};
use crate::decompile::ssa_build::tests::{
    based, call, constant, instruction, read, store, straight_line, write,
};
use crate::ir::{CallConvention, Effect, FunctionIr, LiftStatus, Location, RegisterSlice, Value};

fn program(effects: Vec<Effect>) -> FunctionIr {
    straight_line(
        effects
            .into_iter()
            .enumerate()
            .map(|(index, effect)| {
                let status = match effect {
                    Effect::AbiCall { .. } => LiftStatus::Partial,
                    _ => LiftStatus::Exact,
                };
                instruction(0x1000 + index as u64, status, vec![effect])
            })
            .collect(),
    )
}

/// `mov <root's low byte>, value`: a write of bits 0..8 that leaves the
/// rest of the register as it was.
fn set_low_byte(root: &str, value: u64) -> Effect {
    Effect::Write {
        destination: Location::Register {
            slice: RegisterSlice {
                root: root.into(),
                low_bit: 0,
                bits: 8,
            },
        },
        value: Value::Constant { value, bits: 8 },
        zero_extend_upper: false,
    }
}

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

#[test]
fn a_byte_written_over_an_unknown_argument_register_is_a_byte_argument() {
    // call f; mov ecx, 3; mov dl, 1; call g; ret. After f, RDX is unknown;
    // `mov dl, 1` defines its low byte only. Under the Microsoft x64
    // convention the bits above a narrow argument are undefined, so g gets
    // the byte 1: g(3, 1), with nothing unknown printed.
    let ir = program(vec![
        call(CallConvention::MicrosoftX64, None),
        write("rcx", constant(3)),
        set_low_byte("rdx", 1),
        call(CallConvention::MicrosoftX64, None),
        ret(),
    ]);
    let output = run(&ir, Some(side("pe", "x86_64")));
    let printed = text(&output);
    assert!(printed.contains("sub_9000(3, 1);"), "{printed}");
    assert!(!printed.contains("unknown"), "{printed}");
    assert!(check_traces("narrow argument", &ir, &output) > 0);
}

#[test]
fn unknown_bits_nothing_observes_are_not_read() {
    // call f; mov dl, 1; mov byte [rsp], dl; ret. After f, RDX is unknown;
    // only its low byte, which `mov dl, 1` defined, reaches the store, so
    // no bit of the unknown is observed (`condense_demand`).
    let byte_store = Effect::Write {
        destination: crate::decompile::ssa_build::tests::memory(based("rsp", 0), 8),
        value: crate::decompile::ssa_build::tests::read_bits("rdx", 8),
        zero_extend_upper: false,
    };
    let ir = program(vec![
        call(CallConvention::MicrosoftX64, None),
        set_low_byte("rdx", 1),
        byte_store,
        ret(),
    ]);
    let output = run(&ir, Some(side("pe", "x86_64")));
    let printed = text(&output);
    assert!(!printed.contains("unknown_rdx"), "{printed}");
}

#[test]
fn a_merge_something_else_reads_stays_as_the_machine_holds_it() {
    // call f; mov ecx, 3; mov dl, 1; mov [rsp], rdx; call g; ret. The
    // store reads all of RDX, upper bits included: the merge is not only
    // an argument, so it is left as the machine holds it, unknown bits and
    // all.
    let ir = program(vec![
        call(CallConvention::MicrosoftX64, None),
        write("rcx", constant(3)),
        set_low_byte("rdx", 1),
        store(based("rsp", 0), read("rdx")),
        call(CallConvention::MicrosoftX64, None),
        ret(),
    ]);
    let output = run(&ir, Some(side("pe", "x86_64")));
    assert!(text(&output).contains("unknown_rdx"), "{}", text(&output));
}
