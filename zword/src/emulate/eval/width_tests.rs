//! Widths come from the lifter, not the guest; a zero, a wider-than-128 or
//! a missing operand is an unmodeled instruction, never a host panic
//! (AE-I1, EXE-N1). Each effect below panicked in the evaluator before the
//! widths were checked.

use super::*;
use crate::ir::Aarch64RoundingMode;

fn slice(root: &str, low_bit: u8, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: RegisterName::new(root),
        low_bit,
        bits,
    }
}

fn constant(value: u64, bits: u16) -> Value {
    Value::Constant { value, bits }
}

/// Evaluate one instruction's effects the way the run loop does: the
/// widths are checked once, then the effects run.
fn evaluate(effects: &[Effect]) -> (Result<(), Stop>, Machine) {
    let mut machine = Machine::default();
    let mut memory = Memory::new(super::super::memory::Loader::new(None), u64::MAX, 1 << 30);
    let result = check_widths(effects)
        .1
        .map_err(Stop::Unmodeled)
        .and_then(|()| {
            let mut exec = Exec::new(
                &machine,
                &mut memory,
                0x1004,
                false,
                1000,
                Writes::default(),
            );
            exec.run(effects)?;
            let (_, _, _, mut writes) = exec.finish();
            commit(&mut writes, &mut machine, &mut memory, false).map(|_| ())
        });
    (result, machine)
}

fn unmodeled(effects: &[Effect], what: &str) {
    match evaluate(effects).0 {
        Err(Stop::Unmodeled(_)) => {}
        other => panic!("{what}: expected an unmodeled stop, got {other:?}"),
    }
}

fn divide(bits: u16) -> Effect {
    Effect::Aarch64Divide {
        destination: slice("x0", 0, 64),
        dividend: constant(5, bits),
        divisor: Box::new(constant(1, bits)),
        bits,
        signed: true,
    }
}

#[test]
fn a_zero_width_signed_divide_is_unmodeled() {
    // `bits - 1` on a u16.
    unmodeled(&[divide(0)], "sdiv of 0 bits");
}

#[test]
fn a_128_bit_signed_divide_evaluates() {
    // `-(1i128 << 127)` overflowed.
    let (result, machine) = evaluate(&[divide(128)]);
    result.unwrap();
    assert_eq!(machine.register("x0"), 5);
}

#[test]
fn a_float_abs_or_negate_without_operands_is_unmodeled() {
    // `values[0]` of an empty operand list.
    for op in [Aarch64FloatOp::Abs, Aarch64FloatOp::Negate] {
        let effect = Effect::Aarch64Float {
            op,
            bits: 64,
            operands: Vec::new(),
            destination: Some(slice("v0", 0, 128)),
            merge_from: None,
        };
        unmodeled(&[effect], &format!("{op:?}"));
    }
}

#[test]
fn a_zero_integer_width_in_a_float_conversion_is_unmodeled() {
    // `width - 1` and `integer_bits - 1` with a zero width.
    let one = 1.0f64.to_bits();
    let x86 = Effect::X86Float {
        op: X86FloatOp::ToSigned,
        bits: 64,
        integer_bits: Some(0),
        register: slice("rax", 0, 64),
        source: constant(one, 64),
    };
    unmodeled(&[x86], "cvtsd2si to 0 bits");
    let aarch64 = Effect::Aarch64FloatFixed {
        op: Aarch64FloatFixedOp::ToSigned {
            round: Aarch64RoundingMode::TowardZero,
        },
        source: Box::new(constant(one, 64)),
        destination: Some(slice("x0", 0, 64)),
        merge_from: None,
        floating_bits: 64,
        integer_bits: 0,
        fractional_bits: 0,
    };
    unmodeled(&[aarch64], "fcvtzs to 0 bits");
}

#[test]
fn a_zero_width_shift_is_unmodeled() {
    // `width - 1` in the arithmetic right shift.
    let effect = Effect::Write {
        destination: Location::Register {
            slice: slice("x0", 0, 64),
        },
        value: Value::Binary {
            op: BinaryOp::ShiftArithmeticRight,
            left: Box::new(constant(8, 0)),
            right: Box::new(constant(1, 0)),
            bits: 0,
        },
        zero_extend_upper: false,
    };
    unmodeled(&[effect], "asr of 0 bits");
}

#[test]
fn a_reverse_wider_than_128_bits_is_unmodeled() {
    // `value >> position` for positions past 127.
    let effect = Effect::Aarch64ReverseBits {
        destination: slice("x0", 0, 64),
        source: constant(1, 64),
        bits: 129,
    };
    unmodeled(&[effect], "rbit of 129 bits");
}

#[test]
fn a_register_slice_outside_its_root_is_unmodeled() {
    // `register >> low_bit` for a low bit past 127.
    let effect = Effect::Write {
        destination: Location::Register {
            slice: slice("x1", 0, 64),
        },
        value: Value::Read {
            location: Box::new(Location::Register {
                slice: slice("x0", 200, 8),
            }),
        },
        zero_extend_upper: false,
    };
    unmodeled(&[effect], "bits 207:200 of x0");
}

#[test]
fn valid_widths_pass_and_report_a_size() {
    let effect = Effect::Write {
        destination: Location::Register {
            slice: slice("x0", 0, 64),
        },
        value: constant(7, 64),
        zero_extend_upper: false,
    };
    let (bytes, checked) = check_widths(std::slice::from_ref(&effect));
    checked.unwrap();
    assert!(bytes > 0);
    let (result, machine) = evaluate(&[effect]);
    result.unwrap();
    assert_eq!(machine.register("x0"), 7);
}
