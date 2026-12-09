use super::{
    BinaryOp, Effect, FlagRule, LiftStatus, SelectCondition, Value, binary, constant, exact_write,
    read,
};

pub(super) fn lift(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let bits = if word >> 31 == 0 { 32 } else { 64 };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;

    if word & 0x1fe0_fc00 == 0x1a00_0000 {
        return Some(add_sub_carry(word, rd, rn, rm, bits));
    }

    // Arm's decode table leaves Ra unconstrained for both multiply-high forms.
    if word & 0xff60_8000 == 0x9b40_0000 {
        return Some(exact_write(
            rd,
            64,
            false,
            Value::MultiplyHigh {
                left: Box::new(read(rn, 64, false)),
                right: Box::new(read(rm, 64, false)),
                signed: word & (1 << 23) == 0,
            },
        ));
    }

    if word & 0x7fff_f800 == 0x5ac0_1000 {
        let source = read(rn, bits, false);
        let value = if word & (1 << 10) == 0 {
            count_leading_zeros(source, bits)
        } else {
            // XOR with the sign mask turns leading sign bits into zeros.
            let sign_mask = binary(
                BinaryOp::ShiftArithmeticRight,
                source.clone(),
                constant(u64::from(bits - 1), bits),
                bits,
            );
            let normalized = binary(BinaryOp::Xor, source, sign_mask, bits);
            binary(
                BinaryOp::Subtract,
                count_leading_zeros(normalized, bits),
                constant(1, bits),
                bits,
            )
        };
        return Some(exact_write(rd, bits, false, value));
    }

    None
}

fn add_sub_carry(word: u32, rd: u32, rn: u32, rm: u32, bits: u8) -> (LiftStatus, Vec<Effect>) {
    let subtract = word & (1 << 30) != 0;
    let (op, rule) = if subtract {
        (BinaryOp::Subtract, FlagRule::Aarch64SubtractCarry)
    } else {
        (BinaryOp::Add, FlagRule::Aarch64AddCarry)
    };
    let left = read(rn, bits, false);
    let right = read(rm, bits, false);
    // Subtraction uses the complement of C as its borrow input.
    let carry_or_borrow = Value::Select {
        condition: SelectCondition::Aarch64 { code: 2 },
        when_true: Box::new(constant(u64::from(!subtract), bits)),
        when_false: Box::new(constant(u64::from(subtract), bits)),
        bits: bits.into(),
    };
    let pair = binary(op, left.clone(), right.clone(), bits);
    let value = binary(op, pair, carry_or_borrow, bits);
    let (_, mut effects) = exact_write(rd, bits, false, value);
    if word & (1 << 29) != 0 {
        if rd == 31 {
            effects.clear();
        }
        effects.push(Effect::Flags {
            op,
            rule,
            left,
            right,
            bits: bits.into(),
        });
    }
    (LiftStatus::Exact, effects)
}

fn count_leading_zeros(value: Value, bits: u8) -> Value {
    Value::CountLeadingZeros {
        value: Box::new(value),
        bits: bits.into(),
    }
}
