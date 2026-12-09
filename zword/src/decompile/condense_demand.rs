//! Unknown bits nothing observes.
//!
//! A register a call left unknown is often written in part afterwards and
//! then only read in that part: `mov cl, 1` over what a call left in RCX,
//! with only CL compared or passed on; a call preserving the low half of
//! an AArch64 V8 (D8) and only D8 read again. The merged value then still
//! names the unknown, `(unknown_rcx & ~0xff) | 1`, although no bit of the
//! unknown reaches anything the function computes, stores, compares,
//! returns or passes on.
//!
//! This pass computes, for every value, the bits its readers demand,
//! backwards from everything that observes a value whole (a store, a call,
//! a comparison, an exit, an effect intrinsic) through the operations that
//! read only some bits of an operand (a partial insert, an extract, a
//! mask, a low-bit arithmetic result, a join). An unknown of which no bit
//! is demanded reaches nothing observable: it is replaced by zero, and
//! simplification folds the merges it was part of. An unknown of which
//! some bit is demanded stays as it is. Every value takes part, including
//! values nothing reads any more, so the demand is an over-approximation.

use super::hir::{Class, Function, Op, ValueId};
use crate::ir::BinaryOp;

/// Rounds of demand propagation over the function at most; joins around
/// loops settle in a few.
const MAX_ROUNDS: usize = 64;

fn mask(bits: u16) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

/// The bits at and below the highest demanded one: what addition,
/// subtraction, multiplication and negation need of their operands.
fn low_fill(demand: u128) -> u128 {
    if demand == 0 {
        0
    } else {
        mask(128 - demand.leading_zeros() as u16)
    }
}

/// Replace every unknown of which no bit is demanded by zero. Returns
/// whether anything changed.
pub fn run(function: &mut Function) -> bool {
    let count = function.values.len();
    // Every value, placed or not, takes part: a value nothing reads only
    // adds demand, which keeps an unknown, never removes one.
    let all: Vec<ValueId> = (0..count as ValueId).collect();
    if !function
        .values
        .iter()
        .any(|value| matches!(value.op, Op::Unknown { .. }))
    {
        return false;
    }
    let mut demand = vec![0u128; count];
    let bits = |id: ValueId| function.values[id as usize].bits;
    let constant = |id: ValueId| match function.values[id as usize].op {
        Op::Const(value) => Some(value.get()),
        _ => None,
    };
    let add = |demand: &mut Vec<u128>, id: ValueId, wanted: u128| -> bool {
        let wanted = wanted & mask(bits(id));
        let slot = &mut demand[id as usize];
        let before = *slot;
        *slot |= wanted;
        *slot != before
    };
    // Exits observe their values whole.
    for block in &function.blocks {
        block.term.for_each_operand(|operand| {
            if (operand as usize) < count {
                add(&mut demand, operand, u128::MAX);
            }
        });
    }
    for _ in 0..MAX_ROUNDS {
        let mut changed = false;
        for &id in all.iter().rev() {
            let value = &function.values[id as usize];
            let wanted = demand[id as usize];
            match &value.op {
                Op::Phi { inputs, .. } => {
                    for &(_, input) in inputs.iter() {
                        changed |= add(&mut demand, input, wanted);
                    }
                }
                Op::Insert { lo, into, v } => {
                    let field = mask(bits(*v)).checked_shl(u32::from(*lo)).unwrap_or(0);
                    changed |= add(&mut demand, *into, wanted & !field);
                    changed |= add(&mut demand, *v, (wanted & field) >> lo);
                }
                Op::Extract { lo, v } => {
                    let part = (wanted & mask(value.bits))
                        .checked_shl(u32::from(*lo))
                        .unwrap_or(0);
                    changed |= add(&mut demand, *v, part);
                }
                Op::Ext { signed, v } => {
                    let width = bits(*v);
                    let mut part = wanted & mask(width);
                    if *signed && wanted & !mask(width) != 0 && width > 0 {
                        part |= 1u128 << (width - 1);
                    }
                    changed |= add(&mut demand, *v, part);
                }
                Op::Not(v) => changed |= add(&mut demand, *v, wanted),
                Op::Neg(v) => changed |= add(&mut demand, *v, low_fill(wanted)),
                Op::Select { c, t, f } => {
                    changed |= add(&mut demand, *c, u128::MAX);
                    changed |= add(&mut demand, *t, wanted);
                    changed |= add(&mut demand, *f, wanted);
                }
                Op::Bin(op, a, b) => {
                    let (a, b) = (*a, *b);
                    match op {
                        BinaryOp::And => match (constant(a), constant(b)) {
                            (_, Some(c)) => changed |= add(&mut demand, a, wanted & c),
                            (Some(c), _) => changed |= add(&mut demand, b, wanted & c),
                            _ => {
                                changed |= add(&mut demand, a, wanted);
                                changed |= add(&mut demand, b, wanted);
                            }
                        },
                        BinaryOp::Or => match (constant(a), constant(b)) {
                            (_, Some(c)) => changed |= add(&mut demand, a, wanted & !c),
                            (Some(c), _) => changed |= add(&mut demand, b, wanted & !c),
                            _ => {
                                changed |= add(&mut demand, a, wanted);
                                changed |= add(&mut demand, b, wanted);
                            }
                        },
                        BinaryOp::Xor => {
                            changed |= add(&mut demand, a, wanted);
                            changed |= add(&mut demand, b, wanted);
                        }
                        BinaryOp::Add | BinaryOp::Subtract | BinaryOp::Multiply => {
                            changed |= add(&mut demand, a, low_fill(wanted));
                            changed |= add(&mut demand, b, low_fill(wanted));
                        }
                        BinaryOp::ShiftLeft if constant(b).is_some_and(|k| k < 128) => {
                            let k = constant(b).unwrap_or(0) as u32;
                            changed |= add(&mut demand, a, wanted >> k);
                            changed |= add(&mut demand, b, u128::MAX);
                        }
                        BinaryOp::ShiftRight if constant(b).is_some_and(|k| k < 128) => {
                            let k = constant(b).unwrap_or(0) as u32;
                            changed |= add(&mut demand, a, wanted.checked_shl(k).unwrap_or(0));
                            changed |= add(&mut demand, b, u128::MAX);
                        }
                        _ => {
                            changed |= add(&mut demand, a, u128::MAX);
                            changed |= add(&mut demand, b, u128::MAX);
                        }
                    }
                }
                // Everything else reads its operands whole.
                op => {
                    let mut operands = Vec::new();
                    op.for_each_operand(|operand| operands.push(operand));
                    for operand in operands {
                        if (operand as usize) < count {
                            changed |= add(&mut demand, operand, u128::MAX);
                        }
                    }
                }
            }
        }
        if !changed {
            let mut replaced = false;
            for &id in &all {
                let value = &mut function.values[id as usize];
                if matches!(value.op, Op::Unknown { .. })
                    && value.class == Class::Int
                    && demand[id as usize] == 0
                    && value.uses > 0
                {
                    value.op = Op::constant(0);
                    replaced = true;
                }
            }
            return replaced;
        }
    }
    // Not settled within the bound: change nothing.
    false
}
