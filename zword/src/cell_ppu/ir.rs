//! Scalar PPU effects whose widths and state changes are established by the
//! encoded operands. Big-endian memory and call ABI effects stay opaque.

use iced_x86::FlowControl;

use crate::analysis::InstructionRecord;
use crate::ir::{
    BinaryOp, ControlTarget, Effect, InstructionIr, LiftStatus, Location, RegisterSlice, Value,
    decode_hex_into, opaque,
};

use super::{Word, branch_conditional, branch_direct};

mod condition;

fn register(name: String, bits: u8) -> Location {
    register_slice(name, 0, bits)
}

fn register_slice(name: String, low_bit: u8, bits: u8) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: name.into(),
            low_bit,
            bits,
        },
    }
}

fn gpr(index: u32, bits: u8) -> Location {
    register(format!("ppu_r{index}"), bits)
}

fn lr() -> Location {
    register("ppu_lr".to_owned(), 64)
}

fn ctr() -> Location {
    register("ppu_ctr".to_owned(), 64)
}

fn constant(value: u64) -> Value {
    Value::Constant { value, bits: 64 }
}

fn read(location: Location) -> Value {
    Value::Read {
        location: Box::new(location),
    }
}

fn write(destination: Location, value: Value) -> Effect {
    Effect::Write {
        destination,
        value,
        zero_extend_upper: false,
    }
}

fn binary(op: BinaryOp, left: Value, right: Value) -> Value {
    Value::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
        bits: 64,
    }
}

fn invert(value: Value) -> Value {
    binary(BinaryOp::Xor, value, constant(u64::MAX))
}

/// Lift the current record from its verbatim opcode and address. Displayed
/// pseudo-instructions and fallthrough claims do not select semantic effects.
pub(crate) fn lift_record(record: &InstructionRecord, condition_state: bool) -> InstructionIr {
    let mut raw = [0; 4];
    if record.size != 4
        || !record.address.is_multiple_of(4)
        || record.flow == "invalid"
        || decode_hex_into(&record.bytes, &mut raw) != Some(4)
    {
        return opaque(record, "invalid PPU instruction bytes or alignment");
    }
    let word = Word(u32::from_be_bytes(raw));
    let modeled_condition_state = condition_state
        .then(|| condition::lift(word, record.address))
        .flatten();
    let (status, effects) = if let Some(lifted) = modeled_condition_state {
        lifted
    } else {
        match word.primary() {
            16 | 18 | 19 => match transfer(word, record.address) {
                Some(transfer) => transfer,
                None => {
                    return opaque(
                        record,
                        "PPU conditional or system control effects are unresolved",
                    );
                }
            },
            _ => match scalar(word) {
                Some(effect) => (LiftStatus::Exact, vec![effect]),
                None => return opaque(record, "PPU instruction effects are not modeled"),
            },
        }
    };
    InstructionIr {
        address: record.address,
        size: record.size,
        bytes: record.bytes.as_str().into(),
        status,
        effects,
        pe_import: None,
    }
}

fn scalar(word: Word) -> Option<Effect> {
    let rt = word.rt();
    let ra = word.ra();
    let signed = i64::from(word.signed()) as u64;
    let rt_dst = || gpr(rt, 64);
    let ra_src = || read(gpr(ra, 64));
    let rs_src = || read(gpr(rt, 64));
    let unsigned = u64::from(word.unsigned());
    Some(match word.primary() {
        7 => write(
            rt_dst(),
            binary(BinaryOp::Multiply, ra_src(), constant(signed)),
        ),
        14 | 15 => {
            let value = if word.primary() == 15 {
                signed << 16
            } else {
                signed
            };
            let value = if ra == 0 {
                constant(value)
            } else {
                binary(BinaryOp::Add, ra_src(), constant(value))
            };
            write(rt_dst(), value)
        }
        24 if word.0 == 0x6000_0000 => Effect::Nop,
        24..=27 => {
            let op = if word.primary() < 26 {
                BinaryOp::Or
            } else {
                BinaryOp::Xor
            };
            let value = if word.primary() & 1 == 0 {
                unsigned
            } else {
                unsigned << 16
            };
            write(gpr(ra, 64), binary(op, rs_src(), constant(value)))
        }
        31 if !word.lk() => extended(word)?,
        _ => return None,
    })
}

fn extended(word: Word) -> Option<Effect> {
    let rt = word.rt();
    let ra = word.ra();
    let rb = word.rb();
    let rt64 = || read(gpr(rt, 64));
    let rb64 = || read(gpr(rb, 64));
    let ra64 = || read(gpr(ra, 64));
    let value = match word.xo() {
        // Special register access addresses the full 64-bit LR and CTR.
        // XER, privileged SPRs, and undefined index encodings stay opaque.
        339 | 467 => {
            let special = match word.special_register() {
                8 => lr(),
                9 => ctr(),
                _ => return None,
            };
            return Some(if word.xo() == 339 {
                write(gpr(rt, 64), read(special))
            } else {
                write(special, rt64())
            });
        }
        40 => {
            return Some(write(
                gpr(rt, 64),
                binary(BinaryOp::Subtract, rb64(), ra64()),
            ));
        }
        104 if rb == 0 => {
            return Some(write(
                gpr(rt, 64),
                binary(BinaryOp::Subtract, constant(0), ra64()),
            ));
        }
        266 => return Some(write(gpr(rt, 64), binary(BinaryOp::Add, ra64(), rb64()))),
        28 => binary(BinaryOp::And, rt64(), rb64()),
        60 => binary(BinaryOp::And, rt64(), invert(rb64())),
        124 => invert(binary(BinaryOp::Or, rt64(), rb64())),
        284 => invert(binary(BinaryOp::Xor, rt64(), rb64())),
        316 => binary(BinaryOp::Xor, rt64(), rb64()),
        412 => binary(BinaryOp::Or, rt64(), invert(rb64())),
        444 if rt == rb => rt64(),
        444 => binary(BinaryOp::Or, rt64(), rb64()),
        476 => invert(binary(BinaryOp::And, rt64(), rb64())),
        26 | 58 if rb == 0 => {
            let bits = if word.xo() == 26 { 32 } else { 64 };
            let result = Value::CountLeadingZeros {
                value: Box::new(read(gpr(rt, bits))),
                bits: u16::from(bits),
            };
            if bits == 32 {
                Value::Extend {
                    value: Box::new(result),
                    bits: 64,
                    signed: false,
                }
            } else {
                result
            }
        }
        922 | 954 | 986 if rb == 0 => {
            let bits = match word.xo() {
                922 => 16,
                954 => 8,
                _ => 32,
            };
            Value::Extend {
                value: Box::new(read(gpr(rt, bits))),
                bits: 64,
                signed: true,
            }
        }
        _ => return None,
    };
    Some(write(gpr(ra, 64), value))
}

fn transfer(word: Word, address: u64) -> Option<(LiftStatus, Vec<Effect>)> {
    if word.0 == 0x4c00_012c {
        return None; // Synchronization effects are not modeled.
    }
    let (flow, target) = match word.primary() {
        16 | 18 => {
            let decoded = if word.primary() == 16 {
                branch_conditional(address, word)?
            } else {
                branch_direct(address, word)
            };
            (
                decoded.flow,
                ControlTarget::Direct {
                    address: decoded.target?,
                },
            )
        }
        // A BLR jumps to the old LR with the low address bits cleared.
        // Use a register-target branch effect so SSA does not infer an
        // architecture-specific return-value ABI from a generic return.
        19 if word.0 == 0x4e80_0020 => (
            FlowControl::IndirectBranch,
            ControlTarget::Indirect {
                value: branch_register(lr()),
            },
        ),
        19 if matches!(word.0, 0x4e80_0420 | 0x4e80_0421) => (
            if word.lk() {
                FlowControl::IndirectCall
            } else {
                FlowControl::IndirectBranch
            },
            ControlTarget::Indirect {
                value: branch_register(ctr()),
            },
        ),
        _ => return None,
    };
    let mut effects = Vec::with_capacity(2);
    if word.lk() {
        effects.push(write(lr(), constant(address.wrapping_add(4))));
    }
    match flow {
        FlowControl::Call | FlowControl::IndirectCall => {
            effects.push(Effect::Call { target });
            Some((LiftStatus::Partial, effects))
        }
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
            effects.push(Effect::Branch {
                target,
                condition: None,
            });
            Some((LiftStatus::Exact, effects))
        }
        _ => None,
    }
}

fn branch_register(location: Location) -> Value {
    binary(BinaryOp::And, read(location), constant(!3))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lift(address: u64, word: u32) -> InstructionIr {
        let record = InstructionRecord {
            address,
            size: 4,
            bytes: format!("{word:08x}"),
            text: String::new(),
            flow: "next".to_owned(),
            successors: Vec::new(),
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        };
        lift_record(&record, false)
    }

    #[test]
    fn models_exact_startup_immediates_and_does_not_hide_memory_effects() {
        assert_eq!(
            lift(0x1022c, 0x3840_0000).effects,
            [write(gpr(2, 64), constant(0))]
        );
        assert_eq!(
            lift(0x10230, 0x6442_0002).effects,
            [write(
                gpr(2, 64),
                binary(BinaryOp::Or, read(gpr(2, 64)), constant(0x20000))
            )]
        );
        assert_eq!(
            lift(0x10234, 0x6042_0058).effects,
            [write(
                gpr(2, 64),
                binary(BinaryOp::Or, read(gpr(2, 64)), constant(0x58))
            )]
        );
        assert_eq!(lift(0x10238, 0x8042_0004).status, LiftStatus::Opaque);
        assert_eq!(lift(0x1023c, 0xf821_ff91).status, LiftStatus::Opaque);
        assert_eq!(
            lift(0x10, 0x3c00_8001).effects,
            [write(gpr(0, 64), constant(0xffff_ffff_8001_0000))]
        );
    }

    #[test]
    fn models_writable_r0_and_link_register_transfer() {
        assert_eq!(
            lift(0x10204, 0x7c08_02a6).effects,
            [write(gpr(0, 64), read(lr()))]
        );
        assert_eq!(
            lift(0x10220, 0x7c08_03a6).effects,
            [write(lr(), read(gpr(0, 64)))]
        );
        let call = lift(0x10248, 0x4800_0109);
        assert_eq!(call.status, LiftStatus::Partial);
        assert_eq!(
            call.effects,
            [
                write(lr(), constant(0x1024c)),
                Effect::Call {
                    target: ControlTarget::Direct { address: 0x10350 },
                }
            ]
        );
        assert_eq!(
            lift(0x10228, 0x4e80_0020).effects,
            [Effect::Branch {
                target: ControlTarget::Indirect {
                    value: binary(BinaryOp::And, read(lr()), constant(!3))
                },
                condition: None,
            }]
        );
        assert_eq!(lift(0x104a0, 0x419e_000c).status, LiftStatus::Opaque);
        assert_eq!(lift(0x10200, 0x7d23_ee14).status, LiftStatus::Opaque);
    }
}
