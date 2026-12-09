//! A64 instructions first lifted by IR schema 60 (semantic row 80, sweep
//! profile v121), the ones Windows ARM64 code reaches that schema 47 leaves
//! opaque. Encodings follow the Arm A-profile A64 ISA (DDI 0602):
//!
//! * LD2, LD4, ST2 and ST4 (multiple structures, no offset and post-index):
//!   interleaved loads and stores of two or four registers. Element `j` of
//!   structure `i` is lane `i` of register `t + j` (registers wrap at 31),
//!   structures lie consecutively at the base address, and lane zero is the
//!   lowest address. They are expressed with the UZP1/UZP2 and ZIP1/ZIP2
//!   permutes of `crate::ir::aarch64_intrinsic` over 128-bit memory reads
//!   or register reads: a load of 64-bit registers clears bits 127:64. LD3
//!   and ST3 of multiple structures stay opaque.
//! * LD1 to LD4 and ST1 to ST4 of a single structure (one lane): element
//!   `j` is lane `index` of register `t + j`; the other lanes keep their
//!   values. LD1R to LD4R write the element to every lane.
//! * LDRSB and LDRSH (register offset): sign-extending byte and halfword
//!   loads to a W or X register.
//!
//! As elsewhere in this IR, effects describe successful execution in one
//! thread; alignment faults and memory ordering are outside it.

use super::{
    Effect, LiftStatus, Location, RegisterSlice, Value, memory_address, memory_writeback, register,
    register_offset_load, write,
};
use crate::ir::{Aarch64IntrinsicOp, Aarch64Permute};

/// Whether `word` is in a class this module may lift (a cheap prefilter).
pub(crate) fn candidate(word: u32) -> bool {
    structure_shape(word).is_some()
        || lane_shape(word).is_some()
        || signed_register_offset(word).is_some()
}

pub(super) fn lift(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    if let Some((memory_bits, target_bits)) = signed_register_offset(word) {
        return Some(register_offset_load(
            word,
            memory_bits,
            target_bits,
            true,
            true,
        ));
    }
    structures(word).or_else(|| lanes(word))
}

/// A single-structure transfer: LD1 to LD4 and ST1 to ST4 of one lane, or
/// LD1R to LD4R (DDI 0602, "Advanced SIMD load/store single structure").
struct Lanes {
    count: u32,
    load: bool,
    post_index: bool,
    /// `None` for the replicating loads.
    index: Option<u8>,
    quad: bool,
    lane: u8,
}

fn lane_shape(word: u32) -> Option<Lanes> {
    if word >> 31 != 0 {
        return None;
    }
    let post_index = match (word >> 23) & 0x7f {
        0b001_1010 if (word >> 16) & 31 == 0 => false,
        0b001_1011 => true,
        _ => return None,
    };
    let quad = word & (1 << 30) != 0;
    let load = word & (1 << 22) != 0;
    let replicate_bit = word & (1 << 21) != 0;
    let opcode = (word >> 13) & 7;
    let s = (word >> 12) & 1;
    let size = (word >> 10) & 3;
    let count = (((opcode & 1) << 1) | u32::from(replicate_bit)) + 1;
    let q = u32::from(quad);
    let (index, lane) = match opcode >> 1 {
        0 => (Some((q << 3) | (s << 2) | size), 8),
        1 if size & 1 == 0 => (Some((q << 2) | (s << 1) | (size >> 1)), 16),
        2 if size == 0 => (Some((q << 1) | s), 32),
        2 if size == 1 && s == 0 => (Some(q), 64),
        3 if load && s == 0 => (None, 8 << size),
        _ => return None,
    };
    Some(Lanes {
        count,
        load,
        post_index,
        index: index.map(|index| index as u8),
        quad,
        lane,
    })
}

fn lanes(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    let shape = lane_shape(word)?;
    let base = (word >> 5) & 31;
    let first = word & 31;
    let lane = shape.lane;
    let element = |j: u32| memory_address(base, i64::from(j) * i64::from(lane / 8));
    let lane_slice = |j: u32, index: u8| Location::Register {
        slice: RegisterSlice {
            root: format!("v{}", (first + j) % 32).into(),
            low_bit: index * lane,
            bits: lane,
        },
    };
    let mut effects = Vec::new();
    if !shape.load {
        // One memory effect per instruction: the elements are consecutive,
        // so they are packed little-endian into one store of 16 to 64 bits,
        // or two 64-bit chunks. ST3 of a single structure stays opaque.
        let index = shape.index?;
        let total = shape.count * u32::from(lane);
        let pack = |from: u32, count: u32| {
            let bits = (count * u32::from(lane)) as u16;
            (from..from + count)
                .map(|j| {
                    let read = Value::Read {
                        location: Box::new(lane_slice(j, index)),
                    };
                    let value = if count == 1 {
                        read
                    } else {
                        Value::Extend {
                            value: Box::new(read),
                            bits,
                            signed: false,
                        }
                    };
                    let shift = u64::from((j - from) * u32::from(lane));
                    if shift == 0 {
                        value
                    } else {
                        Value::Binary {
                            op: crate::ir::BinaryOp::ShiftLeft,
                            left: Box::new(value),
                            right: Box::new(Value::Constant { value: shift, bits }),
                            bits,
                        }
                    }
                })
                .reduce(|left, right| Value::Binary {
                    op: crate::ir::BinaryOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                    bits,
                })
                .expect("at least one element")
        };
        match total {
            8 | 16 | 32 | 64 => effects.push(Effect::Write {
                destination: Location::Memory {
                    address: element(0),
                    bits: total as u16,
                },
                value: pack(0, shape.count),
                zero_extend_upper: false,
            }),
            128 => {
                let half = shape.count / 2;
                effects.push(Effect::StoreMemoryLanes {
                    address: element(0),
                    register_bits: 64,
                    lane_bits: u16::from(lane),
                    values: vec![pack(0, half), pack(half, half)],
                });
            }
            _ => return None,
        }
    }
    for j in (0..shape.count).filter(|_| shape.load) {
        let memory = Location::Memory {
            address: element(j),
            bits: u16::from(lane),
        };
        match (shape.load, shape.index) {
            // One lane of each register; the other lanes keep their values.
            (true, Some(index)) => effects.push(Effect::Write {
                destination: lane_slice(j, index),
                value: Value::Read {
                    location: Box::new(memory),
                },
                zero_extend_upper: false,
            }),
            // The element in every lane; a 64-bit form clears bits 127:64.
            (true, None) => {
                let bits = if shape.quad { 128 } else { 64 };
                let mut value = Value::RepeatLane {
                    value: Box::new(Value::Read {
                        location: Box::new(memory),
                    }),
                    bits,
                    lane_bits: u16::from(lane),
                };
                if !shape.quad {
                    value = Value::Extend {
                        value: Box::new(value),
                        bits: 128,
                        signed: false,
                    };
                }
                effects.push(Effect::Write {
                    destination: vector(first + j),
                    value,
                    zero_extend_upper: false,
                });
            }
            // Stores read only vector registers, which they cannot change,
            // so storing element by element is the instruction's effect.
            (false, Some(index)) => effects.push(Effect::Write {
                destination: memory,
                value: Value::Read {
                    location: Box::new(lane_slice(j, index)),
                },
                zero_extend_upper: false,
            }),
            (false, None) => return None,
        }
    }
    if shape.post_index {
        let offset = (word >> 16) & 31;
        if offset == 31 {
            effects.push(memory_writeback(
                base,
                i64::from(shape.count) * i64::from(lane / 8),
            ));
        } else {
            let Some(Location::Register { slice }) = register(offset, 64, false) else {
                return None;
            };
            let mut address = memory_address(base, 0);
            address.index = Some(slice);
            effects.push(write(base, 64, true, Value::Address { address, bits: 64 })?);
        }
    }
    Some((LiftStatus::Exact, effects))
}

/// LDRSB (register): 0x38a0_0800 to X, 0x38e0_0800 to W; LDRSH:
/// 0x78a0_0800 to X, 0x78e0_0800 to W. The option field must name UXTW,
/// LSL, SXTW or SXTX (`register_offset_address` checks it).
fn signed_register_offset(word: u32) -> Option<(u8, u8)> {
    match word & 0xffe0_0c00 {
        0x38a0_0800 => Some((8, 64)),
        0x38e0_0800 => Some((8, 32)),
        0x78a0_0800 => Some((16, 64)),
        0x78e0_0800 => Some((16, 32)),
        _ => None,
    }
}

struct Shape {
    count: u32,
    load: bool,
    post_index: bool,
    quad: bool,
    lane: u8,
}

fn structure_shape(word: u32) -> Option<Shape> {
    let post_index = match word {
        _ if word & 0xbfbf_0000 == 0x0c00_0000 => false,
        _ if word & 0xbfa0_0000 == 0x0c80_0000 => true,
        _ => return None,
    };
    let count = match (word >> 12) & 15 {
        0b1000 => 2,
        0b0000 => 4,
        _ => return None,
    };
    let quad = word & (1 << 30) != 0;
    let size = (word >> 10) & 3;
    // 64-bit elements need the 128-bit arrangement (".1d" is reserved).
    if size == 3 && !quad {
        return None;
    }
    Some(Shape {
        count,
        load: word & (1 << 22) != 0,
        post_index,
        quad,
        lane: 8 << size,
    })
}

fn vector(number: u32) -> Location {
    Location::Register {
        slice: RegisterSlice {
            root: format!("v{}", number % 32).into(),
            low_bit: 0,
            bits: 128,
        },
    }
}

fn permute(kind: Aarch64Permute, lane: u8, left: Value, right: Value) -> Value {
    Value::Aarch64Intrinsic {
        op: Aarch64IntrinsicOp::Permute {
            permute: kind,
            bits: 128,
            lane,
        },
        operands: vec![left, right],
    }
}

fn structures(word: u32) -> Option<(LiftStatus, Vec<Effect>)> {
    use Aarch64Permute::{Unzip1, Unzip2, Zip1, Zip2};
    let shape = structure_shape(word)?;
    let base = (word >> 5) & 31;
    let first = word & 31;
    let lane = shape.lane;
    // Bytes the instruction transfers.
    let bytes = i64::from(shape.count) * if shape.quad { 16 } else { 8 };
    let memory = |index: i64| Value::ReadMemoryLanes {
        address: memory_address(base, index * 16),
        bits: 128,
        lane_bits: u16::from(lane),
    };
    let reg = |index: u32| Value::Read {
        location: Box::new(vector(first + index)),
    };
    let zero = || Value::Extend {
        value: Box::new(Value::Constant { value: 0, bits: 64 }),
        bits: 128,
        signed: false,
    };
    let mut effects = Vec::new();
    if shape.load {
        // The values of registers t, t+1, ... in order.
        let values: Vec<Value> = match (shape.count, shape.quad) {
            // 16 bytes: the even and odd elements, the upper halves zero.
            (2, false) => vec![
                permute(Unzip1, lane, memory(0), zero()),
                permute(Unzip2, lane, memory(0), zero()),
            ],
            (2, true) => vec![
                permute(Unzip1, lane, memory(0), memory(1)),
                permute(Unzip2, lane, memory(0), memory(1)),
            ],
            (4, false) => {
                let even = || permute(Unzip1, lane, memory(0), memory(1));
                let odd = || permute(Unzip2, lane, memory(0), memory(1));
                vec![
                    permute(Unzip1, lane, even(), zero()),
                    permute(Unzip1, lane, odd(), zero()),
                    permute(Unzip2, lane, even(), zero()),
                    permute(Unzip2, lane, odd(), zero()),
                ]
            }
            _ => {
                // Elements 0 and 2 mod 4 of the first and second halves,
                // then 1 and 3 mod 4.
                let low = |kind| permute(kind, lane, memory(0), memory(1));
                let high = |kind| permute(kind, lane, memory(2), memory(3));
                vec![
                    permute(Unzip1, lane, low(Unzip1), high(Unzip1)),
                    permute(Unzip1, lane, low(Unzip2), high(Unzip2)),
                    permute(Unzip2, lane, low(Unzip1), high(Unzip1)),
                    permute(Unzip2, lane, low(Unzip2), high(Unzip2)),
                ]
            }
        };
        for (index, value) in values.into_iter().enumerate() {
            effects.push(Effect::Write {
                destination: vector(first + index as u32),
                value,
                zero_extend_upper: false,
            });
        }
    } else {
        // The 16-byte memory chunks in address order. ZIP1 of two 128-bit
        // reads interleaves their low halves, which is all a 64-bit store
        // reads of each register.
        let values: Vec<Value> = match (shape.count, shape.quad) {
            (2, false) => vec![permute(Zip1, lane, reg(0), reg(1))],
            (2, true) => vec![
                permute(Zip1, lane, reg(0), reg(1)),
                permute(Zip2, lane, reg(0), reg(1)),
            ],
            (4, quad) => {
                let pair = |kind, a, b| permute(kind, lane, reg(a), reg(b));
                let mut chunks = vec![
                    permute(Zip1, lane, pair(Zip1, 0, 2), pair(Zip1, 1, 3)),
                    permute(Zip2, lane, pair(Zip1, 0, 2), pair(Zip1, 1, 3)),
                ];
                if quad {
                    chunks.push(permute(Zip1, lane, pair(Zip2, 0, 2), pair(Zip2, 1, 3)));
                    chunks.push(permute(Zip2, lane, pair(Zip2, 0, 2), pair(Zip2, 1, 3)));
                }
                chunks
            }
            _ => return None,
        };
        effects.push(Effect::StoreMemoryLanes {
            address: memory_address(base, 0),
            register_bits: 128,
            lane_bits: u16::from(lane),
            values,
        });
    }
    if shape.post_index {
        let offset = (word >> 16) & 31;
        if offset == 31 {
            effects.push(memory_writeback(base, bytes));
        } else {
            let Some(Location::Register { slice }) = register(offset, 64, false) else {
                return None;
            };
            let mut address = memory_address(base, 0);
            address.index = Some(slice);
            effects.push(write(base, 64, true, Value::Address { address, bits: 64 })?);
        }
    }
    Some((LiftStatus::Exact, effects))
}

#[cfg(test)]
#[path = "aarch64_pe_gaps_ir_tests.rs"]
mod tests;
