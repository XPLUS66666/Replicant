//! AVR (8-bit Atmel/Microchip) instruction decoding for the classic and
//! XMEGA cores (avr1 to avr6, avrxmega2 to avrxmega7): the whole instruction
//! set of the "AVR Instruction Set Manual" (Microchip DS40002198), chapter
//! "Instruction Set Summary" and the per-instruction opcode descriptions:
//! arithmetic and logic (including `mul`, `muls`, `mulsu`, `fmul*`, `adiw`,
//! `sbiw`), moves (`mov`, `movw`, `ldi`), data-space loads and stores through
//! X/Y/Z with post-increment, pre-decrement and displacement, the 32-bit
//! `lds`/`sts`, program-memory loads (`lpm`, `elpm`, `spm`), I/O (`in`, `out`,
//! `sbi`, `cbi`), bit and flag operations, relative, absolute and indirect
//! jumps and calls, conditional branches, skips, `push`/`pop`, MCU control
//! (`nop`, `sleep`, `wdr`, `break`), `des` and the XMEGA read-modify-write
//! instructions (`xch`, `las`, `lac`, `lat`).
//!
//! Not covered: the AVRtiny (avrtiny10 family) 16-bit `lds`/`sts`
//! (`1010 0kkk dddd kkkk` / `1010 1kkk dddd kkkk`). Those encodings are also
//! the classic `ldd`/`std` through Z or Y with a displacement and this module
//! always decodes the classic meaning; a reduced-core image must be decoded
//! by a caller that knows the core.
//!
//! Text follows `llvm-objdump` 18 (`--mcpu=atxmega128a1u`, the device that
//! enables every instruction LLVM knows): llvm's mnemonics and aliases (`lsl`,
//! `rol`, `tst`, `clr`, the flag aliases of `bset`/`bclr`, the condition
//! aliases of `brbs`/`brbc` with `brlo`/`brsh` for carry), `rN` registers,
//! hexadecimal immediates, I/O addresses, bit numbers and data addresses,
//! decimal `Y+q`/`Z+q` displacements. Direct branch and call targets are
//! printed as absolute hexadecimal byte addresses where llvm prints `.+N`.
//!
//! Addresses are byte addresses in program memory. Relative targets are
//! `address + 2 + 2k` and absolute ones `2k`, both reduced to the 22-bit word
//! (23-bit byte) program counter. A reserved encoding decodes to `None`,
//! never to a guess.
//!
//! This module is a pure function of the instruction words: it depends on
//! nothing else in the crate.

use std::fmt;

/// Mask of a byte address in program memory: the program counter has at
/// most 22 bits (words).
const PC_MASK: u64 = 0x7f_ffff;

/// How control continues after an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    Next,
    /// Unconditional direct jump (`rjmp`, `jmp`).
    Branch,
    /// Conditional relative branch (`brbs`/`brbc` and aliases): `target` or
    /// the next instruction.
    Conditional,
    /// Skip (`cpse`, `sbrc`, `sbrs`, `sbic`, `sbis`): continues at the next
    /// instruction or after the following one, whose length (2 or 4 bytes,
    /// see [`length`]) the caller reads. `target` is `None`.
    Skip,
    /// Direct call (`rcall`, `call`).
    Call,
    /// `ijmp`, `eijmp` (through Z, and EIND for `eijmp`).
    IndirectBranch,
    /// `icall`, `eicall`.
    IndirectCall,
    /// `ret`, `reti`.
    Return,
    /// `break`: stops the core under the on-chip debugger. Without a
    /// debugger it behaves as `nop`, but compilers emit it only as a trap
    /// (`__builtin_trap`), so no fallthrough is assumed.
    Trap,
}

/// Pointer register of an indirect load or store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ptr {
    X,
    Y,
    Z,
}

/// Addressing mode of an indirect pointer operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `X`
    Plain,
    /// `X+`
    PostInc,
    /// `-X`
    PreDec,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// Register r0-r31.
    R(u8),
    /// Immediate (`ldi`, `cpi`, `subi`, `adiw` K, `des` K), printed in hex.
    Imm(u8),
    /// I/O address (0-63 for `in`/`out`, 0-31 for `sbi`/`cbi`/`sbic`/`sbis`):
    /// the raw I/O number; its data-space address is 0x20 + it.
    Io(u8),
    /// Bit number 0-7.
    Bit(u8),
    /// Data-space address of `lds`/`sts` (raw 16-bit address; an ELF maps it
    /// at 0x800000 + it).
    Data(u16),
    /// Pointer register with its mode (`X`, `Y+`, `-Z`).
    Ptr(Ptr, Mode),
    /// Pointer register with a displacement 0-63 (`Y+q`, `Z+q`).
    Disp(Ptr, u8),
    /// Direct jump, branch or call target (byte address).
    Target(u64),
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Insn {
    /// The instruction words; `words[1]` is 0 for a 16-bit instruction.
    pub words: [u16; 2],
    /// Bytes: 2, or 4 for `lds`, `sts`, `jmp` and `call`.
    pub len: u8,
    pub mnemonic: &'static str,
    pub ops: [Op; 2],
    pub count: u8,
    pub flow: Flow,
    /// Direct target of a jump, call or conditional branch (byte address).
    pub target: Option<u64>,
}

impl Insn {
    pub(crate) fn operands(&self) -> &[Op] {
        &self.ops[..usize::from(self.count)]
    }
}

impl fmt::Display for Ptr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Ptr::X => "X",
            Ptr::Y => "Y",
            Ptr::Z => "Z",
        })
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Op::R(n) => write!(f, "r{n}"),
            Op::Imm(v) | Op::Io(v) | Op::Bit(v) => write!(f, "{v:#x}"),
            Op::Data(a) => write!(f, "{a:#x}"),
            Op::Ptr(p, Mode::Plain) => write!(f, "{p}"),
            Op::Ptr(p, Mode::PostInc) => write!(f, "{p}+"),
            Op::Ptr(p, Mode::PreDec) => write!(f, "-{p}"),
            Op::Disp(p, q) => write!(f, "{p}+{q}"),
            Op::Target(t) => write!(f, "{t:#x}"),
        }
    }
}

impl fmt::Display for Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.mnemonic)?;
        for (index, op) in self.operands().iter().enumerate() {
            f.write_str(if index == 0 { " " } else { ", " })?;
            write!(f, "{op}")?;
        }
        Ok(())
    }
}

/// Length in bytes (2 or 4) of the instruction whose first word is `first`.
/// Reserved encodings count as 2 bytes, as the hardware skips one word.
pub(crate) fn length(first: u16) -> u8 {
    if first & 0xfc0f == 0x9000 || first & 0xfe0c == 0x940c {
        4
    } else {
        2
    }
}

fn mk(words: [u16; 2], len: u8, mnemonic: &'static str, ops: &[Op], flow: Flow) -> Insn {
    let mut arr = [Op::Imm(0); 2];
    let count = ops.len().min(2);
    arr[..count].copy_from_slice(&ops[..count]);
    let target = arr[..count].iter().find_map(|op| match op {
        Op::Target(t) => Some(*t),
        _ => None,
    });
    Insn {
        words,
        len,
        mnemonic,
        ops: arr,
        count: count as u8,
        flow,
        target,
    }
}

/// Decodes the instruction at byte `address` of program memory. `bytes` are
/// the remaining bytes (little-endian 16-bit words). Returns `None` for a
/// reserved encoding and for a 32-bit instruction whose second word is
/// missing.
pub(crate) fn decode(bytes: &[u8], address: u64) -> Option<Insn> {
    let w = u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]);
    if length(w) == 4 {
        let w2 = u16::from_le_bytes([*bytes.get(2)?, *bytes.get(3)?]);
        return Some(decode32(w, w2));
    }
    decode16(w, address)
}

fn decode32(w: u16, w2: u16) -> Insn {
    let words = [w, w2];
    let d = ((w >> 4) & 0x1f) as u8;
    if w & 0xfc0f == 0x9000 {
        return if w & 0x0200 == 0 {
            mk(words, 4, "lds", &[Op::R(d), Op::Data(w2)], Flow::Next)
        } else {
            mk(words, 4, "sts", &[Op::Data(w2), Op::R(d)], Flow::Next)
        };
    }
    let high = u64::from(((w >> 3) & 0x3e) | (w & 1));
    let k = (high << 16) | u64::from(w2);
    let target = (k << 1) & PC_MASK;
    if w & 0x0002 == 0 {
        mk(words, 4, "jmp", &[Op::Target(target)], Flow::Branch)
    } else {
        mk(words, 4, "call", &[Op::Target(target)], Flow::Call)
    }
}

fn decode16(w: u16, address: u64) -> Option<Insn> {
    let words = [w, 0];
    let one = |name, ops: &[Op], flow| Some(mk(words, 2, name, ops, flow));
    let d5 = ((w >> 4) & 0x1f) as u8;
    let r5 = ((w & 0xf) | ((w >> 5) & 0x10)) as u8;
    let d4 = 16 + ((w >> 4) & 0xf) as u8;
    let k8 = (((w >> 4) & 0xf0) | (w & 0xf)) as u8;
    let two = |name: &'static str, alias: Option<&'static str>| {
        if let (Some(alias), true) = (alias, d5 == r5) {
            one(alias, &[Op::R(d5)], Flow::Next)
        } else {
            one(name, &[Op::R(d5), Op::R(r5)], Flow::Next)
        }
    };
    match w >> 12 {
        0x0 => match (w >> 10) & 3 {
            0 => match (w >> 8) & 3 {
                0 => {
                    if w == 0 {
                        one("nop", &[], Flow::Next)
                    } else {
                        None
                    }
                }
                1 => {
                    let d = (((w >> 4) & 0xf) * 2) as u8;
                    let r = ((w & 0xf) * 2) as u8;
                    one("movw", &[Op::R(d), Op::R(r)], Flow::Next)
                }
                2 => one(
                    "muls",
                    &[Op::R(d4), Op::R(16 + (w & 0xf) as u8)],
                    Flow::Next,
                ),
                _ => {
                    let name = match ((w >> 7) & 1, (w >> 3) & 1) {
                        (0, 0) => "mulsu",
                        (0, _) => "fmul",
                        (_, 0) => "fmuls",
                        _ => "fmulsu",
                    };
                    let d = 16 + ((w >> 4) & 7) as u8;
                    let r = 16 + (w & 7) as u8;
                    one(name, &[Op::R(d), Op::R(r)], Flow::Next)
                }
            },
            1 => two("cpc", None),
            2 => two("sbc", None),
            _ => two("add", Some("lsl")),
        },
        0x1 => match (w >> 10) & 3 {
            0 => one("cpse", &[Op::R(d5), Op::R(r5)], Flow::Skip),
            1 => two("cp", None),
            2 => two("sub", None),
            _ => two("adc", Some("rol")),
        },
        0x2 => match (w >> 10) & 3 {
            0 => two("and", Some("tst")),
            1 => two("eor", Some("clr")),
            2 => two("or", None),
            _ => two("mov", None),
        },
        0x3..=0x7 => {
            let name = match w >> 12 {
                3 => "cpi",
                4 => "sbci",
                5 => "subi",
                6 => "ori",
                _ => "andi",
            };
            one(name, &[Op::R(d4), Op::Imm(k8)], Flow::Next)
        }
        0x8 | 0xa => {
            let q = (((w >> 8) & 0x20) | ((w >> 7) & 0x18) | (w & 7)) as u8;
            let p = if w & 8 != 0 { Ptr::Y } else { Ptr::Z };
            if w & 0x0200 == 0 {
                one("ldd", &[Op::R(d5), Op::Disp(p, q)], Flow::Next)
            } else {
                one("std", &[Op::Disp(p, q), Op::R(d5)], Flow::Next)
            }
        }
        0x9 => decode9(w),
        0xb => {
            let a = (((w >> 5) & 0x30) | (w & 0xf)) as u8;
            if w & 0x0800 == 0 {
                one("in", &[Op::R(d5), Op::Io(a)], Flow::Next)
            } else {
                one("out", &[Op::Io(a), Op::R(d5)], Flow::Next)
            }
        }
        0xc | 0xd => {
            let k = i64::from(((w << 4) as i16) >> 4);
            let target = rel(address, k);
            if w >> 12 == 0xc {
                one("rjmp", &[Op::Target(target)], Flow::Branch)
            } else {
                one("rcall", &[Op::Target(target)], Flow::Call)
            }
        }
        0xe => one("ldi", &[Op::R(d4), Op::Imm(k8)], Flow::Next),
        _ => {
            if w & 0x0800 == 0 {
                // brbs / brbc.
                let k = i64::from(((w << 6) as i16) >> 9);
                let s = usize::from(w & 7);
                let name = if w & 0x0400 == 0 {
                    [
                        "brlo", "breq", "brmi", "brvs", "brlt", "brhs", "brts", "brie",
                    ][s]
                } else {
                    [
                        "brsh", "brne", "brpl", "brvc", "brge", "brhc", "brtc", "brid",
                    ][s]
                };
                return one(name, &[Op::Target(rel(address, k))], Flow::Conditional);
            }
            if w & 8 != 0 {
                return None;
            }
            let b = Op::Bit((w & 7) as u8);
            match (w >> 9) & 3 {
                0 => one("bld", &[Op::R(d5), b], Flow::Next),
                1 => one("bst", &[Op::R(d5), b], Flow::Next),
                2 => one("sbrc", &[Op::R(d5), b], Flow::Skip),
                _ => one("sbrs", &[Op::R(d5), b], Flow::Skip),
            }
        }
    }
}

/// Relative target `address + 2 + 2k` in the 22-bit word program counter.
fn rel(address: u64, k: i64) -> u64 {
    address
        .wrapping_add(2)
        .wrapping_add((k as u64).wrapping_mul(2))
        & PC_MASK
}

/// The `1001` opcode group (32-bit forms already handled by `decode32`).
fn decode9(w: u16) -> Option<Insn> {
    let words = [w, 0];
    let one = |name, ops: &[Op], flow| Some(mk(words, 2, name, ops, flow));
    let d5 = ((w >> 4) & 0x1f) as u8;
    let r = Op::R(d5);
    use Mode::{Plain, PostInc, PreDec};
    match (w >> 9) & 7 {
        // 1001 000d dddd xxxx: loads.
        0 => {
            let (name, p) = match w & 0xf {
                0x1 => ("ld", Op::Ptr(Ptr::Z, PostInc)),
                0x2 => ("ld", Op::Ptr(Ptr::Z, PreDec)),
                0x4 => ("lpm", Op::Ptr(Ptr::Z, Plain)),
                0x5 => ("lpm", Op::Ptr(Ptr::Z, PostInc)),
                0x6 => ("elpm", Op::Ptr(Ptr::Z, Plain)),
                0x7 => ("elpm", Op::Ptr(Ptr::Z, PostInc)),
                0x9 => ("ld", Op::Ptr(Ptr::Y, PostInc)),
                0xa => ("ld", Op::Ptr(Ptr::Y, PreDec)),
                0xc => ("ld", Op::Ptr(Ptr::X, Plain)),
                0xd => ("ld", Op::Ptr(Ptr::X, PostInc)),
                0xe => ("ld", Op::Ptr(Ptr::X, PreDec)),
                0xf => return one("pop", &[r], Flow::Next),
                _ => return None,
            };
            one(name, &[r, p], Flow::Next)
        }
        // 1001 001r rrrr xxxx: stores.
        1 => {
            let z = Op::Ptr(Ptr::Z, Plain);
            let (name, p) = match w & 0xf {
                0x1 => ("st", Op::Ptr(Ptr::Z, PostInc)),
                0x2 => ("st", Op::Ptr(Ptr::Z, PreDec)),
                0x4 => ("xch", z),
                0x5 => ("las", z),
                0x6 => ("lac", z),
                0x7 => ("lat", z),
                0x9 => ("st", Op::Ptr(Ptr::Y, PostInc)),
                0xa => ("st", Op::Ptr(Ptr::Y, PreDec)),
                0xc => ("st", Op::Ptr(Ptr::X, Plain)),
                0xd => ("st", Op::Ptr(Ptr::X, PostInc)),
                0xe => ("st", Op::Ptr(Ptr::X, PreDec)),
                0xf => return one("push", &[r], Flow::Next),
                _ => return None,
            };
            one(name, &[p, r], Flow::Next)
        }
        // 1001 010x xxxx xxxx: one-operand and control instructions.
        2 => {
            let name = match w & 0xf {
                0x0 => "com",
                0x1 => "neg",
                0x2 => "swap",
                0x3 => "inc",
                0x5 => "asr",
                0x6 => "lsr",
                0x7 => "ror",
                0xa => "dec",
                0x8 => return misc(w),
                0x9 => {
                    let (name, flow) = match w {
                        0x9409 => ("ijmp", Flow::IndirectBranch),
                        0x9419 => ("eijmp", Flow::IndirectBranch),
                        0x9509 => ("icall", Flow::IndirectCall),
                        0x9519 => ("eicall", Flow::IndirectCall),
                        _ => return None,
                    };
                    return one(name, &[], flow);
                }
                0xb => {
                    if w & 0x0100 != 0 {
                        return None;
                    }
                    return one("des", &[Op::Imm(((w >> 4) & 0xf) as u8)], Flow::Next);
                }
                _ => return None,
            };
            one(name, &[r], Flow::Next)
        }
        // 1001 011x: adiw / sbiw.
        3 => {
            let d = 24 + 2 * ((w >> 4) & 3) as u8;
            let k = (((w >> 2) & 0x30) | (w & 0xf)) as u8;
            let name = if w & 0x0100 == 0 { "adiw" } else { "sbiw" };
            one(name, &[Op::R(d), Op::Imm(k)], Flow::Next)
        }
        // 1001 10xx: cbi, sbic, sbi, sbis.
        4 | 5 => {
            let a = Op::Io(((w >> 3) & 0x1f) as u8);
            let b = Op::Bit((w & 7) as u8);
            let (name, flow) = match (w >> 8) & 3 {
                0 => ("cbi", Flow::Next),
                1 => ("sbic", Flow::Skip),
                2 => ("sbi", Flow::Next),
                _ => ("sbis", Flow::Skip),
            };
            one(name, &[a, b], flow)
        }
        // 1001 11rd dddd rrrr: mul.
        _ => {
            let rr = ((w & 0xf) | ((w >> 5) & 0x10)) as u8;
            one("mul", &[r, Op::R(rr)], Flow::Next)
        }
    }
}

/// `1001 010x xxxx 1000`: flag operations and MCU control.
fn misc(w: u16) -> Option<Insn> {
    let words = [w, 0];
    let s = usize::from((w >> 4) & 0xf);
    if w & 0x0100 == 0 {
        let name = [
            "sec", "sez", "sen", "sev", "ses", "seh", "set", "sei", "clc", "clz", "cln", "clv",
            "cls", "clh", "clt", "cli",
        ][s];
        return Some(mk(words, 2, name, &[], Flow::Next));
    }
    let (name, ops, flow): (&'static str, &[Op], Flow) = match s {
        0x0 => ("ret", &[], Flow::Return),
        0x1 => ("reti", &[], Flow::Return),
        0x8 => ("sleep", &[], Flow::Next),
        0x9 => ("break", &[], Flow::Trap),
        0xa => ("wdr", &[], Flow::Next),
        0xc => ("lpm", &[], Flow::Next),
        0xd => ("elpm", &[], Flow::Next),
        0xe => ("spm", &[], Flow::Next),
        0xf => ("spm", &[Op::Ptr(Ptr::Z, Mode::PostInc)], Flow::Next),
        _ => return None,
    };
    Some(mk(words, 2, name, ops, flow))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8], address: u64) -> String {
        decode(bytes, address).map_or("<none>".into(), |i| i.to_string())
    }

    #[test]
    fn known_encodings() {
        // From llvm-objdump --mcpu=atxmega128a1u.
        assert_eq!(text(&[0x10, 0xe0], 0), "ldi r17, 0x0");
        assert_eq!(text(&[0x0d, 0x92], 0), "st X+, r0");
        assert_eq!(text(&[0xb1, 0x07], 0), "cpc r27, r17");
        assert_eq!(text(&[0x9a, 0x83], 0), "std Y+2, r25");
        assert_eq!(text(&[0x23, 0x81], 0), "ldd r18, Z+3");
        assert_eq!(text(&[0x00, 0x80], 0), "ldd r0, Z+0");
        assert_eq!(text(&[0x84, 0xa2], 0), "std Z+36, r8");
        assert_eq!(text(&[0xcd, 0xb7], 0), "in r28, 0x3d");
        assert_eq!(text(&[0x8e, 0xb8], 0), "out 0xe, r8");
        assert_eq!(text(&[0x09, 0x9b], 0), "sbis 0x1, 0x1");
        assert_eq!(text(&[0x8a, 0x96], 0), "adiw r24, 0x2a");
        assert_eq!(text(&[0x52, 0x97], 0), "sbiw r26, 0x12");
        assert_eq!(text(&[0x00, 0x01], 0), "movw r0, r0");
        assert_eq!(text(&[0xd4, 0x03], 0), "fmuls r21, r20");
        assert_eq!(text(&[0x00, 0x03], 0), "mulsu r16, r16");
        assert_eq!(text(&[0x88, 0x03], 0), "fmulsu r16, r16");
        assert_eq!(text(&[0x0d, 0x02], 0), "muls r16, r29");
        assert_eq!(text(&[0x59, 0x9d], 0), "mul r21, r9");
        assert_eq!(text(&[0x00, 0x0c], 0), "lsl r0");
        assert_eq!(text(&[0x55, 0x1c], 0), "rol r5");
        assert_eq!(text(&[0xdd, 0x20], 0), "tst r13");
        assert_eq!(text(&[0xaa, 0x27], 0), "clr r26");
        assert_eq!(text(&[0xce, 0x91], 0), "ld r28, -X");
        assert_eq!(text(&[0x47, 0x91], 0), "elpm r20, Z+");
        assert_eq!(text(&[0xa4, 0x90], 0), "lpm r10, Z");
        assert_eq!(text(&[0x04, 0x93], 0), "xch Z, r16");
        assert_eq!(text(&[0xb6, 0x93], 0), "lac Z, r27");
        assert_eq!(text(&[0x2f, 0x92], 0), "push r2");
        assert_eq!(text(&[0xaf, 0x91], 0), "pop r26");
        assert_eq!(text(&[0x4b, 0x94], 0), "des 0x4");
        assert_eq!(text(&[0xf8, 0x95], 0), "spm Z+");
        assert_eq!(text(&[0xc8, 0x95], 0), "lpm");
        assert_eq!(text(&[0x78, 0x94], 0), "sei");
        assert_eq!(text(&[0xf8, 0x94], 0), "cli");
        assert_eq!(text(&[0xd4, 0xf8], 0), "bld r13, 0x4");
        assert_eq!(text(&[0xf1, 0x98], 0), "cbi 0x1e, 0x1");
        assert_eq!(text(&[0x50, 0x91, 0x34, 0x12], 0), "lds r21, 0x1234");
        assert_eq!(text(&[0x30, 0x92, 0x00, 0x00], 0), "sts 0x0, r3");
    }

    #[test]
    fn targets_and_flows() {
        let i = decode(&[0x03, 0xc0], 0xa).unwrap(); // rjmp .+6
        assert_eq!((i.flow, i.target), (Flow::Branch, Some(0x12)));
        assert_eq!(i.to_string(), "rjmp 0x12");
        let i = decode(&[0xc5, 0xde], 0x62c).unwrap(); // rcall .-630
        assert_eq!((i.flow, i.target), (Flow::Call, Some(0x62c + 2 - 630)));
        let i = decode(&[0xd1, 0xf7], 0x16).unwrap(); // brne .-12
        assert_eq!(i.mnemonic, "brne");
        assert_eq!((i.flow, i.target), (Flow::Conditional, Some(0xc)));
        let i = decode(&[0x11, 0xf0], 0).unwrap(); // breq .+4
        assert_eq!((i.mnemonic, i.target), ("breq", Some(6)));
        // call 0x3a0000, jmp 0x6e0000
        let i = decode(&[0xef, 0x94, 0, 0], 0).unwrap();
        assert_eq!((i.len, i.flow, i.target), (4, Flow::Call, Some(0x3a0000)));
        let i = decode(&[0xbd, 0x95, 0, 0], 0).unwrap();
        assert_eq!(
            (i.mnemonic, i.flow, i.target),
            ("jmp", Flow::Branch, Some(0x6e0000))
        );
        assert_eq!(decode(&[0x08, 0x95], 0).unwrap().flow, Flow::Return);
        assert_eq!(decode(&[0x18, 0x95], 0).unwrap().flow, Flow::Return);
        assert_eq!(decode(&[0x09, 0x94], 0).unwrap().flow, Flow::IndirectBranch);
        assert_eq!(decode(&[0x19, 0x94], 0).unwrap().flow, Flow::IndirectBranch);
        assert_eq!(decode(&[0x09, 0x95], 0).unwrap().flow, Flow::IndirectCall);
        assert_eq!(decode(&[0x19, 0x95], 0).unwrap().flow, Flow::IndirectCall);
        assert_eq!(decode(&[0x98, 0x95], 0).unwrap().flow, Flow::Trap);
        for skip in [
            [0x42, 0x10],
            [0x74, 0xfd],
            [0xd3, 0xff],
            [0x0c, 0x99],
            [0x09, 0x9b],
        ] {
            let i = decode(&skip, 0).unwrap();
            assert_eq!((i.flow, i.target), (Flow::Skip, None));
        }
        assert_eq!(decode(&[0x00, 0x00], 0).unwrap().flow, Flow::Next);
        // Relative targets wrap in the program counter.
        assert_eq!(decode(&[0xff, 0xcf], 0).unwrap().target, Some(0));
        assert_eq!(decode(&[0xfe, 0xcf], 0).unwrap().target, Some(PC_MASK - 1));
    }

    #[test]
    fn lengths() {
        assert_eq!(length(0x9000), 4); // lds
        assert_eq!(length(0x9300), 4); // sts
        assert_eq!(length(0x940c), 4); // jmp
        assert_eq!(length(0x95ff), 4); // call
        assert_eq!(length(0x9001), 2);
        assert_eq!(length(0x0000), 2);
    }

    #[test]
    fn malformed_and_truncated() {
        assert!(decode(&[], 0).is_none());
        assert!(decode(&[0x00], 0).is_none());
        assert!(decode(&[0x0c, 0x94, 0x00], 0).is_none()); // jmp without its second word
        assert!(decode(&[0x00, 0x90], 0).is_none()); // lds without its address
        assert!(decode(&[0x01, 0x00], 0).is_none()); // reserved 0x0001
        assert!(decode(&[0x03, 0x90], 0).is_none()); // 1001 000d dddd 0011
        assert!(decode(&[0x48, 0x95], 0).is_none()); // 1001 0101 0100 1000
        assert!(decode(&[0x29, 0x94], 0).is_none()); // ijmp group, reserved
        assert!(decode(&[0x0b, 0x95], 0).is_none()); // des with bit 8
        assert!(decode(&[0x08, 0xf8], 0).is_none()); // bld with bit 3
        // Every word decodes without panicking.
        for w in 0..=u16::MAX {
            let b = w.to_le_bytes();
            let _ = decode(&[b[0], b[1], 0xff, 0xff], 0x7f_fffe);
            let _ = decode(&b, 0);
        }
    }
}
