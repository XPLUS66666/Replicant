//! Xtensa instruction decoding for little-endian cores (Espressif ESP8266
//! and ESP32), as a pure function of the instruction bytes.
//!
//! Covered: the Xtensa core ISA (24-bit instructions, including the
//! synchronization, exception, interrupt, cache and TLB instructions), the
//! Code Density option (16-bit `.n` instructions), Windowed Registers
//! (`entry`, `retw`/`retw.n`, `call4/8/12`, `callx4/8/12`, `movsp`, `rotw`,
//! `l32e`/`s32e`, `rfwo`/`rfwu`), the Loop option, MUL16, MUL32, DIV32,
//! sign extend, NSA, MINMAX, CLAMPS, Boolean, MAC16, the single-precision
//! floating-point coprocessor (including the ESP32 divide/square-root step
//! instructions `div0.s`, `divn.s`, `sqrt0.s`, ...), `s32c1i`, `l32ai`/
//! `s32ri`, user registers (`rur`/`wur`), special registers (`rsr`/`wsr`/
//! `xsr`), the debug instructions `rfdo`/`rfdd`, and `l32r`.
//!
//! Not covered (decode to `None`): FLIX bundles and the reserved `op0`
//! values 14 and 15, the CUST0/CUST1 opcode spaces and Espressif TIE
//! extensions (ESP32-S3 `ee.*`, HiFi `ae_*`), and every reserved encoding
//! (fields the ISA requires to be zero are checked).
//!
//! Source: Xtensa Instruction Set Architecture (ISA) Reference Manual
//! (Cadence/Tensilica), chapter 7 "Instruction Formats and Opcodes"
//! (opcode tables 7-193 onwards, formats RRR, RRI4, RRI8, RI16, RSR, CALL,
//! CALLX, BRI8, BRI12, RRRN, RI7, RI6) and chapter 8 instruction
//! descriptions; `B4CONST`/`B4CONSTU` tables from section 4.3.
//!
//! Text follows `llvm-objdump` 18 for the instructions it decodes (lower
//! case mnemonics, `aN`/`fN`/`bN`/`mN` registers, decimal immediates,
//! memory operands as `base, offset` in bytes, special and user registers by
//! LLVM's lower-case names) and the manual's assembler syntax with the same
//! conventions for the rest. Direct branch, call and loop targets and the
//! `l32r` literal address print as absolute hex addresses. `rsr`/`wsr`/`xsr`
//! and `rur`/`wur` decode only for the special and user registers LLVM
//! names for the ESP32 (other numbers raise an illegal-instruction
//! exception on that core and decode to `None`). Addresses wrap at 32 bits.

use std::fmt;

/// How control continues after an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    Next,
    /// `j`: unconditional direct jump.
    Branch,
    /// Conditional branch with a direct target (falls through otherwise).
    Conditional,
    /// `call0`, `call4`, `call8`, `call12` with a direct target.
    Call,
    /// `callx0`, `callx4`, `callx8`, `callx12`.
    IndirectCall,
    /// `jx`.
    IndirectBranch,
    /// `ret`, `ret.n`, `retw`, `retw.n`, and the exception/interrupt
    /// returns `rfe`, `rfue`, `rfde`, `rfme`, `rfi`, `rfwo`, `rfwu`, `rfdo`,
    /// `rfdd` (no fallthrough).
    Return,
    /// `ill`, `ill.n`, `break`, `break.n` (no fallthrough).
    Trap,
    /// `syscall`: the handler returns to the next instruction.
    Syscall,
    /// `loop`, `loopnez`, `loopgtz`: execution continues at the next
    /// instruction (LBEG); `target` is LEND. `loopnez`/`loopgtz` also go
    /// straight to LEND when the count is zero (not positive).
    Loop,
}

/// One operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// Address register `a0`-`a15`.
    A(u8),
    /// Floating-point register `f0`-`f15`.
    F(u8),
    /// Boolean register `b0`-`b15`.
    B(u8),
    /// MAC16 data register `m0`-`m3`.
    M(u8),
    /// Special register number (always one `sr_name` knows).
    Sr(u8),
    /// User register number (always one `ur_name` knows).
    Ur(u8),
    /// Immediate (decimal); memory offsets are in bytes.
    Imm(i64),
    /// Absolute branch, call or loop-end target, or `l32r` literal address.
    Target(u64),
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Insn {
    /// The instruction bytes; only the first `len` are meaningful.
    pub bytes: [u8; 3],
    /// 2 (Code Density) or 3.
    pub len: u8,
    pub mnemonic: &'static str,
    pub ops: [Op; 4],
    pub count: u8,
    pub flow: Flow,
    /// Direct branch/call target, or LEND for loops.
    pub target: Option<u64>,
    /// call4/8/12 and callx4/8/12: the window increment (4, 8, 12); 0 otherwise.
    pub window: u8,
    /// l32r: the literal's address ((address + 3) & !3) + (sign-extended imm16 << 2).
    pub literal: Option<u64>,
}

impl Insn {
    pub(crate) fn operands(&self) -> &[Op] {
        &self.ops[..usize::from(self.count)]
    }
}

/// LLVM's name for a special register number, if the ESP32 has it.
pub(crate) fn sr_name(n: u8) -> Option<&'static str> {
    Some(match n {
        0 => "lbeg",
        1 => "lend",
        2 => "lcount",
        3 => "sar",
        4 => "br",
        5 => "litbase",
        12 => "scompare1",
        16 => "acclo",
        17 => "acchi",
        32 => "m0",
        33 => "m1",
        34 => "m2",
        35 => "m3",
        72 => "windowbase",
        73 => "windowstart",
        96 => "ibreakenable",
        97 => "memctl",
        99 => "atomctl",
        104 => "ddr",
        128 => "ibreaka0",
        129 => "ibreaka1",
        144 => "dbreaka0",
        145 => "dbreaka1",
        160 => "dbreakc0",
        161 => "dbreakc1",
        176 => "configid0",
        177 => "epc1",
        178 => "epc2",
        179 => "epc3",
        180 => "epc4",
        181 => "epc5",
        182 => "epc6",
        183 => "epc7",
        192 => "depc",
        194 => "eps2",
        195 => "eps3",
        196 => "eps4",
        197 => "eps5",
        198 => "eps6",
        199 => "eps7",
        208 => "configid1",
        209 => "excsave1",
        210 => "excsave2",
        211 => "excsave3",
        212 => "excsave4",
        213 => "excsave5",
        214 => "excsave6",
        215 => "excsave7",
        224 => "cpenable",
        226 => "interrupt",
        227 => "intclear",
        228 => "intenable",
        230 => "ps",
        231 => "vecbase",
        232 => "exccause",
        233 => "debugcause",
        234 => "ccount",
        235 => "prid",
        236 => "icount",
        237 => "icountlevel",
        238 => "excvaddr",
        240 => "ccompare0",
        241 => "ccompare1",
        242 => "ccompare2",
        244 => "misc0",
        245 => "misc1",
        246 => "misc2",
        247 => "misc3",
        _ => return None,
    })
}

/// LLVM's name for a user register number, if the ESP32 has it.
pub(crate) fn ur_name(n: u8) -> Option<&'static str> {
    Some(match n {
        230 => "expstate",
        231 => "threadptr",
        232 => "fcr",
        233 => "fsr",
        234 => "f64r_lo",
        235 => "f64r_hi",
        236 => "f64s",
        _ => return None,
    })
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Op::A(n) => write!(f, "a{n}"),
            Op::F(n) => write!(f, "f{n}"),
            Op::B(n) => write!(f, "b{n}"),
            Op::M(n) => write!(f, "m{n}"),
            Op::Sr(n) => match sr_name(n) {
                Some(name) => f.write_str(name),
                None => write!(f, "{n}"),
            },
            Op::Ur(n) => match ur_name(n) {
                Some(name) => f.write_str(name),
                None => write!(f, "{n}"),
            },
            Op::Imm(v) => write!(f, "{v}"),
            Op::Target(t) => write!(f, "{t:#x}"),
        }
    }
}

impl fmt::Display for Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.mnemonic)?;
        for (index, op) in self.operands().iter().enumerate() {
            f.write_str(if index == 0 { " " } else { ", " })?;
            if self.mnemonic == "wsr" && *op == Op::Sr(226) {
                // Special register 226 reads as INTERRUPT and writes as INTSET.
                f.write_str("intset")?;
            } else {
                write!(f, "{op}")?;
            }
        }
        Ok(())
    }
}

struct B {
    ops: [Op; 4],
    count: u8,
}

impl B {
    fn new() -> Self {
        B {
            ops: [Op::Imm(0); 4],
            count: 0,
        }
    }
    fn push(mut self, op: Op) -> Self {
        if let Some(slot) = self.ops.get_mut(usize::from(self.count)) {
            *slot = op;
            self.count += 1;
        }
        self
    }
    fn a(self, n: u32) -> Self {
        self.push(Op::A((n & 15) as u8))
    }
    fn f(self, n: u32) -> Self {
        self.push(Op::F((n & 15) as u8))
    }
    fn b(self, n: u32) -> Self {
        self.push(Op::B((n & 15) as u8))
    }
    fn m(self, n: u32) -> Self {
        self.push(Op::M((n & 3) as u8))
    }
    fn i(self, v: i64) -> Self {
        self.push(Op::Imm(v))
    }
    fn t(self, target: u32) -> Self {
        self.push(Op::Target(u64::from(target)))
    }
}

/// A special register operand; numbers the ESP32 does not implement are
/// reserved (the access raises an illegal-instruction exception).
fn sr(n: u32) -> Option<Op> {
    let n = (n & 0xff) as u8;
    sr_name(n).map(|_| Op::Sr(n))
}

/// A user register operand; only the ESP32's user registers decode.
fn ur(n: u32) -> Option<Op> {
    let n = (n & 0xff) as u8;
    ur_name(n).map(|_| Op::Ur(n))
}

fn sext(value: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((value << shift) as i32) >> shift
}

const B4CONST: [i64; 16] = [-1, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256];
const B4CONSTU: [i64; 16] = [
    32768, 65536, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256,
];

/// Builder for the result: fixes bytes and length.
struct Ctx {
    bytes: [u8; 3],
    len: u8,
}

impl Ctx {
    fn insn(&self, mnemonic: &'static str, b: B) -> Insn {
        Insn {
            bytes: self.bytes,
            len: self.len,
            mnemonic,
            ops: b.ops,
            count: b.count,
            flow: Flow::Next,
            target: None,
            window: 0,
            literal: None,
        }
    }
    fn flow(&self, mnemonic: &'static str, b: B, flow: Flow, target: Option<u32>) -> Insn {
        let mut i = self.insn(mnemonic, b);
        i.flow = flow;
        i.target = target.map(u64::from);
        i
    }
}

/// Decode the instruction at `address`. `bytes` are the remaining bytes at
/// `address` (little-endian instruction stream); None for undefined or
/// reserved encodings or too few bytes.
pub(crate) fn decode(bytes: &[u8], address: u64) -> Option<Insn> {
    let b0 = *bytes.first()?;
    let pc = address as u32;
    match b0 & 15 {
        8..=13 => {
            let b1 = *bytes.get(1)?;
            let ctx = Ctx {
                bytes: [b0, b1, 0],
                len: 2,
            };
            narrow(&ctx, u32::from(b0) | (u32::from(b1) << 8), pc)
        }
        14 | 15 => None,
        _ => {
            let b1 = *bytes.get(1)?;
            let b2 = *bytes.get(2)?;
            let ctx = Ctx {
                bytes: [b0, b1, b2],
                len: 3,
            };
            let w = u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16);
            wide(&ctx, w, pc)
        }
    }
}

/// Code Density (16-bit) instructions: op0 8-13.
fn narrow(c: &Ctx, w: u32, pc: u32) -> Option<Insn> {
    let op0 = w & 15;
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let n = B::new;
    Some(match op0 {
        8 => c.insn("l32i.n", n().a(t).a(s).i(i64::from(r << 2))),
        9 => c.insn("s32i.n", n().a(t).a(s).i(i64::from(r << 2))),
        10 => c.insn("add.n", n().a(r).a(s).a(t)),
        11 => {
            let imm = if t == 0 { -1 } else { i64::from(t) };
            c.insn("addi.n", n().a(r).a(s).i(imm))
        }
        12 => {
            if t & 8 == 0 {
                // MOVI.N: imm7 = t[2:0]:r, range -32..95.
                let imm7 = ((t & 7) << 4) | r;
                let imm = if imm7 >= 96 {
                    i64::from(imm7) - 128
                } else {
                    i64::from(imm7)
                };
                c.insn("movi.n", n().a(s).i(imm))
            } else {
                let imm6 = ((t & 3) << 4) | r;
                let target = pc.wrapping_add(4).wrapping_add(imm6);
                let m = if t & 4 == 0 { "beqz.n" } else { "bnez.n" };
                c.flow(m, n().a(s).t(target), Flow::Conditional, Some(target))
            }
        }
        13 => match r {
            0 => c.insn("mov.n", n().a(t).a(s)),
            15 => match (t, s) {
                (0, 0) => c.flow("ret.n", n(), Flow::Return, None),
                (1, 0) => c.flow("retw.n", n(), Flow::Return, None),
                (2, _) => c.flow("break.n", n().i(i64::from(s)), Flow::Trap, None),
                (3, 0) => c.insn("nop.n", n()),
                (6, 0) => c.flow("ill.n", n(), Flow::Trap, None),
                _ => return None,
            },
            _ => return None,
        },
        _ => return None,
    })
}

/// 24-bit instructions: op0 0-7.
fn wide(c: &Ctx, w: u32, pc: u32) -> Option<Insn> {
    let op0 = w & 15;
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let imm8 = (w >> 16) & 0xff;
    let n = B::new;
    let rel8 = pc.wrapping_add(4).wrapping_add(sext(imm8, 8) as u32);
    Some(match op0 {
        0 => return qrst(c, w),
        1 => {
            let imm16 = (w >> 8) & 0xffff;
            let offset = 0xfffc_0000u32 | (imm16 << 2);
            let literal = (pc.wrapping_add(3) & !3).wrapping_add(offset);
            let mut i = c.insn("l32r", n().a(t).t(literal));
            i.literal = Some(u64::from(literal));
            i
        }
        2 => return lsai(c, w),
        3 => {
            let m = match r {
                0 => "lsi",
                4 => "ssi",
                8 => "lsiu",
                12 => "ssiu",
                _ => return None,
            };
            c.insn(m, n().f(t).a(s).i(i64::from(imm8 << 2)))
        }
        4 => return mac16(c, w),
        5 => {
            let nn = (w >> 4) & 3;
            let offset = (sext(w >> 6, 18) as u32) << 2;
            let target = (pc & !3).wrapping_add(4).wrapping_add(offset);
            let (m, window) = match nn {
                0 => ("call0", 0),
                1 => ("call4", 4),
                2 => ("call8", 8),
                _ => ("call12", 12),
            };
            let mut i = c.flow(m, n().t(target), Flow::Call, Some(target));
            i.window = window;
            i
        }
        6 => {
            let nn = (w >> 4) & 3;
            let m = (w >> 6) & 3;
            match nn {
                0 => {
                    let target = pc.wrapping_add(4).wrapping_add(sext(w >> 6, 18) as u32);
                    c.flow("j", n().t(target), Flow::Branch, Some(target))
                }
                1 => {
                    let imm12 = (w >> 12) & 0xfff;
                    let target = pc.wrapping_add(4).wrapping_add(sext(imm12, 12) as u32);
                    let name = ["beqz", "bnez", "bltz", "bgez"][m as usize];
                    c.flow(name, n().a(s).t(target), Flow::Conditional, Some(target))
                }
                2 => {
                    let name = ["beqi", "bnei", "blti", "bgei"][m as usize];
                    c.flow(
                        name,
                        n().a(s).i(B4CONST[r as usize]).t(rel8),
                        Flow::Conditional,
                        Some(rel8),
                    )
                }
                _ => match m {
                    0 => {
                        let imm12 = (w >> 12) & 0xfff;
                        c.insn("entry", n().a(s).i(i64::from(imm12 << 3)))
                    }
                    1 => match r {
                        0 | 1 => {
                            let name = if r == 0 { "bf" } else { "bt" };
                            c.flow(name, n().b(s).t(rel8), Flow::Conditional, Some(rel8))
                        }
                        8..=10 => {
                            let name = ["loop", "loopnez", "loopgtz"][(r - 8) as usize];
                            let lend = pc.wrapping_add(4).wrapping_add(imm8);
                            c.flow(name, n().a(s).t(lend), Flow::Loop, Some(lend))
                        }
                        _ => return None,
                    },
                    _ => {
                        let name = if m == 2 { "bltui" } else { "bgeui" };
                        c.flow(
                            name,
                            n().a(s).i(B4CONSTU[r as usize]).t(rel8),
                            Flow::Conditional,
                            Some(rel8),
                        )
                    }
                },
            }
        }
        7 => {
            let name = match r {
                0 => "bnone",
                1 => "beq",
                2 => "blt",
                3 => "bltu",
                4 => "ball",
                5 => "bbc",
                6 | 7 => "bbci",
                8 => "bany",
                9 => "bne",
                10 => "bge",
                11 => "bgeu",
                12 => "bnall",
                13 => "bbs",
                _ => "bbsi",
            };
            let b = if matches!(r, 6 | 7 | 14 | 15) {
                n().a(s).i(i64::from(((r & 1) << 4) | t))
            } else {
                n().a(s).a(t)
            };
            c.flow(name, b.t(rel8), Flow::Conditional, Some(rel8))
        }
        _ => return None,
    })
}

/// op0 = 0: the RRR-format group.
fn qrst(c: &Ctx, w: u32) -> Option<Insn> {
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let op1 = (w >> 16) & 15;
    let op2 = (w >> 20) & 15;
    let n = B::new;
    let rst = |m: &'static str| Some(c.insn(m, n().a(r).a(s).a(t)));
    match op1 {
        0 => rst0(c, w),
        1 => rst1(c, w),
        2 => {
            let bool_op = |m: &'static str| Some(c.insn(m, n().b(r).b(s).b(t)));
            match op2 {
                0 => bool_op("andb"),
                1 => bool_op("andbc"),
                2 => bool_op("orb"),
                3 => bool_op("orbc"),
                4 => bool_op("xorb"),
                8 => rst("mull"),
                10 => rst("muluh"),
                11 => rst("mulsh"),
                12 => rst("quou"),
                13 => rst("quos"),
                14 => rst("remu"),
                15 => rst("rems"),
                _ => None,
            }
        }
        3 => Some(match op2 {
            0 | 1 => {
                let m = if op2 == 0 { "rsr" } else { "wsr" };
                c.insn(m, n().a(t).push(sr((r << 4) | s)?))
            }
            2 => c.insn("sext", n().a(r).a(s).i(i64::from(t + 7))),
            3 => c.insn("clamps", n().a(r).a(s).i(i64::from(t + 7))),
            4 => return rst("min"),
            5 => return rst("max"),
            6 => return rst("minu"),
            7 => return rst("maxu"),
            8 => return rst("moveqz"),
            9 => return rst("movnez"),
            10 => return rst("movltz"),
            11 => return rst("movgez"),
            12 => c.insn("movf", n().a(r).a(s).b(t)),
            13 => c.insn("movt", n().a(r).a(s).b(t)),
            14 => c.insn("rur", n().a(r).push(ur((s << 4) | t)?)),
            _ => c.insn("wur", n().a(t).push(ur((r << 4) | s)?)),
        }),
        4 | 5 => Some(
            c.insn(
                "extui",
                n().a(r)
                    .a(t)
                    .i(i64::from(((op1 & 1) << 4) | s))
                    .i(i64::from(op2 + 1)),
            ),
        ),
        8 => {
            let m = match op2 {
                0 => "lsx",
                1 => "lsxu",
                4 => "ssx",
                5 => "ssxu",
                _ => return None,
            };
            Some(c.insn(m, n().f(r).a(s).a(t)))
        }
        9 => {
            let m = match op2 {
                0 => "l32e",
                4 => "s32e",
                _ => return None,
            };
            Some(c.insn(m, n().a(t).a(s).i(i64::from(r << 2) - 64)))
        }
        10 => fp0(c, w),
        11 => {
            let cmp = |m: &'static str| Some(c.insn(m, n().b(r).f(s).f(t)));
            let mov = |m: &'static str| Some(c.insn(m, n().f(r).f(s).a(t)));
            match op2 {
                1 => cmp("un.s"),
                2 => cmp("oeq.s"),
                3 => cmp("ueq.s"),
                4 => cmp("olt.s"),
                5 => cmp("ult.s"),
                6 => cmp("ole.s"),
                7 => cmp("ule.s"),
                8 => mov("moveqz.s"),
                9 => mov("movnez.s"),
                10 => mov("movltz.s"),
                11 => mov("movgez.s"),
                12 => Some(c.insn("movf.s", n().f(r).f(s).b(t))),
                13 => Some(c.insn("movt.s", n().f(r).f(s).b(t))),
                _ => None,
            }
        }
        _ => None,
    }
}

/// op0 = 0, op1 = 0.
fn rst0(c: &Ctx, w: u32) -> Option<Insn> {
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let op2 = (w >> 20) & 15;
    let n = B::new;
    let rst = |m: &'static str| Some(c.insn(m, n().a(r).a(s).a(t)));
    match op2 {
        0 => st0(c, w),
        1 => rst("and"),
        2 => rst("or"),
        3 => rst("xor"),
        4 => Some(match r {
            0..=3 if t == 0 => {
                let m = ["ssr", "ssl", "ssa8l", "ssa8b"][r as usize];
                c.insn(m, n().a(s))
            }
            4 if t & 14 == 0 => c.insn("ssai", n().i(i64::from(((t & 1) << 4) | s))),
            6 => c.insn("rer", n().a(t).a(s)),
            7 => c.insn("wer", n().a(t).a(s)),
            8 if s == 0 => c.insn("rotw", n().i(i64::from(sext(t, 4)))),
            14 => c.insn("nsa", n().a(t).a(s)),
            15 => c.insn("nsau", n().a(t).a(s)),
            _ => return None,
        }),
        5 => Some(match r {
            4 | 12 if t == 0 => c.insn(if r == 4 { "iitlb" } else { "idtlb" }, n().a(s)),
            3 | 5 | 6 | 7 | 11 | 13 | 14 | 15 => {
                let m = match r {
                    3 => "ritlb0",
                    5 => "pitlb",
                    6 => "witlb",
                    7 => "ritlb1",
                    11 => "rdtlb0",
                    13 => "pdtlb",
                    14 => "wdtlb",
                    _ => "rdtlb1",
                };
                c.insn(m, n().a(t).a(s))
            }
            _ => return None,
        }),
        6 => match s {
            0 => Some(c.insn("neg", n().a(r).a(t))),
            1 => Some(c.insn("abs", n().a(r).a(t))),
            _ => None,
        },
        8 => rst("add"),
        9 => rst("addx2"),
        10 => rst("addx4"),
        11 => rst("addx8"),
        12 => rst("sub"),
        13 => rst("subx2"),
        14 => rst("subx4"),
        15 => rst("subx8"),
        _ => None,
    }
}

/// op0 = 0, op1 = 0, op2 = 0.
fn st0(c: &Ctx, w: u32) -> Option<Insn> {
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let n = B::new;
    Some(match r {
        0 => {
            let m = t >> 2;
            let nn = t & 3;
            match (m, nn) {
                (0, 0) if s == 0 => c.flow("ill", n(), Flow::Trap, None),
                (2, 0) if s == 0 => c.flow("ret", n(), Flow::Return, None),
                (2, 1) if s == 0 => c.flow("retw", n(), Flow::Return, None),
                (2, 2) => c.flow("jx", n().a(s), Flow::IndirectBranch, None),
                (3, _) => {
                    let (name, window) = match nn {
                        0 => ("callx0", 0),
                        1 => ("callx4", 4),
                        2 => ("callx8", 8),
                        _ => ("callx12", 12),
                    };
                    let mut i = c.flow(name, n().a(s), Flow::IndirectCall, None);
                    i.window = window;
                    i
                }
                _ => return None,
            }
        }
        1 => c.insn("movsp", n().a(t).a(s)),
        2 if s == 0 => {
            let m = match t {
                0 => "isync",
                1 => "rsync",
                2 => "esync",
                3 => "dsync",
                8 => "excw",
                12 => "memw",
                13 => "extw",
                15 => "nop",
                _ => return None,
            };
            c.insn(m, n())
        }
        3 => match (t, s) {
            (0, 0) => c.flow("rfe", n(), Flow::Return, None),
            (0, 1) => c.flow("rfue", n(), Flow::Return, None),
            (0, 2) => c.flow("rfde", n(), Flow::Return, None),
            (0, 4) => c.flow("rfwo", n(), Flow::Return, None),
            (0, 5) => c.flow("rfwu", n(), Flow::Return, None),
            (1, _) => c.flow("rfi", n().i(i64::from(s)), Flow::Return, None),
            (2, 0) => c.flow("rfme", n(), Flow::Return, None),
            _ => return None,
        },
        4 => c.flow(
            "break",
            n().i(i64::from(s)).i(i64::from(t)),
            Flow::Trap,
            None,
        ),
        5 if t == 0 && s == 0 => c.flow("syscall", n(), Flow::Syscall, None),
        5 if t == 0 && s == 1 => c.insn("simcall", n()),
        6 => c.insn("rsil", n().a(t).i(i64::from(s))),
        7 if t == 0 => c.insn("waiti", n().i(i64::from(s))),
        // The manual asks for bs to be a multiple of 4 (8); like LLVM, any
        // s decodes and prints as written.
        8 => c.insn("any4", n().b(t).b(s)),
        9 => c.insn("all4", n().b(t).b(s)),
        10 => c.insn("any8", n().b(t).b(s)),
        11 => c.insn("all8", n().b(t).b(s)),
        _ => return None,
    })
}

/// op0 = 0, op1 = 1.
fn rst1(c: &Ctx, w: u32) -> Option<Insn> {
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let op2 = (w >> 20) & 15;
    let n = B::new;
    Some(match op2 {
        0 | 1 => {
            let sa = 32 - (((op2 & 1) << 4) | t);
            c.insn("slli", n().a(r).a(s).i(i64::from(sa)))
        }
        2 | 3 => c.insn("srai", n().a(r).a(t).i(i64::from(((op2 & 1) << 4) | s))),
        4 => c.insn("srli", n().a(r).a(t).i(i64::from(s))),
        6 => c.insn("xsr", n().a(t).push(sr((r << 4) | s)?)),
        8 => c.insn("src", n().a(r).a(s).a(t)),
        9 if s == 0 => c.insn("srl", n().a(r).a(t)),
        10 if t == 0 => c.insn("sll", n().a(r).a(s)),
        11 if s == 0 => c.insn("sra", n().a(r).a(t)),
        12 => c.insn("mul16u", n().a(r).a(s).a(t)),
        13 => c.insn("mul16s", n().a(r).a(s).a(t)),
        15 => match r {
            0 => c.insn("lict", n().a(t).a(s)),
            1 => c.insn("sict", n().a(t).a(s)),
            2 => c.insn("licw", n().a(t).a(s)),
            3 => c.insn("sicw", n().a(t).a(s)),
            8 => c.insn("ldct", n().a(t).a(s)),
            9 => c.insn("sdct", n().a(t).a(s)),
            14 if s == 0 && t == 0 => c.flow("rfdo", n(), Flow::Return, None),
            14 if s == 0 && t == 1 => c.flow("rfdd", n(), Flow::Return, None),
            _ => return None,
        },
        _ => return None,
    })
}

/// op0 = 0, op1 = 10: floating-point arithmetic and conversions.
fn fp0(c: &Ctx, w: u32) -> Option<Insn> {
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let op2 = (w >> 20) & 15;
    let n = B::new;
    let fff = |m: &'static str| Some(c.insn(m, n().f(r).f(s).f(t)));
    let to_int = |m: &'static str| Some(c.insn(m, n().a(r).f(s).i(i64::from(t))));
    let ff = |m: &'static str| Some(c.insn(m, n().f(r).f(s)));
    match op2 {
        0 => fff("add.s"),
        1 => fff("sub.s"),
        2 => fff("mul.s"),
        4 => fff("madd.s"),
        5 => fff("msub.s"),
        6 => fff("maddn.s"),
        7 => fff("divn.s"),
        8 => to_int("round.s"),
        9 => to_int("trunc.s"),
        10 => to_int("floor.s"),
        11 => to_int("ceil.s"),
        12 => Some(c.insn("float.s", n().f(r).a(s).i(i64::from(t)))),
        13 => Some(c.insn("ufloat.s", n().f(r).a(s).i(i64::from(t)))),
        14 => to_int("utrunc.s"),
        15 => match t {
            0 => ff("mov.s"),
            1 => ff("abs.s"),
            3 => Some(c.insn("const.s", n().f(r).i(i64::from(s)))),
            4 => Some(c.insn("rfr", n().a(r).f(s))),
            5 => Some(c.insn("wfr", n().f(r).a(s))),
            6 => ff("neg.s"),
            7 => ff("div0.s"),
            8 => ff("recip0.s"),
            9 => ff("sqrt0.s"),
            10 => ff("rsqrt0.s"),
            11 => ff("nexp01.s"),
            12 => ff("mksadj.s"),
            13 => ff("mkdadj.s"),
            14 => ff("addexp.s"),
            15 => ff("addexpm.s"),
            _ => None,
        },
        _ => None,
    }
}

/// op0 = 2: loads, stores, immediates, cache operations.
fn lsai(c: &Ctx, w: u32) -> Option<Insn> {
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let imm8 = (w >> 16) & 0xff;
    let n = B::new;
    let mem =
        |m: &'static str, scale: u32| Some(c.insn(m, n().a(t).a(s).i(i64::from(imm8 << scale))));
    match r {
        0 => mem("l8ui", 0),
        1 => mem("l16ui", 1),
        2 => mem("l32i", 2),
        4 => mem("s8i", 0),
        5 => mem("s16i", 1),
        6 => mem("s32i", 2),
        7 => cache(c, w),
        9 => mem("l16si", 1),
        10 => {
            let imm = sext((s << 8) | imm8, 12);
            Some(c.insn("movi", n().a(t).i(i64::from(imm))))
        }
        11 => mem("l32ai", 2),
        12 => Some(c.insn("addi", n().a(t).a(s).i(i64::from(sext(imm8, 8))))),
        13 => Some(c.insn("addmi", n().a(t).a(s).i(i64::from(sext(imm8, 8)) * 256))),
        14 => mem("s32c1i", 2),
        15 => mem("s32ri", 2),
        _ => None,
    }
}

/// op0 = 2, r = 7: cache operations.
fn cache(c: &Ctx, w: u32) -> Option<Insn> {
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let op1 = (w >> 16) & 15;
    let op2 = (w >> 20) & 15;
    let imm8 = (w >> 16) & 0xff;
    let n = B::new;
    let off8 = |m: &'static str| Some(c.insn(m, n().a(s).i(i64::from(imm8 << 2))));
    let off4 = |m: &'static str| Some(c.insn(m, n().a(s).i(i64::from(op2 << 4))));
    match t {
        0 => off8("dpfr"),
        1 => off8("dpfw"),
        2 => off8("dpfro"),
        3 => off8("dpfwo"),
        4 => off8("dhwb"),
        5 => off8("dhwbi"),
        6 => off8("dhi"),
        7 => off8("dii"),
        8 => match op1 {
            0 => off4("dpfl"),
            2 => off4("dhu"),
            3 => off4("diu"),
            4 => off4("diwb"),
            5 => off4("diwbi"),
            _ => None,
        },
        12 => off8("ipf"),
        13 => match op1 {
            0 => off4("ipfl"),
            2 => off4("ihu"),
            3 => off4("iiu"),
            _ => None,
        },
        14 => off8("ihi"),
        15 => off8("iii"),
        _ => None,
    }
}

const MUL_AA: [[&str; 4]; 4] = [
    ["umul.aa.ll", "umul.aa.hl", "umul.aa.lh", "umul.aa.hh"],
    ["mul.aa.ll", "mul.aa.hl", "mul.aa.lh", "mul.aa.hh"],
    ["mula.aa.ll", "mula.aa.hl", "mula.aa.lh", "mula.aa.hh"],
    ["muls.aa.ll", "muls.aa.hl", "muls.aa.lh", "muls.aa.hh"],
];
const MUL_AD: [[&str; 4]; 3] = [
    ["mul.ad.ll", "mul.ad.hl", "mul.ad.lh", "mul.ad.hh"],
    ["mula.ad.ll", "mula.ad.hl", "mula.ad.lh", "mula.ad.hh"],
    ["muls.ad.ll", "muls.ad.hl", "muls.ad.lh", "muls.ad.hh"],
];
const MUL_DA: [[&str; 4]; 3] = [
    ["mul.da.ll", "mul.da.hl", "mul.da.lh", "mul.da.hh"],
    ["mula.da.ll", "mula.da.hl", "mula.da.lh", "mula.da.hh"],
    ["muls.da.ll", "muls.da.hl", "muls.da.lh", "muls.da.hh"],
];
const MUL_DD: [[&str; 4]; 3] = [
    ["mul.dd.ll", "mul.dd.hl", "mul.dd.lh", "mul.dd.hh"],
    ["mula.dd.ll", "mula.dd.hl", "mula.dd.lh", "mula.dd.hh"],
    ["muls.dd.ll", "muls.dd.hl", "muls.dd.lh", "muls.dd.hh"],
];
const MULA_DA_LD: [[&str; 4]; 2] = [
    [
        "mula.da.ll.ldinc",
        "mula.da.hl.ldinc",
        "mula.da.lh.ldinc",
        "mula.da.hh.ldinc",
    ],
    [
        "mula.da.ll.lddec",
        "mula.da.hl.lddec",
        "mula.da.lh.lddec",
        "mula.da.hh.lddec",
    ],
];
const MULA_DD_LD: [[&str; 4]; 2] = [
    [
        "mula.dd.ll.ldinc",
        "mula.dd.hl.ldinc",
        "mula.dd.lh.ldinc",
        "mula.dd.hh.ldinc",
    ],
    [
        "mula.dd.ll.lddec",
        "mula.dd.hl.lddec",
        "mula.dd.lh.lddec",
        "mula.dd.hh.lddec",
    ],
];

/// op0 = 4: MAC16.
fn mac16(c: &Ctx, w: u32) -> Option<Insn> {
    let t = (w >> 4) & 15;
    let s = (w >> 8) & 15;
    let r = (w >> 12) & 15;
    let op1 = (w >> 16) & 15;
    let op2 = (w >> 20) & 15;
    let n = B::new;
    let half = (op1 & 3) as usize;
    let kind = (op1 >> 2) as usize; // 0 umul, 1 mul, 2 mula, 3 muls
    // mx is r[2] (m0/m1), my is t[2] (m2/m3), mw is r[1:0].
    let mx_ok = r & 0b1011 == 0;
    let my_ok = t & 0b1011 == 0;
    let mx = (r >> 2) & 1;
    let my = 2 + ((t >> 2) & 1);
    Some(match op2 {
        0 | 1 => {
            // MULA.DD.*.LDINC / LDDEC mw, as, mx, my
            if kind != 2 || r & 8 != 0 || !my_ok {
                return None;
            }
            let m = MULA_DD_LD[op2 as usize][half];
            c.insn(m, n().m(r & 3).a(s).m(mx).m(my))
        }
        2 => {
            if kind == 0 || s != 0 || !mx_ok || !my_ok {
                return None;
            }
            c.insn(MUL_DD[kind - 1][half], n().m(mx).m(my))
        }
        3 => {
            if kind == 0 || r != 0 || !my_ok {
                return None;
            }
            c.insn(MUL_AD[kind - 1][half], n().a(s).m(my))
        }
        4 | 5 => {
            if kind != 2 || r & 8 != 0 {
                return None;
            }
            let m = MULA_DA_LD[(op2 - 4) as usize][half];
            c.insn(m, n().m(r & 3).a(s).m(mx).a(t))
        }
        6 => {
            if kind == 0 || s != 0 || !mx_ok {
                return None;
            }
            c.insn(MUL_DA[kind - 1][half], n().m(mx).a(t))
        }
        7 => {
            if r != 0 {
                return None;
            }
            c.insn(MUL_AA[kind][half], n().a(s).a(t))
        }
        8 | 9 => {
            if op1 != 0 || r & 12 != 0 || t != 0 {
                return None;
            }
            c.insn(if op2 == 8 { "ldinc" } else { "lddec" }, n().m(r & 3).a(s))
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8], address: u64) -> String {
        decode(bytes, address)
            .map(|i| i.to_string())
            .unwrap_or_else(|| "<none>".into())
    }

    #[test]
    fn core_from_llvm_objdump() {
        // Rows from llvm-objdump 18.1.3 on the ESP32 app.
        assert_eq!(text(&[0x40, 0x3f, 0x20], 0x400d003e), "or a3, a15, a4");
        assert_eq!(text(&[0x40, 0x3f, 0x15], 0x400d004a), "extui a3, a4, 31, 2");
        assert_eq!(text(&[0x02, 0x40, 0x3f], 0x400d0029), "s8i a0, a0, 63");
        assert_eq!(text(&[0x92, 0xa0, 0x7d], 0x400d00ca), "movi a9, 125");
        assert_eq!(text(&[0xc0, 0x20, 0x00], 0x400d00cd), "memw");
        // bbsi a6, 6, . +13
        assert_eq!(
            text(&[0x67, 0xe6, 0x09], 0x400d0050),
            "bbsi a6, 6, 0x400d005d"
        );
        // bgeu a11, a6, . +118
        assert_eq!(
            text(&[0x67, 0xbb, 0x72], 0x400d0056),
            "bgeu a11, a6, 0x400d00cc"
        );
        // j . 0
        let j = decode(&[0x06, 0xff, 0xff], 0x40080010).unwrap();
        assert_eq!(j.to_string(), "j 0x40080010");
        assert_eq!((j.flow, j.target), (Flow::Branch, Some(0x40080010)));
    }

    #[test]
    fn l32r_literal() {
        // l32r a10, . -7 at 0x40080007 -> 0x40080000
        let i = decode(&[0xa1, 0xfe, 0xff], 0x40080007).unwrap();
        assert_eq!(i.to_string(), "l32r a10, 0x40080000");
        assert_eq!(i.literal, Some(0x40080000));
        // imm16 = 0x4002: one-extended offset -196600.
        let i = decode(&[0x41, 0x02, 0x40], 0x40080000).unwrap();
        assert_eq!(i.literal, Some(0x40080000 - 196600));
        // Wraps at 32 bits.
        let i = decode(&[0x01, 0xff, 0xff], 0x0).unwrap();
        assert_eq!(i.literal, Some(0xffff_fffc));
    }

    #[test]
    fn density() {
        assert_eq!(text(&[0x3a, 0x23], 0), "add.n a2, a3, a3");
        assert_eq!(text(&[0x0b, 0x22], 0), "addi.n a2, a2, -1");
        assert_eq!(text(&[0x28, 0x13], 0), "l32i.n a2, a3, 4");
        assert_eq!(text(&[0x0d, 0x02], 0), "mov.n a0, a2");
        // movi.n a2, -32 : imm7 = 0x60
        assert_eq!(text(&[0x6c, 0x02], 0), "movi.n a2, -32");
        assert_eq!(text(&[0x5c, 0xf2], 0), "movi.n a2, 95");
        let r = decode(&[0x0d, 0xf0], 0).unwrap();
        assert_eq!(
            (r.to_string().as_str(), r.len, r.flow),
            ("ret.n", 2, Flow::Return)
        );
        assert_eq!(decode(&[0x1d, 0xf0], 0).unwrap().mnemonic, "retw.n");
        assert_eq!(decode(&[0x3d, 0xf0], 0).unwrap().mnemonic, "nop.n");
        assert_eq!(decode(&[0x6d, 0xf0], 0).unwrap().flow, Flow::Trap);
        assert_eq!(text(&[0x2d, 0xf5], 0), "break.n 5");
        // beqz.n a2, +4+0x13 ; bnez.n
        let b = decode(&[0x8c, 0x32], 0x100).unwrap();
        assert_eq!(b.to_string(), "beqz.n a2, 0x107");
        assert_eq!(b.flow, Flow::Conditional);
        assert_eq!(decode(&[0xcc, 0x32], 0x100).unwrap().mnemonic, "bnez.n");
        assert!(decode(&[0x4d, 0xf0], 0).is_none());
    }

    #[test]
    fn windowed() {
        let e = decode(&[0x36, 0x41, 0x00], 0x40080004).unwrap();
        assert_eq!(e.to_string(), "entry a1, 32");
        // call8 at 0x4008000a: offset field 0x13fc -> target.
        let c = decode(&[0x25, 0x0f, 0x50], 0x4008000a).unwrap();
        assert_eq!((c.flow, c.window), (Flow::Call, 8));
        let off = (0x500f25u32 >> 6) << 2;
        assert_eq!(c.target, Some(u64::from((0x4008000au32 & !3) + 4 + off)));
        let cx = decode(&[0xe0, 0x08, 0x00], 0).unwrap();
        assert_eq!(
            (cx.to_string().as_str(), cx.flow, cx.window),
            ("callx8 a8", Flow::IndirectCall, 8)
        );
        assert_eq!(decode(&[0x90, 0x00, 0x00], 0).unwrap().mnemonic, "retw");
        assert_eq!(text(&[0x10, 0x11, 0x00], 0), "movsp a1, a1");
        assert_eq!(text(&[0xf0, 0x80, 0x40], 0), "rotw -1");
        assert_eq!(text(&[0x20, 0x03, 0x09], 0), "l32e a2, a3, -64");
        assert_eq!(text(&[0x20, 0xf3, 0x49], 0), "s32e a2, a3, -4");
        assert_eq!(decode(&[0x00, 0x34, 0x00], 0).unwrap().flow, Flow::Return);
        assert_eq!(decode(&[0x00, 0x35, 0x00], 0).unwrap().mnemonic, "rfwu");
    }

    #[test]
    fn flows() {
        assert_eq!(decode(&[0x80, 0x00, 0x00], 0).unwrap().flow, Flow::Return); // ret
        assert_eq!(
            decode(&[0xa0, 0x02, 0x00], 0).unwrap().flow,
            Flow::IndirectBranch
        ); // jx a2
        assert_eq!(
            decode(&[0xc0, 0x02, 0x00], 0).unwrap().flow,
            Flow::IndirectCall
        ); // callx0
        assert_eq!(decode(&[0x00, 0x00, 0x00], 0).unwrap().flow, Flow::Trap); // ill
        assert_eq!(decode(&[0x00, 0x50, 0x00], 0).unwrap().flow, Flow::Syscall);
        assert_eq!(text(&[0x00, 0x51, 0x00], 0), "simcall");
        assert_eq!(text(&[0x20, 0x41, 0x00], 0), "break 1, 2");
        assert_eq!(decode(&[0x20, 0x41, 0x00], 0).unwrap().flow, Flow::Trap);
        assert_eq!(decode(&[0x00, 0x30, 0x00], 0).unwrap().mnemonic, "rfe");
        assert_eq!(decode(&[0x00, 0x32, 0x00], 0).unwrap().mnemonic, "rfde");
        assert_eq!(text(&[0x10, 0x33, 0x00], 0), "rfi 3");
        // call0 at an unaligned address uses (pc & !3).
        let c = decode(&[0x05, 0x00, 0x00], 0x102).unwrap();
        assert_eq!((c.flow, c.target, c.window), (Flow::Call, Some(0x104), 0));
        // loop a2, LEND = pc + 4 + imm8
        let l = decode(&[0x76, 0x82, 0x10], 0x1000).unwrap();
        assert_eq!(l.to_string(), "loop a2, 0x1014");
        assert_eq!((l.flow, l.target), (Flow::Loop, Some(0x1014)));
        assert_eq!(decode(&[0x76, 0x92, 0x10], 0).unwrap().mnemonic, "loopnez");
        assert_eq!(decode(&[0x76, 0xa2, 0x10], 0).unwrap().mnemonic, "loopgtz");
        // bt b1, . +4+16
        let b = decode(&[0x76, 0x11, 0x10], 0x10).unwrap();
        assert_eq!(
            (b.to_string().as_str(), b.flow),
            ("bt b1, 0x24", Flow::Conditional)
        );
        // beqz a2 with negative 12-bit offset wraps below zero.
        let b = decode(&[0x16, 0xb2, 0xff], 0).unwrap();
        assert_eq!(b.target, Some(0xffff_ffff));
        assert_eq!(b.to_string(), "beqz a2, 0xffffffff");
        // beqi a2, -1 ; bgeui a2, 65536
        assert_eq!(text(&[0x26, 0x02, 0x04], 0), "beqi a2, -1, 0x8");
        assert_eq!(text(&[0xf6, 0x12, 0x04], 0), "bgeui a2, 65536, 0x8");
    }

    #[test]
    fn options() {
        assert_eq!(text(&[0x40, 0x23, 0x82], 0), "mull a2, a3, a4");
        assert_eq!(text(&[0x40, 0x23, 0xd2], 0), "quos a2, a3, a4");
        assert_eq!(text(&[0x30, 0xf2, 0x40], 0), "nsau a3, a2");
        assert_eq!(text(&[0x00, 0x23, 0x23], 0), "sext a2, a3, 7");
        assert_eq!(text(&[0x20, 0xe6, 0x03], 0), "rsr a2, ps");
        assert_eq!(text(&[0x20, 0x03, 0x13], 0), "wsr a2, sar");
        assert_eq!(text(&[0x20, 0x03, 0x61], 0), "xsr a2, sar");
        assert!(decode(&[0x20, 0x06, 0x03], 0).is_none()); // SR 6 does not exist
        assert_eq!(text(&[0x20, 0xe2, 0x13], 0), "wsr a2, intset");
        assert_eq!(text(&[0x20, 0xe2, 0x03], 0), "rsr a2, interrupt");
        assert!(decode(&[0x70, 0x20, 0xe3], 0).is_none()); // UR 7 is not an ESP32 register
        assert_eq!(text(&[0x70, 0x2e, 0xe3], 0), "rur a2, threadptr");
        assert_eq!(text(&[0x30, 0x12, 0x0a], 0), "add.s f1, f2, f3");
        assert_eq!(text(&[0x30, 0x12, 0x4b], 0), "olt.s b1, f2, f3");
        assert_eq!(text(&[0x40, 0x84, 0x00], 0), "any4 b4, b4");
        assert_eq!(text(&[0x40, 0x81, 0x00], 0), "any4 b4, b1"); // as LLVM: bs need not be aligned
        assert!(decode(&[0x20, 0xa5, 0xfa], 0).is_none()); // FP1OP t = 2 is reserved
        assert_eq!(text(&[0x32, 0xe2, 0xe2], 0), "s32c1i a3, a2, 904");
        assert_eq!(text(&[0x00, 0x73, 0x00], 0), "waiti 3");
        assert_eq!(text(&[0x40, 0x23, 0x7a], 0), "divn.s f2, f3, f4");
        // MAC16 (agrees with capstone-next).
        assert_eq!(
            text(&[0x04, 0x03, 0x08], 0),
            "mula.dd.ll.ldinc m0, a3, m0, m2"
        );
        assert_eq!(text(&[0x04, 0x13, 0x80], 0), "ldinc m1, a3");
        assert_eq!(text(&[0x34, 0x02, 0x73], 0), "umul.aa.hh a2, a3");
        // Cache and TLB (ISA manual encodings).
        assert_eq!(text(&[0x42, 0x71, 0x8b], 0), "dhwb a1, 556");
        assert_eq!(text(&[0xc0, 0xd0, 0x50], 0), "pdtlb a12, a0");
    }

    #[test]
    fn malformed() {
        assert!(decode(&[], 0).is_none());
        assert!(decode(&[0x36, 0x41], 0).is_none()); // 24-bit, truncated
        assert!(decode(&[0x3a], 0).is_none()); // 16-bit, truncated
        assert!(decode(&[0x0e, 0, 0], 0).is_none()); // op0 14
        assert!(decode(&[0x0f, 0, 0], 0).is_none()); // op0 15
        assert!(decode(&[0x00, 0x00, 0x06], 0).is_none()); // CUST0
        assert!(decode(&[0x10, 0x00, 0x00], 0).is_none()); // ill with t != 0
        // Every input of up to three bytes decodes without panicking.
        for a in 0..=255u8 {
            for b in (0..=255u8).step_by(7) {
                for c in (0..=255u8).step_by(13) {
                    let _ = decode(&[a, b, c], 0xffff_fffe).map(|i| i.to_string());
                }
                let _ = decode(&[a, b], u64::MAX);
            }
        }
    }
}
