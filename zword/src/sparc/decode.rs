//! SPARC instruction decoding: SPARC V8 (32-bit) and SPARC V9 (64-bit)
//! big-endian 32-bit instruction words.
//!
//! Covered: every format-1/2/3 integer instruction (arithmetic, logical,
//! shifts including `sllx`/`srlx`/`srax`, V8 multiply/divide and the V9
//! `mulx`/`sdivx`/`udivx`, condition-code and tagged forms, `sethi`,
//! `save`/`restore`, all integer loads and stores including `ldd`/`std`,
//! `ldx`/`stx`, `ldsw`, the alternate-space forms, `ldstub`, `swap`,
//! `casa`/`casxa`, `prefetch`, `membar`, `stbar`, `flush`), all control
//! transfers (`Bicc`, `BPcc`, `BPr`, `FBfcc`, `FBPfcc`, coprocessor `CBccc`,
//! `call`, `jmpl`, `rett`/`return`, `done`/`retry`, `Tcc`), state-register
//! moves (`rd`/`wr` of `%y`, `%asrN`, `%ccr`, `%asi`, `%tick`, `%pc`,
//! `%fprs`, `%psr`, `%wim`, `%tbr`; `rdpr`/`wrpr`; `sir`, `saved`,
//! `restored`, `flushw`), FPop1/FPop2 (arithmetic, square root,
//! conversions, `fmov`/`fneg`/`fabs`, compares, V9 `fmovcc`/`fmovr`), the
//! integer `movcc`/`movr`, `popc`, floating-point and coprocessor loads and
//! stores (including `%fsr`, `%csr`, `%fq`, `%cq`), the LEON `umac`/`smac`,
//! `unimp`/`illtrap`, and the VIS 1/2/3 instructions that LLVM 18 knows
//! (IMPDEP1 op3 0x36, `siam`, `shutdown`, and the VIS3 FPop1 half-adds).
//! `decode_v8plus` decodes V8+ code (V9 instructions in a 32-bit image).
//!
//! Not covered (decode to `None`, as in LLVM 18): hyperprivileged registers
//! (`rdhpr`/`wrhpr`, `%gl`), VIS4, crypto, `prefetcha`, IMPDEP2 fused
//! multiply-add, and the coprocessor operate instructions (CPop1/CPop2).
//!
//! Sources: "The SPARC Architecture Manual, Version 8" (SPARC International,
//! 1992), chapter 5 and appendix F (opcode maps); "The SPARC Architecture
//! Manual, Version 9" (1994), chapter 6 and appendix E (opcode maps);
//! "UltraSPARC Architecture 2005/2007" for VIS. Mnemonics, aliases, register
//! names and the exact set of accepted encodings follow `llvm-objdump`
//! 18.1.3 with `--triple=sparc` (`v9 == false`) and `--triple=sparcv9`
//! (`v9 == true`) so that text can be compared word by word. LLVM quirks
//! kept on purpose: memory offsets, `mulx`/`udivx`/`sdivx`, `movcc` and
//! `movr` immediates print as unsigned field values (the operands keep the
//! sign-extended value); op3 0x39 prints as `rett` in both modes; `ldd`/`std`
//! pairs print `%o6`/`%i6`; reserved `rcond` values 0 and 4 print as `bra`,
//! `movra`, `fmovrsa`; several VIS operands use double registers and
//! `movxtod`/`movwtos` print as `movdtox`, `fnmul*`/`fnsmuld` as `fnhadd*`.
//! VIS decodes in both modes although LLVM only accepts it with `+vis`,
//! `+vis2`, `+vis3`. A word with a reserved or unknown encoding decodes to
//! `None`.
//!
//! This module is a pure function of the instruction word: it depends on
//! nothing else in the crate.

use std::fmt;

/// How control continues after an instruction (ignoring its delay slot,
/// which `Delay` describes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    Next,
    /// Unconditional direct branch (`ba`, `bn,a`).
    Branch,
    /// Conditional direct branch.
    Conditional,
    /// `call disp30`.
    Call,
    /// `jmpl` with `rd = %g0` that is not a return.
    IndirectBranch,
    /// `jmpl` with any other `rd`.
    IndirectCall,
    /// `ret`, `retl`, the `+12` struct-return forms, `rett`/`return`,
    /// `done`, `retry`.
    Return,
    /// Unconditional trap without a known system-call number, `unimp`.
    Trap,
    /// Conditional `Tcc`.
    ConditionalTrap,
    /// `ta` with a Linux system-call trap number (0x10, 0x6d, 0x6e).
    Syscall,
}

/// Which paths execute the next word (the delay slot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delay {
    /// Not a delayed transfer (or one equivalent to sequential flow).
    None,
    /// The slot executes on every path.
    Always,
    /// Annulled conditional branch: the slot executes only when taken.
    IfTaken,
    /// Annulled unconditional branch: the slot never executes.
    Never,
}

/// Second operand of an address: a register or a 13-bit immediate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Off {
    R(u8),
    /// Sign-extended simm13; printed as the unsigned 13-bit field.
    Imm(i16),
}

/// Address space of a memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Asi {
    None,
    /// Immediate ASI; `named` selects LLVM's V9 `#ASI_*` spelling.
    Num(u8, bool),
    /// The `%asi` register (i = 1 forms).
    Reg,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// Integer register 0-31.
    R(u8),
    /// Even integer register naming a pair (`ldd`, `std`); LLVM prints the
    /// pair names, so 14 and 30 are `%o6` and `%i6`, not `%sp` and `%fp`.
    P(u8),
    /// Floating-point register as numbered in text (`%f0`-`%f63`).
    F(u8),
    /// Coprocessor register.
    C(u8),
    /// Signed immediate printed in decimal.
    Imm(i64),
    /// Immediate whose value is the sign-extended field but which LLVM
    /// prints as the unsigned low `bits` bits.
    ImmU(i64, u8),
    /// `[rs1+off] asi`.
    Mem(u8, Off, Asi),
    /// `rs1+off` without brackets (`jmpl`, `rett`, `flush`).
    Addr(u8, Off),
    /// `rs1 + off` of a `Tcc` (immediate is the 7-bit trap number).
    TrapAddr(u8, Off),
    /// A named register or condition-code field (`%y`, `%icc`, `%fsr`, ...).
    Special(&'static str),
    /// `%asrN`.
    Asr(u8),
    /// `membar` mask.
    Membar(u16),
    /// Absolute branch or call target.
    Target(u64),
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Insn {
    pub word: u32,
    pub mnemonic: &'static str,
    /// Annul bit set on a branch: `,a` follows the mnemonic.
    pub annul: bool,
    /// Predict-not-taken on a V9 branch: `,pn` follows (and `,a`).
    pub pn: bool,
    pub ops: [Op; 4],
    pub count: u8,
    pub flow: Flow,
    pub target: Option<u64>,
    pub delay: Delay,
}

impl Insn {
    pub(crate) fn operands(&self) -> &[Op] {
        &self.ops[..usize::from(self.count)]
    }
}

const IREG: [&str; 32] = [
    "%g0", "%g1", "%g2", "%g3", "%g4", "%g5", "%g6", "%g7", "%o0", "%o1", "%o2", "%o3", "%o4",
    "%o5", "%sp", "%o7", "%l0", "%l1", "%l2", "%l3", "%l4", "%l5", "%l6", "%l7", "%i0", "%i1",
    "%i2", "%i3", "%i4", "%i5", "%fp", "%i7",
];

fn reg_name(n: u8) -> &'static str {
    IREG[usize::from(n & 31)]
}

fn asi_name(asi: u8) -> Option<&'static str> {
    Some(match asi {
        0x04 => "#ASI_N",
        0x0c => "#ASI_N_L",
        0x10 => "#ASI_AIUP",
        0x11 => "#ASI_AIUS",
        0x18 => "#ASI_AIUP_L",
        0x19 => "#ASI_AIUS_L",
        0x80 => "#ASI_P",
        0x81 => "#ASI_S",
        0x82 => "#ASI_PNF",
        0x83 => "#ASI_SNF",
        0x88 => "#ASI_P_L",
        0x89 => "#ASI_S_L",
        0x8a => "#ASI_PNF_L",
        0x8b => "#ASI_SNF_L",
        _ => return None,
    })
}

impl fmt::Display for Off {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Off::R(r) => f.write_str(reg_name(r)),
            Off::Imm(v) => write!(f, "{}", (v as u16) & 0x1fff),
        }
    }
}

/// LLVM's address printing: `%g0` and a zero second operand are dropped.
fn write_addr(f: &mut fmt::Formatter<'_>, base: u8, off: Off) -> fmt::Result {
    let first = base != 0;
    if first {
        f.write_str(reg_name(base))?;
    }
    let zero = matches!(off, Off::R(0) | Off::Imm(0));
    if !(first && zero) {
        if first {
            f.write_str("+")?;
        }
        write!(f, "{off}")?;
    }
    Ok(())
}

const MEMBAR_TAGS: [&str; 7] = [
    "#LoadLoad",
    "#StoreLoad",
    "#LoadStore",
    "#StoreStore",
    "#Lookaside",
    "#MemIssue",
    "#Sync",
];

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Op::R(n) => f.write_str(reg_name(n)),
            Op::P(n) => match n & 31 {
                14 => f.write_str("%o6"),
                30 => f.write_str("%i6"),
                _ => f.write_str(reg_name(n)),
            },
            Op::F(n) => write!(f, "%f{n}"),
            Op::C(n) => write!(f, "%c{n}"),
            Op::Imm(v) => write!(f, "{v}"),
            Op::ImmU(v, bits) => {
                let mask = if bits >= 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                write!(f, "{}", (v as u64) & mask)
            }
            Op::Mem(base, off, asi) => {
                f.write_str("[")?;
                write_addr(f, base, off)?;
                f.write_str("]")?;
                match asi {
                    Asi::None => Ok(()),
                    Asi::Reg => f.write_str(" %asi"),
                    Asi::Num(n, named) => match asi_name(n) {
                        Some(name) if named => write!(f, " {name}"),
                        _ => write!(f, " {n}"),
                    },
                }
            }
            Op::Addr(base, off) => write_addr(f, base, off),
            Op::TrapAddr(base, off) => match off {
                Off::R(r) => write!(f, "{} + {}", reg_name(base), reg_name(r)),
                Off::Imm(v) => write!(f, "{} + {}", reg_name(base), v),
            },
            Op::Special(name) => f.write_str(name),
            Op::Asr(n) => write!(f, "%asr{n}"),
            Op::Membar(mask) => {
                if mask > 127 {
                    return write!(f, "{mask}");
                }
                let mut first = true;
                for (bit, tag) in MEMBAR_TAGS.iter().enumerate() {
                    if mask & (1 << bit) != 0 {
                        if !first {
                            f.write_str(" | ")?;
                        }
                        f.write_str(tag)?;
                        first = false;
                    }
                }
                Ok(())
            }
            Op::Target(t) => write!(f, "{t:#x}"),
        }
    }
}

impl fmt::Display for Insn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.mnemonic)?;
        if self.annul {
            f.write_str(",a")?;
        }
        if self.pn {
            f.write_str(",pn")?;
        }
        let mut first = true;
        for op in self.operands() {
            // An empty membar mask prints nothing.
            if matches!(op, Op::Membar(0)) {
                continue;
            }
            f.write_str(if first { " " } else { ", " })?;
            write!(f, "{op}")?;
            first = false;
        }
        Ok(())
    }
}

/// Operand list builder.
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
    fn r(self, n: u8) -> Self {
        self.push(Op::R(n))
    }
}

fn insn(word: u32, mnemonic: &'static str, b: B) -> Insn {
    Insn {
        word,
        mnemonic,
        annul: false,
        pn: false,
        ops: b.ops,
        count: b.count,
        flow: Flow::Next,
        target: None,
        delay: Delay::None,
    }
}

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(value) << shift) as i64) >> shift
}

/// Fields of a format-3 word.
#[derive(Clone, Copy)]
struct W(u32);

impl W {
    fn rd(self) -> u8 {
        ((self.0 >> 25) & 31) as u8
    }
    fn op3(self) -> u32 {
        (self.0 >> 19) & 63
    }
    fn rs1(self) -> u8 {
        ((self.0 >> 14) & 31) as u8
    }
    fn i(self) -> bool {
        self.0 & (1 << 13) != 0
    }
    fn rs2(self) -> u8 {
        (self.0 & 31) as u8
    }
    /// Bits 12-5: the ASI of i = 0 forms, otherwise reserved.
    fn asi(self) -> u8 {
        ((self.0 >> 5) & 0xff) as u8
    }
    fn simm13(self) -> i64 {
        sext(self.0 & 0x1fff, 13)
    }
    fn opf(self) -> u32 {
        (self.0 >> 5) & 0x1ff
    }
    fn low13(self) -> u32 {
        self.0 & 0x1fff
    }
}

const BICC: [&str; 16] = [
    "bn", "be", "ble", "bl", "bleu", "bcs", "bneg", "bvs", "ba", "bne", "bg", "bge", "bgu", "bcc",
    "bpos", "bvc",
];
const FBFCC: [&str; 16] = [
    "fbn", "fbne", "fblg", "fbul", "fbl", "fbug", "fbg", "fbu", "fba", "fbe", "fbue", "fbge",
    "fbuge", "fble", "fbule", "fbo",
];
const CBCCC: [&str; 16] = [
    "cbn", "cb123", "cb12", "cb13", "cb1", "cb23", "cb2", "cb3", "cba", "cb0", "cb03", "cb02",
    "cb023", "cb01", "cb013", "cb012",
];
const BPR: [&str; 8] = [
    "bra", "brz", "brlez", "brlz", "bra", "brnz", "brgz", "brgez",
];
const TCC: [&str; 16] = [
    "tn", "te", "tle", "tl", "tleu", "tcs", "tneg", "tvs", "ta", "tne", "tg", "tge", "tgu", "tcc",
    "tpos", "tvc",
];
const MOV_ICC: [&str; 16] = [
    "movn", "move", "movle", "movl", "movleu", "movcs", "movneg", "movvs", "mova", "movne", "movg",
    "movge", "movgu", "movcc", "movpos", "movvc",
];
const MOV_FCC: [&str; 16] = [
    "movn", "movne", "movlg", "movul", "movl", "movug", "movg", "movu", "mova", "move", "movue",
    "movge", "movuge", "movle", "movule", "movo",
];
const MOVR: [&str; 8] = [
    "movra", "movrz", "movrlez", "movrlz", "movra", "movrnz", "movrgz", "movrgez",
];
const FMOVS_ICC: [&str; 16] = [
    "fmovsn", "fmovse", "fmovsle", "fmovsl", "fmovsleu", "fmovscs", "fmovsneg", "fmovsvs",
    "fmovsa", "fmovsne", "fmovsg", "fmovsge", "fmovsgu", "fmovscc", "fmovspos", "fmovsvc",
];
const FMOVD_ICC: [&str; 16] = [
    "fmovdn", "fmovde", "fmovdle", "fmovdl", "fmovdleu", "fmovdcs", "fmovdneg", "fmovdvs",
    "fmovda", "fmovdne", "fmovdg", "fmovdge", "fmovdgu", "fmovdcc", "fmovdpos", "fmovdvc",
];
const FMOVQ_ICC: [&str; 16] = [
    "fmovqn", "fmovqe", "fmovqle", "fmovql", "fmovqleu", "fmovqcs", "fmovqneg", "fmovqvs",
    "fmovqa", "fmovqne", "fmovqg", "fmovqge", "fmovqgu", "fmovqcc", "fmovqpos", "fmovqvc",
];
const FMOVS_FCC: [&str; 16] = [
    "fmovsn", "fmovsne", "fmovslg", "fmovsul", "fmovsl", "fmovsug", "fmovsg", "fmovsu", "fmovsa",
    "fmovse", "fmovsue", "fmovsge", "fmovsuge", "fmovsle", "fmovsule", "fmovso",
];
const FMOVD_FCC: [&str; 16] = [
    "fmovdn", "fmovdne", "fmovdlg", "fmovdul", "fmovdl", "fmovdug", "fmovdg", "fmovdu", "fmovda",
    "fmovde", "fmovdue", "fmovdge", "fmovduge", "fmovdle", "fmovdule", "fmovdo",
];
const FMOVQ_FCC: [&str; 16] = [
    "fmovqn", "fmovqne", "fmovqlg", "fmovqul", "fmovql", "fmovqug", "fmovqg", "fmovqu", "fmovqa",
    "fmovqe", "fmovque", "fmovqge", "fmovquge", "fmovqle", "fmovqule", "fmovqo",
];
const FMOVRS: [&str; 8] = [
    "fmovrsa",
    "fmovrsz",
    "fmovrslez",
    "fmovrslz",
    "fmovrsa",
    "fmovrsnz",
    "fmovrsgz",
    "fmovrsgez",
];
const FMOVRD: [&str; 8] = [
    "fmovrda",
    "fmovrdz",
    "fmovrdlez",
    "fmovrdlz",
    "fmovrda",
    "fmovrdnz",
    "fmovrdgz",
    "fmovrdgez",
];
const FMOVRQ: [&str; 8] = [
    "fmovrqa",
    "fmovrqz",
    "fmovrqlez",
    "fmovrqlz",
    "fmovrqa",
    "fmovrqnz",
    "fmovrqgz",
    "fmovrqgez",
];
const FCC: [&str; 4] = ["%fcc0", "%fcc1", "%fcc2", "%fcc3"];
const PRIV: [&str; 16] = [
    "%tpc",
    "%tnpc",
    "%tstate",
    "%tt",
    "%tick",
    "%tba",
    "%pstate",
    "%tl",
    "%pil",
    "%cwp",
    "%cansave",
    "%canrestore",
    "%cleanwin",
    "%otherwin",
    "%wstate",
    "%fq",
];

fn pick(table: &[&'static str], index: u32) -> &'static str {
    table.get(index as usize).copied().unwrap_or("")
}

/// Floating-point register classes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fp {
    S,
    D,
    Q,
}

/// Text number of a floating-point register field, `None` for quad fields
/// that name no register.
fn freg(class: Fp, n: u8) -> Option<u8> {
    let n = n & 31;
    match class {
        Fp::S => Some(n),
        Fp::D => Some((n & 0x1e) | ((n & 1) << 5)),
        Fp::Q => {
            if n & 2 != 0 {
                None
            } else {
                Some((n & 0x1c) | ((n & 1) << 5))
            }
        }
    }
}

fn fop(class: Fp, n: u8) -> Option<Op> {
    freg(class, n).map(Op::F)
}

/// Decode one instruction word at `address`. `v9` selects the 64-bit
/// (sparcv9) decoding; branch and call targets wrap at 64 bits then and at
/// 32 bits otherwise.
pub(crate) fn decode(word: u32, address: u64, v9: bool) -> Option<Insn> {
    decode_isa(word, address, v9, v9)
}

/// Decode V8+ code: the V9 instruction set in a 32-bit image (ELF
/// `EM_SPARC32PLUS`, or `EM_SPARC` with `EF_SPARC_32PLUS`), with targets
/// wrapping at 32 bits. The text matches `llvm-objdump --triple=sparc
/// --mattr=+v9`; plain `--triple=sparc` leaves the V9-only forms
/// (`%icc` branches and moves, `fbe %fccN`, `membar`, `casa`, ...) unknown.
pub(crate) fn decode_v8plus(word: u32, address: u64) -> Option<Insn> {
    decode_isa(word, address, true, false)
}

/// `v9`: accept and spell the V9 instruction set; `wide`: 64-bit targets.
fn decode_isa(word: u32, address: u64, v9: bool, wide: bool) -> Option<Insn> {
    let wrap = |t: u64| if wide { t } else { t & 0xffff_ffff };
    match word >> 30 {
        0 => format2(word, address, v9, &wrap),
        1 => {
            let disp = sext(word & 0x3fff_ffff, 30).wrapping_mul(4);
            let target = wrap(address.wrapping_add(disp as u64));
            let mut i = insn(word, "call", B::new().push(Op::Target(target)));
            i.flow = Flow::Call;
            i.target = Some(target);
            i.delay = Delay::Always;
            Some(i)
        }
        2 => arith(W(word), v9),
        _ => memory(W(word), v9),
    }
}

/// Flow and delay-slot semantics of a Bicc/BPcc/FBfcc/FBPfcc/CBccc word:
/// cond 8 is "always", cond 0 is "never" (annulled, it skips its slot and
/// continues at `skip`, the address after the slot).
fn branch(word: u32, name: &'static str, b: B, target: u64, skip: u64) -> Insn {
    let annul = word & (1 << 29) != 0;
    let cond = (word >> 25) & 15;
    let mut i = insn(word, name, b);
    i.annul = annul;
    match (cond, annul) {
        (8, false) => {
            i.flow = Flow::Branch;
            i.target = Some(target);
            i.delay = Delay::Always;
        }
        (8, true) => {
            i.flow = Flow::Branch;
            i.target = Some(target);
            i.delay = Delay::Never;
        }
        (0, false) => {
            i.flow = Flow::Next;
            i.delay = Delay::None;
        }
        (0, true) => {
            i.flow = Flow::Branch;
            i.target = Some(skip);
            i.delay = Delay::Never;
        }
        (_, false) => {
            i.flow = Flow::Conditional;
            i.target = Some(target);
            i.delay = Delay::Always;
        }
        (_, true) => {
            i.flow = Flow::Conditional;
            i.target = Some(target);
            i.delay = Delay::IfTaken;
        }
    }
    i
}

fn format2(word: u32, address: u64, v9: bool, wrap: &dyn Fn(u64) -> u64) -> Option<Insn> {
    let op2 = (word >> 22) & 7;
    let annul = word & (1 << 29) != 0;
    let cond = (word >> 25) & 15;
    let rel = |disp: i64| wrap(address.wrapping_add(disp.wrapping_mul(4) as u64));
    let skip = wrap(address.wrapping_add(8));
    match op2 {
        0 => {
            if (word >> 25) & 31 != 0 {
                return None;
            }
            let mut i = insn(
                word,
                "unimp",
                B::new().push(Op::Imm(i64::from(word & 0x3f_ffff))),
            );
            i.flow = Flow::Trap;
            Some(i)
        }
        1 | 5 => {
            // BPcc / FBPfcc.
            let cc = (word >> 20) & 3;
            let pn = word & (1 << 19) == 0;
            let target = rel(sext(word & 0x7_ffff, 19));
            let (name, ccname) = if op2 == 1 {
                let ccname = match cc {
                    0 if v9 => "%icc",
                    2 => "%xcc",
                    _ => return None,
                };
                (pick(&BICC, cond), ccname)
            } else {
                if !v9 {
                    return None;
                }
                (pick(&FBFCC, cond), pick(&FCC, cc))
            };
            let b = B::new().push(Op::Special(ccname)).push(Op::Target(target));
            let mut i = branch(word, name, b, target, skip);
            i.pn = pn;
            Some(i)
        }
        2 | 6 | 7 => {
            let table: &[&'static str] = match op2 {
                2 => &BICC,
                6 => &FBFCC,
                _ => &CBCCC,
            };
            let target = rel(sext(word & 0x3f_ffff, 22));
            let b = B::new().push(Op::Target(target));
            Some(branch(word, pick(table, cond), b, target, skip))
        }
        3 => {
            // BPr.
            if word & (1 << 28) != 0 {
                return None;
            }
            let rcond = (word >> 25) & 7;
            let pn = word & (1 << 19) == 0;
            let d16 = (((word >> 20) & 3) << 14) | (word & 0x3fff);
            let target = rel(sext(d16, 16));
            let rs1 = ((word >> 14) & 31) as u8;
            let mut i = insn(
                word,
                pick(&BPR, rcond),
                B::new().r(rs1).push(Op::Target(target)),
            );
            i.annul = annul;
            i.pn = pn;
            i.flow = Flow::Conditional;
            i.target = Some(target);
            i.delay = if annul { Delay::IfTaken } else { Delay::Always };
            Some(i)
        }
        _ => {
            // 4: sethi.
            let rd = ((word >> 25) & 31) as u8;
            let imm = word & 0x3f_ffff;
            if rd == 0 && imm == 0 {
                return Some(insn(word, "nop", B::new()));
            }
            Some(insn(
                word,
                "sethi",
                B::new().push(Op::Imm(i64::from(imm))).r(rd),
            ))
        }
    }
}

/// The reg_or_imm second source of a format-3 arithmetic word, `None` when
/// a register form has bits 12-5 set.
fn src2(w: W) -> Option<Op> {
    if w.i() {
        Some(Op::Imm(w.simm13()))
    } else if w.asi() != 0 {
        None
    } else {
        Some(Op::R(w.rs2()))
    }
}

/// Like `src2`, with LLVM's unsigned printing of the immediate.
fn src2u(w: W) -> Option<Op> {
    if w.i() {
        Some(Op::ImmU(w.simm13(), 13))
    } else if w.asi() != 0 {
        None
    } else {
        Some(Op::R(w.rs2()))
    }
}

/// Address `rs1 + reg_or_imm`.
fn off(w: W) -> Option<Off> {
    if w.i() {
        Some(Off::Imm(w.simm13() as i16))
    } else if w.asi() != 0 {
        None
    } else {
        Some(Off::R(w.rs2()))
    }
}

fn three(w: W, name: &'static str, s2: Op) -> Insn {
    insn(w.0, name, B::new().r(w.rs1()).push(s2).r(w.rd()))
}

fn asr_name(n: u8, v9: bool) -> Op {
    match n {
        0 => Op::Special("%y"),
        2 if v9 => Op::Special("%ccr"),
        3 if v9 => Op::Special("%asi"),
        4 if v9 => Op::Special("%tick"),
        5 if v9 => Op::Special("%pc"),
        6 if v9 => Op::Special("%fprs"),
        _ => Op::Asr(n),
    }
}

fn arith(w: W, v9: bool) -> Option<Insn> {
    let word = w.0;
    let rd = w.rd();
    let rs1 = w.rs1();
    let op3 = w.op3();
    let plain = |name: &'static str| src2(w).map(|s| three(w, name, s));
    // Register reads require an all-zero i/rs2 field.
    let read_clean = !w.i() && w.low13() == 0;
    match op3 {
        0x00 => plain("add"),
        0x01 => plain("and"),
        0x02 => {
            let s = src2(w)?;
            if rs1 == 0 {
                return Some(insn(word, "mov", B::new().push(s).r(rd)));
            }
            Some(three(w, "or", s))
        }
        0x03 => plain("xor"),
        0x04 => plain("sub"),
        0x05 => plain("andn"),
        0x06 => plain("orn"),
        0x07 => plain("xnor"),
        0x08 => plain("addx"),
        0x09 => src2u(w).map(|s| three(w, "mulx", s)),
        0x0a => plain("umul"),
        0x0b => plain("smul"),
        0x0c => plain("subx"),
        0x0d => src2u(w).map(|s| three(w, "udivx", s)),
        0x0e => plain("udiv"),
        0x0f => plain("sdiv"),
        0x10 => plain("addcc"),
        0x11 => plain("andcc"),
        0x12 => {
            let s = src2(w)?;
            if rd == 0 && s == Op::R(0) {
                return Some(insn(word, "tst", B::new().r(rs1)));
            }
            Some(three(w, "orcc", s))
        }
        0x13 => plain("xorcc"),
        0x14 => {
            let s = src2(w)?;
            if rd == 0 {
                return Some(insn(word, "cmp", B::new().r(rs1).push(s)));
            }
            Some(three(w, "subcc", s))
        }
        0x15 => plain("andncc"),
        0x16 => plain("orncc"),
        0x17 => plain("xnorcc"),
        0x18 => plain("addxcc"),
        0x1a => plain("umulcc"),
        0x1b => plain("smulcc"),
        0x1c => plain("subxcc"),
        0x1e => plain("udivcc"),
        0x1f => plain("sdivcc"),
        0x20 => plain("taddcc"),
        0x21 => plain("tsubcc"),
        0x22 => plain("taddcctv"),
        0x23 => plain("tsubcctv"),
        0x24 => plain("mulscc"),
        0x25..=0x27 => {
            let x = word & (1 << 12) != 0;
            let name = match (op3, x) {
                (0x25, false) => "sll",
                (0x25, true) => "sllx",
                (0x26, false) => "srl",
                (0x26, true) => "srlx",
                (_, false) => "sra",
                (_, true) => "srax",
            };
            let s = if w.i() {
                Op::Imm(i64::from(word & 0x3f))
            } else {
                Op::R(w.rs2())
            };
            Some(three(w, name, s))
        }
        0x28 => {
            if rs1 == 15 && rd == 0 {
                if w.i() {
                    if !v9 {
                        return None;
                    }
                    return Some(insn(
                        word,
                        "membar",
                        B::new().push(Op::Membar((word & 0x1fff) as u16)),
                    ));
                }
                if w.low13() == 0 {
                    return Some(insn(word, "stbar", B::new()));
                }
                return None;
            }
            if !read_clean {
                return None;
            }
            Some(insn(word, "rd", B::new().push(asr_name(rs1, v9)).r(rd)))
        }
        0x29 => {
            if rs1 != 0 || !read_clean {
                return None;
            }
            Some(insn(word, "rd", B::new().push(Op::Special("%psr")).r(rd)))
        }
        0x2a => {
            if !read_clean {
                return None;
            }
            if rs1 == 0 {
                return Some(insn(word, "rd", B::new().push(Op::Special("%wim")).r(rd)));
            }
            if v9 && rs1 < 16 {
                return Some(insn(
                    word,
                    "rdpr",
                    B::new()
                        .push(Op::Special(pick(&PRIV, u32::from(rs1))))
                        .r(rd),
                ));
            }
            None
        }
        0x2b => {
            if rs1 != 0 || !read_clean {
                return None;
            }
            if v9 && rd == 0 {
                return Some(insn(word, "flushw", B::new()));
            }
            Some(insn(word, "rd", B::new().push(Op::Special("%tbr")).r(rd)))
        }
        0x2c => {
            // MOVcc: cc2 in bit 18, cc1:cc0 in bits 12-11.
            if rs1 & 16 == 0 && !v9 {
                return None;
            }
            let cond = u32::from(rs1 & 15);
            let cc = (word >> 11) & 3;
            let (name, ccname) = if rs1 & 16 == 0 {
                (pick(&MOV_FCC, cond), pick(&FCC, cc))
            } else {
                let ccname = match cc {
                    0 if v9 => "%icc",
                    2 => "%xcc",
                    _ => return None,
                };
                (pick(&MOV_ICC, cond), ccname)
            };
            let s = if w.i() {
                Op::ImmU(sext(word & 0x7ff, 11), 11)
            } else {
                Op::R(w.rs2())
            };
            Some(insn(
                word,
                name,
                B::new().push(Op::Special(ccname)).push(s).r(rd),
            ))
        }
        0x2d => src2u(w).map(|s| three(w, "sdivx", s)),
        0x2e => {
            if !v9 || rs1 != 0 || w.i() || w.asi() != 0 {
                return None;
            }
            Some(insn(word, "popc", B::new().r(w.rs2()).r(rd)))
        }
        0x2f => {
            let rcond = (word >> 10) & 7;
            let s = if w.i() {
                Op::ImmU(sext(word & 0x3ff, 10), 10)
            } else {
                if (word >> 5) & 31 != 0 {
                    return None;
                }
                Op::R(w.rs2())
            };
            Some(three(w, pick(&MOVR, rcond), s))
        }
        0x30 => {
            if v9 && rd == 15 && rs1 == 0 && w.i() {
                return Some(insn(word, "sir", B::new().push(Op::Imm(w.simm13()))));
            }
            let s = src2(w)?;
            Some(insn(
                word,
                "wr",
                B::new().r(rs1).push(s).push(asr_name(rd, v9)),
            ))
        }
        0x31 => {
            if v9 && rs1 == 0 && read_clean && rd < 2 {
                return Some(insn(
                    word,
                    if rd == 0 { "saved" } else { "restored" },
                    B::new(),
                ));
            }
            if rd != 0 {
                return None;
            }
            let s = src2(w)?;
            Some(insn(
                word,
                "wr",
                B::new().r(rs1).push(s).push(Op::Special("%psr")),
            ))
        }
        0x32 => {
            let s = src2(w)?;
            if rd == 0 {
                return Some(insn(
                    word,
                    "wr",
                    B::new().r(rs1).push(s).push(Op::Special("%wim")),
                ));
            }
            if v9 && rd < 15 {
                return Some(insn(
                    word,
                    "wrpr",
                    B::new()
                        .r(rs1)
                        .push(s)
                        .push(Op::Special(pick(&PRIV, u32::from(rd)))),
                ));
            }
            None
        }
        0x33 => {
            if rd != 0 {
                return None;
            }
            let s = src2(w)?;
            Some(insn(
                word,
                "wr",
                B::new().r(rs1).push(s).push(Op::Special("%tbr")),
            ))
        }
        0x34 => fpop1(w, v9),
        0x35 => fpop2(w, v9),
        0x36 => vis(w),
        0x38 => {
            let o = off(w)?;
            let mut i = if rd == 0 && w.i() && w.low13() == 8 && rs1 == 31 {
                insn(word, "ret", B::new())
            } else if rd == 0 && w.i() && w.low13() == 8 && rs1 == 15 {
                insn(word, "retl", B::new())
            } else if rd == 0 {
                insn(word, "jmp", B::new().push(Op::Addr(rs1, o)))
            } else if rd == 15 {
                insn(word, "call", B::new().push(Op::Addr(rs1, o)))
            } else {
                insn(word, "jmpl", B::new().push(Op::Addr(rs1, o)).r(rd))
            };
            let returns =
                rd == 0 && w.i() && (rs1 == 31 || rs1 == 15) && matches!(w.low13(), 8 | 12);
            i.flow = if returns {
                Flow::Return
            } else if rd == 0 {
                Flow::IndirectBranch
            } else {
                Flow::IndirectCall
            };
            i.delay = Delay::Always;
            Some(i)
        }
        0x39 => {
            if rd != 0 {
                return None;
            }
            let o = off(w)?;
            let mut i = insn(word, "rett", B::new().push(Op::Addr(rs1, o)));
            i.flow = Flow::Return;
            i.delay = Delay::Always;
            Some(i)
        }
        0x3a => trap(w, v9),
        0x3b => {
            if rd != 0 {
                return None;
            }
            let o = off(w)?;
            Some(insn(word, "flush", B::new().push(Op::Addr(rs1, o))))
        }
        0x3c | 0x3d => {
            let name = if op3 == 0x3c { "save" } else { "restore" };
            let s = src2(w)?;
            if rd == 0 && rs1 == 0 && s == Op::R(0) {
                return Some(insn(word, name, B::new()));
            }
            Some(three(w, name, s))
        }
        0x3e => {
            if v9 && rs1 == 0 && read_clean && rd < 2 {
                let mut i = insn(word, if rd == 0 { "done" } else { "retry" }, B::new());
                i.flow = Flow::Return;
                return Some(i);
            }
            plain("umac")
        }
        0x3f => plain("smac"),
        _ => None,
    }
}

fn trap(w: W, v9: bool) -> Option<Insn> {
    let word = w.0;
    if word & (1 << 29) != 0 {
        return None;
    }
    let cond = (word >> 25) & 15;
    let xcc = match (word >> 11) & 3 {
        0 => false,
        2 => true,
        _ => return None,
    };
    let rs1 = w.rs1();
    let (o, number) = if w.i() {
        if (word >> 8) & 7 != 0 {
            return None;
        }
        let n = word & 0x7f;
        (Off::Imm(n as i16), Some(n))
    } else {
        if (word >> 5) & 63 != 0 {
            return None;
        }
        (Off::R(w.rs2()), None)
    };
    let short = v9 || !xcc;
    let operand = if short && rs1 == 0 {
        match o {
            Off::R(r) => Op::R(r),
            Off::Imm(v) => Op::Imm(i64::from(v)),
        }
    } else {
        Op::TrapAddr(rs1, o)
    };
    let mut b = B::new();
    if v9 || xcc {
        b = b.push(Op::Special(if xcc { "%xcc" } else { "%icc" }));
    }
    let mut i = insn(word, pick(&TCC, cond), b.push(operand));
    i.flow = match cond {
        0 => Flow::Next,
        8 => {
            if rs1 == 0 && matches!(number, Some(0x10 | 0x6d | 0x6e)) {
                Flow::Syscall
            } else {
                Flow::Trap
            }
        }
        _ => Flow::ConditionalTrap,
    };
    Some(i)
}

fn fpop1(w: W, v9: bool) -> Option<Insn> {
    use Fp::{D, Q, S};
    let opf = w.opf();
    let rs1 = w.rs1();
    // (name, rs1 class or None for unary, rs2 class, rd class)
    let (name, a, b, d): (&'static str, Option<Fp>, Fp, Fp) = match opf {
        0x001 => ("fmovs", None, S, S),
        0x005 => ("fnegs", None, S, S),
        0x009 => ("fabss", None, S, S),
        0x029 => ("fsqrts", None, S, S),
        0x02a => ("fsqrtd", None, D, D),
        0x02b => ("fsqrtq", None, Q, Q),
        0x041 => ("fadds", Some(S), S, S),
        0x042 => ("faddd", Some(D), D, D),
        0x043 => ("faddq", Some(Q), Q, Q),
        0x045 => ("fsubs", Some(S), S, S),
        0x046 => ("fsubd", Some(D), D, D),
        0x047 => ("fsubq", Some(Q), Q, Q),
        0x049 => ("fmuls", Some(S), S, S),
        0x04a => ("fmuld", Some(D), D, D),
        0x04b => ("fmulq", Some(Q), Q, Q),
        0x04d => ("fdivs", Some(S), S, S),
        0x04e => ("fdivd", Some(D), D, D),
        0x04f => ("fdivq", Some(Q), Q, Q),
        0x069 => ("fsmuld", Some(S), S, D),
        0x06e => ("fdmulq", Some(D), D, Q),
        0x081 => ("fstox", None, S, D),
        0x082 => ("fdtox", None, D, D),
        0x083 => ("fqtox", None, Q, D),
        0x084 => ("fxtos", None, D, S),
        0x088 => ("fxtod", None, D, D),
        0x08c => ("fxtoq", None, D, Q),
        0x0c4 => ("fitos", None, S, S),
        0x0c6 => ("fdtos", None, D, S),
        0x0c7 => ("fqtos", None, Q, S),
        0x0c8 => ("fitod", None, S, D),
        0x0c9 => ("fstod", None, S, D),
        0x0cb => ("fqtod", None, Q, D),
        0x0cc => ("fitoq", None, S, Q),
        0x0cd => ("fstoq", None, S, Q),
        0x0ce => ("fdtoq", None, D, Q),
        0x0d1 => ("fstoi", None, S, S),
        0x0d2 => ("fdtoi", None, D, S),
        0x0d3 => ("fqtoi", None, Q, S),
        // VIS3 floating-point ops (LLVM needs +vis3; it decodes every
        // operand as a double register and reuses names for fnmul/fnsmuld).
        0x051 => ("fnadds", Some(D), D, D),
        0x052 => ("fnaddd", Some(D), D, D),
        0x059 => ("fnhadds", Some(D), D, D),
        0x05a => ("fnhaddd", Some(D), D, D),
        0x061 => ("fhadds", Some(D), D, D),
        0x062 => ("fhaddd", Some(D), D, D),
        0x065 => ("fhsubs", Some(D), D, D),
        0x066 => ("fhsubd", Some(D), D, D),
        0x071 => ("fnhadds", Some(D), D, D),
        0x072 => ("fnhaddd", Some(D), D, D),
        0x079 => ("fnhadds", Some(D), D, D),
        // Double and quad moves are V9 instructions.
        0x002 if v9 => ("fmovd", None, D, D),
        0x003 if v9 => ("fmovq", None, Q, Q),
        0x006 if v9 => ("fnegd", None, D, D),
        0x007 if v9 => ("fnegq", None, Q, Q),
        0x00a if v9 => ("fabsd", None, D, D),
        0x00b if v9 => ("fabsq", None, Q, Q),
        _ => return None,
    };
    let mut ops = B::new();
    match a {
        Some(class) => ops = ops.push(fop(class, rs1)?),
        None => {
            if rs1 != 0 {
                return None;
            }
        }
    }
    ops = ops.push(fop(b, w.rs2())?).push(fop(d, w.rd())?);
    Some(insn(w.0, name, ops))
}

fn fpop2(w: W, v9: bool) -> Option<Insn> {
    let opf = w.opf();
    let rs1 = w.rs1();
    let rd = w.rd();
    let low = opf & 0x3f;
    // FMOVcc: opf_low 1-3, opf_cc in opf bits 8-6, cond in rs1 bits 3-0.
    if (1..=3).contains(&low) {
        if rs1 & 16 != 0 {
            return None;
        }
        let cc = opf >> 6;
        let cond = u32::from(rs1 & 15);
        let (fcc, ccname) = match cc {
            0..=3 if v9 => (true, pick(&FCC, cc)),
            4 if v9 => (false, "%icc"),
            6 => (false, "%xcc"),
            _ => return None,
        };
        let (class, table) = match (low, fcc) {
            (1, true) => (Fp::S, &FMOVS_FCC),
            (2, true) => (Fp::D, &FMOVD_FCC),
            (_, true) => (Fp::Q, &FMOVQ_FCC),
            (1, false) => (Fp::S, &FMOVS_ICC),
            (2, false) => (Fp::D, &FMOVD_ICC),
            (_, false) => (Fp::Q, &FMOVQ_ICC),
        };
        let ops = B::new()
            .push(Op::Special(ccname))
            .push(fop(class, w.rs2())?)
            .push(fop(class, rd)?);
        return Some(insn(w.0, pick(table, cond), ops));
    }
    // FMOVr: opf bit 8 clear, rcond in opf bits 7-5, opf_low 5-7.
    let low5 = opf & 0x1f;
    if opf & 0x100 == 0 && (5..=7).contains(&low5) {
        let rcond = (opf >> 5) & 7;
        let (class, table) = match low5 {
            5 => (Fp::S, &FMOVRS),
            6 => (Fp::D, &FMOVRD),
            _ => (Fp::Q, &FMOVRQ),
        };
        let ops = B::new()
            .r(rs1)
            .push(fop(class, w.rs2())?)
            .push(fop(class, rd)?);
        return Some(insn(w.0, pick(table, rcond), ops));
    }
    let (name, class) = match opf {
        0x51 => ("fcmps", Fp::S),
        0x52 => ("fcmpd", Fp::D),
        0x53 => ("fcmpq", Fp::Q),
        0x55 => ("fcmpes", Fp::S),
        0x56 => ("fcmped", Fp::D),
        0x57 => ("fcmpeq", Fp::Q),
        _ => return None,
    };
    if rd & 0x1c != 0 {
        return None;
    }
    let mut ops = B::new();
    if rd != 0 {
        ops = ops.push(Op::Special(pick(&FCC, u32::from(rd & 3))));
    }
    ops = ops.push(fop(class, rs1)?).push(fop(class, w.rs2())?);
    Some(insn(w.0, name, ops))
}

/// Operand shapes of VIS instructions.
#[derive(Clone, Copy)]
enum V {
    /// Integer rs1, rs2, rd.
    I3,
    /// Integer rs2, rd (rs1 = 0).
    I2,
    /// Double rs1, rs2, rd.
    D3,
    /// Single rs1, rs2, rd.
    S3,
    /// Double rs2, rd (rs1 = 0).
    D2,
    S2,
    /// Double rs1, rd (rs2 = 0).
    D1,
    S1,
    /// Double rd only (rs1 = rs2 = 0).
    D0,
    S0,
    /// Double rs1, rs2, integer rd.
    Cmp,
    /// Double rs2, integer rd.
    DtoI,
    /// Integer rs2 only (rd = rs1 = 0): `cmask*`.
    Mask,
    /// No operands, all register fields zero: `shutdown`, `siam`.
    None0,
    /// `%fccN` (rd), double rs1, double rs2: `flcmps`/`flcmpd`.
    Lcmp,
    /// Integer rs2, double rd.
    ItoD,
}

fn vis(w: W) -> Option<Insn> {
    use V::*;
    let (name, shape) = match w.opf() {
        0x000 => ("edge8", I3),
        0x001 => ("edge8n", I3),
        0x002 => ("edge8l", I3),
        0x003 => ("edge8ln", I3),
        0x004 => ("edge16", I3),
        0x005 => ("edge16n", I3),
        0x006 => ("edge16l", I3),
        0x007 => ("edge16ln", I3),
        0x008 => ("edge32", I3),
        0x009 => ("edge32n", I3),
        0x00a => ("edge32l", I3),
        0x00b => ("edge32ln", I3),
        0x010 => ("array8", I3),
        0x011 => ("addxc", I3),
        0x012 => ("array16", I3),
        0x013 => ("addxccc", I3),
        0x014 => ("array32", I3),
        0x016 => ("umulxhi", I3),
        0x017 => ("lzcnt", I2),
        0x018 => ("alignaddr", I3),
        0x019 => ("bmask", I3),
        0x01a => ("alignaddrl", I3),
        0x01c => ("bshuffle", D3),
        0x020 => ("fcmple16", Cmp),
        0x021 => ("fsll16", D3),
        0x022 => ("fcmpne16", Cmp),
        0x023 => ("fsrl16", D3),
        0x024 => ("fcmple32", Cmp),
        0x025 => ("fsll32", D3),
        0x026 => ("fcmpne32", Cmp),
        0x027 => ("fsrl32", D3),
        0x028 => ("fcmpgt16", Cmp),
        0x029 => ("fslas16", D3),
        0x02a => ("fcmpeq16", Cmp),
        0x02b => ("fsra16", D3),
        0x02c => ("fcmpgt32", Cmp),
        0x02d => ("fslas32", D3),
        0x02e => ("fcmpeq32", Cmp),
        0x02f => ("fsra32", D3),
        0x031 => ("fmul8x16", D3),
        0x033 => ("fmul8x16au", D3),
        0x035 => ("fmul8x16al", D3),
        0x036 => ("fmul8sux16", D3),
        0x037 => ("fmul8ulx16", D3),
        0x038 => ("fmuld8sux16", D3),
        0x039 => ("fmuld8ulx16", D3),
        0x03a => ("fpack32", D3),
        0x03b => ("fpack16", D2),
        0x03d => ("fpackfix", D2),
        0x03e => ("pdist", D3),
        0x03f => ("pdistn", D3),
        0x040 => ("fmean16", D3),
        0x042 => ("fpadd64", D3),
        0x044 => ("fchksm16", D3),
        0x048 => ("faligndata", D3),
        0x04b => ("fpmerge", D3),
        0x04d => ("fexpand", D2),
        0x050 => ("fpadd16", D3),
        0x051 => ("fpadd16s", D3),
        0x052 => ("fpadd32", D3),
        0x053 => ("fpadd32s", D3),
        0x054 => ("fpsub16", D3),
        0x055 => ("fpsub16S", D3),
        0x056 => ("fpsub32", D3),
        0x057 => ("fpsub32S", D3),
        0x060 => ("fzero", D0),
        0x061 => ("fzeros", S0),
        0x062 => ("fnor", D3),
        0x063 => ("fnors", S3),
        0x064 => ("fandnot2", D3),
        0x065 => ("fandnot2s", S3),
        0x066 => ("fnot2", D2),
        0x067 => ("fnot2s", S2),
        0x068 => ("fandnot1", D3),
        0x069 => ("fandnot1s", S3),
        0x06a => ("fnot1", D1),
        0x06b => ("fnot1s", S1),
        0x06c => ("fxor", D3),
        0x06d => ("fxors", S3),
        0x06e => ("fnand", D3),
        0x06f => ("fnands", S3),
        0x070 => ("fand", D3),
        0x071 => ("fands", S3),
        0x072 => ("fxnor", D3),
        0x073 => ("fxnors", S3),
        0x074 => ("fsrc1", D1),
        0x075 => ("fsrc1s", S1),
        0x076 => ("fornot2", D3),
        0x077 => ("fornot2s", S3),
        0x078 => ("fsrc2", D2),
        0x079 => ("fsrc2s", S2),
        0x07a => ("fornot1", D3),
        0x07b => ("fornot1s", S3),
        0x07c => ("for", D3),
        0x07d => ("fors", S3),
        0x07e => ("fone", D0),
        0x07f => ("fones", S0),
        0x110 => ("movdtox", DtoI),
        // LLVM 18 decodes the single source of these as a double register.
        0x111 => ("movstouw", DtoI),
        0x113 => ("movstosw", DtoI),
        0x01b => ("cmask8", Mask),
        0x01d => ("cmask16", Mask),
        0x01f => ("cmask32", Mask),
        0x080 => ("shutdown", None0),
        0x081 => ("siam", None0),
        // flcmps decodes its sources as double registers in LLVM 18.
        0x151 => ("flcmps", Lcmp),
        0x152 => ("flcmpd", Lcmp),
        0x115 => ("xmulx", I3),
        0x117 => ("xmulxhi", I3),
        // LLVM 18 prints movxtod and movwtos as `movdtox`.
        0x118 => ("movdtox", ItoD),
        0x119 => ("movdtox", ItoD),
        _ => return None,
    };
    let (rs1, rs2, rd) = (w.rs1(), w.rs2(), w.rd());
    let d = |n| fop(Fp::D, n);
    let s = |n| fop(Fp::S, n);
    let need_rs1_zero = matches!(shape, I2 | D2 | S2 | D0 | S0 | DtoI | ItoD | Mask | None0);
    let need_rs2_zero = matches!(shape, D1 | S1 | D0 | S0 | None0);
    let need_rd_zero = matches!(shape, Mask | None0);
    if (need_rs1_zero && rs1 != 0)
        || (need_rs2_zero && rs2 != 0)
        || (need_rd_zero && rd != 0)
        || (matches!(shape, Lcmp) && rd & 0x1c != 0)
    {
        return None;
    }
    let b = B::new();
    let b = match shape {
        I3 => b.r(rs1).r(rs2).r(rd),
        I2 => b.r(rs2).r(rd),
        D3 => b.push(d(rs1)?).push(d(rs2)?).push(d(rd)?),
        S3 => b.push(s(rs1)?).push(s(rs2)?).push(s(rd)?),
        D2 => b.push(d(rs2)?).push(d(rd)?),
        S2 => b.push(s(rs2)?).push(s(rd)?),
        D1 => b.push(d(rs1)?).push(d(rd)?),
        S1 => b.push(s(rs1)?).push(s(rd)?),
        D0 => b.push(d(rd)?),
        S0 => b.push(s(rd)?),
        Cmp => b.push(d(rs1)?).push(d(rs2)?).r(rd),
        DtoI => b.push(d(rs2)?).r(rd),
        Mask => b.r(rs2),
        None0 => b,
        Lcmp => b
            .push(Op::Special(pick(&FCC, u32::from(rd & 3))))
            .push(d(rs1)?)
            .push(d(rs2)?),
        ItoD => b.r(rs2).push(d(rd)?),
    };
    Some(insn(w.0, name, b))
}

/// Kinds of the data register of a load or store.
#[derive(Clone, Copy)]
enum Data {
    /// Integer register.
    I,
    /// Even integer register of a pair.
    Pair,
    F(Fp),
    /// Coprocessor register.
    C,
    /// Even coprocessor register of a pair.
    CPair,
    /// A fixed name (`%fsr`, `%csr`, `%fq`, `%cq`).
    Name(&'static str),
}

fn data_op(kind: Data, rd: u8) -> Option<Op> {
    Some(match kind {
        Data::I => Op::R(rd),
        Data::Pair => Op::P(rd & 0x1e),
        Data::F(class) => Op::F(freg(class, rd)?),
        Data::C => Op::C(rd),
        Data::CPair => Op::C(rd & 0x1e),
        Data::Name(n) => Op::Special(n),
    })
}

fn memory(w: W, v9: bool) -> Option<Insn> {
    let word = w.0;
    let rd = w.rd();
    let rs1 = w.rs1();
    let op3 = w.op3();
    // Plain (non-alternate) address: i = 0 requires bits 12-5 clear.
    let mem = || off(w).map(|o| Op::Mem(rs1, o, Asi::None));
    // Alternate-space address: i = 0 carries an ASI, i = 1 uses %asi
    // (V9, or the V9-only opcodes LLVM accepts for V8 too).
    let alt = |imm_ok: bool| -> Option<Op> {
        if w.i() {
            if !imm_ok {
                return None;
            }
            Some(Op::Mem(rs1, Off::Imm(w.simm13() as i16), Asi::Reg))
        } else {
            Some(Op::Mem(rs1, Off::R(w.rs2()), Asi::Num(w.asi(), v9)))
        }
    };
    let load = |name: &'static str, kind: Data, addr: Option<Op>| -> Option<Insn> {
        let a = addr?;
        Some(insn(word, name, B::new().push(a).push(data_op(kind, rd)?)))
    };
    let store = |name: &'static str, kind: Data, addr: Option<Op>| -> Option<Insn> {
        let a = addr?;
        Some(insn(word, name, B::new().push(data_op(kind, rd)?).push(a)))
    };
    use Data::{C, CPair, I, Name, Pair};
    match op3 {
        0x00 => load("ld", I, mem()),
        0x01 => load("ldub", I, mem()),
        0x02 => load("lduh", I, mem()),
        0x03 => load("ldd", Pair, mem()),
        0x04 => store("st", I, mem()),
        0x05 => store("stb", I, mem()),
        0x06 => store("sth", I, mem()),
        0x07 => store("std", Pair, mem()),
        0x08 => load("ldsw", I, mem()),
        0x09 => load("ldsb", I, mem()),
        0x0a => load("ldsh", I, mem()),
        0x0b => load("ldx", I, mem()),
        0x0d => load("ldstub", I, mem()),
        0x0e => store("stx", I, mem()),
        0x0f => load("swap", I, mem()),
        0x10 => load("lda", I, alt(v9)),
        0x11 => load("lduba", I, alt(v9)),
        0x12 => load("lduha", I, alt(v9)),
        0x13 => load("ldda", Pair, alt(v9)),
        0x14 => store("sta", I, alt(v9)),
        0x15 => store("stba", I, alt(v9)),
        0x16 => store("stha", I, alt(v9)),
        0x17 => store("stda", Pair, alt(v9)),
        0x18 => load("ldswa", I, alt(true)),
        0x19 => load("ldsba", I, alt(v9)),
        0x1a => load("ldsha", I, alt(v9)),
        0x1b => load("ldxa", I, alt(true)),
        0x1d => load("ldstuba", I, alt(v9)),
        0x1e => store("stxa", I, alt(true)),
        0x1f => load("swapa", I, alt(v9)),
        0x20 => load("ld", Data::F(Fp::S), mem()),
        0x21 => match rd {
            0 => load("ld", Name("%fsr"), mem()),
            1 if v9 => load("ldx", Name("%fsr"), mem()),
            _ => None,
        },
        0x22 if v9 => load("ldq", Data::F(Fp::Q), mem()),
        0x23 => load("ldd", Data::F(Fp::D), mem()),
        0x24 => store("st", Data::F(Fp::S), mem()),
        0x25 => match rd {
            0 => store("st", Name("%fsr"), mem()),
            1 if v9 => store("stx", Name("%fsr"), mem()),
            _ => None,
        },
        0x26 => {
            if v9 {
                store("stq", Data::F(Fp::Q), mem())
            } else if rd == 0 {
                store("std", Name("%fq"), mem())
            } else {
                None
            }
        }
        0x27 => store("std", Data::F(Fp::D), mem()),
        0x2d if v9 => {
            let a = mem()?;
            Some(insn(
                word,
                "prefetch",
                B::new().push(a).push(Op::Imm(i64::from(rd))),
            ))
        }
        0x30 => {
            if v9 {
                load("lda", Data::F(Fp::S), alt(true))
            } else {
                load("ld", C, mem())
            }
        }
        0x31 if rd == 0 => load("ld", Name("%csr"), mem()),
        0x32 if v9 => load("ldqa", Data::F(Fp::Q), alt(true)),
        0x33 => {
            if v9 {
                load("ldda", Data::F(Fp::D), alt(true))
            } else {
                load("ldd", CPair, mem())
            }
        }
        0x34 => {
            if v9 {
                store("sta", Data::F(Fp::S), alt(true))
            } else {
                store("st", C, mem())
            }
        }
        0x35 if rd == 0 => store("st", Name("%csr"), mem()),
        0x36 => {
            if v9 {
                store("stqa", Data::F(Fp::Q), alt(true))
            } else if rd == 0 {
                store("std", Name("%cq"), mem())
            } else {
                None
            }
        }
        0x37 => {
            if v9 {
                store("stda", Data::F(Fp::D), alt(true))
            } else {
                store("std", CPair, mem())
            }
        }
        0x3c | 0x3e if v9 => {
            // casa / casxa [rs1] asi, rs2, rd.
            let x = op3 == 0x3e;
            let asi = if w.i() {
                if w.asi() != 0 {
                    return None;
                }
                Asi::Reg
            } else {
                Asi::Num(w.asi(), true)
            };
            let b = |name: &'static str, asi: Asi| {
                insn(
                    word,
                    name,
                    B::new().push(Op::Mem(rs1, Off::R(0), asi)).r(w.rs2()).r(rd),
                )
            };
            Some(match asi {
                Asi::Num(0x80, _) => b(if x { "casx" } else { "cas" }, Asi::None),
                Asi::Num(0x88, _) => b(if x { "casxl" } else { "casl" }, Asi::None),
                _ => b(if x { "casxa" } else { "casa" }, asi),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_at(word: u32, address: u64, v9: bool) -> String {
        decode(word, address, v9)
            .map(|i| i.to_string())
            .unwrap_or_else(|| "<unknown>".into())
    }

    fn v8(word: u32) -> String {
        text_at(word, 0x1000, false)
    }

    fn v9(word: u32) -> String {
        text_at(word, 0x1000, true)
    }

    fn flow(word: u32, v9: bool) -> (Flow, Option<u64>, Delay) {
        let i = decode(word, 0x1000, v9).expect("decodes");
        (i.flow, i.target, i.delay)
    }

    #[test]
    fn decodes_common_forms_like_llvm() {
        // Expected text is llvm-objdump 18.1.3 output (targets absolute).
        assert_eq!(v9(0x9de3_bf50), "save %sp, -176, %sp");
        assert_eq!(v9(0x8210_0018), "mov %i0, %g1");
        assert_eq!(v9(0x8610_2005), "mov 5, %g3");
        assert_eq!(v9(0xf277_a887), "stx %i1, [%fp+2183]");
        assert_eq!(v9(0xc227_a87f), "st %g1, [%fp+2175]");
        assert_eq!(v9(0x0300_0000), "sethi 0, %g1");
        assert_eq!(v9(0x9010_6000), "or %g1, 0, %o0");
        assert_eq!(v9(0x0100_0000), "nop");
        assert_eq!(v8(0x81c7_e008), "ret");
        assert_eq!(v8(0x81c3_e008), "retl");
        assert_eq!(v8(0x81e8_0000), "restore");
        assert_eq!(v8(0x91ee_0009), "restore %i0, %o1, %o0");
        assert_eq!(v8(0x80a2_2006), "cmp %o0, 6");
        assert_eq!(v8(0x8090_0000), "tst %g0");
        assert_eq!(v8(0xb05a_2003), "smul %o0, 3, %i0");
        assert_eq!(v8(0xb13e_201f), "sra %i0, 31, %i0");
        assert_eq!(v8(0x8729_37c3), "sllx %g4, 3, %g3");
        assert_eq!(v8(0x8648_ffff), "mulx %g3, 8191, %g3");
        assert_eq!(v8(0x8600_ffff), "add %g3, -1, %g3");
        assert_eq!(v8(0xc000_fffc), "ld [%g3+8188], %g0");
        assert_eq!(v8(0xc400_2005), "ld [5], %g2");
        assert_eq!(v8(0xc600_0000), "ld [%g0], %g3");
        assert_eq!(v8(0xde18_2ff6), "ldd [4086], %o6");
        assert_eq!(v8(0xc080_c004), "lda [%g3+%g4] 0, %g0");
        assert_eq!(v9(0xc088_d004), "lduba [%g3+%g4] #ASI_P, %g0");
        assert_eq!(v8(0xc088_d004), "lduba [%g3+%g4] 128, %g0");
        assert_eq!(v9(0xc280_e000), "lda [%g3] %asi, %g1");
        assert_eq!(v9(0xc7e1_1005), "cas [%g4], %g5, %g3");
        assert_eq!(v9(0xc7e1_2005), "casa [%g4] %asi, %g5, %g3");
        assert_eq!(v9(0xc768_0000), "prefetch [%g0], 3");
        assert_eq!(v9(0xc308_0004), "ldx [%g4], %fsr");
        assert_eq!(v8(0xc130_c004), "std %fq, [%g3+%g4]");
        assert_eq!(v9(0xc130_c004), "stq %f0, [%g3+%g4]");
        assert_eq!(v8(0xc380_0004), "ld [%g4], %c1");
        assert_eq!(v9(0xc718_0000), "ldd [%g0], %f34");
        assert_eq!(v9(0x89a0_0828), "fadds %f0, %f8, %f4");
        assert_eq!(v9(0x89a0_0848), "faddd %f0, %f8, %f4");
        assert_eq!(v9(0x89a0_0048), "fmovd %f8, %f4");
        assert_eq!(v8(0x89a0_0048), "<unknown>");
        assert_eq!(v9(0x81a9_0a28), "fcmps %f4, %f8");
        assert_eq!(v9(0x83a9_0a28), "fcmps %fcc1, %f4, %f8");
        assert_eq!(v9(0x89a8_3048), "fmovdn %xcc, %f8, %f4");
        assert_eq!(v9(0x89a8_04a8), "fmovrsz %g0, %f8, %f4");
        assert_eq!(v9(0x8766_5004), "movne %xcc, %g4, %g3");
        assert_eq!(v9(0x8760_ffff), "movul %fcc3, 2047, %g3");
        assert_eq!(v9(0x8778_ffff), "movrgez %g3, 1023, %g3");
        assert_eq!(v9(0x8970_0005), "popc %g5, %g4");
        assert_eq!(v8(0x8740_c000), "rd %asr3, %g3");
        assert_eq!(v9(0x8740_c000), "rd %asi, %g3");
        assert_eq!(v9(0x8750_4000), "rdpr %tnpc, %g3");
        assert_eq!(v9(0x9197_205a), "wrpr %i4, 90, %pil");
        assert_eq!(v9(0x8580_c004), "wr %g3, %g4, %ccr");
        assert_eq!(v9(0x9f80_2005), "sir 5");
        assert_eq!(v9(0x8188_0000), "saved");
        assert_eq!(v8(0x8188_0000), "wr %g0, %g0, %psr");
        assert_eq!(v9(0x8158_0000), "flushw");
        assert_eq!(v8(0x8143_c000), "stbar");
        assert_eq!(
            v9(0x8143_e00f),
            "membar #LoadLoad | #StoreLoad | #LoadStore | #StoreStore"
        );
        assert_eq!(v9(0x8143_e000), "membar");
        assert_eq!(v9(0x8143_e080), "membar 128");
        assert_eq!(v8(0x81df_e008), "flush %i7+8");
        assert_eq!(v8(0x9fc0_c004), "call %g3+%g4");
        assert_eq!(v8(0xbfc7_c008), "jmpl %i7+%o0, %i7");
        assert_eq!(v8(0x81c0_2040), "jmp 64");
        assert_eq!(v9(0x81cf_e008), "rett %i7+8");
        assert_eq!(v9(0x89b0_0c00), "fzero %f4");
        assert_eq!(v9(0xa5b0_231d), "movdtox %i5, %f18");
        assert_eq!(v8(0x81f0_0000), "umac %g0, %g0, %g0");
        assert_eq!(v9(0x81f0_0000), "done");
        assert_eq!(v9(0x83f0_0000), "retry");
    }

    #[test]
    fn traps_print_like_llvm_per_mode() {
        assert_eq!(v8(0x91d0_2010), "ta 16");
        assert_eq!(v9(0x91d0_2010), "ta %icc, 16");
        assert_eq!(v8(0x91d0_e06d), "ta %g3 + 109");
        assert_eq!(v8(0x91d0_0005), "ta %g5");
        assert_eq!(v8(0x91d0_3010), "ta %xcc, %g0 + 16");
        assert_eq!(v9(0x91d0_3010), "ta %xcc, 16");
        assert_eq!(v8(0x91d0_20ff), "ta 127");
        assert_eq!(v8(0x91d0_2810), "<unknown>");
        assert_eq!(v8(0x91d0_2703), "<unknown>");
    }

    #[test]
    fn branches_and_delay_slots() {
        // bgu at 0x1000, disp22 = 8.
        assert_eq!(v8(0x1880_0008), "bgu 0x1020");
        assert_eq!(
            flow(0x1880_0008, false),
            (Flow::Conditional, Some(0x1020), Delay::Always)
        );
        assert_eq!(v8(0x2280_0005), "be,a 0x1014");
        assert_eq!(
            flow(0x2280_0005, false),
            (Flow::Conditional, Some(0x1014), Delay::IfTaken)
        );
        assert_eq!(
            flow(0x1080_0003, false),
            (Flow::Branch, Some(0x100c), Delay::Always)
        );
        assert_eq!(
            flow(0x3080_0005, false),
            (Flow::Branch, Some(0x1014), Delay::Never)
        );
        assert_eq!(flow(0x0080_0005, false), (Flow::Next, None, Delay::None));
        assert_eq!(
            flow(0x2080_0005, false),
            (Flow::Branch, Some(0x1008), Delay::Never)
        );
        // Backwards disp22 = -1.
        assert_eq!(v8(0x10bf_ffff), "ba 0xffc");
        // BPcc: icc only for V9, xcc in both modes; ,pn when p = 0.
        assert_eq!(v9(0x0248_0007), "be %icc, 0x101c");
        assert_eq!(v8(0x0248_0007), "<unknown>");
        assert_eq!(v8(0x0260_0007), "be,pn %xcc, 0x101c");
        assert_eq!(v9(0x3260_0007), "bne,a,pn %xcc, 0x101c");
        assert_eq!(v8(0x0250_0007), "<unknown>");
        // BPr: d16 split across bits 21-20 and 13-0.
        assert_eq!(v9(0x02d9_6003), "brz %g5, 0x1900c");
        assert_eq!(v9(0x22d1_6003), "brz,a,pn %g5, 0x1900c");
        assert_eq!(v9(0x12d9_6003), "<unknown>");
        assert_eq!(
            flow(0x22d1_6003, true),
            (Flow::Conditional, Some(0x1_900c), Delay::IfTaken)
        );
        // FBPfcc is V9-only, FBfcc and CBccc decode in both modes.
        assert_eq!(v9(0x1358_0009), "fbe %fcc1, 0x1024");
        assert_eq!(v8(0x1358_0009), "<unknown>");
        assert_eq!(v8(0x1b80_0009), "fble 0x1024");
        assert_eq!(v8(0x1fc0_0009), "cb012 0x1024");
    }

    #[test]
    fn calls_returns_and_indirect_transfers() {
        assert_eq!(text_at(0x4000_0000, 0x18, false), "call 0x18");
        assert_eq!(text_at(0x7fff_ffff, 0x100, false), "call 0xfc");
        assert_eq!(
            flow(0x4000_0004, false),
            (Flow::Call, Some(0x1010), Delay::Always)
        );
        // 32-bit targets wrap at 2^32, 64-bit ones do not.
        assert_eq!(
            decode(0x4000_0002, 0xffff_fffc, false).unwrap().target,
            Some(4)
        );
        assert_eq!(
            decode(0x4000_0002, 0xffff_fffc, true).unwrap().target,
            Some(0x1_0000_0004)
        );
        assert_eq!(
            flow(0x81c7_e008, false),
            (Flow::Return, None, Delay::Always)
        );
        assert_eq!(
            flow(0x81c3_e008, false),
            (Flow::Return, None, Delay::Always)
        );
        assert_eq!(v8(0x81c7_e00c), "jmp %i7+12");
        assert_eq!(flow(0x81c7_e00c, false).0, Flow::Return);
        assert_eq!(flow(0x81c3_e00c, false).0, Flow::Return);
        assert_eq!(flow(0x81cf_e008, true), (Flow::Return, None, Delay::Always));
        assert_eq!(flow(0x81f0_0000, true), (Flow::Return, None, Delay::None));
        assert_eq!(flow(0x81c0_c000, false).0, Flow::IndirectBranch);
        assert_eq!(v8(0x9fc0_e000), "call %g3");
        assert_eq!(flow(0x9fc0_e000, false).0, Flow::IndirectCall);
        assert_eq!(flow(0x83c7_e008, false).0, Flow::IndirectCall);
    }

    #[test]
    fn v8plus_uses_v9_set_with_32_bit_targets() {
        let i = decode_v8plus(0x0248_0007, 0xffff_fff0).unwrap();
        assert_eq!(i.to_string(), "be %icc, 0xc");
        assert_eq!(i.target, Some(0xc));
        assert_eq!(decode_v8plus(0x8143_e00f, 0).unwrap().mnemonic, "membar");
        assert!(decode(0x8143_e00f, 0, false).is_none());
    }

    #[test]
    fn trap_flows() {
        assert_eq!(flow(0x91d0_2010, false).0, Flow::Syscall);
        assert_eq!(flow(0x91d0_206d, true).0, Flow::Syscall);
        assert_eq!(flow(0x91d0_206e, true).0, Flow::Syscall);
        assert_eq!(flow(0x91d0_2003, false).0, Flow::Trap);
        assert_eq!(flow(0x91d0_0005, false).0, Flow::Trap);
        assert_eq!(flow(0x93d0_2010, false).0, Flow::ConditionalTrap);
        assert_eq!(flow(0x81d0_2010, false).0, Flow::Next);
        assert_eq!(v8(0x0000_0000), "unimp 0");
        assert_eq!(flow(0x0000_0005, false).0, Flow::Trap);
    }

    #[test]
    fn operands_keep_semantic_values() {
        let i = decode(0xc000_fffc, 0, false).unwrap();
        assert_eq!(i.operands()[0], Op::Mem(3, Off::Imm(-4), Asi::None));
        let i = decode(0x8648_ffff, 0, true).unwrap();
        assert_eq!(i.operands()[1], Op::ImmU(-1, 13));
        let i = decode(0xde18_2ff6, 0, true).unwrap();
        assert_eq!(i.operands()[1], Op::P(14));
    }

    #[test]
    fn rejects_reserved_encodings() {
        for (word, v9) in [
            (0x0200_0000, false), // unimp with rd != 0
            (0x8143_e000, false), // membar is V9
            (0xa405_d612, true),  // add with reserved bits 12-5
            (0x88c8_c005, true),  // op3 0x19
            (0x88e8_c005, true),  // op3 0x1d
            (0xc7e9_0005, true),  // prefetcha
            (0x89a9_0a28, true),  // fcmps with rd bits 4-2 set
            (0x9fcf_c008, false), // rett with rd != 0
            (0xc310_0004, false), // ldq is V9
            (0x8970_2005, true),  // popc immediate form
            (0x8778_8023, true),  // movr with reserved bits
            (0x8da0_0068, true),  // fmovq with a non-quad rd
        ] {
            assert!(decode(word, 0, v9).is_none(), "{word:08x} v9={v9}");
        }
    }

    #[test]
    fn never_panics_on_any_word() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for n in 0..400_000u32 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let word = (x as u32) ^ n;
            for v9 in [false, true] {
                for address in [0, 0xffff_fffc, u64::MAX - 3] {
                    if let Some(i) = decode(word, address, v9) {
                        let _ = i.to_string();
                        assert!(usize::from(i.count) <= i.ops.len());
                    }
                }
            }
        }
    }
}
