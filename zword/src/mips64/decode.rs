//! MIPS32/MIPS64 instruction decoder: MIPS I-V and releases 1 and 2 of MIPS32/MIPS64, with the
//! Cavium Octeon (cnMIPS, Octeon+) additions.
//!
//! Sources:
//! - MIPS64 Architecture for Programmers Volume II: The MIPS64 Instruction Set Reference Manual,
//!   revision 6.x (its pre-release-6 encodings: releases 1 and 2, including the branch-likely,
//!   COP1X and paired-single forms that release 6 removed).
//! - MIPS IV Instruction Set, revision 3.2 (MIPS II-IV loads, traps, COP1X, movf/movt, prefx).
//! - The Cavium Octeon instructions as LLVM 18 implements and prints them (`--mcpu=octeon`,
//!   `octeon+`): baddu, dmul, pop, dpop, seq, seqi, sne, snei, cins, cins32, exts, exts32,
//!   bbit0, bbit032, bbit1, bbit132, saa, saad, mtm0-2, mtp0-2, v3mulu, vmm0, vmulu, and the
//!   16-bit-selector dmfc2/dmtc2.
//!
//! The decoder is self-contained (no crate paths, std only). Octeon encodings are decoded
//! unconditionally: the lwc2/ldc2/swc2/sdc2 primary opcodes are decoded as bbit0/bbit032/
//! bbit1/bbit132, and COP2 dmfc2/dmtc2 use the Octeon selector form. 64-bit instructions are
//! decoded regardless of `wide`.
//!
//! [`Insn::text`] follows llvm-objdump 18: its aliases (nop, ssnop, ehb, pause, move, neg,
//! negu, dneg, dnegu, not, b, bal, beqz, bnez, beqzl, bnezl, jr/jalr short forms, the `$zero`
//! destination of div/divu/ddiv/ddivu, sync, ...), its hex immediates and absolute branch
//! targets, and its register spelling: [`Names::Numeric`] is llvm's spelling, `$N` except
//! `$zero`, `$gp`, `$sp`, `$fp` and `$ra` for 0 and 28-31.

/// Register spelling for [`Insn::text`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Names {
    /// llvm-objdump's spelling: `$4`, with `$zero $gp $sp $fp $ra` for 0 and 28-31.
    /// Used by the llvm-objdump agreement harness and the tests.
    #[allow(dead_code)]
    Numeric,
    /// O32 ABI names: `$a0`-`$a3` = 4-7, `$t0`-`$t7` = 8-15.
    O32,
    /// N32/N64 ABI names: `$a0`-`$a7` = 4-11, `$t0`-`$t3` = 12-15.
    N64,
}

/// One canonical operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    None,
    Gpr(u8),
    Fpr(u8),
    /// FP condition code 0..7.
    Fcc(u8),
    /// (coprocessor number, register): mfc0/mtc0/dmfc0, cfc1/ctc1, mfc2...
    Cop(u8, u8),
    /// rdhwr hardware register.
    Hwr(u8),
    /// Immediate, already sign- or zero-extended as the instruction defines; shift amounts,
    /// positions and sizes.
    Imm(i64),
    /// offset(base)
    Mem {
        base: u8,
        offset: i16,
    },
    /// index(base) of COP1X indexed loads/stores
    Index {
        base: u8,
        index: u8,
    },
    /// Absolute branch or jump destination.
    Target(u64),
}

/// Control flow of one instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    /// Ordinary instruction, including conditional traps, pref, sync, cache, wait.
    Next,
    /// Unconditional direct transfer: j, and branches whose condition is always true
    /// (beq/beql with rs == rt, bgez/bgezl/blez/blezl $zero; llvm's `b`).
    Jump,
    /// jal, jalx, and the always-taken linking branches bgezal/bgezall $zero (`bal`).
    Call,
    /// Conditional branch, ordinary or likely (includes bc1t/bc1f, bbit0/bbit1, ...).
    Branch,
    /// Conditional call: bltzal/bgezal/bltzall/bgezall with rs != 0 (and bltzal(l) $zero,
    /// which links but never branches).
    CallBranch,
    /// jr rs with rs != $ra (and jr.hb, and jalr $zero, rs).
    JumpRegister,
    /// jr $ra (and jr.hb $ra, jalr $zero, $ra).
    Return,
    /// jalr rd, rs (rd != 0) and jalr.hb.
    CallRegister,
    /// syscall: continues at the next instruction after the kernel.
    Syscall,
    /// break, sdbbp, eret, deret: execution does not fall through.
    Trap,
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    /// Canonical mnemonic, never an alias ("or" not "move", "beq" not "b", "sll" for nop,
    /// "bgezal" for bal, "dextu" for llvm's `dext` spelling of it).
    pub name: &'static str,
    /// Canonical operands in assembly order, unused slots `Op::None`.
    pub ops: [Op; 4],
    pub flow: Flow,
    /// The direct destination of Jump/Call/Branch/CallBranch.
    pub target: Option<u64>,
    /// Executes one delay slot (every branch and jump).
    pub delay: bool,
    /// Branch-likely: the delay slot is annulled when not taken.
    pub likely: bool,
    /// The GPR a transfer writes with the return address.
    pub link: Option<u8>,
    /// GPRs read, bit n = $n; never bit 0.
    pub reads: u32,
    /// GPRs written (including the link register); never bit 0.
    pub writes: u32,
}

const fn bit(g: u8) -> u32 {
    if g == 0 { 0 } else { 1u32 << (g & 31) }
}

impl Insn {
    fn new(name: &'static str, ops: &[Op]) -> Insn {
        let mut slots = [Op::None; 4];
        slots[..ops.len()].copy_from_slice(ops);
        Insn {
            name,
            ops: slots,
            flow: Flow::Next,
            target: None,
            delay: false,
            likely: false,
            link: None,
            reads: 0,
            writes: 0,
        }
    }

    fn r(mut self, g: u8) -> Insn {
        self.reads |= bit(g);
        self
    }

    fn w(mut self, g: u8) -> Insn {
        self.writes |= bit(g);
        self
    }

    fn flow(mut self, flow: Flow) -> Insn {
        self.flow = flow;
        self
    }

    /// A direct transfer with a delay slot.
    fn to(mut self, flow: Flow, target: u64, likely: bool) -> Insn {
        self.flow = flow;
        self.target = Some(target);
        self.delay = true;
        self.likely = likely;
        self
    }

    fn linked(mut self, g: u8) -> Insn {
        if g != 0 {
            self.link = Some(g);
            self.writes |= bit(g);
        }
        self
    }
}

/// Instruction fields.
#[derive(Clone, Copy)]
struct F {
    word: u32,
    rs: u8,
    rt: u8,
    rd: u8,
    sa: u8,
    funct: u32,
    simm: i64,
    uimm: i64,
}

fn branch_target(address: u64, simm: i64, wide: bool) -> u64 {
    let t = address.wrapping_add(4).wrapping_add((simm << 2) as u64);
    if wide { t } else { t & 0xffff_ffff }
}

fn jump_target(address: u64, index: u32, wide: bool) -> u64 {
    let t = (address.wrapping_add(4) & !0x0fff_ffff) | (u64::from(index) << 2);
    if wide { t } else { t & 0xffff_ffff }
}

/// Decode one instruction word (already in host order: the caller reads the image's byte order).
/// `wide`: 64-bit address arithmetic (N64). Otherwise branch and jump targets wrap at 32 bits and
/// are zero-extended. Returns None for reserved encodings, release-6-only encodings, and forms
/// whose must-be-zero fields are set where llvm also rejects them.
pub fn decode(word: u32, address: u64, wide: bool) -> Option<Insn> {
    let f = F {
        word,
        rs: ((word >> 21) & 31) as u8,
        rt: ((word >> 16) & 31) as u8,
        rd: ((word >> 11) & 31) as u8,
        sa: ((word >> 6) & 31) as u8,
        funct: word & 63,
        simm: i64::from(word as u16 as i16),
        uimm: i64::from(word as u16),
    };
    let op = word >> 26;
    match op {
        0 => special(&f),
        1 => regimm(&f, address, wide),
        2 => Some(
            Insn::new(
                "j",
                &[Op::Target(jump_target(address, word & 0x03ff_ffff, wide))],
            )
            .to(
                Flow::Jump,
                jump_target(address, word & 0x03ff_ffff, wide),
                false,
            ),
        ),
        3 | 29 => {
            let t = jump_target(address, word & 0x03ff_ffff, wide);
            let name = if op == 3 { "jal" } else { "jalx" };
            Some(
                Insn::new(name, &[Op::Target(t)])
                    .to(Flow::Call, t, false)
                    .linked(31),
            )
        }
        4 | 5 | 20 | 21 => {
            let likely = op >= 20;
            let name = match op {
                4 => "beq",
                5 => "bne",
                20 => "beql",
                _ => "bnel",
            };
            let t = branch_target(address, f.simm, wide);
            let always = (op == 4 || op == 20) && f.rs == f.rt;
            let flow = if always { Flow::Jump } else { Flow::Branch };
            Some(
                Insn::new(name, &[Op::Gpr(f.rs), Op::Gpr(f.rt), Op::Target(t)])
                    .to(flow, t, likely)
                    .r(f.rs)
                    .r(f.rt),
            )
        }
        6 | 7 | 22 | 23 => {
            if f.rt != 0 {
                return None;
            }
            let likely = op >= 22;
            let name = match op {
                6 => "blez",
                7 => "bgtz",
                22 => "blezl",
                _ => "bgtzl",
            };
            let t = branch_target(address, f.simm, wide);
            let always = (op == 6 || op == 22) && f.rs == 0;
            let flow = if always { Flow::Jump } else { Flow::Branch };
            Some(
                Insn::new(name, &[Op::Gpr(f.rs), Op::Target(t)])
                    .to(flow, t, likely)
                    .r(f.rs),
            )
        }
        8..=14 | 24 | 25 => {
            let (name, imm) = match op {
                8 => ("addi", f.simm),
                9 => ("addiu", f.simm),
                10 => ("slti", f.simm),
                11 => ("sltiu", f.simm),
                12 => ("andi", f.uimm),
                13 => ("ori", f.uimm),
                14 => ("xori", f.uimm),
                24 => ("daddi", f.simm),
                _ => ("daddiu", f.simm),
            };
            Some(
                Insn::new(name, &[Op::Gpr(f.rt), Op::Gpr(f.rs), Op::Imm(imm)])
                    .r(f.rs)
                    .w(f.rt),
            )
        }
        15 => {
            if f.rs != 0 {
                return None;
            }
            Some(Insn::new("lui", &[Op::Gpr(f.rt), Op::Imm(f.uimm)]).w(f.rt))
        }
        16 => cop0(&f),
        17 => cop1(&f, address, wide),
        18 => cop2(&f, address, wide),
        19 => cop1x(&f),
        28 => special2(&f),
        31 => special3(&f),
        50 | 54 | 58 | 62 => {
            let name = match op {
                50 => "bbit0",
                54 => "bbit032",
                58 => "bbit1",
                _ => "bbit132",
            };
            let t = branch_target(address, f.simm, wide);
            Some(
                Insn::new(
                    name,
                    &[Op::Gpr(f.rs), Op::Imm(i64::from(f.rt)), Op::Target(t)],
                )
                .to(Flow::Branch, t, false)
                .r(f.rs),
            )
        }
        47 | 51 => {
            let name = if op == 47 { "cache" } else { "pref" };
            Some(Insn::new(name, &[Op::Imm(i64::from(f.rt)), mem(&f)]).r(f.rs))
        }
        _ => memory(&f, op),
    }
}

fn mem(f: &F) -> Op {
    Op::Mem {
        base: f.rs,
        offset: f.word as u16 as i16,
    }
}

fn memory(f: &F, op: u32) -> Option<Insn> {
    // (name, kind): 0 = GPR load, 1 = GPR store, 2 = merging GPR load (lwl...), 3 = FPR load,
    // 4 = FPR store, 5 = store-conditional.
    let (name, kind) = match op {
        26 => ("ldl", 2),
        27 => ("ldr", 2),
        32 => ("lb", 0),
        33 => ("lh", 0),
        34 => ("lwl", 2),
        35 => ("lw", 0),
        36 => ("lbu", 0),
        37 => ("lhu", 0),
        38 => ("lwr", 2),
        39 => ("lwu", 0),
        40 => ("sb", 1),
        41 => ("sh", 1),
        42 => ("swl", 1),
        43 => ("sw", 1),
        44 => ("sdl", 1),
        45 => ("sdr", 1),
        46 => ("swr", 1),
        48 => ("ll", 0),
        49 => ("lwc1", 3),
        52 => ("lld", 0),
        53 => ("ldc1", 3),
        55 => ("ld", 0),
        56 => ("sc", 5),
        57 => ("swc1", 4),
        60 => ("scd", 5),
        61 => ("sdc1", 4),
        63 => ("sd", 1),
        _ => return None,
    };
    let m = mem(f);
    let insn = match kind {
        0 => Insn::new(name, &[Op::Gpr(f.rt), m]).w(f.rt),
        1 => Insn::new(name, &[Op::Gpr(f.rt), m]).r(f.rt),
        2 => Insn::new(name, &[Op::Gpr(f.rt), m]).r(f.rt).w(f.rt),
        3 | 4 => Insn::new(name, &[Op::Fpr(f.rt), m]),
        _ => Insn::new(name, &[Op::Gpr(f.rt), m]).r(f.rt).w(f.rt),
    };
    Some(insn.r(f.rs))
}

fn shift(name: &'static str, f: &F) -> Option<Insn> {
    Some(
        Insn::new(
            name,
            &[Op::Gpr(f.rd), Op::Gpr(f.rt), Op::Imm(i64::from(f.sa))],
        )
        .r(f.rt)
        .w(f.rd),
    )
}

fn three(name: &'static str, f: &F) -> Option<Insn> {
    Some(
        Insn::new(name, &[Op::Gpr(f.rd), Op::Gpr(f.rs), Op::Gpr(f.rt)])
            .r(f.rs)
            .r(f.rt)
            .w(f.rd),
    )
}

fn shiftv(name: &'static str, f: &F) -> Option<Insn> {
    Some(
        Insn::new(name, &[Op::Gpr(f.rd), Op::Gpr(f.rt), Op::Gpr(f.rs)])
            .r(f.rs)
            .r(f.rt)
            .w(f.rd),
    )
}

fn special(f: &F) -> Option<Insn> {
    let (rs, rt, rd, sa) = (f.rs, f.rt, f.rd, f.sa);
    match f.funct {
        0x00 if rs == 0 => shift("sll", f),
        0x01 if sa == 0 && f.word & (1 << 17) == 0 => {
            let name = if f.word & (1 << 16) != 0 {
                "movt"
            } else {
                "movf"
            };
            let cc = ((f.word >> 18) & 7) as u8;
            Some(
                Insn::new(name, &[Op::Gpr(rd), Op::Gpr(rs), Op::Fcc(cc)])
                    .r(rs)
                    .r(rd)
                    .w(rd),
            )
        }
        0x02 if rs == 0 => shift("srl", f),
        0x02 if rs == 1 => shift("rotr", f),
        0x03 if rs == 0 => shift("sra", f),
        0x04 if sa == 0 => shiftv("sllv", f),
        0x06 if sa == 0 => shiftv("srlv", f),
        0x06 if sa == 1 => shiftv("rotrv", f),
        0x07 if sa == 0 => shiftv("srav", f),
        0x08 if rt == 0 && rd == 0 && (sa == 0 || sa == 16) => {
            let name = if sa == 0 { "jr" } else { "jr.hb" };
            let flow = if rs == 31 {
                Flow::Return
            } else {
                Flow::JumpRegister
            };
            let mut i = Insn::new(name, &[Op::Gpr(rs)]).flow(flow).r(rs);
            i.delay = true;
            Some(i)
        }
        0x09 if rt == 0 && (sa == 0 || sa == 16) => {
            let name = if sa == 0 { "jalr" } else { "jalr.hb" };
            let flow = match (rd, rs) {
                (0, 31) => Flow::Return,
                (0, _) => Flow::JumpRegister,
                _ => Flow::CallRegister,
            };
            let mut i = Insn::new(name, &[Op::Gpr(rd), Op::Gpr(rs)])
                .flow(flow)
                .r(rs)
                .linked(rd);
            i.delay = true;
            Some(i)
        }
        0x0a if sa == 0 => three("movz", f).map(|i| i.r(rd)),
        0x0b if sa == 0 => three("movn", f).map(|i| i.r(rd)),
        0x0c => Some(
            Insn::new("syscall", &[Op::Imm(i64::from((f.word >> 6) & 0xfffff))])
                .flow(Flow::Syscall),
        ),
        0x0d => Some(
            Insn::new(
                "break",
                &[
                    Op::Imm(i64::from((f.word >> 16) & 0x3ff)),
                    Op::Imm(i64::from((f.word >> 6) & 0x3ff)),
                ],
            )
            .flow(Flow::Trap),
        ),
        // Bits 25..11 are architecturally zero; llvm ignores them, and so does this decoder.
        0x0f => Some(Insn::new("sync", &[Op::Imm(i64::from(sa))])),
        0x10 | 0x12 if rs == 0 && rt == 0 && sa == 0 => {
            let name = if f.funct == 0x10 { "mfhi" } else { "mflo" };
            Some(Insn::new(name, &[Op::Gpr(rd)]).w(rd))
        }
        0x11 | 0x13 if rt == 0 && rd == 0 && sa == 0 => {
            let name = if f.funct == 0x11 { "mthi" } else { "mtlo" };
            Some(Insn::new(name, &[Op::Gpr(rs)]).r(rs))
        }
        0x14 if sa == 0 => shiftv("dsllv", f),
        0x16 if sa == 0 => shiftv("dsrlv", f),
        0x16 if sa == 1 => shiftv("drotrv", f),
        0x17 if sa == 0 => shiftv("dsrav", f),
        0x18..=0x1f if rd == 0 && sa == 0 => {
            let name = [
                "mult", "multu", "div", "divu", "dmult", "dmultu", "ddiv", "ddivu",
            ][(f.funct - 0x18) as usize];
            Some(Insn::new(name, &[Op::Gpr(rs), Op::Gpr(rt)]).r(rs).r(rt))
        }
        0x20..=0x27 | 0x2a..=0x2f if sa == 0 => {
            let name = match f.funct {
                0x20 => "add",
                0x21 => "addu",
                0x22 => "sub",
                0x23 => "subu",
                0x24 => "and",
                0x25 => "or",
                0x26 => "xor",
                0x27 => "nor",
                0x2a => "slt",
                0x2b => "sltu",
                0x2c => "dadd",
                0x2d => "daddu",
                0x2e => "dsub",
                _ => "dsubu",
            };
            three(name, f)
        }
        0x30..=0x34 | 0x36 => {
            let name = match f.funct {
                0x30 => "tge",
                0x31 => "tgeu",
                0x32 => "tlt",
                0x33 => "tltu",
                0x34 => "teq",
                _ => "tne",
            };
            let code = i64::from((f.word >> 6) & 0x3ff);
            Some(
                Insn::new(name, &[Op::Gpr(rs), Op::Gpr(rt), Op::Imm(code)])
                    .r(rs)
                    .r(rt),
            )
        }
        0x38 if rs == 0 => shift("dsll", f),
        0x3a if rs == 0 => shift("dsrl", f),
        0x3a if rs == 1 => shift("drotr", f),
        0x3b if rs == 0 => shift("dsra", f),
        0x3c if rs == 0 => shift("dsll32", f),
        0x3e if rs == 0 => shift("dsrl32", f),
        0x3e if rs == 1 => shift("drotr32", f),
        0x3f if rs == 0 => shift("dsra32", f),
        _ => None,
    }
}

fn regimm(f: &F, address: u64, wide: bool) -> Option<Insn> {
    let rs = f.rs;
    let t = branch_target(address, f.simm, wide);
    let branch = |name: &'static str, likely: bool, always: bool| {
        let flow = if always { Flow::Jump } else { Flow::Branch };
        Some(
            Insn::new(name, &[Op::Gpr(rs), Op::Target(t)])
                .to(flow, t, likely)
                .r(rs),
        )
    };
    let call = |name: &'static str, likely: bool, always: bool| {
        let flow = if always { Flow::Call } else { Flow::CallBranch };
        Some(
            Insn::new(name, &[Op::Gpr(rs), Op::Target(t)])
                .to(flow, t, likely)
                .r(rs)
                .linked(31),
        )
    };
    let trap = |name: &'static str| Some(Insn::new(name, &[Op::Gpr(rs), Op::Imm(f.simm)]).r(rs));
    match f.rt {
        0 => branch("bltz", false, false),
        1 => branch("bgez", false, rs == 0),
        2 => branch("bltzl", true, false),
        3 => branch("bgezl", true, rs == 0),
        8 => trap("tgei"),
        9 => trap("tgeiu"),
        10 => trap("tlti"),
        11 => trap("tltiu"),
        12 => trap("teqi"),
        14 => trap("tnei"),
        16 => call("bltzal", false, false),
        17 => call("bgezal", false, rs == 0),
        18 => call("bltzall", true, false),
        19 => call("bgezall", true, rs == 0),
        31 => Some(Insn::new("synci", &[mem(f)]).r(rs)),
        _ => None,
    }
}

fn cop0(f: &F) -> Option<Insn> {
    let (rt, rd) = (f.rt, f.rd);
    let sel = i64::from(f.word & 7);
    let clean_sel = f.word & 0x7f8 == 0;
    match f.rs {
        0 | 1 if clean_sel => {
            let name = if f.rs == 0 { "mfc0" } else { "dmfc0" };
            Some(Insn::new(name, &[Op::Gpr(rt), Op::Cop(0, rd), Op::Imm(sel)]).w(rt))
        }
        4 | 5 if clean_sel => {
            let name = if f.rs == 4 { "mtc0" } else { "dmtc0" };
            Some(Insn::new(name, &[Op::Gpr(rt), Op::Cop(0, rd), Op::Imm(sel)]).r(rt))
        }
        10 | 14 if f.word & 0x7ff == 0 => {
            let name = if f.rs == 10 { "rdpgpr" } else { "wrpgpr" };
            Some(Insn::new(name, &[Op::Gpr(rd), Op::Gpr(rt)]).r(rt).w(rd))
        }
        11 if rd == 12 && f.word & 0x7df == 0 => {
            let name = if f.word & 0x20 != 0 { "ei" } else { "di" };
            Some(Insn::new(name, &[Op::Gpr(rt)]).w(rt))
        }
        16..=31 if f.word & 0x01ff_ffc0 == 0 => {
            let (name, flow) = match f.funct {
                0x01 => ("tlbr", Flow::Next),
                0x02 => ("tlbwi", Flow::Next),
                0x06 => ("tlbwr", Flow::Next),
                0x08 => ("tlbp", Flow::Next),
                0x18 => ("eret", Flow::Trap),
                0x1f => ("deret", Flow::Trap),
                0x20 => ("wait", Flow::Next),
                _ => return None,
            };
            Some(Insn::new(name, &[]).flow(flow))
        }
        _ => None,
    }
}

const C_S: [&str; 16] = [
    "c.f.s", "c.un.s", "c.eq.s", "c.ueq.s", "c.olt.s", "c.ult.s", "c.ole.s", "c.ule.s", "c.sf.s",
    "c.ngle.s", "c.seq.s", "c.ngl.s", "c.lt.s", "c.nge.s", "c.le.s", "c.ngt.s",
];
const C_D: [&str; 16] = [
    "c.f.d", "c.un.d", "c.eq.d", "c.ueq.d", "c.olt.d", "c.ult.d", "c.ole.d", "c.ule.d", "c.sf.d",
    "c.ngle.d", "c.seq.d", "c.ngl.d", "c.lt.d", "c.nge.d", "c.le.d", "c.ngt.d",
];
const C_PS: [&str; 16] = [
    "c.f.ps",
    "c.un.ps",
    "c.eq.ps",
    "c.ueq.ps",
    "c.olt.ps",
    "c.ult.ps",
    "c.ole.ps",
    "c.ule.ps",
    "c.sf.ps",
    "c.ngle.ps",
    "c.seq.ps",
    "c.ngl.ps",
    "c.lt.ps",
    "c.nge.ps",
    "c.le.ps",
    "c.ngt.ps",
];

/// FP operation shapes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fp {
    /// fd, fs, ft
    Binary,
    /// fd, fs (ft must be zero)
    Unary,
    /// fd, fs, cc (movf/movt)
    CondMove,
    /// fd, fs, rt (movz/movn)
    GprMove,
}

/// (name, shape) of COP1 arithmetic function `funct` in format `fmt` (16 S, 17 D, 20 W, 21 L, 22 PS).
fn fp_op(fmt: u8, funct: u32, tf: bool) -> Option<(&'static str, Fp)> {
    use Fp::*;
    let s = fmt == 16;
    let d = fmt == 17;
    let ps = fmt == 22;
    let pick = |a: &'static str, b: &'static str, c: &'static str| -> Option<&'static str> {
        if s {
            Some(a)
        } else if d {
            Some(b)
        } else if ps && !c.is_empty() {
            Some(c)
        } else {
            None
        }
    };
    let r = match funct {
        0 => (pick("add.s", "add.d", "add.ps")?, Binary),
        1 => (pick("sub.s", "sub.d", "sub.ps")?, Binary),
        2 => (pick("mul.s", "mul.d", "mul.ps")?, Binary),
        3 => (pick("div.s", "div.d", "")?, Binary),
        4 => (pick("sqrt.s", "sqrt.d", "")?, Unary),
        5 => (pick("abs.s", "abs.d", "abs.ps")?, Unary),
        6 => (pick("mov.s", "mov.d", "mov.ps")?, Unary),
        7 => (pick("neg.s", "neg.d", "neg.ps")?, Unary),
        8 => (pick("round.l.s", "round.l.d", "")?, Unary),
        9 => (pick("trunc.l.s", "trunc.l.d", "")?, Unary),
        10 => (pick("ceil.l.s", "ceil.l.d", "")?, Unary),
        11 => (pick("floor.l.s", "floor.l.d", "")?, Unary),
        12 => (pick("round.w.s", "round.w.d", "")?, Unary),
        13 => (pick("trunc.w.s", "trunc.w.d", "")?, Unary),
        14 => (pick("ceil.w.s", "ceil.w.d", "")?, Unary),
        15 => (pick("floor.w.s", "floor.w.d", "")?, Unary),
        17 if tf => (pick("movt.s", "movt.d", "movt.ps")?, CondMove),
        17 => (pick("movf.s", "movf.d", "movf.ps")?, CondMove),
        18 => (pick("movz.s", "movz.d", "movz.ps")?, GprMove),
        19 => (pick("movn.s", "movn.d", "movn.ps")?, GprMove),
        21 => (pick("recip.s", "recip.d", "")?, Unary),
        22 => (pick("rsqrt.s", "rsqrt.d", "")?, Unary),
        32 => match fmt {
            17 => ("cvt.s.d", Unary),
            20 => ("cvt.s.w", Unary),
            21 => ("cvt.s.l", Unary),
            22 => ("cvt.s.pu", Unary),
            _ => return None,
        },
        33 => match fmt {
            16 => ("cvt.d.s", Unary),
            20 => ("cvt.d.w", Unary),
            21 => ("cvt.d.l", Unary),
            _ => return None,
        },
        36 => (pick("cvt.w.s", "cvt.w.d", "")?, Unary),
        37 => (pick("cvt.l.s", "cvt.l.d", "")?, Unary),
        38 if s => ("cvt.ps.s", Binary),
        40 if ps => ("cvt.s.pl", Unary),
        44 if ps => ("pll.ps", Binary),
        45 if ps => ("plu.ps", Binary),
        46 if ps => ("pul.ps", Binary),
        47 if ps => ("puu.ps", Binary),
        _ => return None,
    };
    Some(r)
}

fn cop1(f: &F, address: u64, wide: bool) -> Option<Insn> {
    let (rt, fs, fd) = (f.rt, f.rd, f.sa);
    let clean = f.word & 0x7ff == 0;
    match f.rs {
        0..=7 if clean => {
            let (name, kind) = match f.rs {
                0 => ("mfc1", 0),
                1 => ("dmfc1", 0),
                2 => ("cfc1", 2),
                3 => ("mfhc1", 0),
                4 => ("mtc1", 1),
                5 => ("dmtc1", 1),
                6 => ("ctc1", 3),
                _ => ("mthc1", 1),
            };
            Some(match kind {
                0 => Insn::new(name, &[Op::Gpr(rt), Op::Fpr(fs)]).w(rt),
                1 => Insn::new(name, &[Op::Gpr(rt), Op::Fpr(fs)]).r(rt),
                2 => Insn::new(name, &[Op::Gpr(rt), Op::Cop(1, fs)]).w(rt),
                _ => Insn::new(name, &[Op::Gpr(rt), Op::Cop(1, fs)]).r(rt),
            })
        }
        8 => {
            let name = ["bc1f", "bc1t", "bc1fl", "bc1tl"][((f.word >> 16) & 3) as usize];
            let cc = ((f.word >> 18) & 7) as u8;
            let t = branch_target(address, f.simm, wide);
            Some(Insn::new(name, &[Op::Fcc(cc), Op::Target(t)]).to(
                Flow::Branch,
                t,
                f.word & (1 << 17) != 0,
            ))
        }
        16 | 17 | 20 | 21 | 22 => {
            let fmt = f.rs;
            let ft = rt;
            if f.funct >= 48 {
                if (fmt != 16 && fmt != 17 && fmt != 22) || f.word & 0xc0 != 0 {
                    return None;
                }
                let table = match fmt {
                    16 => &C_S,
                    17 => &C_D,
                    _ => &C_PS,
                };
                let cc = ((f.word >> 8) & 7) as u8;
                return Some(Insn::new(
                    table[(f.funct & 15) as usize],
                    &[Op::Fcc(cc), Op::Fpr(fs), Op::Fpr(ft)],
                ));
            }
            let (name, shape) = fp_op(fmt, f.funct, f.word & (1 << 16) != 0)?;
            match shape {
                Fp::Binary => Some(Insn::new(name, &[Op::Fpr(fd), Op::Fpr(fs), Op::Fpr(ft)])),
                Fp::Unary if ft == 0 => Some(Insn::new(name, &[Op::Fpr(fd), Op::Fpr(fs)])),
                Fp::CondMove if f.word & (1 << 17) == 0 => Some(Insn::new(
                    name,
                    &[
                        Op::Fpr(fd),
                        Op::Fpr(fs),
                        Op::Fcc(((f.word >> 18) & 7) as u8),
                    ],
                )),
                Fp::GprMove => {
                    Some(Insn::new(name, &[Op::Fpr(fd), Op::Fpr(fs), Op::Gpr(rt)]).r(rt))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn cop2(f: &F, address: u64, wide: bool) -> Option<Insn> {
    let (rt, rd) = (f.rt, f.rd);
    let sel = i64::from(f.word & 7);
    let clean_sel = f.word & 0x7f8 == 0;
    let clean = f.word & 0x7ff == 0;
    match f.rs {
        0 if clean_sel => {
            Some(Insn::new("mfc2", &[Op::Gpr(rt), Op::Cop(2, rd), Op::Imm(sel)]).w(rt))
        }
        4 if clean_sel => {
            Some(Insn::new("mtc2", &[Op::Gpr(rt), Op::Cop(2, rd), Op::Imm(sel)]).r(rt))
        }
        // Octeon: a 16-bit COP2 selector.
        1 => Some(Insn::new("dmfc2", &[Op::Gpr(rt), Op::Imm(f.uimm)]).w(rt)),
        5 => Some(Insn::new("dmtc2", &[Op::Gpr(rt), Op::Imm(f.uimm)]).r(rt)),
        2 if clean => Some(Insn::new("cfc2", &[Op::Gpr(rt), Op::Cop(2, rd)]).w(rt)),
        6 if clean => Some(Insn::new("ctc2", &[Op::Gpr(rt), Op::Cop(2, rd)]).r(rt)),
        3 if clean => Some(Insn::new("mfhc2", &[Op::Gpr(rt), Op::Cop(2, rd)]).w(rt)),
        7 if clean => Some(Insn::new("mthc2", &[Op::Gpr(rt), Op::Cop(2, rd)]).r(rt)),
        8 => {
            let name = ["bc2f", "bc2t", "bc2fl", "bc2tl"][((f.word >> 16) & 3) as usize];
            let cc = i64::from((f.word >> 18) & 7);
            let t = branch_target(address, f.simm, wide);
            Some(Insn::new(name, &[Op::Imm(cc), Op::Target(t)]).to(
                Flow::Branch,
                t,
                f.word & (1 << 17) != 0,
            ))
        }
        _ => None,
    }
}

fn cop1x(f: &F) -> Option<Insn> {
    let (base, index) = (f.rs, f.rt);
    let idx = Op::Index { base, index };
    match f.funct {
        0 | 1 | 5 if f.rd == 0 => {
            let name = ["lwxc1", "ldxc1", "", "", "", "luxc1"][f.funct as usize];
            Some(Insn::new(name, &[Op::Fpr(f.sa), idx]).r(base).r(index))
        }
        8 | 9 | 13 if f.sa == 0 => {
            let name = match f.funct {
                8 => "swxc1",
                9 => "sdxc1",
                _ => "suxc1",
            };
            Some(Insn::new(name, &[Op::Fpr(f.rd), idx]).r(base).r(index))
        }
        15 if f.sa == 0 => Some(
            Insn::new("prefx", &[Op::Imm(i64::from(f.rd)), idx])
                .r(base)
                .r(index),
        ),
        30 => Some(
            Insn::new(
                "alnv.ps",
                &[Op::Fpr(f.sa), Op::Fpr(f.rd), Op::Fpr(f.rt), Op::Gpr(f.rs)],
            )
            .r(f.rs),
        ),
        32..=63 => {
            let name = match f.funct {
                32 => "madd.s",
                33 => "madd.d",
                38 => "madd.ps",
                40 => "msub.s",
                41 => "msub.d",
                46 => "msub.ps",
                48 => "nmadd.s",
                49 => "nmadd.d",
                54 => "nmadd.ps",
                56 => "nmsub.s",
                57 => "nmsub.d",
                62 => "nmsub.ps",
                _ => return None,
            };
            Some(Insn::new(
                name,
                &[Op::Fpr(f.sa), Op::Fpr(f.rs), Op::Fpr(f.rd), Op::Fpr(f.rt)],
            ))
        }
        _ => None,
    }
}

fn special2(f: &F) -> Option<Insn> {
    let (rs, rt, rd, sa) = (f.rs, f.rt, f.rd, f.sa);
    match f.funct {
        0x00 | 0x01 | 0x04 | 0x05 if rd == 0 && sa == 0 => {
            let name = match f.funct {
                0 => "madd",
                1 => "maddu",
                4 => "msub",
                _ => "msubu",
            };
            Some(Insn::new(name, &[Op::Gpr(rs), Op::Gpr(rt)]).r(rs).r(rt))
        }
        0x02 if sa == 0 => three("mul", f),
        0x03 if sa == 0 => three("dmul", f),
        0x08..=0x0d if rt == 0 && rd == 0 && sa == 0 => {
            let name = ["mtm0", "mtp0", "mtp1", "mtp2", "mtm1", "mtm2"][(f.funct - 8) as usize];
            Some(Insn::new(name, &[Op::Gpr(rs)]).r(rs))
        }
        0x0f if sa == 0 => three("vmulu", f),
        0x10 if sa == 0 => three("vmm0", f),
        0x11 if sa == 0 => three("v3mulu", f),
        0x18 | 0x19 if rd == 0 && sa == 0 => {
            let name = if f.funct == 0x18 { "saa" } else { "saad" };
            Some(
                Insn::new(
                    name,
                    &[
                        Op::Gpr(rt),
                        Op::Mem {
                            base: rs,
                            offset: 0,
                        },
                    ],
                )
                .r(rt)
                .r(rs),
            )
        }
        0x20 | 0x21 | 0x24 | 0x25 if sa == 0 => {
            let name = match f.funct {
                0x20 => "clz",
                0x21 => "clo",
                0x24 => "dclz",
                _ => "dclo",
            };
            // The architecture requires rt == rd; llvm decodes the destination as rt | rd.
            let d = rt | rd;
            Some(Insn::new(name, &[Op::Gpr(d), Op::Gpr(rs)]).r(rs).w(d))
        }
        0x28 if sa == 0 => three("baddu", f),
        0x2a if sa == 0 => three("seq", f),
        0x2b if sa == 0 => three("sne", f),
        0x2c | 0x2d if rt == 0 && sa == 0 => {
            let name = if f.funct == 0x2c { "pop" } else { "dpop" };
            Some(Insn::new(name, &[Op::Gpr(rd), Op::Gpr(rs)]).r(rs).w(rd))
        }
        0x2e | 0x2f => {
            let name = if f.funct == 0x2e { "seqi" } else { "snei" };
            let imm = i64::from((((f.word >> 6) & 0x3ff) as i32) << 22 >> 22);
            Some(
                Insn::new(name, &[Op::Gpr(rt), Op::Gpr(rs), Op::Imm(imm)])
                    .r(rs)
                    .w(rt),
            )
        }
        0x32 | 0x33 | 0x3a | 0x3b => {
            let name = match f.funct {
                0x32 => "cins",
                0x33 => "cins32",
                0x3a => "exts",
                _ => "exts32",
            };
            Some(
                Insn::new(
                    name,
                    &[
                        Op::Gpr(rt),
                        Op::Gpr(rs),
                        Op::Imm(i64::from(sa)),
                        Op::Imm(i64::from(rd)),
                    ],
                )
                .r(rs)
                .w(rt),
            )
        }
        0x3f => Some(
            Insn::new("sdbbp", &[Op::Imm(i64::from((f.word >> 6) & 0xfffff))]).flow(Flow::Trap),
        ),
        _ => None,
    }
}

fn special3(f: &F) -> Option<Insn> {
    let (rs, rt, rd, sa) = (f.rs, f.rt, f.rd, f.sa);
    let (msb, lsb) = (i64::from(rd), i64::from(sa));
    let field = |name: &'static str, pos: i64, size: i64, merge: bool| {
        let i = Insn::new(
            name,
            &[Op::Gpr(rt), Op::Gpr(rs), Op::Imm(pos), Op::Imm(size)],
        )
        .r(rs)
        .w(rt);
        Some(if merge { i.r(rt) } else { i })
    };
    match f.funct {
        0 => field("ext", lsb, msb + 1, false),
        1 => field("dextm", lsb, msb + 33, false),
        2 => field("dextu", lsb + 32, msb + 1, false),
        3 => field("dext", lsb, msb + 1, false),
        4 => field("ins", lsb, msb - lsb + 1, true),
        5 => field("dinsm", lsb, msb + 32 - lsb + 1, true),
        6 => field("dinsu", lsb + 32, msb - lsb + 1, true),
        7 => field("dins", lsb, msb - lsb + 1, true),
        0x20 if rs == 0 => {
            let name = match sa {
                0x02 => "wsbh",
                0x10 => "seb",
                0x18 => "seh",
                _ => return None,
            };
            Some(Insn::new(name, &[Op::Gpr(rd), Op::Gpr(rt)]).r(rt).w(rd))
        }
        0x24 if rs == 0 => {
            let name = match sa {
                0x02 => "dsbh",
                0x05 => "dshd",
                _ => return None,
            };
            Some(Insn::new(name, &[Op::Gpr(rd), Op::Gpr(rt)]).r(rt).w(rd))
        }
        // Bits 8..6 select (release 6 defines them; llvm accepts and prints them on release 2),
        // bits 10..9 must be zero.
        0x3b if rs == 0 && sa & 0x18 == 0 => {
            let i = if sa == 0 {
                Insn::new("rdhwr", &[Op::Gpr(rt), Op::Hwr(rd)])
            } else {
                Insn::new("rdhwr", &[Op::Gpr(rt), Op::Hwr(rd), Op::Imm(i64::from(sa))])
            };
            Some(i.w(rt))
        }
        _ => None,
    }
}

const LLVM_NAMES: [&str; 32] = [
    "$zero", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$10", "$11", "$12", "$13",
    "$14", "$15", "$16", "$17", "$18", "$19", "$20", "$21", "$22", "$23", "$24", "$25", "$26",
    "$27", "$gp", "$sp", "$fp", "$ra",
];
const O32_NAMES: [&str; 32] = [
    "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$t0", "$t1", "$t2", "$t3", "$t4",
    "$t5", "$t6", "$t7", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$t8", "$t9",
    "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
];
const N64_NAMES: [&str; 32] = [
    "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7", "$t0",
    "$t1", "$t2", "$t3", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7", "$t8", "$t9",
    "$k0", "$k1", "$gp", "$sp", "$fp", "$ra",
];

fn hex(v: i64) -> String {
    if v < 0 {
        format!("-{:#x}", v.unsigned_abs())
    } else {
        format!("{v:#x}")
    }
}

impl Insn {
    /// llvm-objdump-style text with the given register spelling, applying the aliases
    /// llvm-objdump 18 prints. With `Names::Numeric` the text equals llvm-objdump's after
    /// whitespace normalization and dropping the trailing `<symbol+off>` annotation.
    pub fn text(&self, names: Names) -> String {
        let table = match names {
            Names::Numeric => &LLVM_NAMES,
            Names::O32 => &O32_NAMES,
            Names::N64 => &N64_NAMES,
        };
        let reg = |g: u8| table[usize::from(g & 31)];
        let ops: Vec<Op> = self
            .ops
            .iter()
            .copied()
            .filter(|o| *o != Op::None)
            .collect();
        let g = |i: usize| match ops.get(i) {
            Some(Op::Gpr(r)) => Some(*r),
            _ => None,
        };
        let imm = |i: usize| match ops.get(i) {
            Some(Op::Imm(v)) => Some(*v),
            _ => None,
        };
        let (name, shown): (&str, Vec<Op>) = match self.name {
            "sll"
                if g(0) == Some(0) && g(1) == Some(0) && matches!(imm(2), Some(0 | 1 | 3 | 5)) =>
            {
                (
                    ["nop", "ssnop", "", "ehb", "", "pause"][imm(2).unwrap_or(0) as usize],
                    vec![],
                )
            }
            "addu" | "or" | "daddu" if g(2) == Some(0) => ("move", ops[..2].to_vec()),
            "sub" | "subu" | "dsub" | "dsubu" if g(1) == Some(0) => {
                let n = match self.name {
                    "sub" => "neg",
                    "subu" => "negu",
                    "dsub" => "dneg",
                    _ => "dnegu",
                };
                (n, vec![ops[0], ops[2]])
            }
            "nor" if g(2) == Some(0) => ("not", ops[..2].to_vec()),
            "beq" if g(0) == Some(0) && g(1) == Some(0) => ("b", vec![ops[2]]),
            "beq" | "bne" | "beql" | "bnel" if g(1) == Some(0) => {
                let n = match self.name {
                    "beq" => "beqz",
                    "bne" => "bnez",
                    "beql" => "beqzl",
                    _ => "bnezl",
                };
                (n, vec![ops[0], ops[2]])
            }
            "bgezal" if g(0) == Some(0) => ("bal", vec![ops[1]]),
            "jalr" | "jalr.hb" if g(0) == Some(31) => (self.name, vec![ops[1]]),
            "jalr" if g(0) == Some(0) => ("jr", vec![ops[1]]),
            "div" | "divu" | "ddiv" | "ddivu" => (self.name, vec![Op::Gpr(0), ops[0], ops[1]]),
            "sync" | "syscall" | "sdbbp" if imm(0) == Some(0) => (self.name, vec![]),
            "di" | "ei" if g(0) == Some(0) => (self.name, vec![]),
            "bc2f" | "bc2t" | "bc2fl" | "bc2tl" if imm(0) == Some(0) => (self.name, vec![ops[1]]),
            "tge" | "tgeu" | "tlt" | "tltu" | "teq" | "tne" if imm(2) == Some(0) => {
                (self.name, ops[..2].to_vec())
            }
            "break" => match (imm(0), imm(1)) {
                (Some(0), Some(0)) => ("break", vec![]),
                (_, Some(0)) => ("break", vec![ops[0]]),
                _ => ("break", ops.clone()),
            },
            "dextm" | "dextu" => ("dext", ops.clone()),
            "dinsm" | "dinsu" => ("dins", ops.clone()),
            n if (n.starts_with("c.") || n.starts_with("bc1"))
                && ops.first() == Some(&Op::Fcc(0)) =>
            {
                (n, ops[1..].to_vec())
            }
            n => (n, ops.clone()),
        };
        let mut out = String::from(name);
        let size_mask = matches!(self.name, "ins" | "dins" | "dinsm" | "dinsu");
        for (i, op) in shown.iter().enumerate() {
            out.push_str(if i == 0 { " " } else { ", " });
            let s = match *op {
                Op::None => String::new(),
                Op::Gpr(r) => reg(r).to_string(),
                Op::Fpr(r) => format!("$f{r}"),
                Op::Fcc(c) => format!("$fcc{c}"),
                Op::Cop(_, r) | Op::Hwr(r) => format!("${r}"),
                Op::Imm(v) if size_mask && i == 3 => hex(v & 63),
                // llvm prints the rdhwr select in decimal.
                Op::Imm(v) if self.name == "rdhwr" => v.to_string(),
                Op::Imm(v) => hex(v),
                Op::Mem { base, offset } if matches!(self.name, "saa" | "saad") && offset == 0 => {
                    format!("({})", reg(base))
                }
                Op::Mem { base, offset } => format!("{}({})", hex(i64::from(offset)), reg(base)),
                Op::Index { base, index } => format!("{}({})", reg(index), reg(base)),
                Op::Target(t) => format!("{t:#x}"),
            };
            out.push_str(&s);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(word: u32) -> Insn {
        decode(word, 0x1000, false).unwrap_or_else(|| panic!("{word:#010x} did not decode"))
    }

    fn t(word: u32) -> String {
        d(word).text(Names::Numeric)
    }

    #[test]
    fn alu_and_aliases() {
        assert_eq!(t(0x0000_0000), "nop");
        assert_eq!(d(0).name, "sll");
        assert_eq!(t(0x0000_0040), "ssnop");
        assert_eq!(t(0x0000_00c0), "ehb");
        assert_eq!(t(0x0100_9021), "move $18, $8");
        assert_eq!(d(0x0100_9021).name, "addu");
        assert_eq!(
            d(0x0100_9021).ops[..3],
            [Op::Gpr(18), Op::Gpr(8), Op::Gpr(0)]
        );
        assert_eq!(t(0x0013_9823), "negu $19, $19");
        assert_eq!(t(0x0360_9827), "not $19, $27");
        assert_eq!(t(0x0285_f824), "and $ra, $20, $5");
        let i = d(0x0285_f824);
        assert_eq!(i.reads, (1 << 20) | (1 << 5));
        assert_eq!(i.writes, 1 << 31);
        assert_eq!(t(0x02b3_302f), "dsubu $6, $21, $19");
        assert_eq!(t(0x0003_602e), "dneg $12, $3");
        // Shift with a nonzero rs field (not sll's encoding).
        assert!(decode(0x0040_0000, 0, false).is_none());
    }

    #[test]
    fn immediates() {
        assert_eq!(t(0x2437_a44a), "addiu $23, $1, -0x5bb6");
        assert_eq!(d(0x2437_a44a).ops[2], Op::Imm(-0x5bb6));
        assert_eq!(t(0x3778_a15c), "ori $24, $27, 0xa15c");
        assert_eq!(t(0x3c12_4b57), "lui $18, 0x4b57");
        assert!(
            decode(0x3c32_4b57, 0, false).is_none(),
            "lui with rs != 0 is release 6 aui"
        );
        assert_eq!(t(0x63af_9554), "daddi $15, $sp, -0x6aac");
    }

    #[test]
    fn shifts() {
        assert_eq!(t(0x0019_bec0), "sll $23, $25, 0x1b");
        assert_eq!(t(0x0028_6742), "rotr $12, $8, 0x1d");
        assert_eq!(t(0x0017_823c), "dsll32 $16, $23, 0x8");
        assert_eq!(d(0x0017_823c).ops[2], Op::Imm(8));
        assert_eq!(t(0x0037_573e), "drotr32 $10, $23, 0x1c");
        assert_eq!(t(0x0077_c804), "sllv $25, $23, $3");
        assert_eq!(t(0x02fe_1046), "rotrv $2, $fp, $23");
    }

    #[test]
    fn multiply_divide() {
        assert_eq!(t(0x0387_0018), "mult $gp, $7");
        assert_eq!(t(0x00b2_001a), "div $zero, $5, $18");
        assert_eq!(d(0x00b2_001a).ops[..2], [Op::Gpr(5), Op::Gpr(18)]);
        assert_eq!(t(0x0000_1010), "mfhi $2");
        assert_eq!(t(0x0080_0011), "mthi $4");
        assert_eq!(t(0x72c4_0802), "mul $1, $22, $4");
        assert_eq!(t(0x7190_0000), "madd $12, $16");
        assert!(decode(0x0387_0818, 0, false).is_none(), "mult with rd set");
    }

    #[test]
    fn loads_stores() {
        assert_eq!(t(0x8ce5_a6d1), "lw $5, -0x592f($7)");
        assert_eq!(
            d(0x8ce5_a6d1).ops[1],
            Op::Mem {
                base: 7,
                offset: -0x592f
            }
        );
        assert_eq!(t(0x8c82_0000), "lw $2, 0x0($4)");
        assert_eq!(t(0xc506_a0c6), "lwc1 $f6, -0x5f3a($8)");
        assert_eq!(t(0x884b_ca42), "lwl $11, -0x35be($2)");
        assert_eq!(d(0x884b_ca42).reads, (1 << 11) | (1 << 2));
        assert_eq!(t(0xe066_70fb), "sc $6, 0x70fb($3)");
        assert_eq!(t(0xcc1a_efc0), "pref 0x1a, -0x1040($zero)");
        assert_eq!(t(0xbe43_53ec), "cache 0x3, 0x53ec($18)");
        assert_eq!(t(0x4c22_0081), "ldxc1 $f2, $2($1)");
        assert_eq!(d(0x4c22_0081).ops[1], Op::Index { base: 1, index: 2 });
        assert_eq!(t(0x4d6c_7808), "swxc1 $f15, $12($11)");
    }

    #[test]
    fn branches_and_jumps() {
        let i = decode(0x1080_b7c5, 0x0, false).unwrap();
        assert_eq!(i.text(Names::Numeric), "beqz $4, 0xfffedf18");
        assert_eq!(i.flow, Flow::Branch);
        assert!(i.delay && !i.likely);
        let wide = decode(0x1080_b7c5, 0x0, true).unwrap();
        assert_eq!(wide.target, Some(0xffff_ffff_fffe_df18));
        let b = d(0x1000_0005);
        assert_eq!(b.text(Names::Numeric), "b 0x1018");
        assert_eq!((b.name, b.flow), ("beq", Flow::Jump));
        let bal = d(0x0411_0004);
        assert_eq!(bal.text(Names::Numeric), "bal 0x1014");
        assert_eq!(
            (bal.name, bal.flow, bal.link),
            ("bgezal", Flow::Call, Some(31))
        );
        assert_eq!(bal.writes, 1 << 31);
        let call = d(0x0730_0001);
        assert_eq!(call.flow, Flow::CallBranch);
        let likely = d(0x5264_0001);
        assert!(likely.likely);
        assert_eq!(likely.name, "beql");
        // j region: the 256 MiB region of the delay slot.
        let j = decode(0x0800_0001, 0x0fff_fffc, false).unwrap();
        assert_eq!(j.target, Some(0x1000_0004));
        let jal = decode(0x0c00_0004, 0xffff_ffff_8000_0000, true).unwrap();
        assert_eq!(jal.target, Some(0xffff_ffff_8000_0010));
        assert_eq!(
            (jal.flow, jal.link, jal.writes),
            (Flow::Call, Some(31), 1 << 31)
        );
        let jal32 = decode(0x0c00_0004, 0x8000_0000, false).unwrap();
        assert_eq!(jal32.target, Some(0x8000_0010));
        // 32-bit wrap and 64-bit arithmetic.
        let wrap = decode(0x1000_0001, 0xffff_fffc, false).unwrap();
        assert_eq!(wrap.target, Some(0x4));
        let wrap64 = decode(0x1000_0001, 0xffff_fffc, true).unwrap();
        assert_eq!(wrap64.target, Some(0x1_0000_0004));
        assert_eq!(t(0x0080_0008), "jr $4");
        assert_eq!(d(0x03e0_0008).flow, Flow::Return);
        assert_eq!(t(0x03e0_0408), "jr.hb $ra");
        let jalr = d(0x0320_f809);
        assert_eq!(jalr.text(Names::Numeric), "jalr $25");
        assert_eq!(jalr.ops[..2], [Op::Gpr(31), Op::Gpr(25)]);
        assert_eq!((jalr.flow, jalr.link), (Flow::CallRegister, Some(31)));
        assert_eq!(t(0x0020_6009), "jalr $12, $1");
        assert_eq!(d(0x0000_0009).text(Names::Numeric), "jr $zero");
        assert_eq!(d(0x0000_0009).flow, Flow::JumpRegister);
        assert_eq!(t(0x4518_412a), "bc1f $fcc6, 0x114ac");
        assert_eq!(t(0x4500_0001), "bc1f 0x1008");
        assert!(d(0x4506_0001).likely);
    }

    #[test]
    fn traps_and_system() {
        assert_eq!(t(0x0000_000c), "syscall");
        assert_eq!(d(0x0000_000c).flow, Flow::Syscall);
        assert_eq!(t(0x0277_ee8d), "break 0x277, 0x3ba");
        assert_eq!(d(0x0000_000d).flow, Flow::Trap);
        assert_eq!(t(0x0240_01f4), "teq $18, $zero, 0x7");
        assert_eq!(d(0x0240_01f4).flow, Flow::Next);
        assert_eq!(t(0x062c_2bfa), "teqi $17, 0x2bfa");
        assert_eq!(t(0x0000_000f), "sync");
        assert_eq!(t(0x0000_04cf), "sync 0x13");
        assert_eq!(
            t(0x000d_6e0f),
            "sync 0x18",
            "llvm ignores sync's zero fields"
        );
        assert_eq!(t(0x0000_0034), "teq $zero, $zero");
        assert_eq!(t(0x7c03_e9fb), "rdhwr $3, $29, 7");
        assert_eq!(d(0x7c03_e9fb).ops[2], Op::Imm(7));
        assert!(decode(0x7c03_ec3b, 0, false).is_none(), "rdhwr bits 10..9");
        assert_eq!(t(0x4160_6020), "ei");
        assert_eq!(t(0x4004_6800), "mfc0 $4, $13, 0x0");
        assert_eq!(d(0x4004_6800).ops[1], Op::Cop(0, 13));
        assert_eq!(d(0x4200_0018).flow, Flow::Trap);
        assert_eq!(t(0x4200_0018), "eret");
        assert_eq!(t(0x7c03_e83b), "rdhwr $3, $29");
        assert_eq!(d(0x7c03_e83b).ops[1], Op::Hwr(29));
        assert_eq!(t(0x4162_6000), "di $2");
        assert_eq!(t(0x4162_6020), "ei $2");
        assert_eq!(d(0x7258_debf).flow, Flow::Trap);
    }

    #[test]
    fn fpu() {
        assert_eq!(t(0x4623_d840), "add.d $f1, $f27, $f3");
        assert_eq!(t(0x4680_0021), "cvt.d.w $f0, $f0");
        assert_eq!(t(0x4620_1032), "c.eq.d $f2, $f0");
        assert_eq!(d(0x4620_1032).ops[0], Op::Fcc(0));
        assert_eq!(t(0x4623_d530), "c.f.d $fcc5, $f26, $f3");
        assert_eq!(t(0x4401_0000), "mfc1 $1, $f0");
        assert_eq!(d(0x4401_0000).writes, 1 << 1);
        assert_eq!(t(0x44c1_f800), "ctc1 $1, $31");
        assert_eq!(t(0x4623_2712), "movz.d $f28, $f4, $3");
        assert_eq!(t(0x4625_ae11), "movt.d $f24, $f21, $fcc1");
        assert_eq!(t(0x01c0_3001), "movf $6, $14, $fcc0");
        assert_eq!(t(0x4fa1_d8a1), "madd.d $f2, $f29, $f27, $f1");
        assert!(
            decode(0x4601_0004, 0, false).is_none(),
            "sqrt.s with ft set"
        );
    }

    #[test]
    fn special3_fields() {
        assert_eq!(t(0x7d3f_43c0), "ext $ra, $9, 0xf, 0x9");
        let ins = d(0x7c18_5184);
        assert_eq!(ins.text(Names::Numeric), "ins $24, $zero, 0x6, 0x5");
        assert_eq!(ins.reads, 1 << 24);
        let dextu = d(0x7fc2_a782);
        assert_eq!(dextu.name, "dextu");
        assert_eq!(dextu.text(Names::Numeric), "dext $2, $fp, 0x3e, 0x15");
        assert_eq!(t(0x7d5a_5c05), "dins $26, $10, 0x10, 0x1c");
        assert_eq!(d(0x7d5a_5c05).name, "dinsm");
        assert_eq!(t(0x7c02_1c20), "seb $3, $2");
        assert_eq!(t(0x7c02_18a0), "wsbh $3, $2");
        assert_eq!(t(0x7c02_1964), "dshd $3, $2");
    }

    #[test]
    fn octeon() {
        assert_eq!(t(0x738e_6028), "baddu $12, $gp, $14");
        let b = decode(0xc808_0ac8, 0, true).unwrap();
        assert_eq!(b.text(Names::Numeric), "bbit0 $zero, 0x8, 0x2b24");
        assert_eq!(b.flow, Flow::Branch);
        assert_eq!(d(0xd807_4542).name, "bbit032");
        assert_eq!(t(0x7232_0732), "cins $18, $17, 0x1c, 0x0");
        assert_eq!(t(0x70fb_d26e), "seqi $27, $7, -0xb7");
        assert_eq!(t(0x7082_8803), "dmul $17, $4, $2");
        assert_eq!(t(0x73c0_402c), "pop $8, $fp");
        assert_eq!(t(0x739e_2810), "vmm0 $5, $gp, $fp");
        assert_eq!(t(0x483d_f887), "dmfc2 $sp, 0xf887");
    }

    #[test]
    fn names() {
        let i = d(0x0109_5021); // addu $10, $8, $9
        assert_eq!(i.text(Names::O32), "addu $t2, $t0, $t1");
        assert_eq!(i.text(Names::N64), "addu $a6, $a4, $a5");
        assert_eq!(i.text(Names::Numeric), "addu $10, $8, $9");
        assert_eq!(d(0x27bd_ffe0).text(Names::O32), "addiu $sp, $sp, -0x20");
    }

    #[test]
    fn reserved() {
        for w in [
            0x0000_0005u32,
            0x0000_0015,
            0x0000_0028,
            0x0417_0001,
            0xec00_0000,
            0x7c00_0010,
            0x4600_0018,
        ] {
            assert!(decode(w, 0, false).is_none(), "{w:#010x}");
        }
        // mfhi with rs set, jr with a reserved hint.
        assert!(decode(0x0020_1010, 0, false).is_none());
        assert!(decode(0x0080_0048, 0, false).is_none());
    }

    #[test]
    fn invariants() {
        let mut state = 0x1234_5678u32;
        for _ in 0..200_000 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            for wide in [false, true] {
                let address = if wide {
                    0xffff_ffff_8000_1000
                } else {
                    0x8000_1000
                };
                let Some(i) = decode(state, address, wide) else {
                    continue;
                };
                assert_eq!(i.reads & 1, 0, "{state:#x}");
                assert_eq!(i.writes & 1, 0, "{state:#x}");
                if let Some(l) = i.link {
                    assert_ne!(i.writes & (1 << l), 0, "{state:#x}");
                }
                let direct = matches!(
                    i.flow,
                    Flow::Jump | Flow::Call | Flow::Branch | Flow::CallBranch
                );
                assert_eq!(direct, i.target.is_some(), "{state:#x}");
                if let Some(t) = i.target {
                    assert!(i.delay);
                    assert!(i.ops.contains(&Op::Target(t)));
                    if !wide {
                        assert!(t <= 0xffff_ffff);
                    }
                }
                if i.likely {
                    assert!(i.delay);
                }
                assert!(!i.text(Names::Numeric).is_empty());
                assert!(!i.text(Names::O32).contains("$$"));
            }
        }
    }
}
