//! Sample AArch64 instructions of every supported form, for the round-trip
//! tests. Each is written as zword's decoder prints it where that spelling
//! is the decoder's (`true`: the decoded text must equal it), or in another
//! accepted spelling (`false`: checked by round trip only).

fn hex(v: i128) -> String {
    if v < 0 {
        format!("#-{:#x}", -v)
    } else {
        format!("#{v:#x}")
    }
}

fn rel(delta: i64) -> String {
    if delta < 0 {
        format!("$-{:#x}", -delta)
    } else {
        format!("$+{delta:#x}")
    }
}

pub(super) fn sample_texts() -> Vec<(String, bool)> {
    let xs = ["x0", "x1", "x7", "x15", "x28", "x29", "x30"];
    let ws = ["w0", "w2", "w9", "w17", "w30"];
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut add = |text: String, canonical: bool| out.push((text, canonical));
    let shifts = ["lsl", "lsr", "asr"];
    for (regs, width) in [(&xs[..], 64i128), (&ws[..], 32)] {
        let r = |i: usize| regs[i % regs.len()];
        for i in 0..regs.len() {
            let (d, n, m) = (r(i), r(i + 1), r(i + 2));
            for v in [1i128, 0x10, 0xfff] {
                add(format!("add {d}, {n}, {}", hex(v)), true);
                add(format!("sub {d}, {n}, {}", hex(v)), true);
                add(format!("adds {d}, {n}, {}", hex(v)), true);
                add(format!("subs {d}, {n}, {}", hex(v)), true);
                add(format!("cmp {n}, {}", hex(v)), true);
                add(format!("cmn {n}, {}", hex(v)), true);
            }
            add(format!("add {d}, {n}, #0x1, lsl #12"), false);
            add(format!("add {d}, {n}, #-0x4"), false);
            add(format!("add {d}, {n}, {m}"), true);
            add(format!("sub {d}, {n}, {m}"), true);
            add(format!("adds {d}, {n}, {m}"), true);
            add(format!("subs {d}, {n}, {m}"), true);
            for shift in shifts {
                add(format!("add {d}, {n}, {m}, {shift} #3"), true);
                add(format!("sub {d}, {n}, {m}, {shift} #{}", width - 1), true);
                add(format!("cmp {n}, {m}, {shift} #1"), true);
            }
            add(format!("cmp {n}, {m}"), true);
            add(format!("cmn {n}, {m}"), true);
            add(format!("neg {d}, {m}"), true);
            add(format!("neg {d}, {m}, lsl #2"), true);
            add(format!("negs {d}, {m}"), true);
            for v in [0xfu64, 0xff00, 0x5555_5555, 0x8000_0001, 0x0f0f_0f0f] {
                // Repeating 32-bit patterns are 64-bit bitmasks only when
                // replicated; 0xf and 0xff00 are both.
                let v = if width == 64 && v > 0xffff {
                    i128::from(v | v << 32)
                } else {
                    i128::from(v)
                };
                add(format!("and {d}, {n}, {}", hex(v)), true);
                add(format!("orr {d}, {n}, {}", hex(v)), true);
                add(format!("eor {d}, {n}, {}", hex(v)), true);
                add(format!("ands {d}, {n}, {}", hex(v)), true);
                add(format!("tst {n}, {}", hex(v)), true);
            }
            if width == 64 {
                for v in [
                    0xffff_0000_0000_ffffu64,
                    0x00ff_00ff_00ff_00ff,
                    0x7fff_ffff_ffff_ffff,
                ] {
                    add(format!("and {d}, {n}, {}", hex(i128::from(v))), true);
                }
            }
            for op in ["and", "orr", "eor", "ands", "bic", "orn", "eon", "bics"] {
                add(format!("{op} {d}, {n}, {m}"), true);
                add(format!("{op} {d}, {n}, {m}, ror #5"), true);
                add(format!("{op} {d}, {n}, {m}, lsr #1"), true);
            }
            add(format!("tst {n}, {m}"), true);
            add(format!("mvn {d}, {m}"), true);
            add(format!("mvn {d}, {m}, asr #4"), true);
            add(format!("mov {d}, {m}"), true);
            for v in [0i128, 1, 0x1234, 0xffff, 0x10000, 0xffff_0000] {
                add(format!("mov {d}, {}", hex(v)), true);
            }
            let all = if width == 64 {
                i128::from(u64::MAX)
            } else {
                0xffff_ffff
            };
            add(format!("mov {d}, {}", hex(all)), true);
            add(format!("mov {d}, #-0x2"), false);
            add(format!("movk {d}, #0x1234, lsl #16"), true);
            add(format!("movk {d}, #0xffff"), true);
            add(format!("movz {d}, #0x1, lsl #16"), false);
            add(format!("movn {d}, #0x1"), false);
            for amount in [1i128, 7, width - 1] {
                add(format!("lsl {d}, {n}, {}", hex(amount)), true);
                add(format!("lsr {d}, {n}, {}", hex(amount)), true);
                add(format!("asr {d}, {n}, {}", hex(amount)), true);
                add(format!("ror {d}, {n}, {}", hex(amount)), true);
            }
            add(format!("lsl {d}, {n}, {m}"), true);
            add(format!("lsr {d}, {n}, {m}"), true);
            add(format!("asr {d}, {n}, {m}"), true);
            add(format!("ror {d}, {n}, {m}"), true);
            add(format!("extr {d}, {n}, {m}, #0x3"), true);
            add(format!("mul {d}, {n}, {m}"), true);
            add(format!("mneg {d}, {n}, {m}"), true);
            add(format!("madd {d}, {n}, {m}, {}", r(i + 3)), true);
            add(format!("msub {d}, {n}, {m}, {}", r(i + 3)), true);
            add(format!("sdiv {d}, {n}, {m}"), true);
            add(format!("udiv {d}, {n}, {m}"), true);
            for cond in [
                "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
            ] {
                add(format!("csel {d}, {n}, {m}, {cond}"), true);
                add(format!("csinc {d}, {n}, {m}, {cond}"), true);
                add(format!("csinv {d}, {n}, {m}, {cond}"), true);
                add(format!("csneg {d}, {n}, {m}, {cond}"), true);
                add(format!("cset {d}, {cond}"), true);
                add(format!("csetm {d}, {cond}"), true);
                add(format!("cinc {d}, {n}, {cond}"), true);
                add(format!("cinv {d}, {n}, {cond}"), true);
                add(format!("cneg {d}, {n}, {cond}"), true);
            }
            add(format!("cbz {d}, {}", rel(8)), true);
            add(format!("cbnz {d}, {}", rel(-0x40)), true);
            add(format!("tbz {d}, #0x3, {}", rel(0x100)), false);
            add(format!("tbnz {d}, #0x1f, {}", rel(-4)), false);
        }
    }
    for i in 0..xs.len() {
        let (d, n, m) = (xs[i], xs[(i + 1) % xs.len()], xs[(i + 2) % xs.len()]);
        let w = ws[i % ws.len()];
        let w2 = ws[(i + 1) % ws.len()];
        add(format!("tbz {d}, #0x20, {}", rel(0x20)), true);
        add(format!("tbnz {d}, #0x3f, {}", rel(-0x20)), true);
        add(format!("smulh {d}, {n}, {m}"), true);
        add(format!("umulh {d}, {n}, {m}"), true);
        add(format!("smull {d}, {w}, {w2}"), true);
        add(format!("umull {d}, {w}, {w2}"), true);
        add(format!("sxtb {d}, {w}"), true);
        add(format!("sxth {d}, {w}"), true);
        add(format!("sxtw {d}, {w}"), true);
        add(format!("sxtb {w2}, {w}"), true);
        add(format!("uxtb {w2}, {w}"), true);
        add(format!("uxth {w2}, {w}"), true);
        add(format!("br {d}"), true);
        add(format!("blr {d}"), true);
        add(format!("ret {d}"), d != "x30");
        add(format!("adr {d}, {}", rel(0x10)), true);
        add(format!("adr {d}, {}", rel(-0xffffc)), true);
        add(format!("adrp {d}, {}", rel(0x1000)), true);
        add(format!("adrp {d}, {}", rel(-0x7000)), true);
        add(format!("ldr {d}, {}", rel(8)), true);
        add(format!("ldr {w}, {}", rel(-8)), true);
        add(format!("ldrsw {d}, {}", rel(0x400)), true);
        for base in [n, "sp"] {
            for (op, t, size) in [
                ("ldr", d, 8i128),
                ("str", d, 8),
                ("ldr", w, 4),
                ("str", w, 4),
                ("ldrb", w, 1),
                ("strb", w, 1),
                ("ldrh", w, 2),
                ("strh", w, 2),
                ("ldrsb", d, 1),
                ("ldrsb", w, 1),
                ("ldrsh", d, 2),
                ("ldrsh", w, 2),
                ("ldrsw", d, 4),
            ] {
                add(format!("{op} {t}, [{base}]"), true);
                add(format!("{op} {t}, [{base}, {}]", hex(size)), true);
                add(format!("{op} {t}, [{base}, {}]", hex(size * 0xfff)), true);
                add(format!("{op} {t}, [{base}, {}]!", hex(size * 2)), true);
                add(format!("{op} {t}, [{base}, #-0x10]!"), true);
                add(format!("{op} {t}, [{base}], {}", hex(size)), true);
                add(format!("{op} {t}, [{base}], #-0x100"), true);
                let unscaled = format!("{}u{}", &op[..2], &op[2..]);
                add(format!("{unscaled} {t}, [{base}, #-0x8]"), true);
                add(format!("{unscaled} {t}, [{base}, #0xff]"), true);
                add(format!("{op} {t}, [{base}, #-0x8]"), false);
                add(format!("{op} {t}, [{base}, {m}]"), true);
                let shift = size.trailing_zeros();
                if shift > 0 {
                    add(format!("{op} {t}, [{base}, {m}, lsl #{shift}]"), true);
                }
            }
            for (op, a, b, size) in [
                ("ldp", d, m, 8i128),
                ("stp", d, m, 8),
                ("ldp", w, w2, 4),
                ("stp", w, w2, 4),
            ] {
                add(format!("{op} {a}, {b}, [{base}]"), true);
                add(format!("{op} {a}, {b}, [{base}, {}]", hex(size * 2)), true);
                add(
                    format!("{op} {a}, {b}, [{base}, {}]", hex(-size * 64)),
                    true,
                );
                add(
                    format!("{op} {a}, {b}, [{base}, {}]!", hex(-size * 2)),
                    true,
                );
                add(format!("{op} {a}, {b}, [{base}], {}", hex(size * 63)), true);
            }
        }
        add(format!("add {d}, sp, {n}"), true);
        add(format!("mov {d}, sp"), true);
    }
    for text in [
        "add sp, sp, #0x10",
        "sub sp, sp, #0x10",
        "mov sp, x29",
        "mov x29, sp",
        "add x29, sp, #0x0",
        "cmp sp, #0x10",
        "nop",
        "ret",
        "brk #0x0",
        "brk #0xf000",
        "svc #0x80",
        "b $+0x10",
        "b $-0x10",
        "b $+0x7fffffc",
        "b $-0x8000000",
        "bl $+0x40",
        "bl $-0x40",
        "b.eq $+0x8",
        "b.ne $-0x4",
        "b.hs $+0xffffc",
        "b.le $-0x100000",
        "mov w0, #0xfffffffe",
        "mov x0, #0xfffffffe",
        "mov x0, #0x5555555555555555",
        "mov x0, #0xffffffffffff1234",
        "movk x0, #0xbeef, lsl #48",
        "tst w0, #0x80000000",
        "and sp, x0, #0xff",
        "orr x1, xzr, #0xaaaaaaaaaaaaaaaa",
        "cset x0, eq",
        "csel w0, wzr, w1, ne",
        "stp x29, x30, [sp, #-0x10]!",
        "ldp x29, x30, [sp], #0x10",
        "mov fp, sp",
        "blr lr",
    ] {
        add(text.to_owned(), false);
    }
    out
}
