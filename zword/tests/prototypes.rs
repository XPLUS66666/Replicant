//! Calling-convention tables and the embedded prototype database.
//!
//! Expected values in this file are written by hand from the public
//! documentation of each convention and API (the ABI documents listed in
//! `src/decompile/abi.rs`, Microsoft Learn, POSIX and the Linux manual
//! pages). None is copied from the generated tables.

use std::collections::{BTreeMap, HashSet};

use sha2::{Digest, Sha256};
use zword::decompile::abi::{
    AAPCS32, AAPCS32_VFP, AAPCS64, AAPCS64_DARWIN, AAPCS64_WINDOWS, AbiId, Aggregate, AssignStatus,
    CallShape, Composition, DataModel, DeclaredConvention, GO_INTERNAL_AMD64, GO_INTERNAL_ARM64,
    I386_CDECL, I386_FASTCALL, I386_STDCALL, I386_THISCALL, MAX_PARAMS, MICROSOFT_X64, ParamKind,
    Passing, Place, RetLoc, SYSV_AMD64, StackPacking, VariadicRule, assign,
};
use zword::decompile::protos::{
    self, Family, FloatKind, IntKind, MatchBasis, NoReturn, PROTO_DB_DIGEST, PROTO_DB_ROWS,
    Prototype, RowSource, Signedness, TABLE_FORMAT, TypeKind, TypeRef,
};

// ---------------------------------------------------------------------------
// ABI helpers
// ---------------------------------------------------------------------------

const I32: ParamKind = ParamKind::Integer { bytes: 4 };
const I64: ParamKind = ParamKind::Integer { bytes: 8 };
const I128: ParamKind = ParamKind::Integer { bytes: 16 };
const PTR64: ParamKind = ParamKind::Integer { bytes: 8 };
const PTR32: ParamKind = ParamKind::Integer { bytes: 4 };
const F32: ParamKind = ParamKind::Float { bytes: 4 };
const F64: ParamKind = ParamKind::Float { bytes: 8 };

fn aggregate(bytes: u32, align: u8, composition: Composition) -> ParamKind {
    ParamKind::Aggregate(Aggregate {
        bytes: Some(bytes),
        align,
        composition,
    })
}

/// Compact rendering of a location, so expectations read like the ABI
/// documents: `rdi`, `rax:rdx`, `stack[call+32,entry+40;8]`, `&rcx` (by
/// reference), `xmm1=rdx` (duplicated), `r2:r3+stack[...]` (split), `?`.
fn place(place: &Place) -> String {
    let stack = |slot: &zword::decompile::abi::StackSlot| {
        format!(
            "stack[call+{},entry+{};{}]",
            slot.call_sp_offset, slot.entry_sp_offset, slot.bytes
        )
    };
    match place {
        Place::Regs(list) => list.as_slice().join(":"),
        Place::Stack(slot) => stack(slot),
        Place::RegsAndStack(list, slot) => format!("{}+{}", list.as_slice().join(":"), stack(slot)),
        Place::Duplicated { fp, int } => format!("{fp}={int}"),
        Place::Unknown => "?".to_owned(),
    }
}

fn params(assignment: &zword::decompile::abi::Assignment) -> Vec<String> {
    assignment
        .params
        .iter()
        .map(|param| {
            let prefix = match param.passing {
                Passing::Direct => "",
                Passing::Reference => "&",
                Passing::DirectOrReference => "&?",
            };
            let suffix = if param.certain { "" } else { " (uncertain)" };
            format!("{prefix}{}{suffix}", place(&param.place))
        })
        .collect()
}

fn result(assignment: &zword::decompile::abi::Assignment) -> String {
    assignment
        .results
        .iter()
        .map(|ret| match ret {
            RetLoc::Void => "void".to_owned(),
            RetLoc::Regs(list) => list.as_slice().join(":"),
            RetLoc::Memory {
                pointer,
                returned_in,
            } => format!("mem[{}]->{}", place(pointer), returned_in.unwrap_or("-")),
            RetLoc::Stack(slot) => format!(
                "stack[call+{},entry+{};{}]",
                slot.call_sp_offset, slot.entry_sp_offset, slot.bytes
            ),
            RetLoc::Unknown => "?".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn fixed<'a>(params: &'a [ParamKind], results: &'a [ParamKind]) -> CallShape<'a> {
    CallShape::fixed(params, results)
}

// ---------------------------------------------------------------------------
// ABI tables
// ---------------------------------------------------------------------------

#[test]
fn abi_tables_match_the_published_register_assignments() {
    // System V AMD64 psABI 3.2.3, figure 3.4.
    assert_eq!(
        SYSV_AMD64.int_args,
        ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    );
    assert_eq!(SYSV_AMD64.fp_args.len(), 8);
    assert_eq!(SYSV_AMD64.fp_args[0], "xmm0");
    assert_eq!(SYSV_AMD64.fp_args[7], "xmm7");
    assert_eq!(SYSV_AMD64.int_ret, ["rax", "rdx"]);
    assert_eq!(SYSV_AMD64.fp_ret, ["xmm0", "xmm1"]);
    for saved in ["rbx", "rbp", "r12", "r13", "r14", "r15", "rsp"] {
        assert!(SYSV_AMD64.preserved.contains(&saved), "{saved}");
    }
    for scratch in ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"] {
        assert!(!SYSV_AMD64.preserved.contains(&scratch), "{scratch}");
    }
    assert_eq!((SYSV_AMD64.shadow, SYSV_AMD64.stack_slot), (0, 8));
    assert_eq!(SYSV_AMD64.stack_arg_base, 8);
    assert!(!SYSV_AMD64.callee_pops && !SYSV_AMD64.paired_slots);
    assert_eq!(
        SYSV_AMD64.variadic,
        VariadicRule::SameAsNamedWithVectorCount { register: "al" }
    );
    assert_eq!(SYSV_AMD64.data_model, DataModel::Lp64);

    // Microsoft x64: four positional slots, 32 bytes of home space,
    // rdi/rsi and xmm6-xmm15 nonvolatile.
    assert_eq!(MICROSOFT_X64.int_args, ["rcx", "rdx", "r8", "r9"]);
    assert_eq!(MICROSOFT_X64.fp_args, ["xmm0", "xmm1", "xmm2", "xmm3"]);
    assert_eq!(MICROSOFT_X64.int_ret, ["rax"]);
    assert_eq!(MICROSOFT_X64.shadow, 32);
    assert!(MICROSOFT_X64.paired_slots && !MICROSOFT_X64.callee_pops);
    for saved in [
        "rbx", "rbp", "rdi", "rsi", "rsp", "r12", "r15", "xmm6", "xmm15",
    ] {
        assert!(MICROSOFT_X64.preserved.contains(&saved), "{saved}");
    }
    for scratch in [
        "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm5",
    ] {
        assert!(!MICROSOFT_X64.preserved.contains(&scratch), "{scratch}");
    }
    assert_eq!(
        MICROSOFT_X64.variadic,
        VariadicRule::DuplicateFloatInInteger
    );
    assert_eq!(MICROSOFT_X64.data_model, DataModel::Llp64);

    // AAPCS64: x0-x7, v0-v7, x8 indirect result, x19-x29 and sp callee-saved,
    // the low 64 bits of v8-v15 callee-saved.
    assert_eq!(
        AAPCS64.int_args,
        ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    );
    assert_eq!(
        AAPCS64.fp_args,
        ["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"]
    );
    assert_eq!(AAPCS64.indirect_result, Some("x8"));
    assert!(AAPCS64.preserved.contains(&"x19") && AAPCS64.preserved.contains(&"x29"));
    assert!(!AAPCS64.preserved.contains(&"x18") && !AAPCS64.preserved.contains(&"x8"));
    assert!(AAPCS64.partially_preserved.contains(&("v8", 64)));
    assert!(AAPCS64.partially_preserved.contains(&("v15", 64)));
    assert_eq!(AAPCS64.partially_preserved.len(), 8);
    assert_eq!(AAPCS64.return_address_bytes, 0);
    assert_eq!(AAPCS64.stack_packing, StackPacking::Slots);
    assert_eq!(AAPCS64_DARWIN.stack_packing, StackPacking::Natural);
    assert_eq!(AAPCS64_DARWIN.variadic, VariadicRule::UnnamedOnStack);
    assert_eq!(AAPCS64_DARWIN.int_args, AAPCS64.int_args);
    assert_eq!(AAPCS64_WINDOWS.variadic, VariadicRule::FloatsAsIntegers);
    assert_eq!(AAPCS64_WINDOWS.data_model, DataModel::Llp64);

    // i386: everything on the stack in 4-byte slots above the return
    // address; ebx, esi, edi, ebp preserved; stdcall, fastcall and thiscall
    // are callee-pop.
    assert!(I386_CDECL.int_args.is_empty() && !I386_CDECL.callee_pops);
    assert_eq!((I386_CDECL.stack_arg_base, I386_CDECL.stack_slot), (4, 4));
    assert_eq!(I386_CDECL.int_ret, ["eax", "edx"]);
    assert_eq!(I386_CDECL.fp_ret, ["st0"]);
    for saved in ["ebx", "esi", "edi", "ebp", "esp"] {
        assert!(I386_CDECL.preserved.contains(&saved), "{saved}");
    }
    assert!(I386_STDCALL.callee_pops && I386_STDCALL.int_args.is_empty());
    assert_eq!(I386_FASTCALL.int_args, ["ecx", "edx"]);
    assert!(I386_FASTCALL.callee_pops);
    assert_eq!(I386_THISCALL.int_args, ["ecx"]);
    assert!(I386_THISCALL.callee_pops);
    assert_eq!(
        I386_STDCALL.variadic,
        VariadicRule::Fallback(AbiId::I386Cdecl)
    );

    // AAPCS32: r0-r3, r4-r11 (less the platform register r9) and sp
    // preserved; the VFP variant adds s0-s15 and preserves d8-d15.
    assert_eq!(AAPCS32.int_args, ["r0", "r1", "r2", "r3"]);
    assert_eq!(AAPCS32.int_ret, ["r0", "r1"]);
    assert!(AAPCS32.fp_args.is_empty());
    for saved in ["r4", "r5", "r6", "r7", "r8", "r10", "r11", "sp"] {
        assert!(AAPCS32.preserved.contains(&saved), "{saved}");
    }
    assert!(!AAPCS32.preserved.contains(&"r12") && !AAPCS32.preserved.contains(&"r0"));
    assert_eq!(AAPCS32_VFP.fp_args.len(), 16);
    assert!(AAPCS32_VFP.partially_preserved.contains(&("d8", 64)));

    // Go ABIInternal: nine integer and fifteen floating-point registers on
    // amd64, sixteen of each on arm64.
    assert_eq!(
        GO_INTERNAL_AMD64.int_args,
        ["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"]
    );
    assert_eq!(GO_INTERNAL_AMD64.fp_args.len(), 15);
    assert_eq!(GO_INTERNAL_AMD64.fp_args[14], "xmm14");
    assert_eq!(GO_INTERNAL_AMD64.extra_inputs, ["rdx"]);
    assert_eq!(GO_INTERNAL_ARM64.int_args.len(), 16);
    assert_eq!(GO_INTERNAL_ARM64.int_args[15], "x15");
    assert_eq!(GO_INTERNAL_ARM64.fp_args.len(), 16);
    assert_eq!(GO_INTERNAL_ARM64.extra_inputs, ["x26"]);
    assert_eq!(GO_INTERNAL_AMD64.variadic, VariadicRule::NotApplicable);
}

#[test]
fn default_and_declared_conventions_resolve_per_target() {
    assert_eq!(
        AbiId::default_for("pe", "x86_64"),
        Some(AbiId::MicrosoftX64)
    );
    assert_eq!(AbiId::default_for("elf", "x86_64"), Some(AbiId::SysvAmd64));
    assert_eq!(
        AbiId::default_for("macho", "x86_64"),
        Some(AbiId::SysvAmd64)
    );
    assert_eq!(AbiId::default_for("elf", "aarch64"), Some(AbiId::Aapcs64));
    assert_eq!(
        AbiId::default_for("macho", "arm64"),
        Some(AbiId::Aapcs64Darwin)
    );
    assert_eq!(
        AbiId::default_for("pe", "aarch64"),
        Some(AbiId::Aapcs64Windows)
    );
    assert_eq!(AbiId::default_for("pe", "x86"), Some(AbiId::I386Cdecl));
    assert_eq!(AbiId::default_for("elf", "arm"), Some(AbiId::Aapcs32));
    assert_eq!(AbiId::default_for("wasm", "wasm32"), None);

    // WINAPI is stdcall on i386 and has no effect anywhere else.
    let i386 = AbiId::I386Cdecl;
    assert_eq!(
        i386.for_declared(DeclaredConvention::Stdcall),
        Some(AbiId::I386Stdcall)
    );
    assert_eq!(
        i386.for_declared(DeclaredConvention::Fastcall),
        Some(AbiId::I386Fastcall)
    );
    assert_eq!(
        i386.for_declared(DeclaredConvention::Thiscall),
        Some(AbiId::I386Thiscall)
    );
    assert_eq!(
        i386.for_declared(DeclaredConvention::C),
        Some(AbiId::I386Cdecl)
    );
    assert_eq!(i386.for_declared(DeclaredConvention::Vectorcall), None);
    for other in [
        AbiId::MicrosoftX64,
        AbiId::SysvAmd64,
        AbiId::Aapcs64,
        AbiId::Aapcs32,
    ] {
        assert_eq!(other.for_declared(DeclaredConvention::Stdcall), Some(other));
        assert_eq!(other.for_declared(DeclaredConvention::C), Some(other));
    }
    assert_eq!(
        AbiId::SysvAmd64.for_declared(DeclaredConvention::MsAbi),
        Some(AbiId::MicrosoftX64)
    );
    assert_eq!(
        AbiId::MicrosoftX64.for_declared(DeclaredConvention::SysvAbi),
        Some(AbiId::SysvAmd64)
    );
}

// ---------------------------------------------------------------------------
// Parameter locations
// ---------------------------------------------------------------------------

#[test]
fn win64_assigns_by_position_and_puts_the_fifth_argument_above_home_space() {
    // void f(int, int, int, int, int, int): the fifth argument is at
    // [rsp+0x20] at the call site, [rsp+0x28] at entry.
    let assignment = assign(&MICROSOFT_X64, &fixed(&[I32; 6], &[]));
    assert_eq!(
        params(&assignment),
        [
            "rcx",
            "rdx",
            "r8",
            "r9",
            "stack[call+32,entry+40;8]",
            "stack[call+40,entry+48;8]"
        ]
    );
    assert_eq!(result(&assignment), "void");
    assert_eq!(assignment.stack_arg_bytes, Some(16));
    assert_eq!(assignment.callee_pop_bytes, Some(0));
    assert_eq!(assignment.status, AssignStatus::Complete);

    // double f(int, double, void *, float, double): position, not class,
    // picks the register; position 1 is xmm1 and position 3 is xmm3.
    let assignment = assign(&MICROSOFT_X64, &fixed(&[I32, F64, PTR64, F32, F64], &[F64]));
    assert_eq!(
        params(&assignment),
        ["rcx", "xmm1", "r8", "xmm3", "stack[call+32,entry+40;8]"]
    );
    assert_eq!(result(&assignment), "xmm0");

    // printf("%f", 1.0): a variadic double travels in xmm1 and rdx.
    let shape = CallShape {
        params: &[PTR64, F64],
        results: &[I32],
        variadic_from: Some(1),
    };
    let assignment = assign(&MICROSOFT_X64, &shape);
    assert_eq!(params(&assignment), ["rcx", "xmm1=rdx"]);
    assert_eq!(result(&assignment), "rax");

    // A 16-byte struct is passed by reference; an 8-byte one by value. A
    // 24-byte struct result takes rcx as a hidden first argument and comes
    // back in rax.
    let big = aggregate(16, 8, Composition::Integers);
    let small = aggregate(8, 8, Composition::Integers);
    let returned = aggregate(24, 8, Composition::Integers);
    let assignment = assign(&MICROSOFT_X64, &fixed(&[big, small, I32], &[returned]));
    assert_eq!(params(&assignment), ["&rdx", "r8", "r9"]);
    assert_eq!(result(&assignment), "mem[rcx]->rax");
    assert_eq!(assignment.status, AssignStatus::Complete);

    // An aggregate of unknown size still occupies exactly one slot.
    let unknown = ParamKind::Aggregate(Aggregate::UNKNOWN);
    let assignment = assign(&MICROSOFT_X64, &fixed(&[I32, unknown, I32], &[]));
    assert_eq!(params(&assignment), ["rcx", "&?rdx", "r8"]);
    assert_eq!(assignment.status, AssignStatus::Partial);
}

#[test]
fn sysv_amd64_assigns_integer_and_sse_classes_independently() {
    // long f(int a, double b, char *c, float d, long e, long f, long g,
    //        long h, long i, double j)
    // INTEGER: a c e f g h -> rdi rsi rdx rcx r8 r9, i -> stack.
    // SSE:     b d j       -> xmm0 xmm1 xmm2.
    let kinds = [I32, F64, PTR64, F32, I64, I64, I64, I64, I64, F64];
    let assignment = assign(&SYSV_AMD64, &fixed(&kinds, &[I64]));
    assert_eq!(
        params(&assignment),
        [
            "rdi",
            "xmm0",
            "rsi",
            "xmm1",
            "rdx",
            "rcx",
            "r8",
            "r9",
            "stack[call+0,entry+8;8]",
            "xmm2"
        ]
    );
    assert_eq!(result(&assignment), "rax");
    assert_eq!(assignment.stack_arg_bytes, Some(8));
    assert_eq!(assignment.vector_count, None);
    assert_eq!(assignment.status, AssignStatus::Complete);

    // printf("%f %d", 1.0, 2): al = 1 vector register.
    let shape = CallShape {
        params: &[PTR64, F64, I32],
        results: &[I32],
        variadic_from: Some(1),
    };
    let assignment = assign(&SYSV_AMD64, &shape);
    assert_eq!(params(&assignment), ["rdi", "xmm0", "rsi"]);
    assert_eq!(assignment.vector_count, Some(("al", 1)));

    // long long f(long long a, ..., long long e, __int128 w, int last): five
    // integers leave one register and an __int128 needs two. The psABI puts
    // all of it on the stack (16 bytes, 16-aligned) and leaves r9 for the
    // next integer, and gcc 13.3 reads `last` from r9. clang 18.1 also puts
    // w on the stack but reads `last` from [rsp+24]; clang 16 and earlier
    // split w between r9 and the stack. The psABI placement is reported and
    // marked uncertain.
    let assignment = assign(
        &SYSV_AMD64,
        &fixed(&[I64, I64, I64, I64, I64, I128, I32], &[I128]),
    );
    assert_eq!(
        params(&assignment),
        [
            "rdi",
            "rsi",
            "rdx",
            "rcx",
            "r8",
            "stack[call+0,entry+8;16] (uncertain)",
            "r9 (uncertain)"
        ]
    );
    assert_eq!(result(&assignment), "rax:rdx");
    assert_eq!(assignment.stack_arg_bytes, None);
    assert_eq!(assignment.status, AssignStatus::Partial);
    // With two registers left (four integers first) both compilers pass w in
    // r8:r9 and `last` at [rsp+8]; with none left (six first) both pass w at
    // [rsp+8] and `last` at [rsp+24].
    let assignment = assign(
        &SYSV_AMD64,
        &fixed(&[I64, I64, I64, I64, I128, I32], &[I64]),
    );
    assert_eq!(
        params(&assignment)[4..],
        ["r8:r9", "stack[call+0,entry+8;8]"]
    );
    assert_eq!(assignment.status, AssignStatus::Complete);
    let assignment = assign(&SYSV_AMD64, &fixed(&[I64; 6], &[I64]));
    assert_eq!(assignment.status, AssignStatus::Complete);
    let mut kinds = vec![I64; 6];
    kinds.extend([I128, I32]);
    let assignment = assign(&SYSV_AMD64, &fixed(&kinds, &[I64]));
    assert_eq!(
        params(&assignment)[6..],
        ["stack[call+0,entry+8;16]", "stack[call+16,entry+24;8]"]
    );
    assert_eq!(assignment.status, AssignStatus::Complete);
    // A 16-byte struct in the one-register position is not in dispute: gcc
    // and clang both read struct { long long a, b; } from [rsp+8] and the
    // following int from r9. The same holds for vector registers: with seven
    // doubles first, struct { double a, b; } goes to the stack and the next
    // double still gets xmm7.
    let s16 = aggregate(16, 8, Composition::Integers);
    let assignment = assign(
        &SYSV_AMD64,
        &fixed(&[I64, I64, I64, I64, I64, s16, I32], &[I64]),
    );
    assert_eq!(params(&assignment)[5..], ["stack[call+0,entry+8;16]", "r9"]);
    assert_eq!(assignment.status, AssignStatus::Complete);
    let d2 = aggregate(
        16,
        8,
        Composition::HomogeneousFloat {
            count: 2,
            member_bytes: 8,
        },
    );
    let mut kinds = vec![F64; 7];
    kinds.extend([d2, F64]);
    let assignment = assign(&SYSV_AMD64, &fixed(&kinds, &[F64]));
    assert_eq!(
        params(&assignment)[7..],
        ["stack[call+0,entry+8;16]", "xmm7"]
    );
    // struct { float a, b, c; } is two SSE eightbytes: clang reads member c
    // from xmm1 and the float after it from xmm2.
    let f3 = aggregate(
        12,
        4,
        Composition::HomogeneousFloat {
            count: 3,
            member_bytes: 4,
        },
    );
    let assignment = assign(&SYSV_AMD64, &fixed(&[f3, F32], &[F32]));
    assert_eq!(params(&assignment), ["xmm0:xmm1", "xmm2"]);

    // struct { double x; long n; } is one SSE and one INTEGER eightbyte;
    // a 24-byte struct is class MEMORY; a 24-byte struct result is returned
    // through a hidden pointer in rdi, shifting the integer arguments.
    let mixed = aggregate(
        16,
        8,
        Composition::Mixed {
            sse_eightbytes: [true, false],
        },
    );
    let memory = aggregate(24, 8, Composition::Integers);
    let assignment = assign(&SYSV_AMD64, &fixed(&[mixed, memory, I32], &[memory]));
    assert_eq!(
        params(&assignment),
        ["xmm0:rsi", "stack[call+0,entry+8;24]", "rdx"]
    );
    assert_eq!(result(&assignment), "mem[rdi]->rax");
    assert_eq!(
        result(&assign(&SYSV_AMD64, &fixed(&[], &[mixed]))),
        "xmm0:rax"
    );

    // long double is class X87: memory as an argument, st0 as a result.
    let assignment = assign(
        &SYSV_AMD64,
        &fixed(&[I32, ParamKind::LongDouble], &[ParamKind::LongDouble]),
    );
    assert_eq!(params(&assignment), ["rdi", "stack[call+0,entry+8;16]"]);
    assert_eq!(result(&assignment), "st0");

    // An aggregate whose size is unknown makes every later location a guess.
    let unknown = ParamKind::Aggregate(Aggregate::UNKNOWN);
    let assignment = assign(&SYSV_AMD64, &fixed(&[I32, unknown, I32], &[]));
    assert_eq!(
        params(&assignment),
        ["rdi", "? (uncertain)", "rsi (uncertain)"]
    );
    assert_eq!(assignment.status, AssignStatus::Partial);
    assert_eq!(assignment.stack_arg_bytes, None);
}

#[test]
fn aapcs64_assigns_nine_integers_and_the_indirect_result_register() {
    // Nine ints: x0-x7, the ninth in the first 8-byte stack slot; sp is not
    // moved by `bl`, so call-site and entry offsets agree.
    let assignment = assign(&AAPCS64, &fixed(&[I32; 9], &[I32]));
    assert_eq!(
        params(&assignment),
        [
            "x0",
            "x1",
            "x2",
            "x3",
            "x4",
            "x5",
            "x6",
            "x7",
            "stack[call+0,entry+0;8]"
        ]
    );
    assert_eq!(result(&assignment), "x0");
    assert_eq!(assignment.stack_arg_bytes, Some(8));

    // Apple packs stack arguments at their natural size: a ninth int takes 4
    // bytes and a tenth char the byte after it. The standard PCS gives each
    // an 8-byte slot.
    let mut kinds = vec![I32; 9];
    kinds.push(ParamKind::Integer { bytes: 1 });
    let darwin = assign(&AAPCS64_DARWIN, &fixed(&kinds, &[]));
    assert_eq!(
        params(&darwin)[8..],
        ["stack[call+0,entry+0;4]", "stack[call+4,entry+4;1]"]
    );
    assert_eq!(darwin.stack_arg_bytes, Some(8));
    let standard = assign(&AAPCS64, &fixed(&kinds, &[]));
    assert_eq!(
        params(&standard)[8..],
        ["stack[call+0,entry+0;8]", "stack[call+8,entry+8;8]"]
    );
    assert_eq!(standard.stack_arg_bytes, Some(16));

    // A 32-byte struct result goes through x8, which is not an argument
    // register: the first argument is still x0.
    let large = aggregate(32, 8, Composition::Integers);
    let assignment = assign(&AAPCS64, &fixed(&[I32, large], &[large]));
    assert_eq!(params(&assignment), ["x0", "&x1"]);
    assert_eq!(result(&assignment), "mem[x8]->-");

    // struct { float x, y, z, w; } is a homogeneous aggregate: v0-v3, both
    // as an argument and as a result. A double after it takes v4.
    let hfa = aggregate(
        16,
        4,
        Composition::HomogeneousFloat {
            count: 4,
            member_bytes: 4,
        },
    );
    let assignment = assign(&AAPCS64, &fixed(&[hfa, F64, I32], &[hfa]));
    assert_eq!(params(&assignment), ["v0:v1:v2:v3", "v4", "x0"]);
    assert_eq!(result(&assignment), "v0:v1:v2:v3");

    // An __int128 after one int starts at the next even register (C.10).
    let assignment = assign(&AAPCS64, &fixed(&[I32, I128, I32], &[I128]));
    assert_eq!(params(&assignment), ["x0", "x2:x3", "x4"]);
    assert_eq!(result(&assignment), "x0:x1");

    // Variadic calls. Standard: unnamed arguments use registers like named
    // ones. Apple: every unnamed argument is on the stack in an 8-byte slot.
    // Windows: floating-point values of a variadic function use x registers.
    let shape = CallShape {
        params: &[PTR64, I32, F64],
        results: &[I32],
        variadic_from: Some(1),
    };
    assert_eq!(params(&assign(&AAPCS64, &shape)), ["x0", "x1", "v0"]);
    assert_eq!(
        params(&assign(&AAPCS64_DARWIN, &shape)),
        ["x0", "stack[call+0,entry+0;8]", "stack[call+8,entry+8;8]"]
    );
    assert_eq!(
        params(&assign(&AAPCS64_WINDOWS, &shape)),
        ["x0", "x1", "x2"]
    );
}

#[test]
fn i386_conventions_assign_stack_offsets_and_callee_cleanup() {
    // BOOL __stdcall ReadFile(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED):
    // five 4-byte slots above the return address, `ret 20`, `_ReadFile@20`.
    let assignment = assign(&I386_STDCALL, &fixed(&[PTR32; 5], &[I32]));
    assert_eq!(
        params(&assignment),
        [
            "stack[call+0,entry+4;4]",
            "stack[call+4,entry+8;4]",
            "stack[call+8,entry+12;4]",
            "stack[call+12,entry+16;4]",
            "stack[call+16,entry+20;4]"
        ]
    );
    assert_eq!(result(&assignment), "eax");
    assert_eq!(assignment.stack_arg_bytes, Some(20));
    assert_eq!(assignment.callee_pop_bytes, Some(20));
    assert_eq!(assignment.decoration_bytes, Some(20));

    // f(int, long long, double, char): 4 + 8 + 8 + 4 bytes; a 64-bit result
    // is edx:eax (low half in eax).
    let kinds = [I32, I64, F64, ParamKind::Integer { bytes: 1 }];
    let stdcall = assign(&I386_STDCALL, &fixed(&kinds, &[I64]));
    assert_eq!(
        params(&stdcall),
        [
            "stack[call+0,entry+4;4]",
            "stack[call+4,entry+8;8]",
            "stack[call+12,entry+16;8]",
            "stack[call+20,entry+24;4]"
        ]
    );
    assert_eq!(result(&stdcall), "eax:edx");
    assert_eq!(stdcall.callee_pop_bytes, Some(24));

    // cdecl: same layout, caller cleans; a double result is in st0.
    let cdecl = assign(&I386_CDECL, &fixed(&kinds, &[F64]));
    assert_eq!(params(&cdecl), params(&stdcall));
    assert_eq!(cdecl.callee_pop_bytes, Some(0));
    assert_eq!(result(&cdecl), "st0");

    // fastcall: the first two arguments of at most 32 bits go in ecx and
    // edx; `@f@12` counts them.
    let assignment = assign(&I386_FASTCALL, &fixed(&[I32, PTR32, I32], &[I32]));
    assert_eq!(
        params(&assignment),
        ["ecx", "edx", "stack[call+0,entry+4;4]"]
    );
    assert_eq!(assignment.callee_pop_bytes, Some(4));
    assert_eq!(assignment.decoration_bytes, Some(12));
    assert_eq!(assignment.status, AssignStatus::Complete);
    // Floating-point arguments neither use nor consume a register under any
    // compiler: f(double, int, int) has the ints in ecx and edx.
    let assignment = assign(&I386_FASTCALL, &fixed(&[F64, I32, I32], &[]));
    assert_eq!(
        params(&assignment),
        ["stack[call+0,entry+4;8]", "ecx", "edx"]
    );
    assert_eq!(assignment.status, AssignStatus::Complete);

    // thiscall: `this` in ecx, the rest on the stack, callee cleans.
    let assignment = assign(&I386_THISCALL, &fixed(&[PTR32, I32, I32], &[]));
    assert_eq!(
        params(&assignment),
        ["ecx", "stack[call+0,entry+4;4]", "stack[call+4,entry+8;4]"]
    );
    assert_eq!(assignment.callee_pop_bytes, Some(8));

    // A variadic function cannot be stdcall: compilers use cdecl.
    let shape = CallShape {
        params: &[PTR32, I32],
        results: &[I32],
        variadic_from: Some(1),
    };
    let assignment = assign(&I386_STDCALL, &shape);
    assert_eq!(assignment.abi, AbiId::I386Cdecl);
    assert_eq!(assignment.callee_pop_bytes, Some(0));
    assert_eq!(assignment.decoration_bytes, None);
    assert_eq!(
        params(&assignment),
        ["stack[call+0,entry+4;4]", "stack[call+4,entry+8;4]"]
    );
}

#[test]
fn aapcs32_aligns_doublewords_and_backfills_vfp_registers() {
    // f(int, long long, int): the 64-bit value skips r1 to start at r2.
    let assignment = assign(&AAPCS32, &fixed(&[I32, I64, I32], &[I64]));
    assert_eq!(
        params(&assignment),
        ["r0", "r2:r3", "stack[call+0,entry+0;4]"]
    );
    assert_eq!(result(&assignment), "r0:r1");

    // f(int, int, int, long long): r3 is skipped, not split.
    let assignment = assign(&AAPCS32, &fixed(&[I32, I32, I32, I64], &[]));
    assert_eq!(
        params(&assignment),
        ["r0", "r1", "r2", "stack[call+0,entry+0;8]"]
    );

    // Base variant: a double is two core registers.
    let assignment = assign(&AAPCS32, &fixed(&[F64, F32], &[F64]));
    assert_eq!(params(&assignment), ["r0:r1", "r2"]);
    assert_eq!(result(&assignment), "r0:r1");

    // VFP variant: f(float, double, float) -> s0, d1, and the second float
    // back-fills s1. Integers use core registers independently.
    let assignment = assign(&AAPCS32_VFP, &fixed(&[F32, F64, F32, I32], &[F64]));
    assert_eq!(params(&assignment), ["s0", "d1", "s1", "r0"]);
    assert_eq!(result(&assignment), "d0");

    // A variadic function uses the base rules even under the VFP variant.
    let shape = CallShape {
        params: &[PTR32, F64],
        results: &[I32],
        variadic_from: Some(1),
    };
    assert_eq!(params(&assign(&AAPCS32_VFP, &shape)), ["r0", "r2:r3"]);

    // A 12-byte struct after two ints is split: r2, r3 and 4 bytes of stack.
    let twelve = aggregate(12, 4, Composition::Integers);
    let assignment = assign(&AAPCS32, &fixed(&[I32, I32, twelve], &[]));
    assert_eq!(
        params(&assignment),
        ["r0", "r1", "r2:r3+stack[call+0,entry+0;4]"]
    );

    // A struct result larger than a word is written through a pointer passed
    // in r0 (rule A.4). AAPCS32 does not make the callee return that pointer.
    let assignment = assign(&AAPCS32, &fixed(&[I32], &[twelve]));
    assert_eq!(params(&assignment), ["r1"]);
    assert_eq!(result(&assignment), "mem[r0]->-");
}

#[test]
fn go_internal_assigns_register_sequences_then_the_stack() {
    // Ten ints on amd64: nine registers, the tenth at 0(SP) for the caller
    // and 8(SP) at entry. Results restart the sequences.
    let assignment = assign(&GO_INTERNAL_AMD64, &fixed(&[I64; 10], &[I64, F64, I64]));
    assert_eq!(
        params(&assignment),
        [
            "rax",
            "rbx",
            "rcx",
            "rdi",
            "rsi",
            "r8",
            "r9",
            "r10",
            "r11",
            "stack[call+0,entry+8;8]"
        ]
    );
    assert_eq!(result(&assignment), "rax, xmm0, rbx");
    assert_eq!(assignment.stack_arg_bytes, Some(8));

    let assignment = assign(&GO_INTERNAL_AMD64, &fixed(&[F64, I64, F32], &[]));
    assert_eq!(params(&assignment), ["xmm0", "rax", "xmm1"]);

    // arm64: sixteen integer registers; the seventeenth is above the slot
    // the caller leaves for the callee's link register.
    let assignment = assign(&GO_INTERNAL_ARM64, &fixed(&[I64; 17], &[I64]));
    assert_eq!(params(&assignment)[15], "x15");
    assert_eq!(params(&assignment)[16], "stack[call+8,entry+8;8]");
    assert_eq!(result(&assignment), "x0");

    // Go has no C-style variadic calls.
    let shape = CallShape {
        params: &[I64],
        results: &[],
        variadic_from: Some(1),
    };
    assert!(matches!(
        assign(&GO_INTERNAL_AMD64, &shape).status,
        AssignStatus::Unsupported(_)
    ));
}

#[test]
fn assignment_rejects_malformed_and_oversized_requests() {
    let many = vec![I32; MAX_PARAMS + 1];
    let assignment = assign(&SYSV_AMD64, &fixed(&many, &[]));
    assert!(matches!(assignment.status, AssignStatus::Unsupported(_)));
    assert_eq!(assignment.params.len(), MAX_PARAMS);

    let shape = CallShape {
        params: &[I32],
        results: &[],
        variadic_from: Some(5),
    };
    assert!(matches!(
        assign(&SYSV_AMD64, &shape).status,
        AssignStatus::Unsupported(_)
    ));
    assert!(matches!(
        assign(&MICROSOFT_X64, &fixed(&[], &[I32, I32])).status,
        AssignStatus::Unsupported(_)
    ));

    // A caller-built model that is not one of the published tables is
    // refused: the rules index the register tables.
    let mut custom = SYSV_AMD64;
    custom.int_args = &[];
    assert!(matches!(
        assign(&custom, &fixed(&[I32], &[I32])).status,
        AssignStatus::Unsupported(_)
    ));

    // Every model accepts the largest allowed list and odd sizes without
    // panicking, and reports unknowns as partial.
    let odd = [
        ParamKind::Integer { bytes: 0 },
        ParamKind::Integer { bytes: 200 },
        ParamKind::Float { bytes: 3 },
        ParamKind::Unknown,
        aggregate(0, 0, Composition::Unknown),
        aggregate(u32::MAX, 255, Composition::Integers),
        aggregate(
            7,
            1,
            Composition::HomogeneousFloat {
                count: 200,
                member_bytes: 3,
            },
        ),
        aggregate(
            800,
            8,
            Composition::HomogeneousFloat {
                count: 4,
                member_bytes: 200,
            },
        ),
    ];
    for id in AbiId::ALL {
        let assignment = assign(id.model(), &fixed(&odd, &[ParamKind::Unknown]));
        assert_eq!(assignment.params.len(), odd.len(), "{}", id.name());
        assert_ne!(assignment.status, AssignStatus::Complete, "{}", id.name());
        let full = vec![I64; MAX_PARAMS];
        let assignment = assign(id.model(), &fixed(&full, &[I64]));
        assert_eq!(assignment.params.len(), MAX_PARAMS, "{}", id.name());
    }
}

// ---------------------------------------------------------------------------
// Corner cases checked against compiler output
// ---------------------------------------------------------------------------
//
// The expectations below were first derived from the ABI documents and then
// compared with what clang 18.1 emits for small C functions on the named
// target (`clang --target=<triple> -O1 -S`); each comment gives the triple and
// the observed code shape.

#[test]
fn i386_hidden_result_pointer_follows_the_declared_convention() {
    // struct S12 { int a, b, c; };
    let s12 = aggregate(12, 4, Composition::Integers);

    // struct S12 __stdcall st12(int x, int y): i686-pc-windows-msvc emits
    // `_st12@8` reading the result pointer at [esp+4], x at [esp+8], y at
    // [esp+12], and returns with `ret 12`. The decoration counts the two
    // parameters only; the callee also pops the hidden pointer.
    let stdcall = assign(&I386_STDCALL, &fixed(&[I32, I32], &[s12]));
    assert_eq!(result(&stdcall), "mem[stack[call+0,entry+4;4]]->eax");
    assert_eq!(
        params(&stdcall),
        ["stack[call+4,entry+8;4]", "stack[call+8,entry+12;4]"]
    );
    assert_eq!(stdcall.callee_pop_bytes, Some(12));
    assert_eq!(stdcall.decoration_bytes, Some(8));
    assert_eq!(stdcall.status, AssignStatus::Complete);

    // struct S12 __fastcall fc12(int x, int y): `@fc12@8`; the result pointer
    // arrives in ecx, x in edx, y at [esp+4]; `ret 4`.
    let fastcall = assign(&I386_FASTCALL, &fixed(&[I32, I32], &[s12]));
    assert_eq!(result(&fastcall), "mem[ecx]->eax");
    assert_eq!(params(&fastcall), ["edx", "stack[call+0,entry+4;4]"]);
    assert_eq!(fastcall.callee_pop_bytes, Some(4));
    assert_eq!(fastcall.decoration_bytes, Some(8));

    // struct S12 __thiscall tc12(void *self, int x, int y): `this` stays in
    // ecx, the result pointer is the first stack slot, `ret 12`.
    let thiscall = assign(&I386_THISCALL, &fixed(&[PTR32, I32, I32], &[s12]));
    assert_eq!(result(&thiscall), "mem[stack[call+0,entry+4;4]]->eax");
    assert_eq!(
        params(&thiscall),
        ["ecx", "stack[call+4,entry+8;4]", "stack[call+8,entry+12;4]"]
    );
    assert_eq!(thiscall.callee_pop_bytes, Some(12));

    // A 3-byte struct is returned through memory (`_st3@4`, `ret 8`); a
    // 4-byte one in eax (`_st4@4`, `ret 4`); an 8-byte one in edx:eax.
    let st3 = assign(
        &I386_STDCALL,
        &fixed(&[I32], &[aggregate(3, 1, Composition::Integers)]),
    );
    assert_eq!(result(&st3), "mem[stack[call+0,entry+4;4]]->eax");
    assert_eq!(
        (st3.callee_pop_bytes, st3.decoration_bytes),
        (Some(8), Some(4))
    );
    let st4 = assign(
        &I386_STDCALL,
        &fixed(&[I32], &[aggregate(4, 4, Composition::Integers)]),
    );
    assert_eq!(result(&st4), "eax");
    assert_eq!(
        (st4.callee_pop_bytes, st4.decoration_bytes),
        (Some(4), Some(4))
    );
    let st8 = assign(
        &I386_STDCALL,
        &fixed(&[I32], &[aggregate(8, 4, Composition::Integers)]),
    );
    assert_eq!(result(&st8), "eax:edx");

    // Compilers disagree once a 64-bit integer or an aggregate comes before
    // the register candidates.
    //
    // int __fastcall fc_ll(long long a, int b, int c, int d), `@fc_ll@20`:
    // i686-pc-windows-msvc reads b from ecx, c from edx, d at [esp+12] and
    // returns with `ret 12`; gcc 13 and MinGW gcc 16 (-m32) read b, c, d at
    // [esp+12], [esp+16], [esp+20] and return with `ret 20`.
    //
    // int __fastcall fc_small(struct S4 s, int x, int y), `@fc_small@12`:
    // the MSVC target has s at [esp+4], x in ecx, y in edx, `ret 4`; gcc has
    // s at [esp+4], x in edx, y at [esp+8], `ret 8`.
    //
    // The 64-bit or aggregate argument itself is at [esp+4] for both. What
    // follows is the Microsoft placement, reported as uncertain, and the
    // callee-pop size is not claimed. The decoration is the same for both.
    let assignment = assign(&I386_FASTCALL, &fixed(&[I64, I32, I32, I32], &[]));
    assert_eq!(
        params(&assignment),
        [
            "stack[call+0,entry+4;8]",
            "ecx (uncertain)",
            "edx (uncertain)",
            "stack[call+8,entry+12;4] (uncertain)"
        ]
    );
    assert_eq!(assignment.callee_pop_bytes, None);
    assert_eq!(assignment.decoration_bytes, Some(20));
    assert_eq!(assignment.status, AssignStatus::Partial);
    let small = aggregate(4, 4, Composition::Integers);
    let assignment = assign(&I386_FASTCALL, &fixed(&[small, I32, I32], &[I32]));
    assert_eq!(
        params(&assignment),
        [
            "stack[call+0,entry+4;4]",
            "ecx (uncertain)",
            "edx (uncertain)"
        ]
    );
    assert_eq!(assignment.decoration_bytes, Some(12));
    assert_eq!(assignment.callee_pop_bytes, None);
    assert_eq!(assignment.status, AssignStatus::Partial);
    // Once both registers are taken there is nothing left to disagree about.
    let assignment = assign(&I386_FASTCALL, &fixed(&[I32, I32, I64, small], &[]));
    assert_eq!(
        params(&assignment),
        [
            "ecx",
            "edx",
            "stack[call+0,entry+4;8]",
            "stack[call+8,entry+12;4]"
        ]
    );
    assert_eq!(assignment.callee_pop_bytes, Some(12));
    assert_eq!(assignment.decoration_bytes, Some(20));
    assert_eq!(assignment.status, AssignStatus::Complete);
    // Nor when no register candidate follows. Both compilers emit the same
    // code for int __fastcall f_i_ll(int a, long long b) (`@f_i_ll@12`: a in
    // ecx, b at [esp+4], `ret 8`) and for int __fastcall f_ll_d_s(long long,
    // double, struct S12, float) (`@f_ll_d_s@32`: all on the stack, `ret 32`).
    let assignment = assign(&I386_FASTCALL, &fixed(&[I32, I64], &[I32]));
    assert_eq!(params(&assignment), ["ecx", "stack[call+0,entry+4;8]"]);
    assert_eq!(
        (assignment.callee_pop_bytes, assignment.decoration_bytes),
        (Some(8), Some(12))
    );
    assert_eq!(assignment.status, AssignStatus::Complete);
    let s12 = aggregate(12, 4, Composition::Integers);
    let assignment = assign(&I386_FASTCALL, &fixed(&[I64, F64, s12, F32], &[I32]));
    assert_eq!(
        params(&assignment),
        [
            "stack[call+0,entry+4;8]",
            "stack[call+8,entry+12;8]",
            "stack[call+16,entry+20;12]",
            "stack[call+28,entry+32;4]"
        ]
    );
    assert_eq!(
        (assignment.callee_pop_bytes, assignment.decoration_bytes),
        (Some(32), Some(32))
    );
    assert_eq!(assignment.status, AssignStatus::Complete);

    // `@N` exists only for stdcall and fastcall names.
    let cdecl = assign(&I386_CDECL, &fixed(&[I32, I32], &[I32]));
    assert_eq!(cdecl.decoration_bytes, None);
    let thiscall = assign(&I386_THISCALL, &fixed(&[PTR32, I32], &[I32]));
    assert_eq!(thiscall.decoration_bytes, None);
}

#[test]
fn aapcs64_small_aggregates_take_whole_doublewords_on_the_stack() {
    // int f(int a0, ..., int a7, struct S12 s, int after): on both
    // arm64-apple-macos and aarch64-linux-gnu clang reads s.c at [sp+8] and
    // `after` at [sp+16]: the 12-byte struct occupies two doublewords even
    // under the natural-size packing Apple uses for scalars.
    let s12 = aggregate(12, 4, Composition::Integers);
    let mut kinds = vec![I32; 8];
    kinds.extend([s12, I32]);
    let darwin = assign(&AAPCS64_DARWIN, &fixed(&kinds, &[I32]));
    assert_eq!(
        params(&darwin)[8..],
        ["stack[call+0,entry+0;16]", "stack[call+16,entry+16;4]"]
    );
    assert_eq!(darwin.stack_arg_bytes, Some(24));
    let standard = assign(&AAPCS64, &fixed(&kinds, &[I32]));
    assert_eq!(
        params(&standard)[8..],
        ["stack[call+0,entry+0;16]", "stack[call+16,entry+16;8]"]
    );

    // float f(double d0, ..., double d7, struct { float a, b, c; } s, float
    // after): a homogeneous aggregate keeps its 12 bytes on Apple (`after` at
    // [sp+12]) and is padded to 16 under the standard PCS (`after` at
    // [sp+16]).
    let f3 = aggregate(
        12,
        4,
        Composition::HomogeneousFloat {
            count: 3,
            member_bytes: 4,
        },
    );
    let mut kinds = vec![F64; 8];
    kinds.extend([f3, F32]);
    let darwin = assign(&AAPCS64_DARWIN, &fixed(&kinds, &[F32]));
    assert_eq!(
        params(&darwin)[8..],
        ["stack[call+0,entry+0;12]", "stack[call+12,entry+12;4]"]
    );
    let standard = assign(&AAPCS64, &fixed(&kinds, &[F32]));
    assert_eq!(
        params(&standard)[8..],
        ["stack[call+0,entry+0;16]", "stack[call+16,entry+16;8]"]
    );

    // double f(double d0, ..., double d5, struct F3 s, double after): three
    // members do not fit in v6, v7, so the aggregate goes to the stack and no
    // later floating-point argument may use a vector register (C.3): `after`
    // is at [sp+16] on both targets.
    let mut kinds = vec![F64; 6];
    kinds.extend([f3, F64]);
    for model in [&AAPCS64, &AAPCS64_DARWIN] {
        let assignment = assign(model, &fixed(&kinds, &[F64]));
        assert_eq!(
            params(&assignment)[7],
            "stack[call+16,entry+16;8]",
            "{}",
            model.name
        );
    }

    // long long f(long long a0, ..., a6, struct { long long a, b; } s, long
    // long after): only x7 is left, the struct is not split, and `after`
    // follows it on the stack at [sp+16] (C.13 sets NGRN to 8).
    let s16 = aggregate(16, 8, Composition::Integers);
    let mut kinds = vec![I64; 7];
    kinds.extend([s16, I64]);
    for model in [&AAPCS64, &AAPCS64_DARWIN] {
        let assignment = assign(model, &fixed(&kinds, &[I64]));
        assert_eq!(
            params(&assignment)[7..],
            ["stack[call+0,entry+0;16]", "stack[call+16,entry+16;8]"],
            "{}",
            model.name
        );
    }
}

#[test]
fn aapcs64_does_not_guess_for_aggregates_that_may_be_homogeneous() {
    // struct { long double a, b, c; } is 48 bytes and a homogeneous aggregate
    // of three quad-precision members: aarch64-linux-gnu passes it in v0-v2
    // (clang returns member c with `mov v0.16b, v2.16b`). ParamKind cannot
    // describe it, so a caller gives the size with unknown composition. That
    // must not be reported as "by reference in x0".
    let unknown48 = aggregate(48, 16, Composition::Unknown);
    let assignment = assign(&AAPCS64, &fixed(&[unknown48, I32], &[unknown48]));
    assert_eq!(params(&assignment), ["? (uncertain)", "x0 (uncertain)"]);
    assert_eq!(result(&assignment), "?");
    assert_eq!(assignment.status, AssignStatus::Partial);
    // Four 16-byte members are the largest homogeneous aggregate.
    let unknown64 = aggregate(64, 16, Composition::Unknown);
    let assignment = assign(&AAPCS64, &fixed(&[unknown64], &[unknown64]));
    assert_eq!(params(&assignment), ["? (uncertain)"]);
    assert_eq!(result(&assignment), "?");
    // Above that it can only be passed by reference and returned through x8.
    let unknown72 = aggregate(72, 8, Composition::Unknown);
    let assignment = assign(&AAPCS64, &fixed(&[unknown72, I32], &[unknown72]));
    assert_eq!(params(&assignment), ["&x0", "x1"]);
    assert_eq!(result(&assignment), "mem[x8]->-");
    assert_eq!(assignment.status, AssignStatus::Complete);
}

#[test]
fn windows_arm64_variadic_split_is_not_claimed() {
    // int callee(int a0, ...) called with six long longs, then a 16-byte
    // struct, then a long long. Six unnamed integers fill x1-x6 and only x7
    // is left. "Overview of ARM64 ABI conventions" on Microsoft Learn loads
    // the first 64 bytes of an imaginary stack into x0-x7, which splits the
    // struct between x7 and the stack; clang 18.1 (aarch64-pc-windows-msvc)
    // stores both halves at [sp], [sp+8] and the last argument at [sp+16].
    let s16 = aggregate(16, 8, Composition::Integers);
    let mut kinds = vec![I32];
    kinds.extend([I64; 6]);
    kinds.extend([s16, I64]);
    let shape = CallShape {
        params: &kinds,
        results: &[I32],
        variadic_from: Some(1),
    };
    let assignment = assign(&AAPCS64_WINDOWS, &shape);
    assert_eq!(params(&assignment)[6], "x6");
    assert_eq!(params(&assignment)[7], "? (uncertain)");
    assert!(params(&assignment)[8].starts_with("stack["));
    assert!(params(&assignment)[8].ends_with("(uncertain)"));
    assert_eq!(assignment.stack_arg_bytes, None);
    assert_eq!(assignment.status, AssignStatus::Partial);

    // With x6 and x7 both free there is nothing to disagree about: clang
    // passes the struct in x6:x7 and the last argument at [sp].
    let mut kinds = vec![I32];
    kinds.extend([I64; 5]);
    kinds.extend([s16, I64]);
    let shape = CallShape {
        params: &kinds,
        results: &[I32],
        variadic_from: Some(1),
    };
    let assignment = assign(&AAPCS64_WINDOWS, &shape);
    assert_eq!(
        params(&assignment)[6..],
        ["x6:x7", "stack[call+0,entry+0;8]"]
    );
    assert_eq!(assignment.status, AssignStatus::Complete);

    // The same seven-register call under the standard PCS is not a split
    // candidate at all: the struct goes to the stack whole.
    let mut kinds = vec![I32];
    kinds.extend([I64; 6]);
    kinds.extend([s16, I64]);
    let shape = CallShape {
        params: &kinds,
        results: &[I32],
        variadic_from: Some(1),
    };
    let assignment = assign(&AAPCS64, &shape);
    assert_eq!(
        params(&assignment)[7..],
        ["stack[call+0,entry+0;16]", "stack[call+16,entry+16;8]"]
    );

    // int callee(int, ...) called with (double d, 7LL, double d): clang moves
    // d to x1 and x3 and 7 to x2; no vector register is used.
    let shape = CallShape {
        params: &[I32, F64, I64, F64],
        results: &[I32],
        variadic_from: Some(1),
    };
    assert_eq!(
        params(&assign(&AAPCS64_WINDOWS, &shape)),
        ["x0", "x1", "x2", "x3"]
    );
}

#[test]
fn aapcs32_layouts_match_compiled_code() {
    // struct S24 ret(int x) on arm-linux-gnueabihf: clang keeps the result
    // address in r5 across two calls and returns with r0 holding the second
    // call's result. The callee does not hand the address back.
    let s24 = aggregate(24, 8, Composition::Integers);
    for model in [&AAPCS32, &AAPCS32_VFP] {
        let assignment = assign(model, &fixed(&[I32], &[s24]));
        assert_eq!(result(&assignment), "mem[r0]->-", "{}", model.name);
        assert_eq!(params(&assignment), ["r1"], "{}", model.name);
    }

    // int split(int a, int b, struct S12 s, int after): s.c at [sp], `after`
    // at [sp+4].
    let s12 = aggregate(12, 4, Composition::Integers);
    let assignment = assign(&AAPCS32, &fixed(&[I32, I32, s12, I32], &[I32]));
    assert_eq!(
        params(&assignment),
        [
            "r0",
            "r1",
            "r2:r3+stack[call+0,entry+0;4]",
            "stack[call+4,entry+4;4]"
        ]
    );

    // int f(int a, int b, int c, long long d, struct S12 s): d at [sp], the
    // struct at [sp+8]; it is not split because the stack is already in use.
    let assignment = assign(&AAPCS32, &fixed(&[I32, I32, I32, I64, s12], &[I32]));
    assert_eq!(
        params(&assignment)[3..],
        ["stack[call+0,entry+0;8]", "stack[call+8,entry+8;12]"]
    );

    // double vfp(float f0, double d1, float f2, struct { double a, b; } h,
    // int i) on arm-linux-gnueabihf: f2 back-fills s1, h is d2:d3, i is r0.
    let d2 = aggregate(
        16,
        8,
        Composition::HomogeneousFloat {
            count: 2,
            member_bytes: 8,
        },
    );
    let assignment = assign(&AAPCS32_VFP, &fixed(&[F32, F64, F32, d2, I32], &[F64]));
    assert_eq!(params(&assignment), ["s0", "d1", "s1", "d2:d3", "r0"]);

    // double f(double a0, ..., double a6, float f7, double tostack, float
    // after): f7 takes s14, the double finds no free d register and goes to
    // [sp]; after that no back-filling: `after` is at [sp+8], not in s15.
    let mut kinds = vec![F64; 7];
    kinds.extend([F32, F64, F32]);
    let assignment = assign(&AAPCS32_VFP, &fixed(&kinds, &[F64]));
    assert_eq!(
        params(&assignment)[7..],
        ["s14", "stack[call+0,entry+0;8]", "stack[call+8,entry+8;4]"]
    );

    // Windows on Arm always uses the VFP variant; an ELF image says which
    // variant it uses in e_flags (EF_ARM_ABI_FLOAT_HARD = 0x400,
    // EF_ARM_ABI_FLOAT_SOFT = 0x200; 0x05000000 is EF_ARM_EABI_VER5).
    assert_eq!(AbiId::default_for("pe", "arm"), Some(AbiId::Aapcs32Vfp));
    assert_eq!(AbiId::default_for("elf", "arm"), Some(AbiId::Aapcs32));
    assert_eq!(AbiId::aapcs32_for_elf_flags(0x0500_0400), AbiId::Aapcs32Vfp);
    assert_eq!(AbiId::aapcs32_for_elf_flags(0x0500_0200), AbiId::Aapcs32);
    assert_eq!(AbiId::aapcs32_for_elf_flags(0), AbiId::Aapcs32);
    // No table has an ILP32 AArch64 data model.
    assert_eq!(AbiId::default_for("elf", "aarch64_ilp32"), None);
}

#[test]
fn assignment_is_total_and_consistent_on_generated_shapes() {
    // Deterministic pseudo-random shapes: no panic (the debug build checks
    // overflow), one location per parameter, a `Complete` status only when
    // every location is determined, and no two stack slots overlapping.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let compositions = [
        Composition::Unknown,
        Composition::Integers,
        Composition::HomogeneousFloat {
            count: 2,
            member_bytes: 8,
        },
        Composition::HomogeneousFloat {
            count: 3,
            member_bytes: 4,
        },
        Composition::Mixed {
            sse_eightbytes: [true, false],
        },
    ];
    let pick = |roll: u64| -> ParamKind {
        match roll % 9 {
            0 => ParamKind::Integer {
                bytes: ((roll >> 8) % 18) as u8,
            },
            1 => I32,
            2 => I64,
            3 => F32,
            4 => F64,
            5 => ParamKind::LongDouble,
            6 => ParamKind::Unknown,
            7 => ParamKind::Aggregate(Aggregate {
                bytes: ((roll >> 8) & 1 == 0).then_some(((roll >> 16) % 80) as u32),
                align: [0u8, 1, 4, 8, 16][((roll >> 32) % 5) as usize],
                composition: compositions[((roll >> 40) % 5) as usize],
            }),
            _ => ParamKind::Float {
                bytes: [4u8, 8, 16, 3][((roll >> 8) % 4) as usize],
            },
        }
    };
    for round in 0..4000 {
        let count = (next() % 14) as usize;
        let kinds: Vec<ParamKind> = (0..count).map(|_| pick(next())).collect();
        let results: Vec<ParamKind> = (0..(next() % 2)).map(|_| pick(next())).collect();
        let variadic_from = (next() % 3 == 0).then(|| (next() as usize) % (count + 1));
        let shape = CallShape {
            params: &kinds,
            results: &results,
            variadic_from,
        };
        for id in AbiId::ALL {
            let assignment = assign(id.model(), &shape);
            assert_eq!(
                assignment.params.len(),
                count,
                "{} round {round}",
                id.name()
            );
            if assignment.status == AssignStatus::Complete {
                assert!(
                    assignment.params.iter().all(|param| param.certain
                        && param.place != Place::Unknown
                        && param.passing != Passing::DirectOrReference),
                    "{} round {round}: {kinds:?}",
                    id.name()
                );
                assert!(
                    !assignment.results.contains(&RetLoc::Unknown),
                    "{} round {round}",
                    id.name()
                );
                assert!(assignment.stack_arg_bytes.is_some());
            }
            let mut slots: Vec<(i64, i64)> = assignment
                .params
                .iter()
                .filter_map(|param| param.place.stack())
                .map(|slot| {
                    let start = i64::from(slot.entry_sp_offset);
                    (start, start + i64::from(slot.bytes))
                })
                .collect();
            slots.sort_unstable();
            assert!(
                slots.windows(2).all(|pair| pair[0].1 <= pair[1].0),
                "{} round {round}: {kinds:?} -> {slots:?}",
                id.name()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Prototype database: type shapes
// ---------------------------------------------------------------------------

/// Structural description of a type under a data model, independent of
/// typedef names: `u32`, `i64`, `c8` (plain char), `f64`, `*T`, `*const T`,
/// `handle`, `S` / `U` (struct / union by value), `enum`, `fn`, `va_list`.
fn shape(ty: TypeRef, model: DataModel) -> String {
    fn go(ty: TypeRef, model: DataModel, depth: usize) -> String {
        if depth > 8 {
            return "...".to_owned();
        }
        match ty.resolved().kind() {
            TypeKind::Void => "void".to_owned(),
            TypeKind::Bool => "bool".to_owned(),
            TypeKind::Int(kind) => {
                let prefix = match kind.signedness() {
                    Signedness::Signed => 'i',
                    Signedness::Unsigned => 'u',
                    Signedness::Plain => 'c',
                };
                format!("{prefix}{}", u32::from(kind.bytes(model)) * 8)
            }
            TypeKind::Float(FloatKind::Float) => "f32".to_owned(),
            TypeKind::Float(FloatKind::Double) => "f64".to_owned(),
            TypeKind::Float(FloatKind::LongDouble) => "long double".to_owned(),
            TypeKind::Float(FloatKind::Float128) => "f128".to_owned(),
            TypeKind::Pointer {
                pointee,
                const_pointee,
            } => format!(
                "*{}{}",
                if const_pointee { "const " } else { "" },
                go(pointee, model, depth + 1)
            ),
            TypeKind::Handle => "handle".to_owned(),
            TypeKind::Struct(_) => "S".to_owned(),
            TypeKind::Union(_) => "U".to_owned(),
            TypeKind::Enum(_) => "enum".to_owned(),
            TypeKind::Function(_) => "fn".to_owned(),
            TypeKind::Array { .. } => "[]".to_owned(),
            TypeKind::VaList => "va_list".to_owned(),
            TypeKind::Typedef { .. } => "typedef?".to_owned(),
            TypeKind::Unsupported(what) => format!("unsupported({what})"),
        }
    }
    go(ty, model, 0)
}

struct Expected {
    family: Family,
    symbol: &'static str,
    convention: DeclaredConvention,
    ret: &'static str,
    params: &'static [&'static str],
    variadic: bool,
    noreturn: NoReturn,
}

const fn win(
    symbol: &'static str,
    convention: DeclaredConvention,
    ret: &'static str,
    params: &'static [&'static str],
) -> Expected {
    Expected {
        family: Family::Windows,
        symbol,
        convention,
        ret,
        params,
        variadic: false,
        noreturn: NoReturn::Returns,
    }
}

const fn posix(
    symbol: &'static str,
    ret: &'static str,
    params: &'static [&'static str],
) -> Expected {
    Expected {
        family: Family::Posix,
        symbol,
        convention: DeclaredConvention::C,
        ret,
        params,
        variadic: false,
        noreturn: NoReturn::Returns,
    }
}

const fn variadic(mut expected: Expected) -> Expected {
    expected.variadic = true;
    expected
}

const fn never_returns(mut expected: Expected) -> Expected {
    expected.noreturn = NoReturn::Never;
    expected
}

const fn conditional(mut expected: Expected) -> Expected {
    expected.noreturn = NoReturn::Conditional;
    expected
}

const WINAPI: DeclaredConvention = DeclaredConvention::Stdcall;
const CDECL: DeclaredConvention = DeclaredConvention::C;

// Windows data types (Microsoft Learn, "Windows Data Types") under LLP64:
// BOOL, INT, LONG, HRESULT, NTSTATUS, LSTATUS = i32; DWORD, UINT, ULONG,
// ACCESS_MASK, REGSAM = u32; WORD = u16; BYTE = u8; SIZE_T, ULONG_PTR,
// UINT_PTR, WPARAM, SOCKET, HCRYPTPROV = u64; LONG_PTR, LPARAM, LRESULT =
// i64; ULONGLONG = u64; WCHAR = u16; CHAR = plain char; HANDLE, HWND, HKEY,
// HDC, HMENU, HINSTANCE, HMODULE, HGDIOBJ = opaque handles.
const WINDOWS_LLP64: &[Expected] = &[
    win(
        "CreateFileW",
        WINAPI,
        "handle",
        &["*const u16", "u32", "u32", "*S", "u32", "u32", "handle"],
    ),
    win(
        "CreateFileA",
        WINAPI,
        "handle",
        &["*const c8", "u32", "u32", "*S", "u32", "u32", "handle"],
    ),
    win(
        "ReadFile",
        WINAPI,
        "i32",
        &["handle", "*void", "u32", "*u32", "*S"],
    ),
    win(
        "WriteFile",
        WINAPI,
        "i32",
        &["handle", "*const void", "u32", "*u32", "*S"],
    ),
    win("CloseHandle", WINAPI, "i32", &["handle"]),
    win(
        "VirtualAlloc",
        WINAPI,
        "*void",
        &["*void", "u64", "u32", "u32"],
    ),
    win(
        "VirtualProtect",
        WINAPI,
        "i32",
        &["*void", "u64", "u32", "*u32"],
    ),
    win("VirtualFree", WINAPI, "i32", &["*void", "u64", "u32"]),
    win("GetLastError", WINAPI, "u32", &[]),
    never_returns(win("ExitProcess", WINAPI, "void", &["u32"])),
    win("TerminateProcess", WINAPI, "i32", &["handle", "u32"]),
    win("GetModuleHandleW", WINAPI, "handle", &["*const u16"]),
    win("GetProcAddress", WINAPI, "*fn", &["handle", "*const c8"]),
    win("LoadLibraryW", WINAPI, "handle", &["*const u16"]),
    win(
        "LoadLibraryExW",
        WINAPI,
        "handle",
        &["*const u16", "handle", "u32"],
    ),
    win("HeapAlloc", WINAPI, "*void", &["handle", "u32", "u64"]),
    win("HeapFree", WINAPI, "i32", &["handle", "u32", "*void"]),
    win("GetProcessHeap", WINAPI, "handle", &[]),
    win("Sleep", WINAPI, "void", &["u32"]),
    win("WaitForSingleObject", WINAPI, "u32", &["handle", "u32"]),
    win(
        "CreateThread",
        WINAPI,
        "handle",
        &["*S", "u64", "*fn", "*void", "u32", "*u32"],
    ),
    win("GetCurrentProcessId", WINAPI, "u32", &[]),
    win("OpenProcess", WINAPI, "handle", &["u32", "i32", "u32"]),
    win("GetTickCount", WINAPI, "u32", &[]),
    win("GetTickCount64", WINAPI, "u64", &[]),
    win("GetSystemTimeAsFileTime", WINAPI, "void", &["*S"]),
    win("QueryPerformanceCounter", WINAPI, "i32", &["*U"]),
    win("EnterCriticalSection", WINAPI, "void", &["*S"]),
    conditional(win(
        "RaiseException",
        WINAPI,
        "void",
        &["u32", "u32", "u32", "*const u64"],
    )),
    win(
        "MultiByteToWideChar",
        WINAPI,
        "i32",
        &["u32", "u32", "*const c8", "i32", "*u16", "i32"],
    ),
    win(
        "WideCharToMultiByte",
        WINAPI,
        "i32",
        &[
            "u32",
            "u32",
            "*const u16",
            "i32",
            "*c8",
            "i32",
            "*const c8",
            "*i32",
        ],
    ),
    win(
        "MessageBoxW",
        WINAPI,
        "i32",
        &["handle", "*const u16", "*const u16", "u32"],
    ),
    win(
        "SendMessageW",
        WINAPI,
        "i64",
        &["handle", "u32", "u64", "i64"],
    ),
    win(
        "DefWindowProcW",
        WINAPI,
        "i64",
        &["handle", "u32", "u64", "i64"],
    ),
    win(
        "CreateWindowExW",
        WINAPI,
        "handle",
        &[
            "u32",
            "*const u16",
            "*const u16",
            "u32",
            "i32",
            "i32",
            "i32",
            "i32",
            "handle",
            "handle",
            "handle",
            "*void",
        ],
    ),
    win(
        "GetMessageW",
        WINAPI,
        "i32",
        &["*S", "handle", "u32", "u32"],
    ),
    win(
        "SetWindowLongPtrW",
        WINAPI,
        "i64",
        &["handle", "i32", "i64"],
    ),
    variadic(win("wsprintfW", CDECL, "i32", &["*u16", "*const u16"])),
    win(
        "RegOpenKeyExW",
        WINAPI,
        "i32",
        &["handle", "*const u16", "u32", "u32", "*handle"],
    ),
    win(
        "RegQueryValueExW",
        WINAPI,
        "i32",
        &["handle", "*const u16", "*u32", "*u32", "*u8", "*u32"],
    ),
    win("RegCloseKey", WINAPI, "i32", &["handle"]),
    win(
        "CryptAcquireContextW",
        WINAPI,
        "i32",
        &["*u64", "*const u16", "*const u16", "u32", "u32"],
    ),
    win("SelectObject", WINAPI, "handle", &["handle", "handle"]),
    win(
        "TextOutW",
        WINAPI,
        "i32",
        &["handle", "i32", "i32", "*const u16", "i32"],
    ),
    win(
        "CoCreateInstance",
        WINAPI,
        "i32",
        &["*const S", "*S", "u32", "*const S", "**void"],
    ),
    win("CoInitializeEx", WINAPI, "i32", &["*void", "u32"]),
    win(
        "ShellExecuteW",
        WINAPI,
        "handle",
        &[
            "handle",
            "*const u16",
            "*const u16",
            "*const u16",
            "*const u16",
            "i32",
        ],
    ),
    win("WSAStartup", WINAPI, "i32", &["u16", "*S"]),
    win("socket", WINAPI, "u64", &["i32", "i32", "i32"]),
    win("recv", WINAPI, "i32", &["u64", "*c8", "i32", "i32"]),
    win(
        "NtCreateFile",
        WINAPI,
        "i32",
        &[
            "*handle", "u32", "*S", "*S", "*U", "u32", "u32", "u32", "u32", "*void", "u32",
        ],
    ),
    win("NtClose", WINAPI, "i32", &["handle"]),
    win(
        "NtQueryInformationProcess",
        WINAPI,
        "i32",
        &["handle", "enum", "*void", "u32", "*u32"],
    ),
    win(
        "RtlInitUnicodeString",
        WINAPI,
        "void",
        &["*S", "*const u16"],
    ),
    conditional(win("RtlRaiseException", WINAPI, "void", &["*S"])),
    never_returns(win("_CxxThrowException", WINAPI, "void", &["*void", "*S"])),
    win("memcpy", CDECL, "*void", &["*void", "*const void", "u64"]),
    win("malloc", CDECL, "*void", &["u64"]),
    win("free", CDECL, "void", &["*void"]),
    variadic(win("printf", CDECL, "i32", &["*const c8"])),
    win("strlen", CDECL, "u64", &["*const c8"]),
    win("wcslen", CDECL, "u64", &["*const u16"]),
    win("fopen", CDECL, "*S", &["*const c8", "*const c8"]),
    never_returns(win("exit", CDECL, "void", &["i32"])),
    never_returns(win("abort", CDECL, "void", &[])),
];

// ISO C and POSIX.1-2017 prototypes under LP64 (x86-64 Linux): int = i32,
// long, ssize_t, off_t, time_t = i64; size_t, unsigned long, nfds_t,
// pthread_t = u64; pid_t = i32; socklen_t = u32; char is plain.
const POSIX_LP64: &[Expected] = &[
    variadic(posix("open", "i32", &["*const c8", "i32"])),
    posix("read", "i64", &["i32", "*void", "u64"]),
    posix("write", "i64", &["i32", "*const void", "u64"]),
    posix("close", "i32", &["i32"]),
    posix("lseek", "i64", &["i32", "i64", "i32"]),
    posix(
        "mmap",
        "*void",
        &["*void", "u64", "i32", "i32", "i32", "i64"],
    ),
    posix("munmap", "i32", &["*void", "u64"]),
    posix("malloc", "*void", &["u64"]),
    posix("calloc", "*void", &["u64", "u64"]),
    posix("realloc", "*void", &["*void", "u64"]),
    posix("free", "void", &["*void"]),
    posix("memcpy", "*void", &["*void", "*const void", "u64"]),
    posix("memset", "*void", &["*void", "i32", "u64"]),
    posix("strlen", "u64", &["*const c8"]),
    posix("strcmp", "i32", &["*const c8", "*const c8"]),
    posix("strncpy", "*c8", &["*c8", "*const c8", "u64"]),
    posix("strchr", "*c8", &["*const c8", "i32"]),
    posix("strtol", "i64", &["*const c8", "**c8", "i32"]),
    posix("atoi", "i32", &["*const c8"]),
    posix("getenv", "*c8", &["*const c8"]),
    posix("qsort", "void", &["*void", "u64", "u64", "*fn"]),
    variadic(posix("printf", "i32", &["*const c8"])),
    variadic(posix("fprintf", "i32", &["*S", "*const c8"])),
    variadic(posix("snprintf", "i32", &["*c8", "u64", "*const c8"])),
    posix("vsnprintf", "i32", &["*c8", "u64", "*const c8", "va_list"]),
    posix("fopen", "*S", &["*const c8", "*const c8"]),
    posix("fclose", "i32", &["*S"]),
    posix("fread", "u64", &["*void", "u64", "u64", "*S"]),
    posix("fwrite", "u64", &["*const void", "u64", "u64", "*S"]),
    never_returns(posix("exit", "void", &["i32"])),
    never_returns(posix("_exit", "void", &["i32"])),
    never_returns(posix("abort", "void", &[])),
    never_returns(posix("longjmp", "void", &["*S", "i32"])),
    never_returns(posix("__stack_chk_fail", "void", &[])),
    never_returns(posix(
        "__assert_fail",
        "void",
        &["*const c8", "*const c8", "u32", "*const c8"],
    )),
    posix("getpid", "i32", &[]),
    posix("fork", "i32", &[]),
    posix("execve", "i32", &["*const c8", "*const *c8", "*const *c8"]),
    variadic(posix("fcntl", "i32", &["i32", "i32"])),
    variadic(posix("ioctl", "i32", &["i32", "u64"])),
    posix("time", "i64", &["*i64"]),
    posix("socket", "i32", &["i32", "i32", "i32"]),
    posix("connect", "i32", &["i32", "*const S", "u32"]),
    posix("send", "i64", &["i32", "*const void", "u64", "i32"]),
    posix("recv", "i64", &["i32", "*void", "u64", "i32"]),
    posix("select", "i32", &["i32", "*S", "*S", "*S", "*S"]),
    posix("poll", "i32", &["*S", "u64", "i32"]),
    posix("sigaction", "i32", &["i32", "*const S", "*S"]),
    posix("signal", "*fn", &["i32", "*fn"]),
    posix(
        "pthread_create",
        "i32",
        &["*u64", "*const U", "*fn", "*void"],
    ),
    posix("pthread_mutex_lock", "i32", &["*U"]),
    posix("dlopen", "*void", &["*const c8", "i32"]),
    posix("dlsym", "*void", &["*void", "*const c8"]),
    posix("sin", "f64", &["f64"]),
    posix("pow", "f64", &["f64", "f64"]),
    posix("sqrtf", "f32", &["f32"]),
    posix("__errno_location", "*i32", &[]),
    variadic(posix("__printf_chk", "i32", &["i32", "*const c8"])),
    posix(
        "__memcpy_chk",
        "*void",
        &["*void", "*const void", "u64", "u64"],
    ),
];

fn check(expected: &Expected, model: DataModel) {
    let symbol = expected.symbol;
    let prototype = protos::lookup_exact(expected.family, symbol)
        .unwrap_or_else(|| panic!("{symbol}: no row in {}", expected.family.name()));
    assert_eq!(prototype.symbol(), symbol);
    assert_eq!(prototype.family(), expected.family);
    assert_eq!(
        prototype.convention(),
        expected.convention,
        "{symbol}: convention"
    );
    assert_eq!(
        prototype.is_variadic(),
        expected.variadic,
        "{symbol}: variadic"
    );
    assert_eq!(
        prototype.noreturn(),
        expected.noreturn,
        "{symbol}: noreturn"
    );
    assert!(!prototype.is_unprototyped(), "{symbol}");
    assert_eq!(
        shape(prototype.return_type(), model),
        expected.ret,
        "{symbol}: return type in {}",
        prototype.render()
    );
    let actual: Vec<String> = prototype
        .params()
        .map(|param| shape(param.ty, model))
        .collect();
    assert_eq!(actual, expected.params, "{symbol}: {}", prototype.render());
    assert_eq!(prototype.param_count(), expected.params.len(), "{symbol}");
    assert!(!prototype.header().is_empty(), "{symbol}: header");
}

#[test]
fn windows_prototypes_match_the_documentation() {
    assert!(WINDOWS_LLP64.len() >= 60);
    for expected in WINDOWS_LLP64 {
        check(expected, DataModel::Llp64);
    }
}

#[test]
fn posix_prototypes_match_the_documentation() {
    assert!(POSIX_LP64.len() >= 55);
    for expected in POSIX_LP64 {
        check(expected, DataModel::Lp64);
    }
}

fn names(prototype: Prototype) -> Vec<&'static str> {
    prototype
        .params()
        .map(|param| param.name.unwrap_or("<unnamed>"))
        .collect()
}

fn spellings(prototype: Prototype) -> Vec<String> {
    prototype.params().map(|param| param.ty.render()).collect()
}

#[test]
fn documented_parameter_names_and_type_names_are_kept() {
    // Parameter and typedef names as printed on the Microsoft Learn pages of
    // these functions.
    let create = protos::lookup_exact(Family::Windows, "CreateFileW").unwrap();
    assert_eq!(
        names(create),
        [
            "lpFileName",
            "dwDesiredAccess",
            "dwShareMode",
            "lpSecurityAttributes",
            "dwCreationDisposition",
            "dwFlagsAndAttributes",
            "hTemplateFile"
        ]
    );
    assert_eq!(
        spellings(create),
        [
            "LPCWSTR",
            "DWORD",
            "DWORD",
            "LPSECURITY_ATTRIBUTES",
            "DWORD",
            "DWORD",
            "HANDLE"
        ]
    );
    assert_eq!(create.return_type().render(), "HANDLE");
    assert_eq!(create.header(), "fileapi.h");
    assert_eq!(create.source(), RowSource::Header);
    assert_eq!(
        create.render(),
        "HANDLE __stdcall CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, \
         DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes, \
         DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)"
    );

    let read = protos::lookup_exact(Family::Windows, "ReadFile").unwrap();
    assert_eq!(
        names(read),
        [
            "hFile",
            "lpBuffer",
            "nNumberOfBytesToRead",
            "lpNumberOfBytesRead",
            "lpOverlapped"
        ]
    );
    let alloc = protos::lookup_exact(Family::Windows, "VirtualAlloc").unwrap();
    assert_eq!(
        names(alloc),
        ["lpAddress", "dwSize", "flAllocationType", "flProtect"]
    );
    assert_eq!(spellings(alloc), ["LPVOID", "SIZE_T", "DWORD", "DWORD"]);
    let send = protos::lookup_exact(Family::Windows, "SendMessageW").unwrap();
    assert_eq!(names(send), ["hWnd", "Msg", "wParam", "lParam"]);
    assert_eq!(spellings(send), ["HWND", "UINT", "WPARAM", "LPARAM"]);
    assert_eq!(send.return_type().render(), "LRESULT");
    let get = protos::lookup_exact(Family::Windows, "GetProcAddress").unwrap();
    assert_eq!(names(get), ["hModule", "lpProcName"]);
    let nt = protos::lookup_exact(Family::Windows, "NtCreateFile").unwrap();
    assert_eq!(
        names(nt),
        [
            "FileHandle",
            "DesiredAccess",
            "ObjectAttributes",
            "IoStatusBlock",
            "AllocationSize",
            "FileAttributes",
            "ShareAccess",
            "CreateDisposition",
            "CreateOptions",
            "EaBuffer",
            "EaLength"
        ]
    );
    assert_eq!(nt.return_type().render(), "NTSTATUS");

    // Parameter names never keep a reserved `__` prefix. POSIX: ssize_t read(int, void *, size_t).
    let read = protos::lookup_exact(Family::Posix, "read").unwrap();
    assert_eq!(spellings(read), ["int", "void *", "size_t"]);
    assert_eq!(read.return_type().render(), "ssize_t");
    assert!(names(read).iter().all(|name| !name.starts_with('_')));
    assert_eq!(read.header(), "unistd.h");
    let qsort = protos::lookup_exact(Family::Posix, "qsort").unwrap();
    let TypeKind::Pointer { pointee, .. } = qsort.params().nth(3).unwrap().ty.resolved().kind()
    else {
        panic!("qsort comparator is a pointer");
    };
    let TypeKind::Function(comparator) = pointee.kind() else {
        panic!("qsort comparator points to a function");
    };
    // int (*compar)(const void *, const void *)
    assert_eq!(shape(comparator.return_type(), DataModel::Lp64), "i32");
    assert_eq!(
        comparator
            .params()
            .map(|param| shape(param.ty, DataModel::Lp64))
            .collect::<Vec<_>>(),
        ["*const void", "*const void"]
    );
    assert!(!comparator.is_variadic());
}

#[test]
fn integer_widths_follow_the_data_model() {
    // C integer widths per data model (ISO C minimums plus the LP64, LLP64
    // and ILP32 definitions).
    let table: [(IntKind, [u8; 3]); 8] = [
        (IntKind::Char, [1, 1, 1]),
        (IntKind::Short, [2, 2, 2]),
        (IntKind::Int, [4, 4, 4]),
        (IntKind::Long, [8, 4, 4]),
        (IntKind::UnsignedLong, [8, 4, 4]),
        (IntKind::LongLong, [8, 8, 8]),
        (IntKind::IntPtr, [8, 8, 4]),
        (IntKind::UIntPtr, [8, 8, 4]),
    ];
    for (kind, [lp64, llp64, ilp32]) in table {
        assert_eq!(kind.bytes(DataModel::Lp64), lp64, "{kind:?}");
        assert_eq!(kind.bytes(DataModel::Llp64), llp64, "{kind:?}");
        assert_eq!(kind.bytes(DataModel::Ilp32), ilp32, "{kind:?}");
    }
    assert_eq!(IntKind::Char.signedness(), Signedness::Plain);
    assert_eq!(IntKind::UnsignedLong.signedness(), Signedness::Unsigned);
    assert_eq!(FloatKind::LongDouble.bytes(), None);

    // The same Windows row serves 32-bit and 64-bit images: SIZE_T, HANDLE
    // and LONG_PTR shrink, DWORD does not.
    let alloc = protos::lookup_exact(Family::Windows, "VirtualAlloc").unwrap();
    let sizes = |model| {
        alloc
            .params()
            .map(|param| param.ty.size(model))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        sizes(DataModel::Llp64),
        [Some(8), Some(8), Some(4), Some(4)]
    );
    assert_eq!(
        sizes(DataModel::Ilp32),
        [Some(4), Some(4), Some(4), Some(4)]
    );
    let set = protos::lookup_exact(Family::Windows, "SetWindowLongPtrW").unwrap();
    assert_eq!(shape(set.return_type(), DataModel::Ilp32), "i32");
    assert_eq!(shape(set.return_type(), DataModel::Llp64), "i64");

    // POSIX: long, size_t and off_t are 64-bit under LP64 and 32-bit under
    // ILP32; off64_t and int64_t are 64-bit in both.
    let lseek = protos::lookup_exact(Family::Posix, "lseek").unwrap();
    assert_eq!(shape(lseek.return_type(), DataModel::Ilp32), "i32");
    let lseek64 = protos::lookup_exact(Family::Posix, "lseek64").unwrap();
    assert_eq!(shape(lseek64.return_type(), DataModel::Lp64), "i64");
    assert_eq!(shape(lseek64.return_type(), DataModel::Ilp32), "i64");
    let read = protos::lookup_exact(Family::Posix, "read").unwrap();
    assert_eq!(
        read.params()
            .map(|param| shape(param.ty, DataModel::Ilp32))
            .collect::<Vec<_>>(),
        ["i32", "*void", "u32"]
    );

    // Struct layouts are not recorded: the size is unknown, not zero.
    let stat = protos::lookup_exact(Family::Posix, "div").unwrap();
    assert_eq!(shape(stat.return_type(), DataModel::Lp64), "S");
    assert_eq!(stat.return_type().size(DataModel::Lp64), None);
}

// ---------------------------------------------------------------------------
// Lookup by decorated and undecorated names
// ---------------------------------------------------------------------------

#[test]
fn lookup_reports_how_the_library_matched() {
    let exact = protos::lookup(Family::Windows, Some("KERNEL32.dll"), "CreateFileW").unwrap();
    assert_eq!(exact.basis, MatchBasis::LibrarySymbol);
    assert!(exact.name.is_exact());
    assert_eq!(exact.prototype.symbol(), "CreateFileW");
    assert!(
        exact
            .prototype
            .libraries()
            .any(|library| library == "kernel32")
    );

    // Same row through a full path and different case.
    let path = protos::lookup(
        Family::Windows,
        Some("C:\\Windows\\System32\\kernel32.DLL"),
        "CreateFileW",
    )
    .unwrap();
    assert_eq!(path.basis, MatchBasis::LibrarySymbol);
    assert_eq!(path.prototype, exact.prototype);

    // An API set has no export list of its own.
    let api_set = protos::lookup(
        Family::Windows,
        Some("api-ms-win-core-file-l1-1-0.dll"),
        "CreateFileW",
    )
    .unwrap();
    assert_eq!(api_set.basis, MatchBasis::ApiSetSymbol);
    assert_eq!(api_set.prototype, exact.prototype);

    // user32 does not export CreateFileW: the row is found by name only.
    let wrong = protos::lookup(Family::Windows, Some("USER32.dll"), "CreateFileW").unwrap();
    assert_eq!(wrong.basis, MatchBasis::SymbolOnly);
    let none = protos::lookup(Family::Windows, None, "CreateFileW").unwrap();
    assert_eq!(none.basis, MatchBasis::SymbolOnly);

    // The UCRT API sets forward to ucrtbase.
    let crt = protos::lookup(
        Family::Windows,
        Some("api-ms-win-crt-heap-l1-1-0.dll"),
        "malloc",
    )
    .unwrap();
    assert_eq!(crt.basis, MatchBasis::LibrarySymbol);

    let libc = protos::lookup(Family::Posix, Some("libc.so.6"), "memcpy").unwrap();
    assert_eq!(libc.basis, MatchBasis::LibrarySymbol);
    let libm = protos::lookup(Family::Posix, Some("libm.so.6"), "sin").unwrap();
    assert_eq!(libm.basis, MatchBasis::LibrarySymbol);
    let not_libm = protos::lookup(Family::Posix, Some("libm.so.6"), "memcpy").unwrap();
    assert_eq!(not_libm.basis, MatchBasis::SymbolOnly);

    assert_eq!(protos::library_key("KERNEL32.dll"), "kernel32");
    assert_eq!(
        protos::library_key("/lib/x86_64-linux-gnu/libc.so.6"),
        "libc"
    );
    assert_eq!(protos::library_key("libz.so"), "libz");
    // A `.so` inside the stem is part of the name, not the suffix.
    assert_eq!(protos::library_key("lib.sound.so"), "lib.sound");
    assert_eq!(protos::library_key("libfoo.sock.so.1"), "libfoo.sock");
    assert_eq!(protos::library_key("libpython3.12.so.1.0"), "libpython3.12");
    assert_eq!(protos::library_key("libsolv.so.1"), "libsolv");
    assert_eq!(protos::library_key("ntoskrnl.exe"), "ntoskrnl");

    // The two families do not leak into each other: the Winsock and the
    // POSIX `socket` are different rows with different return types.
    let winsock = protos::lookup(Family::Windows, Some("WS2_32.dll"), "socket").unwrap();
    let bsd = protos::lookup(Family::Posix, Some("libc.so.6"), "socket").unwrap();
    assert_ne!(winsock.prototype.row_id(), bsd.prototype.row_id());
    assert_eq!(winsock.prototype.return_type().render(), "SOCKET");
    assert_eq!(bsd.prototype.return_type().render(), "int");
    assert!(protos::lookup(Family::Posix, None, "CreateFileW").is_none());
    assert_eq!(Family::for_format("pe"), Some(Family::Windows));
    assert_eq!(Family::for_format("elf"), Some(Family::Posix));
    assert_eq!(Family::for_format("wasm"), None);
}

#[test]
fn lookup_undecorates_i386_import_and_versioned_names() {
    // CreateFileW has seven 4-byte arguments on i386: `_CreateFileW@28`.
    let stdcall = protos::lookup(Family::Windows, Some("kernel32.dll"), "_CreateFileW@28").unwrap();
    assert_eq!(stdcall.prototype.symbol(), "CreateFileW");
    assert!(stdcall.name.leading_underscore && !stdcall.name.fastcall);
    assert_eq!(stdcall.name.stack_bytes, Some(28));
    assert_eq!(stdcall.name.stack_bytes_agree, Some(true));
    assert!(!stdcall.name.is_exact());
    assert_eq!(stdcall.prototype.stdcall_argument_bytes(), Some(28));

    // A decoration that disagrees with the prototype is reported, not hidden.
    let wrong = protos::lookup(Family::Windows, None, "_CreateFileW@24").unwrap();
    assert_eq!(wrong.name.stack_bytes_agree, Some(false));

    // MinGW-style `name@N`, import pointers, and fastcall `@name@N`.
    let mingw = protos::lookup(Family::Windows, None, "CloseHandle@4").unwrap();
    assert!(!mingw.name.leading_underscore);
    assert_eq!(mingw.name.stack_bytes_agree, Some(true));
    let pointer = protos::lookup(Family::Windows, None, "__imp_CreateFileW").unwrap();
    assert!(pointer.name.import_pointer && !pointer.name.leading_underscore);
    assert_eq!(pointer.prototype.symbol(), "CreateFileW");
    let pointer32 = protos::lookup(Family::Windows, None, "__imp__CreateFileW@28").unwrap();
    assert!(pointer32.name.import_pointer && pointer32.name.leading_underscore);
    assert_eq!(pointer32.name.stack_bytes, Some(28));
    let fastcall = protos::lookup(Family::Windows, None, "@CloseHandle@4").unwrap();
    assert!(fastcall.name.fastcall);
    assert_eq!(fastcall.name.stack_bytes, Some(4));
    assert_eq!(fastcall.prototype.symbol(), "CloseHandle");

    // i386 cdecl and Mach-O put one underscore in front. `_exit` is itself a
    // symbol, so the exact name wins over the stripped one.
    let cdecl = protos::lookup(Family::Windows, None, "_printf").unwrap();
    assert!(cdecl.name.leading_underscore);
    assert_eq!(cdecl.prototype.symbol(), "printf");
    let macho = protos::lookup(Family::Posix, None, "_open").unwrap();
    assert_eq!(macho.prototype.symbol(), "open");
    let exact = protos::lookup(Family::Posix, None, "_exit").unwrap();
    assert!(exact.name.is_exact());
    assert_eq!(exact.prototype.symbol(), "_exit");
    assert_eq!(
        protos::lookup(Family::Posix, None, "__exit")
            .unwrap()
            .prototype
            .symbol(),
        "_exit"
    );

    // A variadic prototype has no fixed stdcall size.
    let wsprintf = protos::lookup_exact(Family::Windows, "wsprintfW").unwrap();
    assert_eq!(wsprintf.stdcall_argument_bytes(), None);
    // (HWND, UINT, WPARAM, LPARAM) = 16 bytes on i386.
    let send = protos::lookup_exact(Family::Windows, "SendMessageW").unwrap();
    assert_eq!(send.stdcall_argument_bytes(), Some(16));

    // ELF symbol versions.
    for versioned in ["memcpy@GLIBC_2.14", "memcpy@@GLIBC_2.14"] {
        let found = protos::lookup(Family::Posix, Some("libc.so.6"), versioned).unwrap();
        assert!(found.name.symbol_version, "{versioned}");
        assert_eq!(found.prototype.symbol(), "memcpy");
        assert_eq!(found.basis, MatchBasis::LibrarySymbol);
    }
}

#[test]
fn lookup_distinguishes_ansi_and_wide_entry_points() {
    let ansi = protos::lookup(Family::Windows, Some("kernel32.dll"), "CreateFileA").unwrap();
    let wide = protos::lookup(Family::Windows, Some("kernel32.dll"), "CreateFileW").unwrap();
    assert_ne!(ansi.prototype.row_id(), wide.prototype.row_id());
    let first = |prototype: Prototype| prototype.params().next().unwrap().ty;
    assert_eq!(first(ansi.prototype).render(), "LPCSTR");
    assert_eq!(first(wide.prototype).render(), "LPCWSTR");
    assert_eq!(shape(first(ansi.prototype), DataModel::Llp64), "*const c8");
    assert_eq!(shape(first(wide.prototype), DataModel::Llp64), "*const u16");
    // `CreateFile` is a macro, not an exported symbol.
    assert!(protos::lookup(Family::Windows, Some("kernel32.dll"), "CreateFile").is_none());

    for (ansi, wide) in [
        ("MessageBoxA", "MessageBoxW"),
        ("RegOpenKeyExA", "RegOpenKeyExW"),
        ("GetModuleHandleA", "GetModuleHandleW"),
        ("LoadLibraryA", "LoadLibraryW"),
    ] {
        let ansi = protos::lookup_exact(Family::Windows, ansi).unwrap();
        let wide = protos::lookup_exact(Family::Windows, wide).unwrap();
        assert_eq!(ansi.param_count(), wide.param_count());
        let narrow = ansi
            .params()
            .any(|param| shape(param.ty, DataModel::Llp64) == "*const c8");
        let wide16 = wide
            .params()
            .any(|param| shape(param.ty, DataModel::Llp64) == "*const u16");
        assert!(narrow && wide16, "{}", ansi.symbol());
    }
}

#[test]
fn lookup_marks_inferred_aliases() {
    // ntdll exports each system call as Nt* and Zw*. The driver-kit headers
    // declare ZwCreateFile and winternl.h declares NtCreateFile.
    let nt = protos::lookup(Family::Windows, Some("ntdll.dll"), "NtCreateFile").unwrap();
    let zw = protos::lookup(Family::Windows, Some("ntdll.dll"), "ZwCreateFile").unwrap();
    assert_eq!(nt.basis, MatchBasis::LibrarySymbol);
    assert_eq!(zw.basis, MatchBasis::LibrarySymbol);
    assert_eq!(nt.prototype.param_count(), 11);
    assert_eq!(zw.prototype.param_count(), 11);

    // A twin generated because only one name is declared is a table row
    // marked as an alias; a twin that is not in the table at all is found at
    // lookup time and flagged in the name match.
    let query = protos::lookup(Family::Windows, Some("ntdll.dll"), "ZwQueryVirtualMemory").unwrap();
    assert!(query.name.is_exact());
    assert_ne!(query.prototype.source(), RowSource::Header);
    assert_eq!(query.prototype.param_count(), 6);
    assert!(protos::lookup_exact(Family::Windows, "ZwFlushProcessWriteBuffers").is_none());
    let swapped = protos::lookup(Family::Windows, None, "ZwFlushProcessWriteBuffers").unwrap();
    assert!(swapped.name.nt_zw_twin);
    assert_eq!(swapped.prototype.symbol(), "NtFlushProcessWriteBuffers");
    // The swap is specific to the Windows family and to `NtX`/`ZwX` names.
    assert!(protos::lookup(Family::Windows, None, "Ntohl").is_none());

    // UCRT private exports: found as the public function, flagged.
    let private = protos::lookup(
        Family::Windows,
        Some("api-ms-win-crt-private-l1-1-0.dll"),
        "_o_malloc",
    )
    .unwrap();
    assert!(private.name.ucrt_private);
    assert_eq!(private.prototype.symbol(), "malloc");
    assert!(protos::lookup(Family::Posix, None, "_o_malloc").is_none());

    // glibc's headers redirect strtol to __isoc23_strtol: the redirect
    // target is a row of its own (`POSIX_ABI_ALIASES` in the generator),
    // marked as an alias of the header declaration, with the same signature.
    let strtol = protos::lookup_exact(Family::Posix, "strtol").unwrap();
    let redirect = protos::lookup_exact(Family::Posix, "__isoc23_strtol").unwrap();
    assert_eq!(strtol.source(), RowSource::Header);
    assert_eq!(redirect.source(), RowSource::HeaderAlias);
    assert_eq!(spellings(strtol), spellings(redirect));
    assert!(protos::lookup_exact(Family::Posix, "__isoc99_sscanf").is_some());

    // Rows written by hand say so.
    for (family, symbol) in [
        (Family::Posix, "__stack_chk_fail"),
        (Family::Posix, "__libc_start_main"),
        (Family::Posix, "__memcpy_chk"),
        (Family::Windows, "_CxxThrowException"),
        (Family::Windows, "RtlRaiseException"),
    ] {
        let row = protos::lookup_exact(family, symbol).unwrap();
        assert_eq!(row.source(), RowSource::Manual, "{symbol}");
        assert_eq!(row.header(), "manual", "{symbol}");
    }
    // Rows written from Microsoft's documentation in place of the
    // Wine-derived (LGPL) header rows are manual and name the documented
    // header.
    for (symbol, header) in [
        ("WinHttpOpen", "winhttp.h"),
        ("PropVariantToString", "propvarutil.h"),
        ("D3DCompile", "d3dcompiler.h"),
        ("CreateXmlReader", "xmllite.h"),
    ] {
        let row = protos::lookup_exact(Family::Windows, symbol).unwrap();
        assert_eq!(row.source(), RowSource::Manual, "{symbol}");
        assert_eq!(row.header(), header, "{symbol}");
        assert_eq!(row.convention(), DeclaredConvention::Stdcall, "{symbol}");
    }
}

#[test]
fn lookup_is_total_on_hostile_names() {
    let long = "A".repeat(100_000);
    let nul = "Create\0FileW";
    let mut cases: Vec<String> = vec![
        String::new(),
        long,
        nul.to_owned(),
        "@".to_owned(),
        "@@".to_owned(),
        "@@@".to_owned(),
        "_".to_owned(),
        "__imp_".to_owned(),
        "__imp__".to_owned(),
        "CreateFileW@".to_owned(),
        "CreateFileW@99999999999999999999".to_owned(),
        "@CreateFileW".to_owned(),
        "Nt".to_owned(),
        "Zw".to_owned(),
        "N\u{00e9}CreateFile".to_owned(),
        "\u{00e9}\u{00e9}\u{00e9}".to_owned(),
        "_o_".to_owned(),
        "memcpy@".to_owned(),
        "memcpy@@".to_owned(),
        "memcpy@GLIBC 2.14".to_owned(),
    ];
    cases.push("x".repeat(255));
    cases.push("x".repeat(256));
    for case in &cases {
        for family in Family::ALL {
            for library in [None, Some(""), Some(case.as_str()), Some("api-ms-win-")] {
                assert!(
                    protos::lookup(family, library, case).is_none(),
                    "{family:?} {:?}",
                    case.chars().take(24).collect::<String>()
                );
            }
            assert!(protos::lookup_exact(family, case).is_none());
        }
    }
    // An unknown or malformed library never loses a symbol match.
    let odd = protos::lookup(Family::Windows, Some("\u{0}\\/..\\"), "CreateFileW").unwrap();
    assert_eq!(odd.basis, MatchBasis::SymbolOnly);
    assert!(protos::by_row_id(protos::RowId(0)).is_none() || protos::row_count() > 0);
}

// ---------------------------------------------------------------------------
// noreturn list
// ---------------------------------------------------------------------------

#[test]
fn noreturn_states_match_the_documented_behaviour() {
    // (family, symbol, state). Sources: ISO C 7.22.4 (abort, exit, _Exit,
    // quick_exit), 7.13.2.1 (longjmp); POSIX (_exit, pthread_exit,
    // siglongjmp); LSB (__assert_fail, __stack_chk_fail, __chk_fail);
    // Microsoft Learn for the Windows functions.
    let expected: &[(Family, &str, NoReturn)] = &[
        (Family::Windows, "ExitProcess", NoReturn::Never),
        (Family::Windows, "ExitThread", NoReturn::Never),
        (Family::Windows, "FreeLibraryAndExitThread", NoReturn::Never),
        (Family::Windows, "RaiseFailFastException", NoReturn::Never),
        (Family::Windows, "_CxxThrowException", NoReturn::Never),
        (Family::Windows, "abort", NoReturn::Never),
        (Family::Windows, "exit", NoReturn::Never),
        (Family::Windows, "_exit", NoReturn::Never),
        (Family::Windows, "longjmp", NoReturn::Never),
        (Family::Windows, "RtlRaiseStatus", NoReturn::Never),
        // TerminateProcess is asynchronous and returns to its caller even
        // for the current process handle; TerminateThread returns too.
        (Family::Windows, "TerminateProcess", NoReturn::Returns),
        (Family::Windows, "TerminateThread", NoReturn::Returns),
        // A continuable exception can be resumed after the call.
        (Family::Windows, "RtlRaiseException", NoReturn::Conditional),
        (Family::Windows, "RaiseException", NoReturn::Conditional),
        // The UCRT headers do not declare these `noreturn`: the debug
        // runtime's assertion dialog can be dismissed with Ignore, and
        // MSVC-built code continues after the call. The MinGW-w64 header
        // attribute is overridden.
        (Family::Windows, "_assert", NoReturn::Conditional),
        (Family::Windows, "_wassert", NoReturn::Conditional),
        (Family::Windows, "CloseHandle", NoReturn::Returns),
        (Family::Windows, "GetLastError", NoReturn::Returns),
        (Family::Posix, "abort", NoReturn::Never),
        (Family::Posix, "exit", NoReturn::Never),
        (Family::Posix, "_exit", NoReturn::Never),
        (Family::Posix, "_Exit", NoReturn::Never),
        (Family::Posix, "quick_exit", NoReturn::Never),
        (Family::Posix, "__stack_chk_fail", NoReturn::Never),
        (Family::Posix, "__assert_fail", NoReturn::Never),
        (Family::Posix, "__chk_fail", NoReturn::Never),
        (Family::Posix, "longjmp", NoReturn::Never),
        (Family::Posix, "siglongjmp", NoReturn::Never),
        (Family::Posix, "pthread_exit", NoReturn::Never),
        (Family::Posix, "err", NoReturn::Never),
        (Family::Posix, "errx", NoReturn::Never),
        // error(3) exits only when its status argument is nonzero.
        (Family::Posix, "error", NoReturn::Conditional),
        (Family::Posix, "kill", NoReturn::Returns),
        (Family::Posix, "raise", NoReturn::Returns),
        (Family::Posix, "execve", NoReturn::Returns),
        (Family::Posix, "setjmp", NoReturn::Returns),
        (Family::Posix, "printf", NoReturn::Returns),
    ];
    for (family, symbol, state) in expected {
        let row = protos::lookup_exact(*family, symbol)
            .unwrap_or_else(|| panic!("{symbol}: no row in {}", family.name()));
        assert_eq!(row.noreturn(), *state, "{} {symbol}", family.name());
    }
    // Conditional states can only come from the audited list.
    for family in Family::ALL {
        for row in family.table().prototypes() {
            if row.noreturn() == NoReturn::Conditional {
                assert!(row.noreturn_is_audited(), "{}", row.symbol());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Table invariants and digests
// ---------------------------------------------------------------------------

#[test]
fn tables_are_sorted_unique_and_addressable_by_row_id() {
    let mut ids = HashSet::new();
    let mut total = 0usize;
    for family in Family::ALL {
        let table = family.table();
        assert!(!table.is_empty());
        let mut previous: Option<&str> = None;
        for row in table.prototypes() {
            total += 1;
            let symbol = row.symbol();
            assert!(!symbol.is_empty() && symbol.len() <= protos::MAX_SYMBOL_BYTES);
            if let Some(previous) = previous {
                assert!(
                    previous.as_bytes() < symbol.as_bytes(),
                    "{previous} {symbol}"
                );
            }
            previous = Some(symbol);
            assert!(ids.insert(row.row_id()), "duplicate row ID for {symbol}");
            assert_eq!(protos::by_row_id(row.row_id()), Some(row), "{symbol}");
            assert_eq!(protos::lookup_exact(family, symbol), Some(row));
            assert_eq!(row.params().len(), row.param_count());
            // Every row renders and classifies without panicking.
            assert!(row.render().contains(symbol));
            for model in [DataModel::Lp64, DataModel::Llp64, DataModel::Ilp32] {
                assert_eq!(row.param_kinds(model).len(), row.param_count());
                assert!(row.result_kinds(model).len() <= 1);
            }
        }
        let libraries: Vec<&str> = table.libraries().collect();
        assert!(libraries.windows(2).all(|pair| pair[0] < pair[1]));
    }
    assert_eq!(total, protos::row_count());
    assert_eq!(total, PROTO_DB_ROWS);

    // The row ID is defined as the first four bytes of
    // SHA-256("zword-proto-row\0" family "\0" symbol), big-endian.
    for (family, symbol) in [
        (Family::Windows, "CreateFileW"),
        (Family::Posix, "memcpy"),
        (Family::Windows, "memcpy"),
    ] {
        let mut hasher = Sha256::new();
        hasher.update(b"zword-proto-row\0");
        hasher.update(family.name().as_bytes());
        hasher.update([0]);
        hasher.update(symbol.as_bytes());
        let digest = hasher.finalize();
        let expected = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        let row = protos::lookup_exact(family, symbol).unwrap();
        assert_eq!(row.row_id().0, expected, "{symbol}");
        assert_eq!(protos::row_id_for(family, symbol).0, expected);
    }
}

/// The canonical byte stream documented on `protos::canonical_digest`,
/// rebuilt here from the public arrays.
fn recompute_table_digest(table: &protos::Table) -> String {
    fn count(hasher: &mut Sha256, len: usize) {
        hasher.update((len as u64).to_le_bytes());
    }
    fn words(hasher: &mut Sha256, values: &[u32]) {
        count(hasher, values.len());
        for value in values {
            hasher.update(value.to_le_bytes());
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"zword-proto-table\0");
    hasher.update(TABLE_FORMAT.to_le_bytes());
    hasher.update(table.family.name().as_bytes());
    hasher.update([0]);
    count(&mut hasher, table.pool.len());
    hasher.update(table.pool);
    count(&mut hasher, table.rows.len());
    for row in table.rows {
        hasher.update(row.id.to_le_bytes());
        hasher.update(row.name.to_le_bytes());
        hasher.update(row.params.to_le_bytes());
        hasher.update(row.ret.to_le_bytes());
        hasher.update(row.header.to_le_bytes());
        hasher.update([row.nparams, row.conv, row.flags]);
    }
    count(&mut hasher, table.params.len());
    for param in table.params {
        hasher.update(param.name.to_le_bytes());
        hasher.update(param.ty.to_le_bytes());
    }
    count(&mut hasher, table.types.len());
    for ty in table.types {
        hasher.update([ty.kind, ty.flags]);
        hasher.update(ty.a.to_le_bytes());
        hasher.update(ty.b.to_le_bytes());
    }
    count(&mut hasher, table.sigs.len());
    for sig in table.sigs {
        hasher.update(sig.params.to_le_bytes());
        hasher.update(sig.ret.to_le_bytes());
        hasher.update([sig.nparams, sig.conv, sig.flags]);
    }
    words(&mut hasher, table.names);
    words(&mut hasher, table.headers);
    words(&mut hasher, table.libs);
    count(&mut hasher, table.lib_ranges.len());
    for (start, end) in table.lib_ranges {
        hasher.update(start.to_le_bytes());
        hasher.update(end.to_le_bytes());
    }
    words(&mut hasher, table.lib_rows);
    words(&mut hasher, table.by_id);
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

#[test]
fn database_digest_is_stable_and_covers_every_table_byte() {
    // Pinned values of the checked-in database. Regenerating the tables with
    // different headers changes them; the decompiler's semantic profile pins
    // PROTO_DB_DIGEST, so that is a profile change and must be made on
    // purpose.
    const WINDOWS: &str = "sha256:6f0e9086b581b5b695ca884eb82a527be32b5b810fa6273f1877681f327d3000";
    const POSIX: &str = "sha256:b88f6561b7d75ed488e50caa40a37a44168ff3e0bdfdd6c241f561d3e7e0a36b";
    const DATABASE: &str =
        "sha256:d404a20bdd2fed7d224dda223043559ab603817cd63b4a974c970d1cea2eb959";
    const ROWS: usize = 17628;

    let windows = Family::Windows.table();
    let posix = Family::Posix.table();
    assert_eq!(windows.digest, WINDOWS);
    assert_eq!(posix.digest, POSIX);
    assert_eq!(PROTO_DB_DIGEST, DATABASE);
    assert_eq!(PROTO_DB_ROWS, ROWS);

    // The stored digests are the digests of the compiled-in arrays, by the
    // library's function and by the independent serialisation above.
    for table in [windows, posix] {
        assert_eq!(table.canonical_digest(), table.digest);
        assert_eq!(recompute_table_digest(table), table.digest);
    }
    // Computing twice gives the same answer (no address or ordering leaks).
    assert_eq!(windows.canonical_digest(), windows.canonical_digest());

    // Database digest = SHA-256("zword-proto-db\0" format, then each family
    // digest followed by a NUL, Windows first).
    let mut hasher = Sha256::new();
    hasher.update(b"zword-proto-db\0");
    hasher.update(TABLE_FORMAT.to_le_bytes());
    for digest in [WINDOWS, POSIX] {
        hasher.update(digest.as_bytes());
        hasher.update([0]);
    }
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(DATABASE, format!("sha256:{hex}"));
    assert_eq!(protos::combined_digest(&[WINDOWS, POSIX]), DATABASE);

    // Any single changed byte changes the digest.
    let mut pool = windows.pool.to_vec();
    let last = pool.len() - 1;
    pool[last] ^= 1;
    let changed = protos::canonical_digest(
        windows.family,
        &pool,
        windows.rows,
        windows.params,
        windows.types,
        windows.sigs,
        windows.names,
        windows.headers,
        windows.libs,
        windows.lib_ranges,
        windows.lib_rows,
        windows.by_id,
    );
    assert_ne!(changed, windows.digest);
    assert!(!protos::PROTO_DB_SOURCES.is_empty());
}

// ---------------------------------------------------------------------------
// Prototype rows drive the assigner
// ---------------------------------------------------------------------------

#[test]
fn prototype_rows_assign_under_each_target_convention() {
    let create = protos::lookup_exact(Family::Windows, "CreateFileW").unwrap();

    // x64: four register slots, then [rsp+0x20], [rsp+0x28], [rsp+0x30].
    let abi = AbiId::MicrosoftX64
        .for_declared(create.convention())
        .unwrap();
    let kinds = create.param_kinds(abi.model().data_model);
    let results = create.result_kinds(abi.model().data_model);
    let assignment = assign(abi.model(), &fixed(&kinds, &results));
    assert_eq!(
        params(&assignment),
        [
            "rcx",
            "rdx",
            "r8",
            "r9",
            "stack[call+32,entry+40;8]",
            "stack[call+40,entry+48;8]",
            "stack[call+48,entry+56;8]"
        ]
    );
    assert_eq!(result(&assignment), "rax");
    assert_eq!(assignment.status, AssignStatus::Complete);

    // i386: WINAPI selects stdcall; seven slots, `ret 28`.
    let abi = AbiId::I386Cdecl.for_declared(create.convention()).unwrap();
    assert_eq!(abi, AbiId::I386Stdcall);
    let kinds = create.param_kinds(DataModel::Ilp32);
    let results = create.result_kinds(DataModel::Ilp32);
    let assignment = assign(abi.model(), &fixed(&kinds, &results));
    assert_eq!(assignment.callee_pop_bytes, Some(28));
    assert_eq!(assignment.decoration_bytes, Some(28));
    assert_eq!(params(&assignment)[6], "stack[call+24,entry+28;4]");
    assert_eq!(result(&assignment), "eax");

    // memcpy(dest, src, n) on x86-64 Linux and on AArch64.
    let memcpy = protos::lookup_exact(Family::Posix, "memcpy").unwrap();
    let kinds = memcpy.param_kinds(DataModel::Lp64);
    let results = memcpy.result_kinds(DataModel::Lp64);
    let sysv = assign(&SYSV_AMD64, &fixed(&kinds, &results));
    assert_eq!(params(&sysv), ["rdi", "rsi", "rdx"]);
    assert_eq!(result(&sysv), "rax");
    let arm = assign(&AAPCS64, &fixed(&kinds, &results));
    assert_eq!(params(&arm), ["x0", "x1", "x2"]);
    assert_eq!(result(&arm), "x0");

    // pow(double, double) -> double.
    let pow = protos::lookup_exact(Family::Posix, "pow").unwrap();
    let kinds = pow.param_kinds(DataModel::Lp64);
    let results = pow.result_kinds(DataModel::Lp64);
    let sysv = assign(&SYSV_AMD64, &fixed(&kinds, &results));
    assert_eq!(params(&sysv), ["xmm0", "xmm1"]);
    assert_eq!(result(&sysv), "xmm0");

    // void exit(int): no result kinds.
    let exit = protos::lookup_exact(Family::Posix, "exit").unwrap();
    assert!(exit.result_kinds(DataModel::Lp64).is_empty());

    // printf: the named part is one pointer; the call is variadic.
    let printf = protos::lookup_exact(Family::Posix, "printf").unwrap();
    let kinds = printf.param_kinds(DataModel::Lp64);
    let shape = CallShape {
        params: &kinds,
        results: &[I32],
        variadic_from: printf.is_variadic().then_some(kinds.len()),
    };
    let assignment = assign(&SYSV_AMD64, &shape);
    assert_eq!(params(&assignment), ["rdi"]);
    assert_eq!(assignment.vector_count, Some(("al", 0)));

    // The one-call form picks the table from the declared convention.
    let x64 = create.assign(AbiId::MicrosoftX64).unwrap();
    assert_eq!(x64.abi, AbiId::MicrosoftX64);
    assert_eq!(params(&x64)[4], "stack[call+32,entry+40;8]");
    let x86 = create.assign(AbiId::I386Cdecl).unwrap();
    assert_eq!(x86.abi, AbiId::I386Stdcall);
    assert_eq!(x86.callee_pop_bytes, Some(28));
    // wsprintfW is WINAPIV (cdecl) and variadic: caller cleanup on i386.
    let wsprintf = protos::lookup_exact(Family::Windows, "wsprintfW").unwrap();
    let x86 = wsprintf.assign(AbiId::I386Cdecl).unwrap();
    assert_eq!(x86.abi, AbiId::I386Cdecl);
    assert_eq!(x86.callee_pop_bytes, Some(0));
    assert_eq!(
        params(&x86),
        ["stack[call+0,entry+4;4]", "stack[call+4,entry+8;4]"]
    );
    // A header declaration without a parameter list never yields a complete
    // assignment.
    let unprototyped = Family::ALL
        .into_iter()
        .flat_map(|family| family.table().prototypes())
        .find(|row| row.is_unprototyped())
        .expect("the tables contain at least one `name()` declaration");
    assert_eq!(unprototyped.param_count(), 0);
    assert_eq!(
        unprototyped.assign(AbiId::MicrosoftX64).unwrap().status,
        AssignStatus::Partial
    );

    // div_t div(int, int) returns a struct whose layout is not recorded:
    // the result location is reported unknown, never guessed.
    let div = protos::lookup_exact(Family::Posix, "div").unwrap();
    let kinds = div.param_kinds(DataModel::Lp64);
    let results = div.result_kinds(DataModel::Lp64);
    let assignment = assign(&SYSV_AMD64, &fixed(&kinds, &results));
    assert_eq!(result(&assignment), "?");
    assert_eq!(assignment.status, AssignStatus::Partial);
}

// ---------------------------------------------------------------------------
// Coverage of the benchmark binaries' imports
// ---------------------------------------------------------------------------

/// Columns are binary, family, kind (`func` or `data`), library, and symbol.
fn benchmark_coverage(benchmark_imports: &str) -> BTreeMap<String, (usize, usize)> {
    let mut coverage: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for line in benchmark_imports.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [binary, family, kind, library, symbol] = fields.as_slice() else {
            panic!("malformed line: {line}");
        };
        // Imports of data objects (stdout, environ) have no prototype.
        if *kind != "func" {
            assert_eq!(*kind, "data", "{line}");
            continue;
        }
        let family = Family::ALL
            .into_iter()
            .find(|candidate| candidate.name() == *family)
            .unwrap_or_else(|| panic!("unknown family in {line}"));
        let library = (!library.is_empty()).then_some(*library);
        let entry = coverage.entry((*binary).to_owned()).or_default();
        entry.1 += 1;
        if protos::lookup(family, library, symbol).is_some() {
            entry.0 += 1;
        }
    }
    coverage
}

#[test]
#[ignore = "requires the locally retained benchmark import manifest"]
fn benchmark_import_coverage() {
    let path = std::env::var_os("ZWORD_PROTOTYPE_BENCHMARK_IMPORTS")
        .expect("set ZWORD_PROTOTYPE_BENCHMARK_IMPORTS to the retained TSV");
    let manifest = std::fs::read_to_string(path).expect("read the retained benchmark TSV");
    let manifest = manifest.replace("\r\n", "\n");
    assert_eq!(
        format!("{:x}", Sha256::digest(manifest.as_bytes())),
        "dbf026d938627be3b2cb2b77618fbd719bf7f7396743e08eebc832f7f441159d",
        "the benchmark TSV must match the archived generation input"
    );
    let coverage = benchmark_coverage(&manifest);
    let ratio = |binary: &str| {
        let (covered, total) = coverage
            .get(binary)
            .unwrap_or_else(|| panic!("{binary} missing from the list"));
        assert!(*total > 0, "{binary}");
        *covered as f64 / *total as f64
    };
    assert_eq!(coverage.len(), 7);

    // The 95% target is met for the application binaries.
    for binary in ["notepad.exe", "tar", "python3.12"] {
        assert!(ratio(binary) >= 0.95, "{binary}: {:.3}", ratio(binary));
    }

    // It is NOT met for the four system libraries, whose imports and exports
    // are dominated by undocumented interfaces that no header on the
    // generation machine declares (win32u system-call stubs, dui70 and
    // windows.storage internals, C++-mangled names, undocumented ntdll
    // Rtl*/Nt*/Ldr* routines). These floors only guard against regressions;
    // the measured values and the uncovered names are reported in
    // `docs/prototype-sources.md`.
    for (binary, floor) in [
        ("kernel32.dll", 0.79),
        ("shell32.dll", 0.58),
        ("user32.dll", 0.32),
        ("ntdll.dll (exports)", 0.34),
    ] {
        let measured = ratio(binary);
        assert!(measured >= floor, "{binary}: {measured:.3} < {floor}");
    }

    // The list itself: number of function names per binary, as produced by
    // `zword-protogen imports|exports` on the generation machine.
    let totals: Vec<(&str, usize)> = coverage
        .iter()
        .map(|(binary, (_, total))| (binary.as_str(), *total))
        .collect();
    assert_eq!(
        totals,
        [
            ("kernel32.dll", 1291),
            ("notepad.exe", 335),
            ("ntdll.dll (exports)", 2513),
            ("python3.12", 520),
            ("shell32.dll", 2666),
            ("tar", 218),
            ("user32.dll", 1142),
        ]
    );
}
