use wasmparser::{MemArg, MemArgTarget, Operator};

/// Render a single scalar instruction against a runtime operand stack.
/// The stack, locals, globals, and memories carry Wasm values. The named
/// intrinsics implement Wasm semantics, including widths, wraparound, and traps.
pub(crate) fn render(operator: &Operator<'_>) -> Option<String> {
    use Operator::*;

    Some(match operator {
        Nop => String::from(";"),
        I32Const { value } => format!("push(u32(0x{:08x}));", *value as u32),
        I64Const { value } => format!("push(u64(0x{:016x}));", *value as u64),
        LocalGet { local_index } => format!("push(local[{local_index}]);"),
        LocalSet { local_index } => format!("local[{local_index}] = pop();"),
        LocalTee { local_index } => format!("local[{local_index}] = top(0);"),
        GlobalGet { global_index } => format!("push(global[{global_index}]);"),
        GlobalSet { global_index } => format!("global[{global_index}] = pop();"),
        Drop => String::from("pop();"),
        Select | TypedSelect { .. } => String::from("replace(3, select(top(2), top(1), top(0)));"),
        I32Clz => unary("i32_clz"),
        I32Ctz => unary("i32_ctz"),
        I32Popcnt => unary("i32_popcnt"),
        I32Eqz => unary("i32_eqz"),
        I32WrapI64 => unary("i32_wrap_i64"),
        I32Extend8S => unary("i32_extend8_s"),
        I32Extend16S => unary("i32_extend16_s"),
        I64Clz => unary("i64_clz"),
        I64Ctz => unary("i64_ctz"),
        I64Popcnt => unary("i64_popcnt"),
        I64Eqz => unary("i64_eqz"),
        I64ExtendI32S => unary("i64_extend_i32_s"),
        I64ExtendI32U => unary("i64_extend_i32_u"),
        I64Extend8S => unary("i64_extend8_s"),
        I64Extend16S => unary("i64_extend16_s"),
        I64Extend32S => unary("i64_extend32_s"),
        I32Add => binary("i32_add"),
        I32And => binary("i32_and"),
        I32DivS => binary("i32_div_s"),
        I32DivU => binary("i32_div_u"),
        I32Eq => binary("i32_eq"),
        I32GeS => binary("i32_ge_s"),
        I32GeU => binary("i32_ge_u"),
        I32GtS => binary("i32_gt_s"),
        I32GtU => binary("i32_gt_u"),
        I32LeS => binary("i32_le_s"),
        I32LeU => binary("i32_le_u"),
        I32LtS => binary("i32_lt_s"),
        I32LtU => binary("i32_lt_u"),
        I32Mul => binary("i32_mul"),
        I32Ne => binary("i32_ne"),
        I32Or => binary("i32_or"),
        I32RemS => binary("i32_rem_s"),
        I32RemU => binary("i32_rem_u"),
        I32Rotl => binary("i32_rotl"),
        I32Rotr => binary("i32_rotr"),
        I32Shl => binary("i32_shl"),
        I32ShrS => binary("i32_shr_s"),
        I32ShrU => binary("i32_shr_u"),
        I32Sub => binary("i32_sub"),
        I32Xor => binary("i32_xor"),
        I64Add => binary("i64_add"),
        I64And => binary("i64_and"),
        I64DivS => binary("i64_div_s"),
        I64DivU => binary("i64_div_u"),
        I64Eq => binary("i64_eq"),
        I64GeS => binary("i64_ge_s"),
        I64GeU => binary("i64_ge_u"),
        I64GtS => binary("i64_gt_s"),
        I64GtU => binary("i64_gt_u"),
        I64LeS => binary("i64_le_s"),
        I64LeU => binary("i64_le_u"),
        I64LtS => binary("i64_lt_s"),
        I64LtU => binary("i64_lt_u"),
        I64Mul => binary("i64_mul"),
        I64Ne => binary("i64_ne"),
        I64Or => binary("i64_or"),
        I64RemS => binary("i64_rem_s"),
        I64RemU => binary("i64_rem_u"),
        I64Rotl => binary("i64_rotl"),
        I64Rotr => binary("i64_rotr"),
        I64Shl => binary("i64_shl"),
        I64ShrS => binary("i64_shr_s"),
        I64ShrU => binary("i64_shr_u"),
        I64Sub => binary("i64_sub"),
        I64Xor => binary("i64_xor"),
        I32Load { memarg } => load("i32_load", memarg)?,
        I64Load { memarg } => load("i64_load", memarg)?,
        I32Load8S { memarg } => load("i32_load8_s", memarg)?,
        I32Load8U { memarg } => load("i32_load8_u", memarg)?,
        I32Load16S { memarg } => load("i32_load16_s", memarg)?,
        I32Load16U { memarg } => load("i32_load16_u", memarg)?,
        I64Load8S { memarg } => load("i64_load8_s", memarg)?,
        I64Load8U { memarg } => load("i64_load8_u", memarg)?,
        I64Load16S { memarg } => load("i64_load16_s", memarg)?,
        I64Load16U { memarg } => load("i64_load16_u", memarg)?,
        I64Load32S { memarg } => load("i64_load32_s", memarg)?,
        I64Load32U { memarg } => load("i64_load32_u", memarg)?,
        I32Store { memarg } => store("i32_store", memarg)?,
        I64Store { memarg } => store("i64_store", memarg)?,
        I32Store8 { memarg } => store("i32_store8", memarg)?,
        I32Store16 { memarg } => store("i32_store16", memarg)?,
        I64Store8 { memarg } => store("i64_store8", memarg)?,
        I64Store16 { memarg } => store("i64_store16", memarg)?,
        I64Store32 { memarg } => store("i64_store32", memarg)?,
        MemorySize { mem } => format!("push(memory_size(memory[{mem}]));"),
        MemoryGrow { mem } => format!("replace(1, memory_grow(memory[{mem}], top(0)));"),
        _ => return None,
    })
}

/// Render scalar floating-point instructions as WebAssembly intrinsics.
/// Constants keep their exact bits, including NaN payloads and signed zero.
/// Intrinsics retain Wasm rounding, NaN behavior, and conversion traps.
pub(crate) fn render_float(operator: &Operator<'_>) -> Option<String> {
    use Operator::*;

    Some(match operator {
        F32Const { value } => format!("push(f32_bits(0x{:08x}));", value.bits()),
        F64Const { value } => format!("push(f64_bits(0x{:016x}));", value.bits()),
        F32Abs => unary("f32_abs"),
        F32Neg => unary("f32_neg"),
        F32Ceil => unary("f32_ceil"),
        F32Floor => unary("f32_floor"),
        F32Trunc => unary("f32_trunc"),
        F32Nearest => unary("f32_nearest"),
        F32Sqrt => unary("f32_sqrt"),
        F64Abs => unary("f64_abs"),
        F64Neg => unary("f64_neg"),
        F64Ceil => unary("f64_ceil"),
        F64Floor => unary("f64_floor"),
        F64Trunc => unary("f64_trunc"),
        F64Nearest => unary("f64_nearest"),
        F64Sqrt => unary("f64_sqrt"),
        F32Add => binary("f32_add"),
        F32Sub => binary("f32_sub"),
        F32Mul => binary("f32_mul"),
        F32Div => binary("f32_div"),
        F32Min => binary("f32_min"),
        F32Max => binary("f32_max"),
        F32Copysign => binary("f32_copysign"),
        F64Add => binary("f64_add"),
        F64Sub => binary("f64_sub"),
        F64Mul => binary("f64_mul"),
        F64Div => binary("f64_div"),
        F64Min => binary("f64_min"),
        F64Max => binary("f64_max"),
        F64Copysign => binary("f64_copysign"),
        F32Eq => binary("f32_eq"),
        F32Ne => binary("f32_ne"),
        F32Lt => binary("f32_lt"),
        F32Gt => binary("f32_gt"),
        F32Le => binary("f32_le"),
        F32Ge => binary("f32_ge"),
        F64Eq => binary("f64_eq"),
        F64Ne => binary("f64_ne"),
        F64Lt => binary("f64_lt"),
        F64Gt => binary("f64_gt"),
        F64Le => binary("f64_le"),
        F64Ge => binary("f64_ge"),
        I32TruncF32S => unary("i32_trunc_f32_s"),
        I32TruncF32U => unary("i32_trunc_f32_u"),
        I32TruncF64S => unary("i32_trunc_f64_s"),
        I32TruncF64U => unary("i32_trunc_f64_u"),
        I64TruncF32S => unary("i64_trunc_f32_s"),
        I64TruncF32U => unary("i64_trunc_f32_u"),
        I64TruncF64S => unary("i64_trunc_f64_s"),
        I64TruncF64U => unary("i64_trunc_f64_u"),
        I32TruncSatF32S => unary("i32_trunc_sat_f32_s"),
        I32TruncSatF32U => unary("i32_trunc_sat_f32_u"),
        I32TruncSatF64S => unary("i32_trunc_sat_f64_s"),
        I32TruncSatF64U => unary("i32_trunc_sat_f64_u"),
        I64TruncSatF32S => unary("i64_trunc_sat_f32_s"),
        I64TruncSatF32U => unary("i64_trunc_sat_f32_u"),
        I64TruncSatF64S => unary("i64_trunc_sat_f64_s"),
        I64TruncSatF64U => unary("i64_trunc_sat_f64_u"),
        F32ConvertI32S => unary("f32_convert_i32_s"),
        F32ConvertI32U => unary("f32_convert_i32_u"),
        F32ConvertI64S => unary("f32_convert_i64_s"),
        F32ConvertI64U => unary("f32_convert_i64_u"),
        F64ConvertI32S => unary("f64_convert_i32_s"),
        F64ConvertI32U => unary("f64_convert_i32_u"),
        F64ConvertI64S => unary("f64_convert_i64_s"),
        F64ConvertI64U => unary("f64_convert_i64_u"),
        F32DemoteF64 => unary("f32_demote_f64"),
        F64PromoteF32 => unary("f64_promote_f32"),
        I32ReinterpretF32 => unary("i32_reinterpret_f32"),
        I64ReinterpretF64 => unary("i64_reinterpret_f64"),
        F32ReinterpretI32 => unary("f32_reinterpret_i32"),
        F64ReinterpretI64 => unary("f64_reinterpret_i64"),
        F32Load { memarg } => load("f32_load", memarg)?,
        F64Load { memarg } => load("f64_load", memarg)?,
        F32Store { memarg } => store("f32_store", memarg)?,
        F64Store { memarg } => store("f64_store", memarg)?,
        _ => return None,
    })
}

fn unary(name: &str) -> String {
    format!("replace(1, {name}(top(0)));")
}

fn binary(name: &str) -> String {
    format!("replace(2, {name}(top(1), top(0)));")
}

// Address operands keep their Wasm width, which the selected memory determines.
// The memory intrinsic bounds-checks the sum of the address and unsigned offset.
// The ordinary load and store alignment immediate is advisory.
fn load(name: &str, memarg: &MemArg) -> Option<String> {
    let MemArg {
        target: MemArgTarget::Memory(memory),
        ordering: None,
        offset,
        ..
    } = memarg
    else {
        return None;
    };
    Some(format!(
        "replace(1, {name}(memory[{memory}], top(0), u64(0x{offset:016x})));"
    ))
}

fn store(name: &str, memarg: &MemArg) -> Option<String> {
    let MemArg {
        target: MemArgTarget::Memory(memory),
        ordering: None,
        offset,
        ..
    } = memarg
    else {
        return None;
    };
    Some(format!(
        "{name}(memory[{memory}], top(1), u64(0x{offset:016x}), top(0)); pop_n(2);"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_operands_preserve_index_unsigned_offset_and_stack_order() {
        let memarg = MemArg {
            align: 0,
            max_align: 1,
            target: MemArgTarget::Memory(2),
            ordering: None,
            offset: u64::MAX,
        };

        assert_eq!(
            render(&Operator::I64Load16S { memarg }).as_deref(),
            Some("replace(1, i64_load16_s(memory[2], top(0), u64(0xffffffffffffffff)));")
        );
        assert_eq!(
            render(&Operator::I64Store16 { memarg }).as_deref(),
            Some("i64_store16(memory[2], top(1), u64(0xffffffffffffffff), top(0)); pop_n(2);")
        );
    }
}
