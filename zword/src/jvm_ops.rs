use crate::jvm::{
    JvmConstantValue, JvmError, JvmInstruction, JvmMemberRef, JvmMethod, JvmName, JvmOperand,
    JvmReferences, JvmSignature, JvmValueKind,
};
use JvmValueKind::{Double, Float, Int, Long, Reference};

pub(crate) struct JvmEffect {
    pub pops: Vec<JvmValueKind>,
    pub pushes: Vec<JvmValueKind>,
    pub action: JvmAction,
    pub diagnostic: Option<String>,
}

pub(crate) enum JvmAction {
    Nop,
    Literal(String),
    Load(usize),
    Store(usize),
    Increment(usize, i16),
    Compute {
        mnemonic: &'static str,
        operands: Vec<String>,
    },
    Branch,
    Switch,
    Return,
    Throw,
    Shuffle(u8),
}

impl JvmEffect {
    fn new(action: JvmAction, pops: &[JvmValueKind], pushes: &[JvmValueKind]) -> Self {
        Self {
            action,
            pops: pops.to_vec(),
            pushes: pushes.to_vec(),
            diagnostic: None,
        }
    }
}

const NUMERIC_KINDS: [JvmValueKind; 4] = [Int, Long, Float, Double];
const LOCAL_KINDS: [JvmValueKind; 5] = [Int, Long, Float, Double, Reference];
const ARRAY_KINDS: [JvmValueKind; 8] = [Int, Long, Float, Double, Reference, Int, Int, Int];
const WIDE_MNEMONICS: [&str; 5] = ["iload", "lload", "fload", "dload", "aload"];
const WIDE_STORES: [&str; 5] = ["istore", "lstore", "fstore", "dstore", "astore"];

pub(crate) fn classify(
    row: &JvmInstruction,
    method: &JvmMethod,
    signature: &JvmSignature,
    refs: &JvmReferences<'_>,
    dynamic: bool,
) -> Result<Option<JvmEffect>, JvmError> {
    use JvmAction::{Branch, Nop, Return, Shuffle, Switch, Throw};
    let opcode = row.opcode;
    let effect = match opcode {
        0x00 => JvmEffect::new(Nop, &[], &[]),
        0x01 => literal(Reference, "null".to_owned()),
        0x02..=0x08 => literal(Int, (i16::from(opcode) - 3).to_string()),
        0x09..=0x0a => literal(Long, format!("{}L", opcode - 0x09)),
        0x0b..=0x0d => literal(Float, format!("{}.0f", opcode - 0x0b)),
        0x0e..=0x0f => literal(Double, format!("{}.0d", opcode - 0x0e)),
        0x10..=0x11 => literal(Int, immediate(row)?.to_string()),
        0x12..=0x14 => constant(row, refs, dynamic)?,
        0x15..=0x2d | 0x36..=0x4e | 0x84 | 0xc4 => return local(row, method),
        0x2e..=0x35 => compute(
            row,
            &[Reference, Int],
            &[ARRAY_KINDS[usize::from(opcode - 0x2e)]],
            Vec::new(),
        ),
        0x4f..=0x56 => compute(
            row,
            &[Reference, Int, ARRAY_KINDS[usize::from(opcode - 0x4f)]],
            &[],
            Vec::new(),
        ),
        0x57..=0x5f => JvmEffect::new(Shuffle(opcode), &[], &[]),
        0x60..=0x77 => {
            let kind = NUMERIC_KINDS[usize::from((opcode - 0x60) % 4)];
            let arity = if opcode >= 0x74 { 1 } else { 2 };
            compute(row, &[kind; 2][..arity], &[kind], Vec::new())
        }
        0x78..=0x83 => {
            let kind = NUMERIC_KINDS[usize::from((opcode - 0x78) % 2)];
            let rhs = if opcode < 0x7e { Int } else { kind };
            compute(row, &[kind, rhs], &[kind], Vec::new())
        }
        0x85..=0x93 => {
            const CONVERSIONS: [(JvmValueKind, JvmValueKind); 15] = [
                (Int, Long),
                (Int, Float),
                (Int, Double),
                (Long, Int),
                (Long, Float),
                (Long, Double),
                (Float, Int),
                (Float, Long),
                (Float, Double),
                (Double, Int),
                (Double, Long),
                (Double, Float),
                (Int, Int),
                (Int, Int),
                (Int, Int),
            ];
            let (source, destination) = CONVERSIONS[usize::from(opcode - 0x85)];
            compute(row, &[source], &[destination], Vec::new())
        }
        0x94 => compute(row, &[Long, Long], &[Int], Vec::new()),
        0x95..=0x96 => compute(row, &[Float, Float], &[Int], Vec::new()),
        0x97..=0x98 => compute(row, &[Double, Double], &[Int], Vec::new()),
        0x99..=0x9e => JvmEffect::new(Branch, &[Int], &[]),
        0x9f..=0xa4 => JvmEffect::new(Branch, &[Int, Int], &[]),
        0xa5..=0xa6 => JvmEffect::new(Branch, &[Reference, Reference], &[]),
        0xa7 | 0xc8 => JvmEffect::new(Branch, &[], &[]),
        0xaa..=0xab => JvmEffect::new(Switch, &[Int], &[]),
        0xac..=0xb1 => {
            let kind = LOCAL_KINDS.get(usize::from(opcode - 0xac)).copied();
            if kind != signature.result {
                return Err(malformed(
                    row,
                    "return opcode disagrees with the method descriptor",
                ));
            }
            JvmEffect::new(Return, kind.as_slice(), &[])
        }
        0xb2..=0xb5 => field(row, refs)?,
        0xb6..=0xb9 => invoke(row, refs)?,
        0xba if dynamic => dynamic_operation(row, refs, pool_operand(row)?.0)?,
        0xbb | 0xbd | 0xc0 | 0xc1 | 0xc5 => class_operation(row, refs)?,
        0xbc => {
            let code = immediate(row)?;
            let kind = match code {
                4 => "boolean",
                5 => "char",
                6 => "float",
                7 => "double",
                8 => "byte",
                9 => "short",
                10 => "int",
                11 => "long",
                _ => return Err(malformed(row, "invalid newarray element type")),
            };
            compute(row, &[Int], &[Reference], vec![kind.to_owned()])
        }
        0xbe => compute(row, &[Reference], &[Int], Vec::new()),
        0xbf => JvmEffect::new(Throw, &[Reference], &[]),
        0xc2..=0xc3 => compute(row, &[Reference], &[], Vec::new()),
        0xc6..=0xc7 => JvmEffect::new(Branch, &[Reference], &[]),
        _ => return Ok(None),
    };
    Ok(Some(effect))
}

fn dynamic_operation(
    row: &JvmInstruction,
    refs: &JvmReferences<'_>,
    index: u16,
) -> Result<JvmEffect, JvmError> {
    let site = refs.dynamic_site(index, row.file_offset)?;
    if site.is_constant != (row.opcode != 0xba) {
        return Err(malformed(
            row,
            "dynamic linkage entry disagrees with the opcode",
        ));
    }
    if site.is_constant {
        let kind = site
            .signature
            .result
            .ok_or_else(|| malformed(row, "dynamic constant is missing its result type"))?;
        if (row.opcode == 0x14) != (kind.slots() == 2) {
            return Err(malformed(
                row,
                "ldc opcode disagrees with the dynamic constant category",
            ));
        }
    }
    let (operands, diagnostic) = crate::jvm_dynamic::symbolic_operands(index, &site);
    let mut effect = compute(
        row,
        &site.signature.parameters,
        site.signature.result.as_slice(),
        operands,
    );
    effect.diagnostic = diagnostic;
    Ok(effect)
}

fn local(row: &JvmInstruction, method: &JvmMethod) -> Result<Option<JvmEffect>, JvmError> {
    use JvmAction::{Increment, Load, Store};
    let (kind, index, action) = match row.opcode {
        0x1a..=0x2d => {
            let normalized = usize::from(row.opcode - 0x1a);
            let index = normalized % 4;
            (LOCAL_KINDS[normalized / 4], index, Load(index))
        }
        0x3b..=0x4e => {
            let normalized = usize::from(row.opcode - 0x3b);
            let index = normalized % 4;
            (LOCAL_KINDS[normalized / 4], index, Store(index))
        }
        _ => {
            let Some(JvmOperand::Local {
                index,
                increment,
                wide_mnemonic,
            }) = &row.operand
            else {
                return Err(malformed(row, "missing local variable operand"));
            };
            let index = usize::from(*index);
            let mnemonic = wide_mnemonic.unwrap_or(row.mnemonic);
            match mnemonic {
                "iinc" => {
                    let amount =
                        increment.ok_or_else(|| malformed(row, "missing iinc increment"))?;
                    (Int, index, Increment(index, amount))
                }
                "ret" => return Ok(None),
                _ => {
                    if let Some(position) = WIDE_MNEMONICS
                        .iter()
                        .position(|&candidate| candidate == mnemonic)
                    {
                        (LOCAL_KINDS[position], index, Load(index))
                    } else if let Some(position) = WIDE_STORES
                        .iter()
                        .position(|&candidate| candidate == mnemonic)
                    {
                        (LOCAL_KINDS[position], index, Store(index))
                    } else {
                        return Err(malformed(row, "invalid local variable opcode"));
                    }
                }
            }
        }
    };
    let max_locals = method
        .code
        .as_ref()
        .ok_or_else(|| malformed(row, "missing method code"))?
        .max_locals;
    if index + kind.slots() > usize::from(max_locals) {
        return Err(malformed(row, "local variable exceeds max_locals"));
    }
    let effect = match action {
        Load(_) => JvmEffect::new(action, &[], &[kind]),
        Store(_) => JvmEffect::new(action, &[kind], &[]),
        _ => JvmEffect::new(action, &[], &[]),
    };
    Ok(Some(effect))
}

fn constant(
    row: &JvmInstruction,
    refs: &JvmReferences<'_>,
    dynamic: bool,
) -> Result<JvmEffect, JvmError> {
    let (index, _) = pool_operand(row)?;
    if dynamic && refs.is_dynamic_constant(index) {
        return dynamic_operation(row, refs, index);
    }
    let (kind, value) = match refs.constant(index, row.file_offset)? {
        JvmConstantValue::Integer(value) => (Int, value.to_string()),
        JvmConstantValue::FloatBits(value) => (Float, format!("float_bits(0x{value:08x})")),
        JvmConstantValue::Long(value) => (Long, format!("{value}L")),
        JvmConstantValue::DoubleBits(value) => (Double, format!("double_bits(0x{value:016x})")),
        JvmConstantValue::String(name) => (Reference, format!("string({})", preview(&name))),
        JvmConstantValue::Class(name) => (Reference, format!("class({})", preview(&name))),
    };
    if (row.opcode == 0x14) != (kind.slots() == 2) {
        return Err(malformed(
            row,
            "ldc opcode disagrees with the constant pool category",
        ));
    }
    Ok(compute(row, &[], &[kind], vec![format!("#{index}"), value]))
}

fn field(row: &JvmInstruction, refs: &JvmReferences<'_>) -> Result<JvmEffect, JvmError> {
    let (index, _) = pool_operand(row)?;
    let (member, kind) = refs.field(index, row.file_offset)?;
    let operands = member_operands(index, &member);
    Ok(match row.opcode {
        0xb2 => compute(row, &[], &[kind], operands),
        0xb3 => compute(row, &[kind], &[], operands),
        0xb4 => compute(row, &[Reference], &[kind], operands),
        _ => compute(row, &[Reference, kind], &[], operands),
    })
}

fn invoke(row: &JvmInstruction, refs: &JvmReferences<'_>) -> Result<JvmEffect, JvmError> {
    let (index, count) = pool_operand(row)?;
    let (member, signature) = refs.method(index, row.file_offset)?;
    match row.opcode {
        0xb6 if member.interface => {
            return Err(malformed(row, "invokevirtual requires a Methodref"));
        }
        0xb9 if !member.interface => {
            return Err(malformed(
                row,
                "invokeinterface requires an InterfaceMethodref",
            ));
        }
        _ => {}
    }
    let mut pops = Vec::with_capacity(signature.parameters.len() + 1);
    if row.opcode != 0xb8 {
        pops.push(Reference);
    }
    pops.extend(signature.parameters);
    let slots: usize = pops.iter().map(|kind| kind.slots()).sum();
    if slots > 255 || (row.opcode == 0xb9 && count.map(usize::from) != Some(slots)) {
        return Err(malformed(
            row,
            "invocation argument slots disagree with the descriptor or operand",
        ));
    }
    Ok(compute(
        row,
        &pops,
        signature.result.as_slice(),
        member_operands(index, &member),
    ))
}

fn class_operation(row: &JvmInstruction, refs: &JvmReferences<'_>) -> Result<JvmEffect, JvmError> {
    let (index, extra) = pool_operand(row)?;
    let name = refs.class(index, row.file_offset)?;
    let mut operands = vec![format!("#{index}"), preview(&name)];
    Ok(match row.opcode {
        0xbb => {
            if name.value.starts_with('[') {
                return Err(malformed(row, "new requires a non-array class"));
            }
            compute(row, &[], &[Reference], operands)
        }
        0xbd => compute(row, &[Int], &[Reference], operands),
        0xc0 => compute(row, &[Reference], &[Reference], operands),
        0xc1 => compute(row, &[Reference], &[Int], operands),
        _ => {
            let dimensions = extra
                .filter(|&value| value != 0)
                .ok_or_else(|| malformed(row, "missing multianewarray dimensions"))?;
            let rank = name.value.bytes().take_while(|&byte| byte == b'[').count();
            if usize::from(dimensions) > rank {
                if name.truncated && rank == name.value.len() {
                    return Err(JvmError::Unsupported(format!(
                        "cannot determine array rank at file offset {:#x}",
                        row.file_offset
                    )));
                }
                return Err(malformed(
                    row,
                    "multianewarray dimensions exceed the array rank",
                ));
            }
            operands.push(dimensions.to_string());
            compute(
                row,
                &vec![Int; usize::from(dimensions)],
                &[Reference],
                operands,
            )
        }
    })
}

fn member_operands(index: u16, member: &JvmMemberRef) -> Vec<String> {
    vec![
        format!("#{index}"),
        preview(&member.owner),
        preview(&member.name),
        preview(&member.descriptor),
    ]
}

fn preview(name: &JvmName) -> String {
    const LIMIT: usize = 48;
    let mut chars = name.value.chars();
    let value: String = chars.by_ref().take(LIMIT).collect();
    if name.truncated || chars.next().is_some() {
        format!("{value:?}…")
    } else {
        format!("{value:?}")
    }
}

fn compute(
    row: &JvmInstruction,
    pops: &[JvmValueKind],
    pushes: &[JvmValueKind],
    operands: Vec<String>,
) -> JvmEffect {
    JvmEffect::new(
        JvmAction::Compute {
            mnemonic: row.mnemonic,
            operands,
        },
        pops,
        pushes,
    )
}

fn literal(kind: JvmValueKind, value: String) -> JvmEffect {
    JvmEffect::new(JvmAction::Literal(value), &[], &[kind])
}

fn immediate(row: &JvmInstruction) -> Result<i16, JvmError> {
    match row.operand {
        Some(JvmOperand::Immediate { value }) => Ok(value),
        _ => Err(malformed(row, "missing immediate operand")),
    }
}

fn pool_operand(row: &JvmInstruction) -> Result<(u16, Option<u8>), JvmError> {
    match row.operand {
        Some(JvmOperand::ConstantPool { index, extra }) => Ok((index, extra)),
        _ => Err(malformed(row, "missing constant pool operand")),
    }
}

fn malformed(row: &JvmInstruction, message: &str) -> JvmError {
    JvmError::Malformed(format!("{message} at file offset {:#x}", row.file_offset))
}
