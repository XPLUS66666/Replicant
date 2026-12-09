//! Pure values with one reader in another block, printed at that reader.
//!
//! `uint64_t v3 = v1 + v2 * 8; if (c) { *(uint64_t*)v3 = 0; }` prints as
//! `if (c) { *(uint64_t*)(v1 + v2 * 8) = 0; }`. A value read once in its
//! own block is already folded into its reader (`emit`); one whose single
//! reader is in another block got a variable of its own. It is printed at
//! the reader instead when doing so reads the same operands:
//!
//! - the operation is pure arithmetic, a comparison, a width conversion or
//!   a conditional value of integers (no load, call or effect), and
//! - every operand never changes once defined: a constant, an entry value,
//!   a value already printed in place, or a variable assigned only where
//!   its value is defined (not a join variable).
//!
//! The reader is dominated by the value's definition and the definition by
//! each operand's, so on every path to the reader each operand's last
//! assignment came before the value's last evaluation (the argument of
//! `emit::inline_conversions`): evaluating the expression at the reader
//! gives the value it had. The expression is bounded in size so that the
//! reader stays readable; nothing is printed twice.
//!
//! Under the readable-declarations layer (`declared`) an operand may also be
//! a pure operation folded into the value in its own block (`Kind::Fold`)
//! whose operands meet the same rules, to any depth within the bound: it
//! is printed at the reader with the value. `uint64_t v2 = (uint32_t)rcx;`
//! read once after a branch is `(uint32_t)rcx` there.

use super::emit::{Kind, VarInfo};
use super::hir::{Class, Function, Op, ValueId};
use super::limits::{Budget, LimitHit};

/// Nodes of an expression printed at its one reader instead of through a
/// variable.
const MAX_NODES: u8 = 10;

const NONE: u32 = u32::MAX;

/// Mark such values `Kind::Trivial`, with no variable. `uses` counts the
/// printed reads of each value; `rpo` orders the blocks so that operands
/// are decided before their readers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inline_single_use(
    function: &Function,
    rpo: &[u32],
    uses: &[u32],
    kind: &mut [Kind],
    var_of: &mut [u32],
    vars: &[VarInfo],
    declared: bool,
    budget: &mut Budget,
) -> Result<(), LimitHit> {
    let fixed = |id: ValueId, kind: &[Kind], var_of: &[u32]| match kind[id as usize] {
        Kind::Leaf | Kind::Trivial => true,
        Kind::Var | Kind::Bound => {
            let var = var_of[id as usize];
            var != NONE && !vars[var as usize].web
        }
        _ => false,
    };
    // Nodes each expression printed in place prints.
    let mut size = vec![1u8; function.values.len()];
    for &block in rpo {
        for &id in &function.blocks[block as usize].body {
            budget.spend(1)?;
            let slot = id as usize;
            let value = function.value(id);
            let var = var_of[slot];
            if kind[slot] != Kind::Var
                || var == NONE
                || vars[var as usize].web
                || uses[slot] != 1
                || value.class != Class::Int
            {
                continue;
            }
            let mut operands: [Option<ValueId>; 3] = [None; 3];
            match value.op {
                Op::Bin(_, a, b) | Op::Cmp { a, b, .. } => {
                    operands[0] = Some(a);
                    operands[1] = Some(b);
                }
                Op::Not(v) | Op::Neg(v) | Op::Ext { v, .. } | Op::Extract { v, .. } => {
                    operands[0] = Some(v);
                }
                Op::Insert { into, v, .. } => {
                    operands[0] = Some(into);
                    operands[1] = Some(v);
                }
                Op::Select { c, t, f } => {
                    operands = [Some(c), Some(t), Some(f)];
                }
                _ => continue,
            }
            let mut total = 1u8;
            let mut ok = true;
            let mut parts: Vec<ValueId> = Vec::new();
            for operand in operands.into_iter().flatten() {
                if declared
                    && kind[operand as usize] == Kind::Fold
                    && let Some(nodes) =
                        folded_part(function, operand, kind, var_of, vars, &mut parts, 0)
                {
                    total = total.saturating_add(nodes);
                    continue;
                }
                if function.value(operand).class != Class::Int || !fixed(operand, kind, var_of) {
                    ok = false;
                    break;
                }
                // A load printed at each of its readers is not stacked on
                // top of another value printed in place.
                if kind[operand as usize] == Kind::Trivial
                    && matches!(function.value(operand).op, Op::Load { .. })
                {
                    ok = false;
                    break;
                }
                total = total.saturating_add(size[operand as usize]);
            }
            if !ok || total > MAX_NODES {
                continue;
            }
            for part in parts {
                kind[part as usize] = Kind::Trivial;
                var_of[part as usize] = NONE;
            }
            size[slot] = total;
            kind[slot] = Kind::Trivial;
            var_of[slot] = NONE;
        }
    }
    Ok(())
}

/// Nodes of a pure integer operation folded into its one reader in its own
/// block (`Kind::Fold`) whose operands never change once defined, with the
/// folded operations it prints in `parts`; `None` when it reads anything
/// else (a load, a call, a join variable).
fn folded_part(
    function: &Function,
    id: ValueId,
    kind: &[Kind],
    var_of: &[u32],
    vars: &[VarInfo],
    parts: &mut Vec<ValueId>,
    depth: u8,
) -> Option<u8> {
    if depth > MAX_NODES {
        return None;
    }
    let value = function.value(id);
    if value.class != Class::Int {
        return None;
    }
    match kind[id as usize] {
        Kind::Leaf => return Some(1),
        Kind::Trivial if !matches!(value.op, Op::Load { .. }) => return Some(1),
        Kind::Var | Kind::Bound => {
            let var = var_of[id as usize];
            return (var != NONE && !vars[var as usize].web).then_some(1);
        }
        Kind::Fold => {}
        _ => return None,
    }
    let mut operands: [Option<ValueId>; 3] = [None; 3];
    match value.op {
        Op::Bin(_, a, b) | Op::Cmp { a, b, .. } => {
            operands[0] = Some(a);
            operands[1] = Some(b);
        }
        Op::Not(v) | Op::Neg(v) | Op::Ext { v, .. } | Op::Extract { v, .. } => {
            operands[0] = Some(v);
        }
        Op::Insert { into, v, .. } => {
            operands[0] = Some(into);
            operands[1] = Some(v);
        }
        Op::Select { c, t, f } => operands = [Some(c), Some(t), Some(f)],
        _ => return None,
    }
    let mut total = 1u8;
    for operand in operands.into_iter().flatten() {
        let nodes = folded_part(function, operand, kind, var_of, vars, parts, depth + 1)?;
        total = total.saturating_add(nodes);
    }
    if total > MAX_NODES {
        return None;
    }
    parts.push(id);
    Some(total)
}
