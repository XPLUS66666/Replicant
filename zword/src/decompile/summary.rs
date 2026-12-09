//! Local function summary: what one function's own body says about its
//! interface, with no knowledge of its callers or callees.
//!
//! A parameter is an argument location of the image's convention whose
//! entry value the function really uses. The return value is what reaches
//! the convention's return register at each return. A register is
//! preserved when the value at every return is the entry value itself;
//! only registers the body mentions are listed.
//! All of it is inference from one body: a parameter the function never
//! reads is not seen, and a register saved to the stack and restored is
//! not proven preserved until stack slots are tracked.

use serde::{Deserialize, Serialize};

use crate::ir::CallConvention;
use crate::ssa::Variable;

use super::calls::{
    CallTable, argument_registers, entry_stack_offset, incoming_stack_base, stack_pointer,
};
use super::confidence::Confidence;
use super::emit::{printed_operands, terminator_operands};
use super::hir::{Function, Op, RetLoc, Terminator, ValueId, VarId};

pub const SUMMARY_SCHEMA_VERSION: u32 = 1;
/// Most stack parameters one summary lists.
pub const MAX_STACK_PARAMETERS: usize = 12;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ParamPlace {
    Register(VarId),
    /// Bytes above the stack pointer at function entry.
    Stack {
        offset: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Param {
    pub place: ParamPlace,
    /// The register's name, or `stack_<offset>`.
    pub name: String,
    /// `Medium` for a location the body uses; `Low` for one listed only
    /// because a later location is used.
    pub confidence: Confidence,
}

/// Whether returns leave a value of the function's own making in the
/// return register.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Returns {
    /// Every return does.
    Value,
    /// Some returns do; the others leave the entry value or an unknown.
    Sometimes,
    /// No return does.
    Nothing,
    /// The function has no return.
    NoReturn,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionSummary {
    pub schema: u32,
    pub entry: u64,
    /// The function's own name, when a table of the image names its entry.
    /// Set by the caller that has the name source; `summarize` sees only
    /// the body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The convention the parameters and the return value assume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convention: Option<CallConvention>,
    pub params: Vec<Param>,
    pub returns: Returns,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_register: Option<String>,
    /// Registers whose value at every return is their entry value.
    pub preserved: Vec<String>,
    /// Bytes the returns pop beyond the return address, when all agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_pop_bytes: Option<u16>,
    pub return_count: u32,
    pub call_count: u32,
    pub tail_call_count: u32,
}

fn register(function: &Function, root: &str) -> Option<VarId> {
    function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root: name } if name == root))
        .map(|index| index as VarId)
}

/// Mark every value the function really reads: everything reached from
/// its stores, calls and other effects and from what its exits show.
///
/// A candidate argument list or an exit's observation only says a value
/// could be read; a recovered argument, an operand, a condition or a
/// returned value does read it. A join is read only when something reads
/// the join: a loop that merges an argument register's entry value with
/// what a call left in it, for the sake of a later call that shows no such
/// argument, does not read the register.
fn real_uses(function: &Function, calls: &CallTable) -> Vec<bool> {
    let mut used = vec![false; function.values.len()];
    let mut work: Vec<ValueId> = Vec::new();
    let mark = |id: ValueId, used: &mut Vec<bool>, work: &mut Vec<ValueId>| {
        if let Some(slot) = used.get_mut(id as usize)
            && !std::mem::replace(slot, true)
        {
            work.push(id);
        }
    };
    let mut operands = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        for &id in &block.body {
            if function.is_root(id) {
                mark(id, &mut used, &mut work);
            }
        }
        terminator_operands(function, calls, index as u32, &mut operands);
        for &operand in &operands {
            mark(operand, &mut used, &mut work);
        }
        if let Terminator::Return {
            target: Some(target),
            ..
        } = &block.term
        {
            mark(*target, &mut used, &mut work);
        }
    }
    while let Some(id) = work.pop() {
        match &function.value(id).op {
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs.iter() {
                    mark(input, &mut used, &mut work);
                }
            }
            Op::Result { of, .. } | Op::CallResult { call: of, .. } => {
                mark(*of, &mut used, &mut work);
            }
            _ => {
                printed_operands(function, calls, id, &mut operands);
                for &operand in &operands {
                    mark(operand, &mut used, &mut work);
                }
            }
        }
    }
    used
}

/// Summarise a simplified function under the convention of its image.
///
/// With `float_parameters` (semantic row 74) a Microsoft x64 function's
/// parameter at a position is its XMM register when the body reads that
/// register's entry value and not the integer register's: the convention
/// passes the argument of a position in one of the two.
pub fn summarize(
    function: &Function,
    calls: &CallTable,
    convention: Option<CallConvention>,
    float_parameters: bool,
) -> FunctionSummary {
    let used = real_uses(function, calls);
    let live_in = |var: VarId| {
        function
            .values
            .iter()
            .position(|value| matches!(value.op, Op::LiveIn(same) if same == var))
    };
    let mut params = Vec::new();
    if let Some(convention) = convention {
        let registers = argument_registers(convention);
        let read: Vec<Option<(VarId, bool)>> = registers
            .iter()
            .map(|root| {
                let var = register(function, root)?;
                Some((var, live_in(var).is_some_and(|value| used[value])))
            })
            .collect();
        let count = read
            .iter()
            .rposition(|entry| entry.is_some_and(|(_, used)| used))
            .map_or(0, |last| last + 1);
        // The XMM register of each position whose entry value the body
        // reads while it does not read the integer register's.
        let floats: Vec<Option<VarId>> =
            if float_parameters && convention == CallConvention::MicrosoftX64 {
                super::ssa_build::MICROSOFT_X64_FLOAT_ARGUMENTS
                    .iter()
                    .enumerate()
                    .map(|(index, root)| {
                        let var = register(function, root)?;
                        let integer = read
                            .get(index)
                            .copied()
                            .flatten()
                            .is_some_and(|(_, used)| used);
                        (!integer && live_in(var).is_some_and(|value| used[value])).then_some(var)
                    })
                    .collect()
            } else {
                Vec::new()
            };
        let count = count.max(
            floats
                .iter()
                .rposition(Option::is_some)
                .map_or(0, |last| last + 1),
        );
        for (index, root) in registers.iter().enumerate().take(count) {
            if let Some(var) = floats.get(index).copied().flatten() {
                params.push(Param {
                    place: ParamPlace::Register(var),
                    name: function.var_name(var),
                    confidence: Confidence::Medium,
                });
                continue;
            }
            let (var, confidence) = match read[index] {
                Some((var, true)) => (Some(var), Confidence::Medium),
                Some((var, false)) => (Some(var), Confidence::Low),
                None => (None, Confidence::Low),
            };
            params.push(Param {
                // A register the body never mentions has no variable; the
                // gap is still a parameter position.
                place: ParamPlace::Register(var.unwrap_or(VarId::MAX)),
                name: (*root).to_owned(),
                confidence,
            });
        }
        // Stack parameters: slots above the incoming base that the body
        // loads and never stores. They follow a full set of register
        // parameters, which the heuristic adds at low confidence.
        if let (Some(base), Some(sp)) = (
            incoming_stack_base(convention),
            stack_pointer(convention).and_then(|root| register(function, root)),
        ) {
            let mut loaded = vec![false; MAX_STACK_PARAMETERS];
            let mut stored = vec![false; MAX_STACK_PARAMETERS];
            let word = super::calls::stack_argument_slot_bytes(convention);
            let slot = |address: ValueId| {
                let relative = entry_stack_offset(function, address, sp)?.checked_sub(base)?;
                (relative >= 0
                    && relative % word == 0
                    && (relative / word) < MAX_STACK_PARAMETERS as i64)
                    .then_some((relative / word) as usize)
            };
            for value in &function.values {
                match &value.op {
                    Op::Load { addr, .. } => {
                        if let Some(index) = slot(*addr) {
                            loaded[index] = true;
                        }
                    }
                    Op::Store { addr, .. } => {
                        if let Some(index) = slot(*addr) {
                            stored[index] = true;
                        }
                    }
                    _ => {}
                }
            }
            let stack = (0..MAX_STACK_PARAMETERS)
                .rposition(|index| loaded[index] && !stored[index])
                .map_or(0, |last| last + 1);
            if stack > 0 {
                for (index, root) in registers.iter().enumerate().skip(params.len()) {
                    params.push(Param {
                        place: ParamPlace::Register(read[index].map_or(VarId::MAX, |(var, _)| var)),
                        name: (*root).to_owned(),
                        confidence: Confidence::Low,
                    });
                }
                for index in 0..stack {
                    let offset = (base + word * index as i64) as u32;
                    params.push(Param {
                        place: ParamPlace::Stack { offset },
                        name: format!("stack_{offset:x}"),
                        confidence: Confidence::Low,
                    });
                }
            }
        }
    }

    let mut return_count = 0u32;
    let mut tail_call_count = 0u32;
    let mut with_value = 0u32;
    let mut return_register = None;
    let mut pops: Option<Option<u16>> = None;
    let mut preserved: Option<Vec<VarId>> = None;
    for block in &function.blocks {
        let values = match &block.term {
            Terminator::Return {
                values,
                stack_pop_bytes,
                ..
            } => {
                return_count += 1;
                pops = Some(match pops {
                    None => Some(*stack_pop_bytes),
                    Some(Some(known)) if known == *stack_pop_bytes => Some(known),
                    Some(_) => None,
                });
                if let Some((RetLoc::Vector(var), _)) = super::emit::returned_at(function, values) {
                    // The return shows XMM0's value.
                    return_register = Some(function.var_name(var));
                    with_value += 1;
                } else if let Some(&(RetLoc::Integer(var), value)) = values
                    .iter()
                    .find(|(loc, _)| matches!(loc, RetLoc::Integer(_)))
                {
                    return_register = Some(function.var_name(var));
                    if returned_value(function, var, value) {
                        with_value += 1;
                    }
                }
                values
            }
            Terminator::TailCall { values, .. } => {
                tail_call_count += 1;
                values
            }
            _ => continue,
        };
        let here: Vec<VarId> = values
            .iter()
            .filter_map(|&(loc, value)| match loc {
                RetLoc::Preserved(var)
                    if matches!(function.value(value).op, Op::LiveIn(same) if same == var) =>
                {
                    Some(var)
                }
                _ => None,
            })
            .collect();
        preserved = Some(match preserved {
            None => here,
            Some(known) => known.into_iter().filter(|var| here.contains(var)).collect(),
        });
    }
    let returns = if return_count == 0 {
        Returns::NoReturn
    } else if with_value == return_count {
        Returns::Value
    } else if with_value == 0 {
        Returns::Nothing
    } else {
        Returns::Sometimes
    };
    let call_count = calls.calls.iter().filter(|call| !call.tail).count() as u32;
    // A tail-called function's result is this function's result, so a
    // function whose only exits are tail calls returns what they return.
    let returns = match (returns, tail_call_count) {
        (Returns::NoReturn, 1..) => Returns::Sometimes,
        (returns, _) => returns,
    };
    FunctionSummary {
        schema: SUMMARY_SCHEMA_VERSION,
        entry: function.entry,
        name: None,
        convention,
        params,
        returns,
        return_register,
        preserved: preserved
            .unwrap_or_default()
            .into_iter()
            .map(|var| function.var_name(var))
            .collect(),
        stack_pop_bytes: pops.flatten(),
        return_count,
        call_count,
        tail_call_count,
    }
}

/// Whether the value reaching the return register at a return is one the
/// function produced on every path: not the register's own entry value,
/// not an unbound result, and not a join that some path reaches with either. A
/// function that leaves the register alone on one path does not return a
/// value a caller could use.
pub fn returned_value(function: &Function, var: VarId, value: ValueId) -> bool {
    let mut seen: Vec<ValueId> = Vec::new();
    let mut work = vec![(value, 0u8)];
    while let Some((id, depth)) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        match &function.value(id).op {
            // An explicit DIT read after a clobber still produces a return
            // value. Its operand is unknown rather than an untouched result
            // register, so the printer keeps it visible.
            Op::Unknown { var: source, .. }
                if matches!(
                    &function.vars[usize::from(*source)].variable,
                    Variable::Register { root } if root == "dit"
                ) => {}
            Op::Unknown { .. } => return false,
            Op::LiveIn(same) if *same == var => return false,
            Op::Phi { inputs, .. } if depth < 8 && seen.len() < 64 => {
                work.extend(inputs.iter().map(|&(_, input)| (input, depth + 1)));
            }
            _ => {}
        }
    }
    true
}
