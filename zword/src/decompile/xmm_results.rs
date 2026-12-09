//! Floating-point results the pseudocode of a Microsoft x64 function does
//! not show.
//!
//! The native pipeline observes the integer return register at a return and
//! the integer argument registers at a call. It observes no XMM register
//! there, so a value a function leaves in XMM0 when it returns, or in XMM0
//! to XMM3 when it calls, is dead to the pipeline and absent from the text
//! unless something else the text shows reads it. A function whose text
//! leaves such a value out must not be reported complete.
//!
//! This pass works on the lifted IR alone. A definition of an XMM register
//! is *shown* when, before the register is overwritten on some path, an
//! instruction reads it and writes memory, a general register, a segment
//! base or the flags, or reads it into another XMM definition that is
//! shown. A call shows none of its XMM inputs. A definition of XMM0 to XMM3
//! that is not shown and reaches a call or a jump out of the function is
//! reported as a floating-point call argument; one of XMM0 that reaches a
//! return is reported as a floating-point return value. A call ends the
//! volatile registers XMM0 to XMM5: what they hold afterwards is the
//! callee's, and the text shows the call.
//!
//! Semantic row 74 renders such a value where it is needed: the builder
//! lists the register among a call's candidate arguments, or observes XMM0
//! at a return, at exactly the places [`sites`] gives, and call recovery
//! and the printer show it under the convention's positional rule (the
//! Nth argument is in the Nth integer register or in XMM N). [`discharge`]
//! then runs the analysis again with the places the text shows counted as
//! readers, and keeps the issue only for a value the text still leaves
//! out: an argument register the integer register of the same position
//! contends with, a value unknown on some path, a vector, a return that
//! also sets RAX for nothing else.
//!
//! A value that reaches a call in XMM0 to XMM3 is the argument of that
//! position when nothing read the register since it was written: the
//! function wrote it for the call. When an instruction did read it (into a
//! value that itself reaches the call), the register may equally hold a
//! temporary of that computation. [`Sites`] keeps the two apart, call
//! recovery shows the second kind only as an argument the callee may not
//! take, and only inside the argument list the first kind establishes;
//! otherwise it is shown where the value it fed is.
//!
//! The rule errs toward reporting. It reports a value the function leaves
//! in such a register without the convention requiring one there (a dead
//! temporary). It does not report a value the text shows for another reason
//! (a result that is also stored to memory), and it treats a write to a
//! general register or the flags as shown although the pipeline may drop it
//! when nothing reads it.

use std::collections::{BTreeMap, BTreeSet};

use super::calls::{ArgPlace, CallTable};
use super::hir::{Function, Issue, IssueKind, MAX_ISSUES, Terminator};
use crate::ir::{ControlTarget, Effect, FunctionIr, InstructionIr};
use crate::ssa::{Variable, effect_variables};

/// XMM0 to XMM3: the floating-point argument registers. XMM0 also returns.
const ARGUMENTS: usize = 4;
/// XMM0 to XMM5 are volatile across a call.
const VOLATILE: u16 = 0x3f;
/// Passes over the blocks before a fixed point is given up.
const MAX_PASSES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// XMM roots read and written, and whether the instruction also writes
    /// state the text shows.
    Plain {
        reads: u16,
        writes: u16,
        shown: bool,
    },
    /// A call, with the XMM registers the text shows as its arguments.
    Call { shown: u16 },
    /// An instruction whose effect is unknown: nothing is said about it.
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    Return,
    /// An unconditional jump out of the recovered blocks.
    Leave,
    Other,
}

fn xmm(variable: &Variable) -> Option<u16> {
    let Variable::Register { root } = variable else {
        return None;
    };
    let index: u16 = root.strip_prefix("xmm")?.parse().ok()?;
    (index < 16).then_some(1 << index)
}

/// MXCSR is not shown state: an operation that only updates its status
/// flags shows nothing.
fn control_state(variable: &Variable) -> bool {
    matches!(variable, Variable::Register { root } if root == "mxcsr" || root == "mxcsr_status")
}

fn step(instruction: &InstructionIr, schema_version: u32, rendered: &Sites) -> Step {
    let (mut reads, mut writes, mut shown) = (0, 0, false);
    for effect in &instruction.effects {
        match effect {
            Effect::Call { .. } | Effect::AbiCall { .. } => {
                return Step::Call {
                    shown: u16::from(rendered.shown(instruction.address)),
                };
            }
            Effect::Opaque { .. } => return Step::Unknown,
            Effect::BoundedOpaque { registers, .. } => {
                // The text shows `__opaque` and none of what it reads.
                for root in registers {
                    writes |= xmm(&Variable::Register { root: root.clone() }).unwrap_or(0);
                }
            }
            _ => {
                let Some((read, written)) = effect_variables(effect, schema_version) else {
                    return Step::Unknown;
                };
                reads |= read.iter().filter_map(xmm).fold(0, |all, bit| all | bit);
                for variable in &written {
                    match xmm(variable) {
                        Some(bit) => writes |= bit,
                        None => shown |= !control_state(variable),
                    }
                }
            }
        }
    }
    Step::Plain {
        reads,
        writes,
        shown,
    }
}

/// The registers whose current value something the text shows will read,
/// before the instruction, given those after it.
fn live_before(step: Step, after: u16) -> u16 {
    match step {
        Step::Plain {
            reads,
            writes,
            shown,
        } => {
            let result_shown = shown || writes & after != 0;
            (after & !writes) | if result_shown { reads } else { 0 }
        }
        Step::Call { shown } => (after & !VOLATILE) | shown,
        Step::Unknown => after,
    }
}

/// One place that needs a value the text does not show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hidden {
    pub kind: IssueKind,
    /// The instruction that left the value (the earliest, where paths
    /// with different ones meet).
    pub definition: u64,
    /// The call, the jump out of the function or the return.
    pub site: u64,
    /// The XMM register's number, 0 to 3.
    pub register: u8,
    /// An instruction read the register between the one that left the
    /// value and the place: the value may be a temporary of a computation.
    pub read: bool,
}

/// The places of a function that need a floating-point value its text
/// would not show: what the builder observes there under semantic row 74.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sites {
    /// A call or a jump out of the function, by its address, with the
    /// XMM registers (bit N for XMM N, N below 4) that hold such a value
    /// nothing has read since it was written: written for the call.
    pub arguments: BTreeMap<u64, u8>,
    /// The same for a value an instruction has read since: an argument or
    /// a temporary.
    pub spare: BTreeMap<u64, u8>,
    /// The return instructions XMM0 reaches with such a value.
    pub returns: BTreeSet<u64>,
}

impl Sites {
    pub const NONE: Self = Self {
        arguments: BTreeMap::new(),
        spare: BTreeMap::new(),
        returns: BTreeSet::new(),
    };

    pub fn is_empty(&self) -> bool {
        self.arguments.is_empty() && self.spare.is_empty() && self.returns.is_empty()
    }

    /// The XMM registers listed for the call or jump at `address`, of
    /// either kind.
    pub fn shown(&self, address: u64) -> u8 {
        self.arguments.get(&address).copied().unwrap_or(0)
            | self.spare.get(&address).copied().unwrap_or(0)
    }

    fn insert(&mut self, hidden: &Hidden) {
        match hidden.kind {
            IssueKind::FloatReturnNotRendered => {
                self.returns.insert(hidden.site);
            }
            _ if hidden.read => *self.spare.entry(hidden.site).or_default() |= 1 << hidden.register,
            _ => *self.arguments.entry(hidden.site).or_default() |= 1 << hidden.register,
        }
    }
}

/// [`hidden`] by place. A register that some path brings to a call unread
/// and another read is listed as read.
pub(crate) fn sites(ir: &FunctionIr) -> Sites {
    let mut sites = Sites::default();
    for entry in hidden(ir, &Sites::NONE) {
        sites.insert(&entry);
    }
    for (address, read) in &sites.spare {
        if let Some(unread) = sites.arguments.get_mut(address) {
            *unread &= !read;
        }
    }
    sites.arguments.retain(|_, mask| *mask != 0);
    sites
}

/// The number of XMM0 to XMM3 a register name gives.
pub(crate) fn argument_register(name: &str) -> Option<u8> {
    let index: u8 = name.strip_prefix("xmm")?.parse().ok()?;
    (usize::from(index) < ARGUMENTS).then_some(index)
}

/// The places whose value the text of a recovered function shows: an XMM
/// register among the displayed arguments of a call, and XMM0 as the value
/// a return statement shows.
pub(crate) fn rendered(function: &Function, calls: &CallTable) -> Sites {
    let mut sites = Sites::default();
    for call in &calls.calls {
        let Some(insn) = function.insns.get(call.instruction as usize) else {
            continue;
        };
        for arg in call.displayed_arguments() {
            if let ArgPlace::Register(var) = arg.place
                && arg.float.is_some()
                && let Some(register) = argument_register(&function.var_name(var))
            {
                *sites.arguments.entry(insn.address).or_default() |= 1 << register;
            }
        }
    }
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        if block.insn_count == 0 || super::emit::float_returned(function, values).is_none() {
            continue;
        }
        // The return statement stands for the block's last instruction.
        let last = block.first_insn + block.insn_count - 1;
        if let Some(insn) = function.insns.get(last as usize) {
            sites.returns.insert(insn.address);
        }
    }
    sites
}

/// Drop the floating-point issues of the places the recovered text shows
/// (see [`rendered`]). `function` carries the issues [`report`] gave it
/// from the same `ir`.
pub(crate) fn discharge(ir: &FunctionIr, function: &mut Function, calls: &CallTable) {
    // Issues that did not fit were only counted: which ones is not known.
    if function.omitted_issues > 0 {
        return;
    }
    let shown = rendered(function, calls);
    if shown.is_empty() {
        return;
    }
    // A place the text shows needs nothing more. A register an
    // instruction read before the place may hold a temporary: it needs
    // nothing more either once the value is shown through what read it,
    // which the analysis finds with the shown places counted as readers.
    // A register nothing read was written for its place, and keeps its
    // issue until that place shows it.
    let still: BTreeSet<(u64, u8)> = hidden(ir, &shown)
        .iter()
        .map(|entry| (entry.site, entry.register))
        .collect();
    // A register call recovery found ambiguous (`calls::ambiguous_floats`)
    // keeps its issue: the text shows the integer register of its position.
    let withheld: BTreeSet<(u64, u8)> = calls
        .calls
        .iter()
        .filter_map(|call| Some((function.insns.get(call.instruction as usize)?, call)))
        .flat_map(|(insn, call)| {
            (0..ARGUMENTS as u8)
                .filter(move |register| call.float_withheld & (1 << register) != 0)
                .map(move |register| (insn.address, register))
        })
        .collect();
    let remaining: Vec<Issue> = hidden(ir, &Sites::NONE)
        .iter()
        .filter(|entry| match entry.kind {
            IssueKind::FloatReturnNotRendered => !shown.returns.contains(&entry.site),
            _ => {
                withheld.contains(&(entry.site, entry.register))
                    || (shown.shown(entry.site) & (1 << entry.register) == 0
                        && !(entry.read && !still.contains(&(entry.site, entry.register))))
            }
        })
        .map(|entry| Issue {
            kind: entry.kind,
            address: Some(entry.definition),
        })
        .collect();
    function.issues.retain(|issue| {
        !matches!(
            issue.kind,
            IssueKind::FloatReturnNotRendered | IssueKind::FloatCallArgumentNotRendered
        ) || remaining.contains(issue)
    });
}

/// The issues of a lifted Microsoft x64 function, sorted and without
/// duplicates. An issue's address is the instruction that left the value.
pub(crate) fn unrendered(ir: &FunctionIr) -> Vec<Issue> {
    unrendered_with(ir, &Sites::NONE)
}

/// [`unrendered`] when the text shows the XMM registers of `rendered` at
/// its calls and jumps and XMM0 at its returns.
fn unrendered_with(ir: &FunctionIr, rendered: &Sites) -> Vec<Issue> {
    let mut issues: Vec<Issue> = hidden(ir, rendered)
        .iter()
        .map(|entry| Issue {
            kind: entry.kind,
            address: Some(entry.definition),
        })
        .collect();
    issues.sort_by_key(|issue| (issue.kind, issue.address));
    issues.dedup();
    issues
}

/// Every place of a lifted Microsoft x64 function that needs a value the
/// text does not show, with the instruction that left the value. The text
/// shows the XMM registers of `rendered` at its calls and jumps and XMM0
/// at its returns.
pub(crate) fn hidden(ir: &FunctionIr, rendered: &Sites) -> Vec<Hidden> {
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let steps: Vec<Vec<Step>> = ir
        .blocks
        .iter()
        .map(|block| {
            block
                .instructions
                .iter()
                .map(|instruction| step(instruction, ir.schema_version, rendered))
                .collect()
        })
        .collect();
    let successors: Vec<Vec<usize>> = ir
        .blocks
        .iter()
        .map(|block| {
            block
                .successors
                .iter()
                .filter_map(|start| index.get(start).copied())
                .collect()
        })
        .collect();
    let exits: Vec<Exit> = ir
        .blocks
        .iter()
        .map(|block| {
            let Some(last) = block.instructions.last() else {
                return Exit::Other;
            };
            let leaves = |target: &ControlTarget| match target {
                ControlTarget::Direct { address } => !index.contains_key(address),
                _ => block.successors.is_empty(),
            };
            if last
                .effects
                .iter()
                .any(|effect| matches!(effect, Effect::Return { .. }))
            {
                Exit::Return
            } else if last.effects.iter().any(|effect| {
                matches!(effect, Effect::Branch { target, condition: None } if leaves(target))
            }) {
                Exit::Leave
            } else {
                Exit::Other
            }
        })
        .collect();

    // What the text shows of the registers where a block leaves the
    // function: XMM0 at a rendered return, the argument registers of a
    // rendered jump.
    let exit_shown: Vec<u16> = ir
        .blocks
        .iter()
        .zip(&exits)
        .map(|(block, exit)| {
            let Some(last) = block.instructions.last() else {
                return 0;
            };
            match exit {
                Exit::Return => u16::from(rendered.returns.contains(&last.address)),
                Exit::Leave => u16::from(rendered.shown(last.address)),
                Exit::Other => 0,
            }
        })
        .collect();
    // Backward: the registers shown at the start of each block.
    let mut live_in = vec![0_u16; ir.blocks.len()];
    let live_out = |live_in: &[u16], block: usize| {
        successors[block]
            .iter()
            .fold(exit_shown[block], |all, &next| all | live_in[next])
    };
    for _ in 0..MAX_PASSES {
        let mut changed = false;
        for block in (0..ir.blocks.len()).rev() {
            let mut live = live_out(&live_in, block);
            for &step in steps[block].iter().rev() {
                live = live_before(step, live);
            }
            if live != live_in[block] {
                live_in[block] = live;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Forward: for XMM0 to XMM3, the instruction that left a value the
    // text does not show, at the start of each block.
    // With the instruction: whether another has read the register since.
    type Held = [Option<(u64, bool)>; ARGUMENTS];
    let arguments = |held: &Held, site: u64| {
        let held = *held;
        (0..ARGUMENTS).filter_map(move |register| {
            held[register].map(|(definition, read)| Hidden {
                kind: IssueKind::FloatCallArgumentNotRendered,
                definition,
                site,
                register: register as u8,
                read,
            })
        })
    };
    let merge = |into: &mut Held, from: &Held| {
        let mut changed = false;
        for (slot, value) in into.iter_mut().zip(from) {
            let merged = match (*slot, *value) {
                (Some((a, read_a)), Some((b, read_b))) => Some((a.min(b), read_a || read_b)),
                (a, b) => a.or(b),
            };
            changed |= merged != *slot;
            *slot = merged;
        }
        changed
    };
    let mut hidden_in = vec![[None; ARGUMENTS]; ir.blocks.len()];
    let mut issues = Vec::new();
    // The last pass runs once more after the fixed point and reports.
    let mut settled = false;
    for pass in 0..=MAX_PASSES {
        // Without a fixed point the last pass still reports what it has.
        let report = settled || pass == MAX_PASSES;
        let mut changed = false;
        for block in 0..ir.blocks.len() {
            // What the text shows after each instruction of the block.
            let mut after = vec![0_u16; steps[block].len()];
            let mut live = live_out(&live_in, block);
            for (position, &step) in steps[block].iter().enumerate().rev() {
                after[position] = live;
                live = live_before(step, live);
            }
            let mut hidden = hidden_in[block];
            for (position, instruction) in ir.blocks[block].instructions.iter().enumerate() {
                match steps[block][position] {
                    Step::Plain { reads, writes, .. } => {
                        for (register, slot) in hidden.iter_mut().enumerate() {
                            if reads & (1 << register) != 0
                                && let Some((_, read)) = slot
                            {
                                *read = true;
                            }
                            if writes & (1 << register) != 0 {
                                *slot = (after[position] & (1 << register) == 0)
                                    .then_some((instruction.address, false));
                            }
                        }
                    }
                    Step::Call { .. } => {
                        if report {
                            issues.extend(arguments(&hidden, instruction.address));
                        }
                        hidden = [None; ARGUMENTS];
                    }
                    Step::Unknown => hidden = [None; ARGUMENTS],
                }
            }
            if report && let Some(last) = ir.blocks[block].instructions.last() {
                match exits[block] {
                    Exit::Return => issues.extend(hidden[0].map(|(definition, read)| Hidden {
                        kind: IssueKind::FloatReturnNotRendered,
                        definition,
                        site: last.address,
                        register: 0,
                        read,
                    })),
                    Exit::Leave => issues.extend(arguments(&hidden, last.address)),
                    Exit::Other => {}
                }
            }
            for &next in &successors[block] {
                changed |= merge(&mut hidden_in[next], &hidden);
            }
        }
        if report {
            break;
        }
        settled = !changed;
    }
    issues.sort_by_key(|entry| {
        (
            entry.kind,
            entry.definition,
            entry.site,
            entry.register,
            entry.read,
        )
    });
    issues.dedup();
    issues
}

/// Add the issues of [`unrendered`] to a function built from `ir`.
pub(crate) fn report(ir: &FunctionIr, function: &mut Function) {
    for issue in unrendered(ir) {
        if function.issues.contains(&issue) {
            continue;
        }
        if function.issues.len() < MAX_ISSUES {
            function.issues.push(issue);
        } else {
            function.omitted_issues += 1;
        }
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

#[cfg(test)]
mod tests {
    //! Expected issues are worked out from the instruction listing beside
    //! each case and the Microsoft x64 convention.

    use super::*;
    use crate::ir::lift_function_for_schema;

    /// The issues of one block of a PE32+ x86-64 graph at 0x1000 with
    /// these instructions.
    fn issues(instructions: &[&[u8]]) -> Vec<(IssueKind, u64)> {
        unrendered(&lifted(instructions))
            .into_iter()
            .map(|issue| (issue.kind, issue.address.unwrap()))
            .collect()
    }

    fn lifted(instructions: &[&[u8]]) -> FunctionIr {
        let mut graph = super::super::macho_cleanup::tests::fixture();
        graph.architecture = "x86_64".to_owned();
        graph.format = "pe".to_owned();
        graph.exception_cleanup = None;
        graph.call_targets.clear();
        graph.blocks.truncate(1);
        graph.blocks[0].successors.clear();
        let template = graph.blocks[0].instructions[0].clone();
        graph.blocks[0].start = 0x1000;
        graph.entry = 0x1000;
        graph.blocks[0].instructions.clear();
        let mut address = 0x1000;
        for bytes in instructions {
            let mut record = template.clone();
            record.address = address;
            record.size = bytes.len() as u32;
            record.bytes = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            record.flow = "next".to_owned();
            record.text = String::new();
            address += bytes.len() as u64;
            graph.blocks[0].instructions.push(record);
        }
        lift_function_for_schema(&graph, crate::ir::X86_PACKED_CONVERT_IR_SCHEMA_VERSION)
    }

    const RET: &[u8] = &[0xc3];
    const CALL: &[u8] = &[0xe8, 0x10, 0, 0, 0];
    use IssueKind::{FloatCallArgumentNotRendered as Argument, FloatReturnNotRendered as Return};

    #[test]
    fn a_value_left_in_xmm0_at_a_return_is_reported_unless_the_text_shows_it() {
        // cvtsi2sd xmm0, ecx; ret: the result exists only in XMM0.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc1], RET]),
            [(Return, 0x1000)]
        );
        // mov eax, ecx; ret: no XMM register is written.
        assert_eq!(issues(&[&[0x8b, 0xc1], RET]), []);
        // cvtsi2sd xmm4, ecx; ret: XMM4 returns nothing.
        assert_eq!(issues(&[&[0xf2, 0x0f, 0x2a, 0xe1], RET]), []);
        // cvtsi2sd xmm0, ecx; movq rax, xmm0; ret: a general register
        // carries the value into the text.
        assert_eq!(
            issues(&[
                &[0xf2, 0x0f, 0x2a, 0xc1],
                &[0x66, 0x48, 0x0f, 0x7e, 0xc0],
                RET
            ]),
            []
        );
        // xorps xmm0, xmm0; movups [rcx], xmm0; ret: the store shows it.
        assert_eq!(issues(&[&[0x0f, 0x57, 0xc0], &[0x0f, 0x11, 0x01], RET]), []);
        // movss xmm0, [rcx]; comiss xmm0, xmm1; ret: the compare shows it.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x10, 0x01], &[0x0f, 0x2f, 0xc1], RET]),
            []
        );
        // cvtsi2sd xmm0, ecx; mulsd xmm1, xmm0; ret: the only reader leaves
        // its own result in XMM1, which nothing shows.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc1], &[0xf2, 0x0f, 0x59, 0xc8], RET]),
            [(Return, 0x1000)]
        );
        // cvtsi2sd xmm1, ecx; movaps xmm0, xmm1; ret: the copy is what
        // reaches the return.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc9], &[0x0f, 0x28, 0xc1], RET]),
            [(Return, 0x1004)]
        );
        // cvtdq2pd xmm0, xmm0; ret: a packed conversion is no different.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0xe6, 0xc0], RET]),
            [(Return, 0x1000)]
        );
    }

    #[test]
    fn a_call_takes_hidden_arguments_and_leaves_its_own_result() {
        // cvtsi2ss xmm1, ecx; call; ret: XMM1 is the second argument. After
        // the call XMM0 holds the callee's value, which the call shows.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x2a, 0xc9], CALL, RET]),
            [(Argument, 0x1000)]
        );
        // call; ret: nothing of this function's is in XMM0.
        assert_eq!(issues(&[CALL, RET]), []);
        // call; addss xmm0, xmm1; ret: computed from the callee's value.
        assert_eq!(
            issues(&[CALL, &[0xf3, 0x0f, 0x58, 0xc1], RET]),
            [(Return, 0x1005)]
        );
        // cvtsi2ss xmm4, ecx; call; ret: XMM4 passes no argument.
        assert_eq!(issues(&[&[0xf3, 0x0f, 0x2a, 0xe1], CALL, RET]), []);
        // movss xmm2, [rcx]; movss [rdx], xmm2; call; ret: the store shows it.
        assert_eq!(
            issues(&[
                &[0xf3, 0x0f, 0x10, 0x11],
                &[0xf3, 0x0f, 0x11, 0x12],
                CALL,
                RET
            ]),
            []
        );
        // cvtsi2ss xmm1, ecx; jmp rax: a jump out of the function is a call
        // whose callee returns to this function's caller.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x2a, 0xc9], &[0xff, 0xe0]]),
            [(Argument, 0x1000)]
        );
        // cvtsi2sd xmm0, ecx; cvtsi2ss xmm3, edx; call; ret: both.
        assert_eq!(
            issues(&[
                &[0xf2, 0x0f, 0x2a, 0xc1],
                &[0xf3, 0x0f, 0x2a, 0xda],
                CALL,
                RET
            ]),
            [(Argument, 0x1000), (Argument, 0x1004)]
        );
    }

    #[test]
    fn sites_keep_a_register_nothing_read_apart_from_one_an_instruction_read() {
        // cvtsi2sd xmm0, ecx; cvtsi2ss xmm3, edx; call; cvtsi2sd xmm0, ecx; ret:
        // two registers written for the call at 0x1008, and XMM0 written
        // for the return at 0x1011.
        let ir = lifted(&[
            &[0xf2, 0x0f, 0x2a, 0xc1],
            &[0xf3, 0x0f, 0x2a, 0xda],
            CALL,
            &[0xf2, 0x0f, 0x2a, 0xc1],
            RET,
        ]);
        let found = sites(&ir);
        assert_eq!(found.arguments, BTreeMap::from([(0x1008, 0b1001)]));
        assert!(found.spare.is_empty());
        assert_eq!(found.returns, BTreeSet::from([0x1011]));
        assert_eq!(found.shown(0x1008), 0b1001);
        assert_eq!(found.shown(0x1000), 0);

        // movss xmm1, [rcx]; movss xmm0, [rdx]; addss xmm0, xmm1; call; ret:
        // XMM0 holds the sum, written for the call at 0x100c. The addition
        // read XMM1, which may be its temporary.
        let ir = lifted(&[
            &[0xf3, 0x0f, 0x10, 0x09],
            &[0xf3, 0x0f, 0x10, 0x02],
            &[0xf3, 0x0f, 0x58, 0xc1],
            CALL,
            RET,
        ]);
        let found = sites(&ir);
        assert_eq!(found.arguments, BTreeMap::from([(0x100c, 0b01)]));
        assert_eq!(found.spare, BTreeMap::from([(0x100c, 0b10)]));
        assert!(found.returns.is_empty());
        assert_eq!(found.shown(0x100c), 0b11);

        // With XMM0 shown at the call, what was read into it is shown.
        let shown = Sites {
            arguments: BTreeMap::from([(0x100c, 0b01)]),
            ..Sites::default()
        };
        assert_eq!(unrendered_with(&ir, &shown), []);
        // With nothing shown there, both instructions are reported: the
        // one that left XMM1 and the one that left XMM0.
        assert_eq!(
            unrendered_with(&ir, &Sites::NONE)
                .iter()
                .map(|issue| issue.address.unwrap())
                .collect::<Vec<_>>(),
            [0x1000, 0x1008]
        );
        // A shown return does not show what reaches a call.
        let shown = Sites {
            returns: BTreeSet::from([0x1011]),
            ..Sites::default()
        };
        assert_eq!(unrendered_with(&ir, &shown).len(), 2);

        // cvtsi2ss xmm1, ecx; jmp rax: a jump out of the function is a
        // place like a call.
        let found = sites(&lifted(&[&[0xf3, 0x0f, 0x2a, 0xc9], &[0xff, 0xe0]]));
        assert_eq!(found.arguments, BTreeMap::from([(0x1004, 0b10)]));

        // mov eax, ecx; ret: no place.
        assert!(sites(&lifted(&[&[0x8b, 0xc1], RET])).is_empty());
    }

    #[test]
    fn an_unmodeled_instruction_that_writes_xmm0_is_reported_too() {
        // vaddsd xmm0, xmm0, xmm1; ret: opaque under schema 48, and its
        // write of XMM0 is what reaches the return.
        assert_eq!(
            issues(&[&[0xc5, 0xfb, 0x58, 0xc1], RET]),
            [(Return, 0x1000)]
        );
    }
}
