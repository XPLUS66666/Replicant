use std::collections::{BTreeMap, BTreeSet};

use crate::ir::{ControlTarget, Effect, FunctionIr, IrBlock, LiftStatus};
use crate::ssa::{DefinitionId, DefinitionOrigin, FunctionSsa, SsaBlock};

// Bound the search for a closed region even when the graph itself is large.
const MAX_ARM_BLOCKS: usize = 32;

#[derive(Default)]
pub(super) struct Structure {
    pub diamonds: BTreeMap<u64, Diamond>,
    pub loops: BTreeMap<u64, NaturalLoop>,
    pub inlined: BTreeSet<u64>,
    pub lowered_phis: BTreeSet<u64>,
}

pub(super) struct Diamond {
    pub arms: [Arm; 2], // taken, then fallthrough
    pub join: u64,
}

pub(super) struct Arm {
    pub blocks: Vec<u64>,
    pub copies: Copies,
}

pub(super) type Copies = Vec<(DefinitionId, DefinitionId)>;

pub(super) struct NaturalLoop {
    pub initialize: Copies,
    pub body: Arm,
    pub exit: u64,
    pub exit_on_taken: bool,
}

impl Structure {
    pub fn find(
        ir: &FunctionIr,
        blocks: &BTreeMap<u64, &IrBlock>,
        ssa: &FunctionSsa,
        ssa_blocks: &BTreeMap<u64, &SsaBlock>,
    ) -> Self {
        let mut result = Self::default();
        if blocks.len() < 2 || blocks.len() != ir.blocks.len() {
            return result;
        }
        let incoming = predecessors(&ir.blocks);
        for header in &ir.blocks {
            if result.inlined.contains(&header.start) {
                continue;
            }
            let Some(edges) = conditional_edges(header, ssa_blocks) else {
                continue;
            };
            let trace =
                |start| trace_arm(start, header.start, ir.entry, blocks, ssa_blocks, &incoming);
            let mut paths = edges.map(trace);
            let returns = |path: &Option<(Vec<u64>, u64)>| {
                path.as_ref().is_some_and(|(_, end)| *end == header.start)
            };
            if let Some(back) = paths.iter().position(returns) {
                let exit = edges[1 - back];
                if returns(&paths[1 - back])
                    || result.inlined.contains(&exit)
                    || !ssa_blocks.contains_key(&exit)
                {
                    continue;
                }
                let (body, _) = paths[back].take().expect("returning path exists");
                if body.iter().any(|start| result.inlined.contains(start)) {
                    continue;
                }
                let latch = body.last().copied().unwrap_or(header.start);
                if let Some([initialize, repeat]) = loop_copies(
                    ssa,
                    ssa_blocks[&header.start],
                    ir.entry,
                    latch,
                    &incoming[&header.start],
                ) {
                    result.inlined.extend(body.iter().copied());
                    result.lowered_phis.insert(header.start);
                    result.loops.insert(
                        header.start,
                        NaturalLoop {
                            initialize,
                            body: Arm {
                                blocks: body,
                                copies: repeat,
                            },
                            exit,
                            exit_on_taken: back == 1,
                        },
                    );
                }
                continue;
            }
            let [Some((taken, join)), Some((fallthrough, other_join))] = paths else {
                continue;
            };
            if join != other_join || join == header.start || join == ir.entry {
                continue;
            }
            let taken_exit = taken.last().copied().unwrap_or(header.start);
            let fallthrough_exit = fallthrough.last().copied().unwrap_or(header.start);
            if taken_exit == fallthrough_exit
                || !incoming.get(&join).is_some_and(|preds| {
                    preds.len() == 2
                        && preds.contains(&taken_exit)
                        && preds.contains(&fallthrough_exit)
                })
                || taken
                    .iter()
                    .chain(&fallthrough)
                    .any(|start| result.inlined.contains(start))
            {
                continue;
            }
            let Some([taken_copies, fallthrough_copies]) =
                ssa_blocks.get(&join).and_then(|block| {
                    phi_copies(ssa, block, [Some(taken_exit), Some(fallthrough_exit)])
                })
            else {
                continue;
            };
            result
                .inlined
                .extend(taken.iter().chain(&fallthrough).copied());
            result.lowered_phis.insert(join);
            result.diamonds.insert(
                header.start,
                Diamond {
                    arms: [
                        Arm {
                            blocks: taken,
                            copies: taken_copies,
                        },
                        Arm {
                            blocks: fallthrough,
                            copies: fallthrough_copies,
                        },
                    ],
                    join,
                },
            );
        }
        result
    }
}

fn predecessors(blocks: &[IrBlock]) -> BTreeMap<u64, Vec<u64>> {
    let mut incoming = BTreeMap::<u64, Vec<u64>>::new();
    for block in blocks {
        for &target in &block.successors {
            incoming.entry(target).or_default().push(block.start);
        }
        // The fallback renderer can also reference a directly encoded edge
        // absent from a partial recovered CFG. Treat it as an ingress.
        for instruction in &block.instructions {
            for effect in &instruction.effects {
                if let Effect::Branch {
                    target: ControlTarget::Direct { address },
                    ..
                }
                | Effect::Aarch64Branch {
                    target: address, ..
                }
                | Effect::Arm32Branch {
                    target: address, ..
                }
                | Effect::MipsBranch {
                    target: address, ..
                }
                | Effect::RiscvBranch {
                    target: address, ..
                } = effect
                    && !block.successors.contains(address)
                {
                    incoming.entry(*address).or_default().push(block.start);
                }
            }
        }
    }
    incoming
}

fn conditional_edges(header: &IrBlock, ssa_blocks: &BTreeMap<u64, &SsaBlock>) -> Option<[u64; 2]> {
    let (branch, prefix) = header.instructions.split_last()?;
    let taken = match branch.effects.as_slice() {
        [
            Effect::Branch {
                target: ControlTarget::Direct { address },
                condition: Some(_),
            }
            | Effect::Aarch64Branch {
                target: address, ..
            }
            | Effect::Arm32Branch {
                target: address, ..
            },
        ] => *address,
        _ => return None,
    };
    let fallthrough = branch.address.checked_add(u64::from(branch.size))?;
    let ssa_branch = ssa_blocks.get(&header.start)?.instructions.last()?;
    if branch.status != LiftStatus::Exact
        || ssa_branch.address != branch.address
        || !ssa_branch.clobbers.is_empty()
        || ssa_branch.effects.len() != 1
        || ssa_branch.effects[0].effect_index != 0
        || taken == fallthrough
        || header.successors.len() != 2
        || !header.successors.contains(&taken)
        || !header.successors.contains(&fallthrough)
        || prefix
            .iter()
            .flat_map(|instruction| &instruction.effects)
            .any(control_transfer)
    {
        return None;
    }
    Some([taken, fallthrough])
}

fn trace_arm(
    mut current: u64,
    mut previous: u64,
    entry: u64,
    blocks: &BTreeMap<u64, &IrBlock>,
    ssa_blocks: &BTreeMap<u64, &SsaBlock>,
    incoming: &BTreeMap<u64, Vec<u64>>,
) -> Option<(Vec<u64>, u64)> {
    let mut arm = Vec::new();
    let header = previous;
    loop {
        let block = blocks.get(&current)?;
        if current == header || incoming.get(&current)?.as_slice() != [previous] {
            return Some((arm, current));
        }
        if current == entry || arm.len() == MAX_ARM_BLOCKS {
            return None;
        }
        let ssa = ssa_blocks.get(&current)?;
        if !ssa.phis.is_empty() || ssa.instructions.len() != block.instructions.len() {
            return None;
        }
        let [next] = block.successors.as_slice() else {
            return None;
        };
        let (last, prefix) = block.instructions.split_last()?;
        if ssa.instructions.last()?.address != last.address || last.status != LiftStatus::Exact {
            return None;
        }
        if prefix
            .iter()
            .flat_map(|instruction| &instruction.effects)
            .any(control_transfer)
        {
            return None;
        }
        match last.effects.as_slice() {
            [
                Effect::Branch {
                    target: ControlTarget::Direct { address },
                    condition: None,
                },
            ] if address == next => {}
            effects
                if last.address.checked_add(u64::from(last.size)) == Some(*next)
                    && !effects.iter().any(control_transfer) => {}
            _ => return None,
        }
        arm.push(current);
        previous = current;
        current = *next;
    }
}

fn control_transfer(effect: &Effect) -> bool {
    matches!(
        effect,
        Effect::Branch { .. }
            | Effect::Aarch64Branch { .. }
            | Effect::Arm32Branch { .. }
            | Effect::MipsBranch { .. }
            | Effect::RiscvBranch { .. }
            | Effect::Return { .. }
            | Effect::RegisterReturn { .. }
            | Effect::Arm32Return { .. }
            | Effect::MipsReturn { .. }
            | Effect::Opaque { .. }
    )
}

fn phi_copies(
    ssa: &FunctionSsa,
    join: &SsaBlock,
    predecessors: [Option<u64>; 2],
) -> Option<[Copies; 2]> {
    let mut copies = [Vec::new(), Vec::new()];
    let destinations: BTreeSet<_> = join.phis.iter().copied().collect();
    if destinations.len() != join.phis.len() {
        return None;
    }
    for &id in &join.phis {
        let phi = ssa.definitions.get(id as usize)?;
        let DefinitionOrigin::Phi { block, inputs } = &phi.origin else {
            return None;
        };
        if *block != join.start || inputs.len() != 2 {
            return None;
        }
        for (arm, predecessor) in predecessors.iter().enumerate() {
            let input = inputs
                .iter()
                .find(|input| input.predecessor == *predecessor)?;
            let source = ssa.definitions.get(input.definition as usize)?;
            if source.variable != phi.variable {
                return None;
            }
            if id == input.definition {
                continue;
            }
            // A nonidentity copy from a destination would need parallel assignment.
            if destinations.contains(&input.definition) {
                return None;
            }
            copies[arm].push((id, input.definition));
        }
    }
    Some(copies)
}

fn loop_copies(
    ssa: &FunctionSsa,
    header: &SsaBlock,
    entry: u64,
    latch: u64,
    incoming: &[u64],
) -> Option<[Copies; 2]> {
    let initial = match incoming {
        [back] if header.start == entry && *back == latch => None,
        [first, second] if header.start != entry => match (*first == latch, *second == latch) {
            (true, false) => Some(*second),
            (false, true) => Some(*first),
            _ => return None,
        },
        _ => return None,
    };
    phi_copies(ssa, header, [initial, Some(latch)])
}
