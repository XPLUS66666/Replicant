//! SPARC fetch order. Every control transfer but `ba,a`/`bn,a` executes the
//! next word (its delay slot) on at least one path:
//! - a transfer whose slot always executes keeps the slot in its block: the
//!   transfer's record has flow [`BEFORE_SLOT`] and the slot's record
//!   [`SLOT_END`] with the block's real successors;
//! - an annulled conditional branch executes the slot only when taken: the
//!   branch ends its block (`conditional_branch`, successors slot and the
//!   word after it) and the slot is a block of its own whose successor is
//!   the target.
//!
//! A call whose slot is `restore` (or rewrites `%o7`) is a tail call: the
//! callee returns to this function's caller, so the call has no
//! continuation here.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{Result, bail};

use super::{
    CodeSource, CodeWindow, FunctionGraph, HARD_MAX_BLOCKS, HARD_MAX_INSTRUCTIONS,
    InstructionRecord, Limits, MAX_CACHED_WINDOWS, code_window, finalize, hex, push_warning,
};
use crate::sparc::{Delay, Flow, Insn, Variant};

pub(crate) const BEFORE_SLOT: &str = "sparc_delay";
pub(crate) const SLOT_END: &str = "sparc_delay_end";

struct Traversal<'a, S> {
    source: &'a S,
    variant: Variant,
    windows: VecDeque<CodeWindow>,
    cache_capacity: usize,
    records: BTreeMap<u64, InstructionRecord>,
    leaders: BTreeSet<u64>,
    slots: BTreeSet<u64>,
    calls: BTreeMap<u64, u64>,
    queue: VecDeque<u64>,
    warnings: Vec<String>,
    partial: bool,
    limits: Limits,
}

pub(super) fn analyze(
    source: &impl CodeSource,
    entry: u64,
    limits: Limits,
    variant: Variant,
) -> Result<FunctionGraph> {
    if limits.max_instructions == 0
        || limits.max_blocks == 0
        || limits.max_instructions > HARD_MAX_INSTRUCTIONS
        || limits.max_blocks > HARD_MAX_BLOCKS
    {
        bail!("invalid SPARC analysis limits");
    }
    if entry >= variant.address_space_end() || !entry.is_multiple_of(4) {
        bail!("0x{entry:x} is outside the aligned SPARC address space");
    }
    if !source.is_executable_address(entry) {
        bail!("0x{entry:x} is not in file-backed executable memory");
    }
    let mut walk = Traversal {
        source,
        variant,
        windows: VecDeque::new(),
        cache_capacity: if source.can_reuse_code_windows() {
            MAX_CACHED_WINDOWS
        } else {
            0
        },
        records: BTreeMap::new(),
        leaders: BTreeSet::from([entry]),
        slots: BTreeSet::new(),
        calls: BTreeMap::new(),
        queue: VecDeque::from([entry]),
        warnings: Vec::new(),
        partial: false,
        limits,
    };
    walk.run()?;
    Ok(finalize(
        entry,
        &[],
        walk.records,
        walk.leaders,
        walk.calls,
        walk.warnings,
        walk.partial,
        limits,
    ))
}

impl<S: CodeSource> Traversal<'_, S> {
    fn advance(&self, address: u64) -> u64 {
        self.variant.wrap(address.wrapping_add(4))
    }

    fn word(&mut self, address: u64) -> Result<Option<[u8; 4]>> {
        if !self.source.is_executable_address(address) {
            return Ok(None);
        }
        let bytes = code_window(
            self.source,
            &mut self.windows,
            address,
            self.cache_capacity,
            4,
        )?;
        Ok(bytes.get(..4).and_then(|word| word.try_into().ok()))
    }

    fn decode(&self, address: u64, raw: [u8; 4]) -> Option<Insn> {
        crate::sparc::decode_word(self.variant, address, u32::from_be_bytes(raw))
    }

    fn warn(&mut self, warning: String) {
        self.partial = true;
        push_warning(&mut self.warnings, warning);
    }

    fn room(&mut self, count: usize) -> bool {
        if count
            <= self
                .limits
                .max_instructions
                .saturating_sub(self.records.len())
        {
            return true;
        }
        self.warn(format!(
            "instruction limit {} reached",
            self.limits.max_instructions
        ));
        self.queue.clear();
        false
    }

    fn record(
        &mut self,
        address: u64,
        raw: [u8; 4],
        decoded: Option<Insn>,
        flow: &str,
        successors: Vec<u64>,
    ) {
        self.records.insert(
            address,
            InstructionRecord {
                address,
                size: 4,
                bytes: hex(&raw),
                text: decoded.map_or_else(
                    || format!(".word 0x{:08x}", u32::from_be_bytes(raw)),
                    |i| i.to_string(),
                ),
                flow: flow.to_owned(),
                successors,
                thumb_it: None,
                jump_table: None,
                go_call: None,
                pe_import: None,
                xbe_kernel_import: None,
            },
        );
    }

    fn run(&mut self) -> Result<()> {
        while let Some(mut pc) = self.queue.pop_front() {
            if self.leaders.len() > self.limits.max_blocks {
                self.warn(format!("block limit {} reached", self.limits.max_blocks));
                break;
            }
            loop {
                if self.slots.contains(&pc) {
                    self.warn(format!("control enters SPARC delay slot 0x{pc:x} directly"));
                    break;
                }
                if self.records.contains_key(&pc) || !self.room(1) {
                    break;
                }
                let Some(raw) = self.word(pc)? else {
                    self.warn(format!("missing SPARC instruction word at 0x{pc:x}"));
                    break;
                };
                let Some(decoded) = self.decode(pc, raw) else {
                    self.warn(format!("unsupported SPARC instruction at 0x{pc:x}"));
                    self.record(pc, raw, None, "opaque", Vec::new());
                    break;
                };
                match decoded.delay {
                    Delay::Always => {
                        self.delay(pc, raw, decoded)?;
                        break;
                    }
                    Delay::IfTaken => {
                        self.annulled(pc, raw, decoded)?;
                        break;
                    }
                    Delay::Never => {
                        // `ba,a` / `bn,a`: the slot never executes.
                        let mut successors = Vec::new();
                        if let Some(target) = decoded.target
                            && self.enqueue_successor(pc, target)
                        {
                            successors.push(target);
                        }
                        self.record(pc, raw, Some(decoded), "branch", successors);
                        break;
                    }
                    Delay::None => {}
                }
                match decoded.flow {
                    Flow::Next | Flow::ConditionalTrap | Flow::Syscall => {
                        let next = self.advance(pc);
                        self.record(pc, raw, Some(decoded), "next", vec![next]);
                        if next <= pc {
                            self.warn(format!("SPARC code wraps the address space at 0x{pc:x}"));
                            break;
                        }
                        pc = next;
                    }
                    // `done`/`retry`: return from a trap handler.
                    Flow::Return => {
                        self.record(pc, raw, Some(decoded), "return", Vec::new());
                        break;
                    }
                    _ => {
                        self.warn(format!("unresolved SPARC trap at 0x{pc:x}"));
                        self.record(pc, raw, Some(decoded), "trap", Vec::new());
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// The slot word of a delayed transfer at `pc`, when it can execute in
    /// this context: a non-transfer instruction not already decoded in
    /// another context.
    fn slot(&mut self, pc: u64) -> Result<Result<(u64, [u8; 4], Option<Insn>), String>> {
        let slot = self.advance(pc);
        if slot < pc || self.leaders.contains(&slot) || self.records.contains_key(&slot) {
            return Ok(Err(format!(
                "unrepresentable SPARC delay-slot context at 0x{slot:x}"
            )));
        }
        let Some(raw) = self.word(slot)? else {
            return Ok(Err(format!("missing SPARC delay slot at 0x{slot:x}")));
        };
        Ok(Ok((slot, raw, self.decode(slot, raw))))
    }

    fn plain(slot: Option<&Insn>) -> bool {
        slot.is_some_and(|i| {
            i.delay == Delay::None
                && matches!(i.flow, Flow::Next | Flow::ConditionalTrap | Flow::Syscall)
        })
    }

    fn delay(&mut self, pc: u64, raw: [u8; 4], decoded: Insn) -> Result<()> {
        // The transfer stays in the block of the instructions before it, so
        // a compare there reads as the branch condition. (A block cut at its
        // maximum length between transfer and slot lifts the pair opaque.)
        if !self.room(2) {
            self.record(pc, raw, Some(decoded), "opaque", Vec::new());
            return Ok(());
        }
        let (slot, slot_raw, slot_instruction) = match self.slot(pc)? {
            Ok(slot) => slot,
            Err(warning) => {
                self.warn(warning);
                self.record(pc, raw, Some(decoded), "opaque", Vec::new());
                return Ok(());
            }
        };
        self.slots.insert(slot);
        let after = self.advance(slot);
        let mut successors = Vec::with_capacity(2);
        if Self::plain(slot_instruction.as_ref()) {
            let tail = slot_instruction
                .as_ref()
                .is_some_and(crate::sparc_ir::ends_frame);
            let continuations = match decoded.flow {
                // `call .+8` reads the PC into %o7.
                Flow::Call if decoded.target == Some(after) => [Some(after), None],
                Flow::Call => {
                    if let Some(target) = decoded.target {
                        self.calls.insert(pc, target);
                    }
                    [(!tail).then_some(after), None]
                }
                Flow::IndirectCall => {
                    self.warn(format!("unresolved SPARC indirect call at 0x{pc:x}"));
                    [(!tail).then_some(after), None]
                }
                Flow::Conditional => [decoded.target, Some(after)],
                Flow::Branch => [decoded.target, None],
                Flow::Return => [None, None],
                _ => {
                    self.warn(format!("unresolved SPARC indirect transfer at 0x{pc:x}"));
                    [None, None]
                }
            };
            for target in continuations.into_iter().flatten() {
                if self.enqueue_successor(pc, target) {
                    successors.push(target);
                }
            }
            successors.dedup();
        } else {
            self.warn(format!(
                "unmodeled instruction in SPARC delay slot at 0x{slot:x}"
            ));
        }
        self.record(pc, raw, Some(decoded), BEFORE_SLOT, vec![slot]);
        self.record(slot, slot_raw, slot_instruction, SLOT_END, successors);
        Ok(())
    }

    /// An annulled conditional branch: the slot is a block of its own on the
    /// taken path; the other edge goes to the word after the slot.
    fn annulled(&mut self, pc: u64, raw: [u8; 4], decoded: Insn) -> Result<()> {
        if !self.room(2) {
            self.record(pc, raw, Some(decoded), "opaque", Vec::new());
            return Ok(());
        }
        let fallthrough = self.advance(self.advance(pc));
        let mut branch_edges = Vec::with_capacity(2);
        match self.slot(pc)? {
            Err(warning) => self.warn(warning),
            Ok((slot, slot_raw, slot_instruction)) => {
                self.slots.insert(slot);
                self.leaders.insert(slot);
                branch_edges.push(slot);
                let mut slot_edges = Vec::with_capacity(1);
                if Self::plain(slot_instruction.as_ref()) {
                    if let Some(target) = decoded.target
                        && self.enqueue_successor(pc, target)
                    {
                        slot_edges.push(target);
                    }
                } else {
                    self.warn(format!(
                        "unmodeled instruction in SPARC annulled slot at 0x{slot:x}"
                    ));
                }
                self.record(slot, slot_raw, slot_instruction, SLOT_END, slot_edges);
            }
        }
        if self.enqueue_successor(pc, fallthrough) {
            branch_edges.push(fallthrough);
        }
        self.record(pc, raw, Some(decoded), "conditional_branch", branch_edges);
        Ok(())
    }

    fn enqueue_successor(&mut self, pc: u64, target: u64) -> bool {
        let enters_slot = self.slots.contains(&target);
        if enters_slot || !self.source.is_executable_address(target) {
            self.warn(format!(
                "unexplored SPARC successor 0x{target:x} of 0x{pc:x}"
            ));
            return false;
        } else if self.leaders.insert(target) {
            self.queue.push_back(target);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::AnalysisStatus;

    struct Fixture(Vec<u8>);

    const ENTRY: u64 = 0x1000;
    const RETL: u32 = 0x81c3_e008;
    const NOP: u32 = 0x0100_0000;

    impl CodeSource for Fixture {
        fn is_executable_address(&self, address: u64) -> bool {
            address
                .checked_sub(ENTRY)
                .is_some_and(|offset| offset < self.0.len() as u64)
        }

        fn read_code(&self, address: u64, max_len: usize) -> Result<Vec<u8>> {
            let offset = address.checked_sub(ENTRY).unwrap() as usize;
            Ok(self.0[offset..self.0.len().min(offset.saturating_add(max_len))].to_vec())
        }
    }

    fn graph(words: &[u32]) -> FunctionGraph {
        let source = Fixture(words.iter().flat_map(|word| word.to_be_bytes()).collect());
        let limits = Limits {
            max_instructions: 64,
            max_blocks: 16,
        };
        analyze(&source, ENTRY, limits, Variant::Sparc32).unwrap()
    }

    #[test]
    fn keeps_the_slot_with_its_transfer() {
        // cmp %o0, 0; bne 0x1014; mov 1, %o1; retl; nop; retl; mov 2, %o0
        let graph = graph(&[
            0x80a2_2000,
            0x1280_0004,
            0x9210_2001,
            RETL,
            NOP,
            RETL,
            0x9010_2002,
        ]);
        assert_eq!(graph.status, AnalysisStatus::Complete);
        let first = &graph.blocks[0];
        assert_eq!(first.instructions.len(), 3);
        assert_eq!(first.instructions[1].flow, BEFORE_SLOT);
        assert_eq!(first.instructions[2].flow, SLOT_END);
        assert_eq!(first.successors, [0x1014, 0x100c]);
        assert!(graph.blocks.iter().any(|block| block.start == 0x1014));
    }

    #[test]
    fn annulled_branch_runs_its_slot_only_when_taken() {
        // bne,a 0x1010; mov 1, %o1; retl; nop; retl; nop
        let graph = graph(&[0x3280_0004, 0x9210_2001, RETL, NOP, RETL, NOP]);
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.blocks[0].successors, [0x1004, 0x1008]);
        assert_eq!(graph.blocks[1].start, 0x1004);
        assert_eq!(graph.blocks[1].successors, [0x1010]);
        // ba,a skips its slot entirely.
        let graph = self::graph(&[0x3080_0003, 0xffff_ffff, RETL, RETL, NOP]);
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.blocks[0].successors, [0x100c]);
    }

    #[test]
    fn calls_continue_after_the_slot_unless_the_slot_restores() {
        // call 0x1010; nop; retl; nop; retl; nop
        let graph = graph(&[0x4000_0004, NOP, RETL, NOP, RETL, NOP]);
        assert_eq!(graph.call_targets, [0x1010]);
        assert_eq!(graph.blocks[0].successors, [0x1008]);
        // call 0x1010; restore: a tail call.
        let graph = self::graph(&[0x4000_0004, 0x81e8_0000, RETL, NOP, RETL, NOP]);
        assert_eq!(graph.call_targets, [0x1010]);
        assert!(graph.blocks[0].successors.is_empty());
        assert_eq!(graph.blocks.len(), 1);
    }

    #[test]
    fn transfer_in_a_delay_slot_is_partial() {
        // ba 0x1008; retl; ...
        let graph = graph(&[0x1080_0002, RETL, NOP, NOP]);
        assert_eq!(graph.status, AnalysisStatus::Partial);
        assert!(
            graph
                .warnings
                .iter()
                .any(|warning| warning.contains("unmodeled instruction in SPARC delay slot"))
        );
    }
}
