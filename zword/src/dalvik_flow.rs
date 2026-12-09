use crate::dex::{DexInstruction, DexPayload};

const MAX_SWITCH_CASES: usize = 96;
const MAX_DIAGNOSTICS: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ControlFlow {
    Fallthrough,
    Branch {
        target: usize,
        fallthrough: Option<usize>,
    },
    Switch {
        cases: Vec<(i32, usize)>,
        default: usize,
    },
    Terminal,
    Unknown,
}

pub(crate) struct FlowAnalysis {
    pub transfers: Vec<ControlFlow>,
    pub reachable: Vec<bool>,
    pub diagnostics: Vec<String>,
    pub failed: bool,
    pub partial: bool,
}

#[derive(Clone, Copy)]
enum FlowIssue {
    Failed(&'static str),
    Partial(&'static str),
}

struct Method<'a> {
    code: &'a [u8],
    rows: &'a [DexInstruction],
    fully_decoded: bool,
    prefix_end: usize,
}

pub(crate) fn analyze(code: &[u8], rows: &[DexInstruction], fully_decoded: bool) -> FlowAnalysis {
    let method = Method {
        code,
        rows,
        fully_decoded,
        prefix_end: rows.last().map_or(0, next_unit),
    };
    let mut result = FlowAnalysis {
        transfers: Vec::with_capacity(rows.len()),
        reachable: vec![false; rows.len()],
        diagnostics: Vec::new(),
        failed: false,
        partial: !fully_decoded,
    };
    if let Err(issue) = method.executable(0) {
        result.report(0, issue);
    }
    for row in rows {
        let transfer = match method.transfer(row) {
            Ok(transfer) => transfer,
            Err(issue) => {
                result.report(row.unit_offset, issue);
                ControlFlow::Unknown
            }
        };
        result.transfers.push(transfer);
    }
    let mut pending = Vec::new();
    method.enqueue(0, &mut result.reachable, &mut pending);
    while let Some(index) = pending.pop() {
        let row = &rows[index];
        let mut enqueue = |target| method.enqueue(target, &mut result.reachable, &mut pending);
        match &result.transfers[index] {
            ControlFlow::Fallthrough => enqueue(next_unit(row)),
            ControlFlow::Branch {
                target,
                fallthrough,
            } => {
                enqueue(*target);
                if let Some(next) = fallthrough {
                    enqueue(*next);
                }
            }
            ControlFlow::Switch { cases, default } => {
                enqueue(*default);
                for &(_, target) in cases {
                    enqueue(target);
                }
            }
            ControlFlow::Unknown if method.alignment_nop(row) => {
                result.report(
                    row.unit_offset,
                    FlowIssue::Failed("reachable nop falls through into payload data"),
                );
            }
            ControlFlow::Unknown => {
                match row.opcode_unit as u8 {
                    0x32..=0x3d => {
                        if let Ok(target) = method.target(row) {
                            enqueue(target);
                        }
                        enqueue(next_unit(row));
                    }
                    // The default edge is independent of the payload and case table.
                    0x26 | 0x2b | 0x2c => enqueue(next_unit(row)),
                    _ => {}
                }
            }
            ControlFlow::Terminal => {}
        }
    }
    result
}

impl FlowAnalysis {
    fn report(&mut self, unit: usize, issue: FlowIssue) {
        let message = match issue {
            FlowIssue::Failed(message) => {
                self.failed = true;
                message
            }
            FlowIssue::Partial(message) => {
                self.partial = true;
                message
            }
        };
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics
                .push(format!("Dalvik unit {unit:#x}: {message}"));
        }
    }
}

impl Method<'_> {
    fn row_index(&self, target: usize) -> Option<usize> {
        self.rows
            .binary_search_by_key(&target, |row| row.unit_offset)
            .ok()
    }

    fn boundary(&self, target: usize) -> Result<&DexInstruction, FlowIssue> {
        if target >= self.code.len() / 2 {
            return Err(FlowIssue::Failed(
                "control-flow target is outside the method",
            ));
        }
        if let Some(index) = self.row_index(target) {
            return Ok(&self.rows[index]);
        }
        if !self.fully_decoded && target >= self.prefix_end {
            return Err(FlowIssue::Partial(
                "control-flow target is beyond the decoded prefix",
            ));
        }
        Err(FlowIssue::Failed(
            "control-flow target is inside an instruction or payload",
        ))
    }

    fn executable(&self, target: usize) -> Result<(), FlowIssue> {
        if self.boundary(target)?.payload.is_some() {
            return Err(FlowIssue::Failed("control flow enters payload data"));
        }
        Ok(())
    }

    fn enqueue(&self, target: usize, reachable: &mut [bool], pending: &mut Vec<usize>) {
        if let Some(index) = self.row_index(target)
            && self.rows[index].payload.is_none()
            && !reachable[index]
        {
            reachable[index] = true;
            pending.push(index);
        }
    }

    fn alignment_nop(&self, row: &DexInstruction) -> bool {
        let next = next_unit(row);
        row.opcode_unit == 0
            && next % 2 == 0
            && self
                .row_index(next)
                .is_some_and(|index| self.rows[index].payload.is_some())
    }

    fn transfer(&self, row: &DexInstruction) -> Result<ControlFlow, FlowIssue> {
        if row.payload.is_some() || self.alignment_nop(row) {
            return Ok(ControlFlow::Unknown);
        }
        let next = next_unit(row);
        let opcode = row.opcode_unit as u8;
        match opcode {
            0x0e..=0x11 | 0x27 => Ok(ControlFlow::Terminal),
            0x28..=0x2a | 0x32..=0x3d => {
                let target = self.target(row)?;
                let branch = self.executable(target);
                let fallthrough = (opcode >= 0x32).then_some(next);
                if let Some(next) = fallthrough {
                    let default = self.executable(next);
                    validate_both(branch, default)?;
                } else {
                    branch?;
                }
                Ok(ControlFlow::Branch {
                    target,
                    fallthrough,
                })
            }
            0x2b | 0x2c => {
                let cases = self.switch_cases(row);
                let default = self.executable(next);
                match (cases, default) {
                    (Ok(cases), Ok(())) => Ok(ControlFlow::Switch {
                        cases,
                        default: next,
                    }),
                    (Err(issue @ FlowIssue::Failed(_)), _) | (_, Err(issue)) | (Err(issue), _) => {
                        Err(issue)
                    }
                }
            }
            0x26 => {
                let payload = self
                    .target(row)
                    .and_then(|target| self.boundary(target))
                    .and_then(|payload| {
                        if matches!(payload.payload, Some(DexPayload::ArrayData { .. })) {
                            Ok(())
                        } else {
                            Err(FlowIssue::Failed(
                                "fill-array-data target is not an array payload",
                            ))
                        }
                    });
                validate_both(payload, self.executable(next))?;
                Ok(ControlFlow::Fallthrough)
            }
            _ => {
                self.executable(next)?;
                Ok(ControlFlow::Fallthrough)
            }
        }
    }

    fn target(&self, row: &DexInstruction) -> Result<usize, FlowIssue> {
        row.target
            .as_ref()
            .map(|target| target.unit_offset)
            .ok_or(FlowIssue::Failed("missing Dalvik target"))
    }

    fn switch_cases(&self, row: &DexInstruction) -> Result<Vec<(i32, usize)>, FlowIssue> {
        let at = self.target(row)?;
        let payload = self.boundary(at)?;
        let (count, first_key) = match (&payload.payload, row.opcode_unit as u8) {
            (Some(DexPayload::PackedSwitch { size, first_key }), 0x2b) => {
                (usize::from(*size), Some(*first_key))
            }
            (Some(DexPayload::SparseSwitch { size }), 0x2c) => (usize::from(*size), None),
            _ => {
                return Err(FlowIssue::Failed(
                    "switch target has the wrong payload type",
                ));
            }
        };
        let target_start = at
            + if first_key.is_some() {
                4
            } else {
                2 + count * 2
            };
        let end = target_start + count * 2;
        if at % 2 != 0 || end != next_unit(payload) || end > self.code.len() / 2 {
            return Err(FlowIssue::Failed(
                "invalid switch payload bounds or alignment",
            ));
        }
        if first_key.is_some_and(|key| count > 0 && key.checked_add((count - 1) as i32).is_none()) {
            return Err(FlowIssue::Failed("packed switch key range overflows"));
        }
        let mut cases = Vec::with_capacity(count.min(MAX_SWITCH_CASES));
        let mut issue =
            (count > MAX_SWITCH_CASES).then_some(FlowIssue::Partial("switch case limit exceeded"));
        let mut last_key = None;
        for index in 0..count.min(MAX_SWITCH_CASES) {
            let key =
                first_key.map_or_else(|| self.i32_at(at + 2 + index * 2), |key| key + index as i32);
            if last_key.is_some_and(|last| key <= last) {
                return Err(FlowIssue::Failed(
                    "sparse switch keys are not strictly increasing",
                ));
            }
            last_key = Some(key);
            let delta = self.i32_at(target_start + index * 2);
            let target =
                row.unit_offset
                    .checked_add_signed(delta as isize)
                    .ok_or(FlowIssue::Failed(
                        "switch case target is outside the method",
                    ))?;
            match self.executable(target) {
                Ok(()) => cases.push((key, target)),
                Err(failed @ FlowIssue::Failed(_)) => return Err(failed),
                Err(partial) => {
                    issue.get_or_insert(partial);
                }
            }
        }
        match issue {
            Some(issue) => Err(issue),
            None => Ok(cases),
        }
    }

    fn i32_at(&self, unit: usize) -> i32 {
        let at = unit * 2;
        i32::from_le_bytes(
            self.code[at..at + 4]
                .try_into()
                .expect("validated switch payload bounds"),
        )
    }
}

fn next_unit(row: &DexInstruction) -> usize {
    row.unit_offset + row.code_units
}

fn validate_both(
    first: Result<(), FlowIssue>,
    second: Result<(), FlowIssue>,
) -> Result<(), FlowIssue> {
    match (first, second) {
        (Err(issue @ FlowIssue::Failed(_)), _) | (_, Err(issue)) | (Err(issue), _) => Err(issue),
        (Ok(()), Ok(())) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::{DexTarget, DexTargetKind};

    fn row(at: usize, opcode: u16, width: usize) -> DexInstruction {
        DexInstruction {
            unit_offset: at,
            file_offset: at * 2,
            code_units: width,
            opcode_unit: opcode,
            mnemonic: "".into(),
            format: "".into(),
            target: None,
            index: None,
            prototype_index: None,
            payload: None,
        }
    }

    fn target(row: &mut DexInstruction, kind: DexTargetKind, at: usize) {
        row.target = Some(DexTarget {
            kind,
            relative_code_units: at as i32 - row.unit_offset as i32,
            unit_offset: at,
            file_offset: at * 2,
        });
    }

    fn bytes(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|unit| unit.to_le_bytes()).collect()
    }

    #[test]
    fn resolves_packed_cases_relative_to_switch_with_unreachable_alignment() {
        let code = bytes(&[
            0, 0x2b, 5, 0, 0x0e, 0, 0x100, 2, 0xfffc, 0xffff, 3, 0, 0xffff, 0xffff,
        ]);
        let mut switch = row(1, 0x2b, 3);
        target(&mut switch, DexTargetKind::PackedSwitchPayload, 6);
        let mut payload = row(6, 0x100, 8);
        payload.payload = Some(DexPayload::PackedSwitch {
            size: 2,
            first_key: -4,
        });
        let rows = [row(0, 0, 1), switch, row(4, 0x0e, 1), row(5, 0, 1), payload];
        let flow = analyze(&code, &rows, true);
        assert!(!flow.failed && !flow.partial, "{:?}", flow.diagnostics);
        assert_eq!(flow.reachable, [true, true, true, false, false]);
        assert_eq!(
            flow.transfers[1],
            ControlFlow::Switch {
                cases: vec![(-4, 4), (-3, 0)],
                default: 4
            }
        );
    }

    #[test]
    fn resolves_sparse_keys_and_rejects_unordered_keys_or_payload_targets() {
        let mut units = [0x2c, 4, 0, 0x0e, 0x200, 2, 0xfffe, 0xffff, 8, 0, 3, 0, 0, 0];
        let mut switch = row(0, 0x2c, 3);
        target(&mut switch, DexTargetKind::SparseSwitchPayload, 4);
        let mut payload = row(4, 0x200, 10);
        payload.payload = Some(DexPayload::SparseSwitch { size: 2 });
        let rows = [switch, row(3, 0x0e, 1), payload];
        let flow = analyze(&bytes(&units), &rows, true);
        assert!(!flow.failed && !flow.partial, "{:?}", flow.diagnostics);
        assert_eq!(
            flow.transfers[0],
            ControlFlow::Switch {
                cases: vec![(-2, 3), (8, 0)],
                default: 3
            }
        );
        units[12] = 4;
        assert!(analyze(&bytes(&units), &rows, true).failed);
        units[12] = 0;
        units[8] = 0xfffe;
        units[9] = 0xffff;
        assert!(analyze(&bytes(&units), &rows, true).failed);
        assert!(analyze(&bytes(&units[..13]), &rows, true).failed);
    }

    #[test]
    fn distinguishes_unseen_branch_boundaries_from_known_instruction_interiors() {
        let code = bytes(&[0x29, 3, 0x0e, 0x0e]);
        let mut jump = row(0, 0x29, 2);
        target(&mut jump, DexTargetKind::Branch, 3);
        let flow = analyze(&code, &[jump.clone()], false);
        assert!(!flow.failed && flow.partial, "{:?}", flow.diagnostics);
        assert_eq!(flow.transfers, [ControlFlow::Unknown]);
        assert!(analyze(&code, &[jump.clone()], true).failed);
        target(&mut jump, DexTargetKind::Branch, 1);
        assert!(analyze(&code, &[jump], false).failed);
    }

    #[test]
    fn retains_switch_default_when_its_payload_is_outside_the_prefix() {
        let code = bytes(&[0x2c, 4, 0, 0x0e, 0x200, 0]);
        let mut switch = row(0, 0x2c, 3);
        target(&mut switch, DexTargetKind::SparseSwitchPayload, 4);
        let flow = analyze(&code, &[switch, row(3, 0x0e, 1)], false);
        assert!(!flow.failed && flow.partial, "{:?}", flow.diagnostics);
        assert_eq!(flow.transfers[0], ControlFlow::Unknown);
        assert_eq!(flow.reachable, [true, true]);
    }

    #[test]
    fn reports_switch_case_budget_as_partial() {
        let count = MAX_SWITCH_CASES + 1;
        let mut units = vec![0x2b, 4, 0, 0x0e, 0x100, count as u16, 0, 0];
        units.extend((0..count).flat_map(|_| [3, 0]));
        let mut switch = row(0, 0x2b, 3);
        target(&mut switch, DexTargetKind::PackedSwitchPayload, 4);
        let mut payload = row(4, 0x100, 4 + count * 2);
        payload.payload = Some(DexPayload::PackedSwitch {
            size: count as u16,
            first_key: 0,
        });
        let flow = analyze(&bytes(&units), &[switch, row(3, 0x0e, 1), payload], true);
        assert!(!flow.failed && flow.partial, "{:?}", flow.diagnostics);
        assert_eq!(flow.transfers[0], ControlFlow::Unknown);
        assert_eq!(flow.reachable, [true, true, false]);
    }

    #[test]
    fn rejects_reachable_alignment_nop_and_allows_unreachable_executable_rows() {
        let mut payload = row(4, 0x200, 2);
        payload.payload = Some(DexPayload::SparseSwitch { size: 0 });
        let rows = [
            row(0, 0x0e, 1),
            row(1, 0, 1),
            row(2, 0x0e, 1),
            row(3, 0, 1),
            payload,
        ];
        let flow = analyze(&bytes(&[0x0e, 0, 0x0e, 0, 0x200, 0]), &rows, true);
        assert!(!flow.failed, "{:?}", flow.diagnostics);
        assert_eq!(flow.reachable, [true, false, false, false, false]);
        let mut rows = rows;
        rows[2] = row(2, 0, 1);
        rows[0] = row(0, 0, 1);
        assert!(analyze(&bytes(&[0, 0, 0, 0, 0x200, 0]), &rows, true).failed);
    }
}
