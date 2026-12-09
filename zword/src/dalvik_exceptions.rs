use crate::dalvik_flow::ControlFlow;
use crate::dex::{DalvikReferences, DexCodeItem, DexInstruction, REFERENCE_BUDGET};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write;

const MAX_LIST_ENTRIES: usize = 512;
const MAX_REGIONS: usize = 512;
const MAX_TARGETS_PER_HANDLER: usize = 16;
const MAX_DESCRIPTOR_CHARS: usize = 96;
const MAX_DIAGNOSTICS: usize = 16;

/// Checked evidence for one DEX try_item and its referenced catch handler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DalvikExceptionRegion {
    pub try_item_file_offset: usize,
    pub try_item_bytes_hex: String,
    pub start_unit: usize,
    pub end_unit_exclusive: usize,
    pub handler_list_file_offset: usize,
    pub handler_list_size_bytes_hex: String,
    pub handler_file_offset: usize,
    pub handler_bytes_hex: String,
    pub targets: Vec<DalvikExceptionTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DalvikExceptionTarget {
    Typed {
        type_index: u32,
        descriptor_preview: String,
        descriptor_preview_truncated: bool,
        target_unit: usize,
    },
    CatchAll {
        target_unit: usize,
    },
}

#[derive(Default)]
pub(crate) struct ExceptionAnalysis {
    pub regions: Vec<Option<DalvikExceptionRegion>>,
    pub handler_entries: Vec<bool>,
    pub handler_reachable: Vec<bool>,
    pub diagnostics: Vec<String>,
    pub failed: bool,
    pub partial: bool,
}

#[derive(Clone, Copy)]
enum Issue {
    Failed(&'static str),
    Partial(&'static str),
}

impl ExceptionAnalysis {
    fn report(&mut self, offset: usize, issue: Issue) {
        let message = match issue {
            Issue::Failed(message) => {
                self.failed = true;
                message
            }
            Issue::Partial(message) => {
                self.partial = true;
                message
            }
        };
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(format!(
                "Dalvik exception metadata at file offset {offset:#x}: {message}"
            ));
        }
    }
}

struct Boundaries<'a> {
    rows: &'a [DexInstruction],
    units: usize,
    fully_decoded: bool,
}

impl Boundaries<'_> {
    fn index(&self, unit: usize) -> Option<usize> {
        self.rows
            .binary_search_by_key(&unit, |row| row.unit_offset)
            .ok()
    }

    fn check(&self, unit: usize) -> Result<usize, Issue> {
        if unit >= self.units {
            return Err(Issue::Failed("exception boundary is outside the method"));
        }
        if let Some(index) = self.index(unit) {
            return Ok(index);
        }
        let prefix_end = self.rows.last().map_or(0, next_unit);
        if !self.fully_decoded && unit >= prefix_end {
            return Err(Issue::Partial(
                "exception boundary is beyond the decoded instruction prefix",
            ));
        }
        Err(Issue::Failed(
            "exception boundary is inside an instruction or payload",
        ))
    }

    fn executable(&self, unit: usize) -> Result<usize, Issue> {
        let index = self.check(unit)?;
        if self.rows[index].payload.is_some() {
            return Err(Issue::Failed("exception boundary points to payload data"));
        }
        Ok(index)
    }

    fn handler(&self, unit: usize) -> Result<usize, Issue> {
        let index = self.executable(unit)?;
        if matches!(self.rows[index].opcode_unit as u8, 0x0a..=0x0c) {
            return Err(Issue::Failed("exception handler begins with move-result"));
        }
        Ok(index)
    }
}

struct CatchHandler {
    file_offset: usize,
    bytes_hex: String,
    targets: Result<(Vec<DalvikExceptionTarget>, Vec<usize>), Issue>,
}

pub(crate) fn analyze(
    bytes: &[u8],
    item: &DexCodeItem,
    rows: &[DexInstruction],
    flow: &[ControlFlow],
    fully_decoded: bool,
    refs: &DalvikReferences<'_>,
) -> ExceptionAnalysis {
    if item.tries_size == 0 {
        return ExceptionAnalysis::default();
    }
    let mut result = ExceptionAnalysis {
        regions: vec![None; rows.len()],
        handler_entries: vec![false; rows.len()],
        handler_reachable: vec![false; rows.len()],
        ..ExceptionAnalysis::default()
    };
    let data = refs.data_bounds();
    let boundaries = Boundaries {
        rows,
        units: item.instruction_code_units,
        fully_decoded,
    };
    let code_end = item
        .instruction_code_units
        .checked_mul(2)
        .and_then(|length| item.instruction_bytes_offset.checked_add(length));
    let padding = (item.instruction_code_units % 2) * 2;
    let tries_size = usize::from(item.tries_size);
    let layout = code_end.and_then(|end| {
        let tries_offset = end.checked_add(padding)?;
        let list_offset = tries_offset.checked_add(tries_size * 8)?;
        (end >= data.start && list_offset < data.end && data.end <= bytes.len()).then_some((
            end,
            tries_offset,
            list_offset,
        ))
    });
    let Some((code_end, tries_offset, list_offset)) = layout else {
        result.report(
            item.offset,
            Issue::Failed("try table exceeds the DEX data section"),
        );
        return result;
    };
    if bytes[code_end..tries_offset].iter().any(|&byte| byte != 0) {
        result.report(
            code_end,
            Issue::Failed("try table alignment padding is nonzero"),
        );
        return result;
    }

    let mut cursor = list_offset;
    let bounded = &bytes[..data.end];
    let list_size = match leb128(bounded, &mut cursor, false) {
        Ok(size) if size != 0 => size as usize,
        Ok(_) => {
            result.report(list_offset, Issue::Failed("catch handler list is empty"));
            return result;
        }
        Err(issue) => {
            result.report(list_offset, issue);
            return result;
        }
    };
    if list_size > (data.end - cursor) / 2 {
        result.report(
            list_offset,
            Issue::Failed("catch handler list exceeds the DEX data section"),
        );
        return result;
    }
    let list_size_hex = hex(&bytes[list_offset..cursor]);
    let mut handlers = BTreeMap::new();
    let mut list_prefix_end = None;
    for index in 0..list_size {
        let start = cursor;
        if index == MAX_LIST_ENTRIES || cursor - list_offset > usize::from(u16::MAX) {
            result.report(
                start,
                Issue::Partial("catch handler list exceeds the analysis budget"),
            );
            list_prefix_end = Some(start - list_offset);
            break;
        }
        match parse_handler(bounded, &mut cursor, &boundaries, refs) {
            Ok(handler) => {
                handlers.insert(start - list_offset, handler);
            }
            Err(issue) => {
                result.report(start, issue);
                list_prefix_end = Some(start - list_offset);
                break;
            }
        }
    }

    let mut previous_end = 0;
    for index in 0..tries_size.min(MAX_REGIONS) {
        let offset = tries_offset + index * 8;
        let raw = &bytes[offset..offset + 8];
        let start = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
        let count = u16::from_le_bytes(raw[4..6].try_into().unwrap()) as usize;
        let handler_offset = u16::from_le_bytes(raw[6..8].try_into().unwrap()) as usize;
        let Some(end) = start.checked_add(count) else {
            result.report(offset, Issue::Failed("protected range overflows"));
            break;
        };
        if count == 0 || end > item.instruction_code_units || start < previous_end {
            result.report(
                offset,
                Issue::Failed(
                    "protected range is empty, out of bounds, overlapping, or out of order",
                ),
            );
            break;
        }
        previous_end = end;
        let region = (|| {
            let start_row = boundaries.executable(start)?;
            if end != item.instruction_code_units {
                boundaries.check(end)?;
            }
            let handler = handlers.get(&handler_offset).ok_or_else(|| {
                if list_prefix_end.is_some_and(|end| handler_offset >= end) {
                    Issue::Partial("referenced catch handler is beyond the validated list prefix")
                } else {
                    Issue::Failed("try handler offset is not an encoded catch handler boundary")
                }
            })?;
            let (targets, entry_rows) = handler.targets.as_ref().map_err(|issue| *issue)?;
            Ok((start_row, handler, targets, entry_rows))
        })();
        match region {
            Ok((start_row, handler, targets, entry_rows)) => {
                result.regions[start_row] = Some(DalvikExceptionRegion {
                    try_item_file_offset: offset,
                    try_item_bytes_hex: hex(raw),
                    start_unit: start,
                    end_unit_exclusive: end,
                    handler_list_file_offset: list_offset,
                    handler_list_size_bytes_hex: list_size_hex.clone(),
                    handler_file_offset: handler.file_offset,
                    handler_bytes_hex: handler.bytes_hex.clone(),
                    targets: targets.clone(),
                });
                for &entry in entry_rows {
                    result.handler_entries[entry] = true;
                }
            }
            Err(issue) => result.report(offset, issue),
        }
    }
    if tries_size > MAX_REGIONS {
        result.report(
            tries_offset + MAX_REGIONS * 8,
            Issue::Partial("try regions exceed the analysis budget"),
        );
    }
    validate_entries(&boundaries, flow, &mut result);
    result.handler_reachable = reachable(&boundaries, flow, &result.handler_entries);
    result
}

fn next_unit(row: &DexInstruction) -> usize {
    row.unit_offset.saturating_add(row.code_units)
}

fn visit_successors(
    row: &DexInstruction,
    flow: Option<&ControlFlow>,
    mut visit: impl FnMut(usize),
) {
    match flow {
        Some(ControlFlow::Fallthrough) => visit(next_unit(row)),
        Some(ControlFlow::Branch {
            target,
            fallthrough,
        }) => {
            visit(*target);
            if let Some(unit) = fallthrough {
                visit(*unit);
            }
        }
        Some(ControlFlow::Switch { cases, default }) => {
            visit(*default);
            for &(_, unit) in cases {
                visit(unit);
            }
        }
        Some(ControlFlow::Unknown) if row.payload.is_none() => match row.opcode_unit as u8 {
            // These fallthroughs are independent of the other edge or payload.
            0x32..=0x3d => {
                if let Some(target) = &row.target {
                    visit(target.unit_offset);
                }
                visit(next_unit(row));
            }
            0x26 | 0x2b | 0x2c => visit(next_unit(row)),
            _ => {}
        },
        _ => {}
    }
}

fn validate_entries(bounds: &Boundaries<'_>, flow: &[ControlFlow], result: &mut ExceptionAnalysis) {
    let mut entered_normally = vec![false; bounds.rows.len()];
    if let Some(index) = bounds.index(0) {
        entered_normally[index] = true;
    }
    for (index, row) in bounds.rows.iter().enumerate() {
        visit_successors(row, flow.get(index), |unit| {
            if let Some(target_index) = bounds.index(unit) {
                entered_normally[target_index] = true;
            }
        });
    }
    for (index, row) in bounds.rows.iter().enumerate() {
        if result.handler_entries[index] && row.opcode_unit as u8 == 0x0d && entered_normally[index]
        {
            result.report(
                row.file_offset,
                Issue::Failed("normal control flow enters move-exception"),
            );
        }
    }
}

fn reachable(bounds: &Boundaries<'_>, flow: &[ControlFlow], entries: &[bool]) -> Vec<bool> {
    let mut reachable = entries.to_vec();
    let mut pending: Vec<_> = entries
        .iter()
        .enumerate()
        .filter_map(|(index, &entry)| entry.then_some(index))
        .collect();
    while let Some(index) = pending.pop() {
        visit_successors(&bounds.rows[index], flow.get(index), |unit| {
            if let Ok(index) = bounds.executable(unit)
                && !reachable[index]
            {
                reachable[index] = true;
                pending.push(index);
            }
        });
    }
    reachable
}

fn hex(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(value, "{byte:02x}");
    }
    value
}

fn parse_handler(
    bytes: &[u8],
    cursor: &mut usize,
    bounds: &Boundaries<'_>,
    refs: &DalvikReferences<'_>,
) -> Result<CatchHandler, Issue> {
    let file_offset = *cursor;
    let encoded = encoded_targets(bytes, cursor)?;
    let mut targets = Vec::with_capacity(encoded.len());
    let mut entries = Vec::with_capacity(encoded.len());
    let mut issue = None;
    for EncodedTarget { target_unit, typed } in encoded {
        let checked = (|| {
            let entry = bounds.handler(target_unit)?;
            let target = match typed {
                Some((type_index, offset)) => {
                    let descriptor =
                        refs.type_descriptor(type_index, offset).map_err(|reason| {
                            if reason == REFERENCE_BUDGET {
                                Issue::Partial(reason)
                            } else {
                                Issue::Failed(reason)
                            }
                        })?;
                    if !descriptor.value.starts_with('L') {
                        return Err(Issue::Failed("catch type is not a class descriptor"));
                    }
                    let mut chars = descriptor.value.chars();
                    let descriptor_preview = chars.by_ref().take(MAX_DESCRIPTOR_CHARS).collect();
                    DalvikExceptionTarget::Typed {
                        type_index,
                        descriptor_preview,
                        descriptor_preview_truncated: descriptor.truncated
                            || chars.next().is_some(),
                        target_unit,
                    }
                }
                None => DalvikExceptionTarget::CatchAll { target_unit },
            };
            Ok((target, entry))
        })();
        match checked {
            Ok((target, entry)) => {
                targets.push(target);
                entries.push(entry);
            }
            Err(error) if issue.is_none() || matches!(error, Issue::Failed(_)) => {
                issue = Some(error);
            }
            Err(_) => {}
        }
    }
    Ok(CatchHandler {
        file_offset,
        bytes_hex: hex(&bytes[file_offset..*cursor]),
        targets: issue.map_or_else(|| Ok((targets, entries)), Err),
    })
}

struct EncodedTarget {
    target_unit: usize,
    typed: Option<(u32, usize)>,
}

fn encoded_targets(bytes: &[u8], cursor: &mut usize) -> Result<Vec<EncodedTarget>, Issue> {
    let count = leb128(bytes, cursor, true)? as i32;
    let typed_count = count.unsigned_abs() as usize;
    let has_catch_all = count <= 0;
    let target_count = typed_count + usize::from(has_catch_all);
    if typed_count > (bytes.len() - *cursor).saturating_sub(usize::from(has_catch_all)) / 2 {
        return Err(Issue::Failed(
            "encoded catch handler targets exceed the DEX data section",
        ));
    }
    if target_count > MAX_TARGETS_PER_HANDLER {
        return Err(Issue::Partial(
            "encoded catch handler target count exceeds the analysis budget",
        ));
    }
    let mut targets = Vec::with_capacity(target_count);
    for _ in 0..typed_count {
        let type_offset = *cursor;
        let type_index = leb128(bytes, cursor, false)?;
        let target_unit = leb128(bytes, cursor, false)? as usize;
        targets.push(EncodedTarget {
            target_unit,
            typed: Some((type_index, type_offset)),
        });
    }
    if has_catch_all {
        targets.push(EncodedTarget {
            target_unit: leb128(bytes, cursor, false)? as usize,
            typed: None,
        });
    }
    Ok(targets)
}

fn leb128(bytes: &[u8], cursor: &mut usize, signed: bool) -> Result<u32, Issue> {
    let mut value = 0i64;
    for index in 0..5 {
        let Some(&byte) = bytes.get(*cursor) else {
            return Err(Issue::Failed("truncated exception LEB128 value"));
        };
        *cursor += 1;
        value |= i64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            let encoded = if signed {
                if byte & 0x40 != 0 {
                    value -= 1i64 << ((index + 1) * 7);
                }
                i32::try_from(value).ok().map(|number| number as u32)
            } else {
                u32::try_from(value).ok()
            };
            return encoded.ok_or(Issue::Failed("overflowing exception LEB128 value"));
        }
    }
    Err(Issue::Failed("unterminated exception LEB128 value"))
}

impl DalvikExceptionRegion {
    pub(crate) fn valid_saved_region(
        &self,
        item: &DexCodeItem,
        input_size: u64,
        row_unit: usize,
    ) -> bool {
        (|| {
            let units = item.instruction_code_units;
            let tries_offset = item
                .instruction_bytes_offset
                .checked_add(units.checked_mul(2)?)?
                .checked_add((units % 2) * 2)?;
            let tries_bytes = usize::from(item.tries_size) * 8;
            let try_delta = self.try_item_file_offset.checked_sub(tries_offset)?;
            let list_offset = tries_offset.checked_add(tries_bytes)?;
            let handler_delta = self.handler_file_offset.checked_sub(list_offset)?;
            let raw_try = unhex(&self.try_item_bytes_hex, 8)?;
            let list_header = unhex(&self.handler_list_size_bytes_hex, 5)?;
            let handler = unhex(&self.handler_bytes_hex, 5 + MAX_TARGETS_PER_HANDLER * 10)?;
            let handler_end = self.handler_file_offset.checked_add(handler.len())? as u64;
            if try_delta % 8 != 0
                || try_delta >= tries_bytes
                || self.handler_list_file_offset != list_offset
                || handler_end > input_size
                || raw_try.len() != 8
                || row_unit != self.start_unit
                || self.start_unit >= self.end_unit_exclusive
                || self.end_unit_exclusive > units
                || self.start_unit != u32::from_le_bytes(raw_try[..4].try_into().ok()?) as usize
                || self.end_unit_exclusive - self.start_unit
                    != u16::from_le_bytes(raw_try[4..6].try_into().ok()?) as usize
                || handler_delta != u16::from_le_bytes(raw_try[6..8].try_into().ok()?) as usize
                || handler_delta < list_header.len()
            {
                return None;
            }
            let mut cursor = 0;
            let list_size = leb128(&list_header, &mut cursor, false).ok()?;
            if list_size == 0 || cursor != list_header.len() {
                return None;
            }
            cursor = 0;
            let encoded = encoded_targets(&handler, &mut cursor).ok()?;
            if cursor != handler.len() || encoded.len() != self.targets.len() {
                return None;
            }
            for (encoded, observed) in encoded.iter().zip(&self.targets) {
                let matches = match (encoded.typed, observed) {
                    (
                        Some((index, _)),
                        DalvikExceptionTarget::Typed {
                            type_index,
                            descriptor_preview,
                            target_unit,
                            ..
                        },
                    ) => {
                        index == *type_index
                            && encoded.target_unit == *target_unit
                            && descriptor_preview.starts_with('L')
                            && descriptor_preview.chars().count() <= MAX_DESCRIPTOR_CHARS
                    }
                    (None, DalvikExceptionTarget::CatchAll { target_unit }) => {
                        encoded.target_unit == *target_unit
                    }
                    _ => false,
                };
                if !matches || encoded.target_unit >= units {
                    return None;
                }
            }
            Some(())
        })()
        .is_some()
    }
}

fn unhex(value: &str, max_bytes: usize) -> Option<Vec<u8>> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }

    if value.len() > max_bytes * 2 || value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::tests::fixture;

    fn row(unit_offset: usize, opcode_unit: u16) -> DexInstruction {
        DexInstruction {
            unit_offset,
            file_offset: 376 + unit_offset * 2,
            code_units: 1,
            opcode_unit,
            mnemonic: "".into(),
            format: "".into(),
            target: None,
            index: None,
            prototype_index: None,
            payload: None,
        }
    }

    fn metadata(
        units: usize,
        tries: &[(u32, u16, u16)],
        handlers: &[u8],
    ) -> (Vec<u8>, DexCodeItem) {
        let mut bytes = fixture();
        bytes.resize(bytes.len() + units.div_ceil(2) * 4, 0);
        for (start, count, offset) in tries {
            bytes.extend(start.to_le_bytes());
            bytes.extend(count.to_le_bytes());
            bytes.extend(offset.to_le_bytes());
        }
        bytes.extend(handlers);
        bytes.resize(bytes.len().next_multiple_of(4), 0x80);
        let file_size = bytes.len() as u32;
        bytes[32..36].copy_from_slice(&file_size.to_le_bytes());
        bytes[104..108].copy_from_slice(&(file_size - 196).to_le_bytes());
        let item = DexCodeItem {
            offset: 360,
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            tries_size: tries.len() as u16,
            debug_info_offset: 0,
            instruction_bytes_offset: 376,
            instruction_code_units: units,
        };
        (bytes, item)
    }

    #[test]
    fn preserves_shared_handlers_and_catch_order_with_separate_reachability() {
        let (bytes, item) = metadata(7, &[(0, 1, 1), (1, 1, 1)], &[1, 0x7f, 0, 2, 5]);
        let refs = DalvikReferences::parse(&bytes).unwrap();
        let mut rows: Vec<_> = (0..7).map(|unit| row(unit, 0)).collect();
        rows[2].opcode_unit = 0x0d;
        let flow = [
            ControlFlow::Terminal,
            ControlFlow::Terminal,
            ControlFlow::Fallthrough,
            ControlFlow::Switch {
                cases: vec![(37, 5)],
                default: 4,
            },
            ControlFlow::Branch {
                target: 3,
                fallthrough: None,
            },
            ControlFlow::Terminal,
            ControlFlow::Terminal,
        ];
        let analysis = analyze(&bytes, &item, &rows, &flow, true, &refs);
        assert!(
            !analysis.failed && !analysis.partial,
            "{:?}",
            analysis.diagnostics
        );
        assert_eq!(
            analysis.handler_entries,
            [false, false, true, false, false, true, false]
        );
        assert_eq!(
            analysis.handler_reachable,
            [false, false, true, true, true, true, false]
        );
        let region = analysis.regions[0].as_ref().unwrap();
        let other = analysis.regions[1].as_ref().unwrap();
        assert_eq!(region.handler_file_offset, other.handler_file_offset);
        assert_eq!(region.try_item_bytes_hex, "0000000001000100");
        assert_eq!(region.handler_list_size_bytes_hex, "01");
        assert_eq!(region.handler_bytes_hex, "7f000205");
        assert!(matches!(
            &region.targets[..],
            [DalvikExceptionTarget::Typed { type_index: 0, target_unit: 2, descriptor_preview, .. },
             DalvikExceptionTarget::CatchAll { target_unit: 5 }] if descriptor_preview == "LWidget;"
        ));
        assert!(region.valid_saved_region(&item, bytes.len() as u64, 0));
        let mut tampered = region.clone();
        tampered.targets.swap(0, 1);
        assert!(!tampered.valid_saved_region(&item, bytes.len() as u64, 0));

        let mut flow = flow;
        flow[1] = ControlFlow::Fallthrough;
        let bad_edge = analyze(&bytes, &item, &rows, &flow, true, &refs);
        assert!(bad_edge.failed);
        assert!(
            bad_edge
                .diagnostics
                .iter()
                .any(|note| note.contains("normal control flow"))
        );
    }

    #[test]
    fn rejects_malformed_ranges_offsets_lebs_and_handler_entries() {
        let rows: Vec<_> = (0..4)
            .map(|unit| row(unit, if unit == 1 { 0x0a } else { 0x0e }))
            .collect();
        let scenarios: &[(&[(u32, u16, u16)], &[u8], &str)] = &[
            (&[(0, 3, 1), (2, 2, 1)], &[1, 0, 3], "overlapping"),
            (&[(0, 1, 2)], &[1, 0, 3], "boundary"),
            (&[(0, 1, 1)], &[1, 0, 1], "move-result"),
            (&[(0, 1, 1)], &[1, 1, 1, 2], "class descriptor"),
            (&[(0, 1, 1)], &[1, 0, 0x80], "truncated"),
            (
                &[(0, 1, 1)],
                &[1, 0xff, 0xff, 0xff, 0xff, 0x3f],
                "overflowing",
            ),
            (&[(0, 1, 1)], &[0xff, 0xff, 0xff, 0xff, 0x10], "overflowing"),
        ];
        for &(tries, handlers, expected) in scenarios {
            let (bytes, item) = metadata(4, tries, handlers);
            let refs = DalvikReferences::parse(&bytes).unwrap();
            let analysis = analyze(&bytes, &item, &rows, &[], true, &refs);
            assert!(analysis.failed);
            assert!(
                analysis
                    .diagnostics
                    .iter()
                    .any(|note| note.contains(expected)),
                "{expected:?} in {:?}",
                analysis.diagnostics
            );
        }
    }

    #[test]
    fn distinguishes_incomplete_instruction_and_catch_evidence() {
        let rows = [row(0, 0x0e)];
        let (bytes, item) = metadata(4, &[(0, 1, 1)], &[1, 0, 3]);
        let refs = DalvikReferences::parse(&bytes).unwrap();
        let result = analyze(&bytes, &item, &rows, &[], false, &refs);
        assert!(result.partial && !result.failed);
        assert_eq!(result.handler_entries, [false]);
        assert!(result.regions[0].is_none());

        let mut oversized = vec![1, 17];
        oversized.resize(36, 0);
        let (bytes, item) = metadata(4, &[(0, 1, 1)], &oversized);
        let refs = DalvikReferences::parse(&bytes).unwrap();
        let result = analyze(&bytes, &item, &rows, &[], false, &refs);
        assert!(result.partial && !result.failed);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|note| note.contains("analysis budget"))
        );
    }
}
