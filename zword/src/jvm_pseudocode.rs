use std::collections::{HashMap, VecDeque};
use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::jvm::{JvmError, JvmInstruction, JvmOperand, JvmPseudocodeInput, JvmValueKind};
use crate::jvm_ops::{JvmAction, JvmEffect, classify};

const MAX_STACK_VALUES: usize = 262_144;
pub(crate) const MAX_RAW_BYTES: usize = 1024;
const MAX_DIAGNOSTICS: usize = 32;

#[derive(Debug, Serialize, Deserialize)]
pub struct JvmPseudocodeLine {
    pub offset: usize,
    pub file_offset: usize,
    pub byte_length: usize,
    pub opcode: u8,
    pub mnemonic: String,
    pub bytes_hex: String,
    pub text: String,
    pub stack_before: Option<usize>,
    pub stack_after: Option<usize>,
    pub reachable: bool,
}

#[derive(Debug)]
pub(crate) struct JvmPseudocode {
    pub status: &'static str,
    pub diagnostics: Vec<String>,
    pub lines: Vec<JvmPseudocodeLine>,
}

#[cfg(test)]
thread_local! {
    /// Diagnostic messages formatted, and kept entries compared, on this
    /// thread: a work count for tests.
    static DIAGNOSTIC_WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline]
fn diagnostic_work(units: usize) {
    #[cfg(test)]
    DIAGNOSTIC_WORK.with(|count| count.set(count.get() + units as u64));
    #[cfg(not(test))]
    let _ = units;
}

impl JvmPseudocode {
    /// Record a status and a diagnostic. The message is formatted, and
    /// compared with the kept ones, only when it can be kept: a first
    /// failure always is, anything else only below the cap.
    fn diagnose(&mut self, status: &'static str, message: impl FnOnce() -> String) {
        let first_failure = self.status != "failed" && status == "failed";
        if self.status == "complete" || status == "failed" {
            self.status = status;
        }
        if !first_failure && self.diagnostics.len() >= MAX_DIAGNOSTICS {
            return;
        }
        diagnostic_work(1 + self.diagnostics.len());
        let message = message();
        if first_failure {
            self.diagnostics.retain(|previous| previous != &message);
            self.diagnostics.insert(0, message);
            self.diagnostics.truncate(MAX_DIAGNOSTICS);
            return;
        }
        if self.diagnostics.contains(&message) {
            return;
        }
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(message);
        }
    }

    fn error(&mut self, error: &JvmError) {
        let status = match error {
            JvmError::Malformed(_) => "failed",
            JvmError::Unsupported(_) => "partial",
        };
        self.diagnose(status, || error.to_string());
    }
}

#[derive(Clone, Eq, PartialEq)]
enum State {
    Unreached,
    Known(Vec<JvmValueKind>),
    Unknown,
}

struct Flow<'a> {
    indices: HashMap<usize, usize>,
    decoded_bytes: usize,
    code_length: usize,
    rows: &'a [JvmInstruction],
}

impl Flow<'_> {
    fn target(&self, source: usize, target: i64, result: &mut JvmPseudocode) -> Option<usize> {
        if let Ok(offset) = usize::try_from(target) {
            if offset < self.code_length {
                if let Some(index) = self.indices.get(&offset) {
                    return Some(*index);
                }
                if offset >= self.decoded_bytes {
                    result.diagnose("partial", || {
                        format!("L{source}: target L{target} is outside the decoded prefix")
                    });
                    return None;
                }
            }
        }
        result.diagnose("failed", || {
            format!("L{source}: target L{target} is not an instruction boundary")
        });
        None
    }

    fn successors(
        &self,
        row: &JvmInstruction,
        raw: &[u8],
        result: &mut JvmPseudocode,
    ) -> Vec<usize> {
        let mut successors = Vec::new();
        let mut add = |target| {
            successors.extend(self.target(row.offset, target, result));
        };
        match &row.operand {
            Some(JvmOperand::Switch {
                default_target_offset,
                case_count,
                ..
            }) => {
                add(*default_target_offset);
                let padding = (4 - (row.offset + 1) % 4) % 4;
                let first_offset = 1 + padding + if row.opcode == 0xaa { 12 } else { 8 };
                let size = if row.opcode == 0xaa { 4 } else { 8 };
                if raw.len() != first_offset + case_count * size {
                    result.diagnose("failed", || {
                        format!("L{}: inconsistent switch span", row.offset)
                    });
                } else {
                    for entry in raw[first_offset..].chunks_exact(size) {
                        let displacement =
                            i32::from_be_bytes(entry[size - 4..].try_into().unwrap());
                        add(row.offset as i64 + i64::from(displacement));
                    }
                }
            }
            Some(JvmOperand::Branch { target_offset, .. }) => {
                add(*target_offset);
                if !matches!(row.opcode, 0xa7 | 0xc8) {
                    add((row.offset + row.byte_length) as i64);
                }
            }
            _ if matches!(row.opcode, 0xac..=0xb1 | 0xbf | 0xa9) || wide_ret(row) => {}
            _ => {
                let next = row.offset + row.byte_length;
                // Reachable fallthrough off the end is checked during propagation.
                if next < self.code_length {
                    add(next as i64);
                }
            }
        }
        successors.sort_unstable();
        successors.dedup();
        successors
    }
}

fn wide_ret(row: &JvmInstruction) -> bool {
    matches!(
        row.operand,
        Some(JvmOperand::Local {
            wide_mnemonic: Some("ret"),
            ..
        })
    )
}

struct Worklist {
    states: Vec<State>,
    pending: VecDeque<usize>,
    values: usize,
}

impl Worklist {
    fn merge(
        &mut self,
        index: usize,
        incoming: &State,
        flow: &Flow<'_>,
        result: &mut JvmPseudocode,
    ) {
        let current = &mut self.states[index];
        if current == incoming || matches!(current, State::Unknown) {
            return;
        }
        let offset = flow.rows[index].offset;
        if let State::Known(previous) = current {
            self.values -= previous.len();
            if let State::Known(next) = incoming {
                result.diagnose("failed", || {
                    format!(
                        "L{offset}: conflicting incoming stack categories ({} and {} values)",
                        previous.len(),
                        next.len()
                    )
                });
            }
            *current = State::Unknown;
        } else if let State::Known(next) = incoming {
            if self.values + next.len() > MAX_STACK_VALUES {
                result.diagnose("partial", || {
                    format!("L{offset}: aggregate operand stack budget reached")
                });
                *current = State::Unknown;
            } else {
                self.values += next.len();
                *current = incoming.clone();
            }
        } else {
            *current = State::Unknown;
        }
        self.pending.push_back(index);
    }
}

pub(crate) fn render(bytes: &[u8], input: &JvmPseudocodeInput<'_>, dynamic: bool) -> JvmPseudocode {
    let mut result = JvmPseudocode {
        status: "complete",
        diagnostics: Vec::new(),
        lines: Vec::new(),
    };
    let Some(code) = &input.method.code else {
        result.diagnose("partial", || "method has no Code attribute".into());
        return result;
    };
    if let Some(error) = &input.error {
        result.error(error);
    }
    if input.decoded_bytes < code.byte_length {
        result.diagnose("partial", || {
            format!(
                "decoded {} of {} code bytes",
                input.decoded_bytes, code.byte_length
            )
        });
    }
    if input.exceptions_limited {
        result.diagnose("partial", || {
            "exception table preview leaves handlers unanalyzed".into()
        });
    }
    let receiver_words = usize::from(input.method.access_flags & 0x0008 == 0);
    let parameter_words = input
        .signature
        .parameters
        .iter()
        .map(|kind| kind.slots())
        .sum::<usize>();
    if receiver_words + parameter_words > usize::from(code.max_locals) {
        result.diagnose("failed", || {
            format!(
                "method arguments exceed max_locals of {} words",
                code.max_locals
            )
        });
    }
    let rows = &input.instructions;
    let flow = Flow {
        rows,
        indices: rows
            .iter()
            .enumerate()
            .map(|(index, row)| (row.offset, index))
            .collect(),
        code_length: code.byte_length,
        decoded_bytes: input.decoded_bytes,
    };
    let mut edges = Vec::with_capacity(rows.len());
    let mut effects = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(raw) = bytes.get(row.file_offset..row.file_offset.saturating_add(row.byte_length))
        else {
            result.diagnose("failed", || {
                format!("L{}: instruction bytes unavailable", row.offset)
            });
            edges.push(Vec::new());
            effects.push(None);
            continue;
        };
        let successors = flow.successors(row, raw, &mut result);
        edges.push(successors);
        let effect = match classify(row, &input.method, &input.signature, &input.refs, dynamic) {
            Ok(Some(effect)) => {
                if let Some(message) = &effect.diagnostic {
                    result.diagnose("partial", || format!("L{}: {message}", row.offset));
                }
                Some(effect)
            }
            Ok(None) => {
                result.diagnose("partial", || {
                    format!("L{}: unsupported {}", row.offset, row.mnemonic)
                });
                None
            }
            Err(error) => {
                result.error(&error);
                None
            }
        };
        effects.push(effect);
    }
    let mut work = Worklist {
        states: vec![State::Unreached; rows.len()],
        pending: VecDeque::new(),
        values: 0,
    };
    if let Some(entry) = flow.indices.get(&0) {
        work.merge(*entry, &State::Known(Vec::new()), &flow, &mut result);
    }
    let handler_stack = State::Known(vec![JvmValueKind::Reference]);
    for exception in &input.exceptions {
        let start = flow.target(
            exception.handler_offset,
            exception.start_offset as i64,
            &mut result,
        );
        let end_valid = exception.end_offset == code.byte_length
            || flow
                .target(
                    exception.handler_offset,
                    exception.end_offset as i64,
                    &mut result,
                )
                .is_some();
        let handler = flow.target(
            exception.handler_offset,
            exception.handler_offset as i64,
            &mut result,
        );
        if exception.start_offset >= exception.end_offset {
            result.diagnose("failed", || {
                format!(
                    "exception entry at file offset {:#x} has an empty or reversed interval",
                    exception.file_offset
                )
            });
        } else if let (Some(_), true, Some(handler)) = (start, end_valid, handler) {
            if code.max_stack == 0 {
                result.diagnose("failed", || {
                    format!(
                        "L{}: exception handler stack exceeds max_stack",
                        exception.handler_offset
                    )
                });
                work.merge(handler, &State::Unknown, &flow, &mut result);
            } else {
                work.merge(handler, &handler_stack, &flow, &mut result);
            }
        }
    }
    while let Some(index) = work.pending.pop_front() {
        let row = &rows[index];
        if row.offset + row.byte_length == code.byte_length && falls_through(row) {
            result.diagnose("failed", || {
                format!(
                    "L{}: control falls through the end of the code array",
                    row.offset
                )
            });
        }
        let outgoing = match (&effects[index], &work.states[index]) {
            (Some(effect), State::Known(stack)) => {
                match apply(stack, effect, usize::from(code.max_stack)) {
                    Ok(transition) => State::Known(transition.stack),
                    Err(error) => {
                        result.diagnose("failed", || format!("L{}: {error}", row.offset));
                        State::Unknown
                    }
                }
            }
            _ => State::Unknown,
        };
        for &next in &edges[index] {
            work.merge(next, &outgoing, &flow, &mut result);
        }
    }
    for (index, row) in rows.iter().enumerate() {
        let raw = bytes
            .get(row.file_offset..row.file_offset.saturating_add(row.byte_length))
            .unwrap_or_default();
        if raw.len() > MAX_RAW_BYTES {
            result.diagnose("partial", || {
                format!(
                    "L{}: raw byte preview limited to {MAX_RAW_BYTES} bytes",
                    row.offset
                )
            });
        }
        if matches!(&row.operand, Some(JvmOperand::Switch { case_count, cases, .. }) if *case_count > cases.len())
        {
            result.diagnose("partial", || {
                format!("L{}: switch case text is a preview", row.offset)
            });
        }
        let state = &work.states[index];
        let (before, transition) = match (state, &effects[index]) {
            (State::Known(stack), Some(effect)) => (
                Some(stack.len()),
                apply(stack, effect, usize::from(code.max_stack)).ok(),
            ),
            (State::Known(stack), None) => (Some(stack.len()), None),
            _ => (None, None),
        };
        let text = match (&effects[index], &transition) {
            (Some(effect), Some(transition)) => pseudocode(row, effect, transition),
            (None, _) => format!("opaque {}", row.mnemonic),
            _ => format!("{} /* operand stack unavailable */", row.mnemonic),
        };
        result.lines.push(JvmPseudocodeLine {
            offset: row.offset,
            file_offset: row.file_offset,
            byte_length: row.byte_length,
            opcode: row.opcode,
            mnemonic: row.mnemonic.to_string(),
            bytes_hex: bytes_hex(&raw[..raw.len().min(MAX_RAW_BYTES)]),
            text,
            stack_before: before,
            stack_after: transition.map(|value| value.stack.len()),
            reachable: !matches!(state, State::Unreached),
        });
    }
    result
}

fn bytes_hex(raw: &[u8]) -> String {
    let mut output = String::with_capacity(raw.len() * 2);
    for byte in raw {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn falls_through(row: &JvmInstruction) -> bool {
    !matches!(row.opcode, 0xa7 | 0xa9..=0xb1 | 0xbf | 0xc8) && !wide_ret(row)
}

struct Transition {
    stack: Vec<JvmValueKind>,
    base: usize,
    sources: Vec<usize>,
}

fn apply(
    stack: &[JvmValueKind],
    effect: &JvmEffect,
    max_stack: usize,
) -> Result<Transition, String> {
    let (base, sources, pushes) = if let JvmAction::Shuffle(opcode) = effect.action {
        let (count, order) = shuffle(stack, opcode)?;
        let base = stack.len() - count;
        let pushes = order.iter().map(|&index| stack[base + index]).collect();
        let sources = if order.is_empty() {
            (base..stack.len()).collect()
        } else {
            order.iter().map(|&index| base + index).collect()
        };
        (base, sources, pushes)
    } else {
        let base = stack
            .len()
            .checked_sub(effect.pops.len())
            .ok_or("operand stack underflow")?;
        if stack[base..] != effect.pops {
            return Err(format!(
                "operand stack categories {:?} do not match {:?}",
                &stack[base..],
                effect.pops
            ));
        }
        (base, (base..stack.len()).collect(), effect.pushes.clone())
    };
    let mut new_stack = stack[..base].to_vec();
    new_stack.extend(pushes);
    if new_stack.iter().map(|value| value.slots()).sum::<usize>() > max_stack {
        return Err(format!(
            "operand stack exceeds max_stack of {max_stack} words"
        ));
    }
    Ok(Transition {
        stack: new_stack,
        base,
        sources,
    })
}

fn shuffle(stack: &[JvmValueKind], opcode: u8) -> Result<(usize, &'static [usize]), String> {
    let mut words = stack.iter().rev().map(|kind| kind.slots());
    let shape = [words.next(), words.next(), words.next(), words.next()];
    use std::option::Option::Some as S;
    match (opcode, shape) {
        (0x57, [S(1), ..]) => Ok((1, &[])),
        (0x58, [S(2), ..]) => Ok((1, &[])),
        (0x58, [S(1), S(1), ..]) => Ok((2, &[])),
        (0x59, [S(1), ..]) => Ok((1, &[0, 0])),
        (0x5a, [S(1), S(1), ..]) => Ok((2, &[1, 0, 1])),
        (0x5b, [S(1), S(2), ..]) => Ok((2, &[1, 0, 1])),
        (0x5b, [S(1), S(1), S(1), ..]) => Ok((3, &[2, 0, 1, 2])),
        (0x5c, [S(2), ..]) => Ok((1, &[0, 0])),
        (0x5c, [S(1), S(1), ..]) => Ok((2, &[0, 1, 0, 1])),
        (0x5d, [S(2), S(1), ..]) => Ok((2, &[1, 0, 1])),
        (0x5d, [S(1), S(1), S(1), ..]) => Ok((3, &[1, 2, 0, 1, 2])),
        (0x5e, [S(2), S(2), ..]) => Ok((2, &[1, 0, 1])),
        (0x5e, [S(2), S(1), S(1), ..]) => Ok((3, &[2, 0, 1, 2])),
        (0x5e, [S(1), S(1), S(2), ..]) => Ok((3, &[1, 2, 0, 1, 2])),
        (0x5e, [S(1), S(1), S(1), S(1)]) => Ok((4, &[2, 3, 0, 1, 2, 3])),
        (0x5f, [S(1), S(1), ..]) => Ok((2, &[1, 0])),
        _ => Err("invalid operand stack shape for stack shuffle".into()),
    }
}

fn pseudocode(row: &JvmInstruction, effect: &JvmEffect, transition: &Transition) -> String {
    let mut args: Vec<_> = transition
        .sources
        .iter()
        .map(|source| format!("s{source}"))
        .collect();
    let base = transition.base;
    let expression = match &effect.action {
        JvmAction::Nop => "nop".into(),
        JvmAction::Literal(value) => value.clone(),
        JvmAction::Load(index) => format!("l{index}"),
        JvmAction::Store(index) => return format!("l{index} = {}", args.join(", ")),
        JvmAction::Increment(index, value) => return format!("l{index} = iinc(l{index}, {value})"),
        JvmAction::Compute { mnemonic, operands } => {
            args.extend(operands.iter().cloned());
            format!("{mnemonic}({})", args.join(", "))
        }
        JvmAction::Branch => {
            let Some(JvmOperand::Branch { target_offset, .. }) = row.operand else {
                return format!("opaque {}", row.mnemonic);
            };
            if args.is_empty() {
                return format!("goto L{target_offset}");
            }
            let fallthrough = row.offset + row.byte_length;
            return format!(
                "if {}({}) goto L{target_offset} else goto L{fallthrough}",
                row.mnemonic,
                args.join(", ")
            );
        }
        JvmAction::Switch => {
            let Some(JvmOperand::Switch {
                default_target_offset,
                case_count,
                cases,
            }) = &row.operand
            else {
                return format!("opaque {}", row.mnemonic);
            };
            let mut labels: Vec<_> = cases
                .iter()
                .map(|case| format!("{}: L{}", case.key, case.target_offset))
                .collect();
            if *case_count > cases.len() {
                labels.push(format!("… {} more cases", *case_count - cases.len()));
            }
            labels.push(format!("default: L{default_target_offset}"));
            return format!("switch {} {{ {} }}", args.join(", "), labels.join(", "));
        }
        JvmAction::Return if args.is_empty() => return "return".into(),
        JvmAction::Return => return format!("return {}", args.join(", ")),
        JvmAction::Throw => return format!("throw {}", args.join(", ")),
        JvmAction::Shuffle(opcode) if matches!(opcode, 0x57 | 0x58) => {
            return format!("drop {}", args.join(", "));
        }
        JvmAction::Shuffle(_) => {
            let destinations: Vec<_> = (base..transition.stack.len())
                .map(|slot| format!("s{slot}"))
                .collect();
            return format!("({}) = ({})", destinations.join(", "), args.join(", "));
        }
    };
    if transition.stack.len() > base {
        format!("s{base} = {expression}")
    } else {
        expression
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use JvmValueKind::{Int, Long};

    #[test]
    fn dup2_x2_supports_each_category_form() {
        for (input, expected, sources) in [
            (
                vec![Int, Int, Int, Int],
                vec![Int, Int, Int, Int, Int, Int],
                vec![2, 3, 0, 1, 2, 3],
            ),
            (
                vec![Long, Int, Int],
                vec![Int, Int, Long, Int, Int],
                vec![1, 2, 0, 1, 2],
            ),
            (
                vec![Int, Int, Long],
                vec![Long, Int, Int, Long],
                vec![2, 0, 1, 2],
            ),
            (vec![Long, Long], vec![Long, Long, Long], vec![1, 0, 1]),
        ] {
            let effect = JvmEffect {
                pops: Vec::new(),
                pushes: Vec::new(),
                action: JvmAction::Shuffle(0x5e),
                diagnostic: None,
            };
            let output = apply(&input, &effect, 6).unwrap();
            assert_eq!(output.stack, expected);
            assert_eq!(output.sources, sources);
            assert!(apply(&input, &effect, 5).is_err());
        }
        assert!(shuffle(&[Int, Long, Int], 0x5e).is_err());
    }

    #[test]
    fn diagnostics_past_the_cap_cost_nothing() {
        let mut result = JvmPseudocode {
            status: "complete",
            diagnostics: Vec::new(),
            lines: Vec::new(),
        };
        DIAGNOSTIC_WORK.with(|count| count.set(0));
        let calls = 10_000;
        for index in 0..calls {
            result.diagnose("partial", || format!("L{index}: unsupported"));
        }
        // A first failure still goes in front, past the cap.
        result.diagnose("failed", || "L9: malformed".to_owned());
        result.diagnose("partial", || "L0: unsupported".to_owned());
        let work = DIAGNOSTIC_WORK.with(|count| count.get());
        eprintln!("jvm diagnostic work: {work}");
        assert_eq!(result.status, "failed");
        assert_eq!(result.diagnostics.len(), MAX_DIAGNOSTICS);
        assert_eq!(result.diagnostics[0], "L9: malformed");
        assert_eq!(result.diagnostics[1], "L0: unsupported");
        assert_eq!(
            result.diagnostics[MAX_DIAGNOSTICS - 1],
            format!("L{}: unsupported", MAX_DIAGNOSTICS - 2)
        );
        assert!(
            work <= 4 * (MAX_DIAGNOSTICS * MAX_DIAGNOSTICS) as u64,
            "{work} units of diagnostic work for {calls} messages"
        );
    }

    #[test]
    fn pop2_sources_count_values() {
        let effect = JvmEffect {
            pops: Vec::new(),
            pushes: Vec::new(),
            action: JvmAction::Shuffle(0x58),
            diagnostic: None,
        };
        assert_eq!(apply(&[Int, Long], &effect, 3).unwrap().sources, [1]);
        assert_eq!(apply(&[Int, Int, Int], &effect, 3).unwrap().sources, [1, 2]);
        assert!(apply(&[Long, Int], &effect, 3).is_err());
    }
}
