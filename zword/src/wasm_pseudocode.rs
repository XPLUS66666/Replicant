use std::fmt::Write;

use anyhow::{Context, Result};
use wasmparser::{BlockType, FuncType, Operator, WasmModuleResources};

const MAX_NESTING: usize = 4096;
const MAX_TABLE_TARGETS: u32 = 64;
// Relative depths are at most four digits under MAX_NESTING, so even a
// chunk full of these tables fits the pack's existing byte bound.
const MAX_WIDE_TABLE_TARGETS: u32 = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    V1,
    V2,
    V3,
}

impl Profile {
    pub(crate) const CURRENT: Self = Self::V3;

    pub(crate) fn plan_name(self) -> &'static str {
        match self {
            Self::V1 => "wasm_pseudocode-v1",
            Self::V2 => "wasm_pseudocode-v2",
            Self::V3 => "wasm_pseudocode-v3",
        }
    }

    pub(crate) fn from_plan(name: &str) -> Option<Self> {
        match name {
            "wasm_pseudocode-v1" => Some(Self::V1),
            "wasm_pseudocode-v2" => Some(Self::V2),
            "wasm_pseudocode-v3" => Some(Self::V3),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Function,
    Block,
    Loop,
    If,
}

struct Frame {
    kind: Kind,
    index: usize,
}

impl Frame {
    fn label(&self) -> String {
        match self.kind {
            Kind::Function => "F".to_owned(),
            _ => format!("L{}", self.index),
        }
    }
}

/// This models the same operand stack at a finer granularity than the rendered
/// statements. Each control frame records its identity while the validator
/// supplies arities and confirms nesting before any line is emitted.
pub(crate) struct Control {
    frames: Vec<Frame>,
    results: usize,
    opaque_control: bool,
    profile: Profile,
}

impl Control {
    pub(crate) fn new(
        resources: &impl WasmModuleResources,
        index: u32,
        profile: Profile,
    ) -> Result<Self> {
        Ok(Self {
            frames: vec![Frame {
                kind: Kind::Function,
                index: 0,
            }],
            results: function_type(resources, index)?.results().len(),
            opaque_control: false,
            profile,
        })
    }

    pub(crate) fn render(
        &mut self,
        op: &Operator<'_>,
        index: usize,
        resources: &impl WasmModuleResources,
        before: usize,
        after: usize,
    ) -> Result<(usize, Option<String>)> {
        if self.opaque_control || self.frames.len() != before {
            self.opaque_control = true;
            return Ok((0, None));
        }
        let mut indent = before.saturating_sub(1);
        let text = match op {
            Operator::Block { blockty } | Operator::Loop { blockty } | Operator::If { blockty } => {
                if before >= MAX_NESTING {
                    self.opaque_control = true;
                    return Ok((indent, None));
                }
                let (params, results) = block_arity(*blockty, resources)?;
                let (kind, name, condition) = match op {
                    Operator::Loop { .. } => (Kind::Loop, "loop", ""),
                    Operator::If { .. } => (Kind::If, "if", ", pop()"),
                    _ => (Kind::Block, "block", ""),
                };
                self.frames.push(Frame { kind, index });
                Some(format!(
                    "{name} L{index}({params}, {results}{condition}) {{"
                ))
            }
            Operator::Else => {
                indent = indent.saturating_sub(1);
                Some("} else {".to_owned())
            }
            Operator::End => {
                self.frames.pop();
                if self.frames.is_empty() {
                    Some(self.return_values())
                } else {
                    indent = indent.saturating_sub(1);
                    Some("}".to_owned())
                }
            }
            Operator::Br { relative_depth } => Some(self.transfer(*relative_depth)?),
            Operator::BrIf { relative_depth } => {
                Some(format!("if (pop()) {}", self.transfer(*relative_depth)?))
            }
            Operator::BrTable { targets } if targets.len() <= MAX_TABLE_TARGETS => {
                let labels = targets
                    .targets()
                    .map(|depth| Ok(self.target(depth?)?.label()))
                    .collect::<Result<Vec<_>>>()?;
                let default = self.target(targets.default())?.label();
                Some(format!(
                    "branch_table(pop(), [{}], {default});",
                    labels.join(", ")
                ))
            }
            Operator::BrTable { targets }
                if self.profile == Profile::V3 && targets.len() <= MAX_WIDE_TABLE_TARGETS =>
            {
                let mut text = String::with_capacity(targets.len() as usize * 6 + 40);
                text.push_str("branch_table_depths(pop(), [");
                for (index, depth) in targets.targets().enumerate() {
                    if index != 0 {
                        text.push_str(", ");
                    }
                    write!(text, "{}", depth?)?;
                }
                write!(text, "], {});", targets.default())?;
                Some(text)
            }
            Operator::Return => Some(self.return_values()),
            Operator::Call { function_index } | Operator::ReturnCall { function_index } => {
                let ty = function_type(resources, *function_index)?;
                let name = if matches!(op, Operator::ReturnCall { .. }) {
                    "return_call"
                } else {
                    "call"
                };
                Some(format!(
                    "{name}(f_{function_index}, {}, {});",
                    ty.params().len(),
                    ty.results().len()
                ))
            }
            Operator::CallIndirect {
                type_index,
                table_index,
            }
            | Operator::ReturnCallIndirect {
                type_index,
                table_index,
            } => {
                let ty = indexed_type(resources, *type_index)?;
                let name = if matches!(op, Operator::ReturnCallIndirect { .. }) {
                    "return_call_indirect"
                } else {
                    "call_indirect"
                };
                Some(format!(
                    "{name}(table[{table_index}], {type_index}, {}, {});",
                    ty.params().len(),
                    ty.results().len()
                ))
            }
            Operator::MemoryCopy { dst_mem, src_mem } if self.profile == Profile::V3 => {
                // The intrinsic checks both ranges before copying and supports overlap.
                Some(format!(
                    "memory_copy(memory[{dst_mem}], memory[{src_mem}], top(2), top(1), top(0)); pop_n(3);"
                ))
            }
            Operator::MemoryFill { mem } if self.profile == Profile::V3 => Some(format!(
                "memory_fill(memory[{mem}], top(2), top(1), top(0)); pop_n(3);"
            )),
            Operator::Unreachable => Some("trap();".to_owned()),
            _ => crate::wasm_scalar::render(op).or_else(|| match self.profile {
                Profile::V1 => None,
                Profile::V2 | Profile::V3 => crate::wasm_scalar::render_float(op),
            }),
        };
        if self.frames.len() != after {
            self.opaque_control = true;
            return Ok((indent, None));
        }
        Ok((indent, text))
    }

    fn target(&self, depth: u32) -> Result<&Frame> {
        self.frames
            .iter()
            .rev()
            .nth(depth as usize)
            .context("validated branch target is missing")
    }

    fn transfer(&self, depth: u32) -> Result<String> {
        let target = self.target(depth)?;
        Ok(match target.kind {
            Kind::Function => self.return_values(),
            Kind::Loop => format!("continue_at({});", target.label()),
            Kind::Block | Kind::If => format!("break_to({});", target.label()),
        })
    }

    fn return_values(&self) -> String {
        format!("return_values({});", self.results)
    }
}

fn block_arity(ty: BlockType, resources: &impl WasmModuleResources) -> Result<(usize, usize)> {
    Ok(match ty {
        BlockType::Empty => (0, 0),
        BlockType::Type(_) => (0, 1),
        BlockType::FuncType(index) => {
            let ty = indexed_type(resources, index)?;
            (ty.params().len(), ty.results().len())
        }
    })
}

fn indexed_type(resources: &impl WasmModuleResources, index: u32) -> Result<&FuncType> {
    Ok(resources
        .sub_type_at(index)
        .context("validated function type is missing")?
        .unwrap_func())
}

fn function_type(resources: &impl WasmModuleResources, index: u32) -> Result<&FuncType> {
    let id = resources
        .type_id_of_function(index)
        .context("validated function type is missing")?;
    Ok(resources.sub_type_at_id(id).unwrap_func())
}
