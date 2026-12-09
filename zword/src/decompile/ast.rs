//! Structured control-flow tree over statement blocks. Types only: the
//! dominator-based structuring pass lands in a later stage.

use serde::{Deserialize, Serialize};

use super::origin::{Basis, Evidence, OriginId};
use super::stmt::{ExprId, StmtBlockId};

pub type NodeId = u32;
pub type LabelId = u32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Case {
    pub values: Vec<u64>,
    pub body: NodeId,
    /// Control falls into the next case instead of leaving the switch.
    pub falls_through: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NodeKind {
    Seq(Vec<NodeId>),
    Basic(StmtBlockId),
    If {
        cond: ExprId,
        then_: NodeId,
        else_: Option<NodeId>,
    },
    While {
        cond: ExprId,
        body: NodeId,
    },
    DoWhile {
        body: NodeId,
        cond: ExprId,
    },
    For {
        init: NodeId,
        cond: ExprId,
        step: NodeId,
        body: NodeId,
    },
    Loop {
        body: NodeId,
    },
    Switch {
        sel: ExprId,
        cases: Vec<Case>,
        default: Option<NodeId>,
        evidence: Evidence,
    },
    Break,
    Continue,
    Return(Option<ExprId>),
    Goto(LabelId),
    Label(LabelId, NodeId),
    Unrecovered {
        target: Option<u64>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Node {
    pub kind: NodeKind,
    pub origin: OriginId,
    pub basis: Basis,
    /// The node is a bounded copy of another, made by tail duplication.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub duplicated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ast {
    pub nodes: Vec<Node>,
    pub root: Option<NodeId>,
    /// Edges that could not be expressed without a goto.
    pub unstructured_edges: u32,
}
