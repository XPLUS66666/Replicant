//! Statement-level control-flow graph produced by leaving SSA form.
//! Types only: variable recovery and expression formation land in a later
//! stage and fill these in.

use serde::{Deserialize, Serialize};

use super::hir::{CallSite, Symbol};
use super::origin::{Basis, OriginId};

pub type StmtBlockId = u32;
pub type ExprId = u32;
pub type LocalId = u32;
pub type TyId = u32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ExprKind {
    Const(u128),
    Local(LocalId),
    /// The address of a code or data location in the image.
    Address(u64),
    Unary {
        op: UnaryOp,
        operand: ExprId,
    },
    Binary {
        op: BinaryExprOp,
        left: ExprId,
        right: ExprId,
    },
    /// Width change of an integer: truncate, zero-extend or sign-extend.
    Cast {
        signed: bool,
        operand: ExprId,
    },
    /// A little-endian load of the expression's width.
    Load {
        address: ExprId,
    },
    Select {
        condition: ExprId,
        when_true: ExprId,
        when_false: ExprId,
    },
    /// A named exact operation that C cannot express directly.
    Intrinsic {
        name: Symbol,
        arguments: Vec<ExprId>,
    },
    /// A value the recorded input does not determine.
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnaryOp {
    Not,
    Neg,
    LogicalNot,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BinaryExprOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Lshr,
    Ashr,
    Eq,
    Ne,
    Ult,
    Ule,
    Ugt,
    Uge,
    Slt,
    Sle,
    Sgt,
    Sge,
    LogicalAnd,
    LogicalOr,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Expr {
    pub kind: ExprKind,
    pub bits: u16,
    pub ty: TyId,
    pub origin: OriginId,
    pub basis: Basis,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StmtKind {
    Assign {
        var: LocalId,
        e: ExprId,
    },
    Store {
        place: ExprId,
        e: ExprId,
    },
    Call {
        dst: Option<LocalId>,
        site: Box<CallSite>,
        args: Vec<ExprId>,
    },
    Opaque {
        reason: Symbol,
    },
    Comment {
        text: Symbol,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Stmt {
    pub kind: StmtKind,
    pub origin: OriginId,
    pub basis: Basis,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StmtTerminator {
    Jump(StmtBlockId),
    Branch {
        cond: ExprId,
        then_: StmtBlockId,
        else_: StmtBlockId,
    },
    Switch {
        sel: ExprId,
        cases: Vec<(u64, StmtBlockId)>,
        default: Option<StmtBlockId>,
    },
    Return {
        value: Option<ExprId>,
    },
    IndirectJump {
        target: ExprId,
    },
    Unrecovered {
        target: Option<u64>,
    },
    NoReturn,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StmtBlock {
    pub start: u64,
    pub stmts: Vec<Stmt>,
    pub term: StmtTerminator,
    pub term_origin: OriginId,
    pub preds: Vec<StmtBlockId>,
    pub succs: Vec<StmtBlockId>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VariableKind {
    Param,
    Local,
    Temporary,
    /// Declared and visible, but its value is not determined by the input.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Variable {
    pub name: Symbol,
    pub bits: u16,
    pub ty: TyId,
    pub kind: VariableKind,
    pub origin: OriginId,
    pub basis: Basis,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StmtCfg {
    pub entry: u64,
    pub blocks: Vec<StmtBlock>,
    pub exprs: Vec<Expr>,
    pub vars: Vec<Variable>,
    pub symbols: Vec<String>,
}
