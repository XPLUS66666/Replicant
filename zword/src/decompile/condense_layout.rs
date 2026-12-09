//! Guard clauses: the short way out first.
//!
//! `if (c) { X; return a; } return b;` runs `return b;` exactly when `c`
//! is false, since the arm never falls through. It is laid out as
//! `if (!c) return b; X; return a;`: the arm that is one jump goes on the
//! `if` line and the long arm loses its braces. The tree is rewritten, so
//! that the evaluator runs what is printed.
//!
//! The rest of the sequence after the `if` moves only when it is one exit,
//! `break`, `continue` or `goto`, optionally after opaque effects and
//! statements that print nothing (an opaque effect just before an
//! unrecovered continuation is printed as a comment on it, `condense`).
//! Nothing jumps into the rest (no label), so it is reached only from the
//! `if`. The long arm is kept whole, labels included: a label names a
//! place, wherever it is printed.

use super::emit::{Cond, MAX_NESTING, Node, Stmt};
use super::hir::{Function, Op, Terminator};

/// Statements the moved rest may hold before its jump.
const MAX_REST_STATEMENTS: usize = 4;

/// Rewrite every sequence of the tree.
pub(crate) fn guard_clauses(function: &Function, nodes: &mut Vec<Node>, label_used: &[bool]) {
    rewrite(function, nodes, label_used, 0);
}

fn ends_explicitly(nodes: &[Node]) -> bool {
    match nodes.iter().rev().find(|node| {
        !matches!(
            node,
            Node::Stmt(Stmt::MemJoin { .. } | Stmt::HiddenSave { .. })
        )
    }) {
        Some(
            Node::Exit { .. } | Node::Break { .. } | Node::Continue { .. } | Node::Goto { .. },
        ) => true,
        Some(Node::If { then_, else_, .. }) => ends_explicitly(then_) && ends_explicitly(else_),
        _ => false,
    }
}

/// Whether `nodes` is one jump (an exit that never falls through, a
/// `break`, `continue` or `goto`), after only statements that print
/// nothing or opaque effects.
fn is_short_exit(function: &Function, nodes: &[Node]) -> bool {
    let Some((last, before)) = nodes.split_last() else {
        return false;
    };
    let jump = match last {
        Node::Exit { block } => matches!(
            function.blocks[*block as usize].term,
            Terminator::Return { .. } | Terminator::NoReturn | Terminator::Unrecovered { .. }
        ),
        Node::Break { .. } | Node::Continue { .. } | Node::Goto { .. } => true,
        _ => false,
    };
    jump && before.len() <= MAX_REST_STATEMENTS
        && before.iter().all(|node| match node {
            // A label here names nothing (the caller checks).
            Node::Label(_) | Node::Stmt(Stmt::MemJoin { .. } | Stmt::HiddenSave { .. }) => true,
            Node::Stmt(Stmt::Effect { value, .. }) => {
                matches!(function.value(*value).op, Op::OpaqueEffect { .. })
            }
            _ => false,
        })
}

fn rewrite(function: &Function, nodes: &mut Vec<Node>, label_used: &[bool], depth: usize) {
    if depth > MAX_NESTING * 2 {
        return;
    }
    for node in nodes.iter_mut() {
        match node {
            Node::If { then_, else_, .. } => {
                rewrite(function, then_, label_used, depth + 1);
                rewrite(function, else_, label_used, depth + 1);
            }
            Node::While { prelude, body, .. } => {
                rewrite(function, prelude, label_used, depth + 1);
                rewrite(function, body, label_used, depth + 1);
            }
            Node::DoWhile { body, .. } | Node::Loop { body, .. } => {
                rewrite(function, body, label_used, depth + 1)
            }
            Node::Switch { cases, default, .. } => {
                for case in cases {
                    rewrite(function, &mut case.body, label_used, depth + 1);
                }
                if let Some(default) = default {
                    rewrite(function, default, label_used, depth + 1);
                }
            }
            _ => {}
        }
    }
    // The last `if` of the sequence whose rest is a short exit.
    let Some(at) = nodes
        .iter()
        .rposition(|node| matches!(node, Node::If { .. }))
    else {
        return;
    };
    let rest = &nodes[at + 1..];
    if rest
        .iter()
        .any(|node| matches!(node, Node::Label(block) if label_used[*block as usize]))
    {
        return;
    }
    let rest: Vec<Node> = rest.to_vec();
    if !is_short_exit(function, &rest) {
        return;
    }
    let Node::If { then_, else_, .. } = &nodes[at] else {
        return;
    };
    // The arm must leave, hold more than the rest, and the `else` be empty.
    if !else_.is_empty() || !ends_explicitly(then_) || is_short_exit(function, then_) {
        return;
    }
    let Node::If {
        block,
        cond,
        then_,
        else_: _,
    } = nodes.remove(at)
    else {
        return;
    };
    nodes.truncate(at);
    // The moved rest never falls through either: the long arm follows the
    // `if` in the sequence, where control reaches it exactly when `c`.
    nodes.push(Node::If {
        block,
        cond: Cond {
            value: cond.value,
            negate: !cond.negate,
        },
        then_: rest,
        else_: Vec::new(),
    });
    nodes.extend(then_);
}

#[cfg(test)]
#[path = "condense_layout_tests.rs"]
mod tests;
