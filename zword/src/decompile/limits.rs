//! Resource envelope of the native pipeline.
//!
//! Every loop whose length depends on the input spends from one per-function
//! budget. When a cap is hit the function is not failed: the driver falls
//! back to the previous completed stage and records which stage ran out.

use serde::{Deserialize, Serialize};

pub const MAX_BLOCKS: usize = 4_096;
pub const MAX_INSTRUCTIONS: usize = 65_536;
pub const MAX_EFFECTS: usize = 131_072;
pub const MAX_VALUES: usize = 1_000_000;
pub const MAX_VARIABLES: usize = 4_096;
pub const MAX_PROMOTED_SLOTS: usize = 2_048;
pub const MAX_FIXPOINT_ROUNDS: usize = 8;
/// Times simplification may rewrite one value.
pub const MAX_REWRITES_PER_VALUE: u8 = 8;
/// Nodes of one IR value tree, as in the legacy SSA builder.
pub const MAX_EXPRESSION_NODES: usize = 256;
/// Nesting depth of one IR value tree.
pub const MAX_EXPRESSION_DEPTH: usize = 64;
/// Passes of the iterative dominator computation.
pub const MAX_DOMINATOR_PASSES: usize = 64;
/// Total entries of all dominance frontiers.
pub const MAX_FRONTIER_ENTRIES: usize = 4_000_000;
/// Steps one function may spend across all stages.
pub const WORK_BUDGET: u64 = 50_000_000;

/// The stage that ran out of a resource.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Cfg,
    Dominators,
    Liveness,
    PhiPlacement,
    Rename,
    Taint,
    ConstantPropagation,
    Simplify,
    DeadCode,
    Emit,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Self::Cfg => "cfg",
            Self::Dominators => "dominators",
            Self::Liveness => "liveness",
            Self::PhiPlacement => "phi_placement",
            Self::Rename => "rename",
            Self::Taint => "taint",
            Self::ConstantPropagation => "constant_propagation",
            Self::Simplify => "simplify",
            Self::DeadCode => "dead_code",
            Self::Emit => "emit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitHit {
    pub stage: Stage,
}

#[derive(Debug, Clone)]
pub struct Budget {
    remaining: u64,
    stage: Stage,
}

impl Budget {
    pub fn new(steps: u64) -> Self {
        Self {
            remaining: steps,
            stage: Stage::Cfg,
        }
    }

    pub fn enter(&mut self, stage: Stage) {
        self.stage = stage;
    }

    pub fn stage(&self) -> Stage {
        self.stage
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Spend `steps`, failing in the current stage when none remain.
    pub fn spend(&mut self, steps: u64) -> Result<(), LimitHit> {
        match self.remaining.checked_sub(steps) {
            Some(remaining) => {
                self.remaining = remaining;
                Ok(())
            }
            None => {
                self.remaining = 0;
                Err(self.limit())
            }
        }
    }

    pub fn limit(&self) -> LimitHit {
        LimitHit { stage: self.stage }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_reports_the_stage_that_exhausted_it() {
        let mut budget = Budget::new(10);
        budget.enter(Stage::Liveness);
        assert_eq!(budget.spend(4), Ok(()));
        assert_eq!(budget.remaining(), 6);
        budget.enter(Stage::Rename);
        assert_eq!(
            budget.spend(7),
            Err(LimitHit {
                stage: Stage::Rename
            })
        );
        assert_eq!(budget.remaining(), 0);
        assert!(budget.spend(1).is_err());
        assert_eq!(budget.spend(0), Ok(()));
    }
}
