//! The instruction set of each code range of an ARM64X image, for one
//! analysis.
//!
//! An ARM64X image's code map (`crate::image::pe_hybrid`) gives every code
//! range an architecture: ARM64, ARM64EC or x64. An analysis of such an
//! image under the current profile (sweep v121 on, and the one-function
//! commands) decodes a function with the instruction set its entry's range
//! declares, and ends any path that reaches a range of the other
//! instruction set, or bytes the map gives none: the function is partial
//! with a warning rather than misdecoded. Earlier sweep profiles analyse
//! without a scope and keep the graphs they made.
//!
//! The scope is set for the duration of one `analyze_function_as` call on
//! the analysing thread (callee proofs and refinement passes run on the
//! same thread inside it).

use std::cell::RefCell;
use std::rc::Rc;

use crate::image::pe_hybrid::{CodeArchitecture, PeHybrid};

/// Code map rows, sorted: start, end, whether they hold ARM64 instructions.
type Rows = Rc<Vec<(u64, u64, CodeArchitecture)>>;

thread_local! {
    static SCOPE: RefCell<Option<Rows>> = const { RefCell::new(None) };
}

/// Restores the previous scope when dropped.
pub(super) struct Guard(Option<Rows>);

impl Drop for Guard {
    fn drop(&mut self) {
        let previous = self.0.take();
        SCOPE.with(|scope| *scope.borrow_mut() = previous);
    }
}

/// Enter the scope of `hybrid` (or leave every scope, for `None`) until the
/// guard drops.
pub(super) fn enter(hybrid: Option<&PeHybrid>) -> Guard {
    let rows = hybrid.map(|hybrid| {
        Rc::new(
            hybrid
                .code_ranges
                .iter()
                .map(|range| (range.start, range.end, range.architecture))
                .collect::<Vec<_>>(),
        )
    });
    Guard(SCOPE.with(|scope| std::mem::replace(&mut *scope.borrow_mut(), rows)))
}

/// Whether a scope is active on this thread.
pub(super) fn active() -> bool {
    SCOPE.with(|scope| scope.borrow().is_some())
}

/// The row at `address` in the active scope: `None` without a scope,
/// `Some(None)` for an address the map gives no architecture.
pub(super) fn row_at(address: u64) -> Option<Option<(u64, u64, CodeArchitecture)>> {
    SCOPE.with(|scope| {
        let scope = scope.borrow();
        let rows = scope.as_ref()?;
        let index = rows.partition_point(|row| row.0 <= address);
        Some(
            index
                .checked_sub(1)
                .map(|index| rows[index])
                .filter(|row| address < row.1),
        )
    })
}

/// Whether decoding `arm64` (AArch64) or x86-64 instructions at `address`
/// is what the active scope declares. `Ok(end)` gives the end of the run of
/// rows of that instruction set (`None` without a scope); `Err` the reason
/// the path stops.
pub(super) fn check(address: u64, arm64: bool) -> Result<Option<u64>, String> {
    let Some(row) = row_at(address) else {
        return Ok(None);
    };
    let Some((_, end, architecture)) = row else {
        return Err(format!(
            "control flow reaches 0x{address:x}, which the ARM64X code map gives no instruction set"
        ));
    };
    if architecture.is_arm64() != arm64 {
        return Err(format!(
            "control flow reaches 0x{address:x} in an {} range of the ARM64X code map",
            architecture.name()
        ));
    }
    // Adjacent rows of the same instruction set continue the run.
    let mut end = end;
    while let Some(Some((start, next, architecture))) = row_at(end) {
        if start != end || architecture.is_arm64() != arm64 {
            break;
        }
        end = next;
    }
    Ok(Some(end))
}
