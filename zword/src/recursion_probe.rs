//! Test-only probe of how deep a named routine nests on the current thread.
//!
//! A routine that must not recurse without bound calls [`enter`] first and
//! keeps the guard for its body. A test resets the probe, runs the hostile
//! input at a size the stack survives, and asserts on [`max`]: the nesting
//! is measured instead of overflowing the stack.

use std::cell::RefCell;
use std::collections::HashMap;

thread_local! {
    /// Per name: the nesting now and the deepest since the last reset.
    static DEPTHS: RefCell<HashMap<&'static str, (u32, u32)>> = RefCell::new(HashMap::new());
}

pub(crate) struct Guard(&'static str);

pub(crate) fn enter(name: &'static str) -> Guard {
    DEPTHS.with(|depths| {
        let mut depths = depths.borrow_mut();
        let entry = depths.entry(name).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.max(entry.0);
    });
    Guard(name)
}

impl Drop for Guard {
    fn drop(&mut self) {
        DEPTHS.with(|depths| {
            if let Some(entry) = depths.borrow_mut().get_mut(self.0) {
                entry.0 = entry.0.saturating_sub(1);
            }
        });
    }
}

pub(crate) fn reset(name: &'static str) {
    DEPTHS.with(|depths| {
        depths.borrow_mut().remove(name);
    });
}

/// The deepest nesting of `name` since its last reset.
pub(crate) fn max(name: &'static str) -> u32 {
    DEPTHS.with(|depths| depths.borrow().get(name).map_or(0, |entry| entry.1))
}
