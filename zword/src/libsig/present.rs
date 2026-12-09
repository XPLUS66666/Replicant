//! Library names in other answers, applied at read time.
//!
//! `annotations::present` calls these helpers while it shapes a one-call
//! answer, so annotations and library names are applied in one pass over
//! the same stored lines: an annotated name wins, then a name from the
//! image's tables, then a library name. Stored artifacts are never
//! rewritten.

use std::{path::Path, sync::Arc};

use serde_json::{Map, Value, json};

use super::stored::{self, Applied};

/// The kind a substitution of a library name reports.
pub const KIND: &str = "library_signature";

pub const NOTE: &str = "Values marked library_match are inferred by zword from library signatures \
                        (apply_signatures): the code at the start equals a library function's code. \
                        Names the image's tables give are never replaced. Pass annotations false \
                        for the answer without them; signature_matches lists every match.";

/// The binary's applied matches when some name is shown. A load error is
/// returned to be reported beside the answer.
pub fn load(root: &Path, binary_id: &str) -> Result<Option<Arc<Applied>>, String> {
    match stored::load(root, binary_id) {
        Ok(Some(applied)) if applied.doc.counts.shown > 0 => Ok(Some(applied)),
        Ok(_) => Ok(None),
        Err(error) => Err(format!("{error:#}")),
    }
}

/// The placeholder pseudocode prints for an unnamed function.
pub fn placeholder(address: u64) -> String {
    format!("sub_{address:x}")
}

/// `library_match` of a row at `address`, when a shown match names it.
pub fn row_match(applied: &Applied, address: u64) -> Option<Map<String, Value>> {
    let row = applied.shown(address)?;
    let mut out = Map::new();
    out.insert("name".into(), json!(row.name));
    if !row.aliases.is_empty() {
        out.insert("aliases".into(), json!(row.aliases));
    }
    out.insert("confidence".into(), json!(row.confidence));
    out.insert("set".into(), json!(row.set));
    out.insert("version".into(), json!(row.version));
    out.insert("source".into(), json!(KIND));
    Some(out)
}

/// The shown name at `address`.
pub fn name_at(applied: &Applied, address: u64) -> Option<&str> {
    applied.shown(address)?.name.as_deref()
}
