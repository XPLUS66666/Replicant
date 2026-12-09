//! Arguments of the `diff_binaries` tool (see `zword::bindiff`).

use anyhow::{Result, ensure};
use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use serde_json::{Value, json};
use zword::{bindiff, onecall};

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiffRequest {
    /// 64-digit binary ID of the old build. Provide old_binary_id or
    /// old_path, not both.
    pub old_binary_id: Option<String>,
    /// Local ELF, PE or thin Mach-O file of the old build under the
    /// server's import root; imported on first use.
    pub old_path: Option<String>,
    /// 64-digit binary ID of the new build. Provide new_binary_id or
    /// new_path, not both.
    pub new_binary_id: Option<String>,
    /// Local file of the new build under the server's import root.
    pub new_path: Option<String>,
    /// summary (default): counts and the ten least similar pairs. changed:
    /// matched pairs whose code differs, least similar first. identical:
    /// matched pairs with the same code and references. added: functions
    /// only in the new build. removed: functions only in the old build.
    /// unmatched: groups of functions with several equally good
    /// candidates, never paired. pair: one matched pair named by function:
    /// changed blocks, calls, strings and constants, and a pseudocode line
    /// diff.
    pub view: Option<String>,
    /// For view pair: a function name, or an address with 0x anywhere in
    /// the function, of the build side names.
    pub function: Option<String>,
    /// old (default; new for view added): the build that function, from
    /// and to refer to.
    pub side: Option<String>,
    /// Keep rows whose name on either side contains this text, ignoring
    /// case.
    pub name_contains: Option<String>,
    /// Keep rows whose address on side is at or above this hexadecimal
    /// address (0x...).
    pub from: Option<String>,
    /// Keep rows whose address on side is below this hexadecimal address.
    pub to: Option<String>,
    /// Zero-based offset among rows (pseudocode hunk lines for pair). Use
    /// the previous next_offset.
    pub offset: Option<usize>,
    /// Rows per page, from 1 to 256. Defaults to 32 (64 hunk lines for
    /// pair).
    pub limit: Option<usize>,
    /// Match without symbol and export names, as for stripped builds.
    /// Import thunks still match by import. Defaults to false.
    #[serde(default)]
    pub no_names: bool,
    /// Reply shape: brief (default) or full. full adds function sizes and
    /// extents, both builds' function index and feature IDs and coverage,
    /// and the matcher's work.
    pub detail: Option<String>,
    /// Milliseconds this call may spend preparing (function indexes,
    /// features, matching) before it returns status preparing. Defaults to
    /// 2000. Maximum 600000.
    pub budget_ms: Option<u64>,
}

fn address(text: &Option<String>) -> Result<Option<u64>> {
    text.as_deref()
        .map(|text| match onecall::parse_subject(text)? {
            onecall::Subject::Address(address) => Ok(address),
            onecall::Subject::Name(_) => anyhow::bail!("from and to take 0x addresses"),
        })
        .transpose()
}

impl DiffRequest {
    /// The old and new binary, each an ID or a path.
    pub fn targets(&self) -> Result<(String, String)> {
        let pick = |id: &Option<String>, path: &Option<String>, label: &str| match (id, path) {
            (Some(id), None) => Ok(id.clone()),
            (None, Some(path)) => Ok(path.clone()),
            _ => anyhow::bail!("provide exactly one of {label}_binary_id or {label}_path"),
        };
        Ok((
            pick(&self.old_binary_id, &self.old_path, "old")?,
            pick(&self.new_binary_id, &self.new_path, "new")?,
        ))
    }

    pub fn request(&self) -> Result<bindiff::Request> {
        ensure!(
            self.budget_ms.is_none_or(|ms| ms <= onecall::MAX_BUDGET_MS),
            "budget_ms must be at most {}",
            onecall::MAX_BUDGET_MS
        );
        Ok(bindiff::Request {
            view: self.view.as_deref().unwrap_or("summary").parse()?,
            function: self
                .function
                .as_deref()
                .map(onecall::parse_subject)
                .transpose()?,
            side: self.side.as_deref().map(str::parse).transpose()?,
            name_contains: self.name_contains.clone(),
            from: address(&self.from)?,
            to: address(&self.to)?,
            offset: self.offset.unwrap_or(0),
            limit: self.limit,
            use_names: !self.no_names,
            detail: self.detail.as_deref().unwrap_or("brief").parse()?,
        })
    }

    /// The call to repeat, naming both builds by ID.
    pub fn retry(&self, old: &str, new: &str) -> Value {
        json!({
            "tool": "diff_binaries",
            "arguments": {
                "old_binary_id": old,
                "new_binary_id": new,
                "view": self.view,
                "function": self.function,
                "side": self.side,
                "name_contains": self.name_contains,
                "from": self.from,
                "to": self.to,
                "offset": self.offset,
                "limit": self.limit,
                "no_names": self.no_names,
                "detail": self.detail,
                "budget_ms": self.budget_ms,
            },
        })
    }
}
