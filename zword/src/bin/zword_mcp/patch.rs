//! Requests of the patching tools (batch 10b, track patch). The logic is in
//! `zword::patch`.

use anyhow::{Result, ensure};
use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use serde_json::Value;
use zword::annotations::Source;
use zword::patch::{EditRequest, OpRequest};

use super::BinaryRef;

#[derive(Deserialize, JsonSchema)]
pub(crate) struct AssembleRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// x86_64 or aarch64, to assemble without a binary (then give neither
    /// path nor binary_id; names do not resolve).
    pub arch: Option<String>,
    /// Hex address the code will be at (default 0x0).
    pub address: Option<String>,
    /// Instructions separated by ; or newlines, e.g. "xor eax, eax; ret" or
    /// "mov w0, #0x1; ret".
    #[serde(default)]
    pub text: String,
    /// Also list every supported instruction form.
    #[serde(default)]
    pub forms: bool,
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct PatchRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// The patch set (1 to 64 of A-Z a-z 0-9 _ . -); created on first use.
    pub set: String,
    /// Up to 64 operations, applied together as one new version or not at
    /// all: {"kind":"assemble","address":"0x401136","text":"jmp 0x40114a"}
    /// (optional replace: original instructions to overwrite, default the
    /// fewest that hold the code, at most as many as text has; force: true to override the
    /// boundary, overrun, next-function and branch-target checks);
    /// {"kind":"bytes","address":"0x402010","hex":"01000000"};
    /// {"kind":"fill","address":"0x401200","length":16,"value":"nop"} (or a
    /// byte "0xcc"); {"kind":"remove","id":3}.
    #[serde(default)]
    pub ops: Vec<Value>,
    /// Remove the whole set (its versions stay in the annotation history).
    #[serde(default)]
    pub drop: bool,
    /// A description of the set (at most 1,024 bytes).
    pub description: Option<String>,
    /// Apply only when the set is at this version (0: must not exist yet).
    pub expected_version: Option<u64>,
    /// agent (default) or user.
    pub by: Option<String>,
}

impl PatchRequest {
    pub fn request(&self) -> Result<EditRequest> {
        ensure!(self.ops.len() <= 64, "at most 64 operations per call");
        let ops = self
            .ops
            .iter()
            .map(OpRequest::from_json)
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            !ops.is_empty() || self.drop || self.description.is_some(),
            "give ops, drop or description"
        );
        Ok(EditRequest {
            set: self.set.clone(),
            ops,
            drop: self.drop,
            description: self.description.clone(),
            expected_version: self.expected_version,
            by: self
                .by
                .as_deref()
                .map(str::parse)
                .transpose()?
                .unwrap_or(Source::Agent),
            author: None,
        })
    }
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct PatchesRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// One set's operations; without it, the list of sets.
    pub set: Option<String>,
    pub offset: Option<usize>,
    /// Rows per page (default 32, at most 256).
    pub limit: Option<usize>,
    /// brief (default) or full (adds each operation's assembled rows).
    pub detail: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct PatchPreviewRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    pub set: String,
    /// The first affected function (or range) to show.
    pub offset: Option<usize>,
    /// Affected functions per page (default 4, at most 16).
    pub limit: Option<usize>,
    /// brief (default: up to 200 diff lines per function and kind) or full
    /// (2,000).
    pub detail: Option<String>,
    /// false skips the pseudocode diff (faster). Default true.
    pub pseudocode: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct PatchWriteRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    pub set: String,
    /// The file name to create in the server's patch output directory
    /// (--patch-output-dir): a name, not a path; letters, digits, . _ and
    /// -, not starting with a dot. Never an existing file.
    pub out: String,
    /// Has no effect: an existing file is never replaced.
    #[serde(default)]
    pub overwrite: bool,
    /// brief (default: 32 bytes of each changed range) or full (1 KiB).
    pub detail: Option<String>,
}
