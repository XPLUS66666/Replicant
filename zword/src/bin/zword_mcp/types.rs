//! Requests of the type tools (batch 10, types track). The logic is in
//! `zword::types`.

use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use zword::annotations::{Source, tools::Writer};

use super::BinaryRef;

pub(crate) fn writer(by: Option<&str>, author: &Option<String>) -> anyhow::Result<Writer> {
    Ok(Writer {
        by: by.map(str::parse).transpose()?.unwrap_or(Source::Agent),
        author: author.clone(),
        expected_revision: None,
    })
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct DefineTypesRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// C declarations (up to 256 KiB): struct, union and enum definitions,
    /// typedefs, pointers, arrays, bitfields, function pointers, #pragma
    /// pack(n). Example: "struct conn { int fd; int state; struct conn
    /// *next; char name[16]; };". Built-in names (GUID, UNICODE_STRING,
    /// HANDLE, size_t, struct stat ...) and earlier stored types may be used.
    pub c: String,
    /// Default packing, as #pragma pack(n) before the text.
    pub pack: Option<u32>,
    /// Replace stored definitions of the same names (default false).
    #[serde(default)]
    pub replace: bool,
    /// Only parse and report the layout; store nothing (default false).
    #[serde(default)]
    pub check: bool,
    /// agent (default) or user.
    pub by: Option<String>,
    /// Optional writer label.
    pub author: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct ListTypesRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// One definition, signature or global by name.
    pub name: Option<String>,
    /// struct, union, enum, typedef, signature, variable, global or
    /// debug_file.
    pub kind: Option<String>,
    /// Text the name must contain, any case.
    pub query: Option<String>,
    /// The signature, variable types and global type at this address.
    pub address: Option<String>,
    /// List the built-in library instead (default false).
    #[serde(default)]
    pub builtin: bool,
    pub offset: Option<usize>,
    /// Rows per page, 1 to 256. Defaults to 32.
    pub limit: Option<usize>,
    /// brief (default) or full (field layouts, parameters, locals).
    pub detail: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct ApplyTypeRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// The function (signature, variable) or data address (global), hex.
    pub address: String,
    /// A C prototype for the function at address, e.g. "int
    /// parse(struct conn *c, int n)".
    pub signature: Option<String>,
    /// A parameter or local as the pseudocode prints it (rdi, v3), or a
    /// stack slot relative to the stack pointer at entry (rsp-0x20).
    pub variable: Option<String>,
    /// The address is a global or data object (default false).
    #[serde(default)]
    pub global: bool,
    /// The type of the variable or global, e.g. "struct conn *".
    #[serde(rename = "type")]
    pub type_text: Option<String>,
    /// A name for the variable or global.
    pub name: Option<String>,
    /// agent (default) or user.
    pub by: Option<String>,
    pub author: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct LoadDebugInfoRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// Path of the debug file: a .pdb for a PE, or an ELF with DWARF (a
    /// separate .debug file). Relative paths use the import root. Omit it
    /// to read the DWARF inside the binary itself.
    pub debug_path: Option<String>,
    /// Import even when the build ID or PDB GUID and age do not match
    /// (default false); the import is then marked forced.
    #[serde(default)]
    pub force: bool,
    /// Overwrite types a user or an agent declared (default false).
    #[serde(default)]
    pub replace: bool,
    /// Read and report only (default false).
    #[serde(default)]
    pub dry_run: bool,
    /// agent (default) or user.
    pub by: Option<String>,
    pub author: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(crate) struct RemoveTypesRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// struct, union, enum, typedef (with name); signature, global (with
    /// address); variable (with address and variable).
    pub kind: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
    pub variable: Option<String>,
    /// Remove everything imported from this debug file (its SHA-256).
    pub debug_file: Option<String>,
    /// Remove everything imported from any debug file (default false).
    #[serde(default)]
    pub all_debug_info: bool,
    /// agent (default) or user.
    pub by: Option<String>,
    pub author: Option<String>,
}
